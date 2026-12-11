/*
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *   https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package opcua

// The OPC UA server's security: the Basic256Sha256 policy (OPC 10000-7),
// its own application instance certificate, the client certificates it
// trusts, and its users' passwords.
//
// The pki directory holds:
//
//	own/cert.der          this server's certificate, made on first start
//	own/private/key.pem   its private key (mode 0600)
//	trusted/*.der, *.pem  client certificates, or CAs, it accepts
//	rejected/*.der        client certificates it refused, kept for an
//	                      administrator to move to trusted/
//
// The users file has one user a line, "name:hash" or "name:hash:read" for
// one who may only read; the hash is HashPassword's. Blank lines and
// lines from '#' are skipped. It is read at each login, so a change needs
// no restart.

import (
	"bufio"
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" // #nosec G505 -- RSA-OAEP with SHA-1 and certificate thumbprints are what Basic256Sha256 specifies
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Security policies and modes.
const (
	uaPolicyNone   = "http://opcfoundation.org/UA/SecurityPolicy#None"
	uaPolicyB256S2 = "http://opcfoundation.org/UA/SecurityPolicy#Basic256Sha256"

	uaModeNone           = 1
	uaModeSign           = 2
	uaModeSignAndEncrypt = 3

	uaRSASHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
	uaRSAOAEP   = "http://www.w3.org/2001/04/xmlenc#rsa-oaep"

	uaNonceLen    = 32 // Basic256Sha256's secure channel nonce
	uaSigKeyLen   = 32
	uaEncKeyLen   = 32
	uaBlockSize   = 16
	uaSymSigLen   = 32 // HMAC-SHA256
	uaOAEPPadding = 42 // RSA-OAEP with SHA-1: 2*20+2
)

// uaPKI is the server's certificate and key, and its trust directories.
type uaPKI struct {
	dir     string
	certDER []byte
	cert    *x509.Certificate
	key     *rsa.PrivateKey
	thumb   []byte // SHA-1 of certDER
	appURI  string
}

// loadUAPKI loads the server's certificate and key from dir, making them
// first when there are none: an RSA 2048 key and a self-signed certificate
// for the application URI and this host's names and addresses.
func loadUAPKI(dir, appURI string) (*uaPKI, error) {
	p := &uaPKI{dir: dir}
	for _, d := range []string{"own/private", "trusted", "rejected"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			return nil, fmt.Errorf("pki: %w", err)
		}
	}
	certFile := filepath.Join(dir, "own", "cert.der")
	keyFile := filepath.Join(dir, "own", "private", "key.pem")
	if der, err := os.ReadFile(certFile); err == nil {
		if keyPEM, err := os.ReadFile(keyFile); err == nil {
			if err := p.use(der, keyPEM); err == nil && time.Now().Before(p.cert.NotAfter) {
				return p, nil
			}
		}
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, fmt.Errorf("pki: %w", err)
	}
	der, err := uaSelfSigned(key, appURI)
	if err != nil {
		return nil, fmt.Errorf("pki: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		return nil, fmt.Errorf("pki: %w", err)
	}
	if err := os.WriteFile(certFile, der, 0o644); err != nil { // #nosec G306 -- a certificate is public
		return nil, fmt.Errorf("pki: %w", err)
	}
	if err := p.use(der, keyPEM); err != nil {
		return nil, fmt.Errorf("pki: %w", err)
	}
	return p, nil
}

// use takes a certificate and its key.
func (p *uaPKI) use(der, keyPEM []byte) error {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return errors.New("key: not PEM")
	}
	var key *rsa.PrivateKey
	if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		key = k
	} else if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
		rk, ok := k.(*rsa.PrivateKey)
		if !ok {
			return errors.New("key: not RSA")
		}
		key = rk
	} else {
		return fmt.Errorf("key: %w", err)
	}
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok || pub.N.Cmp(key.N) != 0 {
		return errors.New("the certificate is not the key's")
	}
	if len(cert.URIs) == 0 {
		return errors.New("the certificate names no application URI")
	}
	p.certDER, p.cert, p.key = der, cert, key
	p.thumb = uaThumbprint(der)
	p.appURI = cert.URIs[0].String()
	return nil
}

// uaSelfSigned makes the server's application instance certificate.
func uaSelfSigned(key *rsa.PrivateKey, appURI string) ([]byte, error) {
	host, _ := os.Hostname()
	if host == "" {
		host = "localhost"
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "apiarytech OPC UA server " + host, Organization: []string{"apiarytech"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(20, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment | x509.KeyUsageKeyEncipherment |
			x509.KeyUsageDataEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{host},
	}
	u, err := url.Parse(appURI)
	if err != nil {
		return nil, err
	}
	tmpl.URIs = append(tmpl.URIs, u)
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && !ipn.IP.IsLoopback() && !ipn.IP.IsLinkLocalUnicast() {
				tmpl.IPAddresses = append(tmpl.IPAddresses, ipn.IP)
			}
		}
	}
	return x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
}

// uaThumbprint is a certificate's SHA-1 thumbprint.
func uaThumbprint(der []byte) []byte {
	h := sha1.Sum(der) // #nosec G401 -- the thumbprint OPC UA defines
	return h[:]
}

// errUntrusted is a client certificate not in the trust list.
var errUntrusted = errors.New("the client certificate is not trusted")

// trust checks a client's certificate: well formed, in its validity period,
// with an RSA key of 2048 to 4096 bits, and either in trusted/ or issued by
// a CA there. An untrusted one is kept in rejected/.
func (p *uaPKI) trust(der []byte) (*x509.Certificate, uint32, error) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, uaBadCertificateInvalid, fmt.Errorf("client certificate: %w", err)
	}
	pub, ok := cert.PublicKey.(*rsa.PublicKey)
	if !ok || pub.N.BitLen() < 2048 || pub.N.BitLen() > 4096 {
		return nil, uaBadCertificateInvalid, errors.New("client certificate: Basic256Sha256 needs an RSA key of 2048 to 4096 bits")
	}
	now := time.Now()
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return nil, uaBadCertificateTimeInvalid, errors.New("client certificate: outside its validity period")
	}
	roots := x509.NewCertPool()
	for _, t := range p.trusted() {
		if bytes.Equal(t.Raw, der) {
			return cert, 0, nil
		}
		if t.IsCA {
			roots.AddCert(t)
		}
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err == nil {
		return cert, 0, nil
	}
	p.reject(der)
	return nil, uaBadCertificateUntrusted, errUntrusted
}

// trusted reads trusted/: DER or PEM certificates.
func (p *uaPKI) trusted() []*x509.Certificate {
	entries, err := os.ReadDir(filepath.Join(p.dir, "trusted"))
	if err != nil {
		return nil
	}
	var out []*x509.Certificate
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		b, err := os.ReadFile(filepath.Join(p.dir, "trusted", e.Name()))
		if err != nil {
			continue
		}
		for len(b) > 0 {
			der := b
			if block, rest := pem.Decode(b); block != nil {
				der, b = block.Bytes, rest
			} else {
				b = nil
			}
			if c, err := x509.ParseCertificate(der); err == nil {
				out = append(out, c)
			}
		}
	}
	return out
}

// uaMaxRejected bounds the certificates kept in rejected/.
const uaMaxRejected = 64

// reject keeps an untrusted certificate in rejected/, named by thumbprint.
func (p *uaPKI) reject(der []byte) {
	dir := filepath.Join(p.dir, "rejected")
	entries, _ := os.ReadDir(dir)
	if len(entries) >= uaMaxRejected {
		return
	}
	name := filepath.Join(dir, hex.EncodeToString(uaThumbprint(der))+".der")
	_ = os.WriteFile(name, der, 0o644) // #nosec G306 -- a certificate is public
}

// uaPSHA256 is the P_SHA256 pseudo-random function of TLS 1.2 (RFC 5246, 5),
// as OPC UA derives a secure channel's keys with it.
func uaPSHA256(secret, seed []byte, n int) []byte {
	out := make([]byte, 0, n+sha256.Size)
	a := seed
	for len(out) < n {
		m := hmac.New(sha256.New, secret)
		m.Write(a)
		a = m.Sum(nil)
		m = hmac.New(sha256.New, secret)
		m.Write(a)
		m.Write(seed)
		out = m.Sum(out)
	}
	return out[:n]
}

// uaKeys are one side's symmetric keys of a security token.
type uaKeys struct {
	sign, enc, iv []byte
}

// uaDeriveKeys derives the keys a side secures its messages with: the
// client's from (server nonce, client nonce), the server's from (client
// nonce, server nonce).
func uaDeriveKeys(secret, seed []byte) uaKeys {
	b := uaPSHA256(secret, seed, uaSigKeyLen+uaEncKeyLen+uaBlockSize)
	return uaKeys{sign: b[:uaSigKeyLen], enc: b[uaSigKeyLen : uaSigKeyLen+uaEncKeyLen], iv: b[uaSigKeyLen+uaEncKeyLen:]}
}

func uaHMAC(key, data []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(data)
	return m.Sum(nil)
}

// uaRSASign signs data with RSA PKCS #1 v1.5 and SHA-256.
func uaRSASign(key *rsa.PrivateKey, data []byte) ([]byte, error) {
	h := sha256.Sum256(data)
	return rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, h[:])
}

// uaRSAVerify checks an RSA PKCS #1 v1.5 SHA-256 signature.
func uaRSAVerify(pub *rsa.PublicKey, data, sig []byte) error {
	h := sha256.Sum256(data)
	return rsa.VerifyPKCS1v15(pub, crypto.SHA256, h[:], sig)
}

// uaRSAEncrypt encrypts with RSA-OAEP (SHA-1), block by block.
func uaRSAEncrypt(pub *rsa.PublicKey, plain []byte) ([]byte, error) {
	block := pub.Size() - uaOAEPPadding
	var out []byte
	for len(plain) > 0 {
		n := min(block, len(plain))
		c, err := rsa.EncryptOAEP(sha1.New(), rand.Reader, pub, plain[:n], nil) // #nosec G401
		if err != nil {
			return nil, err
		}
		out = append(out, c...)
		plain = plain[n:]
	}
	return out, nil
}

// uaRSADecrypt decrypts RSA-OAEP (SHA-1) blocks.
func uaRSADecrypt(key *rsa.PrivateKey, ct []byte) ([]byte, error) {
	size := key.Size()
	if len(ct) == 0 || len(ct)%size != 0 {
		return nil, errors.New("not a whole number of RSA blocks")
	}
	var out []byte
	for i := 0; i < len(ct); i += size {
		p, err := rsa.DecryptOAEP(sha1.New(), nil, key, ct[i:i+size], nil) // #nosec G401
		if err != nil {
			return nil, err
		}
		out = append(out, p...)
	}
	return out, nil
}

// uaAESCBC encrypts or decrypts whole blocks in place.
func uaAESCBC(key, iv, b []byte, encrypt bool) error {
	if len(b)%uaBlockSize != 0 {
		return errors.New("not a whole number of AES blocks")
	}
	c, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	if encrypt {
		cipher.NewCBCEncrypter(c, iv).CryptBlocks(b, b)
	} else {
		cipher.NewCBCDecrypter(c, iv).CryptBlocks(b, b)
	}
	return nil
}

// uaNonce is a fresh random nonce.
func uaNonce() []byte {
	b := make([]byte, uaNonceLen)
	_, _ = rand.Read(b)
	return b
}

// Password hashes: PBKDF2-SHA256.
const (
	uaHashPrefix = "pbkdf2-sha256"
	uaHashIter   = 100_000
)

// HashPassword hashes a password for the OPC UA server's users file:
// "pbkdf2-sha256$<iterations>$<salt>$<key>", base64 without padding.
func HashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, uaHashIter, 32)
	if err != nil {
		return "", err
	}
	enc := base64.RawStdEncoding
	return fmt.Sprintf("%s$%d$%s$%s", uaHashPrefix, uaHashIter, enc.EncodeToString(salt), enc.EncodeToString(key)), nil
}

// uaCheckPassword checks a password against an HashPassword hash.
func uaCheckPassword(hash, password string) bool {
	parts := strings.Split(hash, "$")
	if len(parts) != 4 || parts[0] != uaHashPrefix {
		return false
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter < 1000 || iter > 10_000_000 {
		return false
	}
	enc := base64.RawStdEncoding
	salt, err1 := enc.DecodeString(parts[2])
	want, err2 := enc.DecodeString(parts[3])
	if err1 != nil || err2 != nil || len(want) == 0 {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, password, salt, iter, len(want))
	return err == nil && subtle.ConstantTimeCompare(got, want) == 1
}

// uaLogin checks a user's name and password against the users file: ok,
// and whether the user only reads.
func uaLogin(file, name, password string) (ok, readOnly bool) {
	f, err := os.Open(file) // #nosec G304 -- the configured users file
	if err != nil {
		return false, false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < 2 || fields[0] != name {
			continue
		}
		if !uaCheckPassword(fields[1], password) {
			return false, false
		}
		return true, len(fields) > 2 && fields[2] == "read"
	}
	return false, false
}
