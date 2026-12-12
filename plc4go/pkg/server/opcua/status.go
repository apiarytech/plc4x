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

import "time"

// Status codes the server uses (OPC 10000-4, 7.39; values of OPC 10000-6
// annex A).
const (
	uaGood                           = 0
	uaUncertain                      = 0x40000000
	uaBad                            = 0x80000000
	uaBadUnexpectedError             = 0x80010000
	uaBadInternalError               = 0x80020000
	uaBadDecodingError               = 0x80070000
	uaBadEncodingLimitsExceeded      = 0x80080000
	uaBadTimeout                     = 0x800A0000
	uaBadServiceUnsupported          = 0x800B0000
	uaBadNothingToDo                 = 0x800F0000
	uaBadTooManyOperations           = 0x80100000
	uaBadCertificateInvalid          = 0x80120000
	uaBadSecurityChecksFailed        = 0x80130000
	uaBadCertificateTimeInvalid      = 0x80140000
	uaBadCertificateUriInvalid       = 0x80170000
	uaBadCertificateUntrusted        = 0x801A0000
	uaBadUserAccessDenied            = 0x801F0000
	uaBadIdentityTokenInvalid        = 0x80200000
	uaBadIdentityTokenRejected       = 0x80210000
	uaBadSecureChannelIDInvalid      = 0x80220000
	uaBadNonceInvalid                = 0x80240000
	uaBadSessionIDInvalid            = 0x80250000
	uaBadSessionClosed               = 0x80260000
	uaBadSessionNotActivated         = 0x80270000
	uaBadSubscriptionIDInvalid       = 0x80280000
	uaBadTimestampsToReturnInvalid   = 0x802B0000
	uaBadWaitingForInitialData       = 0x80320000
	uaBadNodeIDInvalid               = 0x80330000
	uaBadNodeIDUnknown               = 0x80340000
	uaBadAttributeIDInvalid          = 0x80350000
	uaBadIndexRangeInvalid           = 0x80360000
	uaBadIndexRangeNoData            = 0x80370000
	uaBadDataEncodingInvalid         = 0x80380000
	uaBadNotReadable                 = 0x803A0000
	uaBadNotWritable                 = 0x803B0000
	uaBadOutOfRange                  = 0x803C0000
	uaBadNotSupported                = 0x803D0000
	uaBadMonitoringModeInvalid       = 0x80410000
	uaBadMonitoredItemIDInvalid      = 0x80420000
	uaBadMonitoredItemFilterUnsupp   = 0x80440000
	uaBadFilterNotAllowed            = 0x80450000
	uaBadContinuationPointInvalid    = 0x804A0000
	uaBadNoContinuationPoints        = 0x804B0000
	uaBadReferenceTypeIDInvalid      = 0x804C0000
	uaBadBrowseDirectionInvalid      = 0x804D0000
	uaBadSecurityModeRejected        = 0x80540000
	uaBadSecurityPolicyRejected      = 0x80550000
	uaBadTooManySessions             = 0x80560000
	uaBadUserSignatureInvalid        = 0x80570000
	uaBadApplicationSignatureInvalid = 0x80580000
	uaBadBrowseNameInvalid           = 0x80600000
	uaBadNoMatch                     = 0x806F0000
	uaBadMaxAgeInvalid               = 0x80700000
	uaBadWriteNotSupported           = 0x80730000
	uaBadTypeMismatch                = 0x80740000
	uaBadTooManySubscriptions        = 0x80770000
	uaBadTooManyPublishRequests      = 0x80780000
	uaBadNoSubscription              = 0x80790000
	uaBadSequenceNumberUnknown       = 0x807A0000
	uaBadMessageNotAvailable         = 0x807B0000
	uaBadTCPMessageTypeInvalid       = 0x807E0000
	uaBadTCPSecureChannelUnknown     = 0x807F0000
	uaBadTCPMessageTooLarge          = 0x80800000
	uaBadTCPEndpointURLInvalid       = 0x80830000
	uaBadSecureChannelClosed         = 0x80860000
	uaBadSecureChannelTokenUnknown   = 0x80870000
	uaBadSequenceNumberInvalid       = 0x80880000
	uaBadInvalidArgument             = 0x80AB0000
	uaBadRequestTooLarge             = 0x80B80000
	uaBadResponseTooLarge            = 0x80B90000
	uaBadTooManyMonitoredItems       = 0x80DB0000
)

// UA TCP limits of this server.
const (
	uaBufferSize   = 65535
	uaMinBuffer    = 8192
	uaMaxMessage   = 4 << 20
	uaMaxChunks    = 256
	uaHelloTimeout = 10 * time.Second
	uaMaxSessions  = 16
	uaMinTokenLife = 10 * time.Second
	uaMaxTokenLife = time.Hour
	uaDefaultPort  = "4840"
	uaProductURI   = "urn:apiarytech:opcua"
	uaTransportUA  = "http://opcfoundation.org/UA-Profile/Transport/uatcp-uasc-uabinary"
	uaPolicyIDAnon = "anonymous"
	uaPolicyIDUser = "username"
)
