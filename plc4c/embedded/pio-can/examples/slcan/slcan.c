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

/*
 * A CAN adapter out of a Pico 2 and a CAN transceiver, with the "slcan" text protocol that
 * python-can, Linux's slcand and others speak: TXD on GPIO 4, RXD on GPIO 5.
 *
 *   S0..S8  bit rate 10k 20k 50k 100k 125k 250k 500k 800k 1M      O  open   L  open, listen only
 *   C       close        tIIILDD..  TIIIIIIIILDD..  rIIIL  RIIIIIIIIL  send a frame
 *   V N     version, serial number      F  status byte     E  error counters (not in slcan)
 */

#include <stdio.h>
#include <string.h>

#include "pico/multicore.h"
#include "pico/stdlib.h"

#include "plc4c/pio_can.h"

#define PIN_TXD 4

static const uint32_t bitrates[] = {10000, 20000, 50000, 100000, 125000, 250000, 500000, 800000, 1000000};

static plc4c_pio_can can;
static volatile bool run;
static volatile bool running;

static void __not_in_flash_func(can_core)(void) {
  while (true) {
    while (!run) {
      running = false;
    }
    running = true;
    while (run) {
      plc4c_pio_can_poll(&can);
    }
  }
}

static void close_can(void) {
  run = false;
  while (running) {
    tight_loop_contents();
  }
}

static int hex(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  return -1;
}

static bool read_hex(const char **text, int digits, uint32_t *value) {
  *value = 0;
  while (digits-- > 0) {
    int digit = hex(**text);
    if (digit < 0) return false;
    *value = (*value << 4) | (uint32_t)digit;
    (*text)++;
  }
  return true;
}

static bool send(const char *line) {
  char kind = *line++;
  bool extended = kind == 'T' || kind == 'R';
  bool remote = kind == 'r' || kind == 'R';
  plc4c_can_frame frame = {0};
  uint32_t value;
  if (!read_hex(&line, extended ? 8 : 3, &value) || value > 0x1fffffff) return false;
  frame.id = value | (extended ? PLC4C_CAN_ID_EXTENDED : 0) | (remote ? PLC4C_CAN_ID_REMOTE : 0);
  if (!read_hex(&line, 1, &value) || value > 8) return false;
  frame.length = (uint8_t)value;
  for (int i = 0; !remote && i < frame.length; i++) {
    if (!read_hex(&line, 2, &value)) return false;
    frame.data[i] = (uint8_t)value;
  }
  return *line == 0 && plc4c_pio_can_send(&can, &frame);
}

static void print_frame(const plc4c_can_frame *frame) {
  bool extended = (frame->id & PLC4C_CAN_ID_EXTENDED) != 0;
  bool remote = (frame->id & PLC4C_CAN_ID_REMOTE) != 0;
  char kind = remote ? (extended ? 'R' : 'r') : (extended ? 'T' : 't');
  printf(extended ? "%c%08lX%d" : "%c%03lX%d", kind, (unsigned long)(frame->id & 0x1fffffff), frame->length);
  for (int i = 0; !remote && i < frame->length; i++) {
    printf("%02X", frame->data[i]);
  }
  putchar('\r');
}

static void command(const char *line) {
  static uint32_t bitrate = 125000;
  bool ok = false;
  switch (line[0]) {
    case 'S':
      if (!running && line[1] >= '0' && line[1] <= '8' && line[2] == 0) {
        bitrate = bitrates[line[1] - '0'];
        ok = true;
      }
      break;
    case 'O':
    case 'L':
      if (!running) {
        plc4c_pio_can_config config = {pio0, PIN_TXD, bitrate, line[0] == 'L'};
        ok = plc4c_pio_can_start(&can, &config);
        run = ok;
        while (ok && !running) {
          tight_loop_contents();
        }
      }
      break;
    case 'C':
      if (running) {
        close_can();
        plc4c_pio_can_stop(&can);
      }
      ok = true;
      break;
    case 't':
    case 'T':
    case 'r':
    case 'R':
      if (running && send(line)) {
        printf(line[0] == 't' || line[0] == 'r' ? "z\r" : "Z\r");
        return;
      }
      break;
    case 'V':
      printf("V1010\r");
      return;
    case 'N':
      printf("NPLC4\r");
      return;
    case 'F':
      if (running) {
        int flags = can.engine.state == PLC4C_CAN_BUS_OFF ? 0x80 : can.engine.state == PLC4C_CAN_ERROR_PASSIVE ? 0x20 : 0;
        printf("F%02X\r", flags | (can.rx_lost ? 8 : 0));
        return;
      }
      break;
    case 'E': {
      const plc4c_can_counters *c = &can.engine.counters;
      printf("Erx=%lu tx=%lu arb=%lu bit=%lu stuff=%lu form=%lu crc=%lu ack=%lu off=%lu late=%lu lost=%lu tec=%d rec=%d\r",
             (unsigned long)c->received, (unsigned long)c->transmitted, (unsigned long)c->arbitration_lost,
             (unsigned long)c->bit_errors, (unsigned long)c->stuff_errors, (unsigned long)c->form_errors,
             (unsigned long)c->crc_errors, (unsigned long)c->ack_errors, (unsigned long)c->bus_off,
             (unsigned long)can.late, (unsigned long)can.rx_lost, can.engine.transmit_errors, can.engine.receive_errors);
      return;
    }
    default:
      break;
  }
  putchar(ok ? '\r' : '\a');
}

int main(void) {
  stdio_init_all();
  multicore_launch_core1(can_core);
  char line[32];
  size_t length = 0;
  while (true) {
    int c = getchar_timeout_us(0);
    if (c == '\r') {
      line[length < sizeof(line) ? length : 0] = 0;
      if (line[0] != 0) command(line);
      length = 0;
    } else if (c >= ' ') {
      if (length < sizeof(line)) line[length++] = (char)c;
    }
    plc4c_pio_can_received_frame received;
    if (running && plc4c_pio_can_receive(&can, &received)) {
      print_frame(&received.frame);
    }
  }
}
