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
#ifndef PLC4C_CAN_ENGINE_H_
#define PLC4C_CAN_ENGINE_H_

/*
 * The protocol of classic CAN (CAN 2.0 A and B) as portable C: framing, bit stuffing, CRC,
 * arbitration, acknowledgement, error counters and retransmission.
 *
 * The engine sees the bus one sampled bit after the other, a little late. It never drives the
 * bus itself. It makes a plan: "from bus bit N on, drive these levels, as long as the bus reads
 * back these levels". The hardware below it (pio_can.c on an RP2350, a model in the tests)
 * carries a plan out bit by bit and goes recessive by itself at the first difference. That is
 * what makes arbitration and acknowledgement exact although the software is late.
 *
 * Levels are as on the RXD and TXD lines of a transceiver: 0 is dominant, 1 is recessive.
 */

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PLC4C_CAN_ID_EXTENDED 0x80000000u
#define PLC4C_CAN_ID_REMOTE 0x40000000u

/*
 * Encoded frames and plans are lists of pairs of bits, 16 pairs to a word, the first pair in the
 * low bits: the level to drive (bit 0) and the level to expect (bit 1) during one bit of the bus.
 * The unused end of the last word is recessive.
 */

/** The longest stuffed frame with its end: 157 bits. */
#define PLC4C_CAN_FRAME_WORDS 10
/** The same with up to 19 bits before it. */
#define PLC4C_CAN_PLAN_WORDS 11

/** A plan starts at least this many bits after the last bit the software has been given. */
#define PLC4C_CAN_PLAN_LEAD 6

/** Length of an error flag: 6 bits, and one more as it does not start on a bit boundary. */
#define PLC4C_CAN_ERROR_FLAG_BITS 7

typedef struct {
  /** 11 or 29 bit identifier, with the PLC4C_CAN_ID_ flags. */
  uint32_t id;
  /** Data length code. On reception 9 to 15 are given as 8. */
  uint8_t length;
  uint8_t data[8];
} plc4c_can_frame;

/** A frame laid out as it goes on the bus. */
typedef struct {
  plc4c_can_frame frame;
  uint32_t pairs[PLC4C_CAN_FRAME_WORDS];
  uint8_t bit_count;
  uint8_t ack_index;
} plc4c_can_encoded_frame;

typedef struct {
  /** Number of the bus bit the plan starts at, counted as plc4c_can_engine_bit is called. */
  uint32_t start;
  uint32_t pairs[PLC4C_CAN_PLAN_WORDS];
  uint32_t bit_count;
} plc4c_can_plan;

typedef enum {
  PLC4C_CAN_ERROR_ACTIVE,
  PLC4C_CAN_ERROR_PASSIVE,
  PLC4C_CAN_BUS_OFF
} plc4c_can_state;

typedef struct {
  uint32_t received;
  uint32_t transmitted;
  uint32_t arbitration_lost;
  uint32_t bit_errors;
  uint32_t stuff_errors;
  uint32_t form_errors;
  uint32_t crc_errors;
  uint32_t ack_errors;
  uint32_t bus_off;
} plc4c_can_counters;

typedef struct {
  void *context;
  /** The frame to transmit after skip (0 or 1) others, or NULL. It must stay valid until
   * transmitted is called for it. */
  const plc4c_can_encoded_frame *(*next)(void *context, unsigned skip);
  /** The first of the frames to transmit was sent and acknowledged. */
  void (*transmitted)(void *context);
  /** A frame of another node arrived without error. */
  void (*received)(void *context, const plc4c_can_frame *frame);
  /** Replace the present plan, whatever is left of it. */
  void (*start_plan)(void *context, const plc4c_can_plan *plan);
  /** Drop the present plan and go recessive. */
  void (*cancel_plan)(void *context);
  /** Go dominant at once, for PLC4C_CAN_ERROR_FLAG_BITS bits. No plan is under way. */
  void (*send_error_flag)(void *context);
} plc4c_can_callbacks;

typedef struct {
  plc4c_can_callbacks callbacks;
  bool listen_only;

  /** Number of the next bit, and of the last bit known to be sampled already. */
  uint32_t bit;
  uint32_t horizon;

  uint8_t phase;
  uint8_t recessive_run;
  uint8_t recovery_runs;
  bool delimiter;
  uint8_t flag_wait;
  uint8_t flag_delay;

  /* the frame on the bus */
  uint8_t stuff_level;
  uint8_t stuff_run;
  uint8_t position;
  uint8_t field_end;
  uint8_t data_end;
  uint8_t crc_end;
  uint8_t tail;
  bool extended;
  bool crc_wrong;
  bool disturbed;
  uint16_t crc;
  uint16_t crc_left;
  uint32_t shift;
  plc4c_can_frame rx;

  /* our own transmission */
  const plc4c_can_encoded_frame *tx;
  uint32_t tx_start;
  const plc4c_can_encoded_frame *tx_next;
  uint32_t tx_next_start;
  bool tx_planned;
  bool transmitting;
  bool suspend;

  uint16_t transmit_errors;
  uint16_t receive_errors;
  plc4c_can_state state;
  plc4c_can_counters counters;
} plc4c_can_engine;

/** False for an identifier or length outside of classic CAN. */
bool plc4c_can_frame_encode(const plc4c_can_frame *frame, plc4c_can_encoded_frame *encoded);

void plc4c_can_engine_init(plc4c_can_engine *engine, const plc4c_can_callbacks *callbacks, bool listen_only);

/**
 * Hand over the next sampled bit: the level of our own TXD line and of the bus. Before a group of
 * bits, set engine->horizon to the number of the last bit known to be sampled.
 */
void plc4c_can_engine_bit(plc4c_can_engine *engine, unsigned own, unsigned bus);

/**
 * Forget the frame last given by next, so that the caller can take it away. True when it is no
 * longer in use; false while it is on the bus, then try again later.
 */
bool plc4c_can_engine_release(plc4c_can_engine *engine);

#ifdef __cplusplus
}
#endif

#endif /* PLC4C_CAN_ENGINE_H_ */
