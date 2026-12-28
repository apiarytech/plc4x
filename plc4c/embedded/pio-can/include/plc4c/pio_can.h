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
#ifndef PLC4C_PIO_CAN_H_
#define PLC4C_PIO_CAN_H_

/*
 * A classic CAN controller for the RP2350, which has none: one PIO block does the bits, a loop on
 * a core of its own does the protocol (can_engine.h). A transceiver goes on two pins.
 *
 * One core calls plc4c_pio_can_poll without a pause. The other sends and receives; sending and
 * receiving are each for one caller at a time.
 */

#include "hardware/pio.h"

#include "plc4c/can_engine.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Frames each queue holds; a power of two. */
#ifndef PLC4C_PIO_CAN_QUEUE
#define PLC4C_PIO_CAN_QUEUE 32
#endif

typedef struct {
  /** A PIO block for this alone. */
  PIO pio;
  /** TXD of the transceiver; RXD is the next pin. */
  uint pin_txd;
  /** 5 000 to 1 000 000. */
  uint32_t bitrate;
  /** Hear without a trace on the bus: no frames, no acknowledgement, no error flags. */
  bool listen_only;
} plc4c_pio_can_config;

typedef struct {
  plc4c_can_frame frame;
  /** The end of the frame, time_us_32(). */
  uint32_t time_us;
} plc4c_pio_can_received_frame;

typedef struct {
  plc4c_pio_can_config config;
  plc4c_can_engine engine;
  uint offset_transmit;
  uint32_t words[PLC4C_CAN_PLAN_WORDS];
  uint8_t word_count;
  uint8_t word_next;

  plc4c_can_encoded_frame tx_queue[PLC4C_PIO_CAN_QUEUE];
  volatile uint32_t tx_head, tx_tail;
  plc4c_pio_can_received_frame rx_queue[PLC4C_PIO_CAN_QUEUE];
  volatile uint32_t rx_head, rx_tail;
  volatile uint32_t rx_lost;
  volatile uint32_t late;
  volatile bool flush;
} plc4c_pio_can;

/** Take the pins and the PIO block and join the bus. False for a bit rate that cannot be made. */
bool plc4c_pio_can_start(plc4c_pio_can *can, const plc4c_pio_can_config *config);

/** Leave the bus. Not while another core is in plc4c_pio_can_poll. */
void plc4c_pio_can_stop(plc4c_pio_can *can);

/** Work off the bits sampled since the last call; at least every 6 bit times. */
void plc4c_pio_can_poll(plc4c_pio_can *can);

/** Queue a frame. False when the queue is full or the frame is not a CAN frame. */
bool plc4c_pio_can_send(plc4c_pio_can *can, const plc4c_can_frame *frame);

/** Frames that still fit into the transmit queue. */
uint32_t plc4c_pio_can_send_space(const plc4c_pio_can *can);

/** The oldest frame received, if there is one. */
bool plc4c_pio_can_receive(plc4c_pio_can *can, plc4c_pio_can_received_frame *frame);

/** Drop the frames waiting to be sent. One that is on the bus is finished first. Queue no frame
 * until plc4c_pio_can_flushed. */
void plc4c_pio_can_flush(plc4c_pio_can *can);
bool plc4c_pio_can_flushed(const plc4c_pio_can *can);

#ifdef __cplusplus
}
#endif

#endif /* PLC4C_PIO_CAN_H_ */
