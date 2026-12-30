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

#include "plc4c/pio_can.h"

#include <string.h>

#include "hardware/clocks.h"
#include "hardware/gpio.h"
#include "hardware/sync.h"
#include "hardware/timer.h"
#include "pio_can.pio.h"

enum { SM_RECEIVE, SM_TRANSMIT, SM_SCHEDULE };

#define FAST __not_in_flash("plc4c_can")

static void FAST start_at(plc4c_pio_can *can, uint32_t bit) {
  can->config.pio->rxf_putget[SM_SCHEDULE][0] = 1u - bit;
}

/* transmit back to its start, whatever it was doing, with TXD recessive */
static void FAST reset_transmit(plc4c_pio_can *can) {
  PIO pio = can->config.pio;
  start_at(can, can->engine.bit - 1u); /* gone by: never */
  hw_clear_bits(&pio->ctrl, 1u << (PIO_CTRL_SM_ENABLE_LSB + SM_TRANSMIT));
  /* changing the FIFO join empties it */
  hw_xor_bits(&pio->sm[SM_TRANSMIT].shiftctrl, PIO_SM0_SHIFTCTRL_FJOIN_TX_BITS);
  hw_xor_bits(&pio->sm[SM_TRANSMIT].shiftctrl, PIO_SM0_SHIFTCTRL_FJOIN_TX_BITS);
  hw_set_bits(&pio->ctrl, 1u << (PIO_CTRL_SM_RESTART_LSB + SM_TRANSMIT));
  pio->sm[SM_TRANSMIT].instr = pio_encode_set(pio_pins, 1);
  pio->sm[SM_TRANSMIT].instr = pio_encode_jmp(can->offset_transmit);
  pio->irq = 1u << FLAG_START;
  can->word_count = 0;
  can->word_next = 0;
}

static void FAST feed_transmit(plc4c_pio_can *can) {
  PIO pio = can->config.pio;
  while (can->word_next < can->word_count && !(pio->fstat & (1u << (PIO_FSTAT_TXFULL_LSB + SM_TRANSMIT)))) {
    pio->txf[SM_TRANSMIT] = can->words[can->word_next++];
  }
}

static void FAST enable_transmit(plc4c_pio_can *can) {
  feed_transmit(can);
  hw_set_bits(&can->config.pio->ctrl, 1u << (PIO_CTRL_SM_ENABLE_LSB + SM_TRANSMIT));
}

static void FAST start_plan(void *context, const plc4c_can_plan *plan) {
  plc4c_pio_can *can = context;
  reset_transmit(can);
  uint32_t words = (plan->bit_count + 15u) / 16u;
  for (uint32_t i = 0; i < words; i++) {
    can->words[i] = plan->pairs[i];
  }
  can->word_count = (uint8_t)words;
  enable_transmit(can);
  start_at(can, plan->start);
}

static void FAST cancel_plan(void *context) {
  plc4c_pio_can *can = context;
  reset_transmit(can);
  enable_transmit(can);
}

static void FAST send_error_flag(void *context) {
  plc4c_pio_can *can = context;
  PIO pio = can->config.pio;
  reset_transmit(can);
  can->words[0] = ~((1u << (2 * PLC4C_CAN_ERROR_FLAG_BITS)) - 1u);
  can->word_count = 1;
  /* skip the wait for the schedule, and do not wait for the bit to end either */
  pio->sm[SM_TRANSMIT].instr = pio_encode_jmp(can->offset_transmit + plc4c_can_transmit_offset_bit);
  pio->irq_force = 1u << FLAG_BIT;
  enable_transmit(can);
}

static const plc4c_can_encoded_frame *FAST next_frame(void *context, unsigned skip) {
  plc4c_pio_can *can = context;
  uint32_t tail = can->tx_tail + skip;
  if ((int32_t)(can->tx_head - tail) <= 0 || can->flush) {
    return NULL;
  }
  __dmb();
  return &can->tx_queue[tail % PLC4C_PIO_CAN_QUEUE];
}

static void FAST frame_transmitted(void *context) {
  plc4c_pio_can *can = context;
  __dmb();
  can->tx_tail = can->tx_tail + 1;
}

static void FAST frame_received(void *context, const plc4c_can_frame *frame) {
  plc4c_pio_can *can = context;
  uint32_t head = can->rx_head;
  if (head - can->rx_tail == PLC4C_PIO_CAN_QUEUE) {
    can->rx_lost = can->rx_lost + 1;
    return;
  }
  plc4c_pio_can_received_frame *entry = &can->rx_queue[head % PLC4C_PIO_CAN_QUEUE];
  entry->frame = *frame;
  entry->time_us = time_us_32();
  __dmb();
  can->rx_head = head + 1;
}

bool plc4c_pio_can_start(plc4c_pio_can *can, const plc4c_pio_can_config *config) {
  if (config->bitrate < 5000 || config->bitrate > 1000000) {
    return false;
  }
  uint32_t clock = clock_get_hz(clk_sys);
  /* The divider has 8 fractional bits. Rounding it is an error in the bit rate: 0.1 % at most. */
  uint64_t divider = (((uint64_t)clock << 8) + config->bitrate * TICKS / 2) / ((uint64_t)config->bitrate * TICKS);
  if (divider < 256 || divider > 0xffffffu) {
    return false;
  }
  uint64_t made = divider * config->bitrate * TICKS;
  uint64_t wanted = (uint64_t)clock << 8;
  uint64_t off = made > wanted ? made - wanted : wanted - made;
  if (off * 1000 > wanted) {
    return false;
  }

  memset(can, 0, sizeof(*can));
  can->config = *config;
  PIO pio = config->pio;
  uint txd = config->pin_txd;
  uint rxd = txd + 1;
  pio_set_sm_mask_enabled(pio, 0xf, false);
  pio_clear_instruction_memory(pio);
  uint offset_receive = pio_add_program(pio, &plc4c_can_receive_program);
  uint offset_schedule = pio_add_program(pio, &plc4c_can_schedule_program);
  can->offset_transmit = pio_add_program(pio, &plc4c_can_transmit_program);

  pio_sm_config c = plc4c_can_receive_program_get_default_config(offset_receive);
  sm_config_set_in_pins(&c, txd);
  sm_config_set_in_pin_count(&c, 2);
  sm_config_set_jmp_pin(&c, rxd);
  sm_config_set_in_shift(&c, true, true, 2);
  sm_config_set_fifo_join(&c, PIO_FIFO_JOIN_RX);
  sm_config_set_clkdiv_int_frac8(&c, (uint32_t)(divider >> 8), (uint8_t)divider);
  pio_sm_init(pio, SM_RECEIVE, offset_receive, &c);

  c = plc4c_can_schedule_program_get_default_config(offset_schedule);
  sm_config_set_clkdiv_int_frac8(&c, (uint32_t)(divider >> 8), (uint8_t)divider);
  pio_sm_init(pio, SM_SCHEDULE, offset_schedule, &c);
  pio_sm_exec(pio, SM_SCHEDULE, pio_encode_set(pio_x, 0));

  c = plc4c_can_transmit_program_get_default_config(can->offset_transmit);
  sm_config_set_out_pins(&c, txd, 1);
  sm_config_set_set_pins(&c, txd, 1);
  sm_config_set_jmp_pin(&c, rxd);
  sm_config_set_out_shift(&c, true, true, 32);
  sm_config_set_fifo_join(&c, PIO_FIFO_JOIN_TX);
  sm_config_set_clkdiv_int_frac8(&c, (uint32_t)(divider >> 8), (uint8_t)divider);
  pio_sm_init(pio, SM_TRANSMIT, can->offset_transmit, &c);

  /* TXD recessive before the pin is the PIO's */
  pio_sm_set_pins_with_mask(pio, SM_TRANSMIT, 1u << txd, 1u << txd);
  pio_sm_set_pindirs_with_mask(pio, SM_TRANSMIT, 1u << txd, 3u << txd);
  gpio_set_pulls(rxd, false, false);
  pio_gpio_init(pio, rxd);
  gpio_set_pulls(txd, false, false);
  pio_gpio_init(pio, txd);

  pio->irq = 0xffu;
  start_at(can, 0x80000000u);
  plc4c_can_callbacks callbacks = {can,        next_frame,  frame_transmitted, frame_received,
                                   start_plan, cancel_plan, send_error_flag};
  plc4c_can_engine_init(&can->engine, &callbacks, config->listen_only);
  pio_enable_sm_mask_in_sync(pio, (1u << SM_RECEIVE) | (1u << SM_TRANSMIT) | (1u << SM_SCHEDULE));
  return true;
}

void plc4c_pio_can_stop(plc4c_pio_can *can) {
  PIO pio = can->config.pio;
  pio_set_sm_mask_enabled(pio, 0xf, false);
  pio_sm_exec(pio, SM_TRANSMIT, pio_encode_set(pio_pins, 1));
}

void FAST plc4c_pio_can_poll(plc4c_pio_can *can) {
  PIO pio = can->config.pio;
  plc4c_can_engine *engine = &can->engine;
  uint32_t level;
  while ((level = (pio->flevel >> (PIO_FLEVEL_RX0_LSB + 8 * SM_RECEIVE)) & 0xfu) != 0) {
    engine->horizon = engine->bit + level - 1u;
    uint32_t bits = pio->rxf[SM_RECEIVE];
    plc4c_can_engine_bit(engine, (bits >> 30) & 1u, bits >> 31);
    feed_transmit(can);
  }
  uint32_t stalled = 1u << (PIO_FDEBUG_RXSTALL_LSB + SM_RECEIVE);
  if (pio->fdebug & stalled) {
    pio->fdebug = stalled;
    can->late = can->late + 1;
  }
  if (can->flush && plc4c_can_engine_release(engine)) {
    can->tx_tail = can->tx_head;
    __dmb();
    can->flush = false;
  }
}

bool plc4c_pio_can_send(plc4c_pio_can *can, const plc4c_can_frame *frame) {
  uint32_t head = can->tx_head;
  if (head - can->tx_tail == PLC4C_PIO_CAN_QUEUE || can->flush) {
    return false;
  }
  if (!plc4c_can_frame_encode(frame, &can->tx_queue[head % PLC4C_PIO_CAN_QUEUE])) {
    return false;
  }
  __dmb();
  can->tx_head = head + 1;
  return true;
}

uint32_t plc4c_pio_can_send_space(const plc4c_pio_can *can) {
  return PLC4C_PIO_CAN_QUEUE - (can->tx_head - can->tx_tail);
}

bool plc4c_pio_can_receive(plc4c_pio_can *can, plc4c_pio_can_received_frame *frame) {
  uint32_t tail = can->rx_tail;
  if (tail == can->rx_head) {
    return false;
  }
  __dmb();
  *frame = can->rx_queue[tail % PLC4C_PIO_CAN_QUEUE];
  __dmb();
  can->rx_tail = tail + 1;
  return true;
}

void plc4c_pio_can_flush(plc4c_pio_can *can) {
  can->flush = true;
}

bool plc4c_pio_can_flushed(const plc4c_pio_can *can) {
  return !can->flush;
}
