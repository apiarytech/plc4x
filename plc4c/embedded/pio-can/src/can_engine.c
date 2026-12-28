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

/* Written from the CAN 2.0 specification (Bosch, 1991) and ISO 11898-1's published rules. */

#include "plc4c/can_engine.h"

#include <stddef.h>
#include <string.h>

/* On a microcontroller the port puts this file in RAM, so that a flash access never delays it. */
#ifndef PLC4C_CAN_FAST
#define PLC4C_CAN_FAST
#endif

/* What runs for every bit: at 1 Mbit/s there are 150 processor cycles for it. */
#if defined(__GNUC__)
#define EVERY_BIT static inline __attribute__((always_inline))
#else
#define EVERY_BIT static inline
#endif

#define CRC_POLYNOMIAL 0x4599u
#define CRC_BITS 15
#define STUFF_LIMIT 5
#define EOF_BITS 7
#define INTERMISSION_BITS 3
#define DELIMITER_BITS 8
#define IDLE_BITS (DELIMITER_BITS + INTERMISSION_BITS)
#define RECOVERY_RUNS 128
#define FLAG_TIMEOUT 16
#define ACKNOWLEDGE_LEAD 9
#define SUSPEND_BITS 8

/* Bit positions in a frame without its stuff bits; the start of frame is 0. */
#define POSITION_ID_END 11
#define POSITION_RTR 12
#define POSITION_IDE 13
#define POSITION_DLC_END 18
#define POSITION_EXTENDED_ID_END 31
#define POSITION_EXTENDED_RTR 32
#define POSITION_EXTENDED_DLC_END 38

enum {
  PHASE_WAIT,         /* for 11 recessive bits: start-up, after an error, bus off */
  PHASE_IDLE,
  PHASE_STUFFED,      /* start of frame to the end of the CRC */
  PHASE_CRC_DELIMITER,
  PHASE_ACK,
  PHASE_ACK_DELIMITER,
  PHASE_END,
  PHASE_INTERMISSION
};

static inline uint16_t crc_step(uint16_t crc, unsigned bit) {
  unsigned feedback = bit ^ (crc >> 14);
  return (uint16_t)(((crc << 1) & 0x7fffu) ^ (feedback ? CRC_POLYNOMIAL : 0u));
}

/* Bits in a plan and in an encoded frame are pairs: the level to drive, then the level to expect. */
#define PAIR_DOMINANT 0u
#define PAIR_RECESSIVE 3u
#define PAIR_LISTEN 1u /* let go, and expect another node's dominant level */

static inline void put_pair(uint32_t *words, uint32_t index, uint32_t pair) {
  uint32_t shift = (index & 15u) * 2u;
  words[index >> 4] = (words[index >> 4] & ~(3u << shift)) | (pair << shift);
}

static inline unsigned driven(const uint32_t *words, uint32_t index) {
  return (words[index >> 4] >> ((index & 15u) * 2u)) & 1u;
}

/* Bit stuffing on the way out. */
typedef struct {
  plc4c_can_encoded_frame *out;
  uint32_t count;
  uint16_t crc;
  uint8_t level;
  uint8_t run;
} stuffer;

static void stuffer_put(stuffer *s, uint32_t value, int bits) {
  while (bits-- > 0) {
    unsigned level = (value >> bits) & 1u;
    s->crc = crc_step(s->crc, level);
    put_pair(s->out->pairs, s->count++, level ? PAIR_RECESSIVE : PAIR_DOMINANT);
    s->run = level == s->level ? (uint8_t)(s->run + 1) : 1;
    s->level = (uint8_t)level;
    if (s->run == STUFF_LIMIT) {
      s->level ^= 1u;
      s->run = 1;
      put_pair(s->out->pairs, s->count++, s->level ? PAIR_RECESSIVE : PAIR_DOMINANT);
    }
  }
}

bool plc4c_can_frame_encode(const plc4c_can_frame *frame, plc4c_can_encoded_frame *encoded) {
  bool extended = (frame->id & PLC4C_CAN_ID_EXTENDED) != 0;
  bool remote = (frame->id & PLC4C_CAN_ID_REMOTE) != 0;
  uint32_t id = frame->id & ~(PLC4C_CAN_ID_EXTENDED | PLC4C_CAN_ID_REMOTE);
  if (frame->length > 8 || id > (extended ? 0x1fffffffu : 0x7ffu)) {
    return false;
  }
  encoded->frame = *frame;
  memset(encoded->pairs, 0xff, sizeof(encoded->pairs));
  /* Level 1 before the first bit: the bus is recessive, but that does not count as a run. */
  stuffer s = {encoded, 0, 0, 1, 0};
  stuffer_put(&s, 0, 1);
  if (extended) {
    stuffer_put(&s, id >> 18, 11);
    stuffer_put(&s, 3, 2); /* SRR, IDE */
    stuffer_put(&s, id & 0x3ffffu, 18);
    stuffer_put(&s, remote, 1);
    stuffer_put(&s, 0, 2); /* r1, r0 */
  } else {
    stuffer_put(&s, id, 11);
    stuffer_put(&s, remote, 1);
    stuffer_put(&s, 0, 2); /* IDE, r0 */
  }
  stuffer_put(&s, frame->length, 4);
  for (int i = 0; !remote && i < frame->length; i++) {
    stuffer_put(&s, frame->data[i], 8);
  }
  stuffer_put(&s, s.crc, CRC_BITS);
  /* The rest is recessive: CRC delimiter, acknowledge slot, its delimiter, end of frame. */
  encoded->ack_index = (uint8_t)(s.count + 1);
  put_pair(encoded->pairs, encoded->ack_index, PAIR_LISTEN);
  encoded->bit_count = (uint8_t)(s.count + 3 + EOF_BITS);
  return true;
}

void plc4c_can_engine_init(plc4c_can_engine *engine, const plc4c_can_callbacks *callbacks, bool listen_only) {
  memset(engine, 0, sizeof(*engine));
  engine->callbacks = *callbacks;
  engine->listen_only = listen_only;
  engine->phase = PHASE_WAIT;
}

static inline uint32_t earliest_start(const plc4c_can_engine *e) {
  /* horizon may be left unset by a caller without look-ahead: then the present bit is the last */
  uint32_t last = e->bit - 1;
  if ((int32_t)(e->horizon - last) > 0) {
    last = e->horizon;
  }
  return last + PLC4C_CAN_PLAN_LEAD;
}

static void PLC4C_CAN_FAST cancel(plc4c_can_engine *e) {
  e->tx_planned = false;
  e->tx_next = NULL;
  e->transmitting = false;
  e->callbacks.cancel_plan(e->callbacks.context);
}

/* Plan a frame; returns the bit it starts at. start is the first bit any node may start at. If there is time the frame
 * starts right there; else later. Until then the plan expects a quiet bus: when another node
 * starts first, the hardware lets go. A late plan does not see the bits just before it, so it
 * watches for a dominant bit as long as a frame under way can go without one. */
static uint32_t PLC4C_CAN_FAST plan_frame(plc4c_can_engine *e, const plc4c_can_encoded_frame *tx, uint32_t start) {
  if (e->suspend) {
    start += SUSPEND_BITS;
  }
  plc4c_can_plan plan;
  plan.start = earliest_start(e);
  uint32_t before = start - plan.start;
  if ((int32_t)before < 1) {
    before = STUFF_LIMIT + 1;
  }
  /* before is at most 11 + 8 bits: see the callers */
  uint32_t shift = before * 2u;
  uint32_t *to = plan.pairs;
  if (shift >= 32u) {
    *to++ = 0xffffffffu;
    shift -= 32u;
  }
  uint64_t window = 0xffffffffu;
  const uint32_t *end = &plan.pairs[PLC4C_CAN_PLAN_WORDS];
  for (int i = 0; to < end; i++) {
    /* the word before in the low half, to take its upper bits from */
    window |= (uint64_t)(i < PLC4C_CAN_FRAME_WORDS ? tx->pairs[i] : 0xffffffffu) << 32;
    *to++ = (uint32_t)(window >> (32u - shift));
    window >>= 32;
  }
  plan.bit_count = before + tx->bit_count;
  e->callbacks.start_plan(e->callbacks.context, &plan);
  return plan.start + before;
}

static void PLC4C_CAN_FAST plan_transmission(plc4c_can_engine *e, uint32_t start) {
  if (e->listen_only || e->state == PLC4C_CAN_BUS_OFF) {
    return;
  }
  if (e->tx == NULL) {
    e->tx = e->callbacks.next(e->callbacks.context, 0);
    if (e->tx == NULL) {
      return;
    }
  }
  e->tx_start = plan_frame(e, e->tx, start);
  e->tx_planned = true;
  e->transmitting = false;
}

static void PLC4C_CAN_FAST update_state(plc4c_can_engine *e) {
  if (e->state == PLC4C_CAN_BUS_OFF) {
    return;
  }
  if (e->transmit_errors > 255) {
    e->state = PLC4C_CAN_BUS_OFF;
    e->recovery_runs = 0;
    e->counters.bus_off++;
  } else if (e->transmit_errors > 127 || e->receive_errors > 127) {
    e->state = PLC4C_CAN_ERROR_PASSIVE;
  } else {
    e->state = PLC4C_CAN_ERROR_ACTIVE;
  }
}

/* Wait for a quiet bus, after an error or overload flag of our own if flag is set. */
static void PLC4C_CAN_FAST flag_and_wait(plc4c_can_engine *e, bool flag, uint8_t delay) {
  e->phase = PHASE_WAIT;
  e->recessive_run = 0;
  e->flag_wait = 0;
  e->delimiter = false;
  if (flag && !e->listen_only) {
    e->delimiter = true;
    e->flag_wait = FLAG_TIMEOUT;
    e->flag_delay = delay;
    if (delay == 0) {
      e->callbacks.send_error_flag(e->callbacks.context);
    }
  }
}

/* A dominant bit where no frame may start yet: make every node start its wait again. */
static void PLC4C_CAN_FAST overload(plc4c_can_engine *e) {
  cancel(e);
  flag_and_wait(e, e->state == PLC4C_CAN_ERROR_ACTIVE, 0);
}

/* Any error: count it, tell the others with an error flag after delay more bits, and wait for the
 * bus to be quiet. */
static void PLC4C_CAN_FAST bus_error_after(plc4c_can_engine *e, uint32_t *counter, uint8_t delay) {
  bool transmitter = e->transmitting;
  bool active = e->state == PLC4C_CAN_ERROR_ACTIVE;
  (*counter)++;
  cancel(e);
  if (transmitter) {
    /* A node alone on the bus gets no acknowledgement and must not go bus off for that. */
    if (active || counter != &e->counters.ack_errors) {
      e->transmit_errors += 8;
    }
    e->suspend = !active;
  } else if (e->receive_errors < 128) {
    e->receive_errors++;
  }
  update_state(e);
  flag_and_wait(e, active, delay);
}

static void PLC4C_CAN_FAST bus_error(plc4c_can_engine *e, uint32_t *counter) {
  bus_error_after(e, counter, 0);
}

/* A frame of another node is complete. */
static void PLC4C_CAN_FAST deliver(plc4c_can_engine *e) {
  e->counters.received++;
  if (e->receive_errors > 127) {
    e->receive_errors = 120;
  } else if (e->receive_errors > 0) {
    e->receive_errors--;
  }
  update_state(e);
  e->callbacks.received(e->callbacks.context, &e->rx);
}

/* A receiver reads a dominant bit after the acknowledge slot, but the CRC was right. An error flag
 * from here may come after the sender has stopped watching, and the frame would be lost. So take
 * it. If the sender saw the disturbance too it sends the frame again, and it arrives twice, which
 * CAN allows. One such bit is a disturbance here only; a second one is another node's error flag. */
static void PLC4C_CAN_FAST deliver_disturbed(plc4c_can_engine *e) {
  if (!e->disturbed) {
    e->disturbed = true;
    e->counters.form_errors++;
    deliver(e);
    return;
  }
  overload(e);
}

/* The CRC, with its last stuff bit, is over. */
static void PLC4C_CAN_FAST end_crc(plc4c_can_engine *e) {
  if (e->crc_wrong) {
    /* the flag goes after the acknowledge delimiter, not to spoil the others' acknowledgement */
    bus_error_after(e, &e->counters.crc_errors, 3);
  } else {
    e->phase = PHASE_CRC_DELIMITER;
  }
}

/* The data is complete, so the rest of the frame is known up to the acknowledge slot. The plan
 * drives the slot only if the CRC on the bus is the one expected. */
static void PLC4C_CAN_FAST plan_acknowledge(plc4c_can_engine *e) {
  plc4c_can_plan plan;
  for (int i = 0; i < PLC4C_CAN_PLAN_WORDS; i++) {
    plan.pairs[i] = 0xffffffffu;
  }
  /* There are 15 bits before the slot. Leave the first ones to the software, which compares them
   * as well: it needs some time to build this. */
  uint32_t bit = e->bit; /* the next one: engine->bit is already past the last data bit */
  plan.start = bit + ACKNOWLEDGE_LEAD;
  uint32_t count = 0;
  unsigned level = e->stuff_level;
  unsigned run = e->stuff_run;
  int left = CRC_BITS;
  while (left > 0 || run == STUFF_LIMIT) {
    unsigned next;
    if (run == STUFF_LIMIT) {
      next = level ^ 1u;
    } else {
      left--;
      next = (e->crc >> left) & 1u;
    }
    run = next == level ? run + 1 : 1;
    level = next;
    if ((int32_t)(bit - plan.start) >= 0) {
      put_pair(plan.pairs, count++, level ? PAIR_RECESSIVE : PAIR_LISTEN);
    }
    bit++;
  }
  count++; /* CRC delimiter */
  put_pair(plan.pairs, count, PAIR_DOMINANT);
  plan.bit_count = count + 2;
  e->callbacks.start_plan(e->callbacks.context, &plan);
}

static void PLC4C_CAN_FAST begin_frame(plc4c_can_engine *e) {
  e->phase = PHASE_STUFFED;
  e->stuff_level = 0;
  e->stuff_run = 1;
  e->position = 1;
  e->field_end = POSITION_ID_END;
  e->data_end = 0;
  e->extended = false;
  e->crc_wrong = false;
  e->disturbed = false;
  e->crc = crc_step(0, 0);
  e->shift = 0;
  for (int i = 0; i < 8; i++) {
    e->rx.data[i] = 0;
  }
}

static inline bool in_arbitration(const plc4c_can_engine *e) {
  return e->phase == PHASE_STUFFED &&
         e->position <= (e->extended || e->position <= POSITION_IDE ? POSITION_EXTENDED_RTR : POSITION_IDE);
}

/* The last bit of a field came in; e->field_end becomes the last bit of the next one. */
static void PLC4C_CAN_FAST end_of_field(plc4c_can_engine *e, unsigned position) {
  bool dlc = false;
  if (e->data_end != 0) {
    unsigned index = (position - (e->extended ? POSITION_EXTENDED_DLC_END : POSITION_DLC_END)) / 8u - 1u;
    e->rx.data[index] = (uint8_t)e->shift;
    e->field_end = (uint8_t)(position + 8u);
  } else if (position == POSITION_ID_END) {
    e->rx.id = e->shift & 0x7ffu;
    e->field_end = POSITION_RTR;
  } else if (position == POSITION_RTR) {
    e->rx.id |= (e->shift & 1u) ? PLC4C_CAN_ID_REMOTE : 0;
    e->field_end = POSITION_IDE;
  } else if (position == POSITION_IDE) {
    e->extended = (e->shift & 1u) != 0;
    e->field_end = e->extended ? POSITION_EXTENDED_ID_END : POSITION_DLC_END;
  } else if (position == POSITION_EXTENDED_ID_END) {
    e->rx.id = PLC4C_CAN_ID_EXTENDED | ((e->rx.id & 0x7ffu) << 18) | (e->shift & 0x3ffffu);
    e->field_end = POSITION_EXTENDED_RTR;
  } else if (position == POSITION_EXTENDED_RTR) {
    e->rx.id |= (e->shift & 1u) ? PLC4C_CAN_ID_REMOTE : 0;
    e->field_end = POSITION_EXTENDED_DLC_END;
  } else {
    dlc = true;
    unsigned length = e->shift & 0xfu;
    e->rx.length = (uint8_t)(length > 8 ? 8 : length);
    unsigned data_bits = (e->rx.id & PLC4C_CAN_ID_REMOTE) ? 0 : e->rx.length * 8u;
    e->data_end = (uint8_t)(position + 1u + data_bits);
    e->crc_end = (uint8_t)(e->data_end + CRC_BITS);
    e->field_end = (uint8_t)(position + 8u);
  }
  if ((dlc || e->data_end != 0) && position + 1u == e->data_end) {
    e->crc_left = e->crc;
    if (!e->transmitting && !e->listen_only) {
      plan_acknowledge(e);
    }
  }
}

/* One bit of the frame, without the stuff bits. */
EVERY_BIT void frame_bit(plc4c_can_engine *e, unsigned level) {
  unsigned position = e->position++;
  if (e->data_end == 0 || position < e->data_end) {
    e->crc = crc_step(e->crc, level);
    e->shift = (e->shift << 1) | level;
    if (position == e->field_end) {
      end_of_field(e, position);
    }
    return;
  }
  /* CRC, first bit first */
  if (level != ((e->crc_left >> (CRC_BITS - 1)) & 1u) && !e->crc_wrong) {
    e->crc_wrong = true;
    if (!e->transmitting) {
      cancel(e); /* no acknowledgement */
    }
  }
  e->crc_left = (uint16_t)(e->crc_left << 1);
  if (position + 1u == e->crc_end && e->stuff_run != STUFF_LIMIT) {
    end_crc(e);
  }
}

EVERY_BIT void stuffed_bit(plc4c_can_engine *e, unsigned level) {
  if (e->stuff_run == STUFF_LIMIT) {
    if (level == e->stuff_level) {
      bus_error(e, &e->counters.stuff_errors);
      return;
    }
    e->stuff_level = (uint8_t)level;
    e->stuff_run = 1;
    if (e->data_end != 0 && e->position == e->crc_end) {
      end_crc(e); /* that was a stuff bit after the last bit of the CRC */
    }
    return;
  }
  e->stuff_run = level == e->stuff_level ? (uint8_t)(e->stuff_run + 1) : 1;
  e->stuff_level = (uint8_t)level;
  frame_bit(e, level);
}

/* Compare the bus with the frame we are sending. True when the bit ended our transmission with an
 * error, and there is nothing left to do for it. */
static bool PLC4C_CAN_FAST check_transmission(plc4c_can_engine *e, int32_t index, unsigned own, unsigned bus) {
  if (index < 0) {
    if (!bus) {
      cancel(e); /* another node was first */
    }
    return false;
  }
  unsigned sent = driven(e->tx->pairs, (uint32_t)index);
  if (index == 0) {
    if (own) {
      cancel(e); /* the plan came too late for the hardware, or it had let go already */
      return false;
    }
    e->transmitting = true;
  }
  if (index == e->tx->ack_index) {
    if (bus) {
      bus_error(e, &e->counters.ack_errors);
      return true;
    }
    return false;
  }
  if (own != sent && in_arbitration(e)) {
    cancel(e); /* the hardware has let go; the frame on the bus is another node's */
    return false;
  }
  if (bus != sent || own != sent) {
    if (sent && in_arbitration(e)) {
      e->counters.arbitration_lost++;
      cancel(e);
      return false;
    }
    bus_error(e, &e->counters.bit_errors);
    return true;
  }
  return false;
}

static void PLC4C_CAN_FAST wait_bit(plc4c_can_engine *e, uint32_t bit, unsigned own, unsigned bus) {
  if (e->flag_wait != 0) {
    /* our error flag is still to come: the bus is not quiet, whatever it reads */
    if (e->flag_delay != 0) {
      if (--e->flag_delay == 0) {
        e->callbacks.send_error_flag(e->callbacks.context);
      }
    } else if (own) {
      e->flag_wait--;
    } else {
      e->flag_wait = 0;
    }
    return;
  }
  if (!bus) {
    if (e->delimiter && e->recessive_run == IDLE_BITS - 1) {
      begin_frame(e); /* on the last bit of the intermission, as after a frame */
    } else if (e->delimiter && e->recessive_run >= DELIMITER_BITS) {
      overload(e);
    } else if (e->delimiter && e->recessive_run > 0) {
      bus_error(e, &e->counters.form_errors);
    } else {
      e->recessive_run = 0;
    }
    return;
  }
  e->recessive_run++;
  if (e->state == PLC4C_CAN_BUS_OFF) {
    if (e->recessive_run == IDLE_BITS) {
      e->recessive_run = 0;
      if (++e->recovery_runs == RECOVERY_RUNS) {
        e->transmit_errors = 0;
        e->receive_errors = 0;
        e->suspend = false;
        e->state = PLC4C_CAN_ERROR_ACTIVE;
      }
    }
    return;
  }
  if (e->recessive_run == IDLE_BITS) {
    e->phase = PHASE_IDLE;
  } else if (e->recessive_run >= INTERMISSION_BITS && !e->tx_planned) {
    plan_transmission(e, bit + 1u + (IDLE_BITS - e->recessive_run));
  }
}

void PLC4C_CAN_FAST plc4c_can_engine_bit(plc4c_can_engine *e, unsigned own, unsigned bus) {
  uint32_t bit = e->bit++;
  if (e->tx_planned) {
    int32_t index = (int32_t)(bit - e->tx_start);
    /* nearly every bit of our own frame is just as we sent it */
    if ((own != bus || index <= 0 || index == e->tx->ack_index || driven(e->tx->pairs, (uint32_t)index) != bus) &&
        check_transmission(e, index, own, bus)) {
      return;
    }
  }
  switch (e->phase) {
    case PHASE_WAIT:
      wait_bit(e, bit, own, bus);
      break;
    case PHASE_IDLE:
      if (!bus) {
        begin_frame(e);
      } else if (!e->tx_planned) {
        plan_transmission(e, bit + 1u);
      }
      break;
    case PHASE_STUFFED:
      stuffed_bit(e, bus);
      break;
    case PHASE_CRC_DELIMITER:
      if (!bus) {
        bus_error(e, &e->counters.form_errors);
        break;
      }
      e->phase = PHASE_ACK;
      break;
    case PHASE_ACK:
      e->phase = PHASE_ACK_DELIMITER;
      break;
    case PHASE_ACK_DELIMITER:
      e->phase = PHASE_END;
      e->tail = 0;
      if (e->transmitting) {
        if (!bus) {
          bus_error(e, &e->counters.form_errors);
          break;
        }
        /* All that is left of our frame is recessive, so the plan for the next one can have it in
         * front, and no time is lost between the two. */
        e->tx_next = e->callbacks.next(e->callbacks.context, 1);
        if (e->tx_next != NULL) {
          e->suspend = e->state == PLC4C_CAN_ERROR_PASSIVE;
          e->tx_next_start = plan_frame(e, e->tx_next, bit + 1u + EOF_BITS + INTERMISSION_BITS);
        }
        break;
      }
      e->suspend = false;
      if (!bus) {
        deliver_disturbed(e);
      }
      plan_transmission(e, bit + 1u + EOF_BITS + INTERMISSION_BITS);
      break;
    case PHASE_END:
      e->tail++;
      if (!bus) {
        if (e->transmitting) {
          bus_error(e, &e->counters.form_errors);
        } else if (e->tail < EOF_BITS) {
          deliver_disturbed(e);
        } else {
          overload(e); /* the frame was complete a bit ago */
        }
        break;
      }
      if (e->tail == EOF_BITS - 1 && !e->transmitting && !e->disturbed) {
        deliver(e);
      }
      if (e->tail == EOF_BITS) {
        e->phase = PHASE_INTERMISSION;
        e->tail = 0;
        if (e->transmitting) {
          e->transmitting = false;
          e->tx = e->tx_next;
          e->tx_start = e->tx_next_start;
          e->tx_planned = e->tx != NULL;
          e->tx_next = NULL;
          e->counters.transmitted++;
          if (e->transmit_errors > 0) {
            e->transmit_errors--;
          }
          update_state(e);
          e->suspend = e->state == PLC4C_CAN_ERROR_PASSIVE;
          e->callbacks.transmitted(e->callbacks.context);
        }
      }
      break;
    case PHASE_INTERMISSION:
      e->tail++;
      if (!bus) {
        if (e->tail == INTERMISSION_BITS) {
          begin_frame(e);
        } else {
          overload(e);
        }
      } else if (e->tail == INTERMISSION_BITS) {
        e->phase = PHASE_IDLE;
      }
      break;
    default:
      break;
  }
}

bool PLC4C_CAN_FAST plc4c_can_engine_release(plc4c_can_engine *e) {
  if (e->transmitting) {
    return false;
  }
  if (e->tx_planned) {
    if ((int32_t)(e->tx_start - earliest_start(e)) <= 0) {
      return false; /* it may be on the bus already, in bits the software has not seen */
    }
    cancel(e);
  }
  e->tx = NULL;
  return true;
}
