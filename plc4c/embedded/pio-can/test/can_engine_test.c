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
 * Several engines on one simulated bus, each with a model of the bit hardware below it: plans are
 * carried out bit by bit and dropped at the first difference, and the software sees the bits after
 * the fact, now and then several at a time. Checks the frames of an independent encoding, arbitration, noise, and errors.
 */

#include "plc4c/can_engine.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NODES 4
#define FRAMES 400
#define BACKLOG 3

#define CHECK(condition)                                               \
  do {                                                                 \
    if (!(condition)) {                                                \
      fprintf(stderr, "%s:%d: failed: %s\n", __FILE__, __LINE__, #condition); \
      exit(1);                                                         \
    }                                                                  \
  } while (0)

typedef struct {
  plc4c_can_engine engine;
  /* bit hardware */
  plc4c_can_plan plan;
  bool planned;
  unsigned drive;
  uint8_t fifo[BACKLOG][2];
  int fifo_count;
  int delay;
  /* queue */
  plc4c_can_encoded_frame queue[FRAMES];
  int queued, sent;
  plc4c_can_frame got[NODES * FRAMES];
  int got_count;
} node;

static node nodes[NODES];
static uint32_t now;
static bool slow; /* let the software fall behind by up to BACKLOG bits */

static const plc4c_can_encoded_frame *next(void *context, unsigned skip) {
  node *n = context;
  return n->sent + (int)skip < n->queued ? &n->queue[n->sent + (int)skip] : NULL;
}
static void transmitted(void *context) { ((node *)context)->sent++; }
static void received(void *context, const plc4c_can_frame *frame) {
  node *n = context;
  CHECK(n->got_count < NODES * FRAMES);
  n->got[n->got_count++] = *frame;
}
static void start_plan(void *context, const plc4c_can_plan *plan) {
  node *n = context;
  n->plan = *plan;
  n->planned = true;
  n->drive = 1;
  /* The hardware needs the plan before the bit it starts with. */
  CHECK((int32_t)(plan->start - now) > 0);
}
static void cancel_plan(void *context) {
  ((node *)context)->planned = false;
  ((node *)context)->drive = 1;
}

static void send_error_flag(void *context) {
  node *n = context;
  memset(&n->plan, 0, sizeof(n->plan));
  n->plan.start = now + 1;
  n->plan.bit_count = PLC4C_CAN_ERROR_FLAG_BITS;
  n->planned = true;
}

static void setup(int count) {
  memset(nodes, 0, sizeof(nodes));
  now = 0;
  slow = false;
  for (int i = 0; i < NODES; i++) {
    nodes[i].drive = 1;
  }
  for (int i = 0; i < count; i++) {
    plc4c_can_callbacks callbacks = {&nodes[i], next, transmitted, received, start_plan, cancel_plan, send_error_flag};
    plc4c_can_engine_init(&nodes[i].engine, &callbacks, false);
  }
}

/* noise(node) inverts what one node reads; stuck forces the bus. Returns the bus level. */
static unsigned step(int count, int noisy, int stuck) {
  unsigned bus = 1;
  for (int i = 0; i < count; i++) {
    node *n = &nodes[i];
    if (n->planned) {
      uint32_t index = now - n->plan.start;
      if ((int32_t)index >= 0) {
        n->drive = index < n->plan.bit_count ? (n->plan.pairs[index >> 4] >> (2 * (index & 15))) & 1 : 1;
      }
    }
    bus &= n->drive;
  }
  if (stuck >= 0) {
    bus = (unsigned)stuck;
  }
  for (int i = 0; i < count; i++) {
    node *n = &nodes[i];
    unsigned level = i == noisy ? !bus : bus;
    n->fifo[n->fifo_count][0] = (uint8_t)n->drive;
    n->fifo[n->fifo_count][1] = (uint8_t)level;
    n->fifo_count++;
    if (n->planned) {
      uint32_t index = now - n->plan.start;
      if ((int32_t)index >= 0 && (index >= n->plan.bit_count || ((n->plan.pairs[index >> 4] >> (2 * (index & 15) + 1)) & 1) != level)) {
        n->planned = false;
        n->drive = 1;
      }
    }
  }
  for (int i = 0; i < count; i++) {
    node *n = &nodes[i];
    if (n->fifo_count == BACKLOG || !slow || rand() % 4 != 0) {
      n->engine.horizon = n->engine.bit + (uint32_t)n->fifo_count - 1;
      for (int j = 0; j < n->fifo_count; j++) {
        plc4c_can_engine_bit(&n->engine, n->fifo[j][0], n->fifo[j][1]);
      }
      n->fifo_count = 0;
    }
  }
  now++;
  return bus;
}

static plc4c_can_frame random_frame(int sender, int number) {
  plc4c_can_frame f;
  memset(&f, 0, sizeof(f));
  /* No two nodes may send the same identifier; the low bits tell who it is. */
  switch (rand() % 4) {
    case 0: f.id = PLC4C_CAN_ID_EXTENDED | (((uint32_t)rand() & 0x7ffffffu) << 2) | (uint32_t)sender; break;
    case 1: f.id = PLC4C_CAN_ID_EXTENDED | (uint32_t)sender; break;
    case 2: f.id = 0x7fcu | (uint32_t)sender; break;
    default: f.id = (((uint32_t)rand() & 0x1ffu) << 2) | (uint32_t)sender; break;
  }
  f.length = (uint8_t)(rand() % 9);
  if (rand() % 8 == 0) {
    f.id |= PLC4C_CAN_ID_REMOTE;
  } else {
    int pattern = rand() % 3;
    for (int i = 0; i < f.length; i++) {
      f.data[i] = pattern == 0 ? (uint8_t)rand() : pattern == 1 ? 0x00 : 0xff;
    }
    if (f.length >= 2) {
      f.data[0] = (uint8_t)number;
      f.data[1] = (uint8_t)(number >> 8);
    }
  }
  return f;
}

static bool same(const plc4c_can_frame *a, const plc4c_can_frame *b) {
  return a->id == b->id && a->length == b->length && memcmp(a->data, b->data, 8) == 0;
}

/* Every node gets every other node's frames, in order. Noise may double a frame (CAN allows it),
 * never alter or reorder one. With so much noise that a node becomes error passive it can also
 * lose one, as it then has no way to tell the others that it did not understand. */
static void check_delivery(int count, bool doubles, bool losses) {
  for (int receiver = 0; receiver < count; receiver++) {
    int position[NODES] = {0};
    for (int i = 0; i < nodes[receiver].got_count; i++) {
      plc4c_can_frame *f = &nodes[receiver].got[i];
      int sender = (int)(f->id & 3);
      CHECK(sender != receiver && sender < count);
      node *s = &nodes[sender];
      if (position[sender] > 0 && same(f, &s->queue[position[sender] - 1].frame) &&
          !(position[sender] < s->sent && same(f, &s->queue[position[sender]].frame))) {
        CHECK(doubles);
        continue;
      }
      while (losses && position[sender] < s->sent && !same(f, &s->queue[position[sender]].frame)) {
        position[sender]++;
      }
      CHECK(position[sender] < s->sent && same(f, &s->queue[position[sender]].frame));
      position[sender]++;
    }
    for (int sender = 0; sender < count; sender++) {
      CHECK(sender == receiver || losses || position[sender] == nodes[sender].queued);
    }
  }
}

static void test_known_frame(void) {
  /* Standard identifier 0x555, no data: worked out by hand up to the CRC, which is checked by a
   * bitwise division here, not by the engine's own code. */
  plc4c_can_frame f = {0x555, 1, {0x0f}};
  plc4c_can_encoded_frame e;
  CHECK(plc4c_can_frame_encode(&f, &e));
  const char *head = "0" "10101010101" "0" "0" "0" "0001" "00001111";
  uint32_t remainder = 0;
  char message[128];
  snprintf(message, sizeof(message), "%s000000000000000", head);
  for (const char *c = message; *c; c++) {
    remainder = (remainder << 1) | (uint32_t)(*c - '0');
    if (remainder & 0x8000u) {
      remainder ^= 0xc599u;
    }
  }
  char stuffed[160];
  int n = 0, run = 0;
  char last = 'x', plain[128];
  snprintf(plain, sizeof(plain), "%s", head);
  size_t length = strlen(plain);
  for (int i = 14; i >= 0; i--) {
    plain[length++] = (char)('0' + ((remainder >> i) & 1u));
  }
  for (size_t i = 0; i < length; i++) {
    run = plain[i] == last ? run + 1 : 1;
    last = plain[i];
    stuffed[n++] = last;
    if (run == 5) {
      last = last == '0' ? '1' : '0';
      stuffed[n++] = last;
      run = 1;
    }
  }
  CHECK(e.bit_count == n + 10 && e.ack_index == n + 1);
  for (int i = 0; i < n; i++) {
    CHECK(((e.pairs[i >> 4] >> (2 * (i & 15))) & 3u) == (stuffed[i] == '1' ? 3u : 0u));
  }
  f.length = 9;
  CHECK(!plc4c_can_frame_encode(&f, &e));
  f.length = 0;
  f.id = 0x800;
  CHECK(!plc4c_can_frame_encode(&f, &e));
}

static void queue_random(int count, int frames) {
  for (int i = 0; i < count; i++) {
    for (int j = 0; j < frames; j++) {
      plc4c_can_frame f = random_frame(i, j);
      CHECK(plc4c_can_frame_encode(&f, &nodes[i].queue[j]));
    }
    nodes[i].queued = frames;
  }
}

static bool all_sent(int count) {
  for (int i = 0; i < count; i++) {
    if (nodes[i].sent < nodes[i].queued) {
      return false;
    }
  }
  return true;
}

static void test_traffic(int count, int noise, bool lag) {
  setup(count);
  slow = lag;
  queue_random(count, FRAMES);
  uint32_t limit = 1000000;
  uint32_t errors = 0;
  while (!all_sent(count) && now < limit) {
    int noisy = noise && rand() % noise == 0 ? rand() % count : -1;
    step(count, noisy, -1);
  }
  CHECK(all_sent(count));
  for (int i = 0; i < 40; i++) {
    step(count, -1, -1);
  }
  check_delivery(count, noise != 0, noise != 0 && noise < 1000);
  for (int i = 0; i < count; i++) {
    plc4c_can_counters *c = &nodes[i].engine.counters;
    errors += c->bit_errors + c->stuff_errors + c->form_errors + c->crc_errors + c->ack_errors;
  }
  CHECK(noise ? errors > 0 : errors == 0);
  if (!noise) {
    /* Nothing wasted: every frame with 3 bits after it, back to back. */
    uint32_t bits = 0;
    for (int i = 0; i < count; i++) {
      for (int j = 0; j < FRAMES; j++) {
        bits += nodes[i].queue[j].bit_count + 3u;
      }
    }
    CHECK(now - bits < (lag ? 10u * FRAMES * (uint32_t)count : 100u));
  }
  printf("traffic: %d nodes, noise 1/%d%s: %u bits, %u errors\n", count, noise, lag ? ", slow" : "", now, errors);
}

static void test_priority(void) {
  /* The lowest identifier goes first among frames waiting for the same bus idle. */
  setup(3);
  for (int i = 0; i < 40; i++) {
    step(3, -1, -1);
  }
  const uint32_t ids[3] = {0x300, 0x101, 0x202};
  for (int i = 0; i < 3; i++) {
    plc4c_can_frame f = {ids[i], 0, {0}};
    plc4c_can_frame_encode(&f, &nodes[i].queue[0]);
    nodes[i].queued = 1;
  }
  for (int i = 0; i < 400; i++) {
    step(3, -1, -1);
  }
  CHECK(nodes[0].got_count == 2 && nodes[0].got[0].id == 0x101 && nodes[0].got[1].id == 0x202);
  CHECK(nodes[0].engine.counters.arbitration_lost == 2);
}

static void test_alone(void) {
  /* No other node: no acknowledgement. Error passive, never bus off, and it still gets through
   * once somebody listens. */
  setup(1);
  queue_random(1, 1);
  for (int i = 0; i < 20000; i++) {
    step(1, -1, -1);
  }
  CHECK(nodes[0].sent == 0 && nodes[0].engine.state == PLC4C_CAN_ERROR_PASSIVE);
  CHECK(nodes[0].engine.transmit_errors == 128 && nodes[0].engine.counters.ack_errors > 100);
  plc4c_can_callbacks callbacks = {&nodes[1], next, transmitted, received, start_plan, cancel_plan, send_error_flag};
  plc4c_can_engine_init(&nodes[1].engine, &callbacks, false);
  nodes[1].engine.bit = now;
  for (int i = 0; i < 600; i++) {
    step(2, -1, -1);
  }
  CHECK(nodes[0].sent == 1 && nodes[1].got_count >= 1);
  CHECK(nodes[0].engine.state == PLC4C_CAN_ERROR_ACTIVE);
}

static void test_bus_off(void) {
  /* TXD without effect, as with a broken wire: bus off, silence, recovery after 128 x 11 bits. */
  setup(1);
  queue_random(1, 1);
  while (nodes[0].engine.state != PLC4C_CAN_BUS_OFF) {
    step(1, -1, 1);
    CHECK(now < 20000);
  }
  uint32_t start = now;
  while (nodes[0].engine.state == PLC4C_CAN_BUS_OFF) {
    step(1, -1, 1);
    CHECK(now < start + 2000);
    CHECK(nodes[0].drive == 1 || now < start + 8);
  }
  CHECK(now - start >= 128 * 11 - 8);
}

static void test_listen_only(void) {
  setup(3);
  nodes[2].engine.listen_only = true;
  queue_random(2, 20);
  plc4c_can_frame f = random_frame(2, 0);
  plc4c_can_frame_encode(&f, &nodes[2].queue[0]);
  nodes[2].queued = 1;
  while (nodes[0].sent < 20 || nodes[1].sent < 20) {
    step(3, now % 500 == 0 ? 2 : -1, -1);
    CHECK(nodes[2].drive == 1 && now < 100000);
  }
  CHECK(nodes[2].sent == 0 && nodes[2].got_count >= 30);
}

static void test_release(void) {
  /* The queue is emptied at every moment of a frame; the bus must not see half a frame. */
  for (int moment = 0; moment < 200; moment++) {
    setup(2);
    queue_random(1, 1);
    for (int i = 0; i < moment; i++) {
      step(2, -1, -1);
    }
    while (nodes[0].sent == 0 && !plc4c_can_engine_release(&nodes[0].engine)) {
      step(2, -1, -1);
      CHECK(now < 400);
    }
    bool sent = nodes[0].sent == 1;
    nodes[0].queued = 0;
    for (int i = 0; i < 200; i++) {
      step(2, -1, -1);
    }
    CHECK(nodes[1].got_count == (sent ? 1 : 0));
    plc4c_can_counters *c = &nodes[1].engine.counters;
    CHECK(c->stuff_errors + c->form_errors + c->crc_errors + c->bit_errors == 0);
  }
}

int main(void) {
  test_known_frame();
  test_priority();
  test_alone();
  test_bus_off();
  test_listen_only();
  test_release();
  for (unsigned seed = 1; seed <= 20; seed++) {
    srand(seed);
    test_traffic(2, 0, false);
    test_traffic(NODES, 0, false);
    test_traffic(2, 0, true);
    test_traffic(NODES, 0, true);
    test_traffic(NODES, 2000, false);
    test_traffic(NODES, 300, false);
  }
  puts("ok");
  return 0;
}
