// Compact UDX implementation (reliable, ordered streams over UDP), wire compatible
// with libudx. Uses a small fixed send/receive window suited to microcontrollers,
// Reno-style congestion control and SACK-driven fast retransmit.
#ifndef HS_UDX_H
#define HS_UDX_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "hs_loop.h"

#define HS_UDX_HEADER_SIZE 20
#define HS_UDX_MAGIC       0xff
#define HS_UDX_VERSION     1

#define HS_UDX_DATA      0x01
#define HS_UDX_END       0x02
#define HS_UDX_SACK      0x04
#define HS_UDX_MESSAGE   0x08
#define HS_UDX_DESTROY   0x10
#define HS_UDX_HEARTBEAT 0x20

#ifndef HS_UDX_MAX_PAYLOAD
#define HS_UDX_MAX_PAYLOAD 1152 // 1200 byte base MTU - IPv4/UDP - UDX header
#endif
#ifndef HS_UDX_WINDOW
#define HS_UDX_WINDOW 32 // max packets in flight / buffered out of order (power of 2)
#endif
#ifndef HS_UDX_MAX_QUEUED
#define HS_UDX_MAX_QUEUED (48 * 1024) // write buffer high water mark (bytes)
#endif

#define HS_UDX_ERR_RESET   -104
#define HS_UDX_ERR_TIMEOUT -110
#define HS_UDX_ERR_NOMEM   -12

// Hard cap on queued (unacknowledged) bytes: once the queue is over it, writes are rejected
// whole (so memory stays below the cap plus one write).
#ifndef HS_UDX_MAX_QUEUED_HARD
#define HS_UDX_MAX_QUEUED_HARD (4 * HS_UDX_MAX_QUEUED)
#endif

typedef struct hs_udx_s hs_udx_t;
typedef struct hs_udx_stream_s hs_udx_stream_t;
typedef struct hs_udx_pkt_s hs_udx_pkt_t;

typedef void (*hs_udx_data_cb)(hs_udx_stream_t *s, const uint8_t *data, size_t len);
typedef void (*hs_udx_event_cb)(hs_udx_stream_t *s);
typedef void (*hs_udx_close_cb)(hs_udx_stream_t *s, int err);
// return true to drop the packet
typedef bool (*hs_udx_firewall_cb)(hs_udx_stream_t *s, hs_udp_t *sock, const hs_addr_t *from);

struct hs_udx_s {
  hs_loop_t *loop;
  hs_udx_stream_t *streams;
};

struct hs_udx_pkt_s {
  hs_udx_pkt_t *next;
  uint32_t seq;
  uint16_t len; // total datagram length (header + payload)
  uint8_t type;
  bool sent;
  bool sacked;
  bool retransmitted;
  bool lost;
  uint8_t sends;
  uint64_t time_sent;
  uint8_t buf[]; // header + payload
};

struct hs_udx_stream_s {
  hs_udx_t *udx;
  hs_udx_stream_t *next;
  uint32_t local_id;
  uint32_t remote_id;
  hs_udp_t *socket;
  hs_addr_t remote;
  bool connected;
  bool dead;
  bool ending;          // end() called
  bool ended;           // our END was acked
  bool remote_ending;   // got END (maybe out of order)
  bool remote_ended;    // delivered EOF
  uint32_t remote_end_seq;

  // send side
  uint32_t seq;          // next seq to assign
  uint32_t remote_acked; // everything below acked
  hs_udx_pkt_t *out_head, *out_tail;
  uint32_t inflight;     // packets sent and not acked/sacked
  size_t queued_bytes;   // payload bytes not yet acked
  uint32_t cwnd, ssthresh;
  uint32_t send_rwnd;     // peer's advertised receive window (bytes beyond its ack)
  uint32_t rwnd_seq;      // seq of the packet that carried it (older packets don't update it)
  uint32_t srtt, rttvar, rto;
  int rto_count;
  uint64_t last_loss_event;
  uint64_t last_rx; // time of the last packet received on this stream (any type)
  uint64_t rack_time; // send time of the most recently sent delivered packet
  bool want_drain;

  // receive side
  uint32_t ack; // next expected seq
  bool paused;  // reading paused: in-order data is held (and acked) and the window shrinks
  struct hs_udx_held_s *held_head, *held_tail;
  size_t held_bytes;
  uint8_t *ooo[HS_UDX_WINDOW];
  uint16_t ooo_len[HS_UDX_WINDOW];
  uint8_t ooo_type[HS_UDX_WINDOW];

  hs_timer_t rto_timer;
  hs_timer_t rack_timer;
  hs_timer_t free_timer;
  hs_timer_t keepalive_timer;
  uint32_t keepalive_ms;

  // callbacks
  hs_udx_data_cb on_data;
  hs_udx_data_cb on_message;
  hs_udx_event_cb on_end;
  hs_udx_event_cb on_drain;
  hs_udx_close_cb on_close;
  hs_udx_firewall_cb on_firewall;
  void *data;

  // stats
  uint32_t packets_tx, packets_rx, retransmits;
};

// testing: drop this percentage of stream packets in both directions
extern int hs_udx_debug_drop_pct;

void hs_udx_init(hs_udx_t *udx, hs_loop_t *loop);

// Called by the socket owner for every datagram; returns true if it was a UDX packet.
bool hs_udx_on_packet(hs_udx_t *udx, hs_udp_t *sock, const hs_addr_t *from, uint8_t *buf, size_t len);

hs_udx_stream_t *hs_udx_stream_new(hs_udx_t *udx, uint32_t local_id);
// pick a random unused id and create stream
hs_udx_stream_t *hs_udx_stream_new_random(hs_udx_t *udx);
int hs_udx_stream_connect(hs_udx_stream_t *s, hs_udp_t *sock, uint32_t remote_id, const hs_addr_t *remote);
// Queues data. Returns 1 if more can be written, 0 if the caller should wait for on_drain,
// -1 on error.
// Read backpressure (like pausing a TCP socket): while paused, received data is held and
// acknowledged, and the advertised receive window shrinks by the held amount, so a
// well-behaved sender (libudx honours the window) stops. resume() delivers the held data
// and sends a window update.
void hs_udx_stream_pause(hs_udx_stream_t *s);
void hs_udx_stream_resume(hs_udx_stream_t *s);

// True if a write of len bytes would be accepted now (it is all-or-nothing).
bool hs_udx_stream_writable(const hs_udx_stream_t *s, size_t len);
// Same as hs_udx_stream_write without the hard cap check (for callers that checked
// hs_udx_stream_writable once for a group of writes).
int hs_udx_stream_write_uncapped(hs_udx_stream_t *s, const uint8_t *data, size_t len);
int hs_udx_stream_write(hs_udx_stream_t *s, const uint8_t *data, size_t len);
int hs_udx_stream_end(hs_udx_stream_t *s);
int hs_udx_stream_send_message(hs_udx_stream_t *s, const uint8_t *data, size_t len);
void hs_udx_stream_destroy(hs_udx_stream_t *s);
void hs_udx_stream_set_keepalive(hs_udx_stream_t *s, uint32_t ms);

#endif
