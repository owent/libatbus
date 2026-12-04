// Copyright 2026 atframework
#pragma once

#include "detail/libatbus_channel_io_stream_udp.h"

ATBUS_MACRO_NAMESPACE_BEGIN
namespace channel {
namespace audp {
// Connections on the same socket and path share a congestion window and a pacer.
struct delivery_path {
  uint64_t id = 0, generation = 1, generation_started = 0;
  uint32_t mtu = 1200, probe_ceiling = 1200;
  uint64_t inflight = 0, cwnd = 12000, ssthresh = UINT64_MAX;
  uint64_t recovery_until = 0, probe_after = 0;
  bool rtt_sampled = false, exhausted = false;
  double srtt = 333, latest_rtt = 333, rttvar = 166.5, min_rtt = 0, pace_ms = 0;
};
struct delivery_state;

bool valid_redundancy(double ratio);
ATBUS_ERROR_TYPE install_delivery(const io_stream_udp_connection_ptr &conn, gsl::span<const unsigned char> c2s,
                                  gsl::span<const unsigned char> s2c, uint64_t sequence,
                                  const protocol::register_data &peer, bool address_validated);
void enable_probes(const io_stream_udp_connection_ptr &conn);
ATBUS_ERROR_TYPE enqueue(const io_stream_udp_connection_ptr &conn, gsl::span<const unsigned char> bytes);
void receive_short(const io_stream_udp_connection_ptr &conn, gsl::span<const unsigned char> wire);
void tick_delivery(const io_stream_udp_connection_ptr &conn, uint64_t now);
void delivery_send_complete(const io_stream_udp_connection_ptr &conn, uint32_t pn, ATBUS_ERROR_TYPE status,
                            uint64_t now);
bool has_pending_delivery(const io_stream_udp_connection_ptr &conn);
void close_delivery(const io_stream_udp_connection_ptr &conn, uint64_t now);
}  // namespace audp
}  // namespace channel
ATBUS_MACRO_NAMESPACE_END
