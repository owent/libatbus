// Copyright 2026 atframework
#pragma once

#include <cstdint>
#include <functional>
#include <limits>
#include <map>
#include <string>
#include <vector>

#include "detail/libatbus_channel_io_stream_udp.h"
#include "detail/libatbus_error.h"
#include "libatbus_protocol.h"

ATBUS_MACRO_NAMESPACE_BEGIN
namespace channel {
namespace audp {
struct listener_state;
struct handshake_state;
struct delivery_state;
struct delivery_path;
constexpr uint64_t no_deadline = (std::numeric_limits<uint64_t>::max)();

enum class direction : uint8_t { client_to_server = 0, server_to_client = 1 };

struct long_packet {
  protocol::message_head head;
  protocol::message_body body;
  std::string body_bytes;  // Exact unpadded bytes for the registration transcript.
};

// The handshake owns PN allocation. Retransmit a first flight from its cached datagram.
ATBUS_MACRO_API ATBUS_ERROR_TYPE seal_long_packet(direction from, gsl::span<const unsigned char> token,
                                                  long_packet &packet, std::vector<unsigned char> &datagram);

// The caller supplies authorized, deduplicated candidates within its configured MAC budget
// and checks the authenticated packet against the expected path, identity and handshake state.
ATBUS_MACRO_API ATBUS_ERROR_TYPE open_long_packet(direction from, gsl::span<const std::vector<unsigned char>> tokens,
                                                  gsl::span<const unsigned char> datagram, long_packet &packet,
                                                  size_t &matched_token);

}  // namespace audp

using io_stream_udp_deadlines = std::multimap<uint64_t, io_stream_udp_connection_ptr>;
struct io_stream_udp_connection {
  std::weak_ptr<io_stream_udp_socket> socket;
  io_stream_udp_connection_info info;
  io_stream_udp_connect_options options;
  sockaddr_storage peer{};
  std::shared_ptr<audp::handshake_state> handshake;
  std::shared_ptr<audp::delivery_state> delivery;
  std::shared_ptr<audp::delivery_path> path;
  uint64_t handshake_deadline = audp::no_deadline, delivery_deadline = audp::no_deadline;
  std::optional<io_stream_udp_deadlines::iterator> scheduled;
  size_t pending_sends = 0;
  ATBUS_ERROR_TYPE close_reason = EN_ATBUS_ERR_SUCCESS;
  bool notify_close = false, finalized = false;
  uint64_t finalized_ms = 0, final_path_generation = 0;
  size_t public_credential = 0;
};

struct io_stream_udp_socket {
  uint64_t last_message_sequence = 0;
  uint64_t next_message_sequence();
  io_stream_udp_socket_stats stats;
  io_stream_udp_options options;
  io_stream_udp_events events;
  io_stream_connection view;
  channel_address_t local_address;
  std::shared_ptr<audp::listener_state> listener;
  std::map<io_stream_udp_cid, io_stream_udp_connection_ptr> connections;
  std::map<std::string, std::weak_ptr<audp::delivery_path>> paths;
  io_stream_udp_deadlines deadlines;
  uv_udp_t udp{};
  int family = AF_UNSPEC;
  uv_timer_t timer{};
  unsigned int handles = 0;
  bool listening = false, closing = false, published = false, can_probe_mtu = false;
  uint64_t armed_at = audp::no_deadline;
  uint64_t ingress_start = 0;
  size_t ingress_bytes = 0, ingress_macs = 0, session_macs = 0, pending_bytes = 0;
  std::vector<char> receive_buffer;
  std::vector<char> callback_scratch;
  std::vector<size_t> credential_indices;
  // The in-tree benchmark samples actual UDP submission and timer dispatch boundaries.
  struct observation {
    std::function<void(gsl::span<const unsigned char>, uint64_t)> first_submit;
    std::function<void(uint64_t)> timer_lateness;
  };
  const observation *observer = nullptr;
};

namespace audp {
uint64_t now_ms(const io_stream_udp_socket_ptr &socket);
bool same_peer(const sockaddr_storage &left, const sockaddr_storage &right);
ATBUS_ERROR_TYPE make_incoming(const io_stream_udp_socket_ptr &socket, const io_stream_udp_cid &local,
                               const sockaddr_storage &peer, io_stream_udp_connection_ptr &out);
ATBUS_ERROR_TYPE send_datagram(const io_stream_udp_socket_ptr &socket, const sockaddr_storage &peer,
                               gsl::span<const unsigned char> wire, size_t max_wire_size = 65535,
                               const io_stream_udp_connection_ptr &owner = {}, std::optional<uint32_t> pn = {},
                               bool registration = false, bool *queued = nullptr);
void schedule_handshake(const io_stream_udp_connection_ptr &conn, uint64_t when);
void schedule_delivery(const io_stream_udp_connection_ptr &conn, uint64_t when);
void finish(io_stream_udp_connection_ptr conn, ATBUS_ERROR_TYPE reason);
}  // namespace audp
}  // namespace channel
ATBUS_MACRO_NAMESPACE_END
