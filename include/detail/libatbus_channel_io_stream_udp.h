// Copyright 2026 atframework
#pragma once

#include <algorithm/crypto_dh.h>
#include <array>
#include <functional>
#include <memory>
#include <optional>
#include <vector>

#include "detail/libatbus_channel_types.h"
#include "detail/libatbus_channel_udp_stats.h"
#include "libatbus_protocol.h"

#define ATBUS_MACRO_AUDP_V1 1

ATBUS_MACRO_NAMESPACE_BEGIN
namespace channel {
struct io_stream_udp_socket;
struct io_stream_udp_connection;
using io_stream_udp_socket_ptr = std::shared_ptr<io_stream_udp_socket>;
using io_stream_udp_connection_ptr = std::shared_ptr<io_stream_udp_connection>;
using io_stream_udp_cid = std::array<unsigned char, 16>;

struct io_stream_udp_options {
  ::atfw::util::crypto::dh::shared_context::ptr_t crypto_context;
  std::vector<std::vector<unsigned char>> access_tokens;
  size_t access_token_max_number = 5;
  // Prepare local identity fields. The transport supplies mode, key exchange and signature.
  std::function<void(protocol::register_data &)> prepare_registration;
  // Called after checking the signature against the credential that authenticated this flight.
  std::function<bool(size_t credential, bool incoming, const protocol::register_data &)> authorize;
  io_stream_udp_packet_callbacks packet_callbacks;
  uint32_t max_udp = 0;  // Zero uses the 1500-byte IP MTU budget for the bound address family.
  uint32_t max_block = ATBUS_MACRO_MESSAGE_LIMIT + ATBUS_MACRO_MAX_FRAME_HEADER;
  uint32_t rx_bytes = 0;  // Zero derives credit from max_block and the local socket budget.
  uint32_t rx_mids = 64;
  uint32_t idle_s = 0, handshake_timeout_ms = 0;  // Zero uses local transport defaults.
  size_t receive_budget_bytes = 64 * 1024 * 1024;
  int socket_receive_buffer_bytes = 0, socket_send_buffer_bytes = 0;
  uint32_t supported_modes = 0xf;  // Bit N permits flags=N.
  size_t max_connections = 256;
  size_t max_pending = 32;
  size_t max_pending_per_source = 8, max_pending_per_credential = 16;
  size_t send_queue_bytes = 2 * (ATBUS_MACRO_MESSAGE_LIMIT + ATBUS_MACRO_MAX_FRAME_HEADER);
  bool combined_registration = false;
  bool send_coalesce = true;
  double redundancy = 0.125;
  // Registration and confirm use the owner's nonzero message sequences. Standalone sockets allocate their own.
  std::function<uint64_t()> allocate_message_sequence;
};

struct io_stream_udp_connect_options {
  uint32_t flags = 1;  // Reliable, ordered.
  std::optional<uint64_t> expected_bus_id;
};

enum class io_stream_udp_state { pending, ready, closed };
struct io_stream_udp_connection_info {
  io_stream_udp_state state = io_stream_udp_state::pending;
  io_stream_udp_cid local_cid{}, peer_cid{};
  channel_address_t peer_address;
  uint64_t peer_bus_id = 0;
  size_t credential_index = 0;  // Valid after peer authentication.
  uint32_t flags = 1;
  bool outgoing = false;
  bool can_probe_mtu = false;
  uint32_t path_mtu = 1200;
  int socket_receive_buffer_bytes = 0, socket_send_buffer_bytes = 0;
};

struct io_stream_udp_events {
  std::function<void(const io_stream_udp_connection_ptr &, const protocol::register_data &)> on_ready;
  std::function<void(const io_stream_udp_connection_ptr &, gsl::span<const unsigned char>)> on_receive;
  std::function<void(const io_stream_udp_connection_ptr &, ATBUS_ERROR_TYPE)> on_disconnect;
  std::function<void(const io_stream_udp_socket_ptr &)> on_close;
};

struct io_stream_udp_socket_stats {
  io_stream_udp_counter sent_initial, received_initial;
  io_stream_udp_counter sent_registration, received_registration;
};
ATBUS_MACRO_API ATBUS_ERROR_TYPE io_stream_udp_get_socket_stats(const io_stream_udp_socket_ptr &socket,
                                                                io_stream_udp_socket_stats &out);

// Call on the owning loop thread. Handles may outlive close for final-state queries.
ATBUS_MACRO_API ATBUS_ERROR_TYPE io_stream_udp_bind(io_stream_channel *channel, const channel_address_t &local,
                                                    const io_stream_udp_options &options,
                                                    const io_stream_udp_events &events, io_stream_udp_socket_ptr &out);
ATBUS_MACRO_API ATBUS_ERROR_TYPE io_stream_udp_get_local_address(const io_stream_udp_socket_ptr &socket,
                                                                 channel_address_t &out);
ATBUS_MACRO_API adapter::udp_t *io_stream_udp_get_native_handle(const io_stream_connection *view);
ATBUS_MACRO_API ATBUS_ERROR_TYPE io_stream_udp_listen(const io_stream_udp_socket_ptr &socket);
ATBUS_MACRO_API ATBUS_ERROR_TYPE io_stream_udp_connect(const io_stream_udp_socket_ptr &socket,
                                                       const channel_address_t &peer,
                                                       const io_stream_udp_connect_options &options,
                                                       io_stream_udp_connection_ptr &out);
ATBUS_MACRO_API ATBUS_ERROR_TYPE io_stream_udp_find_connection(const io_stream_udp_socket_ptr &socket,
                                                               const io_stream_udp_cid &id,
                                                               io_stream_udp_connection_ptr &out);
ATBUS_MACRO_API ATBUS_ERROR_TYPE io_stream_udp_get_connection_info(const io_stream_udp_connection_ptr &conn,
                                                                   io_stream_udp_connection_info &out);
ATBUS_MACRO_API ATBUS_ERROR_TYPE io_stream_udp_send(const io_stream_udp_connection_ptr &conn, const void *data,
                                                    size_t len);
ATBUS_MACRO_API bool io_stream_udp_has_pending_send(const io_stream_udp_connection_ptr &conn);
ATBUS_MACRO_API ATBUS_ERROR_TYPE io_stream_udp_disconnect(const io_stream_udp_connection_ptr &conn);
ATBUS_MACRO_API ATBUS_ERROR_TYPE io_stream_udp_close(const io_stream_udp_socket_ptr &socket);
}  // namespace channel
ATBUS_MACRO_NAMESPACE_END
