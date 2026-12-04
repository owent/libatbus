// Copyright 2026 atframework
#pragma once

#include "detail/libatbus_channel_io_stream_udp.h"

ATBUS_MACRO_NAMESPACE_BEGIN
namespace channel {
namespace audp {
struct handshake_state;
struct listener_state;
struct long_packet;
enum class direction : uint8_t;

using session_key = std::array<unsigned char, 32>;
// The authenticated registration bodies can contain noncanonical protobuf field order.
ATBUS_MACRO_API ATBUS_ERROR_TYPE derive_session_keys(bool combined, const io_stream_udp_cid &client,
                                                     const io_stream_udp_cid &server, const std::string &attempt,
                                                     const std::string &cookie, uint64_t sequence,
                                                     const std::string &request, const std::string &response,
                                                     gsl::span<const unsigned char> secret, session_key &c2s,
                                                     session_key &s2c);

ATBUS_ERROR_TYPE begin_handshake(const io_stream_udp_connection_ptr &conn);
void receive_long(const io_stream_udp_socket_ptr &socket, const io_stream_udp_connection_ptr &existing,
                  const sockaddr_storage &peer, gsl::span<const unsigned char> datagram, size_t received_bytes);
void tick_handshake(const io_stream_udp_connection_ptr &conn, uint64_t now);
bool reserved_cid(const io_stream_udp_socket_ptr &socket, const io_stream_udp_cid &cid);

// Keep registration transcript bytes identical when a retry consumes a fresh PN.
ATBUS_ERROR_TYPE seal_long_packet_bytes(direction from, gsl::span<const unsigned char> token, long_packet &packet,
                                        const std::string &body, std::vector<unsigned char> &datagram);
}  // namespace audp
}  // namespace channel
ATBUS_MACRO_NAMESPACE_END
