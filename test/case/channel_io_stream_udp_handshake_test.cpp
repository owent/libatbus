// Copyright 2026 atframework

#include "detail/audp_delivery_state.h"
#include "detail/audp_handshake.h"
#include "detail/channel_io_stream_udp_internal.h"
#include "detail/libatbus_channel_export.h"
#include "detail/message_frame.h"

#include <algorithm>
#include <cstring>
#include "atbus_message_handler.h"
#include "atbus_test_utils.h"
#include "frame/test_macros.h"

CASE_TEST(audp, transcript_keys) {
  namespace audp = atbus::channel::audp;
  atbus::channel::io_stream_udp_cid client{}, server{};
  audp::session_key secret{}, c2s{}, s2c{};
  client.fill('C');
  server.fill('S');
  secret.fill(0x42);
  const std::string attempt(16, 'A'), cookie(16, 'K');
  const uint64_t sequence = UINT64_C(0x0102030405060708);
  // Independently calculated with Node.js SHA-256 and crypto.hkdfSync for both branches.
  const char *expected[][2] = {
      {"\x81\x65\x5e\x4e\x66\x72\x2f\x1e\xe3\x4d\xf7\x65\x68\x2c\xf8\xef\xbd\x71\x9c\xd2\xdb\xe8\xb4\x45\xe0\x4b\x9f"
       "\x7a\x62\x5c\x66\xd8",
       "\xf8\x84\xde\x4a\x5a\x5c\x63\x21\x24\x3e\x0e\x53\x68\xa2\x5f\x65\x60\x7a\xe2\x04\x5e\x81\xd9\xa8\xb1\xb1\x44"
       "\xf3\xd3\x30\x20\x09"},
      {"\xe5\x41\x14\x6c\x5e\x7a\x84\x5c\xac\x0e\x53\x94\x74\xe2\x69\xf9\xfa\x7b\xa1\xfb\x00\x25\xb5\x41\xb0\xb9\x3c"
       "\x5e\xac\x95\x9f\x07",
       "\xe6\xfd\x76\x38\x1c\xb1\x7c\x62\x30\xe5\xe8\xb0\x2a\x92\x3c\xb2\xe1\xba\x2d\xdf\x5e\xae\x7b\x36\xbc\xf5\xeb"
       "\x5c\x7b\xc3\x6f\x5e"},
  };
  for (unsigned branch = 0; branch < 2; ++branch) {
    CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, audp::derive_session_keys(branch != 0, client, server, attempt, cookie,
                                                                   sequence, "request", "response", secret, c2s, s2c));
    CASE_EXPECT_EQ(0, std::memcmp(c2s.data(), expected[branch][0], c2s.size()));
    CASE_EXPECT_EQ(0, std::memcmp(s2c.data(), expected[branch][1], s2c.size()));
  }
  secret.fill(0);
  CASE_EXPECT_EQ(EN_ATBUS_ERR_CRYPTO_HANDSHAKE_MAKE_SECRET,
                 audp::derive_session_keys(false, client, server, attempt, cookie, sequence, "request", "response",
                                           secret, c2s, s2c));
}

namespace {
namespace ch = atbus::channel;
namespace audp = ch::audp;

struct handshake_peer {
  handshake_peer(uint64_t bus_id, bool is_server) : id(bus_id), server(is_server) {}
  uint64_t id;
  bool server;
  size_t hostname_size = 8, prepared = 0, authorized = 0, ready = 0;
  size_t fragments = 0, first_responses = 0;
  size_t raw_inputs = 0, packed = 0;
  uint64_t registration_sequence = 0, confirm_sequence = 0;
  bool damage_first_mac = false, enlarge_challenge = false;
  size_t cookie_requests = 0;
  bool hold_cookie = false;
  std::vector<unsigned char> cookie_request;
  bool drop_first_fragment = false, drop_first_response = false;
  std::vector<unsigned char> first_reply;
  std::vector<std::vector<unsigned char>> tokens;
  ATBUS_ERROR_TYPE disconnected = EN_ATBUS_ERR_SUCCESS;
  ch::io_stream_udp_socket_ptr socket;

  ch::io_stream_udp_options options(bool combined) {
    ch::io_stream_udp_options opts;
    opts.combined_registration = combined;
    opts.crypto_context = atfw::util::crypto::dh::shared_context::create();
    CASE_EXPECT_EQ(0, opts.crypto_context->init("ecdh:X25519"));
    opts.access_tokens = tokens;
    opts.prepare_registration = [this](atbus::protocol::register_data &reg) {
      ++prepared;
      reg.set_bus_id(id);
      reg.set_hostname(std::string(hostname_size, 'n'));
    };
    opts.authorize = [this](size_t cred, bool incoming, const atbus::protocol::register_data &reg) {
      ++authorized;
      return incoming == server && cred < tokens.size() && tokens[cred].front() == 'T' &&
             reg.bus_id() == (server ? 8 : 9);
    };
    opts.packet_callbacks.user_data = this;
    opts.packet_callbacks.pack = [](const ch::io_stream_udp_datagram &in, ch::io_stream_udp_datagram &out,
                                    ch::io_stream_udp_packet_scratch &scratch, void *opaque) {
      auto &side = *static_cast<handshake_peer *>(opaque);
      ++side.packed;
      if (side.enlarge_challenge) {
        side.enlarge_challenge = false;
        const auto length = in.bufs[0].len;
        CASE_EXPECT_LE(length, 160U);
        if (length > 160) return EN_ATBUS_ERR_BAD_DATA;
        // A 160-byte address request cannot pay for 161 wire bytes, even if the AUDP response itself fits.
        scratch.bufs[0] = in.bufs[0];
        scratch.bufs[1] = {scratch.bytes.data(), 161 - length};
        out.bufs = scratch.bufs.first(2);
      }
      return EN_ATBUS_ERR_SUCCESS;
    };
    opts.packet_callbacks.unpack = [](const ch::io_stream_udp_datagram &in, ch::io_stream_udp_datagram &out,
                                      ch::io_stream_udp_packet_scratch &scratch, void *opaque) {
      auto &side = *static_cast<handshake_peer *>(opaque);
      ++side.raw_inputs;
      const auto &buf = in.bufs[0];
      const gsl::span<const unsigned char> wire{reinterpret_cast<const unsigned char *>(buf.base), buf.len};
      if (wire.empty() || wire[0] != 'A') return EN_ATBUS_ERR_SUCCESS;
      audp::long_packet packet;
      size_t matched = 0;
      auto from = side.server ? audp::direction::client_to_server : audp::direction::server_to_client;
      if (audp::open_long_packet(from, side.tokens, wire, packet, matched) != EN_ATBUS_ERR_SUCCESS)
        return EN_ATBUS_ERR_SUCCESS;
      const auto &reg = side.server ? packet.body.node_register_req() : packet.body.node_register_rsp();
      if (side.server) side.registration_sequence = packet.head.sequence();
      if (side.damage_first_mac && packet.head.audp().packet_number() == 0 && reg.has_audp()) {
        side.damage_first_mac = false;
        std::memcpy(scratch.bytes.data(), buf.base, buf.len);
        scratch.bytes[buf.len - 1] ^= 1;
        scratch.bufs[0] = {scratch.bytes.data(), buf.len};
        out.bufs = scratch.bufs.first(1);
        return EN_ATBUS_ERR_SUCCESS;
      }
      if (side.server && packet.head.audp().packet_number() != 0 && reg.has_audp()) {
        ++side.cookie_requests;
        if (side.hold_cookie) {
          side.cookie_request.assign(wire.begin(), wire.end());
          return EN_ATBUS_ERR_BAD_DATA;
        }
      }
      if (reg.audp_handshake().has_fragment()) {
        ++side.fragments;
        if (side.drop_first_fragment && reg.audp_handshake().fragment().offset() == 0) {
          side.drop_first_fragment = false;
          return EN_ATBUS_ERR_BAD_DATA;  // The rest of this batch reaches the listener first.
        }
      }
      if (!side.server && packet.head.audp().packet_number() == 0 && reg.has_audp()) {
        ++side.first_responses;
        if (side.drop_first_response) {
          side.first_reply.assign(wire.begin(), wire.end());
          side.drop_first_response = false;
          return EN_ATBUS_ERR_BAD_DATA;
        }
        if (!side.first_reply.empty())
          CASE_EXPECT_TRUE(std::equal(wire.begin(), wire.end(), side.first_reply.begin(), side.first_reply.end()));
      }
      return EN_ATBUS_ERR_SUCCESS;
    };
    return opts;
  }
  ch::io_stream_udp_events events() {
    ch::io_stream_udp_events result;
    result.on_ready = [this](const ch::io_stream_udp_connection_ptr &conn, const atbus::protocol::register_data &reg) {
      ++ready;
      CASE_EXPECT_EQ(server ? 8U : 9U, reg.bus_id());
      if (server) {
        const auto &frame = conn->delivery->accepted_confirm;
        gsl::span<const unsigned char> head_bytes;
        atbus::protocol::message_head head;
        CASE_EXPECT_GT(
            atbus::detail::split_message_head({reinterpret_cast<const unsigned char *>(frame.data()), frame.size()},
                                              ATBUS_MACRO_MAX_FRAME_HEADER, head_bytes),
            0U);
        CASE_EXPECT_TRUE(head.ParseFromArray(head_bytes.data(), static_cast<int>(head_bytes.size())));
        confirm_sequence = head.sequence();
      }
    };
    result.on_disconnect = [this](const ch::io_stream_udp_connection_ptr &, ATBUS_ERROR_TYPE reason) {
      disconnected = reason;
    };
    return result;
  }
};

enum class scenario { reordered_fragments, cached_combined_response, unsupported_mode };
static void exercise_handshake(scenario which) {
  const bool fragmented = which == scenario::reordered_fragments;
  const bool unsupported = which == scenario::unsupported_mode;
  handshake_peer server{9, true}, client{8, false};
  server.tokens = {std::vector<unsigned char>(32, 'T')};
  client.tokens = server.tokens;
  if (fragmented) {
    client.tokens.insert(client.tokens.begin(), std::vector<unsigned char>(32, 'X'));
    client.hostname_size = 3900;
    server.hostname_size = 2900;
    server.drop_first_fragment = true;
  } else if (!unsupported) {
    server.damage_first_mac = true;
    client.drop_first_response = true;
  }
  uv_loop_t loop{};
  ch::io_stream_channel channel{};
  CASE_EXPECT_EQ(0, uv_loop_init(&loop));
  CASE_EXPECT_EQ(0, ch::io_stream_init(&channel, &loop, nullptr));
  ch::channel_address_t address;
  ch::make_address("audp://127.0.0.1:0", address);
  auto listener = server.options(!fragmented);
  auto dialer = client.options(true);
  uint64_t message_sequence = 40;
  if (!fragmented) dialer.allocate_message_sequence = [&] { return ++message_sequence; };
  if (unsupported) listener.supported_modes = 1;  // Only flags=0 is supported here.
  CASE_EXPECT_EQ(0, ch::io_stream_udp_bind(&channel, address, listener, server.events(), server.socket));
  CASE_EXPECT_EQ(0, ch::io_stream_udp_bind(&channel, address, dialer, client.events(), client.socket));
  if (server.socket && client.socket) {
    // Credential rotation consumes a second registration sequence. Confirm must then skip zero.
    if (fragmented) client.socket->last_message_sequence = UINT64_MAX - 2;
    CASE_EXPECT_EQ(0, ch::io_stream_udp_listen(server.socket));
    CASE_EXPECT_EQ(0, ch::io_stream_udp_get_local_address(server.socket, address));
    ch::io_stream_udp_connect_options request;
    request.expected_bus_id = 9;
    ch::io_stream_udp_connection_ptr conn;
    CASE_EXPECT_EQ(0, ch::io_stream_udp_connect(client.socket, address, request, conn));
    if (which == scenario::cached_combined_response) {
      UNITTEST_WAIT_UNTIL(&loop, !server.damage_first_mac, 3000, 1) {}
      CASE_EXPECT_FALSE(server.damage_first_mac);
      CASE_EXPECT_TRUE(server.socket->connections.empty());
      CASE_EXPECT_EQ(0U, server.authorized);
      CASE_EXPECT_EQ(0U, server.prepared);
      CASE_EXPECT_EQ(0U, server.packed);
      ch::io_stream_udp_socket_stats stats{};
      CASE_EXPECT_EQ(0, ch::io_stream_udp_get_socket_stats(server.socket, stats));
      CASE_EXPECT_EQ(0U, stats.received_initial.packets);
    }
    UNITTEST_WAIT_UNTIL(&loop, (server.ready && client.ready) || client.disconnected != EN_ATBUS_ERR_SUCCESS, 5000, 1) {
    }
    CASE_EXPECT_EQ(1U, server.authorized);
    CASE_EXPECT_EQ(1U, client.authorized);
    CASE_EXPECT_EQ(1U, server.prepared);
    CASE_EXPECT_EQ(unsupported ? 0U : 1U, server.ready);
    CASE_EXPECT_EQ(unsupported ? 0U : 1U, client.ready);
    CASE_EXPECT_EQ(fragmented ? UINT64_MAX : 41U, server.registration_sequence);
    if (!unsupported) CASE_EXPECT_EQ(fragmented ? 1U : 42U, server.confirm_sequence);
    if (unsupported) {
      CASE_EXPECT_EQ(EN_ATBUS_ERR_CHANNEL_NOT_SUPPORT, client.disconnected);
      CASE_EXPECT_EQ(0U, client.first_responses);
    } else if (fragmented) {
      CASE_EXPECT_GT(server.fragments, 2U);
      CASE_EXPECT_GT(client.fragments, 1U);
      CASE_EXPECT_FALSE(server.drop_first_fragment);
    } else {
      CASE_EXPECT_EQ(2U, client.first_responses);
      CASE_EXPECT_FALSE(client.drop_first_response);
    }
  }
  CASE_EXPECT_EQ(0, ch::io_stream_close(&channel));
  CASE_EXPECT_EQ(0, uv_loop_close(&loop));
}
}  // namespace

CASE_TEST(audp, reordered_registration_fragments_and_credential_rotation) {
  exercise_handshake(scenario::reordered_fragments);
}
CASE_TEST(audp, cached_combined_registration) { exercise_handshake(scenario::cached_combined_response); }
CASE_TEST(audp, authenticated_mode_error) { exercise_handshake(scenario::unsupported_mode); }

CASE_TEST(audp, handshake_sequence_rollover) {
  uint64_t previous = UINT64_MAX - 1;
  auto increment = [&previous] { return ++previous; };
  CASE_EXPECT_EQ(UINT64_MAX, atbus::detail::allocate_sequence(increment, 2));
  CASE_EXPECT_EQ(2U, atbus::detail::allocate_sequence(increment, 2));
}

CASE_TEST(audp, cookie_binds_source_and_survives_close) {
  handshake_peer server{9, true}, client{8, false};
  server.tokens = client.tokens = {std::vector<unsigned char>(32, 'T')};
  server.tokens.emplace_back(32, 'Y');
  server.hold_cookie = true;
  server.enlarge_challenge = true;
  uv_loop_t loop{};
  ch::io_stream_channel channel{};
  CASE_EXPECT_EQ(0, uv_loop_init(&loop));
  CASE_EXPECT_EQ(0, ch::io_stream_init(&channel, &loop, nullptr));
  ch::channel_address_t address;
  ch::make_address("audp://127.0.0.1:0", address);
  CASE_EXPECT_EQ(0, ch::io_stream_udp_bind(&channel, address, server.options(false), server.events(), server.socket));
  CASE_EXPECT_EQ(0, ch::io_stream_udp_bind(&channel, address, client.options(false), client.events(), client.socket));
  uv_udp_t other{};
  CASE_EXPECT_EQ(0, uv_udp_init(&loop, &other));
  if (server.socket && client.socket) {
    CASE_EXPECT_EQ(0, ch::io_stream_udp_listen(server.socket));
    CASE_EXPECT_EQ(0, ch::io_stream_udp_get_local_address(server.socket, address));
    ch::io_stream_udp_connection_ptr dial;
    CASE_EXPECT_EQ(0, ch::io_stream_udp_connect(client.socket, address, {}, dial));
    UNITTEST_WAIT_UNTIL(&loop, !server.enlarge_challenge, 3000, 1) {}
    CASE_EXPECT_FALSE(server.enlarge_challenge);
    UNITTEST_WAIT_UNTIL(&loop, !server.cookie_request.empty(), 3000, 1) {}
    CASE_EXPECT_EQ(1U, client.raw_inputs);  // Only the normal response to the second request reached the UDP socket.
    CASE_EXPECT_EQ(2U, server.packed);
    ch::io_stream_udp_socket_stats stats{};
    CASE_EXPECT_EQ(0, ch::io_stream_udp_get_socket_stats(server.socket, stats));
    CASE_EXPECT_EQ(2U, stats.received_initial.packets);
    CASE_EXPECT_EQ(320U, stats.received_initial.bytes);
    CASE_EXPECT_EQ(1U, stats.sent_initial.packets);
    CASE_EXPECT_LE(stats.sent_initial.bytes, 160U);
    CASE_EXPECT_TRUE(!server.cookie_request.empty());
    CASE_EXPECT_EQ(0U, server.authorized);
    CASE_EXPECT_EQ(0U, server.prepared);
    CASE_EXPECT_TRUE(server.socket->connections.empty());
    if (dial && !server.cookie_request.empty()) {
      CASE_EXPECT_EQ(0, ch::io_stream_udp_disconnect(dial));
      server.hold_cookie = false;
      sockaddr_in dest{};
      CASE_EXPECT_EQ(0, uv_ip4_addr("127.0.0.1", address.port, &dest));
      auto replay = [&](uv_udp_t *sender) {
        uv_buf_t buf = uv_buf_init(reinterpret_cast<char *>(server.cookie_request.data()),
                                   static_cast<unsigned int>(server.cookie_request.size()));
        const auto previous = server.cookie_requests;
        CASE_EXPECT_EQ(static_cast<int>(buf.len),
                       uv_udp_try_send(sender, &buf, 1, reinterpret_cast<const sockaddr *>(&dest)));
        UNITTEST_WAIT_UNTIL(&loop, server.cookie_requests > previous, 3000, 1) {}
        CASE_EXPECT_EQ(previous + 1, server.cookie_requests);
      };
      replay(&other);
      CASE_EXPECT_TRUE(server.socket->connections.empty());
      CASE_EXPECT_EQ(0U, server.prepared);

      // The original source can consume this cookie once. Closing the half-open connection leaves its used record.
      replay(&client.socket->udp);
      CASE_EXPECT_EQ(1U, server.socket->connections.size());
      CASE_EXPECT_EQ(1U, server.prepared);
      if (!server.socket->connections.empty()) {
        auto accepted = server.socket->connections.begin()->second;
        CASE_EXPECT_EQ(0, ch::io_stream_udp_disconnect(accepted));
      }
      replay(&client.socket->udp);
      CASE_EXPECT_TRUE(server.socket->connections.empty());
      CASE_EXPECT_EQ(1U, server.authorized);

      // The token authenticates the outer packet, while each requested bus ID still needs authorization.
      client.id = 17;
      server.disconnected = EN_ATBUS_ERR_SUCCESS;
      CASE_EXPECT_EQ(0, ch::io_stream_udp_connect(client.socket, address, {}, dial));
      UNITTEST_WAIT_UNTIL(&loop, server.disconnected != EN_ATBUS_ERR_SUCCESS, 3000, 1) {}
      CASE_EXPECT_EQ(EN_ATBUS_ERR_ACCESS_DENY, server.disconnected);
      CASE_EXPECT_EQ(2U, server.authorized);
      CASE_EXPECT_EQ(1U, server.prepared);
      CASE_EXPECT_TRUE(server.socket->connections.empty());
      CASE_EXPECT_EQ(0U, server.ready);

      // An inner signature from a second configured credential cannot authorize the outer credential.
      CASE_EXPECT_EQ(0, ch::io_stream_udp_disconnect(dial));
      client.id = 8;
      server.cookie_request.clear();
      server.hold_cookie = true;
      CASE_EXPECT_EQ(0, ch::io_stream_udp_connect(client.socket, address, {}, dial));
      UNITTEST_WAIT_UNTIL(&loop, !server.cookie_request.empty(), 3000, 1) {}
      CASE_EXPECT_TRUE(!server.cookie_request.empty());
      if (!server.cookie_request.empty()) {
        CASE_EXPECT_EQ(0, ch::io_stream_udp_disconnect(dial));
        audp::long_packet reg;
        size_t key = 0;
        auto result =
            audp::open_long_packet(audp::direction::client_to_server, server.tokens, server.cookie_request, reg, key);
        CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, result);
        if (result == EN_ATBUS_ERR_SUCCESS) {
          reg.head.mutable_audp()->set_packet_number(4096);
          auto *registration = reg.body.mutable_node_register_req();
          auto &access = *registration->mutable_access_key();
          const auto signed_text = atbus::message_handler::make_access_data_plaintext(registration->bus_id(), access,
                                                                                      registration->crypto_handshake());
          access.clear_signature();
          access.add_signature(
              atbus::message_handler::calculate_access_data_signature(access, server.tokens[1], signed_text));
          CASE_EXPECT_EQ(0, audp::seal_long_packet(audp::direction::client_to_server, server.tokens[key], reg,
                                                   server.cookie_request));
          server.hold_cookie = false;
          server.disconnected = EN_ATBUS_ERR_SUCCESS;
          replay(&client.socket->udp);
          CASE_EXPECT_EQ(EN_ATBUS_ERR_ACCESS_DENY, server.disconnected);
          CASE_EXPECT_EQ(2U, server.authorized);
          CASE_EXPECT_EQ(1U, server.prepared);
          CASE_EXPECT_TRUE(server.socket->connections.empty());
        }
      }
    }
  }
  uv_close(reinterpret_cast<uv_handle_t *>(&other), nullptr);
  CASE_EXPECT_EQ(0, ch::io_stream_close(&channel));
  // The extra raw UDP handle belongs to this test loop.
  uv_run(&loop, UV_RUN_NOWAIT);
  CASE_EXPECT_EQ(0, uv_loop_close(&loop));
}
