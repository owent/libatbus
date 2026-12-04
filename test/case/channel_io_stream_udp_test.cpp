// Copyright 2026 atframework

#include "detail/audp_delivery_state.h"
#include "detail/channel_io_stream_udp_internal.h"

#include <algorithm>
#include <cstring>
#include "frame/test_macros.h"

namespace {
namespace audp = atbus::channel::audp;
using direction = audp::direction;

template <size_t N>
gsl::span<const unsigned char> bytes(const char (&data)[N]) {
  return {reinterpret_cast<const unsigned char *>(data), N - 1};
}

static audp::long_packet address_request() {
  audp::long_packet packet;
  packet.head.set_version(5);
  packet.head.set_sequence(7);
  auto *route = packet.head.mutable_audp();
  route->set_source_cid(std::string(16, 'C'));
  route->set_destination_cid(std::string(16, '\0'));
  route->set_attempt_nonce(std::string(16, 'A'));
  route->set_packet_number(0);
  packet.body.mutable_node_register_req()->mutable_audp_handshake()->set_unix_seconds(1700000000);
  return packet;
}

// Node.js crypto.hkdfSync, AES-256-GCM and HMAC-SHA256 with a 32-byte 'T' key.
// The response encodes the routing field before the version, so reserializing AAD fails.
static constexpr char kAddressRequest[] =
    "\x41\x54\x42\x55\x53\x55\x44\x50\x01\x43\x08\x05\x20\x07\x48\x0b\x52\x3b\x0a\x10"
    "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x12\x10\x43\x43"
    "\x43\x43\x43\x43\x43\x43\x43\x43\x43\x43\x43\x43\x43\x43\x1a\x10\x41\x41\x41\x41"
    "\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x25\x00\x00\x00\x00\x5d\xa5\xc4"
    "\x76\xf3\xd8\x02\x6d\xc5\x40\xe2\x89\xdc\x83\xc5\x0d\x05\x0d\x3e\x45\xac\xbc\x4a"
    "\x3e\xf6\xa8\xeb\x0d\xbf\xda\x2b\x1d\xf6\x5c\xa0\xf9\x93\x89\xbd\x01\xa4\xac\xb9"
    "\xfc\xbe\x44\x4a\x48\x93\x9b\x67\x18\xe7\x40\x67\x3f\xce\x01\x4e\x66\xf3\x71\x6d"
    "\x58\x53\xcb\x63\x8d\x84\x18\x0e\x1c\xf1\x45\x22\x83\x24\x86\xec\x43\xc2\x15\xad";
static constexpr char kCookieResponse[] =
    "\x41\x54\x42\x55\x53\x55\x44\x50\x01\x43\x52\x3b\x0a\x10\x43\x43\x43\x43\x43\x43"
    "\x43\x43\x43\x43\x43\x43\x43\x43\x43\x43\x12\x10\x53\x53\x53\x53\x53\x53\x53\x53"
    "\x53\x53\x53\x53\x53\x53\x53\x53\x1a\x10\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41"
    "\x41\x41\x41\x41\x41\x41\x25\x00\x00\x00\x00\x08\x05\x20\x07\x48\x17\x78\xcf\xe3"
    "\x9a\xe8\x10\x8e\x9e\xda\x62\x78\x09\x55\xca\x99\xc1\xbb\xe1\x7b\x3e\xaf\x7b\xd6"
    "\x2c\x17\xd1\x74\x86\x67\xe8\x2a\xd7\xd6\xab\x0d\x7c\x6d\xd2\xb7\x15\x36\xcb\x94"
    "\xf5\xb6\x07\x8a\x89\xb0\xcf\x9b\x23\xb0\xf3\x88";
}  // namespace

CASE_TEST(audp, address_request_and_cookie_response) {
  const std::vector<std::vector<unsigned char>> tokens = {std::vector<unsigned char>(32, 'X'),
                                                          std::vector<unsigned char>(32, 'T')};
  auto request = address_request();
  std::vector<unsigned char> wire;
  CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, audp::seal_long_packet(direction::client_to_server, tokens[1], request, wire));
  auto expected = bytes(kAddressRequest);
  CASE_EXPECT_TRUE(std::equal(wire.begin(), wire.end(), expected.begin(), expected.end()));

  audp::long_packet received;
  size_t match = 99;
  CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS,
                 audp::open_long_packet(direction::client_to_server, tokens, expected, received, match));
  CASE_EXPECT_EQ(1U, match);
  CASE_EXPECT_EQ(1700000000U, received.body.node_register_req().audp_handshake().unix_seconds());
  CASE_EXPECT_EQ(11U, received.body_bytes.size());
  CASE_EXPECT_EQ(request.body_bytes, received.body_bytes);

  CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS,
                 audp::open_long_packet(direction::server_to_client, tokens, bytes(kCookieResponse), received, match));
  CASE_EXPECT_EQ(std::string(16, 'K'), received.body.node_register_rsp().audp_handshake().cookie());
  CASE_EXPECT_EQ(std::string(16, 'S'), received.head.audp().source_cid());
}

CASE_TEST(audp, rejects_invalid_long_packet_atomically) {
  const std::vector<std::vector<unsigned char>> tokens = {std::vector<unsigned char>(32, 'T')};
  auto expected = bytes(kAddressRequest);
  std::vector<unsigned char> changed(expected.begin(), expected.end());
  changed.back() ^= 1;
  audp::long_packet received;
  received.head.set_sequence(99);
  received.body_bytes = "previous";
  size_t match = 42;
  CASE_EXPECT_EQ(EN_ATBUS_ERR_ACCESS_DENY,
                 audp::open_long_packet(direction::client_to_server, tokens, changed, received, match));
  CASE_EXPECT_NE(EN_ATBUS_ERR_SUCCESS,
                 audp::open_long_packet(direction::client_to_server, tokens, bytes(kCookieResponse), received, match));

  // Both authenticators are valid; the decrypted request contains nonzero padding.
  auto bad_padding = bytes(
      "\x41\x54\x42\x55\x53\x55\x44\x50\x01\x43\x08\x05\x20\x07\x48\x0b\x52\x3b\x0a\x10"
      "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x12\x10\x43\x43"
      "\x43\x43\x43\x43\x43\x43\x43\x43\x43\x43\x43\x43\x43\x43\x1a\x10\x41\x41\x41\x41"
      "\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x25\x00\x00\x00\x00\x5d\xa5\xc4"
      "\x76\xf3\xd8\x02\x6d\xc5\x40\xe2\x88\xdd\x82\xc4\x0c\x04\x0c\x3f\x44\xad\xbd\x4b"
      "\x3f\xf7\xa9\xea\x0c\xbe\xdb\x2a\x1c\xf7\x5d\xa1\xf8\x92\x88\xbc\x00\xa5\xad\xb8"
      "\xfd\xbf\x45\x4b\x49\x92\x9a\x66\x74\x24\x59\xd9\xb7\xa4\xf4\xcc\xf6\xcb\x22\x58"
      "\x6e\xe0\xcc\x90\x7a\xd1\x56\x02\xb2\xb6\x8c\x10\x97\x13\xc2\xc7\x5b\x47\x19\xac");
  CASE_EXPECT_NE(EN_ATBUS_ERR_SUCCESS,
                 audp::open_long_packet(direction::client_to_server, tokens, bad_padding, received, match));

  // Correct outer MAC over a corrupt GCM tag exercises the second authentication step.
  auto bad_tag = bytes(
      "\x41\x54\x42\x55\x53\x55\x44\x50\x01\x43\x08\x05\x20\x07\x48\x17\x52\x3b\x0a\x10"
      "\x43\x43\x43\x43\x43\x43\x43\x43\x43\x43\x43\x43\x43\x43\x43\x43\x12\x10\x53\x53"
      "\x53\x53\x53\x53\x53\x53\x53\x53\x53\x53\x53\x53\x53\x53\x1a\x10\x41\x41\x41\x41"
      "\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x25\x00\x00\x00\x00\x78\xcf\xe3"
      "\x9a\xe8\x10\x8e\x9e\xda\x62\x78\x09\x55\xca\x99\xc1\xbb\xe1\x7b\x3e\xaf\x7b\xd6"
      "\xef\x97\xfd\x8c\xce\xa9\x0a\x6e\xcf\xaf\xdf\xc5\xe7\x9a\x63\x07\xf0\x1a\x63\x19"
      "\x3c\x0f\x1b\x8c\xa1\x50\x4d\x1d\xd2\xfc\xee\xed");
  CASE_EXPECT_EQ(EN_ATBUS_ERR_CRYPTO_DECRYPT,
                 audp::open_long_packet(direction::server_to_client, tokens, bad_tag, received, match));
  CASE_EXPECT_EQ(99U, received.head.sequence());
  CASE_EXPECT_EQ(std::string("previous"), received.body_bytes);
  CASE_EXPECT_EQ(42U, match);
}

CASE_TEST(audp, registration_fragment_and_ack) {
  const std::vector<std::vector<unsigned char>> tokens = {std::vector<unsigned char>(32, 'T')};
  // A non-first registration fragment, with PN 0x01020304 and a payload ending exactly at total.
  const auto reference = bytes(
      "\x41\x54\x42\x55\x53\x55\x44\x50\x01\x43\x08\x05\x20\x07\x48\x2a\x52\x3b\x0a\x10"
      "\x53\x53\x53\x53\x53\x53\x53\x53\x53\x53\x53\x53\x53\x53\x53\x53\x12\x10\x43\x43"
      "\x43\x43\x43\x43\x43\x43\x43\x43\x43\x43\x43\x43\x43\x43\x1a\x10\x41\x41\x41\x41"
      "\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x25\x04\x03\x02\x01\x02\x61\xc1"
      "\xd5\xd0\x09\xca\x12\x86\xb9\xaf\x2a\x80\x55\xfd\x4d\xc3\x73\xba\x79\xc5\x67\x95"
      "\xda\x05\x62\xfe\x80\x9f\x7c\x76\x63\x0c\xfb\x8f\xe9\xfb\x5d\xfd\x33\xe1\xa0\x31"
      "\xf5\xbf\x29\x50\x27\x5e\x2c\x7f\x8a\x69\x48\x73\x04\x3d\x46\x2e\x63\x4f\x67\xa7"
      "\x18\x7b\x70\x8d\x9e\xc9\xf0\x59\x99\x04\x46");
  audp::long_packet packet;
  size_t match = 99;
  auto result = audp::open_long_packet(direction::client_to_server, tokens, reference, packet, match);
  CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, result);
  if (result != EN_ATBUS_ERR_SUCCESS) {
    return;
  }
  const auto &fragment = packet.body.node_register_req().audp_handshake().fragment();
  CASE_EXPECT_EQ(0x01020304U, packet.head.audp().packet_number());
  CASE_EXPECT_EQ(256U, fragment.offset());
  CASE_EXPECT_EQ(std::string("abc"), fragment.payload());

  std::vector<unsigned char> wire;
  // A newly sealed reply uses its own direction and packet number.
  packet.body.mutable_node_register_req()->mutable_audp_handshake()->mutable_fragment()->set_offset(255);
  CASE_EXPECT_EQ(EN_ATBUS_ERR_PARAMS, audp::seal_long_packet(direction::client_to_server, tokens[0], packet, wire));
  packet.head.mutable_audp()->set_packet_number(1);
  packet.head.mutable_audp()->set_source_cid(std::string(16, 'S'));
  packet.head.mutable_audp()->set_destination_cid(std::string(16, 'C'));
  auto *ack = packet.body.mutable_audp_packet_data()->mutable_ack_only();
  ack->set_base_pn(0x01020304);
  ack->set_received(1);
  result = audp::seal_long_packet(direction::server_to_client, tokens[0], packet, wire);
  CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, result);
  if (result != EN_ATBUS_ERR_SUCCESS) {
    return;
  }
  audp::long_packet received;
  CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS,
                 audp::open_long_packet(direction::server_to_client, tokens, wire, received, match));
  CASE_EXPECT_EQ(0x01020304U, received.body.audp_packet_data().ack_only().base_pn());

  ack->set_base_pn(1);
  ack->set_received(5);  // Bit 2 would acknowledge a negative PN.
  CASE_EXPECT_EQ(EN_ATBUS_ERR_PARAMS, audp::seal_long_packet(direction::server_to_client, tokens[0], packet, wire));
  ack->set_received(1);
  ack->set_recovered_sid(3);
  CASE_EXPECT_EQ(EN_ATBUS_ERR_PARAMS, audp::seal_long_packet(direction::server_to_client, tokens[0], packet, wire));
}

CASE_TEST(audp, combined_registration_budget_and_envelopes) {
  auto packet = address_request();
  auto *reg = packet.body.mutable_node_register_req();
  reg->set_bus_id(17);
  auto *params = reg->mutable_audp();
  params->set_max_udp(1200);
  params->set_max_block(4096);
  params->set_rx_bytes(8192);
  params->set_rx_mids(4);
  params->set_idle_s(30);
  const std::vector<std::vector<unsigned char>> tokens = {std::vector<unsigned char>(32, 'T')};
  std::vector<unsigned char> wire;
  auto result = audp::seal_long_packet(direction::client_to_server, tokens[0], packet, wire);
  CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, result);
  if (result != EN_ATBUS_ERR_SUCCESS) {
    return;
  }
  CASE_EXPECT_EQ(1200U, wire.size());
  audp::long_packet received;
  size_t match = 99;
  CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS,
                 audp::open_long_packet(direction::client_to_server, tokens, wire, received, match));
  CASE_EXPECT_EQ(17U, received.body.node_register_req().bus_id());
  CASE_EXPECT_EQ(0U, received.body.node_register_req().audp().flags());
  CASE_EXPECT_EQ(8192U, received.body.node_register_req().audp().rx_bytes());

  reg->set_hostname(std::string(1200, 'x'));
  CASE_EXPECT_EQ(EN_ATBUS_ERR_INVALID_SIZE,
                 audp::seal_long_packet(direction::client_to_server, tokens[0], packet, wire));
  reg->clear_hostname();
  reg->mutable_audp_handshake()->mutable_fragment();
  CASE_EXPECT_EQ(EN_ATBUS_ERR_PARAMS, audp::seal_long_packet(direction::client_to_server, tokens[0], packet, wire));
  reg->mutable_audp_handshake()->clear_fragment();
  reg->clear_audp();  // A control wrapper must not carry the node identity.
  CASE_EXPECT_EQ(EN_ATBUS_ERR_PARAMS, audp::seal_long_packet(direction::client_to_server, tokens[0], packet, wire));
  reg->clear_bus_id();
  packet.head.mutable_audp()->clear_packet_number();
  CASE_EXPECT_EQ(EN_ATBUS_ERR_PARAMS, audp::seal_long_packet(direction::client_to_server, tokens[0], packet, wire));
}

namespace {
using udp_state = audp::delivery_state;
using packet_class = atbus::channel::io_stream_udp_packet_class;
using loss_stats = atbus::channel::io_stream_udp_loss_stats;
struct ledger : udp_state {
  ledger() {
    path = std::make_shared<audp::delivery_path>();
    peer.mutable_audp()->set_flags(1);
    peer.mutable_audp()->set_max_udp(8972);
    peer.mutable_audp()->set_rx_mids(2);
    peer.mutable_audp()->set_rx_bytes(8192);
    ready = true;
    idle_ms = 30000;
  }
  void emit(size_t size = 300, packet_class type = packet_class::data, uint64_t when = 1000) {
    audp::flight f;
    f.size = size;
    f.kind = type;
    record_sent(static_cast<uint32_t>(next_pn++), f, when);
  }
  static atbus::protocol::audp_ack bitmap(uint32_t base, uint64_t received, uint32_t retired_mid = 0) {
    atbus::protocol::audp_ack ack;
    ack.set_base_pn(base);
    ack.set_received(received);
    ack.set_data_retired(retired_mid);
    return ack;
  }
  void feedback(uint32_t base, uint64_t bits, uint64_t time, uint32_t retired_mid = 0) {
    auto ack = bitmap(base, bits, retired_mid);
    auto valid = valid_ack(ack);
    CASE_EXPECT_TRUE(valid);
    if (valid) accept_ack(ack, time);
  }
  loss_stats snapshot(uint64_t time) {
    loss_stats stats;
    sample(time, stats);
    return stats;
  }
};
}  // namespace

CASE_TEST(audp_delivery, physical_loss_late_feedback_and_frozen_windows) {
  ledger s;
  for (unsigned i = 0; i < 100; ++i) s.emit();
  s.feedback(69, UINT64_MAX, 1010);  // 6..69
  s.feedback(95, (uint64_t{1} << 26) - 1, 1011);
  const size_t data = static_cast<size_t>(packet_class::data);
  auto result = s.snapshot(2000).packets[data];
  CASE_EXPECT_EQ(90U, result.acked.packets);
  CASE_EXPECT_EQ(6U, result.declared_lost.packets);
  CASE_EXPECT_EQ(4U, result.pending.packets);
  const auto cwnd = s.path->cwnd, inflight = s.path->inflight;
  s.feedback(1, 3, 1050);
  s.feedback(1, 3, 1051);
  auto recent = s.snapshot(2000);
  auto corrected = recent.recent[data];
  CASE_EXPECT_EQ(2U, corrected.late_acked.packets);
  CASE_EXPECT_EQ(4U, corrected.declared_lost.packets - corrected.late_acked.packets);
  CASE_EXPECT_EQ(96U, corrected.acked.packets + corrected.declared_lost.packets - corrected.late_acked.packets);
  CASE_EXPECT_EQ(30000U, corrected.sent.bytes);
  CASE_EXPECT_EQ(cwnd, s.path->cwnd);
  CASE_EXPECT_EQ(inflight, s.path->inflight);
  s.sweep(10000);
  CASE_EXPECT_EQ(4U, s.totals.correction_expired);
  s.feedback(5, 15, 10001);  // Already evicted; physical loss stays frozen.
  s.end(12000);
  auto final = s.snapshot(60000);
  CASE_EXPECT_EQ(0U, final.recent[data].sent.packets);
  CASE_EXPECT_EQ(4U, final.packets[data].unknown.packets);
  CASE_EXPECT_EQ(0U, final.packets[data].pending.packets);
  CASE_EXPECT_EQ(12000U, final.sampled_ms);
  ++s.path->generation;
  CASE_EXPECT_EQ(final.generation, s.snapshot(62000).generation);
}

CASE_TEST(audp_delivery, ack_bitmap_and_identifier_limits) {
  ledger s;
  s.emit();
  s.emit();
  s.local_error(1, EN_ATBUS_ERR_EV_RUN, 1001);
  for (unsigned i = 2; i <= 64; ++i) s.emit();
  s.emit(80, packet_class::ack_only);
  CASE_EXPECT_TRUE(s.valid_ack(s.bitmap(0, 1)));
  CASE_EXPECT_FALSE(s.valid_ack(s.bitmap(0, 3)));  // Before the first PN.
  CASE_EXPECT_FALSE(s.valid_ack(s.bitmap(1, 1)));  // Locally rejected PN.
  CASE_EXPECT_TRUE(s.valid_ack(s.bitmap(63, (uint64_t{1} << 63) | 1)));
  CASE_EXPECT_FALSE(s.valid_ack(s.bitmap(64, (uint64_t{1} << 63) | 1)));
  CASE_EXPECT_TRUE(s.valid_ack(s.bitmap(64, 3)));
  CASE_EXPECT_FALSE(s.valid_ack(s.bitmap(65, 1)));  // ACK_ONLY never elicits an ACK.
  CASE_EXPECT_FALSE(s.valid_ack(s.bitmap(66, 1)));
  using budget = udp_state::budget;
  s.next_pn = audp::kMaxPn - 1024;
  CASE_EXPECT_TRUE(s.key_budget(1000) == budget::draining);
  s.next_pn = audp::kMaxPn;
  CASE_EXPECT_TRUE(s.key_budget(1000) == budget::expired);
  s.next_pn = 0;
  s.next_mid = audp::kMaxMid;
  CASE_EXPECT_TRUE(s.key_budget(1000) == budget::open);
  ++s.next_mid;
  CASE_EXPECT_TRUE(s.key_budget(1000) == budget::draining);
  s.next_mid = 1;
  s.fec_count = 8;
  s.next_sid = UINT32_MAX - 7;
  CASE_EXPECT_TRUE(s.key_budget(1000) == budget::open);
  ++s.next_sid;
  CASE_EXPECT_TRUE(s.key_budget(1000) == budget::draining);
}

CASE_TEST(audp_delivery, credit_wait_and_refragment_after_local_mtu_failure) {
  ledger s;
  s.emit(2048);
  s.emit();
  s.path->mtu = 4096;
  s.highest_started = 2;
  for (uint32_t mid = 1; mid <= 3; ++mid) {
    auto &b = s.tx[mid];
    b.data.resize(1984, 'm');
    b.started = mid <= 2;
    b.state.resize(62, b.started ? audp::unit_state::inflight : audp::unit_state::fresh);
    b.cursor = b.started ? 62 : 0;
    s.queued_bytes += b.data.size();
    if (b.started) {
      s.credit[mid] = 1984;
      s.credit_bytes += 1984;
    }
  }
  s.flights.at(0).ranges.push_back({1, 0, 1984});
  CASE_EXPECT_FALSE(s.data_work());
  s.local_error(0, EN_ATBUS_ERR_INVALID_SIZE, 1100);
  CASE_EXPECT_EQ(1200U, s.mtu());
  atbus::protocol::message_body body;
  audp::flight retry;
  CASE_EXPECT_TRUE(s.make_data(body, retry, 1101, false));
  CASE_EXPECT_TRUE(retry.kind == packet_class::retransmission);
  CASE_EXPECT_TRUE(body.ByteSizeLong() + audp::kOverhead <= 1200);
  CASE_EXPECT_EQ(1U, retry.ranges.size());
  if (retry.ranges.size() != 1) return;
  CASE_EXPECT_EQ(1U, retry.ranges[0].mid);
  CASE_EXPECT_EQ(0U, retry.ranges[0].size % 32);
  CASE_EXPECT_LT(retry.ranges[0].size, 1984U);
  CASE_EXPECT_EQ(3968U, s.credit_bytes);
  // A future retirement cannot free credit, while a valid prefix unlocks the queued third MID.
  CASE_EXPECT_FALSE(s.valid_ack(s.bitmap(1, 1, 3)));
  // Submit both smaller pieces and let the peer report a contiguous retirement after repair.
  uint32_t first = retry.ranges[0].size;
  retry.size = body.ByteSizeLong() + audp::kOverhead;
  s.record_sent(static_cast<uint32_t>(s.next_pn++), retry, 1102);
  retry.ranges = {{1, first, 1984 - first}};
  retry.size = 1984 - first + 64;
  s.record_sent(static_cast<uint32_t>(s.next_pn++), retry, 1103);
  s.feedback(3, 7, 1104, 2);
  CASE_EXPECT_EQ(0U, s.credit_bytes);
  CASE_EXPECT_TRUE(s.data_work());
}

CASE_TEST(audp_delivery, loss_by_wire_bytes_and_bounded_corrections) {
  ledger s;
  s.emit(300);
  s.emit(900);
  for (unsigned n = 0; n < 3; ++n) s.emit(1200, packet_class::probe);
  s.feedback(4, 0x17, 1001);  // Bits 0,1,2,4 confirm PN 4,3,2,0.
  const auto &d = s.totals.packets[static_cast<size_t>(packet_class::data)];
  CASE_EXPECT_EQ(1U, d.declared_lost.packets);
  CASE_EXPECT_EQ(900U, d.declared_lost.bytes);
  CASE_EXPECT_EQ(2U, d.sent.packets);
  CASE_EXPECT_EQ(1200U, d.sent.bytes);

  ledger busy;
  for (size_t i = 0; i < audp::kReplayWindow + 4; ++i) busy.emit(64);
  for (unsigned n = 0; n < 3; ++n) busy.emit(1200, packet_class::probe);
  busy.feedback(static_cast<uint32_t>(busy.next_pn - 1), 7, 1001);
  CASE_EXPECT_EQ(audp::kReplayWindow, busy.flights.size());
  CASE_EXPECT_EQ(4U, busy.totals.correction_expired);
}

CASE_TEST(audp_delivery, loss_distribution_and_shared_path_counts) {
  const auto data = static_cast<size_t>(packet_class::data);
  auto send_burst = [](ledger &s, unsigned sent, unsigned missing, uint64_t when) {
    uint32_t first = static_cast<uint32_t>(s.next_pn);
    for (unsigned i = 0; i < sent; ++i) s.emit(300, packet_class::data, when);
    // Three later probe ACKs establish loss even when every DATA in the burst was lost.
    for (unsigned i = 0; i < 3; ++i) s.emit(1200, packet_class::probe, when);
    for (unsigned i = missing; i < sent; ++i) s.feedback(first + i, 1, when + 1);
    s.feedback(first + sent + 2, 7, when + 1);
  };
  auto check_sample = [](const auto &sample, uint64_t lost, uint64_t total) {
    const uint64_t physical_loss = sample.declared_lost.packets - sample.late_acked.packets;
    const uint64_t decided = sample.acked.packets + physical_loss;
    CASE_EXPECT_EQ(lost, physical_loss);
    CASE_EXPECT_EQ(total, decided);
    CASE_EXPECT_EQ(total, sample.sent.packets);
    return std::make_pair(physical_loss, decided);
  };

  ledger uniform, concentrated;
  for (unsigned i = 0; i < 10; ++i) {
    uint64_t when = 1000 * (i + 1);
    send_burst(uniform, 10, 1, when);
    send_burst(concentrated, 10, i == 4 ? 10 : 0, when);
  }
  auto u = uniform.snapshot(11000), c = concentrated.snapshot(11000);
  check_sample(u.recent[data], 10, 100);
  check_sample(c.recent[data], 10, 100);
  CASE_EXPECT_EQ(10U, u.seconds_used);
  CASE_EXPECT_EQ(10U, c.seconds_used);
  for (unsigned i = 0; i < 10; ++i) {
    CASE_EXPECT_EQ(1000U * (i + 1), u.seconds[i].start_ms);
    CASE_EXPECT_EQ(u.seconds[i].start_ms, c.seconds[i].start_ms);
    check_sample(u.seconds[i].packets[data], 1, 10);
    check_sample(c.seconds[i].packets[data], i == 4 ? 10 : 0, 10);
  }

  ledger light, heavy;
  light.path->id = 7;
  heavy.path = light.path;
  send_burst(light, 2, 1, 1000);
  send_burst(heavy, 98, 1, 1000);
  auto a = light.snapshot(2000), b = heavy.snapshot(2000);
  CASE_EXPECT_EQ(7U, a.path_id);
  CASE_EXPECT_EQ(a.path_id, b.path_id);
  CASE_EXPECT_EQ(a.generation, b.generation);
  const auto first = check_sample(a.recent[data], 1, 2), second = check_sample(b.recent[data], 1, 98);
  CASE_EXPECT_EQ(2U, first.first + second.first);
  CASE_EXPECT_EQ(100U, first.second + second.second);
}

CASE_TEST(audp_delivery, reject_conflicting_fragment_batch_before_ack) {
  ledger s;
  atbus::channel::io_stream_udp_options limit;
  limit.max_block = 128;
  limit.rx_bytes = 128;
  limit.rx_mids = 2;
  atbus::protocol::audp_symbol symbol;
  auto *first = symbol.add_fragments();
  first->set_mid(1);
  first->set_total(128);
  first->set_payload(std::string(32, 'a'));
  auto *conflict = symbol.add_fragments();
  *conflict = symbol.fragments(0);
  conflict->set_payload(std::string(32, 'b'));
  CASE_EXPECT_FALSE(s.admit_symbol(symbol, limit, 1000));
  CASE_EXPECT_TRUE(s.rx.empty());
  symbol.mutable_fragments()->RemoveLast();
  CASE_EXPECT_TRUE(s.admit_symbol(symbol, limit, 1000));
  CASE_EXPECT_EQ(128U, s.rx_bytes);
  symbol.mutable_fragments(0)->set_payload(std::string(32, 'x'));
  CASE_EXPECT_FALSE(s.admit_symbol(symbol, limit, 1001));
  symbol.mutable_fragments(0)->set_mid(2);
  CASE_EXPECT_FALSE(s.admit_symbol(symbol, limit, 1001));  // First MID reserved the entire byte credit.
  CASE_EXPECT_EQ(1U, s.rx.size());
  CASE_EXPECT_EQ(1U, s.rx.begin()->second.filled);
}

CASE_TEST(audp_delivery, stale_ack_after_shared_path_fallback) {
  ledger a, b;
  b.path = a.path;
  a.path->mtu = 4096;
  a.emit(900);
  b.emit(2048);
  const uint64_t first = a.path->generation;
  b.local_error(0, EN_ATBUS_ERR_INVALID_SIZE, 1500);
  CASE_EXPECT_EQ(first + 1, a.path->generation);
  CASE_EXPECT_EQ(1200U, a.mtu());
  CASE_EXPECT_EQ(0U, a.path->inflight);
  a.emit(300, packet_class::data, 1800);
  const auto cwnd = a.path->cwnd;
  const auto srtt = a.path->srtt;
  a.feedback(0, 1, 2000);
  const auto data = static_cast<size_t>(packet_class::data);
  auto stats = a.snapshot(2000);
  CASE_EXPECT_EQ(900U, stats.packets[data].acked.bytes);
  CASE_EXPECT_EQ(300U, stats.recent[data].sent.bytes);
  CASE_EXPECT_EQ(0U, stats.recent[data].acked.bytes);
  CASE_EXPECT_EQ(cwnd, a.path->cwnd);
  CASE_EXPECT_EQ(0, std::memcmp(&srtt, &a.path->srtt, sizeof(srtt)));
  CASE_EXPECT_EQ(300U, a.path->inflight);

  a.path->generation = UINT64_MAX;
  a.path->mtu = 4096;
  b.emit(2048);
  b.local_error(1, EN_ATBUS_ERR_INVALID_SIZE, 3000);
  CASE_EXPECT_TRUE(a.path->exhausted);
  CASE_EXPECT_EQ(UINT64_MAX, a.path->generation);
  CASE_EXPECT_TRUE(a.key_budget(3000) == udp_state::budget::expired);
}

CASE_TEST(audp_delivery, payload_limits_for_verified_path_sizes) {
  // The design examples use business MID 1, a 96 KiB block, SID 1, no piggyback and K=8.
  struct row {
    uint32_t wire, fragment;
  };
  const row paths[] = {
      {1200, 1120}, {1232, 1152}, {1252, 1184},  // IPv6 extension header and IPv6/IPv4 MTU 1280
      {1382, 1312}, {1402, 1312}, {1422, 1344},  // VXLAN over IPv6 / IPv4
      {1444, 1376}, {1464, 1376},                // PPPoE
      {1452, 1376}, {1472, 1376},                // Ethernet, including VLAN with full-sized frames
      {8952, 8864}, {8972, 8896},                // Jumbo
  };
  ledger s;
  s.peer.mutable_audp()->set_rx_bytes(131072);
  s.fec_count = 8;
  auto &block = s.tx[1];
  block.data.resize(98304, 'a');
  block.state.resize(block.data.size() / 32, audp::unit_state::fresh);
  for (const auto &p : paths) {
    atbus::protocol::message_body body, repair, probe;
    audp::flight f;
    s.path->mtu = p.wire;
    CASE_EXPECT_TRUE(s.make_data(body, f, 1000, false));
    if (f.ranges.empty()) return;
    CASE_EXPECT_EQ(p.fragment, f.ranges.front().size);
    CASE_EXPECT_TRUE(audp::kOverhead + body.ByteSizeLong() <= p.wire);
    const auto &source = body.audp_packet_data().data();
    auto *fec = repair.mutable_audp_packet_data()->mutable_fec();
    fec->set_count(8);
    fec->set_first_sid(1);
    fec->set_length_xor(0x3fff);
    fec->set_parity(source.symbol());
    CASE_EXPECT_TRUE(audp::kOverhead + repair.ByteSizeLong() <= p.wire);
    CASE_EXPECT_TRUE(audp::make_probe(probe, p.wire));
    CASE_EXPECT_EQ(p.wire, audp::kOverhead + probe.ByteSizeLong());
    CASE_EXPECT_EQ(p.wire, probe.audp_packet_data().probe().udp_size());
    CASE_EXPECT_EQ(std::string::npos, probe.audp_packet_data().probe().padding().find_first_not_of('\0'));
  }
}
