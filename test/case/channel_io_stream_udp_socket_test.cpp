// Copyright 2026 atframework
#include "detail/audp_delivery_state.h"
#include "detail/channel_io_stream_udp_internal.h"
#include "detail/libatbus_channel_export.h"

#include <cmath>
#include <limits>
#include <string>
#include <vector>
#include "atbus_test_utils.h"
#include "frame/test_macros.h"

namespace {
namespace ch = atbus::channel;
using udp = ch::io_stream_udp_connection_ptr;

struct loop_fixture {
  uv_loop_t loop{};
  ch::io_stream_channel channel{};
  loop_fixture() {
    CASE_EXPECT_EQ(0, uv_loop_init(&loop));
    CASE_EXPECT_EQ(0, ch::io_stream_init(&channel, &loop, nullptr));
  }
  ~loop_fixture() {
    CASE_EXPECT_EQ(0, ch::io_stream_close(&channel));
    CASE_EXPECT_EQ(0, uv_loop_close(&loop));
  }
};

struct observer {
  explicit observer(uint64_t bus_id) : id(bus_id) {}
  uint64_t id;
  uint32_t peer_max_udp = 0;
  bool queue_before_pack = false, queued_complete = false;
  char marker = 'Q';
  uv_udp_send_t queued{};
  uv_udp_t *native = nullptr;
  size_t packed = 0, unpacked = 0, disconnected = 0, closed = 0;
  size_t drop_next_short = 0;
  size_t drop_data_min = 0, drop_data_max = 0;
  std::vector<udp> ready;
  std::vector<std::string> messages;
};

static ch::io_stream_udp_options options(observer &side) {
  ch::io_stream_udp_options result;
  result.crypto_context = atfw::util::crypto::dh::shared_context::create();
  CASE_EXPECT_EQ(0, result.crypto_context->init("ecdh:X25519"));
  result.access_tokens = {std::vector<unsigned char>(32, 'T')};
  result.prepare_registration = [&side](atbus::protocol::register_data &reg) {
    reg.set_bus_id(side.id);
    reg.set_hostname("loopback");
    reg.set_pid(17);
  };
  result.authorize = [&side](size_t key, bool, const atbus::protocol::register_data &reg) {
    return key == 0 && reg.bus_id() == (side.id == 7 ? 9U : 7U);
  };
  result.packet_callbacks.user_data = &side;
  result.packet_callbacks.pack = [](const ch::io_stream_udp_datagram &in, ch::io_stream_udp_datagram &out,
                                    ch::io_stream_udp_packet_scratch &scratch, void *data) {
    if (in.bufs.size() != 1 || ch::io_stream_udp_get_native_handle(in.connection) == nullptr) {
      return EN_ATBUS_ERR_PARAMS;
    }
    auto &sender = *static_cast<observer *>(data);
    ++sender.packed;
    if (sender.queue_before_pack) {
      sender.queue_before_pack = false;
      sender.queued.data = &sender;
      sender.native = ch::io_stream_udp_get_native_handle(in.connection);
      auto marker = uv_buf_init(&sender.marker, 1);
      int rc = uv_udp_send(&sender.queued, sender.native, &marker, 1, in.addr, [](uv_udp_send_t *req, int status) {
        CASE_EXPECT_EQ(0, status);
        static_cast<observer *>(req->data)->queued_complete = true;
      });
      if (rc != 0) return EN_ATBUS_ERR_EV_RUN;
    }
    scratch.bytes[0] = 'W';
    scratch.bufs[0] = {scratch.bytes.data(), 1};
    scratch.bufs[1] = in.bufs[0];
    out.bufs = scratch.bufs.first(2);
    return EN_ATBUS_ERR_SUCCESS;
  };
  result.packet_callbacks.unpack = [](const ch::io_stream_udp_datagram &in, ch::io_stream_udp_datagram &out,
                                      ch::io_stream_udp_packet_scratch &scratch, void *data) {
    if (in.bufs.size() != 1 || in.bufs[0].len < 2 || *in.bufs[0].base != 'W' ||
        ch::io_stream_udp_get_native_handle(in.connection) == nullptr) {
      return EN_ATBUS_ERR_BAD_DATA;
    }
    auto &receiver = *static_cast<observer *>(data);
    ++receiver.unpacked;
    size_t wire_size = in.bufs[0].len - 1;
    if (receiver.drop_next_short != 0 && in.bufs[0].base[1] == 0x40 && wire_size >= receiver.drop_data_min &&
        (receiver.drop_data_max == 0 || wire_size <= receiver.drop_data_max)) {
      --receiver.drop_next_short;
      return EN_ATBUS_ERR_BAD_DATA;
    }
    scratch.bufs[0] = {in.bufs[0].base + 1, in.bufs[0].len - 1};
    out.bufs = scratch.bufs.first(1);
    return EN_ATBUS_ERR_SUCCESS;
  };
  return result;
}

static ch::io_stream_udp_events events(observer &side) {
  ch::io_stream_udp_events result;
  result.on_ready = [&side](const udp &conn, const atbus::protocol::register_data &peer) {
    side.peer_max_udp = peer.audp().max_udp();
    side.ready.push_back(conn);
  };
  result.on_receive = [&side](const udp &, gsl::span<const unsigned char> bytes) {
    side.messages.emplace_back(reinterpret_cast<const char *>(bytes.data()), bytes.size());
  };
  result.on_disconnect = [&side](const udp &, ATBUS_ERROR_TYPE) { ++side.disconnected; };
  result.on_close = [&side](const ch::io_stream_udp_socket_ptr &) { ++side.closed; };
  return result;
}

static ch::channel_address_t local_address() {
  ch::channel_address_t address;
  ch::make_address("audp://127.0.0.1:0", address);
  return address;
}
}  // namespace

CASE_TEST(audp_socket, concurrent_sessions_share_binding) {
  observer server{7}, client{9};
  loop_fixture fixture;
  ch::io_stream_udp_socket_ptr listener, dialer;
  auto server_options = options(server);
  auto client_options = options(client);
  CASE_EXPECT_EQ(0,
                 ch::io_stream_udp_bind(&fixture.channel, local_address(), server_options, events(server), listener));
  CASE_EXPECT_EQ(0, ch::io_stream_udp_bind(&fixture.channel, local_address(), client_options, events(client), dialer));
  if (!listener || !dialer) {
    return;
  }
  CASE_EXPECT_EQ(0, ch::io_stream_udp_listen(listener));
  CASE_EXPECT_EQ(0, ch::io_stream_udp_listen(listener));
  ch::channel_address_t target;
  CASE_EXPECT_EQ(0, ch::io_stream_udp_get_local_address(listener, target));
  CASE_EXPECT_NE(0, target.port);
  ch::io_stream_udp_connect_options request;
  request.expected_bus_id = 7;
  udp first, second;
  // Hold the first watermarked datagram behind a real libuv request while the second pack reuses scratch.
  client.queue_before_pack = true;
  CASE_EXPECT_EQ(0, ch::io_stream_udp_connect(dialer, target, request, first));
  CASE_EXPECT_EQ(1U, client.packed);
  if (client.native) CASE_EXPECT_GE(uv_udp_get_send_queue_count(client.native), 2U);
  CASE_EXPECT_EQ(0, ch::io_stream_udp_connect(dialer, target, request, second));
  CASE_EXPECT_EQ(2U, client.packed);
  UNITTEST_WAIT_UNTIL(&fixture.loop, (client.ready.size() == 2 && server.ready.size() == 2), 5000, 1) {}
  CASE_EXPECT_EQ(2U, server.ready.size());
  CASE_EXPECT_EQ(2U, client.ready.size());
  CASE_EXPECT_TRUE(client.queued_complete);
  CASE_EXPECT_EQ(1472U, client.peer_max_udp);
  if (client.ready.size() != 2 || server.ready.size() != 2) {
    return;
  }
  ch::io_stream_udp_connection_info one, two;
  CASE_EXPECT_EQ(0, ch::io_stream_udp_get_connection_info(first, one));
  CASE_EXPECT_EQ(0, ch::io_stream_udp_get_connection_info(second, two));
  CASE_EXPECT_TRUE(one.local_cid != two.local_cid && one.peer_cid != two.peer_cid);
  ch::io_stream_udp_loss_stats first_stats, second_stats;
  CASE_EXPECT_EQ(0, ch::io_stream_udp_get_loss_stats(first, first_stats));
  CASE_EXPECT_EQ(0, ch::io_stream_udp_get_loss_stats(second, second_stats));
  CASE_EXPECT_NE(0U, first_stats.path_id);
  CASE_EXPECT_EQ(first_stats.path_id, second_stats.path_id);
  CASE_EXPECT_GT(one.socket_receive_buffer_bytes, 0);
  CASE_EXPECT_GT(one.socket_send_buffer_bytes, 0);
  udp found;
  CASE_EXPECT_EQ(0, ch::io_stream_udp_find_connection(listener, two.peer_cid, found));
  CASE_EXPECT_EQ(0, ch::io_stream_udp_disconnect(first));
  CASE_EXPECT_EQ(1U, client.disconnected);
  udp missing;
  CASE_EXPECT_EQ(EN_ATBUS_ERR_ATNODE_NOT_FOUND, ch::io_stream_udp_find_connection(dialer, one.local_cid, missing));

  std::string payload(36 * 1024, 'z');
  payload.front() = 'x';
  payload.back() = 'y';
  server.drop_next_short = 1;
  CASE_EXPECT_EQ(0, ch::io_stream_udp_send(second, payload.data(), payload.size()));
  UNITTEST_WAIT_UNTIL(&fixture.loop, !server.messages.empty(), 5000, 1) {}
  CASE_EXPECT_EQ(1U, server.messages.size());
  if (!server.messages.empty()) {
    CASE_EXPECT_TRUE(server.messages[0] == payload);
  }
  CASE_EXPECT_EQ(0U, server.drop_next_short);
  CASE_EXPECT_EQ(0, ch::io_stream_udp_send(found, "reply", 5));
  UNITTEST_WAIT_UNTIL(&fixture.loop, !client.messages.empty(), 5000, 1) {}
  CASE_EXPECT_EQ(1U, client.messages.size());
  if (!client.messages.empty()) {
    CASE_EXPECT_EQ(std::string("reply"), client.messages[0]);
  }
  CASE_EXPECT_GT(client.packed, 0U);
  CASE_EXPECT_GT(server.unpacked, 0U);
  CASE_EXPECT_EQ(0, ch::io_stream_udp_close(dialer));
  UNITTEST_WAIT_UNTIL(&fixture.loop, client.closed == 1, 2000, 1) {}
  CASE_EXPECT_EQ(1U, client.closed);
  CASE_EXPECT_EQ(2U, client.disconnected);
  CASE_EXPECT_EQ(0U, server.closed);
  CASE_EXPECT_EQ(EN_ATBUS_ERR_CHANNEL_CLOSING, ch::io_stream_udp_send(second, "x", 1));
}

CASE_TEST(audp_socket, ipv6_cancel_and_reuse) {
  observer server{7}, client{9};
  loop_fixture fixture;
  ch::channel_address_t local, target;
  ch::make_address("audp://[::1]:0", local);
  ch::io_stream_udp_socket_ptr listener, dialer;
  auto opts = options(server);
  auto invalid = opts;
  invalid.access_tokens.front().resize(31);
  CASE_EXPECT_EQ(EN_ATBUS_ERR_PARAMS,
                 ch::io_stream_udp_bind(&fixture.channel, local, invalid, events(server), listener));
  CASE_EXPECT_EQ(0, ch::io_stream_udp_bind(&fixture.channel, local, opts, events(server), listener));
  CASE_EXPECT_EQ(0, ch::io_stream_udp_bind(&fixture.channel, local, options(client), events(client), dialer));
  if (!listener || !dialer) return;
  CASE_EXPECT_EQ(0, ch::io_stream_udp_listen(listener));
  CASE_EXPECT_EQ(0, ch::io_stream_udp_get_local_address(listener, target));
  CASE_EXPECT_TRUE(target.address.find("audp://[::1]:") == 0);
  udp cancelled, next;
  CASE_EXPECT_EQ(0, ch::io_stream_udp_connect(dialer, target, {}, cancelled));
  CASE_EXPECT_EQ(0, ch::io_stream_udp_disconnect(cancelled));
  CASE_EXPECT_EQ(0, ch::io_stream_udp_disconnect(cancelled));
  CASE_EXPECT_EQ(1U, client.disconnected);
  CASE_EXPECT_EQ(0, ch::io_stream_udp_connect(dialer, target, {}, next));
  UNITTEST_WAIT_UNTIL(&fixture.loop, (client.ready.size() == 1 && server.ready.size() == 1), 5000, 1) {}
  CASE_EXPECT_EQ(1U, client.ready.size());
  CASE_EXPECT_EQ(1U, server.ready.size());
  CASE_EXPECT_EQ(1452U, client.peer_max_udp);
  CASE_EXPECT_EQ(1U, client.disconnected);
}

CASE_TEST(audp_socket, close_drains_only_own_channel) {
  observer owner{7}, other{9};
  loop_fixture fixture;
  ch::io_stream_channel shared_loop{};
  CASE_EXPECT_EQ(0, ch::io_stream_init(&shared_loop, &fixture.loop, nullptr));
  ch::io_stream_udp_socket_ptr first, second, duplicate;
  auto opts = options(owner);
  CASE_EXPECT_EQ(0, ch::io_stream_udp_bind(&shared_loop, local_address(), opts, events(owner), first));
  CASE_EXPECT_EQ(0, ch::io_stream_udp_bind(&fixture.channel, local_address(), options(other), events(other), second));
  ch::channel_address_t taken;
  if (first) {
    CASE_EXPECT_EQ(0, ch::io_stream_udp_get_local_address(first, taken));
    CASE_EXPECT_NE(0, ch::io_stream_udp_bind(&shared_loop, taken, opts, events(owner), duplicate));
    CASE_EXPECT_FALSE(static_cast<bool>(duplicate));
  }
  // A real TCP listener on the same parent is released by the existing close path.
  ch::channel_address_t tcp;
  ch::make_address("ipv4://127.0.0.1:0", tcp);
  CASE_EXPECT_EQ(0, ch::io_stream_listen(&shared_loop, tcp, nullptr, nullptr, 0));
  CASE_EXPECT_EQ(0, ch::io_stream_close(&shared_loop));
  CASE_EXPECT_EQ(1U, owner.closed);
  CASE_EXPECT_EQ(0U, other.closed);
  CASE_EXPECT_EQ(0, ch::io_stream_udp_listen(second));
}

CASE_TEST(audp_socket, closed_handle_outlives_parent_loop) {
  observer client{9};
  ch::io_stream_udp_socket_ptr socket;
  udp pending;
  ch::io_stream_udp_loss_stats before, after;
  {
    loop_fixture parent;
    CASE_EXPECT_EQ(0,
                   ch::io_stream_udp_bind(&parent.channel, local_address(), options(client), events(client), socket));
    ch::channel_address_t local;
    CASE_EXPECT_EQ(0, ch::io_stream_udp_get_local_address(socket, local));
    CASE_EXPECT_EQ(0, ch::io_stream_udp_connect(socket, local, {}, pending));
    CASE_EXPECT_EQ(0, ch::io_stream_udp_disconnect(pending));
    CASE_EXPECT_EQ(0, ch::io_stream_udp_get_loss_stats(pending, before));
  }
  CASE_EXPECT_EQ(1U, client.closed);
  CASE_EXPECT_EQ(0, ch::io_stream_udp_get_loss_stats(pending, after));
  CASE_EXPECT_EQ(before.sampled_ms, after.sampled_ms);
  CASE_EXPECT_EQ(before.path_id, after.path_id);
  CASE_EXPECT_EQ(before.generation, after.generation);
}

namespace {
struct delivery_fixture {
  observer server{7}, client{9};
  loop_fixture fixture;
  ch::io_stream_udp_socket_ptr listener, dialer;
  udp conn;

  bool connect(uint32_t mode, double ratio, bool coalesce, uint32_t rx_mids = 0) {
    auto recv = options(server), send = options(client);
    if (rx_mids) recv.rx_mids = rx_mids;
    send.redundancy = ratio;
    recv.redundancy = 0;
    send.send_coalesce = coalesce;
    recv.max_udp = send.max_udp = 1200;
    if (ch::io_stream_udp_bind(&fixture.channel, local_address(), recv, events(server), listener) != 0 ||
        ch::io_stream_udp_bind(&fixture.channel, local_address(), send, events(client), dialer) != 0 ||
        ch::io_stream_udp_listen(listener) != 0)
      return false;
    ch::channel_address_t target;
    ch::io_stream_udp_connect_options request;
    request.flags = mode;
    request.expected_bus_id = 7;
    if (ch::io_stream_udp_get_local_address(listener, target) != 0 ||
        ch::io_stream_udp_connect(dialer, target, request, conn) != 0)
      return false;
    UNITTEST_WAIT_UNTIL(&fixture.loop, (!client.ready.empty() && !server.ready.empty()), 5000, 1) {}
    return !client.ready.empty() && !server.ready.empty();
  }
  void submit(const std::string &s) { CASE_EXPECT_EQ(0, ch::io_stream_udp_send(conn, s.data(), s.size())); }
  ch::io_stream_udp_loss_sample sent(ch::io_stream_udp_packet_class type) {
    ch::io_stream_udp_loss_stats snapshot;
    CASE_EXPECT_EQ(0, ch::io_stream_udp_get_loss_stats(conn, snapshot));
    return snapshot.packets[static_cast<size_t>(type)];
  }
};
}  // namespace

CASE_TEST(audp_delivery, negotiated_modes_with_missing_first_mid) {
  using cls = ch::io_stream_udp_packet_class;
  const std::string first(600, 'a'), second(200, 'b');
  for (uint32_t mode = 0; mode < 4; ++mode) {
    delivery_fixture f;
    bool connected = f.connect(mode, 0, false);
    CASE_EXPECT_TRUE(connected);
    if (!connected) return;
    // Select only the first business message by length. Baseline PROBEs occupy 1200 B.
    f.server.drop_data_min = 600;
    f.server.drop_data_max = 750;
    f.server.drop_next_short = 1;
    f.submit(first);
    f.submit(second);
    const bool reliable = (mode & 1) != 0;
    const size_t expected = reliable ? 2 : 1;
    UNITTEST_WAIT_UNTIL(&f.fixture.loop, f.server.messages.size() >= expected, 4000, 1) {}
    CASE_EXPECT_EQ(0U, f.server.drop_next_short);
    CASE_EXPECT_EQ(expected, f.server.messages.size());
    if (f.server.messages.size() != expected) return;
    if (reliable) {
      const bool unordered = (mode & 2) != 0;
      CASE_EXPECT_TRUE(f.server.messages[0] == (unordered ? second : first));
      CASE_EXPECT_TRUE(f.server.messages[1] == (unordered ? first : second));
      CASE_EXPECT_GT(f.sent(cls::retransmission).sent.packets, 0U);
    } else {
      CASE_EXPECT_TRUE(f.server.messages[0] == second);
      CASE_EXPECT_EQ(0U, f.sent(cls::retransmission).sent.packets);
    }
    CASE_EXPECT_EQ(2U, f.sent(cls::data).sent.packets);
  }
}

CASE_TEST(audp_delivery, reliable_unordered_credit_stall) {
  delivery_fixture f;
  const bool connected = f.connect(3, 0, false, 2);
  CASE_EXPECT_TRUE(connected);
  if (!connected) return;
  // At a 1200-byte MTU only the first message's tail falls in this range. Hold it across a retry.
  f.server.drop_data_min = 280;
  f.server.drop_data_max = 570;
  f.server.drop_next_short = (std::numeric_limits<size_t>::max)();
  const std::string first(1500, 'a'), second(64, 'b'), third(32, 'c');
  auto receive = f.listener->events.on_receive;
  f.listener->events.on_receive = [receive](const udp &conn, gsl::span<const unsigned char> bytes) {
    if (bytes[0] == 'a') CASE_EXPECT_EQ(2U, conn->delivery->retired);
    receive(conn, bytes);
  };
  const auto start = uv_hrtime();
  f.submit(first);
  f.submit(second);
  f.submit(third);
  UNITTEST_WAIT_UNTIL(&f.fixture.loop, !f.server.messages.empty(), 4000, 1) {}
  CASE_EXPECT_TRUE(f.server.messages == std::vector<std::string>{second});
  if (f.server.messages.size() != 1) return;
  const auto stalled = uv_hrtime();
  const auto before_retry = f.server.drop_next_short;
  UNITTEST_WAIT_UNTIL(&f.fixture.loop, f.server.drop_next_short < before_retry, 4000, 1) {}
  CASE_EXPECT_LT(f.server.drop_next_short, before_retry);
  CASE_EXPECT_EQ(0U, f.server.ready.front()->delivery->retired);
  CASE_EXPECT_EQ(2U, f.conn->delivery->credit.size());
  CASE_EXPECT_EQ(2U, f.conn->delivery->highest_started);
  f.server.drop_next_short = 0;
  UNITTEST_WAIT_UNTIL(&f.fixture.loop, f.conn->delivery->highest_started == 3, 4000, 1) {}
  const auto resumed = uv_hrtime();
  CASE_EXPECT_EQ(3U, f.conn->delivery->highest_started);
  UNITTEST_WAIT_UNTIL(&f.fixture.loop, f.conn->delivery->peer_retired == 3, 4000, 1) {}
  const std::vector<std::string> expected{second, first, third};
  CASE_EXPECT_TRUE(expected == f.server.messages);
  CASE_EXPECT_EQ(3U, f.conn->delivery->peer_retired);
  CASE_EXPECT_TRUE(f.conn->delivery->credit.empty());
  const auto elapsed = uv_hrtime() - start;
  CASE_MSG_INFO() << "credit stall us=" << (resumed - stalled) / 1000 << ", acknowledged payload B/s="
                  << (first.size() + second.size() + third.size()) * 1000000000ULL / elapsed << std::endl;
}

CASE_TEST(audp_delivery, xor_recovers_batched_messages_without_physical_ack) {
  using cls = ch::io_stream_udp_packet_class;
  delivery_fixture f;
  // One parity supplies the only lost source in this batch, with reliable retransmission disabled.
  bool connected = f.connect(2, 0.75, true);
  CASE_EXPECT_TRUE(connected);
  if (!connected) return;
  f.server.drop_next_short = 1;
  f.server.drop_data_min = 400;
  f.server.drop_data_max = 1150;
  std::vector<std::string> messages;
  for (unsigned i = 0; i < 16; ++i) {
    messages.emplace_back(24, static_cast<char>('A' + i));
    f.submit(messages.back());
  }
  UNITTEST_WAIT_UNTIL(&f.fixture.loop, f.server.messages.size() >= messages.size(), 4000, 1) {}
  CASE_EXPECT_TRUE(messages == f.server.messages);
  CASE_EXPECT_EQ(0U, f.server.drop_next_short);
  auto original = f.sent(cls::data);
  CASE_EXPECT_EQ(1U, original.sent.packets);
  CASE_EXPECT_EQ(0U, original.acked.packets);
  CASE_EXPECT_EQ(1U, f.sent(cls::fec).sent.packets);
  CASE_EXPECT_EQ(0U, f.sent(cls::retransmission).sent.packets);
  ch::io_stream_udp_loss_stats received, final_stats, later;
  CASE_EXPECT_EQ(0, ch::io_stream_udp_get_loss_stats(f.server.ready.front(), received));
  CASE_EXPECT_EQ(1U, received.recovered);
  CASE_EXPECT_EQ(messages.size(), received.delivered);
  CASE_EXPECT_EQ(0, ch::io_stream_udp_disconnect(f.conn));
  UNITTEST_WAIT_UNTIL(&f.fixture.loop, f.client.disconnected != 0, 1000, 1) {}
  CASE_EXPECT_EQ(0, ch::io_stream_udp_get_loss_stats(f.conn, final_stats));
  auto final_data = final_stats.packets[static_cast<size_t>(cls::data)];
  CASE_EXPECT_EQ(0U, final_data.pending.packets);
  CASE_EXPECT_EQ(1U, final_data.unknown.packets + final_data.declared_lost.packets);
  uv_update_time(&f.fixture.loop);
  CASE_EXPECT_EQ(0, ch::io_stream_udp_get_loss_stats(f.conn, later));
  CASE_EXPECT_EQ(final_stats.sampled_ms, later.sampled_ms);
}

CASE_TEST(audp_delivery, expired_session_stops_before_decryption) {
  delivery_fixture f;
  bool connected = f.connect(1, 0, false);
  CASE_EXPECT_TRUE(connected);
  if (!connected) return;
  auto s = f.conn->delivery;
  uint64_t deadline = s->started + ch::audp::kKeyLife;
  s->last_rx = s->last_progress = deadline - 1;
  std::vector<unsigned char> wire(128, 0);
  wire[0] = 0x40;
  std::copy(f.conn->info.local_cid.begin(), f.conn->info.local_cid.end(), wire.begin() + 1);
  const uint64_t before = s->failed_tags;
  s->receive(f.conn, wire, deadline);
  CASE_EXPECT_TRUE(f.conn->info.state == ch::io_stream_udp_state::closed);
  CASE_EXPECT_EQ(EN_ATBUS_ERR_CRYPTO_HANDSHAKE_SEQUENCE_EXPIRED, f.conn->close_reason);
  CASE_EXPECT_EQ(before, s->failed_tags);
}

CASE_TEST(audp_delivery, redundancy_ratio_and_cross_flush_groups) {
  using cls = ch::io_stream_udp_packet_class;
  struct ratio_case {
    double ratio;
    unsigned copies, group;
  };
  const ratio_case cases[] = {{-2, 0, 0},          {0, 0, 0},     {std::nextafter(1.0 / 256, 0.0), 0, 0},
                              {1.0 / 256, 0, 256}, {0.4, 0, 3},   {0.75, 0, 1},
                              {1, 1, 0},           {1.003, 1, 0}, {1.11, 1, 9},
                              {2.25, 2, 4}};
  for (const auto &value : cases) {
    delivery_fixture f;
    bool connected = f.connect(3, value.ratio, false);
    CASE_EXPECT_TRUE(connected);
    if (!connected) return;
    CASE_EXPECT_EQ(value.copies, f.conn->delivery->duplicates);
    CASE_EXPECT_EQ(value.group, f.conn->delivery->fec_count);
    if (value.group != 9) continue;
    // Preserve a partial group across flushes; duplicates never start another XOR group.
    for (size_t end : {size_t{5}, size_t{12}, size_t{18}}) {
      for (size_t i = f.server.messages.size(); i < end; ++i) f.submit(std::string(20, static_cast<char>('A' + i)));
      UNITTEST_WAIT_UNTIL(&f.fixture.loop, f.server.messages.size() >= end, 2000, 1) {}
      CASE_EXPECT_EQ(end, f.server.messages.size());
    }
    UNITTEST_WAIT_UNTIL(&f.fixture.loop, f.sent(cls::fec).sent.packets >= 2, 2000, 1) {}
    CASE_EXPECT_EQ(18U, f.sent(cls::data).sent.packets);
    CASE_EXPECT_EQ(18U, f.sent(cls::duplicate).sent.packets);
    CASE_EXPECT_EQ(2U, f.sent(cls::fec).sent.packets);
  }
  observer side{7};
  loop_fixture fixture;
  auto config = options(side);
  ch::io_stream_udp_socket_ptr socket;
  for (double value : {9.0, std::numeric_limits<double>::quiet_NaN(), std::numeric_limits<double>::infinity(),
                       -std::numeric_limits<double>::infinity()}) {
    config.redundancy = value;
    CASE_EXPECT_EQ(EN_ATBUS_ERR_PARAMS,
                   ch::io_stream_udp_bind(&fixture.channel, local_address(), config, events(side), socket));
    CASE_EXPECT_FALSE(static_cast<bool>(socket));
  }
}
