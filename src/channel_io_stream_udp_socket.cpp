// Copyright 2026 atframework
#include "detail/channel_io_stream_udp_internal.h"

#include <algorithm>
#include <atomic>
#include <cstring>
#include <utility>
#include "detail/audp_delivery.h"
#include "detail/audp_handshake.h"
#include "detail/channel_io_stream_internal.h"
#include "detail/libatbus_channel_export.h"
#include "detail/message_frame.h"

#ifndef _WIN32
#  include <netinet/in.h>
#endif
#ifdef __linux__
#  include <unistd.h>
#  include <fstream>
#endif

ATBUS_MACRO_NAMESPACE_BEGIN
namespace channel {
namespace {
constexpr size_t kMaxDatagram = 65535;
constexpr size_t kCallbackSegments = 32;
constexpr size_t kTickBatch = 64;
constexpr size_t kBudgetIntervalMs = 10;
constexpr size_t kIngressBytes = 4 * 1024 * 1024;
constexpr size_t kAdmissionMacs = 128;

static void resolve_defaults(io_stream_udp_options &options, const io_stream_channel &channel) {
  uint64_t receive_min = 0, handshake_seconds = 30, idle_seconds = 120;
#ifdef __linux__
  // These files belong to the socket's network namespace. Restricted containers can omit them.
  auto read = [](const char *file, uint64_t fallback) {
    uint64_t value;
    return std::ifstream(file) >> value && value > 0 ? value : fallback;
  };
  receive_min = read("/proc/sys/net/ipv4/udp_rmem_min", 0);
  const auto pages = read("/proc/sys/net/ipv4/udp_mem", 0);
  const long page_size = sysconf(_SC_PAGESIZE);
  if (page_size > 0 && pages > 0 && pages <= SIZE_MAX / static_cast<size_t>(page_size)) {
    options.receive_budget_bytes =
        (std::min)(options.receive_budget_bytes, static_cast<size_t>(pages) * static_cast<size_t>(page_size));
  }
  handshake_seconds = read("/proc/sys/net/netfilter/nf_conntrack_udp_timeout", handshake_seconds);
  idle_seconds = read("/proc/sys/net/netfilter/nf_conntrack_udp_timeout_stream", idle_seconds);
#endif
  if (!options.rx_bytes) {
    options.rx_bytes = static_cast<uint32_t>(
        std::min<uint64_t>((std::min)(options.receive_budget_bytes, static_cast<size_t>(UINT32_MAX)),
                           std::max<uint64_t>(2ULL * options.max_block, receive_min)));
    options.max_block = (std::min)(options.max_block, options.rx_bytes);
  }
  if (!options.handshake_timeout_ms) {
    const auto confirm_ms = std::chrono::duration_cast<std::chrono::milliseconds>(channel.conf.confirm_timeout).count();
    options.handshake_timeout_ms =
        static_cast<uint32_t>(std::min<uint64_t>(confirm_ms > 0 ? static_cast<uint64_t>(confirm_ms) : UINT32_MAX,
                                                 std::min<uint64_t>(UINT32_MAX / 1000, handshake_seconds) * 1000));
  }
  if (!options.idle_s) options.idle_s = static_cast<uint32_t>(std::min<uint64_t>(idle_seconds, UINT32_MAX));
}

// All APIs and callbacks for a channel run on the same loop thread. Hold the socket until
// both libuv handles have closed, even if the caller discarded its last reference.
using registry = std::map<const io_stream_connection *, io_stream_udp_socket_ptr>;
static registry &bindings() {
  static thread_local registry sockets;
  return sockets;
}

static const sockaddr *address(const sockaddr_storage &storage) { return reinterpret_cast<const sockaddr *>(&storage); }

static size_t address_size(int family) {
  return family == AF_INET ? sizeof(sockaddr_in) : family == AF_INET6 ? sizeof(sockaddr_in6) : 0;
}

static bool parse_address(const channel_address_t &input, sockaddr_storage &out) {
  if (input.scheme != "audp" || input.port < 0 || input.port > UINT16_MAX || input.host.empty()) {
    return false;
  }
  std::string host = input.host;
  if (host.size() >= 2 && host.front() == '[' && host.back() == ']') {
    host = host.substr(1, host.size() - 2);
  }
  return uv_ip4_addr(host.c_str(), input.port, reinterpret_cast<sockaddr_in *>(&out)) == 0 ||
         uv_ip6_addr(host.c_str(), input.port, reinterpret_cast<sockaddr_in6 *>(&out)) == 0;
}

static channel_address_t format_address(const sockaddr_storage &peer) {
  char text[INET6_ADDRSTRLEN] = {};
  int port = 0;
  if (peer.ss_family == AF_INET) {
    const auto &ip = reinterpret_cast<const sockaddr_in &>(peer);
    uv_ip4_name(&ip, text, sizeof(text));
    port = ntohs(ip.sin_port);
  } else {
    const auto &ip = reinterpret_cast<const sockaddr_in6 &>(peer);
    uv_ip6_name(&ip, text, sizeof(text));
    port = ntohs(ip.sin6_port);
  }
  channel_address_t result;
  std::string host = text;
  if (peer.ss_family == AF_INET6 && reinterpret_cast<const sockaddr_in6 &>(peer).sin6_scope_id) {
    host += "%" + std::to_string(reinterpret_cast<const sockaddr_in6 &>(peer).sin6_scope_id);
  }
  make_address("audp", peer.ss_family == AF_INET6 ? "[" + host + "]" : host, port, result);
  return result;
}

static ATBUS_ERROR_TYPE uv_error(io_stream_udp_socket &socket, int status) {
  socket.view.channel->error_code = status;
  switch (status) {
    case UV_EMSGSIZE:
      return EN_ATBUS_ERR_INVALID_SIZE;
    case UV_EAGAIN:
    case UV_ENOBUFS:
      return EN_ATBUS_ERR_BUFF_LIMIT;
    case UV_EADDRINUSE:
    case UV_EADDRNOTAVAIL:
      return EN_ATBUS_ERR_CHANNEL_ADDR_INVALID;
    default:
      return EN_ATBUS_ERR_EV_RUN;
  }
}

static bool enable_df(uv_udp_t &udp, int family) {
  uv_os_fd_t fd{};
  if (uv_fileno(reinterpret_cast<uv_handle_t *>(&udp), &fd) != 0) {
    return false;
  }
#ifdef _WIN32
  const auto sock = reinterpret_cast<SOCKET>(fd);
  const DWORD enable = 1;
  return setsockopt(sock, family == AF_INET ? IPPROTO_IP : IPPROTO_IPV6,
                    family == AF_INET ? IP_DONTFRAGMENT : IPV6_DONTFRAG, reinterpret_cast<const char *>(&enable),
                    sizeof(enable)) == 0;
#else
  int level = IPPROTO_IP, option = 0, value = 1;
  if (family == AF_INET6) {
#  if defined(IPV6_DONTFRAG)
    level = IPPROTO_IPV6;
    option = IPV6_DONTFRAG;
#  else
    return false;
#  endif
  } else {
#  if defined(IP_MTU_DISCOVER) && defined(IP_PMTUDISC_DO)
    option = IP_MTU_DISCOVER;
    value = IP_PMTUDISC_DO;
#  elif defined(IP_DONTFRAG)
    option = IP_DONTFRAG;
#  else
    return false;
#  endif
  }
  return setsockopt(fd, level, option, &value, sizeof(value)) == 0;
#endif
}

static void complete_connection(const io_stream_udp_socket_ptr &socket, const io_stream_udp_connection_ptr &conn) {
  if (conn->info.state != io_stream_udp_state::closed || conn->pending_sends != 0 || conn->finalized) {
    return;
  }
  conn->finalized = true;
  conn->finalized_ms = audp::now_ms(socket);
  conn->final_path_generation = conn->path->generation;
  audp::close_delivery(conn, conn->finalized_ms);
  conn->handshake.reset();
  if (std::exchange(conn->notify_close, false) && socket->events.on_disconnect) {
    io_stream_flag_guard guard(socket->view.channel->flags, io_stream_channel::flag_t::kInCallback);
    socket->events.on_disconnect(conn, conn->close_reason);
  }
}

static void handle_closed(uv_handle_t *handle) {
  auto *raw = static_cast<io_stream_udp_socket *>(handle->data);
  if (--raw->handles != 0) {
    return;
  }
  auto socket = bindings().at(&raw->view);
  bindings().erase(&raw->view);
  auto *parent = raw->view.channel;
  io_stream_flag_guard guard(parent->flags, io_stream_channel::flag_t::kInCallback);
  raw->view.status = io_stream_connection::status_t::kDisconnected;
  if (raw->published && raw->events.on_close) {
    raw->events.on_close(socket);
  }
  raw->events = {};
  raw->options = {};
  raw->listener.reset();
  raw->view.channel = nullptr;
  ATBUS_CHANNEL_REQ_END(parent);
}

static void arm_timer(const io_stream_udp_socket_ptr &socket);

static void update_deadline(io_stream_udp_socket &socket, const io_stream_udp_connection_ptr &conn) {
  const auto next = (std::min)(conn->handshake_deadline, conn->delivery_deadline);
  if (conn->scheduled) {
    if ((*conn->scheduled)->first == next && conn->info.state != io_stream_udp_state::closed) {
      return;
    }
    socket.deadlines.erase(*conn->scheduled);
    conn->scheduled.reset();
  }
  if (next != audp::no_deadline && conn->info.state != io_stream_udp_state::closed) {
    conn->scheduled = socket.deadlines.emplace(next, conn);
  }
}

static void timer_fired(uv_timer_t *handle) {
  auto *raw = static_cast<io_stream_udp_socket *>(handle->data);
  auto socket = bindings().at(&raw->view);
  io_stream_flag_guard guard(raw->view.channel->flags, io_stream_channel::flag_t::kInCallback);
  const uint64_t armed = raw->armed_at;
  raw->armed_at = audp::no_deadline;
  if (!io_stream_owns_process(*raw->view.channel)) return;
  const uint64_t now = audp::now_ms(socket);
  if (raw->observer && armed != audp::no_deadline) raw->observer->timer_lateness(now > armed ? now - armed : 0);
  // A due connection can reschedule itself immediately. Give every other due CID a turn first.
  std::vector<io_stream_udp_connection_ptr> ready;
  while (!raw->deadlines.empty() && raw->deadlines.begin()->first <= now && ready.size() < kTickBatch) {
    ready.push_back(raw->deadlines.begin()->second);
    ready.back()->scheduled.reset();
    raw->deadlines.erase(raw->deadlines.begin());
  }
  for (const auto &conn : ready) {
    if (conn->info.state == io_stream_udp_state::closed) {
      continue;
    }
    const bool handshake_due = conn->handshake_deadline <= now, delivery_due = conn->delivery_deadline <= now;
    if (handshake_due) {
      conn->handshake_deadline = audp::no_deadline;
    }
    if (delivery_due) {
      conn->delivery_deadline = audp::no_deadline;
    }
    if (handshake_due) {
      audp::tick_handshake(conn, now);
    }
    if (delivery_due && conn->info.state != io_stream_udp_state::closed) {
      audp::tick_delivery(conn, now);
    }
    update_deadline(*raw, conn);
  }
  arm_timer(socket);
}

static void arm_timer(const io_stream_udp_socket_ptr &socket) {
  if (socket->closing) {
    return;
  }
  if (socket->deadlines.empty()) {
    uv_timer_stop(&socket->timer);
    socket->armed_at = audp::no_deadline;
    return;
  }
  const auto first = socket->deadlines.begin()->first;
  if (socket->armed_at <= first) {
    return;
  }
  const auto now = audp::now_ms(socket);
  socket->armed_at = first;
  uv_timer_start(&socket->timer, timer_fired, first > now ? first - now : 0, 0);
}

static void schedule(const io_stream_udp_connection_ptr &conn, uint64_t &slot, uint64_t when) {
  auto socket = conn->socket.lock();
  if (!socket || socket->closing || conn->info.state == io_stream_udp_state::closed) {
    return;
  }
  slot = when;
  update_deadline(*socket, conn);
  arm_timer(socket);
}

static ATBUS_ERROR_TYPE make_connection(const io_stream_udp_socket_ptr &socket, const io_stream_udp_cid &local,
                                        const sockaddr_storage &peer, bool outgoing,
                                        io_stream_udp_connection_ptr &out) {
  if (socket->closing || socket->connections.size() >= socket->options.max_connections ||
      socket->connections.size() >= socket->options.receive_budget_bytes / socket->options.rx_bytes ||
      socket->connections.count(local) != 0) {
    return EN_ATBUS_ERR_BUFF_LIMIT;
  }
  if (!outgoing) {
    size_t pending = 0;
    for (const auto &item : socket->connections) {
      const auto &info = item.second->info;
      if (!info.outgoing && info.state == io_stream_udp_state::pending && ++pending >= socket->options.max_pending) {
        return EN_ATBUS_ERR_BUFF_LIMIT;
      }
    }
  }
  auto conn = std::make_shared<io_stream_udp_connection>();
  conn->socket = socket;
  conn->info.local_cid = local;
  conn->info.outgoing = outgoing;
  conn->info.can_probe_mtu = socket->can_probe_mtu;
  conn->info.socket_receive_buffer_bytes = socket->options.socket_receive_buffer_bytes;
  conn->info.socket_send_buffer_bytes = socket->options.socket_send_buffer_bytes;
  conn->notify_close = !outgoing;
  conn->info.peer_address = format_address(peer);
  conn->peer = peer;
  auto &weak_path = socket->paths[conn->info.peer_address.address];
  conn->path = weak_path.lock();
  if (!conn->path || conn->path->exhausted) {
    // IDs appear in snapshots after the socket is gone. Never reuse an ID on wraparound.
    static std::atomic<uint64_t> next_id{1};
    auto id = next_id.load(std::memory_order_relaxed);
    while (id != 0 && !next_id.compare_exchange_weak(id, id + 1, std::memory_order_relaxed)) {
    }
    if (id == 0) {
      socket->paths.erase(conn->info.peer_address.address);
      return EN_ATBUS_ERR_BUFF_LIMIT;
    }
    conn->path = std::make_shared<audp::delivery_path>();
    conn->path->id = id;
    weak_path = conn->path;
    if (socket->can_probe_mtu) {
      conn->path->probe_ceiling = (std::min)(socket->options.max_udp, peer.ss_family == AF_INET6 ? 8952U : 8972U);
    }
  }
  socket->connections.emplace(local, conn);
  out = std::move(conn);
  return EN_ATBUS_ERR_SUCCESS;
}

// A callback can build a scatter/gather datagram from input and scratch. Materialize it only
// when it changes the buffer layout; pending libuv requests take their own copy below.
static ATBUS_ERROR_TYPE transform(io_stream_udp_socket &socket, const sockaddr_storage &peer,
                                  io_stream_udp_packet_callback_t callback, size_t limit,
                                  gsl::span<const unsigned char> &bytes, std::vector<unsigned char> &storage) {
  if (callback == nullptr) {
    return bytes.size() <= limit ? EN_ATBUS_ERR_SUCCESS : EN_ATBUS_ERR_INVALID_SIZE;
  }
  std::array<io_stream_udp_buffer, kCallbackSegments> descriptors{};
  // Swap the scratch out while the callback runs. Reentrant sends get a separate workspace.
  struct workspace_lease {
    std::vector<char> &cache;
    std::vector<char> bytes;
    ~workspace_lease() { bytes.swap(cache); }
  } workspace{socket.callback_scratch, {}};
  workspace.bytes.swap(socket.callback_scratch);
  workspace.bytes.resize(kMaxDatagram);
  io_stream_udp_buffer segment{reinterpret_cast<const char *>(bytes.data()), bytes.size()};
  io_stream_udp_datagram input{socket.view.channel, &socket.view, {&segment, 1}, address(peer)};
  auto output = input;
  io_stream_udp_packet_scratch scratch{descriptors, workspace.bytes};
  io_stream_flag_guard guard(socket.view.channel->flags, io_stream_channel::flag_t::kInCallback);
  const auto error = callback(input, output, scratch, socket.options.packet_callbacks.user_data);
  if (error != EN_ATBUS_ERR_SUCCESS || socket.closing) {
    return socket.closing ? EN_ATBUS_ERR_CLOSING : error;
  }
  if (output.addr != input.addr || output.channel != input.channel || output.connection != input.connection ||
      output.bufs.empty() || output.bufs.size() > descriptors.size()) {
    return EN_ATBUS_ERR_PARAMS;
  }
  size_t total = 0;
  for (const auto &buf : output.bufs) {
    if (buf.len > limit - total || (buf.base == nullptr && buf.len != 0)) {
      return EN_ATBUS_ERR_INVALID_SIZE;
    }
    total += buf.len;
  }
  if (total == 0) {
    return EN_ATBUS_ERR_INVALID_SIZE;
  }
  if (output.bufs.size() == 1 && total <= bytes.size()) {
    const auto offset = reinterpret_cast<uintptr_t>(output.bufs[0].base) - reinterpret_cast<uintptr_t>(segment.base);
    if (offset <= bytes.size() - total) {
      bytes = bytes.subspan(offset, total);
      return EN_ATBUS_ERR_SUCCESS;
    }
  }
  storage.reserve(total);
  for (const auto &buf : output.bufs) {
    if (buf.len != 0) {
      storage.insert(storage.end(), buf.base, buf.base + buf.len);
    }
  }
  bytes = storage;
  return EN_ATBUS_ERR_SUCCESS;
}

struct pending_send {
  io_stream_udp_counter *long_counter = nullptr;
  size_t protocol_size = 0;
  uv_udp_send_t request{};
  io_stream_udp_socket_ptr socket;
  io_stream_udp_connection_ptr owner;
  std::optional<uint32_t> pn;
  sockaddr_storage peer;
  std::vector<unsigned char> bytes;
};

static void sent(uv_udp_send_t *request, int status) {
  std::unique_ptr<pending_send> send(static_cast<pending_send *>(request->data));
  if (status == 0 && send->long_counter) {
    ++send->long_counter->packets;
    send->long_counter->bytes += send->protocol_size;
  }
  send->socket->pending_bytes -= send->bytes.size();
  if (send->owner) {
    --send->owner->pending_sends;
    io_stream_flag_guard guard(send->socket->view.channel->flags, io_stream_channel::flag_t::kInCallback);
    if (send->pn) {
      audp::delivery_send_complete(send->owner, *send->pn,
                                   status < 0 ? uv_error(*send->socket, status) : EN_ATBUS_ERR_SUCCESS,
                                   audp::now_ms(send->socket));
    }
    complete_connection(send->socket, send->owner);
  }
}

static void alloc(uv_handle_t *handle, size_t, uv_buf_t *out) {
  auto *socket = static_cast<io_stream_udp_socket *>(handle->data);
  *out = uv_buf_init(socket->receive_buffer.data(), static_cast<unsigned int>(socket->receive_buffer.size()));
}

static void received(uv_udp_t *handle, ssize_t count, const uv_buf_t *buf, const sockaddr *peer, unsigned flags) {
  auto *raw = static_cast<io_stream_udp_socket *>(handle->data);
  if (count <= 0 || peer == nullptr || raw->closing || (flags & UV_UDP_PARTIAL) != 0 ||
      address_size(peer->sa_family) == 0 || !io_stream_owns_process(*raw->view.channel)) {
    return;
  }
  auto socket = bindings().at(&raw->view);
  io_stream_flag_guard guard(raw->view.channel->flags, io_stream_channel::flag_t::kInCallback);
  auto now = audp::now_ms(socket);
  if (now - raw->ingress_start >= kBudgetIntervalMs) {
    raw->ingress_start = now;
    raw->ingress_bytes = raw->ingress_macs = raw->session_macs = 0;
  }
  auto size = static_cast<size_t>(count);
  if (size > kIngressBytes - raw->ingress_bytes) {
    return;
  }
  raw->ingress_bytes += size;
  sockaddr_storage remote{};
  std::memcpy(&remote, peer, address_size(peer->sa_family));
  gsl::span<const unsigned char> wire{reinterpret_cast<const unsigned char *>(buf->base), size};
  std::vector<unsigned char> transformed;
  if (transform(*raw, remote, raw->options.packet_callbacks.unpack, raw->options.max_udp, wire, transformed) !=
          EN_ATBUS_ERR_SUCCESS ||
      wire.empty()) {
    return;
  }
  io_stream_udp_cid id;
  const bool short_header = wire[0] == 0x40;
  if (short_header) {
    if (wire.size() <= 21 + 16) {
      return;
    }
    std::memcpy(id.data(), wire.data() + 1, id.size());
  } else {
    constexpr char magic[] = "ATBUSUDP\x01";
    constexpr size_t magic_size = sizeof(magic) - 1;
    if (wire.size() <= magic_size || wire.size() > 1200 || std::memcmp(wire.data(), magic, magic_size) != 0) {
      return;
    }
    gsl::span<const unsigned char> header;
    protocol::message_head route;
    if (detail::split_message_head(wire.subspan(magic_size), 256, header) == 0 ||
        !route.ParseFromArray(header.data(), static_cast<int>(header.size())) ||
        route.audp().destination_cid().size() != id.size()) {
      return;
    }
    std::memcpy(id.data(), route.audp().destination_cid().data(), id.size());
  }
  auto found = raw->connections.find(id);
  io_stream_udp_connection_ptr conn;
  if (found != raw->connections.end()) {
    conn = found->second;
    if (!audp::same_peer(conn->peer, remote)) {
      return;
    }
  }
  if (short_header) {
    if (conn && conn->handshake_deadline <= now) {
      audp::schedule_handshake(conn, audp::no_deadline);
      audp::tick_handshake(conn, now);
    }
    if (conn && conn->info.state != io_stream_udp_state::closed && conn->delivery) {
      audp::receive_short(conn, wire);
    }
  } else {
    if (!conn) {
      const size_t candidates = raw->options.access_tokens.size();
      if (!raw->listening || candidates > (std::max)(kAdmissionMacs, candidates) - raw->ingress_macs) {
        return;
      }
      raw->ingress_macs += raw->options.access_tokens.size();
    } else {
      // Reserve independent MAC work for replies on live CIDs during an admission burst.
      if (raw->session_macs >= kAdmissionMacs) return;
      ++raw->session_macs;
    }
    audp::receive_long(socket, conn, remote, wire, size);
  }
}
}  // namespace

namespace audp {
uint64_t now_ms(const io_stream_udp_socket_ptr &socket) { return uv_now(socket->udp.loop); }

bool same_peer(const sockaddr_storage &a, const sockaddr_storage &b) {
  if (a.ss_family != b.ss_family) {
    return false;
  }
  if (a.ss_family == AF_INET) {
    const auto &x = reinterpret_cast<const sockaddr_in &>(a), &y = reinterpret_cast<const sockaddr_in &>(b);
    return x.sin_port == y.sin_port && x.sin_addr.s_addr == y.sin_addr.s_addr;
  }
  const auto &x = reinterpret_cast<const sockaddr_in6 &>(a), &y = reinterpret_cast<const sockaddr_in6 &>(b);
  return a.ss_family == AF_INET6 && x.sin6_port == y.sin6_port && x.sin6_scope_id == y.sin6_scope_id &&
         std::memcmp(&x.sin6_addr, &y.sin6_addr, sizeof(x.sin6_addr)) == 0;
}

ATBUS_ERROR_TYPE make_incoming(const io_stream_udp_socket_ptr &socket, const io_stream_udp_cid &local,
                               const sockaddr_storage &peer, io_stream_udp_connection_ptr &out) {
  return make_connection(socket, local, peer, false, out);
}

ATBUS_ERROR_TYPE send_datagram(const io_stream_udp_socket_ptr &socket, const sockaddr_storage &peer,
                               gsl::span<const unsigned char> wire, size_t max_wire_size,
                               const io_stream_udp_connection_ptr &owner, std::optional<uint32_t> pn, bool registration,
                               bool *queued) {
  if (queued) *queued = false;
  if (socket->closing) {
    return EN_ATBUS_ERR_CLOSING;
  }
  std::vector<unsigned char> buffer;
  const size_t protocol_size = wire.size();
  auto *counter = pn ? nullptr : (registration ? &socket->stats.sent_registration : &socket->stats.sent_initial);
  const auto result = transform(*socket, peer, socket->options.packet_callbacks.pack,
                                (std::min)(max_wire_size, kMaxDatagram), wire, buffer);
  if (result != EN_ATBUS_ERR_SUCCESS) {
    return result;
  }
  if (owner && owner->info.state == io_stream_udp_state::closed) return EN_ATBUS_ERR_CHANNEL_CLOSING;
  uv_buf_t native = uv_buf_init(reinterpret_cast<char *>(const_cast<unsigned char *>(wire.data())),
                                static_cast<unsigned int>(wire.size()));
  // Preserve submission order behind a queued send (including writes made by a packet adapter).
  const int status =
      uv_udp_get_send_queue_count(&socket->udp) ? UV_EAGAIN : uv_udp_try_send(&socket->udp, &native, 1, address(peer));
  if (status == static_cast<int>(wire.size()) && counter) {
    ++counter->packets;
    counter->bytes += protocol_size;
  }
  if (status != UV_EAGAIN) {
    return status == static_cast<int>(wire.size()) ? EN_ATBUS_ERR_SUCCESS : uv_error(*socket, status);
  }
  if (wire.size() > socket->options.send_queue_bytes - socket->pending_bytes) {
    return EN_ATBUS_ERR_BUFF_LIMIT;
  }
  auto send = std::make_unique<pending_send>();
  send->long_counter = counter;
  send->protocol_size = protocol_size;
  send->socket = socket;
  send->owner = owner;
  send->pn = pn;
  send->peer = peer;
  send->request.data = send.get();
  if (buffer.empty()) {
    send->bytes.assign(wire.begin(), wire.end());
  } else {
    send->bytes = std::move(buffer);
  }
  native.base = reinterpret_cast<char *>(send->bytes.data());
  const int result_code = uv_udp_send(&send->request, &socket->udp, &native, 1, address(send->peer), sent);
  if (result_code != 0) {
    return uv_error(*socket, result_code);
  }
  if (queued) *queued = true;
  socket->pending_bytes += send->bytes.size();
  if (owner) {
    ++owner->pending_sends;
  }
  send.release();
  return EN_ATBUS_ERR_SUCCESS;
}

void schedule_handshake(const io_stream_udp_connection_ptr &conn, uint64_t when) {
  schedule(conn, conn->handshake_deadline, when);
}
void schedule_delivery(const io_stream_udp_connection_ptr &conn, uint64_t when) {
  schedule(conn, conn->delivery_deadline, when);
}

void finish(io_stream_udp_connection_ptr conn, ATBUS_ERROR_TYPE reason) {
  if (conn->info.state == io_stream_udp_state::closed) {
    return;
  }
  auto socket = conn->socket.lock();
  conn->info.state = io_stream_udp_state::closed;
  conn->public_credential = socket->credential_indices.at(conn->info.credential_index);
  conn->info.path_mtu = conn->path->mtu;
  conn->close_reason = reason;
  update_deadline(*socket, conn);
  socket->connections.erase(conn->info.local_cid);
  auto path = socket->paths.find(conn->info.peer_address.address);
  if (path != socket->paths.end() && path->second.lock() == conn->path &&
      std::none_of(socket->connections.begin(), socket->connections.end(),
                   [&](const auto &item) { return item.second->path == conn->path; })) {
    socket->paths.erase(path);
  }
  arm_timer(socket);
  complete_connection(socket, conn);
}
}  // namespace audp

uint64_t io_stream_udp_socket::next_message_sequence() {
  if (options.allocate_message_sequence) return options.allocate_message_sequence();
  return detail::allocate_sequence([this] { return ++last_message_sequence; });
}

ATBUS_MACRO_API ATBUS_ERROR_TYPE io_stream_udp_bind(io_stream_channel *channel, const channel_address_t &local,
                                                    const io_stream_udp_options &requested,
                                                    const io_stream_udp_events &events, io_stream_udp_socket_ptr &out) {
  if (channel == nullptr) return EN_ATBUS_ERR_PARAMS;
  if (!io_stream_owns_process(*channel)) return EN_ATBUS_ERR_ACCESS_DENY;
  auto socket = std::make_shared<io_stream_udp_socket>();
  auto &options = socket->options;
  options = requested;
  sockaddr_storage local_ip{};
  if (!parse_address(local, local_ip)) return EN_ATBUS_ERR_CHANNEL_ADDR_INVALID;
  if (!options.max_udp) options.max_udp = local_ip.ss_family == AF_INET6 ? 1452 : 1472;
  resolve_defaults(options, *channel);
  if (!options.crypto_context || !options.prepare_registration || !options.authorize || options.access_tokens.empty() ||
      options.max_pending == 0 || options.max_connections == 0 || options.max_udp < 1200 || options.max_udp > 8972 ||
      options.max_block == 0 || options.max_block > options.rx_bytes || options.rx_mids == 0 ||
      options.rx_mids > UINT16_MAX || options.send_queue_bytes == 0 ||
      options.rx_bytes > options.receive_budget_bytes || !options.max_pending_per_source ||
      !options.max_pending_per_credential || options.socket_receive_buffer_bytes < 0 ||
      options.socket_send_buffer_bytes < 0 || !audp::valid_redundancy(options.redundancy)) {
    return EN_ATBUS_ERR_PARAMS;
  }
  if (ATBUS_CHANNEL_IOS_CHECK_FLAG(channel->flags, io_stream_channel::flag_t::kClosing)) {
    return EN_ATBUS_ERR_CLOSING;
  }
  std::vector<std::vector<size_t>> sources;
  options.access_tokens.clear();
  for (size_t i = 0; i < requested.access_tokens.size(); ++i) {
    const auto &token = requested.access_tokens[i];
    if (token.size() < 32) return EN_ATBUS_ERR_PARAMS;
    auto found = std::find(options.access_tokens.begin(), options.access_tokens.end(), token);
    if (found == options.access_tokens.end()) {
      if (options.access_tokens.size() >= options.access_token_max_number) return EN_ATBUS_ERR_PARAMS;
      socket->credential_indices.push_back(i);
      sources.push_back({i});
      options.access_tokens.push_back(token);
    } else {
      sources[static_cast<size_t>(found - options.access_tokens.begin())].push_back(i);
    }
  }
  if (options.access_tokens.size() != requested.access_tokens.size()) {
    // Conflicting grants for the same secret must never broaden admission.
    options.authorize = [authorize = requested.authorize, sources = std::move(sources)](
                            size_t key, bool incoming, const protocol::register_data &reg) {
      return std::all_of(sources.at(key).begin(), sources.at(key).end(),
                         [&](size_t original) { return authorize(original, incoming, reg); });
    };
  }
  auto *loop = io_stream_get_loop(channel);
  if (loop == nullptr) {
    return EN_ATBUS_ERR_NOT_INITED;
  }
  socket->events = events;
  socket->family = local_ip.ss_family;
  socket->view.channel = channel;
  int status = uv_udp_init(loop, &socket->udp);
  if (status != 0) {
    return uv_error(*socket, status);
  }
  socket->udp.data = socket.get();
  socket->handles = 1;
  bindings().emplace(&socket->view, socket);
  ATBUS_CHANNEL_REQ_START(channel);
  status = uv_udp_bind(&socket->udp, address(local_ip), local_ip.ss_family == AF_INET6 ? UV_UDP_IPV6ONLY : 0);
  if (status == 0) {
    auto handle = reinterpret_cast<uv_handle_t *>(&socket->udp);
    auto buffer_size = [&](int &size, decltype(&uv_recv_buffer_size) configure) {
      int rc = size ? configure(handle, &size) : 0;
      size = 0;
      return rc == 0 ? configure(handle, &size) : rc;
    };
    status = buffer_size(options.socket_receive_buffer_bytes, uv_recv_buffer_size);
    if (status == 0) status = buffer_size(options.socket_send_buffer_bytes, uv_send_buffer_size);
  }
  if (status == 0) {
    int len = sizeof(local_ip);
    status = uv_udp_getsockname(&socket->udp, reinterpret_cast<sockaddr *>(&local_ip), &len);
  }
  if (status == 0) {
    status = uv_timer_init(loop, &socket->timer);
    if (status == 0) {
      socket->timer.data = socket.get();
      ++socket->handles;
      socket->receive_buffer.resize(options.packet_callbacks.unpack == nullptr ? options.max_udp : kMaxDatagram);
      status = uv_udp_recv_start(&socket->udp, alloc, received);
    }
  }
  if (status != 0) {
    auto result = uv_error(*socket, status);
    io_stream_udp_close(socket);
    return result;
  }
  socket->can_probe_mtu = enable_df(socket->udp, local_ip.ss_family);
  socket->local_address = format_address(local_ip);
  socket->view.addr = socket->local_address;
  socket->view.status = io_stream_connection::status_t::kConnected;
  socket->published = true;
  out = std::move(socket);
  return EN_ATBUS_ERR_SUCCESS;
}

ATBUS_MACRO_API ATBUS_ERROR_TYPE io_stream_udp_get_local_address(const io_stream_udp_socket_ptr &socket,
                                                                 channel_address_t &out) {
  if (!socket) {
    return EN_ATBUS_ERR_PARAMS;
  }
  out = socket->local_address;
  return EN_ATBUS_ERR_SUCCESS;
}

ATBUS_MACRO_API ATBUS_ERROR_TYPE io_stream_udp_get_socket_stats(const io_stream_udp_socket_ptr &socket,
                                                                io_stream_udp_socket_stats &out) {
  if (!socket) return EN_ATBUS_ERR_PARAMS;
  out = socket->stats;
  return EN_ATBUS_ERR_SUCCESS;
}

ATBUS_MACRO_API adapter::udp_t *io_stream_udp_get_native_handle(const io_stream_connection *view) {
  auto it = bindings().find(view);
  return it != bindings().end() && !it->second->closing ? &it->second->udp : nullptr;
}

ATBUS_MACRO_API ATBUS_ERROR_TYPE io_stream_udp_listen(const io_stream_udp_socket_ptr &socket) {
  if (!socket || socket->closing || !io_stream_owns_process(*socket->view.channel)) {
    return EN_ATBUS_ERR_CHANNEL_CLOSING;
  }
  socket->listening = true;
  return EN_ATBUS_ERR_SUCCESS;
}

ATBUS_MACRO_API ATBUS_ERROR_TYPE io_stream_udp_connect(const io_stream_udp_socket_ptr &binding,
                                                       const channel_address_t &peer,
                                                       const io_stream_udp_connect_options &options,
                                                       io_stream_udp_connection_ptr &out) {
  auto socket = binding;
  if (!socket || socket->closing || !io_stream_owns_process(*socket->view.channel)) {
    return EN_ATBUS_ERR_CHANNEL_CLOSING;
  }
  sockaddr_storage remote{};
  if (peer.port == 0 || !parse_address(peer, remote) || remote.ss_family != socket->family) {
    return EN_ATBUS_ERR_CHANNEL_ADDR_INVALID;
  }
  uv_update_time(socket->udp.loop);
  io_stream_udp_cid local{};
  constexpr size_t kCollisionAttempts = 16;
  for (size_t i = 0; i < kCollisionAttempts; ++i) {
    if (socket->options.crypto_context->random(local.data(), local.size()) != 0) {
      return EN_ATBUS_ERR_CRYPTO_ENCRYPT;
    }
    if (local == io_stream_udp_cid{} || socket->connections.count(local) != 0 || audp::reserved_cid(socket, local)) {
      continue;
    }
    io_stream_udp_connection_ptr conn;
    auto result = make_connection(socket, local, remote, true, conn);
    if (result != EN_ATBUS_ERR_SUCCESS) {
      return result;
    }
    conn->options = options;
    conn->info.flags = options.flags;
    result = audp::begin_handshake(conn);
    if (result != EN_ATBUS_ERR_SUCCESS) {
      audp::finish(conn, result);
      return result;
    }
    conn->notify_close = true;
    out = std::move(conn);
    return EN_ATBUS_ERR_SUCCESS;
  }
  return EN_ATBUS_ERR_BUFF_LIMIT;
}

ATBUS_MACRO_API ATBUS_ERROR_TYPE io_stream_udp_find_connection(const io_stream_udp_socket_ptr &socket,
                                                               const io_stream_udp_cid &id,
                                                               io_stream_udp_connection_ptr &out) {
  if (!socket || socket->closing) {
    return EN_ATBUS_ERR_CHANNEL_CLOSING;
  }
  auto it = socket->connections.find(id);
  if (it == socket->connections.end()) {
    return EN_ATBUS_ERR_ATNODE_NOT_FOUND;
  }
  out = it->second;
  return EN_ATBUS_ERR_SUCCESS;
}

ATBUS_MACRO_API ATBUS_ERROR_TYPE io_stream_udp_get_connection_info(const io_stream_udp_connection_ptr &conn,
                                                                   io_stream_udp_connection_info &out) {
  if (!conn) {
    return EN_ATBUS_ERR_PARAMS;
  }
  out = conn->info;
  if (conn->info.state == io_stream_udp_state::closed) {
    out.credential_index = conn->public_credential;
  } else if (auto socket = conn->socket.lock()) {
    out.credential_index = socket->credential_indices.at(out.credential_index);
    out.path_mtu = conn->path->mtu;
  }
  return EN_ATBUS_ERR_SUCCESS;
}

ATBUS_MACRO_API ATBUS_ERROR_TYPE io_stream_udp_send(const io_stream_udp_connection_ptr &handle, const void *data,
                                                    size_t len) {
  auto conn = handle;
  if (!conn || data == nullptr || len == 0) {
    return EN_ATBUS_ERR_PARAMS;
  }
  if (conn->info.state != io_stream_udp_state::ready) {
    return conn->info.state == io_stream_udp_state::closed ? EN_ATBUS_ERR_CHANNEL_CLOSING : EN_ATBUS_ERR_NOT_INITED;
  }
  auto socket = conn->socket.lock();
  if (!socket || !io_stream_owns_process(*socket->view.channel)) return EN_ATBUS_ERR_CHANNEL_CLOSING;
  return audp::enqueue(conn, {static_cast<const unsigned char *>(data), len});
}

ATBUS_MACRO_API bool io_stream_udp_has_pending_send(const io_stream_udp_connection_ptr &conn) {
  return conn && (conn->pending_sends != 0 || audp::has_pending_delivery(conn));
}

ATBUS_MACRO_API ATBUS_ERROR_TYPE io_stream_udp_disconnect(const io_stream_udp_connection_ptr &conn) {
  if (!conn) {
    return EN_ATBUS_ERR_PARAMS;
  }
  audp::finish(conn, EN_ATBUS_ERR_SUCCESS);
  return EN_ATBUS_ERR_SUCCESS;
}

ATBUS_MACRO_API ATBUS_ERROR_TYPE io_stream_udp_close(const io_stream_udp_socket_ptr &binding) {
  auto socket = binding;
  if (!socket) {
    return EN_ATBUS_ERR_PARAMS;
  }
  if (socket->closing) {
    return EN_ATBUS_ERR_SUCCESS;
  }
  socket->closing = true;
  uv_udp_recv_stop(&socket->udp);
  while (!socket->connections.empty()) {
    auto conn = socket->connections.begin()->second;
    audp::finish(conn, EN_ATBUS_ERR_CHANNEL_CLOSING);
  }
  uv_close(reinterpret_cast<uv_handle_t *>(&socket->udp), handle_closed);
  if (socket->handles == 2) {
    uv_close(reinterpret_cast<uv_handle_t *>(&socket->timer), handle_closed);
  }
  return EN_ATBUS_ERR_SUCCESS;
}

void io_stream_close_udp_sockets(io_stream_channel *channel) {
  for (const auto &entry : bindings()) {
    if (entry.second->view.channel == channel) {
      io_stream_udp_close(entry.second);
    }
  }
}
}  // namespace channel
ATBUS_MACRO_NAMESPACE_END
