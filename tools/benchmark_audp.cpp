// Copyright 2026 atframework
// Loopback benchmark: benchmark_audp [messages] [sessions] [burst] [coalesce:0|1] [redundancy] [busy_us_per_32]
#include <algorithm>
#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>
#include "../src/detail/channel_io_stream_udp_internal.h"
#include "detail/libatbus_channel_export.h"

namespace ch = atbus::channel;
using session = ch::io_stream_udp_connection_ptr;

static double cpu_seconds() {
  uv_rusage_t usage{};
  uv_getrusage(&usage);
  return static_cast<double>(usage.ru_utime.tv_sec + usage.ru_stime.tv_sec) +
         static_cast<double>(usage.ru_utime.tv_usec + usage.ru_stime.tv_usec) / 1e6;
}

int main(int argc, char **argv) {
  const size_t count = argc > 1 ? std::strtoul(argv[1], nullptr, 10) : 4096;
  const size_t peers = argc > 2 ? std::strtoul(argv[2], nullptr, 10) : 1;
  const size_t burst = argc > 3 ? std::strtoul(argv[3], nullptr, 10) : 32;
  const bool coalesce = argc <= 4 || std::atoi(argv[4]) != 0;
  const double redundancy = argc > 5 ? std::strtod(argv[5], nullptr) : 0.125;
  const uint64_t busy_us = argc > 6 ? std::strtoul(argv[6], nullptr, 10) : 0;
  if (!count || count > 10000000 || !peers || peers > 32 || !burst || burst > count || busy_us > 100000) return 2;
  // The socket never leaves loopback. Generate a fresh shared credential for each run.
  ch::io_stream_udp_options options;
  options.crypto_context = atfw::util::crypto::dh::shared_context::create();
  if (!options.crypto_context || options.crypto_context->init("ecdh:X25519") != 0) return 2;
  options.access_tokens.resize(1, std::vector<unsigned char>(32));
  if (options.crypto_context->random(options.access_tokens[0].data(), 32) != 0) return 2;
  options.send_coalesce = coalesce;
  options.redundancy = redundancy;
  options.max_block = 1024;
  options.max_pending_per_source = options.max_pending_per_credential = peers;
  options.prepare_registration = [](atbus::protocol::register_data &reg) { reg.set_bus_id(1); };
  options.authorize = [](size_t key, bool, const atbus::protocol::register_data &reg) {
    return key == 0 && reg.bus_id() == 1;
  };
  uv_loop_t loop{};
  ch::io_stream_channel channel{};
  if (uv_loop_init(&loop) || ch::io_stream_init(&channel, &loop, nullptr)) return 2;
  ch::io_stream_udp_socket_ptr listener, dialer;
  size_t sent = 0;
  std::vector<session> ready;
  bool invalid = false;
  constexpr size_t block_size = 64;
  std::vector<uint64_t> submitted(count), first_send(count), latencies, timer_late;
  latencies.reserve(count);
  // Each accepted ID must reach its first DATA submission and then its sole delivery callback.
  std::vector<uint8_t> progress(count);
  ch::io_stream_udp_socket::observation observer;
  observer.first_submit = [&](gsl::span<const unsigned char> data, uint64_t when) {
    uint64_t id = 0;
    if (data.size() == block_size) std::memcpy(&id, data.data(), sizeof(id));
    if (data.size() != block_size || id >= sent || progress[static_cast<size_t>(id)] != 0) {
      invalid = true;
      return;
    }
    const size_t i = static_cast<size_t>(id);
    progress[i] = 1;
    first_send[i] = when - first_send[i];
  };
  observer.timer_lateness = [&](uint64_t ms) { timer_late.push_back(ms); };
  ch::channel_address_t local, target;
  std::vector<session> connections(peers);
  size_t redials = 0;
  ch::io_stream_udp_events events;
  events.on_ready = [&](const session &conn, const atbus::protocol::register_data &) { ready.push_back(conn); };
  events.on_disconnect = [&](const session &conn, ATBUS_ERROR_TYPE reason) {
    if (reason != EN_ATBUS_ERR_CRYPTO_HANDSHAKE_SEQUENCE_EXPIRED) return;
    auto slot = std::find(connections.begin(), connections.end(), conn);
    if (slot != connections.end()) {
      // Previously accepted messages keep their original ID. Only new submissions use the new CID.
      if (ch::io_stream_udp_connect(dialer, target, {}, *slot))
        invalid = true;
      else
        ++redials;
    }
  };
  events.on_receive = [&](const session &, gsl::span<const unsigned char> block) {
    uint64_t id;
    if (block.size() != block_size) {
      invalid = true;
      return;
    }
    std::memcpy(&id, block.data(), sizeof(id));
    if (id >= sent || progress[static_cast<size_t>(id)] != 1) {
      invalid = true;
      return;
    }
    progress[static_cast<size_t>(id)] = 2;
    latencies.push_back(uv_hrtime() - submitted[static_cast<size_t>(id)]);
    if (busy_us != 0 && latencies.size() % 32 == 0) {
      // Keep the loop thread in an application callback while protocol deadlines continue to elapse.
      const uint64_t until = uv_hrtime() + busy_us * 1000;
      while (uv_hrtime() < until) {
      }
    }
  };
  ch::make_address("audp://127.0.0.1:0", local);
  if (ch::io_stream_udp_bind(&channel, local, options, events, listener) ||
      ch::io_stream_udp_bind(&channel, local, options, events, dialer) || ch::io_stream_udp_listen(listener) ||
      ch::io_stream_udp_get_local_address(listener, target))
    return 1;
  for (auto &conn : connections)
    if (ch::io_stream_udp_connect(dialer, target, {}, conn)) return 1;
  uint64_t limit = uv_hrtime() + 10000000000ULL;
  while (ready.size() < 2 * peers && uv_hrtime() < limit) {
    uv_run(&loop, UV_RUN_NOWAIT);
    uv_sleep(1);
  }
  const uint64_t start = uv_hrtime();
  dialer->observer = listener->observer = &observer;
  const double start_cpu = cpu_seconds();
  std::array<unsigned char, block_size> block{};
  const bool connected = ready.size() == 2 * peers;
  limit = start + 60000000000ULL + static_cast<uint64_t>(count) * 100000 + (count / 32) * busy_us * 1000;
  while (!invalid && connected && latencies.size() < count && uv_hrtime() < limit) {
    // Keep at most one burst outstanding per session so the latency includes the local send queue.
    const size_t stop = std::min<size_t>(count, latencies.size() + burst * peers);
    while (sent < stop) {
      const uint64_t id = sent;
      std::memcpy(block.data(), &id, sizeof(id));
      submitted[sent] = uv_hrtime();
      const auto result = ch::io_stream_udp_send(connections[sent % peers], block.data(), block.size());
      if (result == EN_ATBUS_ERR_BUFF_LIMIT || result == EN_ATBUS_ERR_CLOSING || result == EN_ATBUS_ERR_NOT_INITED)
        break;
      if (result != EN_ATBUS_ERR_SUCCESS) {
        invalid = true;
        break;
      }
      first_send[sent] = uv_hrtime();
      ++sent;
    }
    uv_run(&loop, UV_RUN_NOWAIT);
    if (burst == 1 && latencies.size() == sent) uv_sleep(1);
  }
  const uint64_t elapsed = uv_hrtime() - start;
  dialer->observer = listener->observer = nullptr;
  const double cpu = cpu_seconds() - start_cpu;
  limit = uv_hrtime() + 2000000000ULL;
  while (std::any_of(ready.begin(), ready.end(), ch::io_stream_udp_has_pending_send) && uv_hrtime() < limit) {
    uv_run(&loop, UV_RUN_NOWAIT);
    uv_sleep(1);
  }
  uint64_t data = 0, fec = 0, ack = 0;
  for (const auto &conn : ready) {
    ch::io_stream_udp_loss_stats stats;
    ch::io_stream_udp_get_loss_stats(conn, stats);
    data += stats.packets[static_cast<size_t>(ch::io_stream_udp_packet_class::data)].sent.packets;
    fec += stats.packets[static_cast<size_t>(ch::io_stream_udp_packet_class::fec)].sent.packets;
    ack += stats.packets[static_cast<size_t>(ch::io_stream_udp_packet_class::ack_only)].sent.packets;
  }
  ch::io_stream_close(&channel);
  uv_loop_close(&loop);
  if (invalid || latencies.size() != count || timer_late.empty()) {
    std::fprintf(stderr, "ready=%zu/%zu delivered=%zu/%zu\n", ready.size(), 2 * peers, latencies.size(), count);
    return 1;
  }
  std::sort(latencies.begin(), latencies.end());
  std::sort(first_send.begin(), first_send.end());
  std::sort(timer_late.begin(), timer_late.end());
  const auto late = timer_late.end() - std::upper_bound(timer_late.begin(), timer_late.end(), uint64_t{0});
  uv_rusage_t resources{};
  uv_getrusage(&resources);
  std::printf(
      "messages=%zu sessions=%zu redials=%zu burst=%zu coalesce=%d redundancy=%g data=%llu fec=%llu "
      "ack_only=%llu elapsed_ms=%.2f cpu_s=%.3f peak_rss_kib=%llu delivery_p50_us=%.2f delivery_p99_us=%.2f "
      "first_submit_p50_us=%.2f first_submit_p99_us=%.2f busy_us_per_32=%llu timers=%zu late_timers=%zu "
      "timer_late_p99_ms=%llu timer_late_max_ms=%llu\n",
      count, peers, redials, burst, coalesce ? 1 : 0, redundancy, static_cast<unsigned long long>(data),
      static_cast<unsigned long long>(fec), static_cast<unsigned long long>(ack), static_cast<double>(elapsed) / 1e6,
      cpu, static_cast<unsigned long long>(resources.ru_maxrss), static_cast<double>(latencies[(count - 1) / 2]) / 1000,
      static_cast<double>(latencies[(count - 1) * 99 / 100]) / 1000,
      static_cast<double>(first_send[(count - 1) / 2]) / 1000,
      static_cast<double>(first_send[(count - 1) * 99 / 100]) / 1000, static_cast<unsigned long long>(busy_us),
      timer_late.size(), static_cast<size_t>(late),
      static_cast<unsigned long long>(timer_late[(timer_late.size() - 1) * 99 / 100]),
      static_cast<unsigned long long>(timer_late.back()));
}
