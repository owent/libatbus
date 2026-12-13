// Copyright 2026 atframework
// Node-level TCP stream benchmark receiver.
//
// Listens on an atbus node endpoint and counts data-transform messages sent by
// benchmark_node_stream_send. Writes periodic samples and final statistics as
// JSON so a runner script can collect QPS, throughput, CPU time and peak RSS.
// A sample is normally one second; each one also carries the real time it covers
// ("interval"), because the stat timer can only fire when the event loop gets to
// run and a busy loop delays it.
//
// usage: benchmark_node_stream_recv <listen_addr> <bus_id> [options]
//   --crypto=<none|aes-128-gcm|aes-192-gcm|aes-256-gcm|chacha20|chacha20-poly1305-ietf>
//   --compression=<none|lz4|zstd|snappy>
//   --level=<fast|low-cpu|balanced|high-ratio|max-ratio>  (unified compression level, default balanced)
//   --payload-size=<bytes>                                (expected message size, integrity check only)
//   --backlog=<n>                                         (listen backlog; must cover the number of clients
//                                                          that connect at the same time)
//   --per-conn                                             (count messages per connection, to tell whether the
//                                                          payload is split across ctrl/data; off by default)
//   --json=<output file>                                  (default: stdout)

#include <chrono>
#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <iostream>
#include <map>
#include <set>
#include <string>
#include <vector>

#include <atbus_node.h>
#include <detail/libatbus_channel_export.h>  // IWYU pragma: keep (provides uv.h)

namespace {
struct run_config {
  std::string listen_addr;
  std::vector<std::string> extra_listen_addrs;
  uint64_t bus_id = 0;
  std::string crypto = "none";
  std::string compression = "none";
  std::string level = "balanced";
  size_t payload_size = 0;
  int listen_backlog = 0;  // 0 = libatbus default (ATBUS_MACRO_CONNECTION_BACKLOG)
  std::string json_output;
  bool per_conn = false;  // --per-conn: count messages per connection (a diagnostic that costs receiver CPU)
  bool verbose = false;
};

struct sample_t {
  int sec;
  uint64_t msgs_delta;
  uint64_t bytes_delta;
  double cpu_percent;   // total (user+system) of the whole process, per real second of this sample
  long rss_kb;          // peak RSS of the whole process at sample time
  double interval_sec;  // real time covered by this sample
};

struct stats_t {
  uint64_t msgs = 0;
  uint64_t bytes = 0;
  uint64_t errors = 0;
  uint64_t seq_gaps = 0;
  uint64_t last_seq = 0;
  bool has_seq = false;
  bool done = false;
  bool got_connection = false;
  size_t connections_seen = 0;
  std::set<const atbus::connection*> live_connections;
  std::map<const atbus::connection*, uint64_t> conn_msg_count;
  std::map<const atbus::connection*, uint64_t> conn_bytes_count;
  std::vector<sample_t> samples;
  std::string negotiated_crypto;
  std::string negotiated_compression;

  std::chrono::steady_clock::time_point start_time;
  double cpu_user_start = 0;
  double cpu_system_start = 0;
};

run_config conf;
stats_t bench_stat;
uv_loop_t* main_loop = nullptr;

double get_cpu_time() {
  uv_rusage_t usage;
  if (0 != uv_getrusage(&usage)) {
    return 0;
  }
  return static_cast<double>(usage.ru_utime.tv_sec) + static_cast<double>(usage.ru_utime.tv_usec) / 1e6 +
         static_cast<double>(usage.ru_stime.tv_sec) + static_cast<double>(usage.ru_stime.tv_usec) / 1e6;
}

long get_peak_rss_kb() {
  uv_rusage_t usage;
  if (0 != uv_getrusage(&usage)) {
    return 0;
  }
  return static_cast<long>(usage.ru_maxrss);
}

const char* crypto_algorithm_name(atbus::protocol::ATBUS_CRYPTO_ALGORITHM_TYPE algo) {
  using namespace atbus;
  switch (algo) {
    case protocol::ATBUS_CRYPTO_ALGORITHM_NONE:
      return "none";
    case protocol::ATBUS_CRYPTO_ALGORITHM_XXTEA:
      return "xxtea";
    case protocol::ATBUS_CRYPTO_ALGORITHM_AES_128_CBC:
      return "aes-128-cbc";
    case protocol::ATBUS_CRYPTO_ALGORITHM_AES_192_CBC:
      return "aes-192-cbc";
    case protocol::ATBUS_CRYPTO_ALGORITHM_AES_256_CBC:
      return "aes-256-cbc";
    case protocol::ATBUS_CRYPTO_ALGORITHM_AES_128_GCM:
      return "aes-128-gcm";
    case protocol::ATBUS_CRYPTO_ALGORITHM_AES_192_GCM:
      return "aes-192-gcm";
    case protocol::ATBUS_CRYPTO_ALGORITHM_AES_256_GCM:
      return "aes-256-gcm";
    case protocol::ATBUS_CRYPTO_ALGORITHM_CHACHA20:
      return "chacha20";
    case protocol::ATBUS_CRYPTO_ALGORITHM_CHACHA20_POLY1305_IETF:
      return "chacha20-poly1305-ietf";
    case protocol::ATBUS_CRYPTO_ALGORITHM_XCHACHA20_POLY1305_IETF:
      return "xchacha20-poly1305-ietf";
    default:
      return "unknown";
  }
}

const char* compression_algorithm_name(atbus::protocol::ATBUS_COMPRESSION_ALGORITHM_TYPE algo) {
  using namespace atbus;
  switch (algo) {
    case protocol::ATBUS_COMPRESSION_ALGORITHM_NONE:
      return "none";
    case protocol::ATBUS_COMPRESSION_ALGORITHM_ZSTD:
      return "zstd";
    case protocol::ATBUS_COMPRESSION_ALGORITHM_LZ4:
      return "lz4";
    case protocol::ATBUS_COMPRESSION_ALGORITHM_SNAPPY:
      return "snappy";
    case protocol::ATBUS_COMPRESSION_ALGORITHM_ZLIB:
      return "zlib";
    default:
      return "unknown";
  }
}

void setup_crypto(atbus::node::conf_t& node_conf) {
  using namespace atbus;
  if (conf.crypto == "none") {
    node_conf.crypto_key_exchange_type = protocol::ATBUS_CRYPTO_KEY_EXCHANGE_NONE;
    node_conf.crypto_allow_algorithms.clear();
    return;
  }

  node_conf.crypto_key_exchange_type = protocol::ATBUS_CRYPTO_KEY_EXCHANGE_X25519;
  node_conf.crypto_allow_algorithms.clear();
  node_conf.crypto_allow_algorithms.push_back(node::parse_crypto_algorithm_name(conf.crypto));
}

bool setup_compression(atbus::node::conf_t& node_conf) {
  using namespace atbus;
  node_conf.compression_allow_algorithms.clear();
  if (conf.compression == "none") {
    return true;
  }
  if (conf.compression == "lz4") {
    node_conf.compression_allow_algorithms.push_back(protocol::ATBUS_COMPRESSION_ALGORITHM_LZ4);
  } else if (conf.compression == "zstd") {
    node_conf.compression_allow_algorithms.push_back(protocol::ATBUS_COMPRESSION_ALGORITHM_ZSTD);
  } else if (conf.compression == "snappy") {
    node_conf.compression_allow_algorithms.push_back(protocol::ATBUS_COMPRESSION_ALGORITHM_SNAPPY);
  } else {
    return false;
  }

  if (conf.level == "fast") {
    node_conf.compression_level = protocol::ATBUS_COMPRESSION_LEVEL_FAST;
  } else if (conf.level == "low-cpu") {
    node_conf.compression_level = protocol::ATBUS_COMPRESSION_LEVEL_LOW_CPU;
  } else if (conf.level == "balanced") {
    node_conf.compression_level = protocol::ATBUS_COMPRESSION_LEVEL_BALANCED;
  } else if (conf.level == "high-ratio") {
    node_conf.compression_level = protocol::ATBUS_COMPRESSION_LEVEL_HIGH_RATIO;
  } else if (conf.level == "max-ratio") {
    node_conf.compression_level = protocol::ATBUS_COMPRESSION_LEVEL_MAX_RATIO;
  } else if (conf.level == "default") {
    node_conf.compression_level = protocol::ATBUS_COMPRESSION_LEVEL_DEFAULT;
  } else {
    return false;
  }
  return true;
}

int on_forward_request(const atbus::node&, const atbus::endpoint*, const atbus::connection* conn, const atbus::message&,
                       gsl::span<const unsigned char> data) {
  ++bench_stat.msgs;
  bench_stat.bytes += static_cast<uint64_t>(data.size());

  if (!bench_stat.got_connection && nullptr != conn) {
    bench_stat.got_connection = true;
    // get_connection_context() is not const-qualified upstream; only the negotiated algorithms are read here
    auto& conn_context = const_cast<atbus::connection*>(conn)->get_connection_context();
    bench_stat.negotiated_crypto = crypto_algorithm_name(conn_context.get_crypto_select_algorithm());
    bench_stat.negotiated_compression = compression_algorithm_name(conn_context.get_compression_select_algorithm());
  }

  // --per-conn: attribute every message to its connection, to tell whether the payload
  // is split across the ctrl/data connections. Off by default: two map lookups per message
  // are negligible with two connections, but the connections of a thousand senders do not
  // stay in cache, and that cost would land on the receiver being measured.
  if (conf.per_conn && nullptr != conn) {
    ++bench_stat.conn_msg_count[conn];
    bench_stat.conn_bytes_count[conn] += static_cast<uint64_t>(data.size());
  }

  // Light integrity check: the first 8 bytes carry a monotonically increasing sequence.
  // With several senders every connection has its own sequence, so the counters are only
  // meaningful for a single sender. The per-anomaly print is verbose-only: on the data
  // path an unbuffered stderr write per message distorts the measurement itself.
  if (data.size() >= sizeof(uint64_t)) {
    uint64_t seq = 0;
    memcpy(&seq, data.data(), sizeof(uint64_t));
    if (bench_stat.has_seq) {
      if (seq <= bench_stat.last_seq) {
        ++bench_stat.errors;  // duplicated or out-of-order message
        if (conf.verbose) {
          fprintf(stderr, "[anomaly] sample=%zu dup/regress last_seq=%" PRIu64 " seq=%" PRIu64 "\n",
                  bench_stat.samples.size(), bench_stat.last_seq, seq);
        }
      } else if (seq != bench_stat.last_seq + 1) {
        ++bench_stat.seq_gaps;
        if (conf.verbose) {
          fprintf(stderr, "[anomaly] sample=%zu gap last_seq=%" PRIu64 " seq=%" PRIu64 "\n", bench_stat.samples.size(),
                  bench_stat.last_seq, seq);
        }
      }
    }
    bench_stat.last_seq = seq;
    bench_stat.has_seq = true;
  }

  return 0;
}

int on_new_connection(const atbus::node&, const atbus::connection* conn) {
  ++bench_stat.connections_seen;
  bench_stat.live_connections.insert(conn);
  fprintf(stderr, "[conn] new connection #%zu (%zu live)\n", bench_stat.connections_seen,
          bench_stat.live_connections.size());
  return 0;
}

int on_invalid_connection(const atbus::node&, const atbus::connection*, ATBUS_ERROR_TYPE err) {
  fprintf(stderr, "[conn] invalid connection, err=%d\n", static_cast<int>(err));
  return 0;
}

int on_close_connection(const atbus::node&, const atbus::endpoint*, const atbus::connection* conn) {
  bench_stat.live_connections.erase(conn);
  fprintf(stderr, "[conn] closed connection (%zu live)\n", bench_stat.live_connections.size());
  // The ctrl/data pair means atbus may open and close several connections; only
  // finish the run when every connection is gone.
  if (bench_stat.live_connections.empty()) {
    bench_stat.done = true;
    // Wake the main loop immediately so the process exits promptly
    if (nullptr != main_loop) {
      uv_stop(main_loop);
    }
  }
  return 0;
}

// Start of the interval that the next stat sample covers. It is a function-level
// static so that it is initialized once, before the timer is started.
std::chrono::steady_clock::time_point& stat_interval_start() {
  static std::chrono::steady_clock::time_point value = std::chrono::steady_clock::now();
  return value;
}

void on_stat_timer(uv_timer_t* /*handle*/) {
  static uint64_t last_msgs = 0;
  static uint64_t last_bytes = 0;
  static double last_cpu = 0;
  static double idle_sec = 0;
  static int secs = 0;

  // The timer only fires when the event loop gets to run. One poll() that serves many
  // connections at once can keep the loop busy for seconds, so the sample records the
  // real time it covers; a plain "per second" sample would show a spike of that length.
  const std::chrono::steady_clock::time_point now_time = std::chrono::steady_clock::now();
  ++secs;
  double now_cpu = get_cpu_time();
  sample_t s;
  s.sec = secs;
  s.interval_sec = std::chrono::duration_cast<std::chrono::duration<double>>(now_time - stat_interval_start()).count();
  s.msgs_delta = bench_stat.msgs - last_msgs;
  s.bytes_delta = bench_stat.bytes - last_bytes;
  s.cpu_percent = s.interval_sec > 0 ? (now_cpu - last_cpu) * 100.0 / s.interval_sec : 0;  // percent of one core
  s.rss_kb = get_peak_rss_kb();
  last_msgs = bench_stat.msgs;
  last_bytes = bench_stat.bytes;
  last_cpu = now_cpu;
  stat_interval_start() = now_time;
  bench_stat.samples.push_back(s);

  fprintf(stderr,
          "[sec %3d] recv=%" PRIu64 " msgs, %" PRIu64 " bytes, cpu=%.1f%%, peak_rss=%ldKB, interval=%.2fs\n", s.sec,
          s.msgs_delta, s.bytes_delta, s.cpu_percent, s.rss_kb, s.interval_sec);
  if (conf.per_conn && !bench_stat.conn_bytes_count.empty()) {
    fprintf(stderr, "         per-conn bytes:");
    for (const auto& kv : bench_stat.conn_bytes_count) {
      fprintf(stderr, " %p=%.1fMB", reinterpret_cast<const void*>(kv.first),
              static_cast<double>(kv.second) / 1048576.0);
    }
    fprintf(stderr, "\n");
  }

  // Safety exit: stop 10 seconds after the stream of messages goes idle, so a
  // lost sender cannot keep the receiver running forever.
  if (bench_stat.msgs > 0) {
    if (s.msgs_delta > 0) {
      idle_sec = 0;
    } else {
      idle_sec += s.interval_sec;
      if (idle_sec >= 10.0 && !bench_stat.done) {
        bench_stat.done = true;
        if (nullptr != main_loop) {
          uv_stop(main_loop);
        }
      }
    }
  }
}

void write_json(double elapsed_sec) {
  double cpu_user = 0;
  double cpu_system = 0;
  uv_rusage_t usage;
  if (0 == uv_getrusage(&usage)) {
    cpu_user = static_cast<double>(usage.ru_utime.tv_sec) + static_cast<double>(usage.ru_utime.tv_usec) / 1e6;
    cpu_system = static_cast<double>(usage.ru_stime.tv_sec) + static_cast<double>(usage.ru_stime.tv_usec) / 1e6;
  }

  FILE* out = stdout;
  if (!conf.json_output.empty()) {
    out = fopen(conf.json_output.c_str(), "w");
    if (nullptr == out) {
      fprintf(stderr, "open json output %s failed\n", conf.json_output.c_str());
      out = stdout;
    }
  }

  fprintf(out, "{\n");
  fprintf(out, "  \"role\": \"recv\",\n");
  fprintf(out, "  \"address\": \"%s\",\n", conf.listen_addr.c_str());
  fprintf(out, "  \"bus_id\": %" PRIu64 ",\n", conf.bus_id);
  fprintf(out,
          "  \"config\": {\"crypto\": \"%s\", \"compression\": \"%s\", \"level\": \"%s\", \"payload_size\": %zu},\n",
          conf.crypto.c_str(), conf.compression.c_str(), conf.level.c_str(), conf.payload_size);
  fprintf(out, "  \"negotiated\": {\"crypto\": \"%s\", \"compression\": \"%s\"},\n",
          bench_stat.negotiated_crypto.c_str(), bench_stat.negotiated_compression.c_str());
  fprintf(out,
          "  \"totals\": {\"msgs\": %" PRIu64 ", \"payload_bytes\": %" PRIu64 ", \"errors\": %" PRIu64
          ", \"seq_gaps\": %" PRIu64 ", \"elapsed_sec\": %.3f},\n",
          bench_stat.msgs, bench_stat.bytes, bench_stat.errors, bench_stat.seq_gaps, elapsed_sec);
  fprintf(out, "  \"cpu\": {\"user_sec\": %.3f, \"system_sec\": %.3f, \"total_sec\": %.3f, \"percent_avg\": %.2f},\n",
          cpu_user, cpu_system, cpu_user + cpu_system,
          elapsed_sec > 0 ? (cpu_user + cpu_system) * 100.0 / elapsed_sec : 0);
  fprintf(out, "  \"peak_rss_kb\": %ld,\n", get_peak_rss_kb());
  fprintf(out, "  \"samples\": [\n");
  for (size_t i = 0; i < bench_stat.samples.size(); ++i) {
    const sample_t& s = bench_stat.samples[i];
    fprintf(out,
            "    {\"sec\": %d, \"msgs\": %" PRIu64 ", \"bytes\": %" PRIu64 ", \"cpu_percent\": %.2f, \"rss_kb\": %ld"
            ", \"interval\": %.3f}%s\n",
            s.sec, s.msgs_delta, s.bytes_delta, s.cpu_percent, s.rss_kb, s.interval_sec,
            i + 1 < bench_stat.samples.size() ? "," : "");
  }
  fprintf(out, "  ]\n}\n");

  if (out != stdout) {
    fclose(out);
  }
}
}  // namespace

int verbose_log_sink(const atfw::util::log::log_formatter::caller_info_t&, atfw::util::nostd::string_view content) {
  fwrite(content.data(), 1, content.size(), stderr);
  fputc('\n', stderr);
  return 0;
}

int main(int argc, char* argv[]) {
  if (argc < 3) {
    printf(
        "usage: %s <listen_addr> <bus_id> [--crypto=...] [--compression=...] [--level=...] [--payload-size=N] "
        "[--per-conn] [--json=file]\n",
        argv[0]);
    return 0;
  }

  conf.listen_addr = argv[1];
  conf.bus_id = strtoull(argv[2], nullptr, 0);
  for (int i = 3; i < argc; ++i) {
    std::string arg = argv[i];
    auto pos = arg.find('=');
    if (std::string::npos == pos) {
      continue;
    }
    std::string key = arg.substr(0, pos);
    std::string value = arg.substr(pos + 1);
    if (key == "--crypto") {
      conf.crypto = value;
    } else if (key == "--compression") {
      conf.compression = value;
    } else if (key == "--level") {
      conf.level = value;
    } else if (key == "--payload-size") {
      conf.payload_size = static_cast<size_t>(strtoul(value.c_str(), nullptr, 10));
    } else if (key == "--json") {
      conf.json_output = value;
    } else if (key == "--per-conn") {
      conf.per_conn = true;
    } else if (key == "--verbose") {
      conf.verbose = true;
    } else if (key == "--extra-listen") {
      conf.extra_listen_addrs.push_back(value);
    } else if (key == "--backlog") {
      conf.listen_backlog = atoi(value.c_str());
    }
  }

  uv_loop_t loop;
  main_loop = &loop;
  int loop_ret = uv_loop_init(&loop);
  if (0 != loop_ret) {
    fprintf(stderr, "uv_loop_init failed: %d\n", loop_ret);
    return -1;
  }

  atbus::node::conf_t node_conf;
  node_conf.ev_loop = &loop;
  if (conf.listen_backlog > 0) {
    // The listen backlog must cover the number of clients connecting at the same time;
    // otherwise the kernel drops their SYNs and they back off exponentially.
    node_conf.backlog = conf.listen_backlog;
  }
  setup_crypto(node_conf);
  if (!setup_compression(node_conf)) {
    fprintf(stderr, "invalid compression config: %s / %s\n", conf.compression.c_str(), conf.level.c_str());
    uv_loop_close(&loop);
    return -1;
  }

  atbus::node::ptr_t node = atbus::node::create();
  node->init(conf.bus_id, &node_conf);
  // Warm up the event tick before creating any connection timers: their deadlines
  // are computed from the tick, which starts at epoch 0 and would instantly expire
  // once the first proc() jumps it to the current time.
  node->proc(std::chrono::system_clock::now());
  // keep the data path quiet unless --verbose is given
  node->get_logger()->set_level(conf.verbose ? atfw::util::log::log_level::kDebug : atfw::util::log::log_level::kError);
  if (conf.verbose) {
    node->get_logger()->clear_sinks();
    node->get_logger()->add_sink(verbose_log_sink);
    node->enable_debug_message_verbose();
  }

  int ret = node->listen(conf.listen_addr);
  if (ret < 0) {
    fprintf(stderr, "listen %s failed, ret=%d\n", conf.listen_addr.c_str(), ret);
    uv_loop_close(&loop);
    return -1;
  }

  // Extra listen endpoints (e.g. shm://key so the peer's connect-back upgrades the
  // data channel to shared memory)
  for (const auto& addr : conf.extra_listen_addrs) {
    int extra_ret = node->listen(addr);
    if (extra_ret < 0) {
      fprintf(stderr, "extra listen %s failed, ret=%d\n", addr.c_str(), extra_ret);
      uv_loop_close(&loop);
      return -1;
    }
  }

  node->set_on_forward_request_handle(on_forward_request);
  node->set_on_new_connection_handle(on_new_connection);
  node->set_on_invalid_connection_handle(on_invalid_connection);
  node->set_on_close_connection_handle(on_close_connection);

  uv_timer_t stat_timer;
  uv_timer_init(&loop, &stat_timer);
  stat_interval_start() = std::chrono::steady_clock::now();
  uv_timer_start(&stat_timer, on_stat_timer, 1000, 1000);

  bench_stat.start_time = std::chrono::steady_clock::now();
  bench_stat.cpu_user_start = get_cpu_time();

  while (!bench_stat.done) {
    node->poll();
    // mem:// / shm:// channel read endpoints are driven by proc(), not poll()
    node->proc(std::chrono::system_clock::now());
  }

  double elapsed_sec = std::chrono::duration_cast<std::chrono::duration<double>>(std::chrono::steady_clock::now() -
                                                                                 bench_stat.start_time)
                           .count();

  uv_timer_stop(&stat_timer);
  uv_close(reinterpret_cast<uv_handle_t*>(&stat_timer), nullptr);
  uv_run(&loop, UV_RUN_NOWAIT);
  uv_loop_close(&loop);

  write_json(elapsed_sec);
  return 0;
}
