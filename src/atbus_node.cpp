// Copyright 2026 atframework

/**
 * @brief 所有channel文件的模式均为 c + channel<br />
 *        使用c的模式是为了简单、结构清晰并且避免异常<br />
 *        附带c++的部分是为了避免命名空间污染并且c++的跨平台适配更加简单
 */

#include "atbus_node.h"  // NOLINT: build/include_subdir

#include <algorithm/crypto_cipher.h>
#include <algorithm/sha.h>
#include <common/platform_compat.h>
#include <common/string_oprs.h>
#include <string/string_format.h>
#include <time/time_utility.h>
#include <chrono>

#ifndef _MSC_VER

#  include <sys/types.h>
#  include <unistd.h>

#else
#  pragma comment(lib, "Ws2_32.lib")
#endif

#include <algorithm>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <functional>
#include <list>
#include <memory>
#include <random>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

#if !(defined(ATFRAMEWORK_UTILS_THREAD_TLS_USE_PTHREAD) && ATFRAMEWORK_UTILS_THREAD_TLS_USE_PTHREAD) && \
    __cplusplus >= 201103L
#  include <mutex>
#endif

#include "detail/buffer.h"
#include "detail/message_frame.h"

#include "atbus_message_handler.h"  // NOLINT: build/include_subdir

#include "libatbus_protocol.h"  // NOLINT: build/include_subdir

ATBUS_MACRO_NAMESPACE_BEGIN

namespace {

// 2026-01-01 00:00:00 UTC
constexpr const static uint64_t kInitialSequenceOffset = static_cast<uint64_t>(1767225600) * 1000000;

static void atbus_node_global_init_once() {
  uv_loop_t loop;
  // Call uv_loop_init() to initialize the global data.
  uv_loop_init(&loop);
  uv_loop_configure(&loop, UV_METRICS_IDLE_TIME);
  uv_loop_close(&loop);
}

static void atbus_node_run_global_init_once() {
#if defined(ATFRAMEWORK_UTILS_THREAD_TLS_USE_PTHREAD) && ATFRAMEWORK_UTILS_THREAD_TLS_USE_PTHREAD
  static pthread_once_t gt_atbus_node_global_init_once = PTHREAD_ONCE_INIT;
  (void)pthread_once(&gt_atbus_node_global_init_once, atbus_node_global_init_once);
#elif __cplusplus >= 201103L
  static std::once_flag gt_atbus_node_global_init_once;
  std::call_once(gt_atbus_node_global_init_once, atbus_node_global_init_once);
#endif
}

static bool is_in_blacklist(bus_id_t tid, const node::get_peer_options_t &options) {
  for (auto id : options.blacklist) {
    if (id == tid) {
      return true;
    }
  }

  return false;
}

// 计算下一次上游操作（断线重连或Ping）的等待间隔
// 节点未激活时保持 conf.retry_interval，保证首次接入足够快；激活后每次失败翻倍，最高 conf.max_retry_interval
// conf.max_retry_interval <= conf.retry_interval 时关闭退避
static std::chrono::microseconds next_upstream_op_retry_interval(const node::conf_t &conf,
                                                                 std::chrono::microseconds current, bool actived) {
  if (current < conf.retry_interval || conf.max_retry_interval <= conf.retry_interval || !actived) {
    return conf.retry_interval;
  }

  current *= 2;
  if (current > conf.max_retry_interval) {
    return conf.max_retry_interval;
  }
  return current;
}
}  // namespace

bool node_access_controller::add_ping_timer(node &n, const endpoint::ptr_t &ep) { return n.add_ping_timer(ep); }

void node_access_controller::remove_ping_timer(node &n, const endpoint *ep) { n.remove_ping_timer(ep); }

ATBUS_MACRO_API node::conf_t::conf_t()
    : ev_loop(nullptr),
      loop_times(0),
      ttl(0),
      protocol_version(0),
      protocol_minimal_version(0),
      backlog(0),
      first_idle_timeout{},
      ping_interval{},
      retry_interval{},
      max_retry_interval{},
      fault_tolerant(0),
      access_token_max_number(0),
      overwrite_listen_path(false),
      crypto_key_exchange_type{},
      crypto_key_refresh_interval{},
      compression_level{},
      message_size(0),
      receive_buffer_size(0),
      send_buffer_size(0),
      send_buffer_number(0) {
  node::default_conf(this);
}

ATBUS_MACRO_API node::conf_t::conf_t(const conf_t &other)
    : ev_loop(nullptr),
      loop_times(0),
      ttl(0),
      protocol_version(0),
      protocol_minimal_version(0),
      backlog(0),
      first_idle_timeout{},
      ping_interval{},
      retry_interval{},
      max_retry_interval{},
      fault_tolerant(0),
      access_token_max_number(0),
      overwrite_listen_path(false),
      crypto_key_exchange_type{},
      crypto_key_refresh_interval{},
      compression_level{},
      message_size(0),
      receive_buffer_size(0),
      send_buffer_size(0),
      send_buffer_number(0) {
  *this = other;
}

ATBUS_MACRO_API node::conf_t::~conf_t() {}

ATBUS_MACRO_API node::conf_t &node::conf_t::operator=(const conf_t &other) {
  if (this == &other) {
    return *this;
  }

  ev_loop = other.ev_loop;
  topology_labels = other.topology_labels;
  flags = other.flags;
  upstream_address = other.upstream_address;
  loop_times = other.loop_times;
  ttl = other.ttl;
  protocol_version = other.protocol_version;
  protocol_minimal_version = other.protocol_minimal_version;

  scope = other.scope;
  namespace_name = other.namespace_name;
  node_labels = other.node_labels;
  gateway = other.gateway;

  first_idle_timeout = other.first_idle_timeout;
  ping_interval = other.ping_interval;
  retry_interval = other.retry_interval;
  max_retry_interval = other.max_retry_interval;
  fault_tolerant = other.fault_tolerant;
  backlog = other.backlog;
  access_token_max_number = other.access_token_max_number;
  access_tokens = other.access_tokens;
  overwrite_listen_path = other.overwrite_listen_path;
  audp_permissions = other.audp_permissions;
  audp_packet_callbacks = other.audp_packet_callbacks;
  audp_max_udp = other.audp_max_udp;
  audp_supported_modes = other.audp_supported_modes;
  audp_combined_registration = other.audp_combined_registration;
  audp_send_coalesce = other.audp_send_coalesce;
  audp_redundancy_ratio = other.audp_redundancy_ratio;

  crypto_key_exchange_type = other.crypto_key_exchange_type;
  crypto_key_refresh_interval = other.crypto_key_refresh_interval;
  crypto_allow_algorithms = other.crypto_allow_algorithms;

  compression_allow_algorithms = other.compression_allow_algorithms;
  compression_level = other.compression_level;

  message_size = other.message_size;
  receive_buffer_size = other.receive_buffer_size;
  send_buffer_size = other.send_buffer_size;
  send_buffer_number = other.send_buffer_number;

  return *this;
}

ATBUS_MACRO_API node::flag_guard_t::flag_guard_t(const node *o, flag_t f)
    : owner(const_cast<node *>(o)), flag(f), holder(false) {
  if (owner != nullptr && !owner->flags_.test(static_cast<size_t>(flag))) {
    holder = true;
    owner->flags_.set(static_cast<size_t>(flag), true);
  }
}

ATBUS_MACRO_API node::flag_guard_t::~flag_guard_t() {
  if ((*this) && owner != nullptr) {
    owner->flags_.set(static_cast<size_t>(flag), false);
  }
}

node::node()
    : state_(state_t::kCreated),
      self_pid_(0),
      owner_pid_(get_pid()),
      crypto_key_exchange_type_(protocol::ATBUS_CRYPTO_KEY_EXCHANGE_NONE),
      ev_loop_(nullptr),
      static_buffer_(nullptr),
      logger_enable_debug_message_verbose_(false) {
  ::atfw::util::time::time_utility::update();

  event_timer_.tick = std::chrono::system_clock::from_time_t(0);
  event_timer_.upstream_op_timepoint = std::chrono::system_clock::from_time_t(0);
  event_timer_.upstream_op_retry_interval = std::chrono::microseconds{0};
  std::random_device entropy;
  const uint64_t seed = (static_cast<uint64_t>(entropy()) << 32) | entropy();
  random_engine_.init_seed(seed ^ static_cast<uint64_t>(get_pid()));

  message_sequence_allocator_.set(static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::microseconds>(
                                                            std::chrono::system_clock::now().time_since_epoch())
                                                            .count()) -
                                  kInitialSequenceOffset);

  flags_.reset();

  atbus_node_run_global_init_once();

  logger_ = atfw::util::log::log_wrapper::create_user_logger();
  logger_->set_level(atfw::util::log::log_level::kInfo);
  logger_->add_sink(
      [](const atfw::util::log::log_formatter::caller_info_t &caller, atfw::util::nostd::string_view content) {
        auto *default_cat =
            atfw::util::log::log_wrapper::mutable_log_cat(atfw::util::log::log_wrapper::categorize_t::DEFAULT);
        if (default_cat == nullptr) {
          return;
        }

        if (!default_cat->check_level(caller.level_id)) {
          return;
        }

        default_cat->write_log(caller, content.data(), content.size());
      },
      atfw::util::log::log_level::kDebug, atfw::util::log::log_level::kFatal);
}

void node::io_stream_channel_del::operator()(channel::io_stream_channel *p) const {
  channel::io_stream_close(p);
  delete p;
}

ATBUS_MACRO_API void node::default_conf(conf_t *conf) {
  if (nullptr == conf) {
    return;
  }

  conf->ev_loop = nullptr;
  conf->flags.reset();
  conf->upstream_address.clear();
  conf->topology_labels.clear();
  conf->loop_times = 256;
  conf->ttl = 16;  // 默认最长16次跳转
  conf->protocol_version = atbus::protocol::ATBUS_PROTOCOL_VERSION;
  conf->protocol_minimal_version = atbus::protocol::ATBUS_PROTOCOL_MINIMAL_VERSION;

  conf->scope.clear();
  conf->namespace_name.clear();
  conf->node_labels.clear();
  conf->gateway.clear();

  conf->first_idle_timeout = std::chrono::duration_cast<std::chrono::microseconds>(
      std::chrono::seconds{ATBUS_MACRO_CONNECTION_CONFIRM_TIMEOUT});
  conf->ping_interval =
      std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::seconds{8});  // 默认ping包间隔为8s
  conf->retry_interval = std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::seconds{3});
  conf->max_retry_interval = std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::seconds{60});
  conf->fault_tolerant = 2;  // 允许最多失败2次，第3次直接失败，默认配置里3次ping包无响应则是最多24s可以发现节点下线
  conf->backlog = ATBUS_MACRO_CONNECTION_BACKLOG;
  conf->access_token_max_number = 5;
  conf->access_tokens.clear();
  conf->overwrite_listen_path = false;

  // 加密算法
  conf->crypto_key_exchange_type = protocol::ATBUS_CRYPTO_KEY_EXCHANGE_NONE;
  conf->crypto_key_refresh_interval =
      std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::hours{3});  // 默认3小时重新协商一次
  conf->crypto_allow_algorithms.clear();
#if defined(ATFW_UTIL_MACRO_CRYPTO_CIPHER_ENABLED)
  // Keep the default allowlist order in sync with libatbus-go's SetDefaultNodeConfigure().
  // The responder selects the first common cipher in its configured order. XXTEA requires explicit configuration.
  constexpr protocol::ATBUS_CRYPTO_ALGORITHM_TYPE default_algorithms[] = {
      protocol::ATBUS_CRYPTO_ALGORITHM_AES_256_GCM,
      protocol::ATBUS_CRYPTO_ALGORITHM_AES_192_GCM,
      protocol::ATBUS_CRYPTO_ALGORITHM_AES_128_GCM,
      protocol::ATBUS_CRYPTO_ALGORITHM_AES_256_CBC,
      protocol::ATBUS_CRYPTO_ALGORITHM_AES_192_CBC,
      protocol::ATBUS_CRYPTO_ALGORITHM_AES_128_CBC,
      protocol::ATBUS_CRYPTO_ALGORITHM_XCHACHA20_POLY1305_IETF,
      protocol::ATBUS_CRYPTO_ALGORITHM_CHACHA20_POLY1305_IETF,
      protocol::ATBUS_CRYPTO_ALGORITHM_CHACHA20,
  };
  std::unordered_set<protocol::ATBUS_CRYPTO_ALGORITHM_TYPE> available_algorithms;
  for (const auto &name : ::atfw::util::crypto::cipher::get_all_cipher_names()) {
    available_algorithms.insert(parse_crypto_algorithm_name(name));
  }
  for (auto algorithm : default_algorithms) {
    if (available_algorithms.count(algorithm) != 0) {
      conf->crypto_allow_algorithms.push_back(algorithm);
    }
  }
#endif

  // 压缩算法
  conf->audp_permissions.clear();
  conf->audp_packet_callbacks = {};
  conf->audp_max_udp = 0;
  conf->audp_supported_modes = 0x0f;
  conf->audp_combined_registration = false;
  conf->audp_send_coalesce = true;
  conf->audp_redundancy_ratio = 0.125;
  conf->compression_allow_algorithms.clear();
  conf->compression_allow_algorithms.reserve(4);
#if defined(ATBUS_MACRO_COMPRESSION_ZSTD) && ATBUS_MACRO_COMPRESSION_ZSTD
  conf->compression_allow_algorithms.push_back(protocol::ATBUS_COMPRESSION_ALGORITHM_ZSTD);
#endif
#if defined(ATBUS_MACRO_COMPRESSION_LZ4) && ATBUS_MACRO_COMPRESSION_LZ4
  conf->compression_allow_algorithms.push_back(protocol::ATBUS_COMPRESSION_ALGORITHM_LZ4);
#endif
#if defined(ATBUS_MACRO_COMPRESSION_SNAPPY) && ATBUS_MACRO_COMPRESSION_SNAPPY
  conf->compression_allow_algorithms.push_back(protocol::ATBUS_COMPRESSION_ALGORITHM_SNAPPY);
#endif
#if defined(ATBUS_MACRO_COMPRESSION_ZLIB) && ATBUS_MACRO_COMPRESSION_ZLIB
  conf->compression_allow_algorithms.push_back(protocol::ATBUS_COMPRESSION_ALGORITHM_ZLIB);
#endif
  conf->compression_level = protocol::ATBUS_COMPRESSION_LEVEL_DEFAULT;

  // Message配置
  conf->message_size = ATBUS_MACRO_MESSAGE_LIMIT;

  // receive_buffer_size 用于内存/共享内存通道的缓冲区长度，因为本机节点一般数量少所以默认设的大一点
  conf->receive_buffer_size = ATBUS_MACRO_SHM_MEM_CHANNEL_LENGTH;

  // send_buffer_size 用于IO流通道的发送缓冲区长度，远程节点可能数量很多所以设的小一点
  conf->send_buffer_size = ATBUS_MACRO_IOS_SEND_BUFFER_LENGTH;
  conf->send_buffer_number = 0;  // 默认不使用静态缓冲区，所以设为0
}

ATBUS_MACRO_API void node::default_conf(start_conf_t *conf) {
  if (nullptr == conf) {
    return;
  }

  conf->timer_timepoint = std::chrono::system_clock::from_time_t(0);
}

ATBUS_MACRO_API node::ptr_t node::create() {
  ptr_t ret(new node());
  if (!ret) {
    return ret;
  }

  ret->watcher_ = ret;
  return ret;
}

bool node::is_fork_child() const noexcept {
#if defined(__unix__) || defined(__APPLE__)
  return owner_pid_ != get_pid();
#else
  return false;
#endif
}

// NOLINTNEXTLINE(bugprone-exception-escape)
ATBUS_MACRO_API node::~node() {
  if (state_t::kCreated != state_) {
    reset();
  }

  self_.reset();
  ATBUS_FUNC_NODE_INFO(*this, nullptr, nullptr, "node destroyed");
}

ATBUS_MACRO_API int node::init(bus_id_t id, const conf_t *conf) {
  if (is_fork_child()) {
    return EN_ATBUS_ERR_ACCESS_DENY;
  }
  if (state_t::kCreated != state_) {
    reset();
  }

  if (nullptr == conf) {
    default_conf(&conf_);
  } else {
    conf_ = *conf;
  }

  // 初始化拓扑配置
  topology_data::ptr_t topology_d = ::atfw::util::memory::make_strong_rc<topology_data>();
  topology_d->pid = get_self_pid();
  topology_d->hostname = get_self_hostname();
  topology_d->labels = conf_.topology_labels;
  topology_registry_ = topology_registry::create();
  if (id != 0) {
    // 初始化先复制一份，后面再更新
    topology_registry_->update_peer(id, 0, topology_d);
  }

  // 加载加密和压缩配置
  reload_crypto(conf_.crypto_key_exchange_type, conf_.crypto_key_refresh_interval,
                gsl::span<const protocol::ATBUS_CRYPTO_ALGORITHM_TYPE>(conf_.crypto_allow_algorithms.data(),
                                                                       conf_.crypto_allow_algorithms.size()));
  reload_compression(gsl::span<const protocol::ATBUS_COMPRESSION_ALGORITHM_TYPE>(
                         conf_.compression_allow_algorithms.data(), conf_.compression_allow_algorithms.size()),
                     conf_.compression_level);

  if (conf_.access_tokens.size() > conf_.access_token_max_number) {
    conf_.access_tokens.resize(conf_.access_token_max_number);
  }
  // follow protocol, not input configure
  conf_.protocol_version = atbus::protocol::ATBUS_PROTOCOL_VERSION;
  conf_.protocol_minimal_version = atbus::protocol::ATBUS_PROTOCOL_MINIMAL_VERSION;

  ev_loop_ = conf_.ev_loop;
  self_ = endpoint::create(this, id, get_self_pid(), get_self_hostname());
  if (!self_) {
    return EN_ATBUS_ERR_MALLOC;
  }
  // 集群隔离配置
  reload_self_endpoint(conf_.scope, conf_.namespace_name, conf_.node_labels,
                       gsl::span<const channel::gateway_t>(conf_.gateway.data(), conf_.gateway.size()));
  self_->clear_ping_timer();
  // 复制配置

  static_buffer_ = detail::buffer_block::malloc(
      conf_.message_size + detail::buffer_block::head_size(conf_.message_size) + 64);  // 预留hash码64位长度和vint长度);

  self_data_messages_.clear();
  self_command_messages_.clear();

  state_ = state_t::kInited;
  return EN_ATBUS_ERR_SUCCESS;
}

ATBUS_MACRO_API void node::reload_crypto(
    protocol::ATBUS_CRYPTO_KEY_EXCHANGE_TYPE crypto_key_exchange_type,
    std::chrono::microseconds crypto_key_refresh_interval,
    gsl::span<const protocol::ATBUS_CRYPTO_ALGORITHM_TYPE> crypto_allow_algorithms) {
  conf_.crypto_key_refresh_interval = crypto_key_refresh_interval;

  if (crypto_key_exchange_type_ != crypto_key_exchange_type) {
    bool is_success = false;
    ::atfw::util::crypto::dh::shared_context::ptr_t new_dh_ctx;
    switch (crypto_key_exchange_type) {
      case protocol::ATBUS_CRYPTO_KEY_EXCHANGE_X25519:
        new_dh_ctx = ::atfw::util::crypto::dh::shared_context::create();
        if (!new_dh_ctx || new_dh_ctx->init("ecdh:x25519") < 0) {
          break;
        }
        is_success = true;
        break;
      case protocol::ATBUS_CRYPTO_KEY_EXCHANGE_SECP256R1:
        new_dh_ctx = ::atfw::util::crypto::dh::shared_context::create();
        if (!new_dh_ctx || new_dh_ctx->init("ecdh:p-256") < 0) {
          break;
        }
        is_success = true;
        break;
      case protocol::ATBUS_CRYPTO_KEY_EXCHANGE_SECP384R1:
        new_dh_ctx = ::atfw::util::crypto::dh::shared_context::create();
        if (!new_dh_ctx || new_dh_ctx->init("ecdh:p-384") < 0) {
          break;
        }
        is_success = true;
        break;
      case protocol::ATBUS_CRYPTO_KEY_EXCHANGE_SECP521R1:
        new_dh_ctx = ::atfw::util::crypto::dh::shared_context::create();
        if (!new_dh_ctx || new_dh_ctx->init("ecdh:p-521") < 0) {
          break;
        }
        is_success = true;
        break;
      default:
        crypto_key_exchange_type = protocol::ATBUS_CRYPTO_KEY_EXCHANGE_NONE;
        is_success = true;
        break;
    }

    if (is_success) {
      crypto_key_exchange_type_ = crypto_key_exchange_type;
      crypto_key_exchange_context_ = new_dh_ctx;
    }
  }

  conf_.crypto_key_exchange_type = crypto_key_exchange_type_;
  if (crypto_allow_algorithms.data() == conf_.crypto_allow_algorithms.data() &&
      crypto_allow_algorithms.size() == conf_.crypto_allow_algorithms.size()) {
    return;
  }
  if (crypto_allow_algorithms.data() == conf_.crypto_allow_algorithms.data()) {
    conf_.crypto_allow_algorithms.resize(crypto_allow_algorithms.size());
    return;
  }
  conf_.crypto_allow_algorithms.reserve(crypto_allow_algorithms.size());
  conf_.crypto_allow_algorithms.clear();
  for (const auto &alg : crypto_allow_algorithms) {
    if (alg == protocol::ATBUS_CRYPTO_ALGORITHM_NONE) {
      continue;
    }
    conf_.crypto_allow_algorithms.push_back(alg);
  }
}

ATBUS_MACRO_API void node::reload_compression(
    gsl::span<const protocol::ATBUS_COMPRESSION_ALGORITHM_TYPE> compression_allow_algorithms,
    protocol::ATBUS_COMPRESSION_LEVEL compression_level) {
  conf_.compression_level = compression_level;
  if (compression_allow_algorithms.data() == conf_.compression_allow_algorithms.data() &&
      compression_allow_algorithms.size() == conf_.compression_allow_algorithms.size()) {
    return;
  }

  if (compression_allow_algorithms.data() == conf_.compression_allow_algorithms.data()) {
    conf_.compression_allow_algorithms.resize(compression_allow_algorithms.size());
    return;
  }

  conf_.compression_allow_algorithms.reserve(compression_allow_algorithms.size());
  conf_.compression_allow_algorithms.assign(compression_allow_algorithms.begin(), compression_allow_algorithms.end());
}

ATBUS_MACRO_API void node::reload_self_endpoint(gsl::string_view scope, gsl::string_view ns,
                                                const std::unordered_map<std::string, std::string> &labels,
                                                gsl::span<const channel::gateway_t> gateways) {
  if (scope.data() != conf_.scope.data() || scope.size() != conf_.scope.size()) {
    if (scope.data() == conf_.scope.data()) {
      conf_.scope.resize(scope.size());
    } else {
      conf_.scope = std::string(scope.data(), scope.size());
    }
  }

  if (ns.data() != conf_.namespace_name.data() || ns.size() != conf_.namespace_name.size()) {
    if (ns.data() == conf_.namespace_name.data()) {
      conf_.namespace_name.resize(ns.size());
    } else {
      conf_.namespace_name = std::string(ns.data(), ns.size());
    }
  }

  if (&labels != &conf_.node_labels) {
    conf_.node_labels = labels;
  }

  if (gateways.data() != conf_.gateway.data() || gateways.size() != conf_.gateway.size()) {
    if (gateways.data() == conf_.gateway.data()) {
      conf_.gateway.resize(gateways.size());
    } else {
      conf_.gateway.assign(gateways.begin(), gateways.end());
    }
  }

  if (self_) {
    self_->reload(conf_.scope, conf_.namespace_name, conf_.node_labels,
                  gsl::span<const channel::gateway_t>(conf_.gateway.data(), conf_.gateway.size()));
  }
}

ATBUS_MACRO_API int node::start(const start_conf_t &start_conf) {
  if (is_fork_child()) {
    return EN_ATBUS_ERR_ACCESS_DENY;
  }
  if (state_t::kCreated == state_) {
    return EN_ATBUS_ERR_NOT_INITED;
  }

  // 初始化时间
  if (start_conf.timer_timepoint == std::chrono::system_clock::from_time_t(0)) {
    atfw::util::time::time_utility::update();
    event_timer_.tick = atfw::util::time::time_utility::sys_now();
  } else {
    event_timer_.tick = start_conf.timer_timepoint;
  }

  init_hash_code();
  if (self_) {
    self_->update_hash_code(get_hash_code());
    self_->reload(conf_.scope, conf_.namespace_name, conf_.node_labels,
                  gsl::span<const node::gateway_t>{conf_.gateway.data(), conf_.gateway.size()});
  }

  // 连接上游节点
  if (0 != get_id() && !conf_.upstream_address.empty()) {
    if (!node_upstream_.node_) {
      // 如果上游节点被激活了，那么上游节点操作时间必须更新到非0值，以启用这个功能
      if (connect(conf_.upstream_address) >= 0) {
        // first_idle_timeout 是连接和握手的确认时限，不影响重试退避间隔
        event_timer_.upstream_op_timepoint = event_timer_.tick + conf_.first_idle_timeout;
        state_ = state_t::kConnectingUpstream;
      } else {
        // 首次失败占用一级退避间隔
        event_timer_.upstream_op_retry_interval = conf_.retry_interval;
        event_timer_.upstream_op_timepoint = event_timer_.tick + event_timer_.upstream_op_retry_interval;
        state_ = state_t::kLostUpstream;
      }
    }
  } else {
    on_actived();
  }

  return 0;
}

ATBUS_MACRO_API int node::start() {
  start_conf_t start_conf;
  default_conf(&start_conf);
  return start(start_conf);
}

ATBUS_MACRO_API int node::reset() {
  // 这个函数可能会在析构时被调用，这时候不能使用watcher_.lock()
  if (flags_.test(static_cast<size_t>(flag_t::kResetting))) {
    return EN_ATBUS_ERR_SUCCESS;
  }
  flags_.set(static_cast<size_t>(flag_t::kResetting), true);
  ATBUS_FUNC_NODE_INFO(*this, nullptr, nullptr, "node reset");

  // dispatch all self messages
  {
    while (dispatch_all_self_messages() > 0) {
    }
  }

  // first save all connection, and then reset it
  using auto_map_t = std::unordered_map<std::string, connection::ptr_t>;
  {
    std::vector<auto_map_t::mapped_type> temp_vec;
    temp_vec.reserve(proc_connections_.size());
    for (auto_map_t::iterator iter = proc_connections_.begin(); iter != proc_connections_.end(); ++iter) {
      if (iter->second) {
        temp_vec.push_back(iter->second);
      }
    }

    // 所有连接断开
    for (auto &item : temp_vec) {
      item->reset();
    }
  }
  proc_connections_.clear();
  while (!audp_connections_.empty()) {
    auto conn = audp_connections_.begin()->second;
    conn->reset();
  }
  for (auto &socket : audp_dial_sockets_) {
    if (socket) {
      channel::io_stream_udp_close(socket);
      socket.reset();
    }
  }

  // 销毁endpoint
  if (node_upstream_.node_) {
    remove_endpoint(node_upstream_.node_->get_id());
  }
  // endpoint 不应该游离在node以外，所以这里就应该要触发endpoint::reset
  remove_collection(node_route_);

  // 清空正在连接或握手的列表
  // 必须显式指定断开，以保证会主动断开正在进行的连接
  // 因为正在进行的连接会增加connection的引用计数
  while (!event_timer_.connecting_list_by_ptr.empty()) {
    timer_desc_ls<const connection *, connection::ptr_t>::type::iterator iter =
        event_timer_.connecting_list_by_ptr.begin();
    if (!iter->second || !iter->second->second) {
      event_timer_.connecting_list_by_ptr.erase(iter);
      continue;
    }
    remove_connection_timer(iter->second->second.get(), true);
  }

  // 重置自身的endpoint
  if (self_) {
    // 不销毁，下一次替换，保证某些接口可用
    self_->reset();
  }

  // 清空检测列表和ping列表
  flags_.set(static_cast<size_t>(flag_t::kResettingGc), true);
  event_timer_.pending_endpoint_gc_list.clear();
  event_timer_.pending_connection_gc_list.clear();
  {
    std::vector<endpoint::ptr_t> force_clear_endpoint;
    force_clear_endpoint.reserve(event_timer_.ping_list.size());
    // 清理ping定时器
    for (timer_desc_ls<const endpoint *, ::atfw::util::memory::weak_rc_ptr<endpoint>>::type::iterator iter =
             event_timer_.ping_list.begin();
         iter != event_timer_.ping_list.end(); ++iter) {
      if (iter->second && iter->second->second.expired()) {
        continue;
      }
      force_clear_endpoint.push_back(iter->second->second.lock());
    }

#if defined(ATBUS_MACRO_ABORT_ON_PROTECTED_ERROR) && ATBUS_MACRO_ABORT_ON_PROTECTED_ERROR
    assert(0 == force_clear_endpoint.size());
#endif

    for (auto &item : force_clear_endpoint) {
      if (item) {
        item->reset();
        item->clear_ping_timer();
        item.reset();
      }
    }
    event_timer_.ping_list.clear();
  }

  // 引用的数据(正在进行的连接)也必须全部释放完成
  // 保证延迟释放的连接也释放完成
  while (!ref_objs_.empty()) {
    uv_run(get_evloop(), UV_RUN_ONCE);
  }

  // 基础数据
  iostream_channel_.reset();  // 这里结束后就不会再触发回调了
  iostream_conf_.reset();

  // 不用重置ev_loop_，其他地方还可以用
  // 只能通过init函数重新初始化来修改它
  // if (nullptr != ev_loop_) {
  //     ev_loop_ = nullptr;
  // }

  if (nullptr != static_buffer_) {
    detail::buffer_block::free(static_buffer_);
    static_buffer_ = nullptr;
  }

  conf_.flags.reset();
  state_ = state_t::kCreated;
  flags_.reset();

  self_data_messages_.clear();
  self_command_messages_.clear();

  return EN_ATBUS_ERR_SUCCESS;
}

ATBUS_MACRO_API int node::proc(std::chrono::system_clock::time_point now) {
  flag_guard_t fgd_proc(this, flag_t::kInProc);
  if (!fgd_proc) {
    return 0;
  }

  if (now > event_timer_.tick) {
    event_timer_.tick = now;
  }

  if (state_t::kCreated == state_) {
    return EN_ATBUS_ERR_NOT_INITED;
  }

  int ret = 0;
  // stop action happened between previous proc and this one
  if (flags_.test(static_cast<size_t>(flag_t::kShutdown))) {
    ret = 1 + dispatch_all_self_messages();
    reset();
    return ret;
  }

  // TODO 以后可以优化成event_fd通知，这样就不需要轮询了
  // 点对点IO流通道
  for (std::unordered_map<std::string, connection::ptr_t>::iterator iter = proc_connections_.begin();
       iter != proc_connections_.end(); ++iter) {
    ret += iter->second->proc(*this, now);
  }

  // connection超时下线
  while (!event_timer_.connecting_list_by_ptr.empty()) {
    timer_desc_ls<const connection *, connection::ptr_t>::type::iterator iter =
        event_timer_.connecting_list_by_ptr.begin();

    if (!iter->second) {
      event_timer_.connecting_list_by_ptr.erase(iter);
      continue;
    }

    if (!iter->second->second) {
      event_timer_.connecting_list_by_ptr.erase(iter);
      continue;
    }

    auto conn = iter->second->second;

    if (conn->is_connected()) {
      remove_connection_timer(conn.get(), false);
      continue;
    }

    if (iter->second->first >= now) {
      break;
    }

    if (!conn->check_flag(connection::flag_t::kTemporary)) {
      ATBUS_FUNC_NODE_ERROR(*this, nullptr, conn.get(), 0, EN_ATBUS_ERR_NODE_TIMEOUT, "connection {} timeout",
                            conn->get_address().address);
    }
    remove_connection_timer(conn.get(), true);
  }

  // 上游节点操作
  if (0 != get_id() && !conf_.upstream_address.empty() &&
      event_timer_.upstream_op_timepoint > std::chrono::system_clock::from_time_t(0) &&
      event_timer_.upstream_op_timepoint < now) {
    // 获取命令节点
    connection *ctl_conn = nullptr;
    if (node_upstream_.node_ && self_) {
      ctl_conn = self_->get_ctrl_connection(node_upstream_.node_.get());
    }

    // 上游节点重连
    if (nullptr == ctl_conn) {
      int res = connect(conf_.upstream_address);
      if (res < 0) {
        ATBUS_FUNC_NODE_ERROR(*this, nullptr, nullptr, 0, static_cast<ATBUS_ERROR_TYPE>(res),
                              "reconnect upstream node {} failed", conf_.upstream_address);
        event_timer_.upstream_op_retry_interval = next_upstream_op_retry_interval(
            conf_, event_timer_.upstream_op_retry_interval, flags_.test(static_cast<size_t>(flag_t::kActived)));

        event_timer_.upstream_op_timepoint = now + event_timer_.upstream_op_retry_interval;
      } else {
        // 下一次判定上游节点连接超时再重新连接
        // first_idle_timeout 是连接和握手的确认时限，不影响重试退避间隔
        event_timer_.upstream_op_timepoint = now + conf_.first_idle_timeout;
        state_ = state_t::kConnectingUpstream;
      }
    } else {
      if (node_upstream_.node_ && !node_upstream_.node_->is_available() &&
          node_upstream_.node_->get_stat_created_time() + conf_.first_idle_timeout < now) {
        add_endpoint_gc_list(node_upstream_.node_);
      } else {
        int res = ping_endpoint(*node_upstream_.node_);
        if (res < 0) {
          ATBUS_FUNC_NODE_ERROR(*this, nullptr, nullptr, 0, static_cast<ATBUS_ERROR_TYPE>(res),
                                "ping upstream node {} failed", conf_.upstream_address);
        }
      }

      // ping包不需要重试
      event_timer_.upstream_op_timepoint = now + conf_.ping_interval;
    }
  }

  // Ping包
  {
    while (true) {
      if (event_timer_.ping_list.empty()) {
        break;
      }

      timer_desc_ls<const endpoint *, ::atfw::util::memory::weak_rc_ptr<endpoint>>::type::iterator timer_iter =
          event_timer_.ping_list.begin();
      if (!timer_iter->second) {
        event_timer_.ping_list.pop_front();
        continue;
      }
      auto &timer_obj_ptr = timer_iter->second;

      std::chrono::system_clock::time_point timeout_tick = timer_obj_ptr->first;
      if (timeout_tick > now) {
        break;
      }

      endpoint::ptr_t next_ep = timer_obj_ptr->second.lock();
      if (!next_ep) {
        event_timer_.ping_list.pop_front();
        continue;
      }

      // Ping
      // 前检测有效性，如果超出最大首次空闲时间后还处于不可用状态（没有数据连接），可能是等待对方连接超时。这时候需要踢下线
      if (!next_ep->is_available() && next_ep->get_stat_created_time() + conf_.first_idle_timeout < now) {
        add_endpoint_gc_list(next_ep);
        // 多追加一次，以防万一状态错误能够自动恢复或则再次回收
        // 正常是不会触发这次的定时器的，一会回收的时候会删除掉
        next_ep->add_ping_timer();
        continue;
      }

      // 已移除对象则忽略, 上游节点使用上面的定时ping流程
      if (next_ep != node_upstream_.node_) {
        ping_endpoint(*next_ep);
      }

      // 重设定时器
      next_ep->add_ping_timer();

      // 如果endpoint对象过期了这里也要移除（保护性措施，理论上不会跑到）
      while (!event_timer_.ping_list.empty()) {
        if (!event_timer_.ping_list.front().second) {
          event_timer_.ping_list.pop_front();
          continue;
        }
        break;
      }

      if (event_timer_.ping_list.empty()) {
        break;
      }

      // 如果迭代器已经被其他流程移除了则忽略
      auto &next_timer_obj = event_timer_.ping_list.front();
      std::chrono::system_clock::time_point next_tick = next_timer_obj.second->first;
      if (next_tick > now) {
        break;
      }

      if (next_tick != timeout_tick) {
        next_ep.reset();
      } else {
        endpoint::ptr_t test_ep = next_timer_obj.second->second.lock();
        if (test_ep == next_ep) {
#if defined(ATBUS_MACRO_ABORT_ON_PROTECTED_ERROR) && ATBUS_MACRO_ABORT_ON_PROTECTED_ERROR
          assert(false);
#endif
          event_timer_.ping_list.pop_front();
          next_ep.reset();
        }
      }
    }
  }

  // dispatcher all self messages
  ret += dispatch_all_self_messages();

  // GC - endpoint
  if (!event_timer_.pending_endpoint_gc_list.empty()) {
    flag_guard_t fgd_gc_endpoints(this, flag_t::kInGcEndpoints);
    std::list<endpoint::ptr_t> checked;
    checked.swap(event_timer_.pending_endpoint_gc_list);

    for (std::list<endpoint::ptr_t>::iterator iter = checked.begin(); iter != checked.end(); ++iter) {
      if (*iter) {
        if (false == (*iter)->is_available()) {
          (*iter)->reset();
          ATBUS_FUNC_NODE_INFO(*this, (*iter).get(), nullptr, "endpoint gc timeout and reset");
          remove_endpoint((*iter)->get_id(), (*iter).get());
        }
      }
    }

    // 再清理一次，因为endpoint::reset可能触发进入pending_endpoint_gc_list
    event_timer_.pending_endpoint_gc_list.clear();
  }

  // GC - connection
  if (!event_timer_.pending_connection_gc_list.empty()) {
    flag_guard_t fgd_gc_connections(this, flag_t::kInGcConnections);
    event_timer_.pending_connection_gc_list.clear();
  }

  // stop action happened in any callback
  if (flags_.test(static_cast<size_t>(flag_t::kShutdown))) {
    reset();
    return ret + 1;
  }

  return ret;
}

ATBUS_MACRO_API int node::poll() {
  flag_guard_t fgd_poll(this, flag_t::kInPoll);
  if (!fgd_poll) {
    return 0;
  }

  // stop action happened between previous proc and this one
  if (flags_.test(static_cast<size_t>(flag_t::kShutdown))) {
    int ret = 1 + dispatch_all_self_messages();
    reset();
    return ret;
  }

  // point to point IO stream channels
  int loop_left = conf_.loop_times;
  size_t stat_dispatch = stat_.dispatch_times;
  while (iostream_channel_ && loop_left > 0 &&
         EN_ATBUS_ERR_EV_RUN == channel::io_stream_run(get_iostream_channel(), adapter::run_mode_t::kNoWait)) {
    --loop_left;
  }

  int ret = static_cast<int>(stat_.dispatch_times - stat_dispatch);

  // dispatcher all self messages
  ret += dispatch_all_self_messages();

  // GC - endpoint
  if (!event_timer_.pending_endpoint_gc_list.empty() && !check_flag(flag_t::kInGcEndpoints)) {
    flag_guard_t fgd_gc_endpoints(this, flag_t::kInGcEndpoints);
    std::list<endpoint::ptr_t> checked;
    checked.swap(event_timer_.pending_endpoint_gc_list);

    for (std::list<endpoint::ptr_t>::iterator iter = checked.begin(); iter != checked.end(); ++iter) {
      if (*iter) {
        if (false == (*iter)->is_available()) {
          (*iter)->reset();
          ATBUS_FUNC_NODE_DEBUG(*this, (*iter).get(), nullptr, nullptr, "endpoint handshake timeout and reset");
          remove_endpoint((*iter)->get_id(), (*iter).get());
        }
      }
    }

    // 再清理一次，因为endpoint::reset可能触发进入pending_endpoint_gc_list
    event_timer_.pending_endpoint_gc_list.clear();
  }

  // GC - connection
  if (!event_timer_.pending_connection_gc_list.empty() && !check_flag(flag_t::kInGcConnections)) {
    flag_guard_t fgd_gc_connections(this, flag_t::kInGcConnections);
    event_timer_.pending_connection_gc_list.clear();
  }

  // stop action happened in any callback
  if (flags_.test(static_cast<size_t>(flag_t::kShutdown))) {
    reset();
    return ret + 1;
  }

  return ret;
}

ATBUS_MACRO_API int node::listen(gsl::string_view addr_str) {
  if (state_t::kCreated == state_) {
    return EN_ATBUS_ERR_NOT_INITED;
  }

  if (!self_) {
    return EN_ATBUS_ERR_NOT_INITED;
  }

  connection::ptr_t conn = connection::create(this, addr_str, true);
  if (!conn) {
    return EN_ATBUS_ERR_MALLOC;
  }

  int ret = conn->listen();
  if (ret < 0) {
    return ret;
  }

  // 添加到self_里
  if (false == self_->add_connection(conn.get(), false)) {
    return EN_ATBUS_ERR_ALREADY_INITED;
  }

  // 记录监听地址
  self_->add_listen(conn->get_address().address);

  ATBUS_FUNC_NODE_DEBUG(*this, self_.get(), conn.get(), nullptr, "listen to {} success", addr_str);

  return EN_ATBUS_ERR_SUCCESS;
}

ATBUS_MACRO_API int node::connect_audp(gsl::string_view addr, const channel::io_stream_udp_connect_options &options,
                                       connection::ptr_t &out) {
  out.reset();
  if (state_ == state_t::kCreated) {
    return EN_ATBUS_ERR_NOT_INITED;
  }
  channel::channel_address_t address;
  if (!channel::make_address(addr, address) || address.scheme != "audp") {
    return EN_ATBUS_ERR_CHANNEL_ADDR_INVALID;
  }
  auto conn = connection::create(this, addr, false, false);
  if (!conn) {
    return EN_ATBUS_ERR_MALLOC;
  }
  conn->audp_->options = options;
  int result = conn->connect();
  if (result == EN_ATBUS_ERR_SUCCESS) {
    out = std::move(conn);
  } else {
    conn->reset();
  }
  return result;
}

ATBUS_MACRO_API bool node::has_pending_audp_send() const {
  for (const auto &entry : audp_connections_) {
    if (entry.second->has_pending_audp_send()) {
      return true;
    }
  }
  return false;
}

ATBUS_MACRO_API int node::connect(gsl::string_view addr_str) {
  if (state_t::kCreated == state_) {
    return EN_ATBUS_ERR_NOT_INITED;
  }

  // if there is already connection of this addr not completed, just return success
  auto iter = event_timer_.connecting_list_by_channel.find(connection::pending_address_key(addr_str));
  if (iter != event_timer_.connecting_list_by_channel.end()) {
    if (iter->second && !iter->second->is_connected()) {
      return EN_ATBUS_ERR_SUCCESS;
    }
  }

  connection::ptr_t conn = connection::create(this, addr_str, false);
  if (!conn) {
    return EN_ATBUS_ERR_MALLOC;
  }

  // 内存通道和共享内存通道不允许协商握手，必须直接指定endpoint
  // NOLINTNEXTLINE(bugprone-suspicious-stringview-data-usage)
  if (addr_str.size() >= 4 && 0 == UTIL_STRFUNC_STRNCASE_CMP("mem:", addr_str.data(), 4)) {
    return EN_ATBUS_ERR_ACCESS_DENY;
  }
  // NOLINTNEXTLINE(bugprone-suspicious-stringview-data-usage)
  if (addr_str.size() >= 4 && 0 == UTIL_STRFUNC_STRNCASE_CMP("shm:", addr_str.data(), 4)) {
    return EN_ATBUS_ERR_ACCESS_DENY;
  }

  int ret = conn->connect();
  if (ret < 0) {
    if (conn->audp_) {
      conn->reset();
    }
    return ret;
  }

  ATBUS_FUNC_NODE_DEBUG(*this, nullptr, conn.get(), nullptr, "connect to {} success", addr_str);

  return EN_ATBUS_ERR_SUCCESS;
}

ATBUS_MACRO_API int node::connect(gsl::string_view addr_str, endpoint *ep) {
  if (state_t::kCreated == state_) {
    return EN_ATBUS_ERR_NOT_INITED;
  }

  if (nullptr == ep) {
    return EN_ATBUS_ERR_PARAMS;
  }

  // if there is already connection of this addr not completed, just return success
  auto iter = event_timer_.connecting_list_by_channel.find(connection::pending_address_key(addr_str));
  if (iter != event_timer_.connecting_list_by_channel.end()) {
    if (iter->second && !iter->second->is_connected() &&
        (iter->second->get_binding() == ep ||
         (iter->second->audp_ && iter->second->audp_->options.expected_bus_id == ep->get_id()))) {
      return EN_ATBUS_ERR_SUCCESS;
    }
  }

  connection::ptr_t conn = connection::create(this, addr_str, false);
  if (!conn) {
    return EN_ATBUS_ERR_MALLOC;
  }

  if (conn->audp_) {
    conn->audp_->options.expected_bus_id = ep->get_id();
    int result = conn->connect();
    if (result < 0) {
      conn->reset();
    }
    return result;
  }
  int ret = conn->connect();
  if (ret < 0) {
    return ret;
  }

  ATBUS_FUNC_NODE_DEBUG(*this, ep, conn.get(), nullptr, "connect to {} and bind to a endpoint {} success", addr_str,
                        ep->get_id());

  if (addr_str.size() >= 4 &&
      // NOLINTNEXTLINE(bugprone-suspicious-stringview-data-usage)
      (0 == UTIL_STRFUNC_STRNCASE_CMP("mem:", addr_str.data(), 4) ||
       // NOLINTNEXTLINE(bugprone-suspicious-stringview-data-usage)
       0 == UTIL_STRFUNC_STRNCASE_CMP("shm:", addr_str.data(), 4))) {
    if (ep->add_connection(conn.get(), true)) {
      return EN_ATBUS_ERR_SUCCESS;
    }
  } else {
    if (ep->add_connection(conn.get(), false)) {
      return EN_ATBUS_ERR_SUCCESS;
    }
  }

  return EN_ATBUS_ERR_BAD_DATA;
}

ATBUS_MACRO_API int node::disconnect(bus_id_t id) {
  if (node_upstream_.node_ && id == node_upstream_.node_->get_id()) {
    endpoint::ptr_t ep_ptr;
    ep_ptr.swap(node_upstream_.node_);

    // event
    if (event_message_.on_endpoint_removed) {
      flag_guard_t fgd(this, flag_t::kInCallback);
      event_message_.on_endpoint_removed(std::cref(*this), ep_ptr.get(), EN_ATBUS_ERR_SUCCESS);
    }

    ep_ptr->reset();
    return EN_ATBUS_ERR_SUCCESS;
  }

  endpoint *ep = find_route(node_route_, id);
  if (nullptr != ep && ep->get_id() == id) {
    endpoint::ptr_t ep_ptr = ep->watch();

    // 移除连接关系
    remove_child(node_route_, id);

    ep_ptr->reset();
    return EN_ATBUS_ERR_SUCCESS;
  }

  return EN_ATBUS_ERR_ATNODE_NOT_FOUND;
}

ATBUS_MACRO_API protocol::ATBUS_CRYPTO_KEY_EXCHANGE_TYPE node::get_crypto_key_exchange_type() const noexcept {
  return crypto_key_exchange_type_;
}

ATBUS_MACRO_API const ::atfw::util::crypto::dh::shared_context::ptr_t &node::get_crypto_key_exchange_context()
    const noexcept {
  return crypto_key_exchange_context_;
}

ATBUS_MACRO_API int node::send_data(bus_id_t tid, int32_t type, gsl::span<const unsigned char> data) {
  send_data_options_t options;
  return send_data(tid, type, data, options);
}

ATBUS_MACRO_API int node::send_data(bus_id_t tid, int32_t type, gsl::span<const unsigned char> data,
                                    send_data_options_t &options) {
  if (state_t::kCreated == state_) {
    return EN_ATBUS_ERR_NOT_INITED;
  }

  if (data.size() > conf_.message_size) {
    return EN_ATBUS_ERR_INVALID_SIZE;
  }

  ::ATBUS_MACRO_PROTOBUF_NAMESPACE_ID::ArenaOptions arena_options;
  arena_options.initial_block_size = ATBUS_MACRO_RESERVED_SIZE;
  message m{arena_options};

  atbus::protocol::message_head &head = m.mutable_head();
  atbus::protocol::forward_data *body = m.mutable_body().mutable_data_transform_req();
  if (nullptr == body) {
    ATBUS_FUNC_NODE_ERROR(*this, nullptr, nullptr, 0, EN_ATBUS_ERR_MALLOC, "failed to allocate forward_data");
    return EN_ATBUS_ERR_MALLOC;
  }

  uint64_t self_id = get_id();
  uint32_t flags = 0;
  if (options.check_flag(send_data_options_t::flag_type::kRequireResponse)) {
    flags |= atbus::protocol::FORWARD_DATA_FLAG_REQUIRE_RSP;
  }

  // all transfer message must be send by a verified connect, there is no need to check access token again

  head.set_version(get_protocol_version());
  head.set_type(type);
  head.set_source_bus_id(self_id);
  if (0 == options.sequence) {
    options.sequence = allocate_message_sequence();
  }
  head.set_sequence(options.sequence);

  body->set_from(self_id);
  body->set_to(tid);
  body->add_router(self_id);
  body->mutable_content()->assign(reinterpret_cast<const char *>(data.data()), data.size());
  body->set_flags(flags);

  return send_data_message(tid, m, options);
}

ATBUS_MACRO_API int node::send_custom_command(bus_id_t tid, gsl::span<gsl::span<const unsigned char>> args) {
  send_data_options_t options;
  return send_custom_command(tid, args, options);
}

ATBUS_MACRO_API int node::send_custom_command(bus_id_t tid, gsl::span<gsl::span<const unsigned char>> args,
                                              send_data_options_t &options) {
  return send_custom_command_impl(tid, nullptr, args, options);
}

ATBUS_MACRO_API int node::send_custom_command(connection &conn, gsl::span<gsl::span<const unsigned char>> args,
                                              send_data_options_t &options) {
  if (conn.owner_ != this || !conn.audp_ || !conn.is_connected()) {
    return EN_ATBUS_ERR_ATNODE_NO_CONNECTION;
  }
  return send_custom_command_impl(conn.audp_->peer_id, &conn, args, options);
}

int node::send_custom_command_impl(bus_id_t tid, connection *direct, gsl::span<gsl::span<const unsigned char>> args,
                                   send_data_options_t &options) {
  if (state_t::kCreated == state_) {
    return EN_ATBUS_ERR_NOT_INITED;
  }

  size_t sum_len = 0;
  for (const auto &arg : args) {
    sum_len += arg.size();
  }

  if (sum_len > conf_.message_size) {
    return EN_ATBUS_ERR_INVALID_SIZE;
  }

  ::ATBUS_MACRO_PROTOBUF_NAMESPACE_ID::ArenaOptions arena_options;
  arena_options.initial_block_size = ATBUS_MACRO_RESERVED_SIZE;
  message m{arena_options};

  atbus::protocol::message_head &head = m.mutable_head();
  atbus::protocol::custom_command_data *body = m.mutable_body().mutable_custom_command_req();
  if (nullptr == body) {
    ATBUS_FUNC_NODE_ERROR(*this, nullptr, nullptr, 0, EN_ATBUS_ERR_MALLOC, "failed to allocate custom command");
    return EN_ATBUS_ERR_MALLOC;
  }

  uint64_t self_id = get_id();
  if (0 == options.sequence) {
    options.sequence = allocate_message_sequence();
  }
  head.set_sequence(options.sequence);

  head.set_version(get_protocol_version());
  head.set_source_bus_id(self_id);

  body->set_from(self_id);
  body->mutable_commands()->Reserve(static_cast<int>(args.size()));
  for (const auto &arg : args) {
    ::atframework::atbus::protocol::custom_command_argv *arg_ptr = body->add_commands();
    if (nullptr == arg_ptr) {
      continue;
    }

    arg_ptr->mutable_arg()->assign(reinterpret_cast<const char *>(arg.data()), arg.size());
  }

  if (direct != nullptr) {
    sign_custom_command(*body, direct);
    return message_handler::send_message(*this, *direct, m);
  }
  return send_message_impl(tid, m, &endpoint::get_data_connection, nullptr, nullptr, options, true);
}

void node::sign_custom_command(protocol::custom_command_data &body, const connection *conn) {
  if (conn && conn->audp_) {
    message_handler::generate_access_data(*body.mutable_access_key(), get_id(), random_engine_.random(),
                                          random_engine_.random(), {&conn->audp_->credential, 1}, body);
  } else if (!get_conf().access_tokens.empty()) {
    message_handler::generate_access_data(
        *body.mutable_access_key(), get_id(), static_cast<uint64_t>(random_engine_.random()),
        static_cast<uint64_t>(random_engine_.random()), gsl::make_span(get_conf().access_tokens), body);
  }
}

ATBUS_MACRO_API ATBUS_ERROR_TYPE node::get_peer_channel(bus_id_t tid, endpoint::get_connection_fn_t fn,
                                                        endpoint **ep_out, connection **conn_out,
                                                        topology_peer::ptr_t *next_hop_peer,
                                                        const get_peer_options_t &options) {
  if (!self_) {
    return EN_ATBUS_ERR_NOT_INITED;
  }

#define ASSIGN_EPCONN()                    \
  if (nullptr != ep_out) *ep_out = target; \
  if (nullptr != conn_out) *conn_out = conn

  endpoint *target = nullptr;
  connection *conn = nullptr;

  ASSIGN_EPCONN();

  if (state_t::kCreated == state_) {
    return EN_ATBUS_ERR_NOT_INITED;
  }

  if (tid == get_id()) {
    return EN_ATBUS_ERR_ATNODE_INVALID_ID;
  }

  do {
    // 上游节点
    if (node_upstream_.node_ && node_upstream_.node_->get_id() == tid) {
      if (is_in_blacklist(tid, options)) {
        break;
      }

      target = node_upstream_.node_.get();
      conn = (self_.get()->*fn)(target);

      if (next_hop_peer != nullptr && topology_registry_) {
        *next_hop_peer = topology_registry_->get_peer(target->get_id());
      }

      ASSIGN_EPCONN();
      break;
    }

    // 直连节点
    target = find_route(node_route_, tid);
    if (nullptr != target) {
      if (is_in_blacklist(tid, options)) {
        break;
      }

      conn = (self_.get()->*fn)(target);

      if (next_hop_peer != nullptr && topology_registry_) {
        *next_hop_peer = topology_registry_->get_peer(target->get_id());
      }

      ASSIGN_EPCONN();
      break;
    }

    topology_peer::ptr_t next_hop_try_peer = nullptr;
    topology_relation_type relation = get_topology_relation(tid, &next_hop_try_peer);
    // 子节点
    if (relation == topology_relation_type::kImmediateDownstream ||
        relation == topology_relation_type::kTransitiveDownstream) {
      if (!next_hop_try_peer) {
        return EN_ATBUS_ERR_ATNODE_INVALID_ID;
      }
      target = find_route(node_route_, next_hop_try_peer->get_bus_id());
      if (nullptr != target) {
        if (is_in_blacklist(next_hop_try_peer->get_bus_id(), options)) {
          break;
        }
        conn = (self_.get()->*fn)(target);

        if (next_hop_peer != nullptr) {
          *next_hop_peer = next_hop_try_peer;
        }

        ASSIGN_EPCONN();
        break;
      }
      return EN_ATBUS_ERR_ATNODE_INVALID_ID;
    }

    // 只有邻居节点,远方节点,间接上游都可以走上游节点。有个特殊情况是未注册拓扑关系视为远方节点，也允许走上游节点
    if (relation == topology_relation_type::kSelf) {
      return EN_ATBUS_ERR_ATNODE_INVALID_ID;
    }

    // 自动发现邻居路由
    /**
     *     F1 ----主动连接---- F2
     *    /  \                /  \
     *  C11  C12            C21  C22
     * 当F1发往C21或C22时触发这种情况
     */
    if (relation == topology_relation_type::kOtherUpstreamPeer && topology_registry_) {
      auto find_nearest_neighbour_peer = topology_registry_->get_peer(tid);
      if (find_nearest_neighbour_peer) {
        find_nearest_neighbour_peer = find_nearest_neighbour_peer->get_upstream();
      }
      while (find_nearest_neighbour_peer) {
        if (is_in_blacklist(find_nearest_neighbour_peer->get_bus_id(), options)) {
          find_nearest_neighbour_peer = find_nearest_neighbour_peer->get_upstream();
          continue;
        }

        target = find_route(node_route_, find_nearest_neighbour_peer->get_bus_id());
        if (nullptr != target) {
          conn = (self_.get()->*fn)(target);

          if (next_hop_peer != nullptr) {
            *next_hop_peer = find_nearest_neighbour_peer;
          }

          ASSIGN_EPCONN();
          break;
        }
        find_nearest_neighbour_peer = find_nearest_neighbour_peer->get_upstream();
      }
      if (nullptr != target) {
        break;
      }
    }

    // Fallback到上游转发
    /**
     *     F1     |    F1 ----主动连接---- F2
     *    /  \    |   /  \                /  \
     *  C11  C12  | C11  C12            C21  C22
     * 当C11发往C12和C11/C12发往C21/C22时触发这种情况
     */
    if (!options.check_flag(get_peer_options_t::option_type::kNoUpstream) && node_upstream_.node_) {
      if (is_in_blacklist(node_upstream_.node_->get_id(), options)) {
        break;
      }

      target = node_upstream_.node_.get();
      conn = (self_.get()->*fn)(target);

      if (next_hop_peer != nullptr && topology_registry_) {
        *next_hop_peer = topology_registry_->get_peer(target->get_id());
      }

      ASSIGN_EPCONN();
      break;
    }
  } while (false);

#undef ASSIGN_EPCONN

  if (nullptr == target) {
    return EN_ATBUS_ERR_ATNODE_INVALID_ID;
  }

  if (nullptr == conn) {
    return EN_ATBUS_ERR_ATNODE_NO_CONNECTION;
  }

  return EN_ATBUS_ERR_SUCCESS;
}

ATBUS_MACRO_API void node::set_topology_upstream(bus_id_t tid) {
  // 上游节点已经设置了，那拓扑关系也一定是一样的
  if (node_upstream_.node_ && node_upstream_.node_->get_id() == tid) {
    return;
  }

  // 当前节点是临时节点的话，不用处理拓扑关系
  bus_id_t self_id = get_id();
  if (self_id == 0 || !topology_registry_) {
    return;
  }

  // 初始化先复制一份，后面再更新
  topology_peer::ptr_t self_topology = topology_registry_->get_peer(self_id);

  // 上游未变化则直接跳过
  if (self_topology) {
    if (tid == 0 && !self_topology->get_upstream()) {
      return;
    }
    if (tid != 0 && self_topology->get_upstream() && self_topology->get_upstream()->get_bus_id() == tid) {
      return;
    }
  }

  // 不合法的上游关系则跳过
  if (!topology_registry_->update_peer(self_id, tid, nullptr)) {
    return;
  }

  // 更新上游 endpoint
  if (node_upstream_.node_) {
    insert_child(node_route_, node_upstream_.node_, true);
  }

  if (tid == 0) {
    node_upstream_.node_.reset();
  } else {
    node_upstream_.node_ = find_route(node_route_, tid);
    if (node_upstream_.node_) {
      remove_child(node_route_, tid, nullptr, true);
    }
  }

  // event
  if (event_message_.on_topology_update_upstream) {
    topology_peer::ptr_t upstream;
    if (tid != 0) {
      upstream = topology_registry_->get_peer(tid);
    }
    if (!self_topology) {
      self_topology = topology_registry_->get_peer(self_id);
    }
    if (self_topology) {
      flag_guard_t fgd(this, flag_t::kInCallback);
      event_message_.on_topology_update_upstream(std::cref(*this), self_topology, upstream,
                                                 self_topology->internal_get_topology_data_ptr());
    }
  }
}

ATBUS_MACRO_API endpoint *node::get_endpoint(bus_id_t tid) noexcept {
  if (node_upstream_.node_ && node_upstream_.node_->get_id() == tid) {
    return node_upstream_.node_.get();
  }

  endpoint *res = find_route(node_route_, tid);
  if (nullptr != res && res->get_id() == tid) {
    return res;
  }

  return nullptr;
}

ATBUS_MACRO_API const endpoint *node::get_endpoint(bus_id_t tid) const noexcept {
  return const_cast<node *>(this)->get_endpoint(tid);
}

ATBUS_MACRO_API ATBUS_ERROR_TYPE node::add_endpoint(const endpoint::ptr_t &ep) {
  if (!ep) {
    return EN_ATBUS_ERR_PARAMS;
  }

  if (flags_.test(static_cast<size_t>(flag_t::kResetting))) {
    return EN_ATBUS_ERR_CLOSING;
  }

  if (!self_) {
    return EN_ATBUS_ERR_NOT_INITED;
  }

  if (this != ep->get_owner()) {
    return EN_ATBUS_ERR_PARAMS;
  }

  // 快速更新上游
  bool is_update_upstream = false;
  if (node_upstream_.node_) {
    if (node_upstream_.node_ == ep) {
      return EN_ATBUS_ERR_SUCCESS;
    }
    if (node_upstream_.node_->get_id() == ep->get_id()) {
      is_update_upstream = true;
    }
  }

  if (!is_update_upstream && 0 != get_id() && topology_registry_) {
    topology_peer::ptr_t peer = topology_registry_->get_peer(get_id());
    if (peer && peer->get_upstream()) {
      bus_id_t upstream_id = peer->get_upstream()->get_bus_id();
      if (upstream_id == ep->get_id()) {
        is_update_upstream = true;
      }
    }
  }

  // 上游节点单独判定
  if (is_update_upstream) {
    node_upstream_.node_ = ep;

    if (!ep->get_flag(endpoint::flag_t::kHasPingTimer)) {
      ep->add_ping_timer();
    }

    if ((state_t::kLostUpstream == get_state() || state_t::kConnectingUpstream == get_state()) &&
        check_flag(flag_t::kUpstreamRegDone)) {
      // 这里是自己先注册到上游节点，然后才完成上游节点对自己的注册流程，在message_handler::on_recv_node_reg_rsp里已经标记
      // kUpstreamRegDone 了
      on_actived();
    }

    // event
    if (event_message_.on_endpoint_added) {
      flag_guard_t fgd(this, flag_t::kInCallback);
      event_message_.on_endpoint_added(std::cref(*this), ep.get(), EN_ATBUS_ERR_SUCCESS);
    }

    return EN_ATBUS_ERR_SUCCESS;
  }

  if (insert_child(node_route_, ep)) {
    ep->add_ping_timer();

    return EN_ATBUS_ERR_SUCCESS;
  }
  return EN_ATBUS_ERR_ATNODE_MASK_CONFLICT;
}

ATBUS_MACRO_API ATBUS_ERROR_TYPE node::remove_endpoint(bus_id_t tid) { return remove_endpoint(tid, nullptr); }

ATBUS_MACRO_API bool node::is_endpoint_available(bus_id_t tid) const {
  if (!flags_.test(static_cast<size_t>(flag_t::kActived))) {
    return false;
  }

  if (!self_) {
    return false;
  }

  endpoint *ep = const_cast<endpoint *>(get_endpoint(tid));
  if (nullptr == ep) {
    return false;
  }

  return 0 == get_id() || nullptr != self_->get_data_connection(ep, false);
}

ATBUS_MACRO_API bool node::check_access_hash(const ::atframework::atbus::protocol::access_data &access_key,
                                             atfw::util::nostd::string_view plaintext, connection *conn) const {
  return check_access_hash_impl(access_key, plaintext, conn, nullptr);
}

bool node::check_access_hash_impl(const protocol::access_data &access_key, atfw::util::nostd::string_view plaintext,
                                  connection *conn, bool *credential_matched) const {
  constexpr size_t kSha256SignatureSize = 32;
  if (credential_matched != nullptr) {
    *credential_matched = false;
  }
  const endpoint *ep = conn == nullptr ? nullptr : conn->get_binding();
  if (access_key.algorithm() != ::atframework::atbus::protocol::ATBUS_ACCESS_DATA_ALGORITHM_HMAC_SHA256) {
    ATBUS_FUNC_NODE_ERROR(*this, ep, conn, 0, EN_ATBUS_ERR_ALGORITHM_NOT_SUPPORT,
                          "access hash algorithm {} not supported", static_cast<int>(access_key.algorithm()));
    return false;
  }

  if (conf_.access_tokens.empty() && access_key.signature().empty()) {
    return true;
  }

  if (conf_.access_tokens.empty()) {
    ATBUS_FUNC_NODE_ERROR(
        *this, ep, conn, 0, EN_ATBUS_ERR_ACCESS_DENY,
        "access hash configuration is empty; we do not allow handshaking an endpoint with a signature.");
    return false;
  }

  if (access_key.signature().empty()) {
    ATBUS_FUNC_NODE_ERROR(*this, ep, conn, 0, EN_ATBUS_ERR_ACCESS_DENY,
                          "access hash configuration is not empty; signature is required.");
    return false;
  }

  // TODO(owent): 如果要阻挡重放攻击，需要验证和记录近期的nonce重复，也需要保证生成nonce的算法保证在一段时间内不重复

  for (const auto &access_token : conf_.access_tokens) {
    std::string real_signature = message_handler::calculate_access_data_signature(
        access_key, gsl::make_span(access_token.data(), access_token.size()), plaintext);
    if (real_signature.size() != kSha256SignatureSize) {
      continue;
    }
    for (const auto &expect_signature : access_key.signature()) {
      if (real_signature == expect_signature) {
        if (credential_matched != nullptr) {
          *credential_matched = !access_token.empty() && real_signature.size() == kSha256SignatureSize;
        }
        return true;
      }
    }
  }

  ATBUS_FUNC_NODE_ERROR(*this, ep, conn, 0, EN_ATBUS_ERR_ACCESS_DENY, "no valid access hash found.");
  return false;
}

ATBUS_MACRO_API const std::string &node::get_hash_code() const { return hash_code_; }

ATBUS_MACRO_API channel::io_stream_channel *node::get_iostream_channel() {
  if (iostream_channel_) {
    return iostream_channel_.get();
  }
  iostream_channel_.reset(new channel::io_stream_channel());

  channel::io_stream_init(iostream_channel_.get(), get_evloop(), get_iostream_conf());
  iostream_channel_->data = this;

  // callbacks
  iostream_channel_->evt.callbacks[static_cast<size_t>(channel::io_stream_callback_event_t::ios_fn_t::kAccepted)] =
      connection::iostream_on_accepted;
  iostream_channel_->evt.callbacks[static_cast<size_t>(channel::io_stream_callback_event_t::ios_fn_t::kConnected)] =
      connection::iostream_on_connected;
  iostream_channel_->evt.callbacks[static_cast<size_t>(channel::io_stream_callback_event_t::ios_fn_t::kDisconnected)] =
      connection::iostream_on_disconnected;
  iostream_channel_->evt.callbacks[static_cast<size_t>(channel::io_stream_callback_event_t::ios_fn_t::kReceived)] =
      connection::iostream_on_receive_cb;
  iostream_channel_->evt.callbacks[static_cast<size_t>(channel::io_stream_callback_event_t::ios_fn_t::kWritten)] =
      connection::iostream_on_written;

  return iostream_channel_.get();
}

ATBUS_MACRO_API const endpoint *node::get_self_endpoint() const { return self_ ? self_.get() : nullptr; }

ATBUS_MACRO_API const endpoint *node::get_upstream_endpoint() const { return node_upstream_.node_.get(); }

ATBUS_MACRO_API const node::endpoint_collection_t &node::get_immediate_endpoint_set() const { return node_route_; }

ATBUS_MACRO_API adapter::loop_t *node::get_evloop() {
  // if just created, do not alloc new event loop
  if (state_t::kCreated == state_) {
    return ev_loop_;
  }

  if (nullptr != ev_loop_) {
    return ev_loop_;
  }

  if (nullptr != conf_.ev_loop) {
    return ev_loop_ = conf_.ev_loop;
  }

  ev_loop_ = uv_default_loop();
  return ev_loop_;
}

ATBUS_MACRO_API bus_id_t node::get_id() const { return self_ ? self_->get_id() : 0; }
ATBUS_MACRO_API const node::conf_t &node::get_conf() const { return conf_; }

ATBUS_MACRO_API bool node::check_flag(flag_t f) const { return flags_.test(static_cast<size_t>(f)); }
ATBUS_MACRO_API node::state_t node::get_state() const { return state_; }

ATBUS_MACRO_API node::ptr_t node::get_watcher() { return watcher_.lock(); }

ATBUS_MACRO_API const ::atfw::util::nostd::nonnull<topology_registry::ptr_t> &node::get_topology_registry()
    const noexcept {
  return topology_registry_;
}

ATBUS_MACRO_API topology_relation_type node::get_topology_relation(bus_id_t id,
                                                                   topology_peer::ptr_t *next_hop_peer) const noexcept {
  // 临时节点都是直连
  if (0 == get_id() || !self_) {
    return topology_relation_type::kOtherUpstreamPeer;
  }

  if (id == get_id()) {
    if (next_hop_peer != nullptr && topology_registry_) {
      *next_hop_peer = topology_registry_->get_peer(get_id());
    }
    return topology_relation_type::kSelf;
  }

  topology_relation_type ret = topology_relation_type::kInvalid;
  if (topology_registry_) {
    ret = topology_registry_->get_relation(get_id(), id, next_hop_peer);
  }

  if (ret == topology_relation_type::kInvalid) {
    if (node_upstream_.node_ && id == node_upstream_.node_->get_id()) {
      ret = topology_relation_type::kImmediateUpstream;
    } else if (nullptr != get_endpoint(id)) {
      ret = topology_relation_type::kOtherUpstreamPeer;
    }
  }

  return ret;
}

namespace {
struct ATFW_UTIL_SYMBOL_LOCAL pid_updater;
static pid_updater &get_shared_current_pid();

struct ATFW_UTIL_SYMBOL_LOCAL pid_updater {
  pid_updater() {
#ifdef _MSC_VER
    pid = _getpid();
#else
    pid = getpid();
#endif
    atfw::util::platform::atfork(nullptr, nullptr, []() {
#ifdef _MSC_VER
      get_shared_current_pid().pid = _getpid();
#else
    get_shared_current_pid().pid = getpid();
#endif
    });
  }
  ~pid_updater() {}

  int pid;
};
static pid_updater &get_shared_current_pid() {
  static pid_updater ret;
  return ret;
}
}  // namespace

ATBUS_MACRO_API int node::get_pid() { return get_shared_current_pid().pid; }

namespace {
static std::string &host_name_buffer() {
  static std::string server_addr;
  return server_addr;
}
}  // namespace

ATBUS_MACRO_API const std::string &node::get_hostname() {
  std::string &hn = host_name_buffer();
  if (!hn.empty()) {
    return hn;
  }

  // use sorted mac address first, hostname is too easy to conflict
  {
    std::vector<std::string> all_outter_inters;
    uv_interface_address_t *interface_addrs = nullptr;
    int interface_sz = 0;
    size_t total_size = 0;
    uv_interface_addresses(&interface_addrs, &interface_sz);
    for (int i = 0; i < interface_sz; ++i) {
      uv_interface_address_t *inter_addr = interface_addrs + i;
      if (inter_addr->is_internal) {
        continue;
      }

      std::string one_addr;
      size_t dump_index = 0;
      while (dump_index < sizeof(inter_addr->phys_addr) && 0 == inter_addr->phys_addr[dump_index]) {
        ++dump_index;
      }
      if (dump_index < sizeof(inter_addr->phys_addr)) {
        one_addr.resize((sizeof(inter_addr->phys_addr) - dump_index) * 2);
        atfw::util::string::dumphex(inter_addr->phys_addr + dump_index, (sizeof(inter_addr->phys_addr) - dump_index),
                                    one_addr.data());
      }

      if (!one_addr.empty()) {
        all_outter_inters.push_back(one_addr);
        total_size += one_addr.size();
      }
    }

    std::string hnb;
    if (total_size > 0) {
      hnb.reserve(total_size + all_outter_inters.size());
    }

    std::sort(all_outter_inters.begin(), all_outter_inters.end());
    std::vector<std::string>::iterator new_end = std::unique(all_outter_inters.begin(), all_outter_inters.end());
    all_outter_inters.erase(new_end, all_outter_inters.end());
    for (size_t i = 0; i < all_outter_inters.size(); ++i) {
      if (i > 0) {
        hnb += ":";
      }
      hnb += all_outter_inters[i];
    }

    if (nullptr != interface_addrs) {
      uv_free_interface_addresses(interface_addrs, interface_sz);
    }

    if (!hnb.empty()) {
      hn = atfw::util::hash::sha::hash_to_hex(atfw::util::hash::sha::EN_ALGORITHM_SHA256,
                                              reinterpret_cast<const void *>(hnb.data()), hnb.size(), false);
    }
  }

  if (!hn.empty()) {
    return hn;
  }

  // @see man gethostname
  // 255 or less in posix standard
  // 64 in linux(defined as HOST_NAME_MAX)
  // 256 or less in windows(https://msdn.microsoft.com/en-us/library/windows/desktop/ms738527(v=vs.85).aspx)
  char buffer[256] = {0};
  if (0 == gethostname(buffer, sizeof(buffer))) {
    hn = buffer;
  }
#ifdef _MSC_VER
  else {  // NOLINT: readability/braces
    if (WSANOTINITIALISED == WSAGetLastError()) {
      WSADATA wsaData;
      WORD version = MAKEWORD(2, 0);
      if (0 == WSAStartup(version, &wsaData) && 0 == gethostname(buffer, sizeof(buffer))) {
        hn = buffer;
      }
    }
  }
#endif

  if (!hn.empty()) {
    hn = atfw::util::hash::sha::hash_to_hex(atfw::util::hash::sha::EN_ALGORITHM_SHA256,
                                            reinterpret_cast<const void *>(hn.data()), hn.size(), false);
  }

  return hn;
}

ATBUS_MACRO_API bool node::set_hostname(gsl::string_view hn, bool force) {
  std::string &h = host_name_buffer();
  if (force || h.empty()) {
    h = std::string(hn);
    return true;
  }

  return false;
}

ATBUS_MACRO_API const std::string &node::get_self_hostname() const {
  if (!self_hostname_.empty()) {
    return self_hostname_;
  }

  return get_hostname();
}

ATBUS_MACRO_API void node::set_self_hostname(gsl::string_view hostname) {
  self_hostname_.assign(hostname.data(), hostname.size());
}

ATBUS_MACRO_API int32_t node::get_self_pid() const {
  if (0 != self_pid_) {
    return self_pid_;
  }

  return get_pid();
}

ATBUS_MACRO_API void node::set_self_pid(int32_t pid) noexcept { self_pid_ = pid; }

ATBUS_MACRO_API int32_t node::get_protocol_version() const { return conf_.protocol_version; }

ATBUS_MACRO_API int32_t node::get_protocol_minimal_version() const { return conf_.protocol_minimal_version; }

ATBUS_MACRO_API const std::list<channel::channel_address_t> &node::get_listen_list() const {
  if ATFW_UTIL_LIKELY_CONDITION (self_) {
    return self_->get_listen();
  }

  static std::list<channel::channel_address_t> empty;
  return empty;
}

ATBUS_MACRO_API const std::vector<node::gateway_t> &node::get_gateway_address() const { return conf_.gateway; }

ATBUS_MACRO_API bool node::add_proc_connection(const connection::ptr_t &conn) {
  if (state_t::kCreated == state_) {
    return false;
  }

  if (!conn || conn->get_address().address.empty() ||
      proc_connections_.end() != proc_connections_.find(conn->get_address().address)) {
    return false;
  }

  proc_connections_[conn->get_address().address] = conn;
  return true;
}

ATBUS_MACRO_API bool node::remove_proc_connection(const std::string &conn_key) {
  std::unordered_map<std::string, connection::ptr_t>::iterator iter = proc_connections_.find(conn_key);
  if (iter == proc_connections_.end()) {
    return false;
  }

  proc_connections_.erase(iter);
  return true;
}

ATBUS_MACRO_API bool node::add_connection_timer(const connection::ptr_t &conn) {
  if (state_t::kCreated == state_) {
    return false;
  }

  if (!conn) {
    return false;
  }

  // 如果处于握手阶段，发送节点关系逻辑并加入握手连接池并加入超时判定池
  if (false == conn->is_connected()) {
    bool added = event_timer_.connecting_list_by_ptr
                     .insert_key_value(conn.get(), std::make_pair(event_timer_.tick + conf_.first_idle_timeout, conn))
                     .second;
    if (!added) {
      return false;
    }
    if (conn->get_address().scheme != "audp") {
      event_timer_.connecting_list_by_channel[conn->get_address().address] = conn;
    }
  }

  return true;
}

ATBUS_MACRO_API bool node::remove_connection_timer(const connection *conn, bool reset) {
  if (conn == nullptr) {
    return false;
  }

  connection::ptr_t conn_with_lifetime;
  do {
    auto iter_ptr = event_timer_.connecting_list_by_ptr.find(conn, false);
    if (iter_ptr == event_timer_.connecting_list_by_ptr.end()) {
      break;
    }
    if (!iter_ptr->second) {
      event_timer_.connecting_list_by_ptr.erase(iter_ptr);
      break;
    }

    conn_with_lifetime = std::move(iter_ptr->second->second);
    event_timer_.connecting_list_by_ptr.erase(iter_ptr);
  } while (false);

  {
    auto iter_channel = event_timer_.connecting_list_by_channel.find(conn->get_address().address);
    if (iter_channel != event_timer_.connecting_list_by_channel.end() && iter_channel->second.get() == conn) {
      conn_with_lifetime = std::move(iter_channel->second);
      event_timer_.connecting_list_by_channel.erase(iter_channel);
    }
  }

  // connection::reset 可能重入回调进来，此时已删除则直接直接返回即可
  if (!conn_with_lifetime) {
    return false;
  }

  if (reset) {
    conn_with_lifetime->reset();
  }

  if (event_message_.on_invalid_connection && !conn_with_lifetime->is_connected()) {
    // 确认的临时连接断开不属于无效连接
    if (!conn_with_lifetime->check_flag(connection::flag_t::kTemporary) ||
        !conn_with_lifetime->check_flag(connection::flag_t::kPeerClosed)) {
      flag_guard_t fgd(this, flag_t::kInCallback);
      event_message_.on_invalid_connection(std::cref(*this), conn_with_lifetime.get(), EN_ATBUS_ERR_NODE_TIMEOUT);
    }
  }

  return true;
}

ATBUS_MACRO_API size_t node::get_connection_timer_size() const { return event_timer_.connecting_list_by_ptr.size(); }

ATBUS_MACRO_API std::chrono::system_clock::time_point node::get_timer_tick() const { return event_timer_.tick; }

ATBUS_MACRO_API void node::on_receive_message(connection *conn, message &&m, int status, ATBUS_ERROR_TYPE errcode) {
  if (status < 0 || errcode < 0) {
    gsl::string_view conn_addr;
    if (conn != nullptr) {
      conn_addr = conn->get_address().address;
    }
    if (UV_EOF == status || UV_ECONNRESET == status) {
      const char *msg = UV_EOF == status ? "EOF" : "reset by peer";
      ATBUS_FUNC_NODE_INFO(*this, nullptr, conn, "got {} from {}", msg, conn_addr);
    } else {
      ATBUS_FUNC_NODE_ERROR(*this, nullptr, conn, status, errcode, "receive message from {} failed", conn_addr);
    }

    if (nullptr != conn) {
      // maybe removed all reference of this connection after call add_endpoint_fault()
      connection::ptr_t conn_sptr = conn->watch();
      endpoint *ep = conn->get_binding();
      if (nullptr != ep) {
        add_endpoint_fault(*ep);
      }
      if (conn_sptr) {
        add_connection_fault(*conn);
      }
    }
    return;
  }

  connection::ptr_t conn_sptr;
  if (nullptr != conn) {
    conn_sptr = conn->watch();
  }
  // 内部协议处理
  int res = message_handler::dispatch_message(*this, conn, std::move(m), status, errcode);
  if (res < 0) {
    if (nullptr != conn) {
      // maybe removed all reference of this connection after call add_endpoint_fault()
      endpoint *ep = conn->get_binding();
      if (nullptr != ep) {
        add_endpoint_fault(*ep);
      }
      if (conn_sptr) {
        add_connection_fault(*conn);
      }
    }

    return;
  }

  if (nullptr != conn) {
    endpoint *ep = conn->get_binding();
    if (nullptr != ep) {
      ep->clear_stat_fault();
    }
    conn->clear_stat_fault();
  }
}

ATBUS_MACRO_API void node::on_receive_data(const endpoint *ep, connection *conn, const ::atframework::atbus::message &m,
                                           gsl::span<const unsigned char> data) const {
  if (nullptr == ep && nullptr != conn) {
    ep = conn->get_binding();
  }

  if (event_message_.on_forward_request) {
    flag_guard_t fgd(this, flag_t::kInCallback);
    event_message_.on_forward_request(std::cref(*this), ep, conn, std::cref(m), data);
  }
}

ATBUS_MACRO_API void node::on_receive_forward_response(const endpoint *ep, const connection *conn,
                                                       const ::atframework::atbus::message *m) {
  if (event_message_.on_forward_response) {
    flag_guard_t fgd(this, flag_t::kInCallback);
    event_message_.on_forward_response(std::cref(*this), ep, conn, m);
  }
}

ATBUS_MACRO_API ATBUS_ERROR_TYPE node::on_disconnect(const endpoint *ep, const connection *conn) {
  if (nullptr == conn) {
    return EN_ATBUS_ERR_PARAMS;
  }

  // 上游节点断线逻辑则重置状态
  if (state_t::kConnectingUpstream == state_ && !conf_.upstream_address.empty() &&
      (conf_.upstream_address == conn->get_address().address || conf_.upstream_address == conn->get_origin_address())) {
    state_ = state_t::kLostUpstream;

    // set reconnect to upstream into retry interval
    event_timer_.upstream_op_retry_interval = next_upstream_op_retry_interval(
        conf_, event_timer_.upstream_op_retry_interval, flags_.test(static_cast<size_t>(flag_t::kActived)));
    event_timer_.upstream_op_timepoint = get_timer_tick() + event_timer_.upstream_op_retry_interval;

    // if not activited, shutdown
    if (!flags_.test(static_cast<size_t>(flag_t::kActived))) {
      // lost conflict response from the upstream, maybe cancled.
      ATBUS_FUNC_NODE_FATAL_SHUTDOWN(*this, nullptr, conn, UV_ECANCELED, EN_ATBUS_ERR_ATNODE_MASK_CONFLICT);
    }
  }

  // event
  if (event_message_.on_close_connection) {
    flag_guard_t fgd(this, flag_t::kInCallback);
    event_message_.on_close_connection(std::cref(*this), ep, conn);
  }

  return EN_ATBUS_ERR_SUCCESS;
}

ATBUS_MACRO_API ATBUS_ERROR_TYPE node::on_new_connection(connection *conn) {
  if (nullptr == conn) {
    return EN_ATBUS_ERR_PARAMS;
  }

  if (event_message_.on_new_connection) {
    flag_guard_t fgd(this, flag_t::kInCallback);
    event_message_.on_new_connection(std::cref(*this), conn);
  }

  // 如果ID有效，且是IO流连接，则发送注册协议
  // ID为0则是临时节点，不需要注册
  if (conn->get_address().scheme != "audp" && conn->check_flag(connection::flag_t::kRegFd) &&
      false == conn->check_flag(connection::flag_t::kListenFd) && conn->check_flag(connection::flag_t::kClientMode)) {
    ATBUS_ERROR_TYPE ret = message_handler::send_register(message_body_type::kNodeRegisterReq, *this, *conn, 0,
                                                          allocate_message_sequence());
    if (ret != EN_ATBUS_ERR_SUCCESS) {
      ATBUS_FUNC_NODE_ERROR(*this, nullptr, conn, 0, ret, "send node register message to {} failed",
                            conn->get_address().address);
      conn->reset();
      return ret;
    }
  }

  return EN_ATBUS_ERR_SUCCESS;
}

ATBUS_MACRO_API ATBUS_ERROR_TYPE node::on_shutdown(ATBUS_ERROR_TYPE errcode) {
  if (!flags_.test(static_cast<size_t>(flag_t::kActived))) {
    return EN_ATBUS_ERR_SUCCESS;
  }
  // flags_.set(flag_t::kActived, false); // will be reset in reset()

  if (event_message_.on_node_down) {
    flag_guard_t fgd(this, flag_t::kInCallback);
    event_message_.on_node_down(std::cref(*this), errcode);
  }

  return EN_ATBUS_ERR_SUCCESS;
}

ATBUS_MACRO_API ATBUS_ERROR_TYPE node::on_register(const endpoint *ep, const connection *conn,
                                                   ATBUS_ERROR_TYPE errcode) {
  if (event_message_.on_register) {
    flag_guard_t fgd(this, flag_t::kInCallback);
    event_message_.on_register(std::cref(*this), ep, conn, errcode);
  }

  return EN_ATBUS_ERR_SUCCESS;
}

ATBUS_MACRO_API ATBUS_ERROR_TYPE node::on_actived() {
  state_ = state_t::kRunning;

  // 每次激活成功（包括断线重连后的再次激活）都要重置重试退避间隔
  event_timer_.upstream_op_retry_interval = std::chrono::microseconds{0};

  if (flags_.test(static_cast<size_t>(flag_t::kActived))) {
    return EN_ATBUS_ERR_SUCCESS;
  }

  flags_.set(static_cast<size_t>(flag_t::kActived), true);
  if (event_message_.on_node_up) {
    flag_guard_t fgd(this, flag_t::kInCallback);
    event_message_.on_node_up(std::cref(*this), EN_ATBUS_ERR_SUCCESS);
  }

  return EN_ATBUS_ERR_SUCCESS;
}

ATBUS_MACRO_API ATBUS_ERROR_TYPE node::on_upstream_register_done() {
  flags_.set(static_cast<size_t>(flag_t::kUpstreamRegDone), true);

  // 上游节点成功上线以后要更新一下上游节点action定时器。以便能够及时发起第一个ping包
  std::chrono::system_clock::time_point ping_timepoint = get_timer_tick() + conf_.ping_interval;
  if (ping_timepoint < event_timer_.upstream_op_timepoint) {
    event_timer_.upstream_op_timepoint = ping_timepoint;
  }
  return EN_ATBUS_ERR_SUCCESS;
}

ATBUS_MACRO_API ATBUS_ERROR_TYPE node::on_custom_command_request(const endpoint *ep, const connection *conn,
                                                                 bus_id_t from,
                                                                 gsl::span<gsl::span<const unsigned char>> args,
                                                                 std::list<std::string> &rsp) {
  if (event_message_.on_custom_command_request) {
    flag_guard_t fgd(this, flag_t::kInCallback);
    auto result = event_message_.on_custom_command_request(std::cref(*this), ep, conn, from, args, std::ref(rsp));
    if (conn && conn->audp_) {
      return static_cast<ATBUS_ERROR_TYPE>(result);
    }
  }
  return EN_ATBUS_ERR_SUCCESS;
}

ATBUS_MACRO_API ATBUS_ERROR_TYPE node::on_custom_command_response(const endpoint *ep, const connection *conn,
                                                                  bus_id_t from,
                                                                  gsl::span<gsl::span<const unsigned char>> args,
                                                                  uint64_t sequence) {
  if (event_message_.on_custom_command_response) {
    flag_guard_t fgd(this, flag_t::kInCallback);
    event_message_.on_custom_command_response(std::cref(*this), ep, conn, from, args, sequence);
  }
  return EN_ATBUS_ERR_SUCCESS;
}

ATBUS_MACRO_API ATBUS_ERROR_TYPE node::on_ping(const endpoint *ep, const message &m,
                                               const ::atframework::atbus::protocol::ping_data &body) {
  if (event_message_.on_endpoint_ping) {
    flag_guard_t fgd(this, flag_t::kInCallback);
    event_message_.on_endpoint_ping(std::cref(*this), ep, std::cref(m), std::cref(body));
  }
  return EN_ATBUS_ERR_SUCCESS;
}

ATBUS_MACRO_API ATBUS_ERROR_TYPE node::on_pong(const endpoint *ep, const message &m,
                                               const ::atframework::atbus::protocol::ping_data &body) {
  if (event_message_.on_endpoint_pong) {
    flag_guard_t fgd(this, flag_t::kInCallback);
    event_message_.on_endpoint_pong(std::cref(*this), ep, std::cref(m), std::cref(body));
  }
  return EN_ATBUS_ERR_SUCCESS;
}

ATBUS_MACRO_API int node::shutdown(ATBUS_ERROR_TYPE errcode) {
  if (flags_.test(static_cast<size_t>(flag_t::kShutdown))) {
    return 0;
  }

  flags_.set(static_cast<size_t>(flag_t::kShutdown), true);
  return on_shutdown(errcode);
}

ATBUS_MACRO_API int node::fatal_shutdown(const atfw::util::log::log_wrapper::caller_info_t &caller, const endpoint *ep,
                                         const connection *conn, int status, ATBUS_ERROR_TYPE errcode) {
  if (flags_.test(static_cast<size_t>(flag_t::kShutdown))) {
    return 0;
  }

  shutdown(errcode);
  if (logger_ && logger_->check_level(caller.level_id)) {
    logger_->format_log(caller, "node={:#x}, endpoint={:#x}, connection={}, status: {}, error_code: {}({}): ",
                        ::atframework::atbus::details::__log_get_node_id(*this),
                        ::atframework::atbus::details::__log_get_endpoint_id(ep),
                        ::atframework::atbus::details::__log_get_connection_fmt_ptr(conn), status,
                        static_cast<int32_t>(errcode), libatbus_strerror(errcode));
  }
  return 0;
}

ATBUS_MACRO_API int node::dispatch_all_self_messages() {
  int ret = 0;

  // recursive call will be ignored
  if (check_flag(flag_t::kRecvSelfMsg) || check_flag(flag_t::kInCallback)) {
    return ret;
  }
  flag_guard_t fgd(this, flag_t::kRecvSelfMsg);
  int loop_left = conf_.loop_times;
  if (loop_left <= 0) {
    loop_left = 10240;
  }

  while (loop_left-- > 0 && !self_data_messages_.empty()) {
    message m = std::move(self_data_messages_.front());
    // pop front message
    self_data_messages_.pop_front();

    do {
      // unpack
      auto body_type = m.get_body_type();
      if (nullptr == m.get_head() || message_body_type::MESSAGE_TYPE_NOT_SET == body_type) {
        ATBUS_FUNC_NODE_ERROR(*this, get_self_endpoint(), nullptr, 0, EN_ATBUS_ERR_UNPACK, "head or body type unset");
        break;
      }

      if (message_body_type::kDataTransformReq == body_type) {
        ::atframework::atbus::protocol::message_body &body = m.mutable_body();
        const ::atframework::atbus::protocol::forward_data &fwd_data = body.data_transform_req();
        on_receive_data(
            get_self_endpoint(), nullptr, m,
            gsl::span<const unsigned char>(reinterpret_cast<const unsigned char *>(fwd_data.content().data()),
                                           fwd_data.content().size()));
        ++ret;

        // fake response
        if (fwd_data.flags() & atbus::protocol::FORWARD_DATA_FLAG_REQUIRE_RSP) {
          // be careful, all mutable action here can not set any new element.
          m.mutable_head().set_result_code(0);
          // Same arena here and so we can use unsafe release and set_allocated
          body.unsafe_arena_set_allocated_data_transform_rsp(body.unsafe_arena_release_data_transform_req());
          on_receive_forward_response(get_self_endpoint(), nullptr, &m);
        }
      }
    } while (false);
  }

  while (loop_left-- > 0 && !self_command_messages_.empty()) {
    message m = std::move(self_command_messages_.front());
    // pop front message
    self_command_messages_.pop_front();
    do {
      // unpack
      auto body_type = m.get_body_type();
      if (nullptr == m.get_head() || message_body_type::MESSAGE_TYPE_NOT_SET == body_type) {
        ATBUS_FUNC_NODE_ERROR(*this, get_self_endpoint(), nullptr, 0, EN_ATBUS_ERR_UNPACK, "head or body type unset");
        break;
      }

      on_receive_message(nullptr, std::move(m), 0, EN_ATBUS_ERR_SUCCESS);
      ++ret;
    } while (false);
  }
  return ret;
}

ATBUS_MACRO_API const detail::buffer_block *node::get_temp_static_buffer() const { return static_buffer_; }
ATBUS_MACRO_API detail::buffer_block *node::get_temp_static_buffer() { return static_buffer_; }

ATBUS_MACRO_API int node::ping_endpoint(endpoint &ep) {
  // 检测上一次ping是否返回
  if (0 != ep.get_stat_unfinished_ping()) {
    if (add_endpoint_fault(ep)) {
      return EN_ATBUS_ERR_ATNODE_FAULT_TOLERANT;
    }
  }

  if (!self_) {
    return EN_ATBUS_ERR_NOT_INITED;
  }

  // 临时节点不需要对外发送ping包
  if (0 == get_id()) {
    return EN_ATBUS_ERR_SUCCESS;
  }

  // 允许跳过未连接或握手完成的endpoint
  connection *ctl_conn = self_->get_ctrl_connection(&ep);
  if (nullptr == ctl_conn) {
    add_endpoint_fault(ep);
    return EN_ATBUS_ERR_SUCCESS;
  }

  // 出错则增加错误计数
  uint64_t ping_seq = allocate_message_sequence();
  int res = message_handler::send_ping(*this, *ctl_conn, ping_seq);
  if (res < 0) {
    add_endpoint_fault(ep);
    return res;
  }

  // no data channel is also a error
  if (nullptr == self_->get_data_connection(&ep, false)) {
    add_endpoint_fault(ep);
  }

  ep.set_stat_unfinished_ping(ping_seq);
  // 重试退避间隔在激活成功时（on_actived）已经重置，Ping 成功不代表需要重置退避
  return EN_ATBUS_ERR_SUCCESS;
}

ATBUS_MACRO_API uint64_t node::allocate_message_sequence() {
  return detail::allocate_sequence([this] { return message_sequence_allocator_.inc(); });
}

ATBUS_MACRO_API void node::add_endpoint_gc_list(const endpoint::ptr_t &ep) {
  // 重置过程中不需要再加进来了，反正等会也会移除
  // 这个代码加不加一样，只不过会少一些废操作
  if (flags_.test(static_cast<size_t>(flag_t::kResettingGc)) ||
      flags_.test(static_cast<size_t>(flag_t::kInGcEndpoints))) {
    return;
  }

  if (ep) {
    event_timer_.pending_endpoint_gc_list.push_back(ep);
  }
}

ATBUS_MACRO_API void node::add_connection_gc_list(const connection::ptr_t &conn) {
  if (flags_.test(static_cast<size_t>(flag_t::kResettingGc)) ||
      flags_.test(static_cast<size_t>(flag_t::kInGcConnections))) {
    return;
  }

  if (conn) {
    event_timer_.pending_connection_gc_list.push_back(conn);
  }
}

ATBUS_MACRO_API void node::set_on_forward_request_handle(event_handle_set_t::on_forward_request_fn_t fn) {
  event_message_.on_forward_request = std::move(fn);
}
ATBUS_MACRO_API const node::event_handle_set_t::on_forward_request_fn_t &node::get_on_forward_request_handle() const {
  return event_message_.on_forward_request;
}

ATBUS_MACRO_API void node::set_on_forward_response_handle(event_handle_set_t::on_forward_response_fn_t fn) {
  event_message_.on_forward_response = std::move(fn);
}
ATBUS_MACRO_API const node::event_handle_set_t::on_forward_response_fn_t &node::get_on_forward_response_handle() const {
  return event_message_.on_forward_response;
}

ATBUS_MACRO_API void node::set_on_register_handle(node::event_handle_set_t::on_register_fn_t fn) {
  event_message_.on_register = std::move(fn);
}
ATBUS_MACRO_API const node::event_handle_set_t::on_register_fn_t &node::get_on_register_handle() const {
  return event_message_.on_register;
}

ATBUS_MACRO_API void node::set_on_shutdown_handle(event_handle_set_t::on_node_down_fn_t fn) {
  event_message_.on_node_down = std::move(fn);
}
ATBUS_MACRO_API const node::event_handle_set_t::on_node_down_fn_t &node::get_on_shutdown_handle() const {
  return event_message_.on_node_down;
}

ATBUS_MACRO_API void node::set_on_available_handle(node::event_handle_set_t::on_node_up_fn_t fn) {
  event_message_.on_node_up = std::move(fn);
}
ATBUS_MACRO_API const node::event_handle_set_t::on_node_up_fn_t &node::get_on_available_handle() const {
  return event_message_.on_node_up;
}

ATBUS_MACRO_API void node::set_on_invalid_connection_handle(node::event_handle_set_t::on_invalid_connection_fn_t fn) {
  event_message_.on_invalid_connection = std::move(fn);
}
ATBUS_MACRO_API const node::event_handle_set_t::on_invalid_connection_fn_t &node::get_on_invalid_connection_handle()
    const {
  return event_message_.on_invalid_connection;
}

ATBUS_MACRO_API void node::set_on_new_connection_handle(event_handle_set_t::on_new_connection_fn_t fn) {
  event_message_.on_new_connection = std::move(fn);
}
ATBUS_MACRO_API const node::event_handle_set_t::on_new_connection_fn_t &node::get_on_new_connection_handle() const {
  return event_message_.on_new_connection;
}

ATBUS_MACRO_API void node::set_on_close_connection_handle(event_handle_set_t::on_close_connection_fn_t fn) {
  event_message_.on_close_connection = std::move(fn);
}
ATBUS_MACRO_API const node::event_handle_set_t::on_close_connection_fn_t &node::get_on_close_connection_handle() const {
  return event_message_.on_close_connection;
}

ATBUS_MACRO_API void node::set_on_custom_command_request_handle(event_handle_set_t::on_custom_command_request_fn_t fn) {
  event_message_.on_custom_command_request = std::move(fn);
}
ATBUS_MACRO_API const node::event_handle_set_t::on_custom_command_request_fn_t &
node::get_on_custom_command_request_handle() const {
  return event_message_.on_custom_command_request;
}

ATBUS_MACRO_API void node::set_on_custom_command_response_handle(
    event_handle_set_t::on_custom_command_response_fn_t fn) {
  event_message_.on_custom_command_response = std::move(fn);
}
ATBUS_MACRO_API const node::event_handle_set_t::on_custom_command_response_fn_t &
node::get_on_custom_command_response_handle() const {
  return event_message_.on_custom_command_response;
}

ATBUS_MACRO_API void node::set_on_add_endpoint_handle(event_handle_set_t::on_add_endpoint_fn_t fn) {
  event_message_.on_endpoint_added = std::move(fn);
}
ATBUS_MACRO_API const node::event_handle_set_t::on_add_endpoint_fn_t &node::get_on_add_endpoint_handle() const {
  return event_message_.on_endpoint_added;
}

ATBUS_MACRO_API void node::set_on_remove_endpoint_handle(event_handle_set_t::on_remove_endpoint_fn_t fn) {
  event_message_.on_endpoint_removed = std::move(fn);
}
ATBUS_MACRO_API const node::event_handle_set_t::on_remove_endpoint_fn_t &node::get_on_remove_endpoint_handle() const {
  return event_message_.on_endpoint_removed;
}

ATBUS_MACRO_API void node::set_on_ping_endpoint_handle(event_handle_set_t::on_ping_pong_endpoint_fn_t fn) {
  event_message_.on_endpoint_ping = std::move(fn);
}
ATBUS_MACRO_API const node::event_handle_set_t::on_ping_pong_endpoint_fn_t &node::get_on_ping_endpoint_handle() const {
  return event_message_.on_endpoint_ping;
}

ATBUS_MACRO_API void node::set_on_pong_endpoint_handle(event_handle_set_t::on_ping_pong_endpoint_fn_t fn) {
  event_message_.on_endpoint_pong = std::move(fn);
}
ATBUS_MACRO_API const node::event_handle_set_t::on_ping_pong_endpoint_fn_t &node::get_on_pong_endpoint_handle() const {
  return event_message_.on_endpoint_pong;
}

ATBUS_MACRO_API void node::set_on_topology_update_upstream_handle(
    event_handle_set_t::on_topology_update_upstream_fn_t fn) {
  event_message_.on_topology_update_upstream = std::move(fn);
}

ATBUS_MACRO_API const node::event_handle_set_t::on_topology_update_upstream_fn_t &
node::get_on_topology_update_upstream_handle() const {
  return event_message_.on_topology_update_upstream;
}

ATBUS_MACRO_API void node::set_logger(atfw::util::log::log_wrapper::ptr_t logger) noexcept {
  logger_ = std::move(logger);
}

ATBUS_MACRO_API void node::ref_object(void *obj) {
  if (nullptr == obj) {
    return;
  }

  ref_objs_.insert(obj);
}

ATBUS_MACRO_API void node::unref_object(void *obj) { ref_objs_.erase(obj); }

ATBUS_MACRO_API protocol::ATBUS_CRYPTO_ALGORITHM_TYPE node::parse_crypto_algorithm_name(
    gsl::string_view name) noexcept {
#if defined(ATFW_UTIL_MACRO_CRYPTO_CIPHER_ENABLED)
  if (name.size() == 8 && 0 == UTIL_STRFUNC_STRNCASE_CMP("chacha20", name.data(), name.size())) {
    return protocol::ATBUS_CRYPTO_ALGORITHM_CHACHA20;
  }
  if (name.size() == 22 && 0 == UTIL_STRFUNC_STRNCASE_CMP("chacha20-poly1305-ietf", name.data(), name.size())) {
    return protocol::ATBUS_CRYPTO_ALGORITHM_CHACHA20_POLY1305_IETF;
  }
  if (name.size() == 23 && 0 == UTIL_STRFUNC_STRNCASE_CMP("xchacha20-poly1305-ietf", name.data(), name.size())) {
    return protocol::ATBUS_CRYPTO_ALGORITHM_XCHACHA20_POLY1305_IETF;
  }
  if (name.size() == 11 && 0 == UTIL_STRFUNC_STRNCASE_CMP("aes-256-gcm", name.data(), name.size())) {
    return protocol::ATBUS_CRYPTO_ALGORITHM_AES_256_GCM;
  }
  if (name.size() == 11 && 0 == UTIL_STRFUNC_STRNCASE_CMP("aes-256-cbc", name.data(), name.size())) {
    return protocol::ATBUS_CRYPTO_ALGORITHM_AES_256_CBC;
  }
  if (name.size() == 11 && 0 == UTIL_STRFUNC_STRNCASE_CMP("aes-192-gcm", name.data(), name.size())) {
    return protocol::ATBUS_CRYPTO_ALGORITHM_AES_192_GCM;
  }
  if (name.size() == 11 && 0 == UTIL_STRFUNC_STRNCASE_CMP("aes-192-cbc", name.data(), name.size())) {
    return protocol::ATBUS_CRYPTO_ALGORITHM_AES_192_CBC;
  }
  if (name.size() == 11 && 0 == UTIL_STRFUNC_STRNCASE_CMP("aes-128-gcm", name.data(), name.size())) {
    return protocol::ATBUS_CRYPTO_ALGORITHM_AES_128_GCM;
  }
  if (name.size() == 11 && 0 == UTIL_STRFUNC_STRNCASE_CMP("aes-128-cbc", name.data(), name.size())) {
    return protocol::ATBUS_CRYPTO_ALGORITHM_AES_128_CBC;
  }
  if (name.size() == 5 && 0 == UTIL_STRFUNC_STRNCASE_CMP("xxtea", name.data(), name.size())) {
    return protocol::ATBUS_CRYPTO_ALGORITHM_XXTEA;
  }
  return protocol::ATBUS_CRYPTO_ALGORITHM_NONE;
#else
  return protocol::ATBUS_CRYPTO_ALGORITHM_NONE;
#endif
}

ATBUS_MACRO_API protocol::ATBUS_COMPRESSION_ALGORITHM_TYPE node::parse_compression_algorithm_name(
    gsl::string_view name) noexcept {
  if (name.size() == 4 && 0 == UTIL_STRFUNC_STRNCASE_CMP("zstd", name.data(), name.size())) {
    return protocol::ATBUS_COMPRESSION_ALGORITHM_ZSTD;
  }
  if (name.size() == 3 && 0 == UTIL_STRFUNC_STRNCASE_CMP("lz4", name.data(), name.size())) {
    return protocol::ATBUS_COMPRESSION_ALGORITHM_LZ4;
  }
  if (name.size() == 4 && 0 == UTIL_STRFUNC_STRNCASE_CMP("zlib", name.data(), name.size())) {
    return protocol::ATBUS_COMPRESSION_ALGORITHM_ZLIB;
  }
  if (name.size() == 6 && 0 == UTIL_STRFUNC_STRNCASE_CMP("snappy", name.data(), name.size())) {
    return protocol::ATBUS_COMPRESSION_ALGORITHM_SNAPPY;
  }

  return protocol::ATBUS_COMPRESSION_ALGORITHM_NONE;
}

ATBUS_MACRO_API node::gateway_t node::build_gateway_from_channel_data(const protocol::channel_data &chan) {
  gateway_t gw;

  gw.address = chan.address();
  gw.match_scope = chan.match_scope();
  gw.match_namespaces.reserve(static_cast<size_t>(chan.match_namespaces_size()));
  for (const auto &ns : chan.match_namespaces()) {
    gw.match_namespaces.insert(ns);
  }
  gw.match_hosts.reserve(static_cast<size_t>(chan.match_hosts_size()));
  for (const auto &host : chan.match_hosts()) {
    gw.match_hosts.insert(host);
  }
  for (const auto &label_kv : chan.match_labels()) {
    gw.match_labels.emplace(label_kv.first, label_kv.second);
  }

  return gw;
}

ATBUS_MACRO_API void node::dump_gateway_to_channel_data(const gateway_t &gw, protocol::channel_data &chan) {
  chan.set_address(gw.address);
  chan.set_match_scope(gw.match_scope);
  if (!gw.match_namespaces.empty()) {
    chan.mutable_match_namespaces()->Reserve(static_cast<int>(gw.match_namespaces.size()));
    for (const auto &ns : gw.match_namespaces) {
      chan.add_match_namespaces(ns);
    }
  }
  if (!gw.match_hosts.empty()) {
    chan.mutable_match_hosts()->Reserve(static_cast<int>(gw.match_hosts.size()));
    for (const auto &host : gw.match_hosts) {
      chan.add_match_hosts(host);
    }
  }
  if (!gw.match_labels.empty()) {
    for (const auto &label_kv : gw.match_labels) {
      chan.mutable_match_labels()->emplace(label_kv.first, label_kv.second);
    }
  }
}

ATBUS_MACRO_API void node::dump_listen_to_channel_data(gsl::string_view listen_address, protocol::channel_data &chan) {
  chan.set_address(listen_address.data(), listen_address.size());

  // 默认监听地址要隔离scope和namespace
  chan.set_match_scope(conf_.scope);
  if (!conf_.namespace_name.empty()) {
    chan.add_match_namespaces(conf_.namespace_name);
  } else {
    chan.clear_match_namespaces();
  }
}

endpoint *node::find_route(endpoint_collection_t &coll, bus_id_t id) {
  endpoint_collection_t::iterator iter = coll.find(id);
  if (iter == coll.end()) {
    return nullptr;
  }

  return iter->second.get();
}

bool node::insert_child(endpoint_collection_t &coll, const endpoint::ptr_t &ep, bool ignore_event) {
  if (!ep) {
    return false;
  }

  auto iter = coll.find(ep->get_id());
  if (iter != coll.end() && iter->second.get() != ep.get()) {
    return true;
  }
  coll[ep->get_id()] = ep;

  // event
  if (!ignore_event && event_message_.on_endpoint_added) {
    flag_guard_t fgd(this, flag_t::kInCallback);
    event_message_.on_endpoint_added(std::cref(*this), ep.get(), EN_ATBUS_ERR_SUCCESS);
  }
  return true;
}

bool node::remove_child(endpoint_collection_t &coll, bus_id_t id, endpoint *expected, bool ignore_event) {
  endpoint_collection_t::iterator iter = coll.find(id);
  if (iter == coll.end()) {
    return false;
  }

  if (nullptr != expected && iter->second.get() != expected) {
    return false;
  }

  endpoint::ptr_t ep = iter->second;
  coll.erase(iter);

  // event
  if (!ignore_event && event_message_.on_endpoint_removed) {
    flag_guard_t fgd(this, flag_t::kInCallback);
    event_message_.on_endpoint_removed(std::cref(*this), ep.get(), EN_ATBUS_ERR_SUCCESS);
  }
  return true;
}

bool node::remove_collection(endpoint_collection_t &coll) {
  endpoint_collection_t ec;
  ec.swap(coll);

  if (event_message_.on_endpoint_removed) {
    flag_guard_t fgd(this, flag_t::kInCallback);
    for (endpoint_collection_t::iterator iter = ec.begin(); iter != ec.end(); ++iter) {
      event_message_.on_endpoint_removed(std::cref(*this), iter->second.get(), EN_ATBUS_ERR_SUCCESS);
    }
  }

  return !ec.empty();
}

bool node::add_endpoint_fault(endpoint &ep) {
  size_t fault_count = ep.add_stat_fault();
  if (fault_count > conf_.fault_tolerant) {
    remove_endpoint(ep.get_id());
    return true;
  }

  return false;
}

bool node::add_connection_fault(connection &conn) {
  size_t fault_count = conn.add_stat_fault();
  if (fault_count > conf_.fault_tolerant) {
    conn.reset();
    return true;
  }

  return false;
}

bool node::add_ping_timer(const endpoint::ptr_t &ep) {
  if (!ep) {
    return false;
  }

  // 自己不用ping
  if (ep->get_id() == get_id()) {
    return false;
  }

  if (conf_.ping_interval <= std::chrono::microseconds{0}) {
    return false;
  }

  if (flags_.test(static_cast<size_t>(flag_t::kResettingGc))) {
    return false;
  }

  event_timer_.ping_list.insert_key_value(ep.get(), std::make_pair(event_timer_.tick + conf_.ping_interval, ep));
  return true;
}

void node::remove_ping_timer(const endpoint *ep) { event_timer_.ping_list.erase(ep); }

void node::init_hash_code() {
  atfw::util::hash::sha sha256;
  sha256.init(atfw::util::hash::sha::EN_ALGORITHM_SHA256);

  // hash all interface
  {
    std::vector<std::string> all_outter_inters;
    uv_interface_address_t *interface_addrs = nullptr;
    int interface_sz = 0;
    // size_t total_size = 0;
    uv_interface_addresses(&interface_addrs, &interface_sz);
    for (int i = 0; i < interface_sz; ++i) {
      uv_interface_address_t *inter_addr = interface_addrs + i;
      if (inter_addr->is_internal) {
        continue;
      }

      std::string one_addr;
      size_t dump_index = 0;
      while (dump_index < sizeof(inter_addr->phys_addr) && 0 == inter_addr->phys_addr[dump_index]) {
        ++dump_index;
      }
      if (dump_index < sizeof(inter_addr->phys_addr)) {
        one_addr.resize((sizeof(inter_addr->phys_addr) - dump_index) * 2);
        atfw::util::string::dumphex(inter_addr->phys_addr + dump_index, (sizeof(inter_addr->phys_addr) - dump_index),
                                    one_addr.data());
      }

      if (!one_addr.empty()) {
        all_outter_inters.push_back(one_addr);
        // total_size += one_addr.size();
      }
    }

    std::sort(all_outter_inters.begin(), all_outter_inters.end());
    std::vector<std::string>::iterator new_end = std::unique(all_outter_inters.begin(), all_outter_inters.end());
    all_outter_inters.erase(new_end, all_outter_inters.end());
    for (const auto &outter_inter : all_outter_inters) {
      sha256.update(reinterpret_cast<const unsigned char *>(outter_inter.c_str()), outter_inter.size());
    }

    if (nullptr != interface_addrs) {
      uv_free_interface_addresses(interface_addrs, interface_sz);
    }
  }

  // hash hostname
  {
    gsl::string_view hostname = get_self_hostname();
    sha256.update(reinterpret_cast<const unsigned char *>(hostname.data()), hostname.size());
  }

  // hash pid
  {
    int32_t pid = get_self_pid();
    sha256.update(reinterpret_cast<const unsigned char *>(&pid), sizeof(pid));
  }

  // hash address
  {
    const unsigned char *self = reinterpret_cast<const unsigned char *>(this);
    sha256.update(reinterpret_cast<const unsigned char *>(&self), sizeof(const unsigned char *));
  }

  // hash id
  {
    bus_id_t id = get_id();
    sha256.update(reinterpret_cast<const unsigned char *>(&id), sizeof(id));
  }

  sha256.final();
  hash_code_ = sha256.get_output_hex();
}

ATBUS_MACRO_API void node::stat_add_dispatch_times() { ++stat_.dispatch_times; }

ATBUS_ERROR_TYPE node::remove_endpoint(bus_id_t tid, endpoint *expected) {
  // 上游节点单独判定
  if (node_upstream_.node_ && node_upstream_.node_->get_id() == tid) {
    if (expected != nullptr && expected != node_upstream_.node_.get()) {
      return EN_ATBUS_ERR_ATNODE_NOT_FOUND;
    }

    endpoint::ptr_t ep = node_upstream_.node_;

    node_upstream_.node_.reset();

    if (state_ == state_t::kRunning || state_ == state_t::kConnectingUpstream) {
      state_ = state_t::kLostUpstream;
      // Immediately try to reconnect upstream when first lost upstream
      event_timer_.upstream_op_timepoint = get_timer_tick();
    } else {
      // set reconnect to upstream into retry interval
      event_timer_.upstream_op_retry_interval = next_upstream_op_retry_interval(
          conf_, event_timer_.upstream_op_retry_interval, flags_.test(static_cast<size_t>(flag_t::kActived)));
      event_timer_.upstream_op_timepoint = get_timer_tick() + event_timer_.upstream_op_retry_interval;
    }

    // event
    if (event_message_.on_endpoint_removed) {
      flag_guard_t fgd(this, flag_t::kInCallback);
      event_message_.on_endpoint_removed(std::cref(*this), ep.get(), EN_ATBUS_ERR_SUCCESS);
    }

    // if not activited, shutdown
    if (!flags_.test(static_cast<size_t>(flag_t::kActived))) {
      ATBUS_FUNC_NODE_FATAL_SHUTDOWN(*this, ep.get(), nullptr, UV_ECANCELED, EN_ATBUS_ERR_ATNODE_MASK_CONFLICT);
    }
    return EN_ATBUS_ERR_SUCCESS;
  }

  if (get_id() == tid) {
    return EN_ATBUS_ERR_ATNODE_INVALID_ID;
  }

  if (remove_child(node_route_, tid, expected)) {
    return EN_ATBUS_ERR_SUCCESS;
  }
  return EN_ATBUS_ERR_ATNODE_NOT_FOUND;
}

ATBUS_MACRO_API ATBUS_ERROR_TYPE node::send_data_message(bus_id_t tid, message_builder_ref_t mb,
                                                         const send_data_options_t &options) {
  return send_data_message(tid, mb, nullptr, nullptr, options);
}

ATBUS_MACRO_API ATBUS_ERROR_TYPE node::send_data_message(bus_id_t tid, message_builder_ref_t mb, endpoint **ep_out,
                                                         connection **conn_out, const send_data_options_t &options) {
  return send_message(tid, mb, &endpoint::get_data_connection, ep_out, conn_out, options);
}

ATBUS_MACRO_API ATBUS_ERROR_TYPE node::send_ctrl_message(bus_id_t tid, message_builder_ref_t mb,
                                                         const send_data_options_t &options) {
  return send_ctrl_message(tid, mb, nullptr, nullptr, options);
}

ATBUS_MACRO_API ATBUS_ERROR_TYPE node::send_ctrl_message(bus_id_t tid, message_builder_ref_t mb, endpoint **ep_out,
                                                         connection **conn_out, const send_data_options_t &options) {
  return send_message(tid, mb, &endpoint::get_ctrl_connection, ep_out, conn_out, options);
}

ATBUS_MACRO_API ATBUS_ERROR_TYPE node::send_message(bus_id_t tid, message_builder_ref_t mb,
                                                    endpoint::get_connection_fn_t fn, endpoint **ep_out,
                                                    connection **conn_out, const send_data_options_t &options) {
  return send_message_impl(tid, mb, fn, ep_out, conn_out, options, false);
}

ATBUS_ERROR_TYPE node::send_message_impl(bus_id_t tid, message_builder_ref_t mb, endpoint::get_connection_fn_t fn,
                                         endpoint **ep_out, connection **conn_out, const send_data_options_t &options,
                                         bool local_command) {
  if (state_t::kCreated == state_) {
    return EN_ATBUS_ERR_NOT_INITED;
  }

  if (tid == get_id()) {
    // verify
    const auto *head = mb.get_head();
    auto body_type = mb.get_body_type();

    if (nullptr == head || message_body_type::MESSAGE_TYPE_NOT_SET == body_type) {
      ATBUS_FUNC_NODE_ERROR(*this, get_self_endpoint(), nullptr, 0, EN_ATBUS_ERR_UNPACK, "head or body type unset");
      return EN_ATBUS_ERR_UNPACK;
    }

    if (0 == head->sequence()) {
      mb.mutable_head().set_sequence(allocate_message_sequence());
    }

    if (!(message_body_type::kDataTransformReq == body_type || message_body_type::kDataTransformRsp == body_type ||
          message_body_type::kCustomCommandReq == body_type || message_body_type::kCustomCommandRsp == body_type)) {
      ATBUS_FUNC_NODE_ERROR(*this, get_self_endpoint(), nullptr, 0, EN_ATBUS_ERR_ATNODE_INVALID_MSG,
                            "invalid body type {}", static_cast<int>(body_type));
      return EN_ATBUS_ERR_ATNODE_INVALID_MSG;
    }

    assert(message_body_type::kDataTransformReq == body_type || message_body_type::kDataTransformRsp == body_type ||
           message_body_type::kCustomCommandReq == body_type || message_body_type::kCustomCommandRsp == body_type);

    // self data message
    if (message_body_type::kDataTransformReq == body_type || message_body_type::kDataTransformRsp == body_type) {
      self_data_messages_.emplace_back(std::move(mb));
    }

    // self command message
    if (message_body_type::kCustomCommandReq == body_type || message_body_type::kCustomCommandRsp == body_type) {
      if (local_command) {
        sign_custom_command(*mb.mutable_body().mutable_custom_command_req());
      }
      self_command_messages_.emplace_back(std::move(mb));  // NOLINT(bugprone-use-after-move)
    }

    dispatch_all_self_messages();
    return EN_ATBUS_ERR_SUCCESS;
  }

  connection *conn = nullptr;
  atframework::atbus::v3000::node::get_peer_options_t get_peer_options;
  if (options.check_flag(send_data_options_t::flag_type::kNoUpstream)) {
    get_peer_options.set_flag(atframework::atbus::v3000::node::get_peer_options_t::option_type::kNoUpstream, true);
  }
  ATBUS_ERROR_TYPE res = get_peer_channel(tid, fn, ep_out, &conn, nullptr);
  if (nullptr != conn_out) {
    *conn_out = conn;
  }

  if (res < 0) {
    return res;
  }

  if (nullptr == conn) {
    return EN_ATBUS_ERR_ATNODE_NO_CONNECTION;
  }

  const auto *head = mb.get_head();
  auto body_type = mb.get_body_type();
  if (nullptr == head || message_body_type::MESSAGE_TYPE_NOT_SET == body_type) {
    ATBUS_FUNC_NODE_ERROR(*this, ep_out ? (*ep_out) : conn->get_binding(), conn, 0, EN_ATBUS_ERR_UNPACK,
                          "head or body type unset");
    return EN_ATBUS_ERR_UNPACK;
  }

  if (0 == head->sequence()) {
    mb.mutable_head().set_sequence(allocate_message_sequence());
  }
  if (local_command && !conn->check_flag(connection::flag_t::kTrusted)) {
    if (conn->audp_ && conn->audp_->peer_id != tid) {
      return EN_ATBUS_ERR_ATNODE_BUS_ID_NOT_MATCH;
    }
    sign_custom_command(*mb.mutable_body().mutable_custom_command_req(), conn);
  }
  return message_handler::send_message(*this, *conn, mb);
}

channel::io_stream_conf *node::get_iostream_conf() {
  if (iostream_conf_) {
    return iostream_conf_.get();
  }

  iostream_conf_ = std::make_unique<channel::io_stream_conf>();
  channel::io_stream_init_configure(iostream_conf_.get());

  // 接收大小和message size一致即可，可以只使用一块静态buffer
  iostream_conf_->receive_buffer_limit_size = conf_.message_size + ATBUS_MACRO_MAX_FRAME_HEADER;
  iostream_conf_->receive_buffer_max_size =
      conf_.message_size + conf_.message_size + ATBUS_MACRO_MAX_FRAME_HEADER + 1024;  // 预留header和正在处理的buffer块

  iostream_conf_->send_buffer_static = conf_.send_buffer_number;
  iostream_conf_->send_buffer_max_size = conf_.send_buffer_size;
  iostream_conf_->send_buffer_limit_size =
      conf_.message_size + ATBUS_MACRO_MAX_FRAME_HEADER +
      ::atframework::atbus::detail::buffer_block::padding_size(sizeof(uv_write_t) + sizeof(uint32_t) + 16);
  iostream_conf_->confirm_timeout = conf_.first_idle_timeout;
  iostream_conf_->backlog = conf_.backlog;

  return iostream_conf_.get();
}

node::stat_info_t::stat_info_t() : dispatch_times(0) {}
ATBUS_MACRO_NAMESPACE_END
