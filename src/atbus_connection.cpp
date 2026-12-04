// Copyright 2026 atframework
//
// Created by owent on on 2015-11-20

#include "atbus_connection.h"  // NOLINT: build/include_subdir

#include <common/file_system.h>
#include <common/string_oprs.h>

#if !defined(_WIN32)
#  include <errno.h>
#  include <fcntl.h>
#  include <sys/file.h>
#endif

#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>

#include "atbus_node.h"  // NOLINT: build/include_subdir
#include "detail/buffer.h"
#include "detail/channel_shm.h"
#include "detail/message_frame.h"

#include "atbus_message_handler.h"  // NOLINT: build/include_subdir
#include "libatbus_protocol.h"      // NOLINT: build/include_subdir

ATBUS_MACRO_NAMESPACE_BEGIN
namespace {

static bool tcp_pipe_supports_trusted_stream(const connection &) noexcept { return true; }

#if !defined(_WIN32)
static int try_flock_file(const std::string &lock_path) {
  // mkdir if dir not exists
  std::string dirname;
  if (atfw::util::file_system::dirname(lock_path.c_str(), lock_path.size(), dirname)) {
    if (!atfw::util::file_system::is_exist(dirname.c_str())) {
      atfw::util::file_system::mkdir(dirname.c_str(), true);
    }
  }

  int lock_fd = open(lock_path.c_str(), O_RDONLY | O_CREAT | O_CLOEXEC, 0600);
  if (lock_fd < 0) {
    return lock_fd;
  }

  int res = flock(lock_fd, LOCK_EX | LOCK_NB);
  if (res < 0) {
    close(lock_fd);
    return res;
  }

  return lock_fd;
}
#endif

struct connection_async_data {
  node *owner_node;
  connection::ptr_t conn;

  explicit connection_async_data(node *o) : owner_node(o) {
    assert(owner_node);
    if (nullptr != owner_node) {
      owner_node->ref_object(reinterpret_cast<void *>(this));
    }
  }

  ~connection_async_data() { owner_node->unref_object(reinterpret_cast<void *>(this)); }

  connection_async_data(const connection_async_data &other) : owner_node(other.owner_node), conn(other.conn) {
    assert(owner_node);

    if (nullptr != owner_node) {
      owner_node->ref_object(reinterpret_cast<void *>(this));
    }
  }

  connection_async_data &operator=(const connection_async_data &other) {
    if (this == &other) {
      return *this;
    }

    assert(owner_node);
    assert(other.owner_node);

    if (nullptr == owner_node || nullptr == other.owner_node) {
      return *this;
    }

    if (owner_node != other.owner_node) {
      owner_node->unref_object(reinterpret_cast<void *>(this));
      other.owner_node->ref_object(reinterpret_cast<void *>(this));

      owner_node = other.owner_node;
    }

    conn = other.conn;

    return *this;
  }
};

static void normalize_address_for_listen_channel(channel::channel_address_t &address) {
  if (0 == UTIL_STRFUNC_STRNCASE_CMP("unix", address.scheme.c_str(), 4) ||
      0 == UTIL_STRFUNC_STRNCASE_CMP("pipe", address.scheme.c_str(), 4)) {
    if (false == atfw::util::file_system::is_abs_path(address.host.c_str())) {
      std::string abs_host_path = atfw::util::file_system::get_abs_path(address.host.c_str());
      size_t max_addr_size = ::atframework::atbus::channel::io_stream_get_max_unix_socket_length();
      if (max_addr_size > 0 && abs_host_path.size() <= max_addr_size) {
        address.host = abs_host_path;
      }
    }
  }
}

static bool audp_permitted(const std::vector<node::audp_peer_permission> &rules, size_t credential, uint64_t bus_id,
                           bool incoming, bool command) {
  return std::any_of(rules.begin(), rules.end(), [&](const auto &rule) {
    return rule.credential_index == credential && rule.bus_id == bus_id && (incoming ? rule.incoming : rule.outgoing) &&
           (!command || rule.commands);
  });
}

static void normalize_address_for_connect_channel(channel::channel_address_t &address) {
  if (address.scheme == "audp") {
    std::string host = address.host;
    if (host == "0.0.0.0") {
      host = "127.0.0.1";
    } else if (host == "::" || host == "[::]") {
      host = "[::1]";
    } else if (host.find(':') != std::string::npos && host.front() != '[') {
      host = "[" + host + "]";
    }
    make_address("audp", host, address.port, address);
    return;
  }
  if (0 == UTIL_STRFUNC_STRNCASE_CMP("atcp", address.scheme.c_str(), 4) ||
      0 == UTIL_STRFUNC_STRNCASE_CMP("ipv6", address.scheme.c_str(), 4) ||
      0 == UTIL_STRFUNC_STRNCASE_CMP("ipv4", address.scheme.c_str(), 4)) {
    if ("0.0.0.0" == address.host) {
      make_address("atcp", "127.0.0.1", address.port, address);
    } else if ("::" == address.host) {
      make_address("atcp", "::1", address.port, address);
    }
  }
}

static channel::channel_address_t make_connection_address(gsl::string_view addr, bool listen_mode) {
  channel::channel_address_t address;
  channel::make_address(addr, address);

  if (listen_mode) {
    normalize_address_for_listen_channel(address);
  } else {
    normalize_address_for_connect_channel(address);
  }
  return address;
}
}  // namespace

std::string connection::pending_address_key(gsl::string_view addr) {
  if (addr.size() >= 7 && UTIL_STRFUNC_STRNCASE_CMP("audp://", addr.data(), 7) == 0) {
    return make_connection_address(addr, false).address;
  }
  return std::string{addr};
}

connection::connection(ctor_guard_t &guard)
    : state_(state_t::kDisconnected),
      address_(make_connection_address(guard.addr, guard.listen_mode)),
      origin_address_(guard.addr),
#if !defined(_WIN32)
      address_lock_(-1),
#endif
      owner_(guard.owner),
      binding_(nullptr),
      conn_data_{},
      audp_(address_.scheme == "audp" ? std::make_unique<audp_session>() : nullptr),
      conn_context_(connection_context::create(
          audp_ ? protocol::ATBUS_CRYPTO_KEY_EXCHANGE_NONE : guard.crypto_algorithm, guard.shared_dh_context)),
      stat_{} {

  flags_.reset();
  memset(&conn_data_, 0, sizeof(conn_data_));
  memset(&stat_, 0, sizeof(stat_));
}

ATBUS_MACRO_API connection::ptr_t connection::create(node *owner, gsl::string_view addr, bool listen_mode) {
  return create(owner, addr, listen_mode, true);
}

connection::ptr_t connection::create(node *owner, gsl::string_view addr, bool listen_mode, bool index_address) {
  if (nullptr == owner || addr.empty()) {
    return {};
  }

  ctor_guard_t guard;
  guard.owner = owner;
  guard.addr = addr;
  guard.listen_mode = listen_mode;
  guard.crypto_algorithm = owner->get_crypto_key_exchange_type();
  guard.shared_dh_context = owner->get_crypto_key_exchange_context();

  connection::ptr_t ret = ::atfw::util::memory::make_strong_rc<connection>(guard);
  if (!ret) {
    return ret;
  }

  ret->watcher_ = ret;

  if (!owner->add_connection_timer(ret)) {
    return nullptr;
  }
  if (index_address && ret->audp_ && !listen_mode) {
    owner->event_timer_.connecting_list_by_channel[ret->get_address().address] = ret;
  }
  return ret;
}

ATBUS_MACRO_API connection::~connection() {
  flags_.set(static_cast<size_t>(flag_t::kDestructing), true);

  if (nullptr != owner_) {
    ATBUS_FUNC_NODE_INFO(*owner_, get_binding(), this, "connection deallocated");
  }

  reset();
}

ATBUS_MACRO_API void connection::reset() {
  // 这个函数可能会在析构时被调用，这时候不能使用watcher_.lock()
  if (flags_.test(static_cast<size_t>(flag_t::kResetting))) {
    return;
  }
  flags_.set(static_cast<size_t>(flag_t::kResetting), true);

#if !defined(_WIN32)
  unlock_address();
#endif

  // 需要临时给自身加引用计数，否则后续移除的过程中可能导致数据被提前释放
  ptr_t tmp_holder = watch();

  // 后面会重置状态，影响事件判定，所以要先移除检查队列
  owner_->remove_connection_timer(this, false);

  disconnect();

  endpoint::ptr_t binding_ep;
  if (nullptr != binding_) {
    binding_ep = binding_->watch();
    binding_->remove_connection(this);

    // 只能由上层设置binding_所属的节点
    // binding_ = nullptr;
    assert(nullptr == binding_);
  }

  // 只要connection存在，则它一定存在于owner_的某个位置。
  // 并且这个值只能在创建时指定，所以不能重置这个值
  if (tmp_holder) {
    owner_->add_connection_gc_list(tmp_holder);
  }

  flags_.reset();
  // reset statistics
  memset(&stat_, 0, sizeof(stat_));

  ATBUS_FUNC_NODE_DEBUG(*owner_, get_binding(), this, nullptr, "connection disconnected");
  owner_->on_disconnect(binding_ep.get(), this);
}

ATBUS_MACRO_API int connection::proc(node &n, std::chrono::system_clock::time_point now) {
  if (state_t::kConnected != state_) {
    return 0;
  }

  if (nullptr != conn_data_.proc_fn) {
    return conn_data_.proc_fn(n, *this, now);
  }

  return 0;
}

ATBUS_MACRO_API int connection::listen() {
  if (owner_ && owner_->is_fork_child()) {
    return EN_ATBUS_ERR_ACCESS_DENY;
  }
  if (state_t::kDisconnected != state_) {
    return EN_ATBUS_ERR_ALREADY_INITED;
  }

  if (nullptr == owner_) {
    return EN_ATBUS_ERR_NOT_INITED;
  }
  const node::conf_t &conf = owner_->get_conf();

  if (address_.scheme.empty() || address_.host.empty()) {
    return EN_ATBUS_ERR_CHANNEL_ADDR_INVALID;
  }

  if (audp_) {
    return open_audp(true);
  }

  if (0 == UTIL_STRFUNC_STRNCASE_CMP("mem", address_.scheme.c_str(), 3)) {
    channel::mem_channel *mem_chann = nullptr;
    intptr_t ad = 0;
    atfw::util::string::str2int(ad, address_.host.c_str());
    // NOLINTBEGIN(performance-no-int-to-ptr)
    int res = channel::mem_attach(reinterpret_cast<void *>(ad), conf.receive_buffer_size, &mem_chann, nullptr);
    if (res < 0) {
      res = channel::mem_init(reinterpret_cast<void *>(ad), conf.receive_buffer_size, &mem_chann, nullptr);
    }
    // NOLINTEND(performance-no-int-to-ptr)

    if (res < 0) {
      ATBUS_FUNC_NODE_ERROR(*owner_, get_binding(), this, 0, static_cast<ATBUS_ERROR_TYPE>(res),
                            "listen to mem address {} failed", address_.address);
      return res;
    }

    conn_data_.proc_fn = mem_proc_fn;
    conn_data_.free_fn = mem_free_fn;
    flags_.set(static_cast<size_t>(flag_t::kTrusted));

    // 加入轮询队列
    conn_data_.shared.mem.channel = mem_chann;
    conn_data_.shared.mem.buffer = reinterpret_cast<void *>(ad);  // NOLINT(performance-no-int-to-ptr)
    conn_data_.shared.mem.len = conf.receive_buffer_size;
    owner_->add_proc_connection(watch());
    flags_.set(static_cast<size_t>(flag_t::kRegProc), true);
    flags_.set(static_cast<size_t>(flag_t::kAccessShareAddr), true);
    flags_.set(static_cast<size_t>(flag_t::kAccessShareHost), true);
    flags_.set(static_cast<size_t>(flag_t::kServerMode), true);
    set_status(state_t::kConnected);
    ATBUS_FUNC_NODE_INFO(*owner_, get_binding(), this, "channel connected(listen)");

    owner_->on_new_connection(this);
    return res;
  }

  if (0 == UTIL_STRFUNC_STRNCASE_CMP("shm", address_.scheme.c_str(), 3)) {
#ifdef ATBUS_CHANNEL_SHM
    channel::shm_channel *shm_chann = nullptr;
    int res = channel::shm_attach_or_init(address_.host.c_str(), conf.receive_buffer_size, &shm_chann, nullptr);

    if (res < 0) {
      ATBUS_FUNC_NODE_ERROR(*owner_, get_binding(), this, 0, static_cast<ATBUS_ERROR_TYPE>(res),
                            "listen to shm address {} failed", address_.address);
      return res;
    }

    conn_data_.proc_fn = shm_proc_fn;
    conn_data_.free_fn = shm_free_fn;
    flags_.set(static_cast<size_t>(flag_t::kTrusted));

    // 加入轮询队列
    conn_data_.shared.shm.channel = shm_chann;
    conn_data_.shared.shm.len = conf.receive_buffer_size;
    owner_->add_proc_connection(watch());
    flags_.set(static_cast<size_t>(flag_t::kRegProc), true);
    flags_.set(static_cast<size_t>(flag_t::kAccessShareHost), true);
    flags_.set(static_cast<size_t>(flag_t::kServerMode), true);
    set_status(state_t::kConnected);
    ATBUS_FUNC_NODE_INFO(*owner_, get_binding(), this, "channel connected(listen)");

    owner_->on_new_connection(this);
    return res;
#else
    return EN_ATBUS_ERR_CHANNEL_NOT_SUPPORT;
#endif
  } else {
    // Unix sock的listen的地址应该转为绝对地址，方便跨组连接时可以不依赖相对目录
    // Unix sock也必须共享Host
    if (0 == UTIL_STRFUNC_STRNCASE_CMP("unix", address_.scheme.c_str(), 4) ||
        0 == UTIL_STRFUNC_STRNCASE_CMP("pipe", address_.scheme.c_str(), 4)) {
      flags_.set(static_cast<size_t>(flag_t::kAccessShareHost), true);

      // We use file lock to check and reuse unix domain socket
#if !defined(_WIN32)
      if (!owner_->get_conf().overwrite_listen_path) {
        unlock_address();

        std::string lock_path = address_.host + ".lock";
        int lock_fd = try_flock_file(lock_path);
        if (lock_fd < 0) {
          ATBUS_FUNC_NODE_ERROR(*owner_, get_binding(), this, errno, EN_ATBUS_ERR_PIPE_LOCK_PATH_FAILED,
                                "listen {} and lock {} failed", address_.address, lock_path.c_str());
          return EN_ATBUS_ERR_PIPE_LOCK_PATH_FAILED;
        }

        address_lock_path_.swap(lock_path);
        address_lock_ = lock_fd;
      }
#endif

      if (atfw::util::file_system::is_exist(address_.host.c_str())) {
        if (false == atfw::util::file_system::remove(address_.host.c_str())) {
          ATBUS_FUNC_NODE_ERROR(*owner_, get_binding(), this, 0, EN_ATBUS_ERR_PIPE_REMOVE_FAILED,
                                "listen {} and remove old file {} failed", address_.address, address_.host.c_str());
          return EN_ATBUS_ERR_PIPE_REMOVE_FAILED;
        }
      }
    }

    connection_async_data *async_data = new connection_async_data(owner_);
    if (nullptr == async_data) {
      ATBUS_FUNC_NODE_ERROR(*owner_, get_binding(), this, 0, EN_ATBUS_ERR_MALLOC,
                            "listen {} but malloc async data failed", address_.address);
      return EN_ATBUS_ERR_MALLOC;
    }
    connection::ptr_t self = watch();
    async_data->conn = self;

    set_status(state_t::kConnecting);
    int res = channel::io_stream_listen(owner_->get_iostream_channel(), address_, iostream_on_listen_cb, async_data, 0);
    if (res < 0) {
      ATBUS_FUNC_NODE_ERROR(*owner_, get_binding(), this, owner_->get_iostream_channel()->error_code,
                            static_cast<ATBUS_ERROR_TYPE>(res), "listen {} failed", address_.address);
      delete async_data;
    }

    return res;
  }
}

ATBUS_MACRO_API int connection::connect() {
  if (owner_ && owner_->is_fork_child()) {
    return EN_ATBUS_ERR_ACCESS_DENY;
  }
  if (state_t::kDisconnected != state_) {
    return EN_ATBUS_ERR_ALREADY_INITED;
  }

  if (nullptr == owner_) {
    return EN_ATBUS_ERR_NOT_INITED;
  }
  const node::conf_t &conf = owner_->get_conf();

  if (address_.scheme.empty() || address_.host.empty()) {
    return EN_ATBUS_ERR_CHANNEL_ADDR_INVALID;
  }

  if (audp_) {
    return open_audp(false);
  }

  if (0 == UTIL_STRFUNC_STRNCASE_CMP("mem", address_.scheme.c_str(), 3)) {
    channel::mem_channel *mem_chann = nullptr;
    intptr_t ad = 0;
    atfw::util::string::str2int(ad, address_.host.c_str());
    // NOLINTBEGIN(performance-no-int-to-ptr)
    int res = channel::mem_attach(reinterpret_cast<void *>(ad), conf.receive_buffer_size, &mem_chann, nullptr);
    if (res < 0) {
      res = channel::mem_init(reinterpret_cast<void *>(ad), conf.receive_buffer_size, &mem_chann, nullptr);
    }
    // NOLINTEND(performance-no-int-to-ptr)

    if (res < 0) {
      ATBUS_FUNC_NODE_ERROR(*owner_, get_binding(), this, 0, static_cast<ATBUS_ERROR_TYPE>(res),
                            "connect to address {} failed", address_.address);
      return res;
    }

    // conn_data_.proc_fn = mem_proc_fn;
    conn_data_.proc_fn = nullptr;
    conn_data_.free_fn = mem_free_fn;
    conn_data_.push_fn = mem_push_fn;
    flags_.set(static_cast<size_t>(flag_t::kTrusted));

    // 连接信息
    conn_data_.shared.mem.channel = mem_chann;
    conn_data_.shared.mem.buffer = reinterpret_cast<void *>(ad);  // NOLINT(performance-no-int-to-ptr)
    conn_data_.shared.mem.len = conf.receive_buffer_size;
    // 仅在listen时要设置proc,否则同机器的同名通道离线会导致proc中断
    // flags_.set(flag_t::REG_PROC, true);
    flags_.set(static_cast<size_t>(flag_t::kAccessShareAddr), true);
    flags_.set(static_cast<size_t>(flag_t::kAccessShareHost), true);
    flags_.set(static_cast<size_t>(flag_t::kClientMode), true);

    if (nullptr == binding_) {
      set_status(state_t::kHandshaking);
      ATBUS_FUNC_NODE_INFO(*owner_, binding_, this, "channel handshaking(connect)");
    } else {
      set_status(state_t::kConnected);
      ATBUS_FUNC_NODE_INFO(*owner_, binding_, this, "channel connected(connect)");
    }

    owner_->on_new_connection(this);
    return res;
  }

  if (0 == UTIL_STRFUNC_STRNCASE_CMP("shm", address_.scheme.c_str(), 3)) {
#ifdef ATBUS_CHANNEL_SHM
    channel::shm_channel *shm_chann = nullptr;
    int res = channel::shm_attach_or_init(address_.host.c_str(), conf.receive_buffer_size, &shm_chann, nullptr);

    if (res < 0) {
      ATBUS_FUNC_NODE_ERROR(*owner_, get_binding(), this, 0, static_cast<ATBUS_ERROR_TYPE>(res),
                            "connect to address {} failed", address_.address);
      return res;
    }

    // conn_data_.proc_fn = shm_proc_fn;
    conn_data_.proc_fn = nullptr;
    conn_data_.free_fn = shm_free_fn;
    conn_data_.push_fn = shm_push_fn;
    flags_.set(static_cast<size_t>(flag_t::kTrusted));

    // 连接信息
    conn_data_.shared.shm.channel = shm_chann;
    conn_data_.shared.shm.len = conf.receive_buffer_size;

    // 仅在listen时要设置proc,否则同机器的同名通道离线会导致proc中断
    // flags_.set(flag_t::REG_PROC, true);
    flags_.set(static_cast<size_t>(flag_t::kAccessShareHost), true);
    flags_.set(static_cast<size_t>(flag_t::kClientMode), true);

    if (nullptr == binding_) {
      set_status(state_t::kHandshaking);
      ATBUS_FUNC_NODE_INFO(*owner_, binding_, this, "channel handshaking(connect)");
    } else {
      set_status(state_t::kConnected);
      ATBUS_FUNC_NODE_INFO(*owner_, binding_, this, "channel connected(connect)");
    }

    owner_->on_new_connection(this);
    return res;
#else
    return EN_ATBUS_ERR_CHANNEL_NOT_SUPPORT;
#endif
  } else {
    // redirect loopback address to local address
    if (0 == UTIL_STRFUNC_STRNCASE_CMP("unix", address_.scheme.c_str(), 4) ||
        0 == UTIL_STRFUNC_STRNCASE_CMP("pipe", address_.scheme.c_str(), 4)) {
      flags_.set(static_cast<size_t>(flag_t::kAccessShareHost), true);
    }

    connection_async_data *async_data = new connection_async_data(owner_);
    if (nullptr == async_data) {
      ATBUS_FUNC_NODE_ERROR(*owner_, get_binding(), this, 0, EN_ATBUS_ERR_MALLOC,
                            "connect {} but malloc async data failed", address_.address);
      return EN_ATBUS_ERR_MALLOC;
    }
    connection::ptr_t self = watch();
    async_data->conn = self;

    set_status(state_t::kConnecting);
    int res =
        channel::io_stream_connect(owner_->get_iostream_channel(), address_, iostream_on_connected_cb, async_data, 0);
    if (res < 0) {
      ATBUS_FUNC_NODE_ERROR(*owner_, get_binding(), this, owner_->get_iostream_channel()->error_code,
                            static_cast<ATBUS_ERROR_TYPE>(res), "connect {} failed", address_.address);
      delete async_data;
    }

    return res;
  }
}

int connection::open_audp(bool listening) {
  node &n = *owner_;
  const auto family = address_.host.find(':') == std::string::npos ? 0u : 1u;
  auto socket = listening ? nullptr : n.audp_dial_sockets_[family];
  if (!socket) {
    const auto &conf = n.get_conf();
    channel::io_stream_udp_options options;
    options.crypto_context = ::atfw::util::crypto::dh::shared_context::create();
    if (!options.crypto_context || options.crypto_context->init("ecdh:x25519") < 0) {
      return EN_ATBUS_ERR_ALGORITHM_NOT_SUPPORT;
    }
    options.access_tokens = conf.access_tokens;
    options.allocate_message_sequence = [&n] { return n.allocate_message_sequence(); };
    options.access_token_max_number = conf.access_token_max_number;
    options.packet_callbacks = conf.audp_packet_callbacks;
    options.redundancy = conf.audp_redundancy_ratio;
    options.send_coalesce = conf.audp_send_coalesce;
    if (conf.message_size > UINT32_MAX - ATBUS_MACRO_MAX_FRAME_HEADER) {
      return EN_ATBUS_ERR_INVALID_SIZE;
    }
    options.max_block = static_cast<uint32_t>(conf.message_size + ATBUS_MACRO_MAX_FRAME_HEADER);
    options.max_udp = conf.audp_max_udp;
    options.supported_modes = conf.audp_supported_modes;
    options.combined_registration = conf.audp_combined_registration;
    if (conf.receive_buffer_size) {
      options.receive_budget_bytes = conf.receive_buffer_size;
    }
    options.send_queue_bytes = conf.send_buffer_size;
    options.prepare_registration = [&n](protocol::register_data &reg) {
      message_handler::prepare_registration(n, reg);
    };
    auto permissions = conf.audp_permissions;
    options.authorize = [permissions](size_t key, bool incoming, const protocol::register_data &reg) {
      return audp_permitted(permissions, key, reg.bus_id(), incoming, false);
    };

    channel::io_stream_udp_events events;
    events.on_ready = [&n, tokens = options.access_tokens, permissions](
                          const channel::io_stream_udp_connection_ptr &udp, const protocol::register_data &reg) {
      channel::io_stream_udp_connection_info info;
      if (channel::io_stream_udp_get_connection_info(udp, info) != EN_ATBUS_ERR_SUCCESS ||
          info.credential_index >= tokens.size()) {
        channel::io_stream_udp_disconnect(udp);
        return;
      }
      ptr_t conn;
      if (info.outgoing) {
        auto iter = n.audp_connections_.find(udp.get());
        if (iter != n.audp_connections_.end()) {
          conn = iter->second;
        }
      } else {
        conn = create(&n, info.peer_address.address, false, false);
        if (conn) {
          conn->audp_->handle = udp;
          conn->conn_data_.free_fn = close_audp;
          conn->conn_data_.push_fn = push_audp;
          conn->flags_.set(static_cast<size_t>(flag_t::kRegFd));
          conn->flags_.set(static_cast<size_t>(flag_t::kServerMode));
          conn->set_status(state_t::kHandshaking);
          n.audp_connections_.emplace(udp.get(), conn);
        }
      }
      if (!conn) {
        channel::io_stream_udp_disconnect(udp);
        return;
      }
      conn->audp_->peer_id = reg.bus_id();
      conn->audp_->credential = tokens[info.credential_index];
      // Repeated entries for the same secret must agree on command permission.
      conn->audp_->commands_allowed = true;
      for (size_t i = 0; i < tokens.size(); ++i) {
        if (tokens[i] == conn->audp_->credential &&
            !audp_permitted(permissions, i, reg.bus_id(), !info.outgoing, true)) {
          conn->audp_->commands_allowed = false;
          break;
        }
      }
      n.on_new_connection(conn.get());
      if (conn->is_running() && message_handler::commit_audp_registration(n, *conn, reg) != EN_ATBUS_ERR_SUCCESS) {
        conn->reset();
      }
    };
    events.on_receive = [&n](const channel::io_stream_udp_connection_ptr &udp, gsl::span<const unsigned char> block) {
      auto iter = n.audp_connections_.find(udp.get());
      if (iter == n.audp_connections_.end()) {
        return;
      }
      auto conn = iter->second;
      ::ATBUS_MACRO_PROTOBUF_NAMESPACE_ID::ArenaOptions arena;
      arena.initial_block_size = ATBUS_MACRO_RESERVED_SIZE;
      message m{arena};
      if (conn->is_connected() && unpack(*conn, m, block)) {
        ++conn->stat_.pull_times;
        conn->stat_.pull_size += block.size();
        n.on_receive_message(conn.get(), std::move(m), 0, EN_ATBUS_ERR_SUCCESS);
      }
    };
    events.on_disconnect = [&n](const channel::io_stream_udp_connection_ptr &udp, ATBUS_ERROR_TYPE reason) {
      auto iter = n.audp_connections_.find(udp.get());
      if (iter != n.audp_connections_.end()) {
        auto conn = iter->second;
        // A persistent outbound session starts fresh after key exhaustion. Pending command sequences stay on the old
        // CID.
        bool renew = reason == EN_ATBUS_ERR_CRYPTO_HANDSHAKE_SEQUENCE_EXPIRED && n.get_id() != 0 &&
                     conn->is_connected() && conn->check_flag(flag_t::kClientMode);
        auto dial = conn->audp_->options;
        dial.expected_bus_id = conn->audp_->peer_id;
        n.audp_connections_.erase(iter);
        conn->audp_->handle.reset();
        conn->flags_.set(static_cast<size_t>(flag_t::kPeerClosed));
        conn->reset();
        if (renew && !n.check_flag(node::flag_t::kShutdown) && !n.check_flag(node::flag_t::kResetting)) {
          ptr_t replacement;
          n.connect_audp(conn->get_origin_address(), dial, replacement);
        }
      }
    };
    channel::channel_address_t local = address_;
    if (!listening) {
      channel::make_address("audp", family ? "::" : "0.0.0.0", 0, local);
    }
    auto result = channel::io_stream_udp_bind(n.get_iostream_channel(), local, options, events, socket);
    if (result != EN_ATBUS_ERR_SUCCESS) {
      return result;
    }
    if (!listening) {
      n.audp_dial_sockets_[family] = socket;
    }
  }

  if (listening) {
    auto result = channel::io_stream_udp_listen(socket);
    if (result != EN_ATBUS_ERR_SUCCESS) {
      channel::io_stream_udp_close(socket);
      return result;
    }
    audp_->listener = socket;
    if (!n.audp_dial_sockets_[family]) {
      n.audp_dial_sockets_[family] = socket;
    }
    flags_.set(static_cast<size_t>(flag_t::kListenFd));
    conn_data_.free_fn = close_audp;
    set_status(state_t::kConnected);
    if (address_.port == 0) {
      channel::io_stream_udp_get_local_address(socket, address_);
    }
    return EN_ATBUS_ERR_SUCCESS;
  }

  auto result = channel::io_stream_udp_connect(socket, address_, audp_->options, audp_->handle);
  if (result == EN_ATBUS_ERR_SUCCESS) {
    n.audp_connections_.emplace(audp_->handle.get(), watch());
    flags_.set(static_cast<size_t>(flag_t::kRegFd));
    flags_.set(static_cast<size_t>(flag_t::kClientMode));
    conn_data_.free_fn = close_audp;
    conn_data_.push_fn = push_audp;
    set_status(state_t::kHandshaking);
  }
  return result;
}

bool connection::verify_audp_command(const protocol::custom_command_data &body) const {
  const auto &key = body.access_key();
  if (body.from() != audp_->peer_id || key.algorithm() != protocol::ATBUS_ACCESS_DATA_ALGORITHM_HMAC_SHA256 ||
      static_cast<size_t>(key.signature_size()) > owner_->get_conf().access_token_max_number) {
    return false;
  }
  auto expected = message_handler::calculate_access_data_signature(
      key, gsl::make_span(audp_->credential), message_handler::make_access_data_plaintext(body.from(), key, body));
  if (expected.size() != 32) {
    return false;
  }
  for (const auto &sig : key.signature()) {
    if (sig.size() == expected.size()) {
      unsigned diff = 0;
      for (size_t i = 0; i < sig.size(); ++i) {
        diff |= static_cast<unsigned char>(sig[i] ^ expected[i]);
      }
      if (diff == 0) {
        return true;
      }
    }
  }
  return false;
}

ATBUS_ERROR_TYPE connection::close_audp(node &n, connection &conn) {
  auto &session = *conn.audp_;
  session.pending_commands.clear();
  if (session.handle) {
    auto handle = std::move(session.handle);
    n.audp_connections_.erase(handle.get());
    return channel::io_stream_udp_disconnect(handle);
  }
  if (session.listener) {
    auto socket = std::move(session.listener);
    for (auto &shared : n.audp_dial_sockets_) {
      if (shared == socket) {
        shared.reset();
      }
    }
    return channel::io_stream_udp_close(socket);
  }
  return EN_ATBUS_ERR_SUCCESS;
}

ATBUS_ERROR_TYPE connection::push_audp(connection &conn, const void *buffer, size_t size) {
  auto result =
      conn.is_connected() ? channel::io_stream_udp_send(conn.audp_->handle, buffer, size) : EN_ATBUS_ERR_NOT_READY;
  if (result == EN_ATBUS_ERR_SUCCESS) {
    ++conn.stat_.push_success_times;
    conn.stat_.push_success_size += size;
  } else {
    ++conn.stat_.push_failed_times;
    conn.stat_.push_failed_size += size;
  }
  return result;
}

ATBUS_MACRO_API bool connection::has_pending_audp_send() const {
  return audp_ && audp_->handle && channel::io_stream_udp_has_pending_send(audp_->handle);
}

ATBUS_MACRO_API int32_t connection::get_last_audp_command_result() const noexcept {
  return audp_ ? audp_->last_command_result : 0;
}

ATBUS_MACRO_API int connection::disconnect() {
  if (state_t::kDisconnected == state_) {
    return EN_ATBUS_ERR_NOT_INITED;
  }

  if (state_t::kDisconnecting == state_) {
    return EN_ATBUS_ERR_SUCCESS;
  }

  set_status(state_t::kDisconnecting);
  flags_.reset(static_cast<size_t>(flag_t::kTrusted));
  if (nullptr != conn_data_.free_fn) {
    if (nullptr != owner_) {
      int res = conn_data_.free_fn(*owner_, *this);
      if (res < 0) {
        ATBUS_FUNC_NODE_DEBUG(*owner_, get_binding(), this, nullptr, "destroy connection failed, res: {}", res);
      }
    }
  }

  // 移除proc队列
  if (flags_.test(static_cast<size_t>(flag_t::kRegProc))) {
    if (nullptr != owner_) {
      owner_->remove_proc_connection(address_.address);
    }
    flags_.set(static_cast<size_t>(flag_t::kRegProc), false);
  }

  memset(&conn_data_, 0, sizeof(conn_data_));
  set_status(state_t::kDisconnected);
  return EN_ATBUS_ERR_SUCCESS;
}

ATBUS_MACRO_API ATBUS_ERROR_TYPE connection::push(gsl::span<const unsigned char> buffer) {
  ++stat_.push_start_times;
  stat_.push_start_size += buffer.size();

  if (state_t::kConnected != state_ && state_t::kHandshaking != state_) {
    ++stat_.push_failed_times;
    stat_.push_failed_size += buffer.size();

    return EN_ATBUS_ERR_NOT_INITED;
  }

  if (nullptr == conn_data_.push_fn) {
    ++stat_.push_failed_times;
    stat_.push_failed_size += buffer.size();

    return EN_ATBUS_ERR_ACCESS_DENY;
  }

  return conn_data_.push_fn(*this, buffer.data(), buffer.size());
}

/** 增加错误计数 **/
ATBUS_MACRO_API size_t connection::add_stat_fault() { return ++stat_.fault_count; }

/** 清空错误计数 **/
ATBUS_MACRO_API void connection::clear_stat_fault() { stat_.fault_count = 0; }

ATBUS_MACRO_API const channel::channel_address_t &connection::get_address() const noexcept { return address_; }

ATBUS_MACRO_API const std::string &connection::get_origin_address() const noexcept { return origin_address_; }

ATBUS_MACRO_API bool connection::is_connected() const { return state_t::kConnected == state_; }

ATBUS_MACRO_API endpoint *connection::get_binding() { return binding_; }

ATBUS_MACRO_API const endpoint *connection::get_binding() const { return binding_; }

ATBUS_MACRO_API connection::state_t connection::get_status() const { return state_; }
ATBUS_MACRO_API bool connection::check_flag(flag_t f) const { return flags_.test(static_cast<size_t>(f)); }
ATBUS_MACRO_API void connection::set_temporary() { flags_.set(static_cast<size_t>(flag_t::kTemporary), true); }

ATBUS_MACRO_API connection::ptr_t connection::watch() const {
  if (flags_.test(static_cast<size_t>(flag_t::kDestructing)) || watcher_.expired()) {
    return {};
  }

  return watcher_.lock();
}

/** 是否正在连接、或者握手或者已连接 **/
ATBUS_MACRO_API bool connection::is_running() const {
  return state_t::kConnecting == state_ || state_t::kHandshaking == state_ || state_t::kConnected == state_;
}

ATBUS_MACRO_API const connection::stat_t &connection::get_statistic() const { return stat_; }

ATBUS_MACRO_API void connection::remove_owner_checker() {
  if (nullptr != owner_) {
    owner_->remove_connection_timer(this, false);
  }
}

ATBUS_MACRO_API connection_context &connection::get_connection_context() noexcept { return *conn_context_; }

bool connection::supports_trusted_stream() const noexcept {
  return conn_data_.supports_trusted_stream_fn != nullptr && conn_data_.supports_trusted_stream_fn(*this);
}

ATBUS_MACRO_API void connection::set_status(state_t v) {
  if (state_ == v) {
    return;
  }

  state_ = v;

  if (nullptr != owner_ && v == state_t::kConnected) {
    owner_->remove_connection_timer(this, false);
  }
}

#if !defined(_WIN32)
ATBUS_MACRO_API void connection::unlock_address() noexcept {
  if (address_lock_ < 0) {
    return;
  }
  if (owner_ && owner_->is_fork_child()) {
    // fork shares the open file description. LOCK_UN would release the parent's lock too.
    close(address_lock_);
    address_lock_ = -1;
    return;
  }

  flock(address_lock_, LOCK_UN);
  close(address_lock_);
  address_lock_ = -1;

  // Remove lock file
  unlink(address_lock_path_.c_str());
  address_lock_path_.clear();
}
#endif

ATBUS_MACRO_API void connection::iostream_on_listen_cb(channel::io_stream_channel *channel,
                                                       channel::io_stream_connection *connection,
                                                       ATBUS_ERROR_TYPE result_code, void *buffer, size_t) {
  connection_async_data *async_data = reinterpret_cast<connection_async_data *>(buffer);
  assert(nullptr != async_data);
  if (nullptr == async_data) {
    return;
  }

  gsl::string_view addr_str;
  if (nullptr != connection) {
    addr_str = connection->addr.address;
  }

  if (result_code < 0) {
    ATBUS_FUNC_NODE_ERROR(*async_data->owner_node, async_data->conn->binding_, async_data->conn.get(),
                          channel->error_code, result_code, "channel listen to {} failed", addr_str);
    async_data->conn->set_status(state_t::kDisconnected);
    ATBUS_FUNC_NODE_INFO(*async_data->conn->owner_, async_data->conn->binding_, async_data->conn.get(),
                         "channel disconnected(listen failed)");

  } else {
    async_data->conn->flags_.set(static_cast<size_t>(flag_t::kRegFd), true);
    async_data->conn->flags_.set(static_cast<size_t>(flag_t::kListenFd), true);
    async_data->conn->flags_.set(static_cast<size_t>(flag_t::kServerMode), true);
    async_data->conn->set_status(state_t::kConnected);
    ATBUS_FUNC_NODE_INFO(*async_data->conn->owner_, async_data->conn->binding_, async_data->conn.get(),
                         "channel connected(listen callback)");

    async_data->conn->conn_data_.shared.ios_fd.channel = channel;
    async_data->conn->conn_data_.shared.ios_fd.conn = connection;
    async_data->conn->conn_data_.free_fn = ios_free_fn;
    connection->data = async_data->conn.get();

    async_data->owner_node->on_new_connection(async_data->conn.get());
  }

  delete async_data;
}

ATBUS_MACRO_API void connection::iostream_on_connected_cb(channel::io_stream_channel *channel,
                                                          channel::io_stream_connection *connection,
                                                          ATBUS_ERROR_TYPE result_code, void *buffer, size_t) {
  connection_async_data *async_data = reinterpret_cast<connection_async_data *>(buffer);
  assert(nullptr != async_data);
  if (nullptr == async_data) {
    return;
  }

  gsl::string_view addr_str;
  if (nullptr != connection) {
    addr_str = connection->addr.address;
  }
  if (result_code < 0) {
    ATBUS_FUNC_NODE_ERROR(*async_data->owner_node, async_data->conn->binding_, async_data->conn.get(),
                          channel->error_code, result_code, "channel connect to {} failed", addr_str);
    // 连接失败，重置连接
    async_data->conn->reset();

  } else {
    async_data->conn->flags_.set(static_cast<size_t>(flag_t::kRegFd), true);
    async_data->conn->flags_.set(static_cast<size_t>(flag_t::kClientMode), true);
    async_data->conn->set_status(state_t::kHandshaking);
    ATBUS_FUNC_NODE_INFO(*async_data->conn->owner_, async_data->conn->binding_, async_data->conn.get(),
                         "channel handshaking(connect callback)");

    async_data->conn->conn_data_.shared.ios_fd.channel = channel;
    async_data->conn->conn_data_.shared.ios_fd.conn = connection;

    async_data->conn->conn_data_.free_fn = ios_free_fn;
    async_data->conn->conn_data_.push_fn = ios_push_fn;
    async_data->conn->conn_data_.supports_trusted_stream_fn = tcp_pipe_supports_trusted_stream;
    connection->data = async_data->conn.get();

    async_data->owner_node->on_new_connection(async_data->conn.get());
  }

  delete async_data;
}

ATBUS_MACRO_API void connection::iostream_on_receive_cb(channel::io_stream_channel *channel,
                                                        channel::io_stream_connection *conn_ios,
                                                        ATBUS_ERROR_TYPE result_code, void *buffer, size_t s) {
  assert(channel && channel->data);
  if (nullptr == channel || nullptr == channel->data) {
    return;
  }

  node *_this = reinterpret_cast<node *>(channel->data);

  assert(_this);
  if (nullptr == _this) {
    return;
  }
  connection *conn = reinterpret_cast<connection *>(conn_ios->data);

  if (result_code < 0 || nullptr == buffer || s <= 0) {
    if (nullptr != conn && (UV_EOF == channel->error_code || UV_ECONNRESET == channel->error_code)) {
      conn->flags_.set(static_cast<size_t>(flag_t::kPeerClosed), true);
    }

    ::ATBUS_MACRO_PROTOBUF_NAMESPACE_ID::ArenaOptions arena_options;
    arena_options.initial_block_size = ATBUS_MACRO_RESERVED_SIZE;
    message m{arena_options};
    _this->on_receive_message(conn, std::move(m), channel->error_code, result_code);
    return;
  }

  // connection 已经释放并解除绑定，这时候会先把剩下未处理的消息处理完再关闭
  if (nullptr == conn) {
    return;
  }

  // statistic
  ++conn->stat_.pull_times;
  conn->stat_.pull_size += s;

  // unpack
  gsl::span<const unsigned char> msg_buffer{static_cast<const unsigned char *>(buffer), s};
  ::ATBUS_MACRO_PROTOBUF_NAMESPACE_ID::ArenaOptions arena_options;
  arena_options.initial_block_size = ATBUS_MACRO_RESERVED_SIZE;
  message m{arena_options};

  if (false == unpack(*conn, m, msg_buffer)) {
    return;
  }

  if (nullptr != _this) {
    _this->on_receive_message(conn, std::move(m), 0, EN_ATBUS_ERR_SUCCESS);
  }
}

ATBUS_MACRO_API void connection::iostream_on_accepted(channel::io_stream_channel *channel,
                                                      channel::io_stream_connection *conn_ios,
                                                      ATBUS_ERROR_TYPE /*result_code*/, void * /*buffer*/, size_t) {
  // 连接成功加入点对点传输池
  // 加入超时检测
  node *n = reinterpret_cast<node *>(channel->data);
  assert(nullptr != n);
  if (nullptr == n) {
    channel::io_stream_disconnect(channel, conn_ios, nullptr);
    return;
  }

  // 超过最大排队数
  if (n->get_conf().backlog > 0 && static_cast<size_t>(n->get_conf().backlog) <= n->get_connection_timer_size()) {
    channel::io_stream_disconnect(channel, conn_ios, nullptr);
    return;
  }

  ptr_t conn = create(n, conn_ios->addr.address, false);
  if (!conn) {
    channel::io_stream_disconnect(channel, conn_ios, nullptr);
    return;
  }
  conn->set_status(state_t::kHandshaking);
  conn->flags_.set(static_cast<size_t>(flag_t::kRegFd), true);
  conn->flags_.set(static_cast<size_t>(flag_t::kServerMode), true);

  conn->conn_data_.free_fn = ios_free_fn;
  conn->conn_data_.push_fn = ios_push_fn;
  conn->conn_data_.supports_trusted_stream_fn = tcp_pipe_supports_trusted_stream;

  conn->conn_data_.shared.ios_fd.channel = channel;
  conn->conn_data_.shared.ios_fd.conn = conn_ios;
  conn_ios->data = conn.get();

  ATBUS_FUNC_NODE_INFO(*n, nullptr, conn.get(), "channel handshaking(accepted callback)");
  n->on_new_connection(conn.get());
}

ATBUS_MACRO_API void connection::iostream_on_connected(channel::io_stream_channel *, channel::io_stream_connection *,
                                                       ATBUS_ERROR_TYPE /*result_code*/, void * /*buffer*/, size_t) {}

ATBUS_MACRO_API void connection::iostream_on_disconnected(channel::io_stream_channel *,
                                                          channel::io_stream_connection *conn_ios,
                                                          ATBUS_ERROR_TYPE /*result_code*/, void * /*buffer*/, size_t) {
  connection *conn = reinterpret_cast<connection *>(conn_ios->data);

  // 主动关闭时会先释放connection，这时候connection已经被释放，不需要再重置
  if (nullptr == conn) {
    return;
  }

  ATBUS_FUNC_NODE_INFO(*conn->owner_, conn->get_binding(), conn, "connection reset by peer");
  conn->reset();
}

ATBUS_MACRO_API void connection::iostream_on_written(channel::io_stream_channel *channel,
                                                     channel::io_stream_connection *conn_ios,
                                                     ATBUS_ERROR_TYPE result_code, void * /*buffer*/, size_t s) {
  node *n = reinterpret_cast<node *>(channel->data);
  assert(nullptr != n);
  if (nullptr == n) {
    return;
  }
  connection *conn = reinterpret_cast<connection *>(conn_ios->data);

  if (EN_ATBUS_ERR_SUCCESS != result_code) {
    if (nullptr != conn) {
      ++conn->stat_.push_failed_times;
      conn->stat_.push_failed_size += s;
    }

    // NOLINTNEXTLINE(clang-analyzer-core.CallAndMessage)
    ATBUS_FUNC_NODE_ERROR(*n, nullptr != conn ? conn->get_binding() : nullptr, conn, channel->error_code, result_code,
                          "write data({} bytes) to {} failed", s, conn_ios->addr.address);
  } else {
    if (nullptr != conn) {
      ++conn->stat_.push_success_times;
      conn->stat_.push_success_size += s;

      ATBUS_FUNC_NODE_DEBUG(*n, conn->get_binding(), conn, nullptr, "write data({} bytes) to {} success", s,
                            reinterpret_cast<void *>(conn_ios));
    } else {
      ATBUS_FUNC_NODE_DEBUG(*n, nullptr, conn, nullptr, "write data({} bytes) to {} success", s,
                            reinterpret_cast<void *>(conn_ios));
    }
  }
}

#ifdef ATBUS_CHANNEL_SHM
ATBUS_MACRO_API ATBUS_ERROR_TYPE connection::shm_proc_fn(node &n, connection &conn,
                                                         std::chrono::system_clock::time_point /*now*/) {
  int ret = 0;
  size_t left_times = static_cast<size_t>(n.get_conf().loop_times);
  detail::buffer_block *static_buffer = n.get_temp_static_buffer();
  if (nullptr == static_buffer) {
    ATBUS_FUNC_NODE_ERROR(n, nullptr, &conn, 0, EN_ATBUS_ERR_NOT_INITED, "node not inited");
    return EN_ATBUS_ERR_NOT_INITED;
  }

  while (left_times-- > 0) {
    size_t recv_len = 0;
    int res =
        channel::shm_recv(conn.conn_data_.shared.shm.channel, static_buffer->data(), static_buffer->size(), &recv_len);

    if (EN_ATBUS_ERR_NO_DATA == res) {
      break;
    }

    // 回调收到数据事件
    if (res < 0) {
      ret = res;
      ::ATBUS_MACRO_PROTOBUF_NAMESPACE_ID::ArenaOptions arena_options;
      arena_options.initial_block_size = ATBUS_MACRO_RESERVED_SIZE;
      message m{arena_options};

      n.on_receive_message(&conn, std::move(m), 0, static_cast<ATBUS_ERROR_TYPE>(res));
      break;
    }

    // statistic
    ++conn.stat_.pull_times;
    conn.stat_.pull_size += recv_len;

    // unpack
    gsl::span<const unsigned char> msg_buffer{static_cast<const unsigned char *>(static_buffer->data()), recv_len};
    ::ATBUS_MACRO_PROTOBUF_NAMESPACE_ID::ArenaOptions arena_options;
    arena_options.initial_block_size = ATBUS_MACRO_RESERVED_SIZE;
    message m{arena_options};

    if (false == unpack(conn, m, msg_buffer)) {
      continue;
    }

    n.on_receive_message(&conn, std::move(m), 0, EN_ATBUS_ERR_SUCCESS);
    ++ret;
  }

  return static_cast<ATBUS_ERROR_TYPE>(ret);  // NOLINT(clang-analyzer-optin.core.EnumCastOutOfRange)
}

ATBUS_MACRO_API ATBUS_ERROR_TYPE connection::shm_free_fn(node &, connection &conn) {
  return static_cast<ATBUS_ERROR_TYPE>(channel::shm_close(conn.get_address().host.c_str()));
}

ATBUS_MACRO_API ATBUS_ERROR_TYPE connection::shm_push_fn(connection &conn, const void *buffer, size_t s) {
  int ret = channel::shm_send(conn.conn_data_.shared.shm.channel, buffer, s);
  if (ret >= 0) {
    ++conn.stat_.push_success_times;
    conn.stat_.push_success_size += s;
  } else {
    ++conn.stat_.push_failed_times;
    conn.stat_.push_failed_size += s;
  }

  return static_cast<ATBUS_ERROR_TYPE>(ret);
}
#endif

ATBUS_MACRO_API ATBUS_ERROR_TYPE connection::mem_proc_fn(node &n, connection &conn,
                                                         std::chrono::system_clock::time_point /*now*/) {
  int ret = 0;
  size_t left_times = static_cast<size_t>(n.get_conf().loop_times);
  detail::buffer_block *static_buffer = n.get_temp_static_buffer();
  if (nullptr == static_buffer) {
    ATBUS_FUNC_NODE_ERROR(n, nullptr, &conn, 0, EN_ATBUS_ERR_NOT_INITED, "node not inited");
    return EN_ATBUS_ERR_NOT_INITED;
  }

  while (left_times-- > 0) {
    size_t recv_len = 0;
    int res =
        channel::mem_recv(conn.conn_data_.shared.mem.channel, static_buffer->data(), static_buffer->size(), &recv_len);

    if (EN_ATBUS_ERR_NO_DATA == res) {
      break;
    }

    // 回调收到数据事件
    if (res < 0) {
      ret = res;
      ::ATBUS_MACRO_PROTOBUF_NAMESPACE_ID::ArenaOptions arena_options;
      arena_options.initial_block_size = ATBUS_MACRO_RESERVED_SIZE;
      message m{arena_options};

      n.on_receive_message(&conn, std::move(m), 0, static_cast<ATBUS_ERROR_TYPE>(res));
      break;
    }

    // statistic
    ++conn.stat_.pull_times;
    conn.stat_.pull_size += recv_len;

    // unpack
    gsl::span<const unsigned char> msg_buffer{static_cast<const unsigned char *>(static_buffer->data()), recv_len};
    ::ATBUS_MACRO_PROTOBUF_NAMESPACE_ID::ArenaOptions arena_options;
    arena_options.initial_block_size = ATBUS_MACRO_RESERVED_SIZE;
    message m{arena_options};
    if (false == unpack(conn, m, msg_buffer)) {
      continue;
    }

    n.on_receive_message(&conn, std::move(m), 0, EN_ATBUS_ERR_SUCCESS);
    ++ret;
  }

  return static_cast<ATBUS_ERROR_TYPE>(ret);  // NOLINT(clang-analyzer-optin.core.EnumCastOutOfRange)
}

ATBUS_MACRO_API ATBUS_ERROR_TYPE connection::mem_free_fn(node &, connection &) { return EN_ATBUS_ERR_SUCCESS; }

ATBUS_MACRO_API ATBUS_ERROR_TYPE connection::mem_push_fn(connection &conn, const void *buffer, size_t s) {
  int ret = channel::mem_send(conn.conn_data_.shared.mem.channel, buffer, s);
  if (ret >= 0) {
    ++conn.stat_.push_success_times;
    conn.stat_.push_success_size += s;
  } else {
    ++conn.stat_.push_failed_times;
    conn.stat_.push_failed_size += s;
  }
  return static_cast<ATBUS_ERROR_TYPE>(ret);
}

ATBUS_MACRO_API ATBUS_ERROR_TYPE connection::ios_free_fn(node &, connection &conn) {
  int ret =
      channel::io_stream_disconnect(conn.conn_data_.shared.ios_fd.channel, conn.conn_data_.shared.ios_fd.conn, nullptr);
  // 释放后移除关联关系
  conn.conn_data_.shared.ios_fd.conn->data = nullptr;

  return static_cast<ATBUS_ERROR_TYPE>(ret);
}

ATBUS_MACRO_API ATBUS_ERROR_TYPE connection::ios_push_fn(connection &conn, const void *buffer, size_t s) {
  int ret = channel::io_stream_send(conn.conn_data_.shared.ios_fd.conn, buffer, s);
  if (ret < 0) {
    ++conn.stat_.push_failed_times;
    conn.stat_.push_failed_size += s;
  }
  return static_cast<ATBUS_ERROR_TYPE>(ret);
}

ATBUS_MACRO_API bool connection::unpack(connection &conn, message &m, gsl::span<const unsigned char> in) {
  if (conn.audp_) {
    gsl::span<const unsigned char> bytes;
    size_t prefix = detail::split_message_head(in, ATBUS_MACRO_MAX_FRAME_HEADER, bytes);
    protocol::message_head head;
    if (!prefix || !head.ParseFromArray(bytes.data(), static_cast<int>(bytes.size())) || head.has_audp() ||
        head.has_crypto() || head.source_bus_id() != conn.audp_->peer_id || head.body_size() == 0 ||
        head.body_size() > conn.owner_->get_conf().message_size + ATBUS_MACRO_MAX_FRAME_HEADER) {
      return false;
    }
    if (head.has_compression()) {
      if (head.compression().type() == protocol::ATBUS_COMPRESSION_ALGORITHM_NONE ||
          head.compression().type() != conn.get_connection_context().get_compression_select_algorithm() ||
          head.compression().original_size() != in.size() - prefix) {
        return false;
      }
    } else if (head.body_size() != in.size() - prefix) {
      return false;
    }
  }
  // unpack
  int res = message_handler::unpack_message(conn.get_connection_context(), m, in, conn.owner_->get_conf().message_size);
  if (res != EN_ATBUS_ERR_SUCCESS) {
    if (res == EN_ATBUS_ERR_UNPACK) {
      ATBUS_FUNC_NODE_DEBUG(*conn.owner_, conn.binding_, &conn, &m, "{}", m.get_unpack_error_message());
    }

    ATBUS_FUNC_NODE_ERROR(*conn.owner_, conn.binding_, &conn, 0, static_cast<ATBUS_ERROR_TYPE>(res),
                          "unpack message failed: {}", m.get_unpack_error_message());
    return false;
  }

  if (message_body_type::MESSAGE_TYPE_NOT_SET == m.get_body_type()) {
    ATBUS_FUNC_NODE_ERROR(*conn.owner_, conn.binding_, &conn, 0, EN_ATBUS_ERR_BAD_DATA, "unpack message failed: {}",
                          "body type not set");
    return false;
  }

  if (conn.audp_) {
    auto type = m.get_body_type();
    bool command = type == message_body_type::kCustomCommandReq || type == message_body_type::kCustomCommandRsp;
    if (type == message_body_type::kNodeRegisterReq || type == message_body_type::kNodeRegisterRsp ||
        type == message_body_type::kHandshakeConfirm || type == message_body_type::kAudpPacketData ||
        (type == message_body_type::kNodePingReq && m.get_body()->node_ping_req().has_crypto_handshake()) ||
        (type == message_body_type::kNodePongRsp && m.get_body()->node_pong_rsp().has_crypto_handshake()) ||
        (!command && (conn.audp_->peer_id == 0 || conn.owner_->get_id() == 0)) ||
        (command && m.get_head()->sequence() == 0)) {
      return false;
    }
  }
  if (nullptr != conn.binding_ && 0 != conn.binding_->get_id()) {
    m.mutable_head().set_source_bus_id(conn.binding_->get_id());
  }

  m.set_trusted(conn.check_flag(flag_t::kTrusted));
  return true;
}
ATBUS_MACRO_NAMESPACE_END
