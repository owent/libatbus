// Copyright 2026 atframework
//
// libatbus_channel_types.h
//
//  Created on: 2014年8月13日
//      Author: owent

#ifndef LIBATBUS_CHANNEL_TYPES_H
#define LIBATBUS_CHANNEL_TYPES_H

#pragma once

#include <gsl/select-gsl.h>
#include <lock/seq_alloc.h>
#include <memory/rc_ptr.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>
#include <unordered_map>
#include <unordered_set>

#include "detail/libatbus_config.h"
#include "detail/libatbus_error.h"

#include "buffer.h"
#include "detail/libatbus_adapter_libuv.h"

#if defined(__ANDROID__)
#elif defined(__APPLE__)
#  if __dest_os == __mac_os_x
#    define ATBUS_CHANNEL_SHM 1
#  endif
#elif defined(__unix__)
#  define ATBUS_CHANNEL_SHM 1
#else
#  define ATBUS_CHANNEL_SHM 1
#endif

ATBUS_MACRO_NAMESPACE_BEGIN
namespace channel {
// utility functions
struct ATBUS_MACRO_API_HEAD_ONLY channel_address_t {
  std::string address;  // 主机完整地址，比如：atcp://127.0.0.1:8123 或 unix:///tmp/atbut.sock
  std::string scheme;   // 协议名称，比如：atcp/ipv4/ipv6 或 unix/pipe
  std::string host;     // 主机地址，比如：127.0.0.1 或 /tmp/atbut.sock
  int port = 0;         // 端口。（仅网络连接有效）
};

// memory channel
struct mem_channel;
struct mem_conf;

struct ATBUS_MACRO_API_HEAD_ONLY mem_stats_block_error {
  // 统计信息
  size_t write_check_sequence_failed_count;  // 写完后校验操作序号错误
  size_t write_retry_count;                  // 写操作内部重试次数

  size_t read_bad_node_count;                 // 读到的错误数据节点数量
  size_t read_bad_block_count;                // 读到的错误数据块数量
  size_t read_write_timeout_count;            // 读到的写超时保护数量
  size_t read_check_block_size_failed_count;  // 读到的数据块长度检查错误数量
  size_t read_check_node_size_failed_count;   // 读到的数据节点和长度检查错误数量
  size_t read_check_hash_failed_count;        // 读到的数据hash值检查错误数量
};

#ifdef ATBUS_CHANNEL_SHM
// shared memory channel
struct shm_channel;
struct shm_conf;

using shm_stats_block_error = mem_stats_block_error;
#endif

// stream channel(tcp,pipe(unix socket) and etc. udp is not a stream)
struct io_stream_connection;
struct io_stream_channel;

// One scatter/gather list represents one UDP datagram. All views are borrowed.
struct ATBUS_MACRO_API_HEAD_ONLY io_stream_udp_buffer {
  const char *base = nullptr;
  size_t len = 0;
};

struct ATBUS_MACRO_API_HEAD_ONLY io_stream_udp_datagram {
  io_stream_channel *channel = nullptr;
  io_stream_connection *connection = nullptr;  // Transport view of the bound UDP socket.
  gsl::span<const io_stream_udp_buffer> bufs;
  const ::sockaddr *addr = nullptr;  // Send destination or observed receive source.
};

struct ATBUS_MACRO_API_HEAD_ONLY io_stream_udp_packet_scratch {
  gsl::span<io_stream_udp_buffer> bufs;
  gsl::span<char> bytes;
};

// Output starts as input. Output buffers may reference input or caller-provided scratch.
using io_stream_udp_packet_callback_t = ATBUS_ERROR_TYPE (*)(const io_stream_udp_datagram &input,
                                                             io_stream_udp_datagram &output,
                                                             io_stream_udp_packet_scratch &scratch, void *user_data);

struct ATBUS_MACRO_API_HEAD_ONLY io_stream_udp_packet_callbacks {
  io_stream_udp_packet_callback_t pack = nullptr;
  io_stream_udp_packet_callback_t unpack = nullptr;
  void *user_data = nullptr;
};

using io_stream_callback_t = void (*)(
    io_stream_channel *channel,        // 事件触发的channel
    io_stream_connection *connection,  // 事件触发的连接
    ATBUS_ERROR_TYPE result_code,      // 内部错误码，libuv传入的错误码记录在 channel->error_code
    void *,                            // 额外参数(不同事件不同含义)
    size_t s                           // 额外参数长度
);

struct ATBUS_MACRO_API_HEAD_ONLY io_stream_callback_event_t {
  enum class ios_fn_t : uint32_t {
    kAccepted = 0,
    kConnected,  // 连接或listen成功
    kDisconnected,
    kReceived,
    kWritten,
    kMax
  };
  static constexpr size_t kCallbackCount = static_cast<size_t>(ios_fn_t::kMax);
  // 回调函数
  io_stream_callback_t callbacks[kCallbackCount];
};

// 以下不是POD类型，所以不得不暴露出来
struct ATBUS_MACRO_API_HEAD_ONLY io_stream_connection {
  enum class flag_t : uint32_t {
    kListen = 0,
    kConnect,
    kAccept,
    kWriting,
    kClosing,
    kMax,
  };

  channel_address_t addr;
  ::atfw::util::memory::strong_rc_ptr<adapter::stream_t> handle;  // 流设备
  adapter::fd_t fd = {};                                          // 文件描述符

  enum class status_t : uint32_t { kCreated = 0, kConnected, kDisconnecting, kDisconnected };
  status_t status = {};  // 状态
  uint32_t flags = 0;    // flag
  io_stream_channel *channel = nullptr;

  // 事件响应
  io_stream_callback_event_t evt = {};
  // 主动关闭连接的回调（为了减少额外分配而采用的缓存策略）
  io_stream_callback_t proactively_disconnect_callback = nullptr;

  // 数据区域
  // 读数据缓冲区(两种Buffer管理方式，一种动态，一种静态)
  /**
   * @note 由于大多数数据包都比较小
   *        当数据包比较小时和动态直接放在动态int的数据包一起，这样可以减少内存拷贝次数
   */
  ::atframework::atbus::detail::buffer_manager read_buffer_manager;

  struct read_head_t {
    unsigned char buffer[ATBUS_MACRO_DATA_SMALL_SIZE];  // varint数据暂存区和小数据包存储区
    size_t len;                                         // varint数据暂存区和小数据包存储区已使用长度
  };
  read_head_t read_head = {};
  ::atframework::atbus::detail::buffer_manager
      write_buffer_manager;  // 写数据缓冲区(两种Buffer管理方式，一种动态，一种静态)

  // 自定义数据区域
  void *data = nullptr;
};

struct ATBUS_MACRO_API_HEAD_ONLY io_stream_conf {
  std::chrono::microseconds keepalive;

  bool is_noblock;
  bool is_nodelay;
  size_t send_buffer_static;
  size_t receive_buffer_static;
  size_t send_buffer_max_size;
  size_t send_buffer_limit_size;
  size_t receive_buffer_max_size;
  size_t receive_buffer_limit_size;

  int backlog;  // backlog indicates the number of connections the kernel might queue

  std::chrono::microseconds confirm_timeout;
  size_t max_read_net_eagain_count;
  size_t max_read_check_block_size_failed_count;
  size_t max_read_check_hash_failed_count;
};

struct ATBUS_MACRO_API_HEAD_ONLY io_stream_channel {
  enum class flag_t : uint32_t {
    kIsLoopOwner = 0,
    kClosing,
    kInCallback,
    kMax,
  };

  adapter::loop_t *ev_loop = nullptr;
  uint32_t flags = 0;

  io_stream_conf conf = {};

  using conn_pool_t = std::unordered_map<adapter::fd_t, ::atfw::util::memory::strong_rc_ptr<io_stream_connection>>;
  conn_pool_t conn_pool;
  using conn_gc_pool_t = std::unordered_map<uintptr_t, ::atfw::util::memory::strong_rc_ptr<io_stream_connection>>;
  conn_gc_pool_t conn_gc_pool;

  // 事件响应
  io_stream_callback_event_t evt = {};

  int error_code = 0;  // 记录外部的错误码
  // 统计信息
  atfw::util::lock::seq_alloc_u64 active_reqs;    // 正在进行的req数量
  size_t read_net_eagain_count = 0;               // 读到的网络重试错误数量
  size_t read_check_block_size_failed_count = 0;  // 读到的数据块长度检查错误数量
  size_t read_check_hash_failed_count = 0;        // 读到的数据hash检查错误数量

  // 自定义数据区域
  void *data = nullptr;
#if defined(__unix__) || defined(__APPLE__)
  int owner_pid = 0;
#endif
};

struct ATBUS_MACRO_API_HEAD_ONLY gateway_t {
  std::string address;

  std::string match_scope;
  std::unordered_set<std::string> match_hosts;
  std::unordered_set<std::string> match_namespaces;
  std::unordered_map<std::string, std::string> match_labels;

  gateway_t() = default;
  gateway_t(const gateway_t &) = default;
  gateway_t(gateway_t &&) = default;
  ~gateway_t() = default;
  gateway_t &operator=(const gateway_t &) = default;
  gateway_t &operator=(gateway_t &&) = default;
};

#define ATBUS_CHANNEL_IOS_CHECK_FLAG(f, v) (0 != ((f) & (static_cast<uint32_t>(1) << static_cast<uint32_t>(v))))
#define ATBUS_CHANNEL_IOS_SET_FLAG(f, v) (f) |= (static_cast<uint32_t>(1) << static_cast<uint32_t>(v))
#define ATBUS_CHANNEL_IOS_UNSET_FLAG(f, v) (f) &= ~(static_cast<uint32_t>(1) << static_cast<uint32_t>(v))
#define ATBUS_CHANNEL_IOS_CLEAR_FLAG(f) (f) = 0

#define ATBUS_CHANNEL_REQ_START(channel) (channel)->active_reqs.inc()
#define ATBUS_CHANNEL_REQ_ACTIVE(channel) ((channel)->active_reqs.get() > 0)

#define ATBUS_CHANNEL_REQ_END(channel)       \
  assert(ATBUS_CHANNEL_REQ_ACTIVE(channel)); \
  (channel)->active_reqs.dec()
}  // namespace channel
ATBUS_MACRO_NAMESPACE_END

#endif /* LIBATBUS_CHANNEL_EXPORT_H_ */
