// Copyright 2026 atframework
#pragma once

#include "detail/libatbus_channel_types.h"

ATBUS_MACRO_NAMESPACE_BEGIN
namespace channel {
adapter::loop_t *io_stream_get_loop(io_stream_channel *channel);
bool io_stream_owns_process(const io_stream_channel &channel);
void io_stream_close_udp_sockets(io_stream_channel *channel);

struct io_stream_flag_guard {
  uint32_t &flags;
  io_stream_channel::flag_t watch;
  bool restore;

  io_stream_flag_guard(uint32_t &value, io_stream_channel::flag_t flag)
      : flags(value), watch(flag), restore(!ATBUS_CHANNEL_IOS_CHECK_FLAG(value, flag)) {
    ATBUS_CHANNEL_IOS_SET_FLAG(flags, watch);
  }
  ~io_stream_flag_guard() {
    if (restore) {
      ATBUS_CHANNEL_IOS_UNSET_FLAG(flags, watch);
    }
  }
  io_stream_flag_guard(const io_stream_flag_guard &) = delete;
  io_stream_flag_guard &operator=(const io_stream_flag_guard &) = delete;
};
}  // namespace channel
ATBUS_MACRO_NAMESPACE_END
