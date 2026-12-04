// Copyright 2026 atframework
#pragma once
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include "detail/libatbus_error.h"

ATBUS_MACRO_NAMESPACE_BEGIN
namespace channel {
struct io_stream_udp_connection;
enum class io_stream_udp_packet_class {
  data,
  duplicate,
  retransmission,
  mixed,
  fec,
  control,
  probe,
  mtu_probe,
  ack_only,
  count
};

struct io_stream_udp_counter {
  uint64_t packets = 0, bytes = 0;
};
struct io_stream_udp_loss_sample {
  io_stream_udp_counter sent, acked, declared_lost, late_acked, unknown, pending;
};
using io_stream_udp_class_counters =
    std::array<io_stream_udp_loss_sample, static_cast<size_t>(io_stream_udp_packet_class::count)>;
struct io_stream_udp_second {
  uint64_t start_ms = 0;
  io_stream_udp_class_counters packets{};
};
struct io_stream_udp_loss_stats {
  std::array<unsigned char, 16> local_cid{};
  uint64_t path_id = 0, generation = 0, sampled_ms = 0;
  io_stream_udp_class_counters packets{}, recent{};
  std::array<io_stream_udp_second, 10> seconds{};
  size_t seconds_used = 0;
  uint64_t local_send_errors = 0, correction_expired = 0;
  uint64_t received_data = 0, received_fec = 0, received_probe = 0, reordered = 0, repeated = 0;
  uint64_t recovered = 0, delivered = 0, expired = 0;
};
ATBUS_MACRO_API ATBUS_ERROR_TYPE io_stream_udp_get_loss_stats(const std::shared_ptr<io_stream_udp_connection> &conn,
                                                              io_stream_udp_loss_stats &out);
}  // namespace channel
ATBUS_MACRO_NAMESPACE_END
