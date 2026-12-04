// Copyright 2026 atframework
#pragma once

#include <algorithm>
#include <cstring>
#include <limits>

#include "detail/buffer.h"
#include "libatbus_protocol.h"

ATBUS_MACRO_NAMESPACE_BEGIN
namespace detail {

// After unsigned wrap, reserve zero for message heads and both zero and one for key exchange.
template <class Increment>
inline uint64_t allocate_sequence(Increment increment, uint64_t first_valid = 1) {
  uint64_t value;
  do {
    value = increment();
  } while (value < first_valid);
  return value;
}

// Both stream frames and AUDP long headers use libatbus vint followed by the protobuf head.
struct message_frame_header {
  explicit message_frame_header(const protocol::message_head &value)
      : head(value), head_size(value.ByteSizeLong()), vint_size(fn::write_vint(head_size, vint, sizeof(vint))) {}

  size_t size() const { return vint_size + head_size; }

  bool write(unsigned char *out) const {
    std::memcpy(out, vint, vint_size);
    return head.SerializeWithCachedSizesToArray(out + vint_size) == out + size();
  }

  const protocol::message_head &head;
  unsigned char vint[10];  // Maximum base-128 length of a uint64.
  size_t head_size;
  size_t vint_size;
};

// Return the number of frame bytes occupied by the length and header; zero means invalid.
inline size_t split_message_head(gsl::span<const unsigned char> frame, size_t limit,
                                 gsl::span<const unsigned char> &head) {
  uint64_t length = 0;
  const size_t used = fn::read_vint(length, frame.data(), std::min<size_t>(frame.size(), 10));
  if (used == 0 || (used == 10 && frame[0] > 0x81) || length > limit ||
      length > static_cast<size_t>((std::numeric_limits<int>::max)()) || length > frame.size() - used) {
    return 0;
  }
  head = frame.subspan(used, static_cast<size_t>(length));
  return used + head.size();
}

}  // namespace detail
ATBUS_MACRO_NAMESPACE_END
