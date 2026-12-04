// Copyright 2026 atframework
#pragma once

#include <algorithm/crypto_cipher.h>
#include <algorithm>
#include <map>
#include <set>
#include "detail/audp_delivery.h"

ATBUS_MACRO_NAMESPACE_BEGIN
namespace channel {
namespace audp {
using bytes = gsl::span<const unsigned char>;
using pkt_class = io_stream_udp_packet_class;
using cipher = ::atfw::util::crypto::cipher;
constexpr size_t kHeader = 21, kTag = 16, kOverhead = kHeader + kTag;
constexpr uint32_t kBaseline = 1200, kUnit = 32, kConfirm = 0x80000001;
constexpr uint32_t kMaxMid = 0x7fffffff, kMaxPn = 1U << 23;
constexpr size_t kReplayWindow = 4096, kFecCache = 512, kMaxRecords = 32;
constexpr uint64_t kNever = UINT64_MAX, kAckDelay = 10, kUnreliableTtl = 250, kMtuInterval = 16000;
constexpr uint64_t kKeyLife = 3 * 60 * 60 * 1000ULL, kMaxGcmBlocks = 1ULL << 32;
constexpr unsigned kMaxCopies = 8;
ATBUS_MACRO_API bool make_probe(protocol::message_body &body, uint32_t size);

struct range {
  uint32_t mid, offset, size;
};
enum class unit_state : uint8_t { fresh, inflight, retry, acked };
struct outgoing_block {
  std::string data;
  std::vector<unit_state> state;
  size_t cursor = 0, completed = 0;
  uint64_t queued = 0;
  bool started = false;
};
struct incoming_block {
  std::string data;
  std::vector<bool> seen;
  uint32_t total = 0;
  size_t filled = 0;
  uint64_t deadline = kNever;
  bool delivered = false;
};
struct flight {
  pkt_class kind = pkt_class::data;
  uint64_t sent = 0, generation = 0, lost_at = kNever, correction_due = kNever;
  size_t size = 0;
  uint32_t sid = 0;
  unsigned later_acks = 0;
  bool local_pending = false;
  std::vector<range> ranges;
  protocol::audp_ack piggyback;
};
struct source {
  uint32_t sid = 0;
  std::string bytes;
  std::vector<range> ranges;
  uint64_t expires = kNever;
};
struct seen_packet {
  uint64_t time;
  bool eliciting, baseline;
  bool confirm;
};
struct second_bucket {
  uint64_t second = kNever, generation = 0;
  io_stream_udp_class_counters classes{};
};

struct delivery_state {
  enum class budget { open, draining, expired };
  cipher tx_cipher, rx_cipher;
  protocol::register_data peer;
  std::shared_ptr<delivery_path> path;
  uint64_t sequence = 0, started = 0, last_rx = 0, last_progress = 0, idle_ms = 0;
  uint64_t next_pn = 0, next_mid = 1, next_sid = 1, gcm_blocks = 0, failed_tags = 0;
  uint64_t pto_due = kNever, ack_due = kNever, baseline_due = 0, mtu_due = kNever, retry_at = 0;
  uint64_t drain_until = kNever;
  uint32_t high_rx = 0, highest_started = 0, peer_retired = 0, retired = 0;
  uint32_t highest_source = 0;
  uint32_t probe_size = 0, mtu_ceiling = kBaseline, candidate_failures = 0;
  uint64_t path_generation = 1;
  unsigned duplicates = 0, fec_count = 0, pto_count = 0;
  bool have_rx = false, outgoing = false, confirmed = false, probes = false, own_baseline = false;
  bool answered_baseline = false, ready = false, closed = false, seen_larger_loss = false, probe_override = false;
  bool solicit = false;
  std::string accepted_confirm;
  size_t queued_bytes = 0, credit_bytes = 0, rx_bytes = 0;
  uint64_t unreported_bytes = 0, unreported_mids = 0;
  std::map<uint32_t, outgoing_block> tx;
  std::map<uint32_t, uint32_t> credit;
  std::map<uint32_t, incoming_block> rx;
  std::map<uint32_t, flight> flights;
  // Ack-only PNs and locally rejected reservations must not confirm any other packet.
  std::map<uint32_t, bool> submitted;
  std::map<uint32_t, seen_packet> history;
  std::set<uint32_t> ack_pending, recovered_pending;
  std::set<uint32_t> recovered_history;
  source copy;
  unsigned copies_left = 0;
  protocol::audp_fec group, parity;
  std::map<uint32_t, std::vector<range>> sid_ranges;
  std::map<uint32_t, std::string> sources;
  std::map<uint32_t, protocol::audp_fec> parity_wait;
  uint64_t fec_expiry = kNever;
  io_stream_udp_loss_stats totals;
  std::array<second_bucket, 11> buckets{};
  using member = io_stream_udp_counter io_stream_udp_loss_sample::*;

  uint64_t pto() const {
    return static_cast<uint64_t>((std::max)(20.0, path->srtt + (std::max)(1.0, 4 * path->rttvar) + kAckDelay));
  }
  uint32_t mtu() const { return (std::min)(path->mtu, peer.audp().max_udp()); }
  bool reliable() const { return (peer.audp().flags() & 1U) != 0; }
  bool unordered() const { return (peer.audp().flags() & 2U) != 0; }
  ATBUS_MACRO_API budget key_budget(uint64_t now) const;
  ATBUS_MACRO_API void record_sent(uint32_t pn, flight &f, uint64_t now);
  ATBUS_MACRO_API bool data_work() const;
  uint64_t deadline(uint64_t now) const;
  void change(const flight &f, member metric, bool add = true);
  ATBUS_MACRO_API void sample(uint64_t now, io_stream_udp_loss_stats &out) const;
  ATBUS_MACRO_API void end(uint64_t now);
  bool mark_ranges(const std::vector<range> &ranges, bool ack);
  ATBUS_MACRO_API bool valid_ack(const protocol::audp_ack &ack) const;
  ATBUS_MACRO_API void accept_ack(const protocol::audp_ack &ack, uint64_t now);
  ATBUS_MACRO_API void sweep(uint64_t now);
  ATBUS_MACRO_API bool admit_symbol(const protocol::audp_symbol &symbol, const io_stream_udp_options &opts,
                                    uint64_t now);
  void deliver(const io_stream_udp_connection_ptr &conn, uint64_t now);
  bool try_fec(const protocol::audp_fec &fec, const io_stream_udp_options &opts, uint64_t now, bool &resolved);
  protocol::audp_ack make_ack(uint64_t now) const;
  void submitted_ack(const protocol::audp_ack &ack, uint64_t now);
  ATBUS_MACRO_API bool make_data(protocol::message_body &body, flight &f, uint64_t now, bool coalesce);
  bool send_one(const io_stream_udp_connection_ptr &conn, uint64_t now);
  ATBUS_ERROR_TYPE send(const io_stream_udp_connection_ptr &conn, protocol::message_body &body, flight &f,
                        uint64_t now);
  ATBUS_MACRO_API void local_error(uint32_t pn, ATBUS_ERROR_TYPE error, uint64_t now);
  ATBUS_MACRO_API void receive(const io_stream_udp_connection_ptr &conn, bytes wire, uint64_t now);
  void too_large(const flight &f, uint64_t now);
  void reset_path(uint64_t now);
  void sync_path(uint64_t now);
};

}  // namespace audp
}  // namespace channel
ATBUS_MACRO_NAMESPACE_END
