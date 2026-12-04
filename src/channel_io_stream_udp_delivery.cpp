// Copyright 2026 atframework

#include "detail/audp_delivery_state.h"
#include "detail/channel_io_stream_udp_internal.h"
#include "detail/message_frame.h"

#include <algorithm/bit.h>
#include <algorithm>
#include <cmath>
#include <cstring>
#include <limits>

#ifdef min
#  undef min
#endif
#ifdef max
#  undef max
#endif

ATBUS_MACRO_NAMESPACE_BEGIN
namespace channel {
namespace audp {
namespace {
static bytes view(const std::string &s) { return {reinterpret_cast<const unsigned char *>(s.data()), s.size()}; }
static size_t units(size_t size) { return (size + kUnit - 1) / kUnit; }
static bool set_nonce(cipher &c, uint32_t pn) {
  unsigned char nonce[12]{};
  ::atfw::util::bit::write_be_uint32(nonce + 8, pn);
  return c.set_iv(nonce, sizeof(nonce)) == 0;
}
static bool init_key(cipher &c, bytes key, cipher::mode_t mode) {
  if (key.size() != 32 || c.init("aes-256-gcm", static_cast<int32_t>(mode)) != 0 || c.set_key(key) != 0) {
    return false;
  }
  c.set_tag_size(kTag);
  return true;
}

static void xor_with(std::string &dst, const std::string &src) {
  if (dst.size() < src.size()) dst.resize(src.size(), '\0');
  for (size_t i = 0; i < src.size(); ++i) dst[i] ^= src[i];
}
static bool same_bytes(const std::string &a, size_t i, const std::string &b, size_t j, size_t n) {
  return std::memcmp(a.data() + i, b.data() + j, n) == 0;
}

static void count(io_stream_udp_counter &c, size_t size, bool add = true) {
  if (add) {
    ++c.packets;
    c.bytes += size;
  } else {
    --c.packets;
    c.bytes -= size;
  }
}
static void add_counter(io_stream_udp_counter &a, const io_stream_udp_counter &b) {
  a.packets += b.packets;
  a.bytes += b.bytes;
}
static void add_sample(io_stream_udp_loss_sample &a, const io_stream_udp_loss_sample &b) {
  add_counter(a.sent, b.sent);
  add_counter(a.acked, b.acked);
  add_counter(a.declared_lost, b.declared_lost);
  add_counter(a.late_acked, b.late_acked);
  add_counter(a.pending, b.pending);
  add_counter(a.unknown, b.unknown);
}

static std::string confirm_block(uint64_t message_sequence, uint64_t handshake_sequence) {
  protocol::message_body body;
  body.mutable_handshake_confirm()->set_sequence(handshake_sequence);
  protocol::message_head head;
  head.set_version(protocol::ATBUS_PROTOCOL_VERSION);
  head.set_sequence(message_sequence);
  head.set_body_size(body.ByteSizeLong());
  detail::message_frame_header header(head);
  std::string result(header.size() + static_cast<size_t>(head.body_size()), '\0');
  if (!header.write(reinterpret_cast<unsigned char *>(&result[0])) ||
      !body.SerializeToArray(&result[header.size()], static_cast<int>(head.body_size())))
    return {};
  return result;
}
static bool valid_confirm(const std::string &block, uint64_t sequence) {
  bytes pb;
  size_t used = detail::split_message_head(view(block), ATBUS_MACRO_MAX_FRAME_HEADER, pb);
  protocol::message_head head;
  protocol::message_body body;
  return used != 0 && head.ParseFromArray(pb.data(), static_cast<int>(pb.size())) && head.sequence() != 0 &&
         head.version() == protocol::ATBUS_PROTOCOL_VERSION && !head.has_crypto() && !head.has_compression() &&
         !head.has_audp() && head.result_code() == 0 && head.body_size() == block.size() - used &&
         body.ParseFromArray(block.data() + used, static_cast<int>(block.size() - used)) &&
         body.has_handshake_confirm() && body.handshake_confirm().sequence() == sequence;
}
}  // namespace

bool valid_redundancy(double r) { return std::isfinite(r) && r < static_cast<double>(kMaxCopies + 1); }

delivery_state::budget delivery_state::key_budget(uint64_t now) const {
  if (path->exhausted || now >= started + kKeyLife || next_pn >= kMaxPn || failed_tags >= 65536 ||
      gcm_blocks >= kMaxGcmBlocks || now >= drain_until)
    return budget::expired;
  if (drain_until != kNever || next_pn >= kMaxPn - 1024 || next_mid > kMaxMid ||
      (fec_count && group.count() == 0 && next_sid + fec_count - 1 > UINT32_MAX) ||
      now + 3 * pto() >= started + kKeyLife || gcm_blocks + 1024 * 600 >= kMaxGcmBlocks)
    return budget::draining;
  return budget::open;
}

void delivery_state::change(const flight &f, member metric, bool add) {
  const size_t i = static_cast<size_t>(f.kind);
  count(totals.packets[i].*metric, f.size, add);
  if (f.generation != path->generation) return;
  const uint64_t second = f.sent / 1000;
  auto &bucket = buckets[second % buckets.size()];
  if (metric == &io_stream_udp_loss_sample::sent && add &&
      (bucket.second != second || bucket.generation != f.generation)) {
    bucket = {};
    bucket.second = second;
    bucket.generation = f.generation;
  }
  if (bucket.second == second && bucket.generation == f.generation) count(bucket.classes[i].*metric, f.size, add);
}

void delivery_state::sample(uint64_t now, io_stream_udp_loss_stats &out) const {
  out = totals;
  if (closed) return;
  out.sampled_ms = now;
  out.path_id = path->id;
  out.generation = path->generation;
  uint64_t end = out.sampled_ms / 1000,
           begin = std::max(std::max(started, path->generation_started) / 1000, end > 10 ? end - 10 : 0);
  for (uint64_t s = begin; s < end; ++s) {
    auto &second = out.seconds[out.seconds_used++];
    second.start_ms = s * 1000;
    const auto &bucket = buckets[s % buckets.size()];
    if (bucket.second == s && bucket.generation == out.generation) second.packets = bucket.classes;
    for (size_t i = 0; i < second.packets.size(); ++i) add_sample(out.recent[i], second.packets[i]);
  }
}

void delivery_state::end(uint64_t now) {
  if (closed) return;
  for (const auto &entry : flights) {
    const auto &f = entry.second;
    if (f.lost_at != kNever) {
      ++totals.correction_expired;
      continue;
    }
    if (f.kind == pkt_class::ack_only) continue;
    change(f, &io_stream_udp_loss_sample::unknown);
    change(f, &io_stream_udp_loss_sample::pending, false);
    if (f.generation == path->generation) path->inflight -= f.size;
  }
  io_stream_udp_loss_stats frozen;
  sample(now, frozen);
  totals = frozen;
  closed = true;
  flights.clear();
  submitted.clear();
  tx.clear();
  rx.clear();
  credit.clear();
  sid_ranges.clear();
  sources.clear();
  parity_wait.clear();
  ack_pending.clear();
  history.clear();
  recovered_pending.clear();
  recovered_history.clear();
  copy = {};
  parity.Clear();
  group.Clear();
  tx_cipher.close();
  rx_cipher.close();
}

bool delivery_state::mark_ranges(const std::vector<range> &ranges, bool ack) {
  bool changed = false;
  for (const range &r : ranges) {
    auto it = tx.find(r.mid);
    if (it == tx.end()) continue;
    auto &block = it->second;
    for (size_t i = r.offset / kUnit; i < units(static_cast<size_t>(r.offset) + r.size); ++i) {
      if (block.state[i] == unit_state::acked) continue;
      if (ack) {
        changed = true;
        block.state[i] = unit_state::acked;
        ++block.completed;
      } else {
        block.state[i] = unit_state::retry;
        block.cursor = std::min(block.cursor, i);
      }
    }
    if (block.completed == block.state.size()) {
      queued_bytes -= block.data.size();
      tx.erase(it);
    }
  }
  return changed;
}

bool delivery_state::valid_ack(const protocol::audp_ack &ack) const {
  if ((ack.received() & 1) == 0 || ack.base_pn() >= next_pn ||
      (ack.base_pn() < 63 && (ack.received() >> (ack.base_pn() + 1)) != 0) || ack.ack_delay_ms() > UINT16_MAX ||
      ack.data_retired() > highest_started || ack.recovered_sid() >= next_sid)
    return false;
  // A peer cannot retire an incomplete reliable MID to manufacture fresh credit.
  if (reliable() && ack.data_retired() > peer_retired) {
    for (auto i = tx.begin(); i != tx.end() && i->first <= ack.data_retired(); ++i) {
      if (std::find(i->second.state.begin(), i->second.state.end(), unit_state::fresh) != i->second.state.end())
        return false;
    }
  }
  for (unsigned i = 0; i < 64 && i <= ack.base_pn(); ++i) {
    if (((ack.received() >> i) & 1) == 0) continue;
    auto pn = ack.base_pn() - i;
    auto hist = submitted.find(pn);
    if (hist != submitted.end() && !hist->second) return false;
    if (hist == submitted.end() && static_cast<uint64_t>(pn) + kReplayWindow >= next_pn &&
        flights.find(pn) == flights.end())
      return false;
  }
  return true;
}

void delivery_state::accept_ack(const protocol::audp_ack &ack, uint64_t now) {
  bool retained = false;
  for (unsigned bit = 0; bit < 64 && bit <= ack.base_pn(); ++bit) {
    if (((ack.received() >> bit) & 1) == 0) continue;
    const uint32_t pn = ack.base_pn() - bit;
    if (submitted.count(pn) || flights.count(pn)) {
      retained = true;
      break;
    }
  }
  if (!retained) return;  // Feedback outside the retained PN history cannot release new credit.
  if (ack.data_retired() > peer_retired) {
    peer_retired = ack.data_retired();
    for (auto i = credit.begin(); i != credit.end() && i->first <= peer_retired;) {
      credit_bytes -= i->second;
      auto msg = tx.find(i->first);
      if (msg != tx.end()) {
        queued_bytes -= msg->second.data.size();
        tx.erase(msg);
      }
      i = credit.erase(i);
    }
    last_progress = now;
  }
  auto sid = sid_ranges.find(ack.recovered_sid());
  if (sid != sid_ranges.end()) {
    if (mark_ranges(sid->second, true)) last_progress = now;
    sid_ranges.erase(sid);
  }
  const uint64_t generation = path->generation;
  bool current_ack = false;
  std::vector<uint32_t> newly_acked;
  for (unsigned bit = 0; bit < 64 && bit <= ack.base_pn(); ++bit) {
    if (((ack.received() >> bit) & 1) == 0) continue;
    const uint32_t pn = ack.base_pn() - bit;
    auto i = flights.find(pn);
    if (i == flights.end()) continue;
    auto &f = i->second;
    if (f.kind == pkt_class::ack_only) continue;
    change(f, &io_stream_udp_loss_sample::acked);
    if (f.lost_at != kNever) {
      change(f, &io_stream_udp_loss_sample::late_acked);
    } else {
      change(f, &io_stream_udp_loss_sample::pending, false);
      if (f.generation == path->generation) path->inflight -= f.size;
      if (f.generation == path->generation && f.sent >= path->recovery_until) {
        if (path->cwnd < path->ssthresh)
          path->cwnd += f.size;
        else
          path->cwnd += std::max<uint64_t>(1, static_cast<uint64_t>(mtu()) * f.size / path->cwnd);
      }
      if (bit == 0 && f.generation == path->generation) {
        double elapsed = static_cast<double>(now - f.sent);
        bool first_sample = !path->rtt_sampled;
        path->rtt_sampled = true;
        path->min_rtt = first_sample ? elapsed : std::min(path->min_rtt, elapsed);
        path->latest_rtt = elapsed;
        double sample = std::max(path->min_rtt, elapsed - std::min<uint32_t>(ack.ack_delay_ms(), kAckDelay));
        path->rttvar = first_sample ? sample / 2 : 0.75 * path->rttvar + 0.25 * std::abs(path->srtt - sample);
        path->srtt = std::max(1.0, first_sample ? sample : 0.875 * path->srtt + 0.125 * sample);
      }
    }
    current_ack = current_ack || f.generation == path->generation;
    if ((f.kind == pkt_class::probe || f.kind == pkt_class::mtu_probe) && f.size == kBaseline &&
        f.generation == path->generation) {
      own_baseline = true;
      if (seen_larger_loss) reset_path(now);
    }
    if (f.kind == pkt_class::mtu_probe && f.size == probe_size && f.size <= mtu_ceiling &&
        f.generation == path->generation) {
      path->mtu = std::max<uint32_t>(path->mtu, probe_size);
      probe_size = 0;
      candidate_failures = 0;
      path->probe_after = now + 1;
      mtu_due = now + 1;
    }
    if (mark_ranges(f.ranges, true)) last_progress = now;
    if (f.kind == pkt_class::control && outgoing && tx.find(kConfirm) == tx.end()) confirmed = true;
    if (f.sid != 0) sid_ranges.erase(f.sid);
    newly_acked.push_back(pn);
    flights.erase(i);
  }
  if (!newly_acked.empty()) {
    if (current_ack && generation == path->generation) {
      pto_count = 0;
      pto_due = now + pto();
    }
    for (auto &entry : flights) {
      if (entry.first >= newly_acked.front()) break;
      if (entry.second.lost_at != kNever || entry.second.kind == pkt_class::ack_only) continue;
      entry.second.later_acks += static_cast<unsigned>(
          std::count_if(newly_acked.begin(), newly_acked.end(), [&](uint32_t pn) { return pn > entry.first; }));
    }
  }
  sweep(now);
}

void delivery_state::sweep(uint64_t now) {
  size_t lost_count = 0;
  for (auto it = flights.begin(); it != flights.end();) {
    auto &f = it->second;
    if (f.local_pending || f.kind == pkt_class::ack_only) {
      ++it;  // A queued datagram can still fail locally; only a physical ACK proves it was sent.
      continue;
    } else if (f.lost_at != kNever) {
      if (now >= f.correction_due) {
        ++totals.correction_expired;
        it = flights.erase(it);
        continue;
      }
      ++lost_count;
    } else if (f.later_acks >= 3 ||
               (f.later_acks != 0 &&
                static_cast<double>(now - f.sent) >= std::max(1.0, 1.125 * std::max(path->latest_rtt, path->srtt)))) {
      f.lost_at = now;
      f.correction_due = now + std::clamp<uint64_t>(3 * pto(), 1000, 30000);
      ++lost_count;
      change(f, &io_stream_udp_loss_sample::pending, false);
      change(f, &io_stream_udp_loss_sample::declared_lost);
      if (f.generation == path->generation) path->inflight -= f.size;
      if (f.generation == path->generation && f.kind != pkt_class::mtu_probe && f.sent >= path->recovery_until) {
        path->ssthresh = path->cwnd = std::max<uint64_t>(2 * mtu(), path->cwnd / 2);
        path->recovery_until = now + std::max<uint64_t>(1, static_cast<uint64_t>(path->srtt));
      }
      if (reliable() || f.kind == pkt_class::control) mark_ranges(f.ranges, false);
      if (f.size > kBaseline && f.kind != pkt_class::mtu_probe && f.generation == path->generation) {
        seen_larger_loss = true;
        baseline_due = now;
      }
    }
    ++it;
  }
  for (auto it = flights.begin(); lost_count > kReplayWindow && it != flights.end();) {
    if (it->second.lost_at == kNever) {
      ++it;
      continue;
    }
    ++totals.correction_expired;
    --lost_count;
    it = flights.erase(it);
  }
  if (now >= fec_expiry) {
    sources.clear();
    parity_wait.clear();
    fec_expiry = kNever;
  }
  if (std::none_of(flights.begin(), flights.end(),
                   [](const auto &i) { return i.second.kind != pkt_class::ack_only && i.second.lost_at == kNever; }))
    pto_due = kNever;
}

bool delivery_state::admit_symbol(const protocol::audp_symbol &symbol, const io_stream_udp_options &opts,
                                  uint64_t now) {
  if (symbol.fragments_size() == 0 || symbol.fragments_size() > static_cast<int>(kMaxRecords)) return false;
  std::map<uint32_t, uint32_t> added;
  uint64_t total_reserved = rx_bytes;
  // Validate the entire batch before reserving a single MID. Aligned fragments overlap only
  // on whole units (except the common tail), so bytes in an already-seen unit are immutable.
  for (int n = 0; n < symbol.fragments_size(); ++n) {
    const auto &f = symbol.fragments(n);
    if (f.mid() == 0 || f.payload().empty() || f.offset() >= f.total() || f.payload().size() > f.total() - f.offset() ||
        f.offset() % kUnit != 0 || (f.payload().size() != f.total() - f.offset() && f.payload().size() % kUnit != 0))
      return false;
    if (f.mid() > kMaxMid) {
      // The only v1 session control is a small confirm. Its complete valid frame fits one datagram.
      if (outgoing || f.mid() != kConfirm || symbol.fragments_size() != 1 || f.total() > 65536) return false;
    } else {
      if (f.total() > opts.max_block) return false;
      if (f.mid() <= retired) continue;
      if (static_cast<uint64_t>(f.mid()) > static_cast<uint64_t>(retired) + opts.rx_mids) return false;
    }
    auto i = rx.find(f.mid());
    if (i != rx.end()) {
      const auto &block = i->second;
      if (block.total != f.total()) return false;
      if (!block.delivered) {
        for (size_t j = 0; j < f.payload().size(); j += kUnit) {
          if (block.seen[(f.offset() + j) / kUnit] &&
              !same_bytes(block.data, f.offset() + j, f.payload(), j, std::min<size_t>(kUnit, f.payload().size() - j)))
            return false;
        }
      }
    } else {
      auto inserted = added.emplace(f.mid(), f.total());
      if (inserted.first->second != f.total()) return false;
      if (inserted.second && f.mid() <= kMaxMid) total_reserved += f.total();
      if (total_reserved > opts.rx_bytes) return false;
    }
    for (int j = 0; j < n; ++j) {
      const auto &p = symbol.fragments(j);
      if (p.mid() != f.mid()) continue;
      size_t begin = std::max(p.offset(), f.offset()),
             end = std::min(p.offset() + p.payload().size(), f.offset() + f.payload().size());
      if (begin < end && !same_bytes(p.payload(), begin - p.offset(), f.payload(), begin - f.offset(), end - begin))
        return false;
    }
    if (f.mid() == kConfirm) {
      if (confirmed)
        return f.total() == accepted_confirm.size() &&
               same_bytes(accepted_confirm, f.offset(), f.payload(), 0, f.payload().size());
      std::string candidate = i == rx.end() ? std::string(f.total(), '\0') : i->second.data;
      size_t filled = i == rx.end() ? 0 : i->second.filled;
      for (size_t j = 0; j < f.payload().size(); j += kUnit)
        if (i == rx.end() || !i->second.seen[(f.offset() + j) / kUnit]) ++filled;
      if (filled == units(f.total())) {
        candidate.replace(f.offset(), f.payload().size(), f.payload());
        if (!valid_confirm(candidate, sequence)) return false;
      }
    }
  }
  for (const auto &f : symbol.fragments()) {
    if (f.mid() <= retired || (f.mid() == kConfirm && confirmed)) continue;
    auto &block = rx[f.mid()];
    if (block.total == 0) {
      block.total = f.total();
      block.data.resize(f.total());
      block.seen.resize(units(f.total()));
      if (f.mid() <= kMaxMid) {
        rx_bytes += f.total();
        ++unreported_mids;
      }
      if (!reliable() && f.mid() <= kMaxMid) block.deadline = now + kUnreliableTtl;
    }
    if (block.delivered) continue;
    for (size_t j = 0; j < f.payload().size(); j += kUnit) {
      size_t unit = (f.offset() + j) / kUnit;
      if (!block.seen[unit]) {
        block.seen[unit] = true;
        ++block.filled;
        if (f.mid() <= kMaxMid) unreported_bytes += std::min<size_t>(kUnit, f.payload().size() - j);
      }
    }
    std::memcpy(&block.data[f.offset()], f.payload().data(), f.payload().size());
    if (f.mid() == kConfirm && block.filled == block.seen.size()) {
      confirmed = true;
      accepted_confirm = std::move(block.data);
      probes = true;
      rx.erase(kConfirm);
    }
  }
  return true;
}

void delivery_state::deliver(const io_stream_udp_connection_ptr &conn, uint64_t now) {
  auto socket = conn->socket.lock();
  if (!socket || conn->info.state == io_stream_udp_state::closed) return;
  if (!ready && confirmed && own_baseline && answered_baseline) {
    ready = true;
    conn->info.state = io_stream_udp_state::ready;
    mtu_due = now + 1;
    if (socket->events.on_ready) socket->events.on_ready(conn, peer);
  }
  if (!ready || conn->info.state == io_stream_udp_state::closed) return;
  const bool credit_full = rx_bytes >= socket->options.rx_bytes || rx.size() >= socket->options.rx_mids;
  const uint32_t old_retired = retired;
  // Transfer complete blocks before entering user callbacks; reentrant close may erase all state.
  std::vector<std::string> complete;
  for (auto i = rx.begin(); i != rx.end() && i->first <= kMaxMid;) {
    auto &b = i->second;
    const bool is_next = i->first == retired + 1;
    if (!reliable() && !is_next && i == rx.begin() && b.deadline <= now) {
      retired = i->first - 1;
      continue;
    }
    if (!b.delivered && b.filled == b.seen.size() && (unordered() || is_next)) {
      complete.emplace_back(std::move(b.data));
      b.delivered = true;
      ++totals.delivered;
    } else if (!b.delivered && !reliable() && b.deadline <= now && b.filled != b.seen.size()) {
      b.delivered = true;
      b.data.clear();
      ++totals.expired;
    }
    if (b.delivered && is_next) {
      retired = i->first;
      rx_bytes -= b.total;
      i = rx.erase(i);
    } else
      ++i;
  }
  if (credit_full && old_retired != retired && !ack_pending.empty()) ack_due = now;
  for (const auto &message : complete) {
    if (conn->info.state == io_stream_udp_state::closed) break;
    if (socket->events.on_receive) socket->events.on_receive(conn, view(message));
  }
}

bool delivery_state::try_fec(const protocol::audp_fec &fec, const io_stream_udp_options &opts, uint64_t now,
                             bool &resolved) {
  resolved = false;
  if (fec.count() == 0 || fec.count() > 256 || fec.first_sid() == 0 ||
      static_cast<uint64_t>(fec.first_sid()) + fec.count() - 1 > UINT32_MAX || fec.parity().empty() ||
      fec.parity().size() > opts.max_udp)
    return false;
  uint32_t missing = 0, missing_count = 0;
  for (uint32_t i = 0; i < fec.count(); ++i) {
    auto item = sources.find(fec.first_sid() + i);
    if (item == sources.end()) {
      ++missing_count;
      missing = fec.first_sid() + i;
    } else if (item->second.size() > fec.parity().size())
      return false;
  }
  if (missing_count > 1) return true;
  resolved = true;
  std::string value = fec.parity();
  uint32_t length = fec.length_xor();
  size_t longest = 0;
  for (uint32_t i = 0; i < fec.count(); ++i) {
    uint32_t sid = fec.first_sid() + i;
    if (sid == missing) continue;
    const auto &src = sources.at(sid);
    if (src.size() > value.size()) return false;
    longest = std::max(longest, src.size());
    length ^= static_cast<uint32_t>(src.size());
    xor_with(value, src);
  }
  if (missing == 0) return length == 0 && longest == value.size() && value.find_first_not_of('\0') == std::string::npos;
  if (length == 0 || length > value.size() || std::max<size_t>(longest, length) != value.size() ||
      value.find_first_not_of('\0', length) != std::string::npos)
    return false;
  if (static_cast<uint64_t>(missing) + kReplayWindow <= highest_source) return true;
  value.resize(length);
  protocol::audp_symbol decoded;
  if (!decoded.ParseFromString(value) || decoded.fragments_size() == 0 || decoded.fragments(0).mid() > kMaxMid ||
      !admit_symbol(decoded, opts, now))
    return false;
  sources.emplace(missing, std::move(value));
  highest_source = std::max(highest_source, missing);
  recovered_pending.insert(missing);
  if (recovered_history.insert(missing).second) ++totals.recovered;
  return true;
}

protocol::audp_ack delivery_state::make_ack(uint64_t now) const {
  protocol::audp_ack ack;
  if (ack_pending.empty()) return ack;
  // An old missing ACK outside the newest bitmap gets a separate base.
  uint32_t oldest = *ack_pending.begin();
  auto high = ack_pending.upper_bound(oldest + 63);
  uint32_t base = *std::prev(high);
  ack.set_base_pn(base);
  uint64_t bits = 0;
  for (auto i = history.upper_bound(base); i != history.begin();) {
    --i;
    if (base - i->first >= 64) break;
    if (i->second.eliciting && (!i->second.confirm || confirmed)) bits |= uint64_t{1} << (base - i->first);
  }
  ack.set_received(bits);
  ack.set_data_retired(retired);
  if (!recovered_pending.empty()) ack.set_recovered_sid(*recovered_pending.begin());
  auto i = history.find(base);
  if (i != history.end())
    ack.set_ack_delay_ms(static_cast<uint32_t>(std::min<uint64_t>(UINT16_MAX, now - i->second.time)));
  return ack;
}

void delivery_state::submitted_ack(const protocol::audp_ack &ack, uint64_t now) {
  for (unsigned b = 0; b < 64 && b <= ack.base_pn(); ++b) {
    if (((ack.received() >> b) & 1) == 0) continue;
    uint32_t pn = ack.base_pn() - b;
    auto i = history.find(pn);
    if (i != history.end() && i->second.baseline) answered_baseline = true;
    ack_pending.erase(pn);
  }
  recovered_pending.erase(ack.recovered_sid());
  ack_due = ack_pending.empty() ? kNever : now;
  if (ack_pending.empty()) unreported_mids = unreported_bytes = 0;
}

void delivery_state::receive(const io_stream_udp_connection_ptr &conn, bytes wire, uint64_t now) {
  if (now >= last_rx + idle_ms || (reliable() && !tx.empty() && now >= last_progress + idle_ms)) {
    finish(conn, EN_ATBUS_ERR_NODE_TIMEOUT);
    return;
  }
  if (key_budget(now) == budget::expired) {
    finish(conn, EN_ATBUS_ERR_CRYPTO_HANDSHAKE_SEQUENCE_EXPIRED);
    return;
  }
  auto socket = conn->socket.lock();
  if (!socket || wire.size() <= kOverhead || wire.size() > socket->options.max_udp || wire[0] != 0x40 ||
      std::memcmp(wire.data() + 1, conn->info.local_cid.data(), 16) != 0)
    return;
  uint32_t pn = ::atfw::util::bit::read_be_uint32(wire.data() + 17);
  if (pn >= kMaxPn || (have_rx && static_cast<uint64_t>(pn) + kReplayWindow <= high_rx)) return;
  if (!set_nonce(rx_cipher, pn)) return;
  size_t olen = wire.size() - kOverhead + rx_cipher.get_block_size();
  std::string plain(olen, '\0');
  if (rx_cipher.decrypt_aead(wire.data() + kHeader, wire.size() - kHeader, reinterpret_cast<unsigned char *>(&plain[0]),
                             &olen, wire.data(), kHeader) != 0 ||
      olen != wire.size() - kOverhead) {
    if (++failed_tags >= 65536) finish(conn, EN_ATBUS_ERR_CRYPTO_HANDSHAKE_SEQUENCE_EXPIRED);
    return;
  }
  const auto old = history.find(pn);
  if (old != history.end()) {
    ++totals.repeated;
    if (old->second.eliciting && (!old->second.confirm || confirmed)) {
      ack_pending.insert(pn);
      ack_due = std::min(ack_due, now + kAckDelay);
    }
    return;
  }
  protocol::message_body body;
  if (!body.ParseFromArray(plain.data(), static_cast<int>(olen)) || !body.has_audp_packet_data()) return;
  const auto &p = body.audp_packet_data();
  if (!probes && !p.has_data()) return;
  const protocol::audp_ack *ack = p.has_ack_only()                     ? &p.ack_only()
                                  : p.has_data() && p.data().has_ack() ? &p.data().ack()
                                                                       : nullptr;
  if (ack != nullptr && !valid_ack(*ack)) return;
  bool baseline = false, immediate = false, confirm_fragment = false;
  if (p.has_data()) {
    if (!p.data().has_sid() || p.data().symbol().empty()) return;
    protocol::audp_symbol symbol;
    if (!symbol.ParseFromString(p.data().symbol()) || symbol.fragments_size() == 0) return;
    uint32_t sid = p.data().sid();
    auto prev = sources.find(sid);
    bool was_confirmed = confirmed;
    confirm_fragment = symbol.fragments(0).mid() == kConfirm;
    if ((!probes && !confirm_fragment) || (sid != 0 && symbol.fragments(0).mid() > kMaxMid) ||
        (prev != sources.end() && prev->second != p.data().symbol()) || !admit_symbol(symbol, socket->options, now))
      return;
    immediate = confirm_fragment;
    if (!was_confirmed && confirmed) {
      for (const auto &i : history)
        if (i.second.confirm) ack_pending.insert(i.first);
    }
    if (sid != 0) {
      highest_source = std::max(highest_source, sid);
      sources.emplace(sid, p.data().symbol());
      for (auto i = parity_wait.begin(); i != parity_wait.end();) {
        if (sid < i->first || sid - i->first >= i->second.count()) {
          ++i;
          continue;
        }
        bool resolved = false;
        if (!try_fec(i->second, socket->options, now, resolved) || resolved)
          i = parity_wait.erase(i);
        else
          ++i;
      }
    }
    ++totals.received_data;
  } else if (p.has_fec()) {
    bool resolved = false;
    if (!try_fec(p.fec(), socket->options, now, resolved)) return;
    if (!resolved) {
      auto ins = parity_wait.emplace(p.fec().first_sid(), p.fec());
      if (!ins.second && ins.first->second.SerializeAsString() != p.fec().SerializeAsString()) return;
    }
    ++totals.received_fec;
  } else if (p.has_probe()) {
    if (!probes || p.probe().udp_size() != wire.size() ||
        p.probe().padding().find_first_not_of('\0') != std::string::npos)
      return;
    baseline = wire.size() == kBaseline;
    immediate = true;
    ++totals.received_probe;
  } else if (!p.has_ack_only())
    return;
  bool eliciting = !p.has_ack_only();
  if (eliciting && have_rx && pn < high_rx) ++totals.reordered;
  immediate = immediate || (have_rx && pn != high_rx + 1);
  have_rx = true;
  high_rx = std::max(high_rx, pn);
  history.emplace(pn, seen_packet{now, eliciting, baseline, confirm_fragment});
  while (!history.empty() && static_cast<uint64_t>(history.begin()->first) + kReplayWindow <= high_rx) {
    ack_pending.erase(history.begin()->first);
    history.erase(history.begin());
  }
  if (eliciting && (!confirm_fragment || confirmed)) {
    ack_pending.insert(pn);
    immediate =
        immediate || 2 * unreported_bytes >= socket->options.rx_bytes || 2 * unreported_mids >= socket->options.rx_mids;
    ack_due = std::min(ack_due, immediate || ack_pending.size() >= 2 ? now : now + kAckDelay);
  }
  last_rx = now;
  if (ack != nullptr) accept_ack(*ack, now);
  while (sources.size() > kFecCache) sources.erase(sources.begin());
  while (parity_wait.size() > kFecCache) parity_wait.erase(parity_wait.begin());
  while (recovered_pending.size() > kFecCache) recovered_pending.erase(recovered_pending.begin());
  while (!recovered_history.empty() &&
         static_cast<uint64_t>(*recovered_history.begin()) + kReplayWindow <= highest_source)
    recovered_history.erase(recovered_history.begin());
  if (fec_expiry == kNever && (!sources.empty() || !parity_wait.empty()))
    fec_expiry = now + std::max<uint64_t>(1000, 3 * pto());
  deliver(conn, now);
}

bool delivery_state::data_work() const {
  for (const auto &entry : tx) {
    const uint32_t id = entry.first;
    const auto &b = entry.second;
    if (id != kConfirm && !ready) continue;
    if (b.cursor >= b.state.size()) continue;
    if (id == kConfirm || !reliable() || b.started ||
        (credit.size() < peer.audp().rx_mids() && credit_bytes + b.data.size() <= peer.audp().rx_bytes()))
      return true;
  }
  return false;
}

bool delivery_state::make_data(protocol::message_body &body, flight &f, uint64_t now, bool coalesce) {
  protocol::audp_symbol symbol;
  auto *data = body.mutable_audp_packet_data()->mutable_data();
  const size_t wire_limit = mtu();
  size_t extra_credit = 0, extra_mids = 0;
  const bool control = tx.find(kConfirm) != tx.end();
  bool retry = false;
  auto it = control ? tx.find(kConfirm) : tx.begin();
  if (!control && !ready) return false;
  for (; it != tx.end() && symbol.fragments_size() < static_cast<int>(kMaxRecords); ++it) {
    auto &b = it->second;
    if (it->first != kConfirm && !b.started && reliable()) {
      if (credit.size() + extra_mids >= peer.audp().rx_mids() ||
          credit_bytes + extra_credit + b.data.size() > peer.audp().rx_bytes())
        break;
    }
    size_t unit = b.cursor;
    while (unit < b.state.size() && (b.state[unit] == unit_state::acked || b.state[unit] == unit_state::inflight))
      ++unit;
    b.cursor = unit;
    if (unit == b.state.size()) continue;
    const bool repeat = b.state[unit] == unit_state::retry;
    if (!f.ranges.empty() && (repeat || retry)) break;
    retry = repeat;
    size_t last = unit;
    while (last < b.state.size() && b.state[last] == b.state[unit] && (last - unit) * kUnit < wire_limit) ++last;
    const size_t off = unit * kUnit, avail = std::min(last * kUnit, b.data.size()) - off;
    const size_t possible = std::min(avail, wire_limit);
    auto *r = symbol.add_fragments();
    r->set_mid(it->first);
    r->set_offset(static_cast<uint32_t>(off));
    r->set_total(static_cast<uint32_t>(b.data.size()));
    const bool protect = !control && !retry && fec_count != 0 && drain_until == kNever && next_sid <= UINT32_MAX &&
                         (group.count() != 0 || next_sid + fec_count - 1 <= UINT32_MAX);
    f.sid = protect ? static_cast<uint32_t>(next_sid) : 0;
    data->set_sid(f.sid);
    // Measure the generated nested protobufs; varint transitions and the longest parity
    // member both affect the number of aligned bytes that fit in this datagram.
    auto fits = [&](size_t len) {
      r->mutable_payload()->resize(len);
      size_t symbol_size = symbol.ByteSizeLong();
      data->mutable_symbol()->resize(symbol_size);
      if (kOverhead + body.ByteSizeLong() > wire_limit) return false;
      if (protect) {
        protocol::message_body repair;
        auto *fec = repair.mutable_audp_packet_data()->mutable_fec();
        fec->set_first_sid(group.count() != 0 ? group.first_sid() : f.sid);
        fec->set_count(fec_count);
        // Source lengths up to the 8972-byte wire ceiling XOR to at most 14 bits.
        fec->set_length_xor(0x3fff);
        fec->mutable_parity()->resize(std::max(symbol_size, group.parity().size()));
        return kOverhead + repair.ByteSizeLong() <= wire_limit;
      }
      return true;
    };
    size_t length = possible;
    if (!fits(length) || (length != b.data.size() - off && length % kUnit != 0)) {
      if (!f.ranges.empty() && avail == b.data.size() && avail < wire_limit - kOverhead) {
        symbol.mutable_fragments()->RemoveLast();
        break;
      }
      size_t lo = 0, hi = possible / kUnit;
      while (lo < hi) {
        size_t mid = (lo + hi + 1) / 2;
        if (fits(mid * kUnit))
          lo = mid;
        else
          hi = mid - 1;
      }
      length = lo * kUnit;
    }
    if (length == 0) {
      symbol.mutable_fragments()->RemoveLast();
      break;
    }
    r->set_payload(b.data.data() + off, length);
    f.ranges.push_back({it->first, static_cast<uint32_t>(off), static_cast<uint32_t>(length)});
    if (!b.started) {
      ++extra_mids;
      extra_credit += b.data.size();
    }
    if (!coalesce || control || retry || length < avail) break;
  }
  if (f.ranges.empty()) return false;
  if (!symbol.SerializeToString(data->mutable_symbol())) return false;
  f.kind = control ? pkt_class::control : retry ? pkt_class::retransmission : pkt_class::data;
  if (!ack_pending.empty()) {
    *data->mutable_ack() = make_ack(now);
    if (kOverhead + body.ByteSizeLong() > wire_limit)
      data->clear_ack();
    else
      f.piggyback = data->ack();
  }
  return true;
}

bool make_probe(protocol::message_body &body, uint32_t size) {
  if (size < kBaseline || size > 8972) return false;
  auto *probe = body.mutable_audp_packet_data()->mutable_probe();
  probe->set_udp_size(size);
  size_t padding = size - kOverhead - body.ByteSizeLong();
  for (int attempt = 0; attempt < 4; ++attempt) {
    probe->mutable_padding()->resize(padding, '\0');
    size_t actual = kOverhead + body.ByteSizeLong();
    if (actual == size) return true;
    if (actual > size && actual - size > padding) return false;
    padding = padding + size - actual;
  }
  return false;
}
namespace {
static uint32_t next_probe_size(uint32_t mtu, uint32_t upper, bool v6) {
  const uint32_t candidates[] = {1232, 1400, v6 ? 1432U : 1464U, v6 ? 1444U : 1472U, v6 ? 1452U : 1472U, 2048,
                                 4096, 8192};
  for (uint32_t n : candidates)
    if (n > mtu && n <= upper) return n;
  return upper > mtu ? upper : 0;
}
}  // namespace

ATBUS_ERROR_TYPE delivery_state::send(const io_stream_udp_connection_ptr &conn, protocol::message_body &body, flight &f,
                                      uint64_t now) {
  auto socket = conn->socket.lock();
  if (!socket || conn->info.state == io_stream_udp_state::closed) return EN_ATBUS_ERR_CLOSING;
  const size_t plain_size = body.ByteSizeLong();
  const size_t size = plain_size + kOverhead;
  const bool ack_only = f.kind == pkt_class::ack_only;
  if (!ack_only && !probe_override &&
      (path->inflight + size > path->cwnd || path->pace_ms > static_cast<double>(now) + 1))
    return EN_ATBUS_ERR_BUFF_LIMIT;
  if (next_pn >= kMaxPn || gcm_blocks + (plain_size + 15) / 16 + 3 >= kMaxGcmBlocks)
    return EN_ATBUS_ERR_CRYPTO_HANDSHAKE_SEQUENCE_EXPIRED;
  std::string plaintext;
  if (!body.SerializeToString(&plaintext)) return EN_ATBUS_ERR_PACK;
  uint32_t pn = static_cast<uint32_t>(next_pn++);
  gcm_blocks += (plain_size + 15) / 16 + 3;
  std::vector<unsigned char> wire(size + tx_cipher.get_block_size());
  wire[0] = 0x40;
  std::memcpy(wire.data() + 1, conn->info.peer_cid.data(), 16);
  ::atfw::util::bit::write_be_uint32(wire.data() + 17, pn);
  size_t encrypted = wire.size() - kHeader;
  if (!set_nonce(tx_cipher, pn) ||
      tx_cipher.encrypt_aead(view(plaintext).data(), plain_size, wire.data() + kHeader, &encrypted, wire.data(),
                             kHeader) != 0 ||
      encrypted != plain_size + kTag)
    return EN_ATBUS_ERR_CRYPTO_ENCRYPT;
  wire.resize(size);
  // Reserve the PN before submission, even if a packet callback or the local socket rejects it.
  f.size = size;
  f.generation = path->generation;
  auto result = send_datagram(socket, conn->peer, wire, 65535, conn, pn, false, &f.local_pending);
  if (conn->info.state == io_stream_udp_state::closed) return EN_ATBUS_ERR_CLOSING;
  if (result != EN_ATBUS_ERR_SUCCESS) {
    submitted[pn] = false;
    while (submitted.size() > kReplayWindow) submitted.erase(submitted.begin());
    ++totals.local_send_errors;
    retry_at = now + std::min<uint64_t>(100, pto());
    return result;
  }
  if (socket->observer && f.kind == pkt_class::data) {
    const uint64_t submitted_ns = uv_hrtime();
    for (const auto &r : f.ranges)
      if (r.offset == 0) socket->observer->first_submit(view(tx.at(r.mid).data), submitted_ns);
  }
  record_sent(pn, f, now);
  return EN_ATBUS_ERR_SUCCESS;
}

void delivery_state::record_sent(uint32_t pn, flight &f, uint64_t now) {
  const bool ack_only = f.kind == pkt_class::ack_only;
  submitted[pn] = !ack_only;
  while (submitted.size() > kReplayWindow) submitted.erase(submitted.begin());
  const size_t size = f.size;
  f.sent = now;
  f.generation = path->generation;
  change(f, &io_stream_udp_loss_sample::sent);
  if (!ack_only) {
    path->inflight += size;
    path->pace_ms = std::max(path->pace_ms, static_cast<double>(now) - 1) +
                    static_cast<double>(size) * path->srtt / static_cast<double>(path->cwnd);
    change(f, &io_stream_udp_loss_sample::pending);
    if (pto_due == kNever) pto_due = now + pto();
    probe_override = false;
  }
  if (!ack_only || f.local_pending) flights.emplace(pn, f);
  if (f.piggyback.received() != 0) submitted_ack(f.piggyback, now);
}

bool delivery_state::send_one(const io_stream_udp_connection_ptr &conn, uint64_t now) {
  auto socket = conn->socket.lock();
  if (!socket || now < retry_at || flights.size() >= 3 * kReplayWindow) return false;
  protocol::message_body body;
  flight f;
  bool can_data =
      probe_override || (path->inflight + mtu() <= path->cwnd && path->pace_ms <= static_cast<double>(now) + 1);
  bool control_pending = tx.find(kConfirm) != tx.end() && data_work();
  if (can_data && probes &&
      (!own_baseline || solicit || seen_larger_loss || (!data_work() && !tx.empty() && credit.size() != 0)) &&
      baseline_due <= now && !control_pending) {
    if (!make_probe(body, kBaseline)) return false;
    f.kind = pkt_class::probe;
  } else if (can_data && copies_left != 0 && drain_until == kNever) {
    auto *data = body.mutable_audp_packet_data()->mutable_data();
    data->set_sid(copy.sid);
    data->set_symbol(copy.bytes);
    f.sid = copy.sid;
    f.ranges = copy.ranges;
    f.kind = pkt_class::duplicate;
    if (kOverhead + body.ByteSizeLong() > mtu()) {
      copies_left = 0;
      return true;
    }
  } else if (can_data && parity.count() != 0 && drain_until == kNever) {
    *body.mutable_audp_packet_data()->mutable_fec() = parity;
    f.kind = pkt_class::fec;
    if (kOverhead + body.ByteSizeLong() > mtu()) {
      parity.Clear();
      return true;
    }
  } else if (can_data && data_work() && make_data(body, f, now, socket->options.send_coalesce)) {
    // A piggyback that fits is committed with its DATA below.
  } else if (!ack_pending.empty() && ack_due <= now) {
    body.Clear();
    f = {};
    f.kind = pkt_class::ack_only;
    f.piggyback = make_ack(now);
    *body.mutable_audp_packet_data()->mutable_ack_only() = f.piggyback;
  } else if (can_data && ready && probes && now >= mtu_due && now >= path->probe_after && drain_until == kNever) {
    uint32_t upper = std::min({mtu_ceiling, path->probe_ceiling, peer.audp().max_udp()});
    if (probe_size != 0 && candidate_failures >= 3) {
      upper = mtu_ceiling = std::min(upper, probe_size - 1);
      probe_size = 0;
      candidate_failures = 0;
      if (upper > mtu() + kUnit) probe_size = mtu() + (upper - mtu()) / 2;
    }
    if (probe_size == 0) probe_size = next_probe_size(mtu(), upper, conn->peer.ss_family == AF_INET6);
    if (probe_size <= mtu() || !make_probe(body, probe_size)) {
      probe_size = 0;
      mtu_due = now + 600000;
      mtu_ceiling = socket->options.max_udp;
      return false;
    }
    f.kind = pkt_class::mtu_probe;
  } else
    return false;
  auto result = send(conn, body, f, now);
  if (result != EN_ATBUS_ERR_SUCCESS) {
    if (result == EN_ATBUS_ERR_CRYPTO_ENCRYPT || result == EN_ATBUS_ERR_CRYPTO_HANDSHAKE_SEQUENCE_EXPIRED)
      finish(conn, result);
    if (result == EN_ATBUS_ERR_INVALID_SIZE) too_large(f, now);
    return false;
  }
  if (f.kind == pkt_class::probe) {
    baseline_due = now + pto() * (uint64_t{1} << std::min(4U, pto_count));
    solicit = false;
  }
  if (f.kind == pkt_class::mtu_probe) {
    ++candidate_failures;
    mtu_due = path->probe_after = now + std::max(kMtuInterval, pto()) * (uint64_t{1} << (candidate_failures - 1));
  }
  if (f.kind == pkt_class::duplicate) --copies_left;
  if (f.kind == pkt_class::fec) parity.Clear();
  if (f.kind == pkt_class::data || f.kind == pkt_class::control || f.kind == pkt_class::retransmission) {
    uint64_t expires = kNever;
    for (const auto &r : f.ranges) {
      auto b = tx.find(r.mid);
      if (b == tx.end()) continue;
      auto &m = b->second;
      if (!reliable()) expires = std::min(expires, m.queued + kUnreliableTtl);
      if (!m.started && r.mid != kConfirm) {
        highest_started = std::max(highest_started, r.mid);
        if (reliable()) {
          credit.emplace(r.mid, static_cast<uint32_t>(m.data.size()));
          credit_bytes += m.data.size();
        }
      }
      m.started = true;
      for (size_t u = r.offset / kUnit; u < units(static_cast<size_t>(r.offset) + r.size); ++u)
        m.state[u] = unit_state::inflight;
      while (m.cursor < m.state.size() &&
             (m.state[m.cursor] == unit_state::inflight || m.state[m.cursor] == unit_state::acked))
        ++m.cursor;
      if (!reliable() && r.mid != kConfirm && m.cursor == m.state.size()) {
        queued_bytes -= m.data.size();
        tx.erase(b);
      }
    }
    if (f.kind == pkt_class::data && drain_until == kNever) {
      const auto &data = body.audp_packet_data().data();
      if (duplicates != 0) {
        copy = {f.sid, data.symbol(), f.ranges, expires};
        copies_left = duplicates;
      }
      if (f.sid != 0) {
        ++next_sid;
        sid_ranges[f.sid] = f.ranges;
        while (sid_ranges.size() > kReplayWindow) sid_ranges.erase(sid_ranges.begin());
        if (group.count() == 0) group.set_first_sid(f.sid);
        group.set_count(group.count() + 1);
        group.set_length_xor(group.length_xor() ^ static_cast<uint32_t>(data.symbol().size()));
        xor_with(*group.mutable_parity(), data.symbol());
        if (group.count() == fec_count) parity.Swap(&group);
      }
    }
  }
  return true;
}

void delivery_state::local_error(uint32_t pn, ATBUS_ERROR_TYPE error, uint64_t now) {
  auto i = flights.find(pn);
  // A physical ACK can race the local callback; the peer has already proved reception.
  if (i == flights.end()) return;
  auto f = std::move(i->second);
  flights.erase(i);
  ++totals.local_send_errors;
  submitted[pn] = false;
  change(f, &io_stream_udp_loss_sample::sent, false);
  if (f.kind != pkt_class::ack_only) {
    if (f.lost_at == kNever) {
      change(f, &io_stream_udp_loss_sample::pending, false);
      if (f.generation == path->generation) path->inflight -= f.size;
    } else
      change(f, &io_stream_udp_loss_sample::declared_lost, false);
    if (reliable() || f.kind == pkt_class::control) mark_ranges(f.ranges, false);
  }
  if (f.kind == pkt_class::probe) baseline_due = now;
  // A locally abandoned source breaks the contiguous SID interval advertised by an unsent parity.
  auto includes = [&](const protocol::audp_fec &fec) {
    return f.sid >= fec.first_sid() && f.sid - fec.first_sid() < fec.count();
  };
  if (f.kind == pkt_class::data && f.sid != 0) {
    if (includes(group)) group.Clear();
    if (includes(parity)) parity.Clear();
  }
  if (f.piggyback.received() != 0) {
    for (unsigned bit = 0; bit <= f.piggyback.base_pn() && bit < 64; ++bit) {
      if (((f.piggyback.received() >> bit) & 1) != 0 && history.count(f.piggyback.base_pn() - bit) != 0)
        ack_pending.insert(f.piggyback.base_pn() - bit);
    }
    if (f.piggyback.recovered_sid() != 0) recovered_pending.insert(f.piggyback.recovered_sid());
    ack_due = now;
  }
  if (error == EN_ATBUS_ERR_INVALID_SIZE) too_large(f, now);
}

void delivery_state::too_large(const flight &f, uint64_t now) {
  if (f.size <= kBaseline || f.generation != path->generation) return;
  mtu_ceiling = std::min<uint32_t>(mtu_ceiling, static_cast<uint32_t>(f.size - 1));
  if (f.size <= mtu()) reset_path(now);
  if (f.kind == pkt_class::mtu_probe) {
    probe_size = candidate_failures = 0;
    mtu_due = now + kMtuInterval;
  }
}

void delivery_state::reset_path(uint64_t now) {
  if (path->mtu <= kBaseline) return;
  if (path->generation == UINT64_MAX) {
    path->exhausted = true;
    return;
  }
  delivery_path fresh;
  fresh.id = path->id;
  fresh.generation = path->generation + 1;
  fresh.generation_started = now;
  fresh.probe_ceiling = path->probe_ceiling;
  fresh.probe_after = now + kMtuInterval;
  *path = fresh;
  sync_path(now);
}

void delivery_state::sync_path(uint64_t now) {
  if (path_generation == path->generation) return;
  path_generation = path->generation;
  // Keep the old PN ledger for feedback, but reslice outstanding bytes to the new verified size.
  for (const auto &item : flights) {
    const auto &f = item.second;
    if (f.generation != path_generation && (reliable() || f.kind == pkt_class::control)) mark_ranges(f.ranges, false);
  }
  seen_larger_loss = false;
  probe_size = candidate_failures = copies_left = pto_count = 0;
  parity.Clear();
  group.Clear();
  mtu_due = now + kMtuInterval;
}

uint64_t delivery_state::deadline(uint64_t now) const {
  if (closed) return kNever;
  if (path->exhausted || path_generation != path->generation) return now;
  uint64_t due = std::min({started + kKeyLife, last_rx + idle_ms, drain_until, fec_expiry});
  if (!tx.empty() && reliable()) due = std::min(due, last_progress + idle_ms);
  if (!ack_pending.empty()) due = std::min(due, std::max(retry_at, ack_due));
  if (!reliable()) {
    for (auto i = rx.begin(); i != rx.end(); ++i) {
      bool unfinished = !i->second.delivered && i->second.filled < i->second.seen.size();
      if (ready && (unfinished || i == rx.begin())) due = std::min(due, i->second.deadline);
    }
    for (const auto &i : tx)
      if (i.first != kConfirm) due = std::min(due, i.second.queued + kUnreliableTtl);
  }
  bool active = false;
  for (const auto &i : flights) {
    const auto &f = i.second;
    if (f.kind == pkt_class::ack_only || f.local_pending) continue;
    if (f.lost_at != kNever) {
      due = std::min(due, f.correction_due);
      continue;
    }
    active = true;
    if (!f.local_pending && f.later_acks >= 3) due = std::min(due, now);
    if (!f.local_pending && f.later_acks != 0)
      due = std::min(due, f.sent + static_cast<uint64_t>(std::ceil(1.125 * std::max(path->srtt, path->latest_rtt))));
  }
  if (active) due = std::min(due, pto_due);
  if (copies_left != 0) due = std::min(due, copy.expires);
  uint64_t work = data_work() || copies_left != 0 || parity.count() != 0 ? now : kNever;
  if (probes && (!own_baseline || solicit || seen_larger_loss || (!data_work() && !tx.empty() && !credit.empty())))
    work = std::min(work, baseline_due);
  if (ready && drain_until == kNever) work = std::min(work, std::max(mtu_due, path->probe_after));
  if (work != kNever && !probe_override) {
    work = std::max(work, static_cast<uint64_t>(std::ceil(path->pace_ms)));
    if (path->inflight + mtu() > path->cwnd)
      work = std::max(work, now + std::max<uint64_t>(2, static_cast<uint64_t>(path->srtt / 4)));
  }
  return std::min(due, std::max(work, retry_at));
}

namespace {
static void reschedule(const io_stream_udp_connection_ptr &conn, uint64_t now) {
  if (conn->info.state != io_stream_udp_state::closed && conn->delivery)
    schedule_delivery(conn, conn->delivery->deadline(now));
}
static outgoing_block make_block(bytes data, uint64_t now) {
  outgoing_block b;
  b.data.assign(reinterpret_cast<const char *>(data.data()), data.size());
  b.state.resize(units(data.size()), unit_state::fresh);
  b.queued = now;
  return b;
}
}  // namespace

ATBUS_ERROR_TYPE install_delivery(const io_stream_udp_connection_ptr &conn, bytes c2s, bytes s2c, uint64_t sequence,
                                  const protocol::register_data &peer, bool address_validated) {
  if (!conn || conn->info.state == io_stream_udp_state::closed || conn->delivery || !conn->path || sequence == 0 ||
      !peer.has_audp() || peer.audp().flags() > 3 || peer.audp().max_udp() < kBaseline ||
      peer.audp().max_udp() > 8972 || peer.audp().rx_mids() == 0 || peer.audp().rx_mids() > UINT16_MAX ||
      peer.audp().max_block() == 0 || peer.audp().max_block() > peer.audp().rx_bytes() || peer.audp().idle_s() == 0)
    return EN_ATBUS_ERR_PARAMS;
  auto socket = conn->socket.lock();
  if (!socket || socket->closing || !valid_redundancy(socket->options.redundancy)) return EN_ATBUS_ERR_PARAMS;
  auto s = std::make_shared<delivery_state>();
  s->outgoing = conn->info.outgoing;
  if (!init_key(s->tx_cipher, s->outgoing ? c2s : s2c, cipher::mode_t::kEncrypt) ||
      !init_key(s->rx_cipher, s->outgoing ? s2c : c2s, cipher::mode_t::kDecrypt))
    return EN_ATBUS_ERR_CRYPTO_ALGORITHM_NOT_SUPPORT;
  s->peer = peer;
  s->sequence = sequence;
  s->path = conn->path;
  s->path_generation = s->path->generation;
  s->probes = address_validated || s->outgoing;
  s->totals.local_cid = conn->info.local_cid;
  s->started = s->last_rx = s->last_progress = now_ms(socket);
  s->idle_ms = 1000ULL * std::min(socket->options.idle_s, peer.audp().idle_s());
  s->mtu_ceiling = socket->options.max_udp;
  double r = std::max(0.0, socket->options.redundancy);
  s->duplicates = static_cast<unsigned>(std::floor(r));
  const double fraction = r - s->duplicates;
  if (fraction >= 1.0 / 256.0) s->fec_count = static_cast<unsigned>(std::floor(1.0 / fraction + 0.5));
  if (s->outgoing) {
    const uint64_t message_sequence = socket->next_message_sequence();
    if (message_sequence == 0) return EN_ATBUS_ERR_PARAMS;
    std::string value = confirm_block(message_sequence, sequence);
    if (value.empty()) return EN_ATBUS_ERR_PACK;
    s->tx.emplace(kConfirm, make_block(view(value), s->started));
    s->queued_bytes = value.size();
  }
  conn->info.peer_bus_id = peer.bus_id();
  conn->info.flags = peer.audp().flags();
  conn->delivery = s;
  schedule_delivery(conn, s->started);
  return EN_ATBUS_ERR_SUCCESS;
}
void enable_probes(const io_stream_udp_connection_ptr &conn) {
  if (!conn || !conn->delivery || conn->info.state == io_stream_udp_state::closed) return;
  auto socket = conn->socket.lock();
  if (!socket) return;
  conn->delivery->probes = true;
  schedule_delivery(conn, now_ms(socket));
}
ATBUS_ERROR_TYPE enqueue(const io_stream_udp_connection_ptr &conn, bytes data) {
  if (!conn || !conn->delivery || conn->info.state != io_stream_udp_state::ready) return EN_ATBUS_ERR_NOT_INITED;
  auto socket = conn->socket.lock();
  if (!socket || socket->closing) return EN_ATBUS_ERR_CLOSING;
  auto &s = *conn->delivery;
  if (data.empty() || data.size() > s.peer.audp().max_block()) return EN_ATBUS_ERR_INVALID_SIZE;
  uint64_t now = now_ms(socket);
  if (s.key_budget(now) != delivery_state::budget::open) return EN_ATBUS_ERR_CLOSING;
  if (s.tx.size() >= UINT16_MAX || data.size() > socket->options.send_queue_bytes ||
      s.queued_bytes > socket->options.send_queue_bytes - data.size())
    return EN_ATBUS_ERR_BUFF_LIMIT;
  if (s.tx.empty()) s.last_progress = now;
  s.tx.emplace(static_cast<uint32_t>(s.next_mid++), make_block(data, now));
  s.queued_bytes += data.size();
  schedule_delivery(conn, now);
  return EN_ATBUS_ERR_SUCCESS;
}
void receive_short(const io_stream_udp_connection_ptr &conn, bytes wire) {
  if (!conn || !conn->delivery || conn->info.state == io_stream_udp_state::closed) return;
  auto socket = conn->socket.lock();
  if (!socket) return;
  auto s = conn->delivery;
  uint64_t now = now_ms(socket);
  s->receive(conn, wire, now);
  reschedule(conn, now);
}
void tick_delivery(const io_stream_udp_connection_ptr &conn, uint64_t now) {
  if (!conn || !conn->delivery || conn->info.state == io_stream_udp_state::closed) return;
  auto s = conn->delivery;
  if (now >= s->last_rx + s->idle_ms || (s->reliable() && !s->tx.empty() && now >= s->last_progress + s->idle_ms)) {
    finish(conn, EN_ATBUS_ERR_NODE_TIMEOUT);
    return;
  }
  auto key_budget = s->key_budget(now);
  if (key_budget == delivery_state::budget::expired) {
    finish(conn, EN_ATBUS_ERR_CRYPTO_HANDSHAKE_SEQUENCE_EXPIRED);
    return;
  }
  if (s->drain_until == kNever && key_budget == delivery_state::budget::draining) {
    s->drain_until = now + std::min<uint64_t>(s->idle_ms, 3 * s->pto());
    s->copies_left = 0;
    s->group.Clear();
    s->parity.Clear();
  }
  if (s->drain_until != kNever && s->tx.empty() && s->ack_pending.empty()) {
    finish(conn, EN_ATBUS_ERR_CRYPTO_HANDSHAKE_SEQUENCE_EXPIRED);
    return;
  }
  s->sweep(now);
  s->sync_path(now);
  if (s->copies_left != 0 && s->copy.expires <= now) s->copies_left = 0;
  if (!s->reliable()) {
    for (auto i = s->tx.begin(); i != s->tx.end();) {
      if (i->first != kConfirm && i->second.queued + kUnreliableTtl <= now) {
        s->queued_bytes -= i->second.data.size();
        i = s->tx.erase(i);
      } else
        ++i;
    }
  }
  if (now >= s->pto_due) {
    s->pto_due = kNever;
    for (const auto &i : s->flights) {
      if (i.second.kind == pkt_class::ack_only || i.second.local_pending || i.second.lost_at != kNever) continue;
      // PTO is a probe opportunity, not physical evidence of loss. Keep the original flight pending.
      if (s->reliable() || i.second.kind == pkt_class::control) s->mark_ranges(i.second.ranges, false);
      s->probe_override = true;
      if (i.second.ranges.empty() || !s->data_work()) {
        s->solicit = true;
        s->baseline_due = now;
      }
      s->pto_count = std::min(s->pto_count + 1, 5U);
      s->pto_due = now + (s->pto() << s->pto_count);
      break;
    }
  }
  for (unsigned budget = 0; budget < 16 && conn->info.state != io_stream_udp_state::closed; ++budget) {
    if (!s->send_one(conn, now)) break;
  }
  s->deliver(conn, now);
  reschedule(conn, now);
}
void delivery_send_complete(const io_stream_udp_connection_ptr &conn, uint32_t pn, ATBUS_ERROR_TYPE status,
                            uint64_t now) {
  if (!conn || !conn->delivery || conn->delivery->closed) return;
  auto &s = *conn->delivery;
  if (status != EN_ATBUS_ERR_SUCCESS) {
    s.local_error(pn, status, now);
  } else {
    auto packet = s.flights.find(pn);
    if (packet == s.flights.end()) return;
    if (packet->second.kind == pkt_class::ack_only)
      s.flights.erase(packet);
    else
      packet->second.local_pending = false;
  }
  reschedule(conn, now);
}
bool has_pending_delivery(const io_stream_udp_connection_ptr &conn) {
  if (!conn || !conn->delivery || conn->info.state == io_stream_udp_state::closed) return false;
  const auto &s = *conn->delivery;
  return !s.tx.empty() || !s.ack_pending.empty() || s.copies_left != 0 || s.parity.count() != 0;
}
void close_delivery(const io_stream_udp_connection_ptr &conn, uint64_t now) {
  if (conn && conn->delivery) conn->delivery->end(now);
}
}  // namespace audp

ATBUS_MACRO_API ATBUS_ERROR_TYPE io_stream_udp_get_loss_stats(const io_stream_udp_connection_ptr &conn,
                                                              io_stream_udp_loss_stats &out) {
  if (!conn) return EN_ATBUS_ERR_PARAMS;
  auto socket = conn->socket.lock();
  // A user can keep both UDP handles after destroying the parent and its loop.
  uint64_t now = conn->finalized ? conn->finalized_ms : (socket ? audp::now_ms(socket) : 0);
  out = {};
  if (conn->delivery)
    conn->delivery->sample(now, out);
  else {
    out.local_cid = conn->info.local_cid;
    out.sampled_ms = now;
    if (conn->path) {
      out.path_id = conn->path->id;
      out.generation = conn->finalized ? conn->final_path_generation : conn->path->generation;
    }
  }
  return EN_ATBUS_ERR_SUCCESS;
}
}  // namespace channel
ATBUS_MACRO_NAMESPACE_END
