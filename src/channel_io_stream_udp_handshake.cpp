// Copyright 2026 atframework

#include "detail/audp_handshake.h"

#include <algorithm/bit.h>
#include <algorithm/crypto_hmac.h>
#include <algorithm/sha.h>
#include <time/time_utility.h>

#include <algorithm>
#include <array>
#include <bitset>
#include <chrono>
#include <cstring>
#include <map>
#include <tuple>

#include "atbus_connection_context.h"
#include "atbus_message_handler.h"
#include "detail/audp_delivery.h"
#include "detail/channel_io_stream_udp_internal.h"
#include "detail/message_frame.h"

ATBUS_MACRO_NAMESPACE_BEGIN
namespace channel {
namespace audp {
namespace {
using socket_ptr = io_stream_udp_socket_ptr;
using conn_ptr = io_stream_udp_connection_ptr;
using cid = io_stream_udp_cid;
using key = std::array<unsigned char, 32>;
using bytes = gsl::span<const unsigned char>;
using clock_type = std::chrono::system_clock;
namespace crypto = ::atfw::util::crypto;
constexpr size_t kLongLimit = 1200;
constexpr size_t kControlLimit = 64 * 1024;
constexpr size_t kFragmentUnit = 32;
constexpr uint32_t kFragmentMid = 0x80000001;
constexpr size_t kFragmentPayload = 896;  // Leaves room for both routing and registration wrappers.
constexpr uint64_t kCookieBucketMs = 30000;
constexpr uint64_t kReplayLifetimeMs = 3 * kCookieBucketMs;
constexpr uint64_t kRetryMs = 250;
constexpr uint64_t kLongSealBudget = uint64_t{1} << 23;
constexpr size_t kReplayWindow = 256;
constexpr size_t kMaxHistory = 4096;
constexpr size_t kBurst = 8;
constexpr size_t kEcPointBytes = 33;  // TLS ECPoint length byte followed by X25519's 32 bytes.

static bytes octets(const std::string &str) {
  return {reinterpret_cast<const unsigned char *>(str.data()), str.size()};
}
static std::string binary(bytes src) { return {reinterpret_cast<const char *>(src.data()), src.size()}; }
static bool equal_secret(const std::string &a, const std::string &b) {
  if (a.size() != b.size()) return false;
  volatile unsigned char diff = 0;
  for (size_t i = 0; i < a.size(); ++i) diff = static_cast<unsigned char>(diff | (a[i] ^ b[i]));
  return diff == 0;
}
static uint64_t wall_seconds() {
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::seconds>(clock_type::now().time_since_epoch()).count());
}
static bool fresh(uint64_t timestamp, uint64_t tolerance) {
  const uint64_t now = wall_seconds();
  return (now >= timestamp ? now - timestamp : timestamp - now) <= tolerance;
}
static bool random_bytes(const socket_ptr &s, void *data, size_t n) {
  return s->options.crypto_context->random(data, n) == crypto::dh::error_code_t::kOk;
}
static cid to_cid(const std::string &bytes16) {
  cid result{};
  std::memcpy(result.data(), bytes16.data(), result.size());  // The long-header codec validates the size.
  return result;
}
static std::string sha256(const std::string &data) {
  return ::atfw::util::hash::sha::hash_to_binary(::atfw::util::hash::sha::EN_ALGORITHM_SHA256, data.data(),
                                                 data.size());
}
static void append_u64(std::string &out, uint64_t value) {
  unsigned char buf[sizeof(value)];
  ::atfw::util::bit::write_be_uint64(buf, value);
  out.append(reinterpret_cast<const char *>(buf), sizeof(buf));
}
static std::string address_key(const sockaddr_storage &peer, bool with_port) {
  std::string key_bytes;
  if (peer.ss_family == AF_INET) {
    const auto &a = reinterpret_cast<const sockaddr_in &>(peer);
    key_bytes.push_back(4);
    key_bytes.append(reinterpret_cast<const char *>(&a.sin_addr), sizeof(a.sin_addr));
    if (with_port) key_bytes.append(reinterpret_cast<const char *>(&a.sin_port), sizeof(a.sin_port));
  } else if (peer.ss_family == AF_INET6) {
    const auto &a = reinterpret_cast<const sockaddr_in6 &>(peer);
    key_bytes.push_back(6);
    key_bytes.append(reinterpret_cast<const char *>(&a.sin6_addr), sizeof(a.sin6_addr));
    append_u64(key_bytes, a.sin6_scope_id);
    if (with_port) key_bytes.append(reinterpret_cast<const char *>(&a.sin6_port), sizeof(a.sin6_port));
  }
  return key_bytes;
}
static std::string hmac(bytes secret, const std::string &data) {
  auto out = crypto::hmac::compute_to_binary(crypto::digest_type_t::kSha256, secret, octets(data));
  return out.size() == 32 ? binary(out) : std::string{};
}

struct flight {
  std::string raw;
  uint64_t due = 0;
  bool acked = false;
};

struct replay_window {
  std::bitset<kReplayWindow> seen;
  uint32_t highest = 0;
  bool duplicate(uint32_t pn) const {
    return pn <= highest && ((highest - pn) >= seen.size() || seen.test(highest - pn));
  }
  void commit(uint32_t pn) {
    if (pn > highest) {
      seen <<= pn - highest;
      highest = pn;
    }
    seen.set(highest - pn);
  }
};

struct cookie_epoch {
  uint64_t bucket = 0;
  std::vector<std::string> keys;
};
struct reservation {
  cid server{};
  sockaddr_storage peer{};
  uint64_t expires = 0;
  bool used = false;
  std::string request_digest;
  std::vector<unsigned char> first_reply;
};
using attempt_key = std::tuple<size_t, std::string, std::string>;  // credential, client CID, attempt nonce.
}  // namespace

struct listener_state {
  cid id{};
  cookie_epoch current, previous;
  std::map<attempt_key, reservation> attempts;
};

struct handshake_state {
  connection_context::ptr_t kex;
  uint64_t deadline = 0, retry = 0, sequence = 0, key_sequence = 0;
  uint64_t next_pn = 1;
  unsigned first_transmissions = 0;
  bool combined = false, offered_combined = false, address_validated = false, peer_accepted = false;
  bool error_response = false;
  std::string attempt, cookie, req_bytes, rsp_bytes;
  protocol::register_data local, remote;
  std::vector<unsigned char> first;
  std::vector<flight> transmit;
  std::map<uint32_t, size_t> outstanding;
  replay_window replay;
  std::string fragments;
  std::vector<bool> covered;
  size_t covered_count = 0;
  int32_t fragment_result = 0;
  uint32_t fragment_mid = 0;

  ATBUS_ERROR_TYPE calculate(const protocol::crypto_handshake_data &peer, std::vector<unsigned char> &secret) {
    if (!kex) return EN_ATBUS_ERR_NOT_INITED;
    auto result = kex->calculate_peer_secret(peer, secret);
    kex.reset();
    return result;
  }
};

namespace {
static bool setup_listener(const socket_ptr &s, uint64_t now) {
  if (!s->listener) {
    auto l = std::make_shared<listener_state>();
    if (!random_bytes(s, l->id.data(), l->id.size())) return false;
    s->listener = std::move(l);
  }
  auto &l = *s->listener;
  const auto bucket = now / kCookieBucketMs;
  if (l.current.keys.empty() || l.current.bucket != bucket) {
    key secret;
    if (!random_bytes(s, secret.data(), secret.size())) return false;
    cookie_epoch epoch;
    epoch.bucket = bucket;
    for (const auto &token : s->options.access_tokens) {
      auto derived = hmac(secret, "atbus/audp/1/cookie-key" + binary(token));
      if (derived.empty()) return false;
      epoch.keys.emplace_back(std::move(derived));
    }
    l.previous = l.current.bucket + 1 == bucket ? std::move(l.current) : cookie_epoch{};
    l.current = std::move(epoch);
  }
  for (auto it = l.attempts.begin(); it != l.attempts.end();) {
    if (it->second.expires <= now)
      it = l.attempts.erase(it);
    else
      ++it;
  }
  return true;
}
static std::string cookie_value(const listener_state &l, const cookie_epoch &epoch, size_t cred,
                                const sockaddr_storage &peer, const cid &client, const cid &server,
                                const std::string &attempt) {
  if (cred >= epoch.keys.size()) return {};
  std::string input(1, '\x01');
  input += binary(l.id);
  input += address_key(peer, true);
  input += binary(client);
  input += binary(server);
  input += attempt;
  append_u64(input, epoch.bucket);
  return hmac(octets(epoch.keys[cred]), input).substr(0, 16);
}
static bool valid_cookie(const socket_ptr &s, size_t cred, const sockaddr_storage &peer,
                         const protocol::audp_long_header &route, const std::string &cookie) {
  if (cookie.size() != 16) return false;
  const auto c = to_cid(route.source_cid()), server = to_cid(route.destination_cid());
  auto &l = *s->listener;
  const bool current = equal_secret(cookie, cookie_value(l, l.current, cred, peer, c, server, route.attempt_nonce()));
  const bool previous = equal_secret(cookie, cookie_value(l, l.previous, cred, peer, c, server, route.attempt_nonce()));
  return current || previous;
}
static bool new_server_id(const socket_ptr &s, cid &id) {
  for (unsigned i = 0; i < 8; ++i) {
    if (!random_bytes(s, id.data(), id.size())) return false;
    if (id != cid{} && s->connections.count(id) == 0 && !reserved_cid(s, id)) return true;
  }
  return false;
}
static bool can_admit(const socket_ptr &s, size_t credential, const sockaddr_storage &peer) {
  if (s->connections.size() >= s->options.max_connections) return false;
  size_t total = 0, same_source = 0, same_credential = 0;
  const auto source = address_key(peer, false);
  for (const auto &item : s->connections) {
    const auto &c = *item.second;
    if (c.info.outgoing || c.info.state != io_stream_udp_state::pending) continue;
    ++total;
    if (c.info.credential_index == credential) ++same_credential;
    if (address_key(c.peer, false) == source) ++same_source;
  }
  return total < s->options.max_pending && same_source < s->options.max_pending_per_source &&
         same_credential < s->options.max_pending_per_credential;
}
static direction tx_direction(const conn_ptr &c) {
  return c->info.outgoing ? direction::client_to_server : direction::server_to_client;
}
static protocol::register_data &reg_body(protocol::message_body &b, bool request) {
  return request ? *b.mutable_node_register_req() : *b.mutable_node_register_rsp();
}
static const protocol::register_data &reg_body(const protocol::message_body &b, bool request) {
  return request ? b.node_register_req() : b.node_register_rsp();
}
static long_packet envelope(const cid &src, const cid &dst, const std::string &attempt, uint64_t seq, uint32_t pn,
                            int32_t result = 0) {
  long_packet packet;
  packet.head.set_version(protocol::ATBUS_PROTOCOL_VERSION);
  packet.head.set_sequence(seq);
  packet.head.set_result_code(result);
  auto &r = *packet.head.mutable_audp();
  r.set_destination_cid(binary(dst));
  r.set_source_cid(binary(src));
  r.set_attempt_nonce(attempt);
  r.set_packet_number(pn);
  return packet;
}
static bool fits(long_packet &packet) {
  packet.head.set_body_size(packet.body.ByteSizeLong());
  const detail::message_frame_header prefix(packet.head);
  return prefix.size() + 9 + packet.head.body_size() + 32 <= kLongLimit;
}
static bool valid_suite(const protocol::crypto_handshake_data &hd, bool response) {
  const auto &kdfs = hd.kdf_type(), &algs = hd.algorithms();
  return hd.type() == protocol::ATBUS_CRYPTO_KEY_EXCHANGE_X25519 && hd.sequence() > 1 &&
         hd.public_key().size() == kEcPointBytes &&
         static_cast<unsigned char>(hd.public_key()[0]) == kEcPointBytes - 1 &&
         std::find(kdfs.begin(), kdfs.end(), protocol::ATBUS_CRYPTO_KDF_HKDF_SHA256) != kdfs.end() &&
         std::find(algs.begin(), algs.end(), protocol::ATBUS_CRYPTO_ALGORITHM_AES_256_GCM) != algs.end() &&
         (response ? (kdfs.size() == 1 && algs.size() == 1 && hd.iv_size() == 12 && hd.tag_size() == 16)
                   : ((hd.iv_size() == 0 || hd.iv_size() == 12) && (hd.tag_size() == 0 || hd.tag_size() == 16)));
}
static ATBUS_ERROR_TYPE prepare(const socket_ptr &s, handshake_state &h, uint32_t flags, bool response, bool error) {
  auto &reg = h.local;
  reg.Clear();
  s->options.prepare_registration(reg);
  if (s->closing) return EN_ATBUS_ERR_CLOSING;
  reg.clear_audp_handshake();
  reg.clear_access_key();
  reg.clear_crypto_handshake();
  auto &p = *reg.mutable_audp();
  p.set_flags(flags);
  p.set_max_udp(s->options.max_udp);
  p.set_max_block(s->options.max_block);
  p.set_rx_bytes(s->options.rx_bytes);
  p.set_rx_mids(s->options.rx_mids);
  p.set_idle_s(s->options.idle_s);
  if (!error) {
    h.kex = connection_context::create(protocol::ATBUS_CRYPTO_KEY_EXCHANGE_X25519, s->options.crypto_context);
    if (!h.kex) return EN_ATBUS_ERR_MALLOC;
    auto ret = h.kex->handshake_generate_self_key(response ? h.key_sequence : 0);
    if (ret != EN_ATBUS_ERR_SUCCESS) return ret;
    const protocol::ATBUS_CRYPTO_ALGORITHM_TYPE allowed[] = {protocol::ATBUS_CRYPTO_ALGORITHM_AES_256_GCM};
    auto &hd = *reg.mutable_crypto_handshake();
    ret = h.kex->handshake_write_self_public_key(hd, allowed);
    if (ret != EN_ATBUS_ERR_SUCCESS) return ret;
    if (response) {
      hd.set_iv_size(12);
      hd.set_tag_size(16);
    }
    if (!valid_suite(hd, response)) return EN_ATBUS_ERR_CRYPTO_ALGORITHM_NOT_MATCH;
    h.key_sequence = hd.sequence();
  }
  std::array<uint64_t, 2> nonce{};
  if (!random_bytes(s, nonce.data(), sizeof(nonce))) return EN_ATBUS_ERR_CRYPTO_HANDSHAKE_MAKE_SECRET;
  ::atfw::util::time::time_utility::update();
  message_handler::generate_access_data(*reg.mutable_access_key(), reg.bus_id(), nonce[0], nonce[1],
                                        s->options.access_tokens, reg.crypto_handshake());
  for (const auto &signature : reg.access_key().signature()) {
    if (signature.size() != 32) return EN_ATBUS_ERR_CRYPTO_ENCRYPT;
  }
  return EN_ATBUS_ERR_SUCCESS;
}
static bool verify_registration(const socket_ptr &s, size_t cred, bool incoming, const protocol::register_data &reg) {
  const auto &ad = reg.access_key();
  if (!reg.has_audp() || cred >= s->options.access_tokens.size() ||
      ad.algorithm() != protocol::ATBUS_ACCESS_DATA_ALGORITHM_HMAC_SHA256 || ad.timestamp() <= 0 ||
      !fresh(static_cast<uint64_t>(ad.timestamp()), 300))
    return false;
  const auto plaintext = message_handler::make_access_data_plaintext(reg.bus_id(), ad, reg.crypto_handshake());
  const auto sig = message_handler::calculate_access_data_signature(ad, s->options.access_tokens[cred], plaintext);
  if (sig.size() != 32) return false;
  for (const auto &candidate : ad.signature()) {
    if (equal_secret(sig, candidate)) return s->options.authorize(cred, incoming, reg) && !s->closing;
  }
  return false;
}

}  // namespace

ATBUS_MACRO_API ATBUS_ERROR_TYPE derive_session_keys(bool combined, const cid &client, const cid &server,
                                                     const std::string &attempt, const std::string &cookie,
                                                     uint64_t sequence, const std::string &request,
                                                     const std::string &response, bytes secret, session_key &c2s,
                                                     session_key &s2c) {
  if (secret.size() != 32 || std::all_of(secret.begin(), secret.end(), [](unsigned char x) { return x == 0; }))
    return EN_ATBUS_ERR_CRYPTO_HANDSHAKE_MAKE_SECRET;
  if (attempt.size() != 16 || cookie.size() != 16) return EN_ATBUS_ERR_PARAMS;
  std::string transcript = "atbus/audp/1/transcript";
  transcript.push_back(combined ? 1 : 0);
  transcript += binary(client);
  transcript += binary(server);
  transcript += attempt + cookie;
  append_u64(transcript, sequence);
  auto req = sha256(request), rsp = sha256(response);
  if (req.size() != 32 || rsp.size() != 32) return EN_ATBUS_ERR_CRYPTO_HANDSHAKE_KDF_ERROR;
  const auto salt = sha256(transcript + req + rsp);
  if (salt.size() != 32) return EN_ATBUS_ERR_CRYPTO_HANDSHAKE_KDF_ERROR;
  auto derive = [&](const std::string &label, key &out) {
    return crypto::hkdf::derive(crypto::digest_type_t::kSha256, octets(salt), secret, octets(label), out.data(),
                                out.size()) == crypto::hkdf::error_code_t::kOk;
  };
  if (!derive("atbus/audp/1/data/c2s", c2s) || !derive("atbus/audp/1/data/s2c", s2c))
    return EN_ATBUS_ERR_CRYPTO_HANDSHAKE_KDF_ERROR;
  return EN_ATBUS_ERR_SUCCESS;
}

namespace {
static ATBUS_ERROR_TYPE install(const conn_ptr &c, handshake_state &h) {
  std::vector<unsigned char> secret;
  auto status = h.calculate(h.remote.crypto_handshake(), secret);
  if (status != EN_ATBUS_ERR_SUCCESS) return status;
  const auto &client = c->info.outgoing ? c->info.local_cid : c->info.peer_cid;
  const auto &server = c->info.outgoing ? c->info.peer_cid : c->info.local_cid;
  session_key c2s{}, s2c{};
  status = derive_session_keys(h.combined, client, server, h.attempt, h.cookie, h.sequence, h.req_bytes, h.rsp_bytes,
                               secret, c2s, s2c);
  if (status != EN_ATBUS_ERR_SUCCESS) return status;
  c->info.peer_bus_id = h.remote.bus_id();
  return install_delivery(c, c2s, s2c, h.key_sequence, h.remote, h.address_validated);
}

constexpr size_t kNoFlight = static_cast<size_t>(-1);
static void clear_transmit(handshake_state &h) {
  for (auto &pn : h.outstanding) pn.second = kNoFlight;
  h.transmit.clear();
}

static ATBUS_ERROR_TYPE send_numbered(const socket_ptr &s, const conn_ptr &c, handshake_state &h,
                                      const std::string &raw, int32_t result, size_t flight_index, bool eliciting) {
  if (h.next_pn >= kLongSealBudget || h.outstanding.size() >= kMaxHistory) return EN_ATBUS_ERR_BUFF_LIMIT;
  const auto pn = static_cast<uint32_t>(h.next_pn++);  // A local submit failure still consumes the nonce.
  auto packet = envelope(c->info.local_cid, c->info.peer_cid, h.attempt, h.sequence, pn, result);
  std::vector<unsigned char> wire;
  auto status =
      seal_long_packet_bytes(tx_direction(c), s->options.access_tokens[c->info.credential_index], packet, raw, wire);
  if (status != EN_ATBUS_ERR_SUCCESS) return status;
  status = send_datagram(s, c->peer, wire, 65535, c, {}, true);
  if (status == EN_ATBUS_ERR_SUCCESS && eliciting) h.outstanding.emplace(pn, flight_index);
  return status;
}

static bool feedback_valid(const handshake_state &h, const protocol::audp_ack &ack) {
  for (uint32_t i = 0; i < 64 && i <= ack.base_pn(); ++i) {
    if (((ack.received() >> i) & 1) != 0 && h.outstanding.count(ack.base_pn() - i) == 0) return false;
  }
  return true;
}
static void apply_feedback(handshake_state &h, const protocol::audp_ack &ack) {
  for (uint32_t i = 0; i < 64 && i <= ack.base_pn(); ++i) {
    if (((ack.received() >> i) & 1) == 0) continue;
    auto it = h.outstanding.find(ack.base_pn() - i);
    if (it != h.outstanding.end() && it->second < h.transmit.size()) h.transmit[it->second].acked = true;
  }
}
static void send_ack(const socket_ptr &s, const conn_ptr &c, handshake_state &h, uint32_t pn) {
  protocol::message_body body;
  auto &ack = *body.mutable_audp_packet_data()->mutable_ack_only();
  ack.set_base_pn(pn);
  ack.set_received(1);
  send_numbered(s, c, h, body.SerializeAsString(), 0, kNoFlight, false);
}

static ATBUS_ERROR_TYPE build_flights(const conn_ptr &c, handshake_state &h, bool request) {
  clear_transmit(h);
  auto packet = envelope(c->info.local_cid, c->info.peer_cid, h.attempt, h.sequence, 1,
                         h.error_response ? EN_ATBUS_ERR_CHANNEL_NOT_SUPPORT : 0);
  auto &reg = reg_body(packet.body, request);
  reg = h.local;
  auto &fields = *reg.mutable_audp_handshake();
  if (request) fields.set_cookie(h.cookie);
  auto &transcript = request ? h.req_bytes : h.rsp_bytes;
  if (fits(packet)) {
    if (!packet.body.SerializeToString(&transcript)) return EN_ATBUS_ERR_PACK;
    h.transmit.push_back({transcript});
    return EN_ATBUS_ERR_SUCCESS;
  }
  reg.clear_audp_handshake();
  message m{google::protobuf::ArenaOptions{}};
  m.mutable_head().set_sequence(h.sequence);
  m.mutable_head().set_result_code(packet.head.result_code());
  m.mutable_head().set_source_bus_id(reg.bus_id());
  m.mutable_body() = std::move(packet.body);
  auto plain = connection_context::create(protocol::ATBUS_CRYPTO_KEY_EXCHANGE_NONE, {});
  if (!plain) return EN_ATBUS_ERR_MALLOC;
  random_engine_t unused_random;
  auto encoded = plain->pack_message(m, protocol::ATBUS_PROTOCOL_VERSION, unused_random, kControlLimit);
  if (!encoded.is_success()) return *encoded.get_error();
  const auto block = encoded.get_success()->used_span();
  if (block.empty() || block.size() > kControlLimit) return EN_ATBUS_ERR_INVALID_SIZE;
  gsl::span<const unsigned char> header;
  const auto prefix = detail::split_message_head(block, block.size(), header);
  if (prefix == 0) return EN_ATBUS_ERR_PACK;
  transcript = binary(block.subspan(prefix));
  for (size_t offset = 0; offset < block.size(); offset += kFragmentPayload) {
    flight part;
    protocol::message_body wrapper;
    auto &hs = *reg_body(wrapper, request).mutable_audp_handshake();
    if (request) hs.set_cookie(h.cookie);
    auto &frag = *hs.mutable_fragment();
    frag.set_mid(kFragmentMid);
    frag.set_total(static_cast<uint32_t>(block.size()));
    frag.set_offset(static_cast<uint32_t>(offset));
    frag.set_payload(block.data() + offset, std::min(kFragmentPayload, block.size() - offset));
    if (!wrapper.SerializeToString(&part.raw)) return EN_ATBUS_ERR_PACK;
    h.transmit.emplace_back(std::move(part));
  }
  return EN_ATBUS_ERR_SUCCESS;
}

static void flush(const socket_ptr &s, const conn_ptr &c, handshake_state &h, uint64_t now) {
  size_t sent = 0;
  uint64_t wake = h.deadline;
  for (size_t i = 0; i < h.transmit.size(); ++i) {
    auto &part = h.transmit[i];
    if (part.acked) continue;
    if (part.due <= now && sent < kBurst) {
      part.due = now + kRetryMs;
      const auto status =
          send_numbered(s, c, h, part.raw, h.error_response ? EN_ATBUS_ERR_CHANNEL_NOT_SUPPORT : 0, i, true);
      if (c->info.state == io_stream_udp_state::closed) return;
      if (status != EN_ATBUS_ERR_SUCCESS && status != EN_ATBUS_ERR_BUFF_LIMIT) {
        finish(c, status);
        return;
      }
      if (h.next_pn >= kLongSealBudget || h.outstanding.size() >= kMaxHistory) {
        finish(c, EN_ATBUS_ERR_BUFF_LIMIT);
        return;
      }
      ++sent;
    }
    wake = std::min(wake, part.due <= now ? now + 1 : part.due);
  }
  schedule_handshake(c, wake);
}

static ATBUS_ERROR_TYPE first_request(const socket_ptr &s, const conn_ptr &c, handshake_state &h, uint64_t now) {
  h.attempt.resize(16);
  if (!random_bytes(s, h.attempt.data(), h.attempt.size())) return EN_ATBUS_ERR_CRYPTO_HANDSHAKE_MAKE_SECRET;
  h.sequence = s->next_message_sequence();
  if (h.sequence == 0) return EN_ATBUS_ERR_PARAMS;
  const auto packet_dir = direction::client_to_server;
  auto packet = envelope(c->info.local_cid, cid{}, h.attempt, h.sequence, 0);
  auto *r = packet.body.mutable_node_register_req();
  h.offered_combined = false;
  h.kex.reset();
  if (s->options.combined_registration) {
    auto status = prepare(s, h, c->options.flags, false, false);
    if (status != EN_ATBUS_ERR_SUCCESS) return status;
    if (c->info.state == io_stream_udp_state::closed) return EN_ATBUS_ERR_CLOSING;
    *r = h.local;
    r->mutable_audp_handshake()->set_unix_seconds(wall_seconds());
    h.offered_combined = fits(packet);
    if (!h.offered_combined) r->Clear();
  }
  r->mutable_audp_handshake()->set_unix_seconds(wall_seconds());
  auto status = seal_long_packet(packet_dir, s->options.access_tokens[c->info.credential_index], packet, h.first);
  if (status != EN_ATBUS_ERR_SUCCESS) return status;
  if (h.offered_combined) h.req_bytes = std::move(packet.body_bytes);
  h.first_transmissions = 1;
  h.retry = now + kRetryMs;
  schedule_handshake(c, std::min(h.deadline, h.retry));
  return send_datagram(s, c->peer, h.first, 65535, c);
}

static bool valid_parameters(const protocol::register_data &reg) {
  const auto &p = reg.audp();
  return reg.has_audp() && p.max_udp() >= 1200 && p.max_udp() <= 8972 && p.max_block() > 0 &&
         p.max_block() <= p.rx_bytes() && p.rx_mids() > 0 && p.rx_mids() <= UINT16_MAX && p.idle_s() > 0;
}

static bool extract_inner(const std::string &block, const protocol::message_head &outer, bool request,
                          protocol::register_data &reg, std::string &raw) {
  bytes head_bytes;
  auto data = octets(block);
  const size_t prefix = detail::split_message_head(data, kControlLimit, head_bytes);
  protocol::message_head head;
  if (prefix == 0 || !head.ParseFromArray(head_bytes.data(), static_cast<int>(head_bytes.size())) || head.has_audp() ||
      head.has_crypto() || head.has_compression() || head.version() != outer.version() || head.type() != outer.type() ||
      head.sequence() != outer.sequence() || head.result_code() != outer.result_code() ||
      head.body_size() != data.size() - prefix)
    return false;
  auto plain = connection_context::create(protocol::ATBUS_CRYPTO_KEY_EXCHANGE_NONE, {});
  message m{google::protobuf::ArenaOptions{}};
  if (!plain || plain->unpack_message(m, data, kControlLimit) != EN_ATBUS_ERR_SUCCESS) return false;
  const auto &inner = reg_body(m.body(), request);
  if (!valid_parameters(inner) || inner.has_audp_handshake() || head.source_bus_id() != inner.bus_id()) return false;
  reg = inner;
  raw = binary(data.subspan(prefix));
  return true;
}

// Each fragment begins on a 32-byte boundary. The final partial unit has a unique length.
static ATBUS_ERROR_TYPE add_fragment(const socket_ptr &s, handshake_state &h, const long_packet &packet, bool request,
                                     protocol::register_data &reg, std::string &raw) {
  const auto &f = reg_body(packet.body, request).audp_handshake().fragment();
  const size_t end = f.offset() + f.payload().size();
  if (!h.fragments.empty() &&
      (f.mid() != h.fragment_mid || f.total() != h.fragments.size() || packet.head.result_code() != h.fragment_result))
    return EN_ATBUS_ERR_BAD_DATA;
  if (h.fragments.empty()) {
    // Only the first accepted piece reserves storage, including when a nonzero offset arrives first.
    size_t available = s->options.receive_budget_bytes;
    for (const auto &entry : s->connections) {
      if (entry.second->handshake) {
        const size_t used = entry.second->handshake->fragments.size();
        if (used > available) return EN_ATBUS_ERR_BUFF_LIMIT;
        available -= used;
      }
    }
    if (f.total() > available) return EN_ATBUS_ERR_BUFF_LIMIT;
    h.fragments.resize(f.total());
    h.covered.resize((f.total() + kFragmentUnit - 1) / kFragmentUnit);
    h.fragment_result = packet.head.result_code();
    h.fragment_mid = f.mid();
  }
  for (size_t pos = f.offset(); pos < end; pos += kFragmentUnit) {
    const auto size = std::min(kFragmentUnit, end - pos);
    if (h.covered[pos / kFragmentUnit] &&
        std::memcmp(h.fragments.data() + pos, f.payload().data() + pos - f.offset(), size) != 0)
      return EN_ATBUS_ERR_BAD_DATA;
  }
  size_t additional = 0;
  for (size_t pos = f.offset(); pos < end; pos += kFragmentUnit)
    if (!h.covered[pos / kFragmentUnit]) ++additional;
  std::memcpy(h.fragments.data() + f.offset(), f.payload().data(), f.payload().size());
  const bool complete = h.covered_count + additional == h.covered.size();
  if (complete && !h.peer_accepted && !extract_inner(h.fragments, packet.head, request, reg, raw))
    return EN_ATBUS_ERR_BAD_DATA;
  for (size_t pos = f.offset(); pos < end; pos += kFragmentUnit) h.covered[pos / kFragmentUnit] = true;
  h.covered_count += additional;
  return complete ? EN_ATBUS_ERR_SUCCESS : EN_ATBUS_ERR_MESSAGE_NOT_FINISH_YET;
}

static ATBUS_ERROR_TYPE accept_registration(const socket_ptr &s, const conn_ptr &c, handshake_state &h,
                                            const long_packet &packet, protocol::register_data reg,
                                            const std::string &raw, bool identity_verified = false) {
  const bool request = !c->info.outgoing;
  if (h.peer_accepted)
    return (raw.empty() || raw == (request ? h.req_bytes : h.rsp_bytes)) ? EN_ATBUS_ERR_SUCCESS : EN_ATBUS_ERR_BAD_DATA;
  const auto flags = reg.audp().flags();
  const bool error = packet.head.result_code() != 0;
  if ((!identity_verified && !verify_registration(s, c->info.credential_index, request, reg)) ||
      c->info.state == io_stream_udp_state::closed ||
      (!request && c->options.expected_bus_id && *c->options.expected_bus_id != reg.bus_id()))
    return EN_ATBUS_ERR_ACCESS_DENY;
  if (!request && flags != c->options.flags) return EN_ATBUS_ERR_CRYPTO_ALGORITHM_NOT_MATCH;
  if (error) {
    if (request || reg.has_crypto_handshake()) return EN_ATBUS_ERR_BAD_DATA;
    return EN_ATBUS_ERR_CHANNEL_NOT_SUPPORT;
  }
  const bool unsupported = request && (flags > 3 || (s->options.supported_modes & (uint32_t{1} << flags)) == 0);
  if (!unsupported && (!valid_suite(reg.crypto_handshake(), !request) ||
                       (!request && reg.crypto_handshake().sequence() != h.key_sequence)))
    return EN_ATBUS_ERR_CRYPTO_ALGORITHM_NOT_MATCH;
  reg.clear_audp_handshake();
  h.remote = std::move(reg);
  if (request) {
    h.req_bytes = raw;
    h.key_sequence = h.remote.crypto_handshake().sequence();
    c->info.flags = flags;
    h.error_response = unsupported;
    auto status = prepare(s, h, flags, true, h.error_response);
    if (c->info.state == io_stream_udp_state::closed) return EN_ATBUS_ERR_CLOSING;
    if (status == EN_ATBUS_ERR_SUCCESS) status = build_flights(c, h, false);
    if (status != EN_ATBUS_ERR_SUCCESS) return status;
  } else {
    h.rsp_bytes = raw;
    clear_transmit(h);
  }
  h.peer_accepted = true;
  if (h.error_response) return EN_ATBUS_ERR_SUCCESS;
  return install(c, h);
}

static ATBUS_ERROR_TYPE echo_cookie(const socket_ptr &s, const conn_ptr &c, handshake_state &h) {
  protocol::message_body body;
  auto &hs = *body.mutable_node_register_req()->mutable_audp_handshake();
  hs.set_cookie(h.cookie);
  hs.mutable_ack()->set_base_pn(0);
  hs.mutable_ack()->set_received(1);
  return send_numbered(s, c, h, body.SerializeAsString(), 0, kNoFlight, true);
}
static void client_first_reply(const socket_ptr &s, const conn_ptr &c, handshake_state &h, const long_packet &packet) {
  const auto &reg = packet.body.node_register_rsp();
  const auto server = to_cid(packet.head.audp().source_cid());
  if (c->info.peer_cid != cid{}) {
    // A later stateless challenge may choose another server CID. The first accepted reply fixes the branch.
    if (server == c->info.peer_cid && h.combined && h.rsp_bytes == packet.body_bytes &&
        h.cookie == reg.audp_handshake().cookie())
      echo_cookie(s, c, h);
    return;
  }
  if (!reg.has_audp_handshake() || (reg.has_audp() && !h.offered_combined)) return;
  if (reg.has_audp() &&
      ((c->options.expected_bus_id && *c->options.expected_bus_id != reg.bus_id()) ||
       !verify_registration(s, c->info.credential_index, false, reg) || c->info.state == io_stream_udp_state::closed))
    return;
  h.cookie = reg.audp_handshake().cookie();
  h.address_validated = true;
  h.combined = reg.has_audp();
  c->info.peer_cid = server;
  h.first.clear();
  ATBUS_ERROR_TYPE status = EN_ATBUS_ERR_SUCCESS;
  if (h.combined) {
    status = accept_registration(s, c, h, packet, reg, packet.body_bytes, true);
    if (status == EN_ATBUS_ERR_SUCCESS) status = echo_cookie(s, c, h);
    schedule_handshake(c, h.deadline);
  } else {
    if (!h.kex) status = prepare(s, h, c->options.flags, false, false);
    if (c->info.state == io_stream_udp_state::closed) return;
    if (status == EN_ATBUS_ERR_SUCCESS) status = build_flights(c, h, true);
    if (status == EN_ATBUS_ERR_SUCCESS) flush(s, c, h, now_ms(s));
  }
  if (status != EN_ATBUS_ERR_SUCCESS) finish(c, status);
}

static std::shared_ptr<handshake_state> incoming_handshake(const socket_ptr &s, const protocol::message_head &head,
                                                           const std::string &cookie, bool combined) {
  auto h = std::make_shared<handshake_state>();
  h->sequence = head.sequence();
  h->attempt = head.audp().attempt_nonce();
  h->cookie = cookie;
  h->deadline = now_ms(s) + s->options.handshake_timeout_ms;
  h->combined = combined;
  h->address_validated = !combined;
  return h;
}

static size_t reservation_limit(const socket_ptr &s) { return s->options.max_connections + 4 * s->options.max_pending; }

static void server_first_reply(const socket_ptr &s, const sockaddr_storage &peer, size_t cred,
                               const long_packet &request, bytes datagram, size_t budget) {
  const auto &reg = request.body.node_register_req();
  if (!reg.has_audp_handshake() || !fresh(reg.audp_handshake().unix_seconds(), 30)) return;
  const auto &route = request.head.audp();
  const auto client = to_cid(route.source_cid());
  const auto &a = route.attempt_nonce();
  const attempt_key identity{cred, route.source_cid(), a};
  auto &listener = *s->listener;
  std::string request_hash;
  if (s->options.combined_registration) {
    request_hash = sha256(binary(datagram));
    if (request_hash.size() != 32) return;
    auto it = listener.attempts.find(identity);
    if (it != listener.attempts.end()) {
      if (same_peer(it->second.peer, peer) && it->second.request_digest == request_hash &&
          !it->second.first_reply.empty())
        send_datagram(s, peer, it->second.first_reply, budget);
      return;
    }
    if (listener.attempts.size() >= reservation_limit(s)) return;
  }
  cid server;
  if (!new_server_id(s, server)) return;
  auto cookie = cookie_value(listener, listener.current, cred, peer, client, server, a);
  if (cookie.size() != 16) return;
  const auto flags = reg.audp().flags();
  bool combined = s->options.combined_registration && reg.has_audp() && flags <= 3 &&
                  (s->options.supported_modes & (uint32_t{1} << flags)) != 0 && can_admit(s, cred, peer);
  // Reserve the decision before invoking user authorization/identity providers. They may re-enter the loop.
  if (s->options.combined_registration) {
    listener.attempts.emplace(identity,
                              reservation{server, peer, now_ms(s) + kReplayLifetimeMs, false, request_hash, {}});
  }
  auto reply = envelope(server, client, a, request.head.sequence(), 0);
  auto &body = *reply.body.mutable_node_register_rsp();
  std::shared_ptr<handshake_state> candidate;
  if (combined) {
    if (!verify_registration(s, cred, true, reg) || !valid_suite(reg.crypto_handshake(), false)) return;
    candidate = incoming_handshake(s, request.head, cookie, true);
    auto &h = *candidate;
    h.remote = reg;
    h.remote.clear_audp_handshake();
    h.req_bytes = request.body_bytes;
    h.key_sequence = reg.crypto_handshake().sequence();
    if (prepare(s, h, flags, true, false) != EN_ATBUS_ERR_SUCCESS || s->closing) return;
    body = h.local;
    body.mutable_audp_handshake()->set_cookie(cookie);
    // The registration provider can open a connection before returning.
    combined = fits(reply) && can_admit(s, cred, peer);
    if (!combined) body.Clear();
  }
  body.mutable_audp_handshake()->set_cookie(cookie);
  std::vector<unsigned char> wire;
  if (seal_long_packet(direction::server_to_client, s->options.access_tokens[cred], reply, wire) !=
      EN_ATBUS_ERR_SUCCESS)
    return;
  conn_ptr conn;
  if (combined) {
    if (make_incoming(s, server, peer, conn) != EN_ATBUS_ERR_SUCCESS) return;
    conn->info.peer_cid = client;
    conn->info.credential_index = cred;
    conn->info.flags = flags;
    conn->handshake = std::move(candidate);
    auto &h = *conn->handshake;
    h.rsp_bytes = std::move(reply.body_bytes);
    h.peer_accepted = true;
    h.outstanding.emplace(0, kNoFlight);
    const auto result = install(conn, h);
    if (result != EN_ATBUS_ERR_SUCCESS) {
      finish(conn, result);
      return;
    }
    schedule_handshake(conn, h.deadline);
  }
  if (s->options.combined_registration) {
    auto it = listener.attempts.find(identity);
    if (it == listener.attempts.end()) {
      if (conn) finish(conn, EN_ATBUS_ERR_CLOSING);
      return;
    }
    it->second.used = combined;
    it->second.first_reply = wire;
  }
  const auto status = send_datagram(s, peer, wire, budget, conn);
  if (conn && status != EN_ATBUS_ERR_SUCCESS) finish(conn, status);
}

static conn_ptr accept_returned_cookie(const socket_ptr &s, const sockaddr_storage &peer, size_t cred,
                                       const long_packet &packet) {
  const auto &r = packet.body.node_register_req();
  const auto &hs = r.audp_handshake();
  const auto &route = packet.head.audp();
  if ((!r.has_audp() && !hs.has_fragment()) || hs.has_ack() || !valid_cookie(s, cred, peer, route, hs.cookie()) ||
      !can_admit(s, cred, peer))
    return {};
  auto &l = *s->listener;
  const auto client = to_cid(route.source_cid()), server = to_cid(route.destination_cid());
  const attempt_key identity{cred, route.source_cid(), route.attempt_nonce()};
  auto rec = l.attempts.find(identity);
  if (rec != l.attempts.end()) {
    if (rec->second.used || rec->second.server != server || !same_peer(peer, rec->second.peer)) return {};
  } else if (l.attempts.size() >= reservation_limit(s) || s->options.combined_registration || reserved_cid(s, server)) {
    return {};
  }
  conn_ptr c;
  if (make_incoming(s, server, peer, c) != EN_ATBUS_ERR_SUCCESS) return {};
  if (rec == l.attempts.end()) rec = l.attempts.emplace(identity, reservation{server, peer, 0, false, {}, {}}).first;
  rec->second.used = true;
  rec->second.expires = now_ms(s) + kReplayLifetimeMs;
  c->info.peer_cid = client;
  c->info.credential_index = cred;
  c->handshake = incoming_handshake(s, packet.head, hs.cookie(), false);
  schedule_handshake(c, c->handshake->deadline);
  return c;
}

static void known_packet(const socket_ptr &s, const conn_ptr &c, handshake_state &h, const long_packet &packet) {
  const auto &route = packet.head.audp();
  const auto pn = route.packet_number();
  if (route.attempt_nonce() != h.attempt || packet.head.sequence() != h.sequence ||
      to_cid(route.destination_cid()) != c->info.local_cid)
    return;
  if (pn == 0) {
    if (c->info.outgoing) client_first_reply(s, c, h, packet);
    return;
  }
  if (c->info.peer_cid == cid{} || to_cid(route.source_cid()) != c->info.peer_cid) return;
  const bool request = !c->info.outgoing;
  const auto &reg = reg_body(packet.body, request);
  const auto &fields = reg.audp_handshake();
  const bool pure_ack = packet.body.has_audp_packet_data();
  if (pure_ack && !h.address_validated) return;
  const protocol::audp_ack *ack =
      pure_ack ? &packet.body.audp_packet_data().ack_only() : (fields.has_ack() ? &fields.ack() : nullptr);
  if (ack != nullptr && !feedback_valid(h, *ack)) return;
  // Numbered retransmissions use fresh PNs. Replayed ciphertext needs no new ACK or nonce.
  if (h.replay.duplicate(pn)) return;
  if (!pure_ack) {
    if (request && !equal_secret(fields.cookie(), h.cookie)) return;
    if (h.combined) {
      if (!request || reg.has_audp() || fields.has_fragment()) return;
      h.address_validated = true;
      enable_probes(c);
    } else {
      if (!reg.has_audp() && !fields.has_fragment()) return;
      protocol::register_data decoded;
      std::string raw;
      auto status = EN_ATBUS_ERR_SUCCESS;
      if (fields.has_fragment()) {
        if (h.peer_accepted && h.fragments.empty()) return;
        status = add_fragment(s, h, packet, request, decoded, raw);
      } else {
        if (!h.fragments.empty()) return;
        decoded = reg;
        raw = packet.body_bytes;
      }
      if (status == EN_ATBUS_ERR_SUCCESS) status = accept_registration(s, c, h, packet, std::move(decoded), raw);
      if (status != EN_ATBUS_ERR_SUCCESS && status != EN_ATBUS_ERR_MESSAGE_NOT_FINISH_YET) {
        // Invalid or conflicting authenticated packets cannot release credit or commit a registration.
        if (!request && status == EN_ATBUS_ERR_CHANNEL_NOT_SUPPORT && packet.head.result_code() == status) {
          send_ack(s, c, h, pn);
        }
        if (status != EN_ATBUS_ERR_BAD_DATA) finish(c, status);
        return;
      }
    }
  }
  if (c->info.state == io_stream_udp_state::closed) return;
  if (ack != nullptr) apply_feedback(h, *ack);
  h.replay.commit(pn);
  if (!pure_ack) send_ack(s, c, h, pn);
  if (c->info.state != io_stream_udp_state::closed && !h.transmit.empty()) flush(s, c, h, now_ms(s));
}
}  // namespace
bool reserved_cid(const socket_ptr &s, const cid &id) {
  if (!s || !s->listener) return false;
  const auto now = now_ms(s);
  for (const auto &entry : s->listener->attempts) {
    if (entry.second.expires > now && entry.second.server == id) return true;
  }
  return false;
}

ATBUS_ERROR_TYPE begin_handshake(const conn_ptr &c) {
  auto s = c->socket.lock();
  if (!s || s->closing || s->options.access_tokens.empty()) return EN_ATBUS_ERR_NOT_INITED;
  auto h = std::make_shared<handshake_state>();
  c->handshake = h;
  c->info.flags = c->options.flags;
  const auto now = now_ms(s);
  h->deadline = now + s->options.handshake_timeout_ms;
  return first_request(s, c, *h, now);
}

void receive_long(const socket_ptr &s, const conn_ptr &existing, const sockaddr_storage &peer, bytes datagram,
                  size_t received_bytes) {
  if (s->closing || datagram.size() > kLongLimit) return;
  gsl::span<const std::vector<unsigned char>> tokens{s->options.access_tokens};
  auto from = direction::client_to_server;
  if (existing) {
    if (existing->info.state == io_stream_udp_state::closed || !existing->handshake ||
        !same_peer(existing->peer, peer) || existing->info.credential_index >= tokens.size())
      return;
    if (now_ms(s) >= existing->handshake->deadline) {
      tick_handshake(existing, now_ms(s));
      return;
    }
    tokens = tokens.subspan(existing->info.credential_index, 1);
    if (existing->info.outgoing) from = direction::server_to_client;
  } else if (!s->listening)
    return;
  long_packet packet;
  size_t matched = 0;
  if (open_long_packet(from, tokens, datagram, packet, matched) != EN_ATBUS_ERR_SUCCESS ||
      packet.head.audp().packet_number() >= kLongSealBudget ||
      packet.head.version() < protocol::ATBUS_PROTOCOL_MINIMAL_VERSION ||
      packet.head.version() > protocol::ATBUS_PROTOCOL_VERSION || packet.head.type() != 0 ||
      packet.head.sequence() == 0)
    return;
  auto &counter = packet.head.audp().packet_number() == 0 ? s->stats.received_initial : s->stats.received_registration;
  ++counter.packets;
  counter.bytes += datagram.size();
  auto c = existing;
  if (!c) {
    if (!setup_listener(s, now_ms(s))) return;
    if (packet.head.audp().packet_number() == 0) {
      server_first_reply(s, peer, matched, packet, datagram, received_bytes);
      return;
    }
    c = accept_returned_cookie(s, peer, matched, packet);
    if (!c) return;
  }
  auto h = c->handshake;
  known_packet(s, c, *h, packet);
}

void tick_handshake(const conn_ptr &c, uint64_t now) {
  auto s = c->socket.lock();
  auto h = c->handshake;
  if (!s || s->closing || !h || c->info.state == io_stream_udp_state::closed) return;
  if (now >= h->deadline) {
    if (c->info.state != io_stream_udp_state::ready)
      finish(c, EN_ATBUS_ERR_NODE_TIMEOUT);
    else
      c->handshake.reset();
    return;
  }
  if (!h->first.empty() && now >= h->retry) {
    if (h->first_transmissions >= 2 && s->options.access_tokens.size() > 1) {
      c->info.credential_index = (c->info.credential_index + 1) % s->options.access_tokens.size();
      const auto status = first_request(s, c, *h, now);
      if (status != EN_ATBUS_ERR_SUCCESS) finish(c, status);
    } else {
      ++h->first_transmissions;
      h->retry = now + kRetryMs;
      const auto status = send_datagram(s, c->peer, h->first, 65535, c);
      if (status != EN_ATBUS_ERR_SUCCESS)
        finish(c, status);
      else
        schedule_handshake(c, std::min(h->deadline, h->retry));
    }
    return;
  }
  flush(s, c, *h, now);
}
}  // namespace audp
}  // namespace channel
ATBUS_MACRO_NAMESPACE_END
