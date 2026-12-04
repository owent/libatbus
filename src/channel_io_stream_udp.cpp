// Copyright 2026 atframework

#include "detail/channel_io_stream_udp_internal.h"

#include <algorithm/bit.h>
#include <algorithm/crypto_cipher.h>
#include <algorithm/crypto_hmac.h>

#include <algorithm>
#include <array>
#include <cstring>
#include "detail/audp_handshake.h"
#include "detail/message_frame.h"

ATBUS_MACRO_NAMESPACE_BEGIN
namespace channel {
namespace audp {
namespace {
namespace crypto = ::atfw::util::crypto;
using octets = gsl::span<const unsigned char>;

constexpr char kPrefix[] = "ATBUSUDP\x01";
constexpr size_t kPrefixSize = sizeof(kPrefix) - 1;
constexpr size_t kHeaderLimit = 256;
constexpr size_t kLongPacketLimit = 1200;
constexpr size_t kAddressRequestSize = 160;
constexpr size_t kMaxUdpPayload = 8972;
constexpr size_t kRegistrationBlockLimit = 64 * 1024;
constexpr size_t kCidSize = 16;
constexpr size_t kCookieSize = 16;
constexpr size_t kTagSize = 16;
constexpr size_t kMacSize = 16;
constexpr size_t kKeySize = 32;
constexpr uint32_t kControlMidBit = uint32_t{1} << 31;

static bool zero_cid(const std::string &cid) { return cid.find_first_not_of('\0') == std::string::npos; }

static bool valid_route(direction from, const protocol::message_head &head) {
  const auto &route = head.audp();
  return head.has_audp() && !head.has_crypto() && !head.has_compression() && head.source_bus_id() == 0 &&
         route.has_packet_number() && route.source_cid().size() == kCidSize && !zero_cid(route.source_cid()) &&
         route.attempt_nonce().size() == kCidSize && route.destination_cid().size() == kCidSize &&
         zero_cid(route.destination_cid()) == (from == direction::client_to_server && route.packet_number() == 0);
}

static bool valid_ack(const protocol::audp_ack &ack) {
  return ack.data_retired() == 0 && ack.recovered_sid() == 0 && ack.ack_delay_ms() <= UINT16_MAX &&
         (ack.received() & 1) != 0 && (ack.base_pn() >= 63 || (ack.received() >> (ack.base_pn() + 1)) == 0);
}

// Validate the wire shape here. Decisions involving a previous flight (cookie, branch,
// freshness, authorized identity and actually sent PNs) belong to the handshake.
static bool valid_body(direction from, const protocol::message_head &head, const protocol::message_body &body) {
  const bool first = head.audp().packet_number() == 0;
  const bool request = from == direction::client_to_server;
  const bool mode_error = head.result_code() != 0;
  if (mode_error && (first || request || head.result_code() != EN_ATBUS_ERR_CHANNEL_NOT_SUPPORT)) {
    return false;
  }
  if (body.has_audp_packet_data()) {
    return !first && !mode_error && body.audp_packet_data().has_ack_only() &&
           valid_ack(body.audp_packet_data().ack_only());
  }

  const auto &reg = request ? body.node_register_req() : body.node_register_rsp();
  if (!reg.has_audp_handshake()) {
    return false;
  }
  const auto &hs = reg.audp_handshake();
  const bool carries_cookie = request ? !first : first;
  if ((hs.unix_seconds() != 0) != (first && request) || (hs.has_ack() && (first || !valid_ack(hs.ack()))) ||
      hs.cookie().size() != (carries_cookie ? kCookieSize : 0)) {
    return false;
  }
  if (reg.has_audp()) {
    const auto &p = reg.audp();
    // Reserved mode bits reach the handshake so an authenticated peer can receive a mode error.
    return !hs.has_fragment() && !(mode_error && reg.has_crypto_handshake()) && p.max_udp() >= kLongPacketLimit &&
           p.max_udp() <= kMaxUdpPayload && p.max_block() != 0 && p.max_block() <= p.rx_bytes() && p.rx_mids() != 0 &&
           p.rx_mids() <= UINT16_MAX && p.idle_s() != 0;
  }

  // Control and fragment wrappers may carry only the handshake submessage.
  std::vector<const google::protobuf::FieldDescriptor *> fields;
  reg.GetReflection()->ListFields(reg, &fields);
  if (fields.size() != 1 || (mode_error && !hs.has_fragment())) {
    return false;
  }
  if (!hs.has_fragment()) {
    return first || request;
  }
  const auto &f = hs.fragment();
  return !first && f.mid() > kControlMidBit && f.total() <= kRegistrationBlockLimit && !f.payload().empty() &&
         f.offset() < f.total() && f.payload().size() <= f.total() - f.offset() && f.offset() % 32 == 0 &&
         (f.payload().size() == f.total() - f.offset() || f.payload().size() % 32 == 0);
}

static size_t wire_size(const protocol::message_head &head, const protocol::message_body &body, size_t unpadded) {
  if (zero_cid(head.audp().destination_cid())) {
    return body.node_register_req().has_audp() ? kLongPacketLimit : kAddressRequestSize;
  }
  return unpadded;
}

static ATBUS_ERROR_TYPE init_cipher(crypto::cipher &cipher, crypto::cipher::mode_t mode, direction from, octets token,
                                    const protocol::audp_long_header &route) {
  const bool request = from == direction::client_to_server;
  std::string info = "atbus/audp/1/long/";
  info.push_back(static_cast<char>(from));
  info.append(request ? route.source_cid() : route.destination_cid());
  info.append(request ? route.destination_cid() : route.source_cid());
  std::array<unsigned char, kKeySize> key;
  if (crypto::hkdf::derive(crypto::digest_type_t::kSha256,
                           reinterpret_cast<const unsigned char *>(route.attempt_nonce().data()), kCidSize,
                           token.data(), token.size(), reinterpret_cast<const unsigned char *>(info.data()),
                           info.size(), key.data(), key.size()) != crypto::hkdf::error_code_t::kOk) {
    return EN_ATBUS_ERR_CRYPTO_HANDSHAKE_KDF_ERROR;
  }
  // The protobuf fixed32 is little endian on the wire; the GCM nonce ends in big-endian PN.
  unsigned char nonce[12] = {};
  ::atfw::util::bit::write_be_uint32(nonce + sizeof(nonce) - sizeof(uint32_t), route.packet_number());
  if (cipher.init("aes-256-gcm", static_cast<int32_t>(mode)) != 0 || cipher.set_key(key) != 0 ||
      cipher.set_iv(nonce, sizeof(nonce)) != 0) {
    return EN_ATBUS_ERR_CRYPTO_ALGORITHM_NOT_SUPPORT;
  }
  cipher.set_tag_size(kTagSize);
  return EN_ATBUS_ERR_SUCCESS;
}

using digest = std::array<unsigned char, 32>;

static bool long_mac(octets token, octets packet, digest &out) {
  constexpr char label[] = "atbus/audp/1/long-mac";
  crypto::hmac mac;
  size_t size = out.size();
  using error = crypto::hmac_error_code_t;
  return mac.init(crypto::digest_type_t::kSha256, token) == error::kOk &&
         mac.update(reinterpret_cast<const unsigned char *>(label), sizeof(label) - 1) == error::kOk &&
         mac.update(packet) == error::kOk && mac.final(out.data(), &size) == error::kOk && size == out.size();
}

static bool matches_mac(const digest &mac, const unsigned char *received) {
  // Always consume all 16 bytes, even when the first byte differs.
  volatile unsigned char diff = 0;
  for (size_t i = 0; i < kMacSize; ++i) {
    diff = static_cast<unsigned char>(diff | (mac[i] ^ received[i]));
  }
  return diff == 0;
}
}  // namespace

static ATBUS_ERROR_TYPE seal_long_packet_impl(direction from, octets token, long_packet &packet,
                                              const std::string &body, std::vector<unsigned char> &datagram) {
  if (token.size() < kKeySize || !valid_route(from, packet.head) || !valid_body(from, packet.head, packet.body)) {
    return EN_ATBUS_ERR_PARAMS;
  }
  const size_t body_size = body.size();
  if (body_size > kLongPacketLimit || packet.head.ByteSizeLong() > kHeaderLimit) {
    return EN_ATBUS_ERR_INVALID_SIZE;
  }
  auto head = packet.head;
  head.set_body_size(body_size);
  const detail::message_frame_header prefix(head);
  const size_t aad_size = kPrefixSize + prefix.size();
  const size_t unpadded = aad_size + body_size + kTagSize + kMacSize;
  const size_t size = wire_size(head, packet.body, unpadded);
  if (prefix.head_size > kHeaderLimit || unpadded > size || size > kLongPacketLimit) {
    return EN_ATBUS_ERR_INVALID_SIZE;
  }

  crypto::cipher cipher;
  auto result = init_cipher(cipher, crypto::cipher::mode_t::kEncrypt, from, token, head.audp());
  if (result != EN_ATBUS_ERR_SUCCESS) {
    return result;
  }
  std::vector<unsigned char> wire(size + cipher.get_block_size());
  std::memcpy(wire.data(), kPrefix, kPrefixSize);
  std::string plaintext = body;
  if (!prefix.write(wire.data() + kPrefixSize)) {
    return EN_ATBUS_ERR_PACK;
  }
  plaintext.resize(body_size + size - unpadded, '\0');
  size_t encrypted = wire.size() - aad_size;
  if (cipher.encrypt_aead(reinterpret_cast<const unsigned char *>(plaintext.data()), plaintext.size(),
                          wire.data() + aad_size, &encrypted, wire.data(), aad_size) != 0 ||
      encrypted != plaintext.size() + kTagSize) {
    return EN_ATBUS_ERR_CRYPTO_ENCRYPT;
  }
  digest mac;
  if (!long_mac(token, {wire.data(), size - kMacSize}, mac)) {
    return EN_ATBUS_ERR_CRYPTO_ENCRYPT;
  }
  std::memcpy(wire.data() + size - kMacSize, mac.data(), kMacSize);
  wire.resize(size);
  plaintext.resize(body_size);
  packet.body_bytes.swap(plaintext);
  packet.head.set_body_size(body_size);
  datagram.swap(wire);
  return EN_ATBUS_ERR_SUCCESS;
}

ATBUS_MACRO_API ATBUS_ERROR_TYPE seal_long_packet(direction from, octets token, long_packet &packet,
                                                  std::vector<unsigned char> &datagram) {
  std::string body;
  if (packet.body.ByteSizeLong() > kLongPacketLimit) {
    return EN_ATBUS_ERR_INVALID_SIZE;
  }
  if (!packet.body.SerializeToString(&body)) {
    return EN_ATBUS_ERR_PACK;
  }
  return seal_long_packet_impl(from, token, packet, body, datagram);
}

ATBUS_ERROR_TYPE seal_long_packet_bytes(direction from, octets token, long_packet &packet, const std::string &body,
                                        std::vector<unsigned char> &datagram) {
  if (body.size() > kLongPacketLimit || !packet.body.ParseFromString(body)) return EN_ATBUS_ERR_BAD_DATA;
  return seal_long_packet_impl(from, token, packet, body, datagram);
}

ATBUS_MACRO_API ATBUS_ERROR_TYPE open_long_packet(direction from, gsl::span<const std::vector<unsigned char>> tokens,
                                                  octets wire, long_packet &packet, size_t &matched_token) {
  if (wire.size() <= kPrefixSize + 1 + kTagSize + kMacSize || wire.size() > kLongPacketLimit) {
    return EN_ATBUS_ERR_INVALID_SIZE;
  }
  if (std::memcmp(wire.data(), kPrefix, kPrefixSize) != 0) {
    return EN_ATBUS_ERR_UNSUPPORTED_VERSION;
  }
  octets head_bytes;
  const size_t prefix_size = detail::split_message_head(wire.subspan(kPrefixSize), kHeaderLimit, head_bytes);
  const size_t aad_size = kPrefixSize + prefix_size;
  if (prefix_size == 0 || aad_size + kTagSize + kMacSize >= wire.size()) {
    return EN_ATBUS_ERR_INVALID_SIZE;
  }

  // Bound MAC work at the listener before entering here. Only the unique match can trigger AEAD.
  size_t match = tokens.size();
  const auto signed_bytes = wire.first(wire.size() - kMacSize);
  for (size_t i = 0; i < tokens.size(); ++i) {
    digest mac;
    if (tokens[i].size() < kKeySize || !long_mac(tokens[i], signed_bytes, mac)) {
      return EN_ATBUS_ERR_ACCESS_DENY;
    }
    if (matches_mac(mac, wire.data() + signed_bytes.size())) {
      if (match != tokens.size()) {
        return EN_ATBUS_ERR_ACCESS_DENY;
      }
      match = i;
    }
  }
  if (match == tokens.size()) {
    return EN_ATBUS_ERR_ACCESS_DENY;
  }
  long_packet decoded;
  if (!decoded.head.ParseFromArray(head_bytes.data(), static_cast<int>(head_bytes.size())) ||
      !valid_route(from, decoded.head)) {
    return EN_ATBUS_ERR_BAD_DATA;
  }
  crypto::cipher cipher;
  auto result = init_cipher(cipher, crypto::cipher::mode_t::kDecrypt, from, tokens[match], decoded.head.audp());
  if (result != EN_ATBUS_ERR_SUCCESS) {
    return result;
  }
  const auto ciphertext = signed_bytes.subspan(aad_size);
  size_t plain_size = ciphertext.size() - kTagSize + cipher.get_block_size();
  decoded.body_bytes.resize(plain_size);
  if (cipher.decrypt_aead(ciphertext.data(), ciphertext.size(),
                          reinterpret_cast<unsigned char *>(&decoded.body_bytes[0]), &plain_size, wire.data(),
                          aad_size) != 0) {
    return EN_ATBUS_ERR_CRYPTO_DECRYPT;
  }
  if (plain_size != ciphertext.size() - kTagSize || decoded.head.body_size() > plain_size) {
    return EN_ATBUS_ERR_INVALID_SIZE;
  }
  const size_t body_size = static_cast<size_t>(decoded.head.body_size());
  decoded.body_bytes.resize(plain_size);
  if (decoded.body_bytes.find_first_not_of('\0', body_size) != std::string::npos) {
    return EN_ATBUS_ERR_BAD_DATA;
  }
  decoded.body_bytes.resize(body_size);
  if (!decoded.body.ParseFromString(decoded.body_bytes) || !valid_body(from, decoded.head, decoded.body) ||
      wire_size(decoded.head, decoded.body, aad_size + body_size + kTagSize + kMacSize) != wire.size()) {
    return EN_ATBUS_ERR_BAD_DATA;
  }
  packet = std::move(decoded);
  matched_token = match;
  return EN_ATBUS_ERR_SUCCESS;
}

}  // namespace audp
}  // namespace channel
ATBUS_MACRO_NAMESPACE_END
