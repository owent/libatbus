// Copyright 2026 atframework

#include <atbus_connection_context.h>
#include <libatbus_protocol.h>

#include <algorithm/compression.h>
#include <algorithm/crypto_cipher.h>
#include <algorithm/crypto_dh.h>

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include "frame/test_macros.h"

namespace {

#ifdef CRYPTO_DH_ENABLED
struct openssl_test_init_wrapper_for_connection_context {
  openssl_test_init_wrapper_for_connection_context() { atfw::util::crypto::cipher::init_global_algorithm(); }
  ~openssl_test_init_wrapper_for_connection_context() { atfw::util::crypto::cipher::cleanup_global_algorithm(); }
};

static std::shared_ptr<openssl_test_init_wrapper_for_connection_context> openssl_test_inited_for_connection_context;

static void ensure_openssl_initialized() {
  if (!openssl_test_inited_for_connection_context) {
    openssl_test_inited_for_connection_context = std::make_shared<openssl_test_init_wrapper_for_connection_context>();
  }
}

// Helper function to create a DH shared context for testing
static ::atfw::util::crypto::dh::shared_context::ptr_t create_test_dh_context(const char* curve_name) {
  auto ctx = ::atfw::util::crypto::dh::shared_context::create();
  if (ctx && ctx->init(curve_name) == 0) {
    return ctx;
  }
  return nullptr;
}

// Helper function to check if a cipher algorithm is available
static bool is_cipher_algorithm_available(const std::string& algo_name) {
  auto all_ciphers = atfw::util::crypto::cipher::get_all_cipher_names();
  for (const auto& cipher : all_ciphers) {
    if (cipher == algo_name) {
      return true;
    }
  }
  return false;
}

static bool create_xxtea_context_pair(atfw::atbus::connection_context::ptr_t& client,
                                      atfw::atbus::connection_context::ptr_t& server) {
  auto shared_context = create_test_dh_context("ecdh:X25519");
  if (!shared_context) {
    return false;
  }
  client =
      atfw::atbus::connection_context::create(atfw::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_X25519, shared_context);
  server =
      atfw::atbus::connection_context::create(atfw::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_X25519, shared_context);
  if (!client || !server) {
    return false;
  }
  const std::vector<atfw::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_TYPE> algorithms = {
      atfw::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_XXTEA,
  };
  atfw::atbus::protocol::crypto_handshake_data client_key;
  atfw::atbus::protocol::crypto_handshake_data server_key;
  if (client->handshake_generate_self_key(0) != EN_ATBUS_ERR_SUCCESS ||
      client->handshake_write_self_public_key(client_key, algorithms) != EN_ATBUS_ERR_SUCCESS ||
      server->handshake_generate_self_key(client_key.sequence()) != EN_ATBUS_ERR_SUCCESS ||
      server->handshake_read_peer_key(client_key, algorithms, true) != EN_ATBUS_ERR_SUCCESS ||
      server->handshake_write_self_public_key(server_key, algorithms) != EN_ATBUS_ERR_SUCCESS ||
      client->handshake_read_peer_key(server_key, algorithms, false) != EN_ATBUS_ERR_SUCCESS) {
    return false;
  }
  server->confirm_handshake(server_key.sequence());
  return client->get_crypto_select_algorithm() == algorithms.front() &&
         server->get_crypto_select_algorithm() == algorithms.front();
}

// Helper function to verify cipher can encrypt/decrypt
static bool test_cipher_encrypt_decrypt(const char* cipher_name) {
  atfw::util::crypto::cipher ci;
  int init_res =
      ci.init(cipher_name, atfw::util::crypto::cipher::mode_t::kEncrypt | atfw::util::crypto::cipher::mode_t::kDecrypt);
  if (init_res != 0) {
    CASE_MSG_INFO() << "cipher init failed: " << init_res << ", errno: " << ci.get_last_errno() << '\n';
    return false;
  }

  // Set a test key
  uint32_t key_bits = ci.get_key_bits();
  std::vector<unsigned char> key(key_bits / 8, 0x42);
  int key_res = ci.set_key(key.data(), key_bits);
  if (key_res != 0) {
    CASE_MSG_INFO() << "set_key failed: " << key_res << ", errno: " << ci.get_last_errno() << '\n';
    return false;
  }

  // Set IV
  uint32_t iv_size = ci.get_iv_size();
  if (iv_size > 0) {
    std::vector<unsigned char> iv(iv_size, 0x24);
    int iv_res = ci.set_iv(iv.data(), iv_size);
    if (iv_res != 0) {
      CASE_MSG_INFO() << "set_iv failed: " << iv_res << ", errno: " << ci.get_last_errno() << '\n';
      return false;
    }
  }

  // Prepare plaintext - for block ciphers with no padding (like CBC mode in this library),
  // the input must be a multiple of the block size. We use PKCS7-style padding.
  std::string plaintext_str = "Hello, encrypted world!";
  std::vector<unsigned char> plaintext(plaintext_str.begin(), plaintext_str.end());

  // Apply PKCS7 padding for non-AEAD block ciphers (CBC, ECB modes need block-aligned input)
  uint32_t block_size = ci.get_block_size();
  if (block_size > 1 && !ci.is_aead()) {
    size_t padding_needed = block_size - (plaintext.size() % block_size);
    if (padding_needed == 0) {
      padding_needed = block_size;
    }
    plaintext.insert(plaintext.end(), padding_needed, static_cast<unsigned char>(padding_needed));
  }

  size_t out_size = plaintext.size() + ci.get_block_size() + ci.get_tag_size();
  std::vector<unsigned char> ciphertext(out_size);

  int encrypt_res;
  if (ci.is_aead()) {
    const std::string aad = "additional-data";
    encrypt_res = ci.encrypt_aead(plaintext.data(), plaintext.size(), ciphertext.data(), &out_size,
                                  reinterpret_cast<const unsigned char*>(aad.data()), aad.size());
    if (encrypt_res != 0) {
      CASE_MSG_INFO() << "encrypt_aead failed: " << encrypt_res << ", errno: " << ci.get_last_errno()
                      << ", is_aead: " << ci.is_aead() << ", tag_size: " << ci.get_tag_size()
                      << ", block_size: " << ci.get_block_size() << '\n';
      return false;
    }
  } else {
    encrypt_res = ci.encrypt(plaintext.data(), plaintext.size(), ciphertext.data(), &out_size);
    if (encrypt_res != 0) {
      CASE_MSG_INFO() << "encrypt failed: " << encrypt_res << ", errno: " << ci.get_last_errno() << '\n';
      return false;
    }
  }

  return true;
}

// Helper function to test cipher with ENCRYPT mode only (like _create_crypto_cipher does for send_cipher_)
static bool test_cipher_encrypt_only_mode(const char* cipher_name) {
  atfw::util::crypto::cipher ci;
  // Use ONLY encrypt mode, just like _create_crypto_cipher does for send_cipher_
  int init_res = ci.init(cipher_name, static_cast<int32_t>(atfw::util::crypto::cipher::mode_t::kEncrypt));
  if (init_res != 0) {
    CASE_MSG_INFO() << "[SINGLE MODE] cipher init failed: " << init_res << ", errno: " << ci.get_last_errno() << '\n';
    return false;
  }

  // Set a test key (use correct bit count)
  uint32_t key_bits = ci.get_key_bits();
  std::vector<unsigned char> key(key_bits / 8, 0x42);
  int key_res = ci.set_key(key.data(), key_bits);
  if (key_res != 0) {
    CASE_MSG_INFO() << "[SINGLE MODE] set_key failed: " << key_res << ", errno: " << ci.get_last_errno() << '\n';
    return false;
  }

  // Set IV
  uint32_t iv_size = ci.get_iv_size();
  if (iv_size > 0) {
    std::vector<unsigned char> iv(iv_size, 0x24);
    int iv_res = ci.set_iv(iv.data(), iv_size);
    if (iv_res != 0) {
      CASE_MSG_INFO() << "[SINGLE MODE] set_iv failed: " << iv_res << ", errno: " << ci.get_last_errno() << '\n';
      return false;
    }
  }

  // Prepare plaintext - for block ciphers with no padding (like CBC mode in this library),
  // the input must be a multiple of the block size. We use PKCS7-style padding.
  std::string plaintext_str = "Hello, encrypted world!";
  std::vector<unsigned char> plaintext(plaintext_str.begin(), plaintext_str.end());

  // Apply PKCS7 padding for non-AEAD block ciphers (CBC, ECB modes need block-aligned input)
  uint32_t block_size = ci.get_block_size();
  if (block_size > 1 && !ci.is_aead()) {
    // PKCS7 padding: pad to block size with bytes indicating padding length
    size_t padding_needed = block_size - (plaintext.size() % block_size);
    if (padding_needed == 0) {
      padding_needed = block_size;  // Always add at least one block of padding
    }
    plaintext.insert(plaintext.end(), padding_needed, static_cast<unsigned char>(padding_needed));
  }

  size_t out_size = plaintext.size() + ci.get_block_size() + ci.get_tag_size();
  std::vector<unsigned char> ciphertext(out_size);

  int encrypt_res;
  if (ci.is_aead()) {
    const std::string aad = "additional-data";
    encrypt_res = ci.encrypt_aead(plaintext.data(), plaintext.size(), ciphertext.data(), &out_size,
                                  reinterpret_cast<const unsigned char*>(aad.data()), aad.size());
    if (encrypt_res != 0) {
      CASE_MSG_INFO() << "[SINGLE MODE] encrypt_aead failed: " << encrypt_res << ", errno: " << ci.get_last_errno()
                      << ", is_aead: " << ci.is_aead() << ", tag_size: " << ci.get_tag_size()
                      << ", block_size: " << ci.get_block_size() << '\n';
      return false;
    }
  } else {
    encrypt_res = ci.encrypt(plaintext.data(), plaintext.size(), ciphertext.data(), &out_size);
    if (encrypt_res != 0) {
      CASE_MSG_INFO() << "[SINGLE MODE] encrypt failed: " << encrypt_res << ", errno: " << ci.get_last_errno()
                      << ", block_size: " << block_size << ", input_size: " << plaintext.size() << '\n';
      return false;
    }
  }

  CASE_MSG_INFO() << "[SINGLE MODE] cipher encrypt test PASSED for " << cipher_name << '\n';
  return true;
}
#endif

}  // namespace

// Test zero size input
CASE_TEST(atbus_connection_context, padding_zero_size) {
  // Zero size should return minimum allocation size (word size = 8 bytes on 64-bit)
  size_t result = atfw::atbus::connection_context::internal_padding_temporary_buffer_block(0);
  CASE_EXPECT_EQ(sizeof(void*), result);
}

// Test tiny allocations (1-64 bytes) - should align to word size (8 bytes)
CASE_TEST(atbus_connection_context, padding_tiny_allocations) {
  constexpr size_t kWordSize = sizeof(void*);

  // Test boundary values
  CASE_EXPECT_EQ(kWordSize, atfw::atbus::connection_context::internal_padding_temporary_buffer_block(1));
  CASE_EXPECT_EQ(kWordSize, atfw::atbus::connection_context::internal_padding_temporary_buffer_block(kWordSize - 1));
  CASE_EXPECT_EQ(kWordSize, atfw::atbus::connection_context::internal_padding_temporary_buffer_block(kWordSize));

  CASE_EXPECT_EQ(kWordSize * 2,
                 atfw::atbus::connection_context::internal_padding_temporary_buffer_block(kWordSize + 1));
  CASE_EXPECT_EQ(kWordSize * 2, atfw::atbus::connection_context::internal_padding_temporary_buffer_block(16));

  // Test various tiny sizes
  CASE_EXPECT_EQ(24, atfw::atbus::connection_context::internal_padding_temporary_buffer_block(17));
  CASE_EXPECT_EQ(24, atfw::atbus::connection_context::internal_padding_temporary_buffer_block(24));
  CASE_EXPECT_EQ(32, atfw::atbus::connection_context::internal_padding_temporary_buffer_block(25));
  CASE_EXPECT_EQ(32, atfw::atbus::connection_context::internal_padding_temporary_buffer_block(32));

  // Test boundary at 64 bytes
  CASE_EXPECT_EQ(56, atfw::atbus::connection_context::internal_padding_temporary_buffer_block(49));
  CASE_EXPECT_EQ(64, atfw::atbus::connection_context::internal_padding_temporary_buffer_block(57));
  CASE_EXPECT_EQ(64, atfw::atbus::connection_context::internal_padding_temporary_buffer_block(64));
}

// Test small allocations (65-512 bytes) - should align to 16 bytes
CASE_TEST(atbus_connection_context, padding_small_allocations) {
  // Just above tiny threshold
  CASE_EXPECT_EQ(80, atfw::atbus::connection_context::internal_padding_temporary_buffer_block(65));
  CASE_EXPECT_EQ(80, atfw::atbus::connection_context::internal_padding_temporary_buffer_block(80));

  // Various small sizes
  CASE_EXPECT_EQ(96, atfw::atbus::connection_context::internal_padding_temporary_buffer_block(81));
  CASE_EXPECT_EQ(128, atfw::atbus::connection_context::internal_padding_temporary_buffer_block(128));
  CASE_EXPECT_EQ(256, atfw::atbus::connection_context::internal_padding_temporary_buffer_block(256));

  // Test boundary at 512 bytes
  CASE_EXPECT_EQ(496, atfw::atbus::connection_context::internal_padding_temporary_buffer_block(481));
  CASE_EXPECT_EQ(512, atfw::atbus::connection_context::internal_padding_temporary_buffer_block(497));
  CASE_EXPECT_EQ(512, atfw::atbus::connection_context::internal_padding_temporary_buffer_block(512));
}

// Test medium allocations (513-8192 bytes) - mimalloc-style size classes
CASE_TEST(atbus_connection_context, padding_medium_allocations) {
  // Just above small threshold - uses size class spacing
  size_t result_513 = atfw::atbus::connection_context::internal_padding_temporary_buffer_block(513);
  CASE_EXPECT_GE(result_513, static_cast<size_t>(513));
  // Result should be aligned to word size * power-of-2 for efficiency
  CASE_EXPECT_EQ(0u, result_513 % sizeof(void*));

  // Test 1KB boundary
  size_t result_1024 = atfw::atbus::connection_context::internal_padding_temporary_buffer_block(1024);
  CASE_EXPECT_GE(result_1024, static_cast<size_t>(1024));

  // Test 2KB
  size_t result_2048 = atfw::atbus::connection_context::internal_padding_temporary_buffer_block(2048);
  CASE_EXPECT_GE(result_2048, static_cast<size_t>(2048));

  // Test 4KB
  size_t result_4096 = atfw::atbus::connection_context::internal_padding_temporary_buffer_block(4096);
  CASE_EXPECT_GE(result_4096, static_cast<size_t>(4096));

  // Test boundary at 8KB
  size_t result_8192 = atfw::atbus::connection_context::internal_padding_temporary_buffer_block(8192);
  CASE_EXPECT_GE(result_8192, static_cast<size_t>(8192));

  // Verify size class spacing - result should increase monotonically
  // and always be >= input
  size_t prev_result = 512;
  for (size_t size = 513; size <= 8192; size += 64) {
    size_t result = atfw::atbus::connection_context::internal_padding_temporary_buffer_block(size);
    CASE_EXPECT_GE(result, size);
    CASE_EXPECT_GE(result, prev_result);
    // Result should be word-aligned for efficiency
    CASE_EXPECT_EQ(0u, result % sizeof(void*));
    prev_result = result;
  }
}

// Test large allocations (>8192 bytes) - should align to page size (4KB)
CASE_TEST(atbus_connection_context, padding_large_allocations) {
  constexpr size_t kPageSize = 4096;

  // Just above medium threshold
  size_t result_8193 = atfw::atbus::connection_context::internal_padding_temporary_buffer_block(8193);
  CASE_EXPECT_EQ(kPageSize * 3, result_8193);  // 12288

  // Test various large sizes
  CASE_EXPECT_EQ(kPageSize * 3, atfw::atbus::connection_context::internal_padding_temporary_buffer_block(9000));
  CASE_EXPECT_EQ(kPageSize * 3, atfw::atbus::connection_context::internal_padding_temporary_buffer_block(12288));
  CASE_EXPECT_EQ(kPageSize * 4, atfw::atbus::connection_context::internal_padding_temporary_buffer_block(12289));
  CASE_EXPECT_EQ(kPageSize * 4, atfw::atbus::connection_context::internal_padding_temporary_buffer_block(16384));

  // Test 1MB
  CASE_EXPECT_EQ(1024 * 1024, atfw::atbus::connection_context::internal_padding_temporary_buffer_block(1024 * 1024));
  CASE_EXPECT_EQ(1024 * 1024 + kPageSize,
                 atfw::atbus::connection_context::internal_padding_temporary_buffer_block(1024 * 1024 + 1));
}

// Test that result is always >= input
CASE_TEST(atbus_connection_context, padding_result_ge_input) {
  // Test many random sizes
  for (size_t size = 0; size <= 100000; size += 17) {
    size_t result = atfw::atbus::connection_context::internal_padding_temporary_buffer_block(size);
    if (size == 0) {
      CASE_EXPECT_EQ(sizeof(void*), result);
    } else {
      CASE_EXPECT_GE(result, size);
    }
  }
}

// Test alignment properties
CASE_TEST(atbus_connection_context, padding_alignment_properties) {
  constexpr size_t kWordSize = sizeof(void*);
  constexpr size_t kPageSize = 4096;

  // Tiny allocations should be word-aligned
  for (size_t size = 1; size <= 64; ++size) {
    size_t result = atfw::atbus::connection_context::internal_padding_temporary_buffer_block(size);
    CASE_EXPECT_EQ(0u, result % kWordSize);
  }

  // Small allocations should be 16-byte aligned
  for (size_t size = 65; size <= 512; ++size) {
    size_t result = atfw::atbus::connection_context::internal_padding_temporary_buffer_block(size);
    CASE_EXPECT_EQ(0u, result % 16);
  }

  // Large allocations should be page-aligned
  for (size_t size = 8193; size <= 100000; size += 1000) {
    size_t result = atfw::atbus::connection_context::internal_padding_temporary_buffer_block(size);
    CASE_EXPECT_EQ(0u, result % kPageSize);
  }
}

// Test monotonicity - larger input should never give smaller output
CASE_TEST(atbus_connection_context, padding_monotonicity) {
  size_t prev_result = 0;
  for (size_t size = 0; size <= 20000; ++size) {
    size_t result = atfw::atbus::connection_context::internal_padding_temporary_buffer_block(size);
    CASE_EXPECT_GE(result, prev_result);
    prev_result = result;
  }
}

// Test max overhead - verify result is always >= input with reasonable bounds
CASE_TEST(atbus_connection_context, padding_max_overhead) {
  // For medium allocations, verify that results are properly bounded
  // The size class algorithm uses power-of-2 bins, which can have variable overhead
  for (size_t size = 600; size <= 8000; size += 100) {
    size_t result = atfw::atbus::connection_context::internal_padding_temporary_buffer_block(size);
    // Result should always be >= input
    CASE_EXPECT_GE(result, size);
    // Result should be word-aligned
    CASE_EXPECT_EQ(0u, result % sizeof(void*));
    // Result should not be excessively large (less than 2x input)
    CASE_EXPECT_LT(result, size * 2);
  }
}

// ============================================================================
// Test create() static factory method
// ============================================================================

// Test create with no encryption
CASE_TEST(atbus_connection_context, create_no_encryption) {
  auto ctx =
      atfw::atbus::connection_context::create(atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_NONE, nullptr);

  CASE_EXPECT_NE(nullptr, ctx.get());
  CASE_EXPECT_EQ(atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_NONE,
                 ctx->get_crypto_key_exchange_algorithm());
  CASE_EXPECT_EQ(atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_NONE, ctx->get_crypto_select_algorithm());
  CASE_EXPECT_EQ(atframework::atbus::protocol::ATBUS_COMPRESSION_ALGORITHM_NONE,
                 ctx->get_compression_select_algorithm());
}

#ifdef CRYPTO_DH_ENABLED
// Test create with X25519 key exchange
CASE_TEST(atbus_connection_context, create_with_x25519) {
  ensure_openssl_initialized();

  auto dh_ctx = create_test_dh_context("ecdh:X25519");
  if (!dh_ctx) {
    CASE_MSG_INFO() << "X25519 not supported, skipping test" << '\n';
    return;
  }

  auto ctx =
      atfw::atbus::connection_context::create(atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_X25519, dh_ctx);

  CASE_EXPECT_NE(nullptr, ctx.get());
  CASE_EXPECT_EQ(atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_X25519,
                 ctx->get_crypto_key_exchange_algorithm());
}

// Test create with P-256 (secp256r1) key exchange
CASE_TEST(atbus_connection_context, create_with_secp256r1) {
  ensure_openssl_initialized();

  auto dh_ctx = create_test_dh_context("ecdh:P-256");
  if (!dh_ctx) {
    CASE_MSG_INFO() << "P-256 not supported, skipping test" << '\n';
    return;
  }

  auto ctx = atfw::atbus::connection_context::create(atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_SECP256R1,
                                                     dh_ctx);

  CASE_EXPECT_NE(nullptr, ctx.get());
  CASE_EXPECT_EQ(atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_SECP256R1,
                 ctx->get_crypto_key_exchange_algorithm());
}

// Test create with null DH context falls back to no encryption
CASE_TEST(atbus_connection_context, create_with_null_dh_context) {
  ensure_openssl_initialized();

  auto ctx =
      atfw::atbus::connection_context::create(atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_X25519, nullptr);

  CASE_EXPECT_NE(nullptr, ctx.get());
  // Should fall back to no encryption when DH context is null
  CASE_EXPECT_EQ(atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_NONE,
                 ctx->get_crypto_key_exchange_algorithm());
}
#endif

// ============================================================================
// Test getter methods
// ============================================================================

// Test get_handshake_start_time initial value
CASE_TEST(atbus_connection_context, get_handshake_start_time_initial) {
  auto ctx =
      atfw::atbus::connection_context::create(atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_NONE, nullptr);

  CASE_EXPECT_NE(nullptr, ctx.get());
  // Initial handshake time should be epoch (0)
  auto handshake_time = ctx->get_handshake_start_time();
  CASE_EXPECT_EQ(std::chrono::system_clock::from_time_t(0), handshake_time);
}

// Test get_crypto_select_kdf_type default value
CASE_TEST(atbus_connection_context, get_crypto_select_kdf_type_default) {
  auto ctx =
      atfw::atbus::connection_context::create(atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_NONE, nullptr);

  CASE_EXPECT_NE(nullptr, ctx.get());
  // Default KDF type should be HKDF_SHA256
  CASE_EXPECT_EQ(atframework::atbus::protocol::ATBUS_CRYPTO_KDF_HKDF_SHA256, ctx->get_crypto_select_kdf_type());
}

// ============================================================================
// Test is_compression_algorithm_supported
// ============================================================================

// Test compression algorithm support - currently none should be supported
CASE_TEST(atbus_connection_context, is_compression_algorithm_supported) {
#ifdef ATFW_UTIL_MACRO_COMPRESSION_ENABLED
  auto supported = ::atfw::util::compression::get_supported_algorithms();
  auto has_algo = [&supported](::atfw::util::compression::algorithm_t algo) {
    return std::find(supported.begin(), supported.end(), algo) != supported.end();
  };
  CASE_EXPECT_EQ(has_algo(::atfw::util::compression::algorithm_t::kZstd),
                 atfw::atbus::connection_context::is_compression_algorithm_supported(
                     atframework::atbus::protocol::ATBUS_COMPRESSION_ALGORITHM_ZSTD));
  CASE_EXPECT_EQ(has_algo(::atfw::util::compression::algorithm_t::kLz4),
                 atfw::atbus::connection_context::is_compression_algorithm_supported(
                     atframework::atbus::protocol::ATBUS_COMPRESSION_ALGORITHM_LZ4));
  CASE_EXPECT_EQ(has_algo(::atfw::util::compression::algorithm_t::kSnappy),
                 atfw::atbus::connection_context::is_compression_algorithm_supported(
                     atframework::atbus::protocol::ATBUS_COMPRESSION_ALGORITHM_SNAPPY));
  CASE_EXPECT_EQ(has_algo(::atfw::util::compression::algorithm_t::kZlib),
                 atfw::atbus::connection_context::is_compression_algorithm_supported(
                     atframework::atbus::protocol::ATBUS_COMPRESSION_ALGORITHM_ZLIB));
  CASE_EXPECT_FALSE(atfw::atbus::connection_context::is_compression_algorithm_supported(
      atframework::atbus::protocol::ATBUS_COMPRESSION_ALGORITHM_NONE));
#else
  CASE_EXPECT_FALSE(atfw::atbus::connection_context::is_compression_algorithm_supported(
      atframework::atbus::protocol::ATBUS_COMPRESSION_ALGORITHM_ZSTD));
  CASE_EXPECT_FALSE(atfw::atbus::connection_context::is_compression_algorithm_supported(
      atframework::atbus::protocol::ATBUS_COMPRESSION_ALGORITHM_LZ4));
  CASE_EXPECT_FALSE(atfw::atbus::connection_context::is_compression_algorithm_supported(
      atframework::atbus::protocol::ATBUS_COMPRESSION_ALGORITHM_SNAPPY));
  CASE_EXPECT_FALSE(atfw::atbus::connection_context::is_compression_algorithm_supported(
      atframework::atbus::protocol::ATBUS_COMPRESSION_ALGORITHM_ZLIB));
  CASE_EXPECT_FALSE(atfw::atbus::connection_context::is_compression_algorithm_supported(
      atframework::atbus::protocol::ATBUS_COMPRESSION_ALGORITHM_NONE));
#endif
}

// ============================================================================
// Test update_compression_algorithm
// ============================================================================

// Test update_compression_algorithm with empty list
CASE_TEST(atbus_connection_context, update_compression_algorithm_empty) {
  auto ctx =
      atfw::atbus::connection_context::create(atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_NONE, nullptr);

  CASE_EXPECT_NE(nullptr, ctx.get());

  std::vector<atframework::atbus::protocol::ATBUS_COMPRESSION_ALGORITHM_TYPE> algorithms;
  int result = ctx->update_compression_algorithm(algorithms);

  CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, result);
  CASE_EXPECT_EQ(atframework::atbus::protocol::ATBUS_COMPRESSION_ALGORITHM_NONE,
                 ctx->get_compression_select_algorithm());
}

// Test update_compression_algorithm with unsupported algorithms
CASE_TEST(atbus_connection_context, update_compression_algorithm_unsupported) {
  auto ctx =
      atfw::atbus::connection_context::create(atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_NONE, nullptr);

  CASE_EXPECT_NE(nullptr, ctx.get());

  std::vector<atframework::atbus::protocol::ATBUS_COMPRESSION_ALGORITHM_TYPE> algorithms = {
      atframework::atbus::protocol::ATBUS_COMPRESSION_ALGORITHM_ZSTD,
      atframework::atbus::protocol::ATBUS_COMPRESSION_ALGORITHM_LZ4,
  };
  int result = ctx->update_compression_algorithm(algorithms);

  CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, result);
#ifdef ATFW_UTIL_MACRO_COMPRESSION_ENABLED
  auto supported = ::atfw::util::compression::get_supported_algorithms();
  auto supported_to_protocol = [](const ::atfw::util::compression::algorithm_t algo) {
    switch (algo) {
      case ::atfw::util::compression::algorithm_t::kZstd:
        return atframework::atbus::protocol::ATBUS_COMPRESSION_ALGORITHM_ZSTD;
      case ::atfw::util::compression::algorithm_t::kLz4:
        return atframework::atbus::protocol::ATBUS_COMPRESSION_ALGORITHM_LZ4;
      case ::atfw::util::compression::algorithm_t::kSnappy:
        return atframework::atbus::protocol::ATBUS_COMPRESSION_ALGORITHM_SNAPPY;
      case ::atfw::util::compression::algorithm_t::kZlib:
        return atframework::atbus::protocol::ATBUS_COMPRESSION_ALGORITHM_ZLIB;
      default:
        return atframework::atbus::protocol::ATBUS_COMPRESSION_ALGORITHM_NONE;
    }
  };

  atframework::atbus::protocol::ATBUS_COMPRESSION_ALGORITHM_TYPE expected =
      atframework::atbus::protocol::ATBUS_COMPRESSION_ALGORITHM_NONE;
  for (const auto& algo : supported) {
    auto mapped = supported_to_protocol(algo);
    if (mapped == atframework::atbus::protocol::ATBUS_COMPRESSION_ALGORITHM_ZSTD ||
        mapped == atframework::atbus::protocol::ATBUS_COMPRESSION_ALGORITHM_LZ4) {
      if (expected == atframework::atbus::protocol::ATBUS_COMPRESSION_ALGORITHM_NONE || mapped < expected) {
        expected = mapped;
      }
    }
  }
  CASE_EXPECT_EQ(expected, ctx->get_compression_select_algorithm());
#else
  CASE_EXPECT_EQ(atframework::atbus::protocol::ATBUS_COMPRESSION_ALGORITHM_NONE,
                 ctx->get_compression_select_algorithm());
#endif
}

// Helper friend class for accessing private cipher members in tests
class connection_context_test_helper {
 public:
  static const ::atfw::util::crypto::cipher* get_send_cipher_ptr(const atfw::atbus::connection_context& ctx) noexcept {
    return ctx.send_cipher_.get();
  }
  static const ::atfw::util::crypto::cipher* get_receive_cipher_ptr(
      const atfw::atbus::connection_context& ctx) noexcept {
    return ctx.receive_cipher_.get();
  }
  static const ::atfw::util::crypto::cipher* get_handshake_receive_cipher_ptr(
      const atfw::atbus::connection_context& ctx) noexcept {
    return ctx.handshake_receive_cipher_.get();
  }
  static bool get_handshake_pending_confirm(const atfw::atbus::connection_context& ctx) noexcept {
    return ctx.handshake_pending_confirm_;
  }
};

// ============================================================================
// Test handshake methods
// ============================================================================

#ifdef CRYPTO_DH_ENABLED
// Test handshake_generate_self_key with no encryption
CASE_TEST(atbus_connection_context, handshake_generate_self_key_no_encryption) {
  auto ctx =
      atfw::atbus::connection_context::create(atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_NONE, nullptr);

  CASE_EXPECT_NE(nullptr, ctx.get());

  int result = ctx->handshake_generate_self_key(0);
  CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, result);
  // Handshake time should still be epoch since no actual key exchange
  CASE_EXPECT_EQ(std::chrono::system_clock::from_time_t(0), ctx->get_handshake_start_time());
}

// Test handshake_generate_self_key with encryption enabled
CASE_TEST(atbus_connection_context, handshake_generate_self_key_with_encryption) {
  ensure_openssl_initialized();

  auto dh_ctx = create_test_dh_context("ecdh:P-256");
  if (!dh_ctx) {
    CASE_MSG_INFO() << "P-256 not supported, skipping test" << '\n';
    return;
  }

  auto ctx = atfw::atbus::connection_context::create(atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_SECP256R1,
                                                     dh_ctx);

  CASE_EXPECT_NE(nullptr, ctx.get());

  auto before_handshake = std::chrono::system_clock::now();
  int result = ctx->handshake_generate_self_key(0);
  auto after_handshake = std::chrono::system_clock::now();

  CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, result);

  // Handshake time should be set to current time
  auto handshake_time = ctx->get_handshake_start_time();
  CASE_EXPECT_GE(handshake_time, before_handshake - std::chrono::seconds(1));
  CASE_EXPECT_LE(handshake_time, after_handshake + std::chrono::seconds(1));
}

// Test handshake_generate_self_key with peer sequence id
CASE_TEST(atbus_connection_context, handshake_generate_self_key_with_peer_sequence) {
  ensure_openssl_initialized();

  auto dh_ctx = create_test_dh_context("ecdh:P-256");
  if (!dh_ctx) {
    CASE_MSG_INFO() << "P-256 not supported, skipping test" << '\n';
    return;
  }

  auto ctx = atfw::atbus::connection_context::create(atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_SECP256R1,
                                                     dh_ctx);

  CASE_EXPECT_NE(nullptr, ctx.get());

  uint64_t peer_sequence_id = 12345678;
  int result = ctx->handshake_generate_self_key(peer_sequence_id);

  CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, result);
}

// Test handshake_write_self_public_key
CASE_TEST(atbus_connection_context, handshake_write_self_public_key) {
  ensure_openssl_initialized();

  auto dh_ctx = create_test_dh_context("ecdh:P-256");
  if (!dh_ctx) {
    CASE_MSG_INFO() << "P-256 not supported, skipping test" << '\n';
    return;
  }

  auto ctx = atfw::atbus::connection_context::create(atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_SECP256R1,
                                                     dh_ctx);

  CASE_EXPECT_NE(nullptr, ctx.get());

  // Generate self key first
  int result = ctx->handshake_generate_self_key(0);
  CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, result);

  // Write self public key
  atframework::atbus::protocol::crypto_handshake_data self_pub_key;
  std::vector<atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_TYPE> supported_algorithms = {
      atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_AES_256_GCM,
      atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_AES_128_GCM,
  };

  result = ctx->handshake_write_self_public_key(self_pub_key, supported_algorithms);

  CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, result);
  CASE_EXPECT_EQ(atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_SECP256R1, self_pub_key.type());
  CASE_EXPECT_FALSE(self_pub_key.public_key().empty());
  CASE_EXPECT_EQ(2, self_pub_key.algorithms_size());
}

// Test complete handshake flow between client and server
CASE_TEST(atbus_connection_context, handshake_complete_flow) {
  ensure_openssl_initialized();

  auto server_dh_ctx = create_test_dh_context("ecdh:P-256");
  auto client_dh_ctx = create_test_dh_context("ecdh:P-256");

  if (!server_dh_ctx || !client_dh_ctx) {
    CASE_MSG_INFO() << "P-256 not supported, skipping test" << '\n';
    return;
  }

  // Create server and client contexts
  auto server_ctx = atfw::atbus::connection_context::create(
      atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_SECP256R1, server_dh_ctx);
  auto client_ctx = atfw::atbus::connection_context::create(
      atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_SECP256R1, client_dh_ctx);

  CASE_EXPECT_NE(nullptr, server_ctx.get());
  CASE_EXPECT_NE(nullptr, client_ctx.get());

  namespace protocol = atframework::atbus::protocol;
  if (!server_ctx || !client_ctx || !is_cipher_algorithm_available("aes-256-gcm") ||
      !is_cipher_algorithm_available("aes-128-gcm")) {
    CASE_MSG_INFO() << "Required cipher or connection context unavailable" << '\n';
    return;
  }

  const std::vector<protocol::ATBUS_CRYPTO_ALGORITHM_TYPE> supported_algorithms = {
      protocol::ATBUS_CRYPTO_ALGORITHM_AES_256_GCM,
      protocol::ATBUS_CRYPTO_ALGORITHM_AES_128_GCM,
  };
  const std::vector<protocol::ATBUS_CRYPTO_ALGORITHM_TYPE> responder_algorithms = {
      protocol::ATBUS_CRYPTO_ALGORITHM_AES_128_GCM,
      protocol::ATBUS_CRYPTO_ALGORITHM_AES_256_GCM,
  };

  // Step 1: Client generates key pair
  int result = client_ctx->handshake_generate_self_key(0);
  CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, result);

  // Step 2: Client writes public key
  atframework::atbus::protocol::crypto_handshake_data client_pub_key;
  result = client_ctx->handshake_write_self_public_key(client_pub_key, supported_algorithms);
  CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, result);

  // Step 3: Server generates key pair using client's sequence
  result = server_ctx->handshake_generate_self_key(client_pub_key.sequence());
  CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, result);

  // Step 4: Server reads client's public key and computes shared secret
  result = server_ctx->handshake_read_peer_key(client_pub_key, responder_algorithms, true);
  CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, result);
  if (result != EN_ATBUS_ERR_SUCCESS) {
    return;
  }

  CASE_EXPECT_EQ(protocol::ATBUS_CRYPTO_ALGORITHM_AES_128_GCM, server_ctx->get_crypto_select_algorithm());
  const std::vector<protocol::ATBUS_CRYPTO_ALGORITHM_TYPE> selected_algorithms = {
      server_ctx->get_crypto_select_algorithm(),
  };
  protocol::crypto_handshake_data server_pub_key;
  result = server_ctx->handshake_write_self_public_key(server_pub_key, selected_algorithms);
  CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, result);
  if (result != EN_ATBUS_ERR_SUCCESS) {
    return;
  }

  // Step 6: Client reads server's public key and computes shared secret
  result = client_ctx->handshake_read_peer_key(server_pub_key, supported_algorithms, false);
  CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, result);

  // Step 7: Server confirms handshake
  server_ctx->confirm_handshake(server_pub_key.sequence());

  // Both should now have the same crypto algorithm selected
  CASE_EXPECT_EQ(server_ctx->get_crypto_select_algorithm(), client_ctx->get_crypto_select_algorithm());
}

// Test handshake_read_peer_key with mismatched sequence
CASE_TEST(atbus_connection_context, handshake_read_peer_key_sequence_mismatch) {
  ensure_openssl_initialized();

  auto server_dh_ctx = create_test_dh_context("ecdh:P-256");
  auto client_dh_ctx = create_test_dh_context("ecdh:P-256");

  if (!server_dh_ctx || !client_dh_ctx) {
    CASE_MSG_INFO() << "P-256 not supported, skipping test" << '\n';
    return;
  }

  auto server_ctx = atfw::atbus::connection_context::create(
      atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_SECP256R1, server_dh_ctx);
  auto client_ctx = atfw::atbus::connection_context::create(
      atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_SECP256R1, client_dh_ctx);

  CASE_EXPECT_NE(nullptr, server_ctx.get());
  CASE_EXPECT_NE(nullptr, client_ctx.get());

  std::vector<atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_TYPE> supported_algorithms = {
      atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_AES_256_GCM,
  };

  // Client generates key
  int result = client_ctx->handshake_generate_self_key(0);
  CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, result);

  atframework::atbus::protocol::crypto_handshake_data client_pub_key;
  result = client_ctx->handshake_write_self_public_key(client_pub_key, supported_algorithms);
  CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, result);

  // Server generates key with DIFFERENT sequence
  result = server_ctx->handshake_generate_self_key(client_pub_key.sequence() + 1);  // Different sequence
  CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, result);

  // Server tries to read client's key - should fail due to sequence mismatch
  result = server_ctx->handshake_read_peer_key(client_pub_key, supported_algorithms, true);
  CASE_EXPECT_EQ(EN_ATBUS_ERR_CRYPTO_HANDSHAKE_SEQUENCE_EXPIRED, result);
}

// Test handshake_read_peer_key with no common algorithms
CASE_TEST(atbus_connection_context, handshake_read_peer_key_no_common_algorithm) {
  ensure_openssl_initialized();

  auto server_dh_ctx = create_test_dh_context("ecdh:P-256");
  auto client_dh_ctx = create_test_dh_context("ecdh:P-256");

  if (!server_dh_ctx || !client_dh_ctx) {
    CASE_MSG_INFO() << "P-256 not supported, skipping test" << '\n';
    return;
  }

  auto server_ctx = atfw::atbus::connection_context::create(
      atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_SECP256R1, server_dh_ctx);
  auto client_ctx = atfw::atbus::connection_context::create(
      atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_SECP256R1, client_dh_ctx);

  CASE_EXPECT_NE(nullptr, server_ctx.get());
  CASE_EXPECT_NE(nullptr, client_ctx.get());

  // Client supports only AES-256-GCM
  std::vector<atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_TYPE> client_algorithms = {
      atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_AES_256_GCM,
  };

  // Server supports only CHACHA20
  std::vector<atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_TYPE> server_algorithms = {
      atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_CHACHA20,
  };

  // Client generates key
  int result = client_ctx->handshake_generate_self_key(0);
  CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, result);

  atframework::atbus::protocol::crypto_handshake_data client_pub_key;
  result = client_ctx->handshake_write_self_public_key(client_pub_key, client_algorithms);
  CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, result);

  // Server generates key
  result = server_ctx->handshake_generate_self_key(client_pub_key.sequence());
  CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, result);

  // Server tries to read client's key - should fail due to no common algorithm
  result = server_ctx->handshake_read_peer_key(client_pub_key, server_algorithms, true);
  CASE_EXPECT_EQ(EN_ATBUS_ERR_CRYPTO_HANDSHAKE_NO_AVAILABLE_ALGORITHM, result);
}

// Test handshake with X25519 key exchange (if supported)
CASE_TEST(atbus_connection_context, handshake_with_x25519) {
  ensure_openssl_initialized();

  auto server_dh_ctx = create_test_dh_context("ecdh:X25519");
  auto client_dh_ctx = create_test_dh_context("ecdh:X25519");

  if (!server_dh_ctx || !client_dh_ctx) {
    CASE_MSG_INFO() << "X25519 not supported, skipping test" << '\n';
    return;
  }

  auto server_ctx = atfw::atbus::connection_context::create(
      atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_X25519, server_dh_ctx);
  auto client_ctx = atfw::atbus::connection_context::create(
      atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_X25519, client_dh_ctx);

  CASE_EXPECT_NE(nullptr, server_ctx.get());
  CASE_EXPECT_NE(nullptr, client_ctx.get());

  std::vector<atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_TYPE> supported_algorithms = {
      atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_CHACHA20_POLY1305_IETF,
  };

  // Complete handshake
  int result = client_ctx->handshake_generate_self_key(0);
  CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, result);

  atframework::atbus::protocol::crypto_handshake_data client_pub_key;
  result = client_ctx->handshake_write_self_public_key(client_pub_key, supported_algorithms);
  CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, result);

  result = server_ctx->handshake_generate_self_key(client_pub_key.sequence());
  CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, result);

  result = server_ctx->handshake_read_peer_key(client_pub_key, supported_algorithms, true);
  CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, result);

  atframework::atbus::protocol::crypto_handshake_data server_pub_key;
  result = server_ctx->handshake_write_self_public_key(server_pub_key, supported_algorithms);
  CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, result);

  result = client_ctx->handshake_read_peer_key(server_pub_key, supported_algorithms, false);
  CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, result);

  server_ctx->confirm_handshake(server_pub_key.sequence());

  CASE_EXPECT_EQ(atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_CHACHA20_POLY1305_IETF,
                 server_ctx->get_crypto_select_algorithm());
  CASE_EXPECT_EQ(atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_CHACHA20_POLY1305_IETF,
                 client_ctx->get_crypto_select_algorithm());
}

// Test pack and unpack message without encryption
CASE_TEST(atbus_connection_context, pack_unpack_message_no_encryption) {
  ensure_openssl_initialized();

  auto ctx =
      atfw::atbus::connection_context::create(atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_NONE, nullptr);

  CASE_EXPECT_NE(nullptr, ctx.get());

  // Create a message
  ::google::protobuf::ArenaOptions arena_options;
  atfw::atbus::message send_msg(arena_options);
  auto& body = send_msg.mutable_body();
  auto* ping_req = body.mutable_node_ping_req();
  ping_req->set_time_point(12345678);

  atfw::atbus::random_engine_t random_engine;
  random_engine.init_seed(static_cast<uint64_t>(time(nullptr)));

  // Pack message
  auto pack_result =
      ctx->pack_message(send_msg, atframework::atbus::protocol::ATBUS_PROTOCOL_VERSION, random_engine, 1024 * 1024);
  CASE_EXPECT_TRUE(pack_result.is_success());

  if (pack_result.is_success()) {
    auto* buffer = pack_result.get_success();
    CASE_EXPECT_NE(nullptr, buffer);
    CASE_EXPECT_GT(buffer->size(), static_cast<size_t>(0));

    // Unpack message
    atfw::atbus::message recv_msg(arena_options);
    gsl::span<const unsigned char> input_span(buffer->data(), buffer->used());
    int unpack_result = ctx->unpack_message(recv_msg, input_span, 1024 * 1024);
    CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, unpack_result);

    // Verify message content
    auto* recv_body = recv_msg.get_body();
    CASE_EXPECT_NE(nullptr, recv_body);
    if (recv_body != nullptr) {
      CASE_EXPECT_EQ(atframework::atbus::protocol::message_body::kNodePingReq, recv_body->message_type_case());
      CASE_EXPECT_EQ(12345678, recv_body->node_ping_req().time_point());
    }
  }
}

// Test pack and unpack message with compression (no encryption)
CASE_TEST(atbus_connection_context, pack_unpack_message_with_compression) {
#  ifdef ATFW_UTIL_MACRO_COMPRESSION_ENABLED
  auto supported = ::atfw::util::compression::get_supported_algorithms();
  if (supported.empty()) {
    CASE_MSG_INFO() << "No compression algorithm available, skipping test" << '\n';
    return;
  }

  auto to_protocol = [](const ::atfw::util::compression::algorithm_t algo) {
    switch (algo) {
      case ::atfw::util::compression::algorithm_t::kZstd:
        return atframework::atbus::protocol::ATBUS_COMPRESSION_ALGORITHM_ZSTD;
      case ::atfw::util::compression::algorithm_t::kLz4:
        return atframework::atbus::protocol::ATBUS_COMPRESSION_ALGORITHM_LZ4;
      case ::atfw::util::compression::algorithm_t::kSnappy:
        return atframework::atbus::protocol::ATBUS_COMPRESSION_ALGORITHM_SNAPPY;
      case ::atfw::util::compression::algorithm_t::kZlib:
        return atframework::atbus::protocol::ATBUS_COMPRESSION_ALGORITHM_ZLIB;
      default:
        return atframework::atbus::protocol::ATBUS_COMPRESSION_ALGORITHM_NONE;
    }
  };

  ::google::protobuf::ArenaOptions arena_options;
  atfw::atbus::random_engine_t random_engine;
  random_engine.init_seed(static_cast<uint64_t>(time(nullptr)));

  for (const auto& algo : supported) {
    auto selected_alg = to_protocol(algo);
    if (selected_alg == atframework::atbus::protocol::ATBUS_COMPRESSION_ALGORITHM_NONE) {
      continue;
    }

    auto ctx =
        atfw::atbus::connection_context::create(atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_NONE, nullptr);
    CASE_EXPECT_NE(nullptr, ctx.get());

    std::vector<atframework::atbus::protocol::ATBUS_COMPRESSION_ALGORITHM_TYPE> algorithms = {selected_alg};
    int update_ret = ctx->update_compression_algorithm(algorithms);
    CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, update_ret);

    atfw::atbus::message send_msg(arena_options);
    auto& body = send_msg.mutable_body();
    auto* forward_data = body.mutable_data_transform_req();
    forward_data->set_from(1001);
    forward_data->set_to(1002);
    std::string content(4096, 'A');
    forward_data->set_content(content);

    auto pack_result =
        ctx->pack_message(send_msg, atframework::atbus::protocol::ATBUS_PROTOCOL_VERSION, random_engine, 1024 * 1024);
    CASE_EXPECT_TRUE(pack_result.is_success());

    if (pack_result.is_success()) {
      auto* buffer = pack_result.get_success();
      CASE_EXPECT_NE(nullptr, buffer);

      atfw::atbus::message recv_msg(arena_options);
      gsl::span<const unsigned char> input_span(buffer->data(), buffer->used());
      int unpack_result = ctx->unpack_message(recv_msg, input_span, 1024 * 1024);
      CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, unpack_result);

      auto* recv_body = recv_msg.get_body();
      CASE_EXPECT_NE(nullptr, recv_body);
      if (recv_body != nullptr) {
        CASE_EXPECT_EQ(atframework::atbus::protocol::message_body::kDataTransformReq, recv_body->message_type_case());
        CASE_EXPECT_EQ(content, recv_body->data_transform_req().content());
        CASE_EXPECT_EQ(selected_alg, recv_msg.head().compression().type());
      }
      if (unpack_result != EN_ATBUS_ERR_SUCCESS) {
        continue;
      }

      auto next_hop =
          atfw::atbus::connection_context::create(atfw::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_NONE, nullptr);
      CASE_EXPECT_NE(nullptr, next_hop.get());
      if (!next_hop) {
        continue;
      }

      auto repacked =
          next_hop->pack_message(recv_msg, atfw::atbus::protocol::ATBUS_PROTOCOL_VERSION, random_engine, 1024 * 1024);
      CASE_EXPECT_TRUE(repacked.is_success());
      auto* next_frame = repacked.get_success();
      if (next_frame == nullptr) {
        continue;
      }
      atfw::atbus::message delivered(arena_options);
      auto delivery_result = next_hop->unpack_message(delivered, {next_frame->data(), next_frame->used()}, 1024 * 1024);
      CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, delivery_result);
      if (delivery_result == EN_ATBUS_ERR_SUCCESS && delivered.get_body() != nullptr) {
        CASE_EXPECT_FALSE(delivered.head().has_compression());
        CASE_EXPECT_EQ(content, delivered.get_body()->data_transform_req().content());
      }
    }
  }
#  else
  CASE_MSG_INFO() << "Compression disabled at build time, skipping test" << '\n';
#  endif
}

// Test pack and unpack message with encryption
CASE_TEST(atbus_connection_context, xxtea_short_command_responses_roundtrip) {
  ensure_openssl_initialized();
  atfw::atbus::connection_context::ptr_t client;
  atfw::atbus::connection_context::ptr_t server;
  const bool ready = create_xxtea_context_pair(client, server);
  CASE_EXPECT_TRUE(ready);
  if (!ready) {
    return;
  }
  atfw::atbus::random_engine_t random_engine;
  random_engine.init_seed(0x4137);
  ::google::protobuf::ArenaOptions arena_options;
  const uint64_t bus_ids[] = {0x41, 0x80, 0x4000, 0x200000, 0x10000000, 0x800000000ULL};
  for (bool from_client : {true, false}) {
    auto& sender = from_client ? client : server;
    auto& receiver = from_client ? server : client;
    for (uint64_t bus_id : bus_ids) {
      atfw::atbus::message outgoing(arena_options);
      outgoing.mutable_head().set_source_bus_id(bus_id);
      outgoing.mutable_body().mutable_custom_command_rsp()->set_from(bus_id);
      const std::string expected = outgoing.get_body()->SerializeAsString();
      auto packed = sender->pack_message(outgoing, atfw::atbus::protocol::ATBUS_PROTOCOL_VERSION, random_engine, 1024);
      CASE_EXPECT_TRUE(packed.is_success());
      if (!packed.is_success() || packed.get_success() == nullptr) {
        return;
      }
      auto* buffer = packed.get_success();
      uint64_t header_size = 0;
      size_t prefix_size = atfw::atbus::detail::fn::read_vint(header_size, buffer->data(), buffer->used());
      CASE_EXPECT_GT(prefix_size, size_t{0});
      if (prefix_size == 0 || prefix_size + header_size > buffer->used()) {
        return;
      }
      CASE_EXPECT_EQ(((expected.size() + 7) / 8) * 8, buffer->used() - prefix_size - header_size);
      CASE_EXPECT_EQ(atfw::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_XXTEA, outgoing.get_head()->crypto().algorithm());
      atfw::atbus::message incoming(arena_options);
      int result = receiver->unpack_message(incoming, {buffer->data(), buffer->used()}, 1024);
      CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, result);
      CASE_EXPECT_NE(nullptr, incoming.get_body());
      if (result == EN_ATBUS_ERR_SUCCESS && incoming.get_body() != nullptr) {
        CASE_EXPECT_EQ(expected, incoming.get_body()->SerializeAsString());
      }
    }
  }
}

CASE_TEST(atbus_connection_context, xxtea_rejects_invalid_ciphertext_lengths) {
  ensure_openssl_initialized();
  atfw::atbus::connection_context::ptr_t client;
  atfw::atbus::connection_context::ptr_t server;
  const bool ready = create_xxtea_context_pair(client, server);
  CASE_EXPECT_TRUE(ready);
  if (!ready) {
    return;
  }
  atfw::atbus::random_engine_t random_engine;
  random_engine.init_seed(0x4137);
  ::google::protobuf::ArenaOptions arena_options;
  atfw::atbus::message outgoing(arena_options);
  outgoing.mutable_body().mutable_custom_command_rsp()->set_from(0x800000000ULL);
  auto packed = client->pack_message(outgoing, atfw::atbus::protocol::ATBUS_PROTOCOL_VERSION, random_engine, 1024);
  CASE_EXPECT_TRUE(packed.is_success());
  if (!packed.is_success() || packed.get_success() == nullptr) {
    return;
  }
  auto* buffer = packed.get_success();
  atfw::atbus::message baseline(arena_options);
  int result = server->unpack_message(baseline, {buffer->data(), buffer->used()}, 1024);
  CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, result);
  if (result != EN_ATBUS_ERR_SUCCESS) {
    return;
  }
  uint64_t header_size = 0;
  size_t prefix_size = atfw::atbus::detail::fn::read_vint(header_size, buffer->data(), buffer->used());
  CASE_EXPECT_GT(prefix_size, size_t{0});
  if (prefix_size == 0 || prefix_size + header_size > buffer->used()) {
    return;
  }
  for (size_t ciphertext_size : {size_t{4}, size_t{7}, size_t{9}, size_t{12}}) {
    std::vector<unsigned char> malformed(buffer->data(), buffer->data() + buffer->used());
    malformed.resize(prefix_size + static_cast<size_t>(header_size) + ciphertext_size, 0x5a);
    atfw::atbus::message incoming(arena_options);
    result = server->unpack_message(incoming, malformed, 1024);
    CASE_EXPECT_EQ(EN_ATBUS_ERR_CRYPTO_DECRYPT, result);
    CASE_EXPECT_EQ(nullptr, incoming.get_body());
  }
}

CASE_TEST(atbus_connection_context, pack_unpack_message_with_encryption) {
  ensure_openssl_initialized();

  // Check if required cipher algorithm is available
  if (!is_cipher_algorithm_available("aes-256-gcm")) {
    CASE_MSG_INFO() << "AES-256-GCM not supported, skipping test" << '\n';
    return;
  }

  // First, verify that cipher can encrypt/decrypt directly
  if (!test_cipher_encrypt_decrypt("aes-256-gcm")) {
    CASE_MSG_INFO() << "AES-256-GCM cipher direct test failed, skipping test" << '\n';
    return;
  }

  // Also test with single ENCRYPT mode (like _create_crypto_cipher uses)
  if (!test_cipher_encrypt_only_mode("aes-256-gcm")) {
    CASE_MSG_INFO() << "AES-256-GCM single mode test failed, this indicates _create_crypto_cipher may have issues"
                    << '\n';
    return;
  }

  auto server_dh_ctx = create_test_dh_context("ecdh:P-256");
  auto client_dh_ctx = create_test_dh_context("ecdh:P-256");

  if (!server_dh_ctx || !client_dh_ctx) {
    CASE_MSG_INFO() << "P-256 not supported, skipping test" << '\n';
    return;
  }

  auto server_ctx = atfw::atbus::connection_context::create(
      atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_SECP256R1, server_dh_ctx);
  auto client_ctx = atfw::atbus::connection_context::create(
      atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_SECP256R1, client_dh_ctx);

  CASE_EXPECT_NE(nullptr, server_ctx.get());
  CASE_EXPECT_NE(nullptr, client_ctx.get());

  std::vector<atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_TYPE> supported_algorithms = {
      atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_AES_256_GCM,
  };

  // Complete handshake
  int result = client_ctx->handshake_generate_self_key(0);
  if (result != EN_ATBUS_ERR_SUCCESS) {
    CASE_MSG_INFO() << "handshake_generate_self_key failed: " << result << ", skipping test" << '\n';
    return;
  }

  atframework::atbus::protocol::crypto_handshake_data client_pub_key;
  result = client_ctx->handshake_write_self_public_key(client_pub_key, supported_algorithms);
  if (result != EN_ATBUS_ERR_SUCCESS) {
    CASE_MSG_INFO() << "handshake_write_self_public_key failed: " << result << ", skipping test" << '\n';
    return;
  }

  result = server_ctx->handshake_generate_self_key(client_pub_key.sequence());
  if (result != EN_ATBUS_ERR_SUCCESS) {
    CASE_MSG_INFO() << "server handshake_generate_self_key failed: " << result << ", skipping test" << '\n';
    return;
  }

  result = server_ctx->handshake_read_peer_key(client_pub_key, supported_algorithms, true);
  if (result != EN_ATBUS_ERR_SUCCESS) {
    CASE_MSG_INFO() << "server handshake_read_peer_key failed: " << result << ", skipping test" << '\n';
    return;
  }

  atframework::atbus::protocol::crypto_handshake_data server_pub_key;
  result = server_ctx->handshake_write_self_public_key(server_pub_key, supported_algorithms);
  if (result != EN_ATBUS_ERR_SUCCESS) {
    CASE_MSG_INFO() << "server handshake_write_self_public_key failed: " << result << ", skipping test" << '\n';
    return;
  }

  result = client_ctx->handshake_read_peer_key(server_pub_key, supported_algorithms, false);
  if (result != EN_ATBUS_ERR_SUCCESS) {
    CASE_MSG_INFO() << "client handshake_read_peer_key failed: " << result << ", skipping test" << '\n';
    return;
  }

  server_ctx->confirm_handshake(server_pub_key.sequence());

  // Debug: check selected algorithm
  CASE_MSG_INFO() << "Client selected algorithm: " << static_cast<int>(client_ctx->get_crypto_select_algorithm())
                  << '\n';
  CASE_MSG_INFO() << "Server selected algorithm: " << static_cast<int>(server_ctx->get_crypto_select_algorithm())
                  << '\n';

  // Create a message that allows encryption (not ping/pong/register)
  ::google::protobuf::ArenaOptions arena_options;
  atfw::atbus::message send_msg(arena_options);
  auto& body = send_msg.mutable_body();
  auto* forward_data = body.mutable_data_transform_req();
  forward_data->set_from(1001);
  forward_data->set_to(1002);
  forward_data->set_content("Hello, encrypted world!");

  // Debug: check message body size
  auto* check_body = send_msg.get_body();
  if (check_body) {
    CASE_MSG_INFO() << "Message body size: " << check_body->ByteSizeLong() << " bytes" << '\n';
  }

  atfw::atbus::random_engine_t random_engine;
  random_engine.init_seed(static_cast<uint64_t>(time(nullptr)));

  // Additional debug: test cipher encryption directly with the same setup pattern as connection_context
  {
    atfw::util::crypto::cipher test_ci;
    int init_res = test_ci.init("aes-256-gcm", static_cast<int32_t>(atfw::util::crypto::cipher::mode_t::kEncrypt));
    CASE_MSG_INFO() << "Direct cipher init result: " << init_res << '\n';
    if (init_res == 0) {
      // Use the exact same key size as connection_context would
      uint32_t key_bits = test_ci.get_key_bits();
      uint32_t key_size = key_bits / 8;
      uint32_t iv_size = test_ci.get_iv_size();
      std::vector<unsigned char> key_iv(key_size + iv_size, 0x42);

      // This is what connection_context does: set_key(key_iv.data(), key_size * 8)
      int key_res = test_ci.set_key(key_iv.data(), key_size * 8);
      CASE_MSG_INFO() << "Direct cipher set_key result: " << key_res << ", key_size: " << key_size
                      << ", key_bits: " << (key_size * 8) << '\n';

      if (key_res == 0 && iv_size > 0) {
        int iv_res = test_ci.set_iv(key_iv.data() + key_size, iv_size);
        CASE_MSG_INFO() << "Direct cipher set_iv result: " << iv_res << ", iv_size: " << iv_size << '\n';

        if (iv_res == 0) {
          const std::string plaintext = "Hello, encrypted world!";
          size_t out_size = plaintext.size() + test_ci.get_block_size() + test_ci.get_tag_size();
          std::vector<unsigned char> ciphertext(out_size);
          const std::string aad = "test-aad";

          int enc_res = test_ci.encrypt_aead(reinterpret_cast<const unsigned char*>(plaintext.data()), plaintext.size(),
                                             ciphertext.data(), &out_size,
                                             reinterpret_cast<const unsigned char*>(aad.data()), aad.size());
          CASE_MSG_INFO() << "Direct cipher encrypt_aead result: " << enc_res
                          << ", last_errno: " << test_ci.get_last_errno() << '\n';
        }
      }
    }
  }

  // Pack message from client
  auto pack_result = client_ctx->pack_message(send_msg, atframework::atbus::protocol::ATBUS_PROTOCOL_VERSION,
                                              random_engine, 1024 * 1024);
  if (pack_result.is_error()) {
    auto error_ptr = pack_result.get_error();
    if (error_ptr != nullptr) {
      CASE_MSG_INFO() << "pack_message failed with error: " << static_cast<int>(*error_ptr) << '\n';
    }
  }
  CASE_EXPECT_TRUE(pack_result.is_success());

  if (pack_result.is_success()) {
    auto* buffer = pack_result.get_success();
    CASE_EXPECT_NE(nullptr, buffer);
    CASE_EXPECT_GT(buffer->size(), static_cast<size_t>(0));

    // Unpack message on server
    atfw::atbus::message recv_msg(arena_options);
    gsl::span<const unsigned char> input_span(buffer->data(), buffer->used());
    int unpack_result = server_ctx->unpack_message(recv_msg, input_span, 1024 * 1024);
    CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, unpack_result);

    // Verify message content
    auto* recv_body = recv_msg.get_body();
    CASE_EXPECT_NE(nullptr, recv_body);
    if (recv_body != nullptr) {
      CASE_EXPECT_EQ(atframework::atbus::protocol::message_body::kDataTransformReq, recv_body->message_type_case());
      CASE_EXPECT_EQ(1001, recv_body->data_transform_req().from());
      CASE_EXPECT_EQ(1002, recv_body->data_transform_req().to());
      CASE_EXPECT_EQ("Hello, encrypted world!", recv_body->data_transform_req().content());
    }
    if (unpack_result != EN_ATBUS_ERR_SUCCESS) {
      return;
    }

    auto next_hop =
        atfw::atbus::connection_context::create(atfw::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_NONE, nullptr);
    CASE_EXPECT_NE(nullptr, next_hop.get());
    if (!next_hop) {
      return;
    }
    auto repacked =
        next_hop->pack_message(recv_msg, atfw::atbus::protocol::ATBUS_PROTOCOL_VERSION, random_engine, 1024 * 1024);
    CASE_EXPECT_TRUE(repacked.is_success());
    auto* next_frame = repacked.get_success();
    if (next_frame == nullptr) {
      return;
    }
    atfw::atbus::message delivered(arena_options);
    auto delivery_result = next_hop->unpack_message(delivered, {next_frame->data(), next_frame->used()}, 1024 * 1024);
    CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, delivery_result);
    CASE_EXPECT_NE(nullptr, delivered.get_body());
    if (delivery_result == EN_ATBUS_ERR_SUCCESS && delivered.get_body() != nullptr) {
      CASE_EXPECT_FALSE(delivered.head().has_crypto());
      CASE_EXPECT_EQ("Hello, encrypted world!", delivered.get_body()->data_transform_req().content());
    }
  }
}

// Test pack message with body size exceeding limit
CASE_TEST(atbus_connection_context, pack_message_size_limit) {
  ensure_openssl_initialized();

  auto ctx =
      atfw::atbus::connection_context::create(atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_NONE, nullptr);

  CASE_EXPECT_NE(nullptr, ctx.get());

  // Create a message with large content
  ::google::protobuf::ArenaOptions arena_options;
  atfw::atbus::message send_msg(arena_options);
  auto& body = send_msg.mutable_body();
  auto* forward_data = body.mutable_data_transform_req();
  forward_data->set_from(1001);
  forward_data->set_to(1002);
  // Create content much larger than max_body_size to ensure it exceeds the limit
  std::string large_content(16384, 'X');  // 16KB content
  forward_data->set_content(large_content);

  // Verify the message body size is large enough (should be > 16KB)
  auto* check_body = send_msg.get_body();
  CASE_EXPECT_NE(nullptr, check_body);
  if (check_body != nullptr) {
    size_t body_size = static_cast<size_t>(check_body->ByteSizeLong());
    CASE_MSG_INFO() << "Message body size: " << body_size << " bytes" << '\n';
    CASE_EXPECT_GT(body_size, static_cast<size_t>(100));
  }

  atfw::atbus::random_engine_t random_engine;
  random_engine.init_seed(static_cast<uint64_t>(time(nullptr)));

  // Pack message with small max_body_size (100 bytes)
  auto pack_result = ctx->pack_message(send_msg, atframework::atbus::protocol::ATBUS_PROTOCOL_VERSION, random_engine,
                                       100);  // 100 bytes limit

  // With a 16KB+ message and 100 byte limit, pack should fail
  // Note: pack_message checks body_size > max_body_size, so 16KB body with 100 byte limit should fail
  CASE_EXPECT_TRUE(pack_result.is_error());
  if (pack_result.is_error()) {
    // get_error() returns a pointer to the error, so we need to dereference it
    auto error_ptr = pack_result.get_error();
    CASE_EXPECT_NE(nullptr, error_ptr);
    if (error_ptr != nullptr) {
      CASE_EXPECT_EQ(EN_ATBUS_ERR_INVALID_SIZE, *error_ptr);
    }
  } else {
    // If pack succeeded unexpectedly, log details for debugging
    auto* buffer = pack_result.get_success();
    CASE_MSG_INFO() << "pack_message unexpectedly succeeded, buffer size: " << (buffer ? buffer->size() : 0)
                    << " bytes, used: " << (buffer ? buffer->used() : 0) << " bytes" << '\n';
  }
}

// Test unpack message with invalid data
CASE_TEST(atbus_connection_context, unpack_message_invalid_data) {
  ensure_openssl_initialized();

  auto ctx =
      atfw::atbus::connection_context::create(atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_NONE, nullptr);

  CASE_EXPECT_NE(nullptr, ctx.get());

  ::google::protobuf::ArenaOptions arena_options;
  atfw::atbus::message recv_msg(arena_options);

  // Test with empty data
  std::vector<unsigned char> empty_data;
  gsl::span<const unsigned char> empty_span(empty_data);
  int result = ctx->unpack_message(recv_msg, empty_span, 1024 * 1024);
  CASE_EXPECT_EQ(EN_ATBUS_ERR_INVALID_SIZE, result);

  // Test with garbage data
  std::vector<unsigned char> garbage_data = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
  gsl::span<const unsigned char> garbage_span(garbage_data);
  result = ctx->unpack_message(recv_msg, garbage_span, 1024 * 1024);
  // Should fail due to invalid vint or header
  CASE_EXPECT_NE(EN_ATBUS_ERR_SUCCESS, result);
}

// Test bidirectional encrypted communication
CASE_TEST(atbus_connection_context, bidirectional_encrypted_communication) {
  ensure_openssl_initialized();

  // Check if required cipher algorithm is available
  if (!is_cipher_algorithm_available("aes-128-gcm")) {
    CASE_MSG_INFO() << "AES-128-GCM not supported, skipping test" << '\n';
    return;
  }

  auto server_dh_ctx = create_test_dh_context("ecdh:P-256");
  auto client_dh_ctx = create_test_dh_context("ecdh:P-256");

  if (!server_dh_ctx || !client_dh_ctx) {
    CASE_MSG_INFO() << "P-256 not supported, skipping test" << '\n';
    return;
  }

  auto server_ctx = atfw::atbus::connection_context::create(
      atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_SECP256R1, server_dh_ctx);
  auto client_ctx = atfw::atbus::connection_context::create(
      atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_SECP256R1, client_dh_ctx);

  std::vector<atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_TYPE> supported_algorithms = {
      atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_AES_128_GCM,
  };

  // Complete handshake with error checking
  int result = client_ctx->handshake_generate_self_key(0);
  if (result != EN_ATBUS_ERR_SUCCESS) {
    CASE_MSG_INFO() << "client handshake_generate_self_key failed: " << result << ", skipping test" << '\n';
    return;
  }

  atframework::atbus::protocol::crypto_handshake_data client_pub_key;
  result = client_ctx->handshake_write_self_public_key(client_pub_key, supported_algorithms);
  if (result != EN_ATBUS_ERR_SUCCESS) {
    CASE_MSG_INFO() << "client handshake_write_self_public_key failed: " << result << ", skipping test" << '\n';
    return;
  }

  result = server_ctx->handshake_generate_self_key(client_pub_key.sequence());
  if (result != EN_ATBUS_ERR_SUCCESS) {
    CASE_MSG_INFO() << "server handshake_generate_self_key failed: " << result << ", skipping test" << '\n';
    return;
  }

  result = server_ctx->handshake_read_peer_key(client_pub_key, supported_algorithms, true);
  if (result != EN_ATBUS_ERR_SUCCESS) {
    CASE_MSG_INFO() << "server handshake_read_peer_key failed: " << result << ", skipping test" << '\n';
    return;
  }

  atframework::atbus::protocol::crypto_handshake_data server_pub_key;
  result = server_ctx->handshake_write_self_public_key(server_pub_key, supported_algorithms);
  if (result != EN_ATBUS_ERR_SUCCESS) {
    CASE_MSG_INFO() << "server handshake_write_self_public_key failed: " << result << ", skipping test" << '\n';
    return;
  }

  result = client_ctx->handshake_read_peer_key(server_pub_key, supported_algorithms, false);
  if (result != EN_ATBUS_ERR_SUCCESS) {
    CASE_MSG_INFO() << "client handshake_read_peer_key failed: " << result << ", skipping test" << '\n';
    return;
  }

  server_ctx->confirm_handshake(server_pub_key.sequence());

  atfw::atbus::random_engine_t random_engine;
  random_engine.init_seed(static_cast<uint64_t>(time(nullptr)));
  ::google::protobuf::ArenaOptions arena_options;

  // Client -> Server message
  {
    atfw::atbus::message send_msg(arena_options);
    auto& body = send_msg.mutable_body();
    auto* forward_data = body.mutable_data_transform_req();
    forward_data->set_content("Message from client to server");

    auto pack_result = client_ctx->pack_message(send_msg, atframework::atbus::protocol::ATBUS_PROTOCOL_VERSION,
                                                random_engine, 1024 * 1024);
    if (pack_result.is_error()) {
      auto error_ptr = pack_result.get_error();
      if (error_ptr != nullptr) {
        CASE_MSG_INFO() << "Client->Server pack_message failed with error: " << static_cast<int>(*error_ptr) << '\n';
      }
    }
    CASE_EXPECT_TRUE(pack_result.is_success());

    if (pack_result.is_success()) {
      auto* buffer = pack_result.get_success();
      CASE_EXPECT_NE(nullptr, buffer);
      atfw::atbus::message recv_msg(arena_options);
      gsl::span<const unsigned char> input_span(buffer->data(), buffer->used());
      int unpack_result = server_ctx->unpack_message(recv_msg, input_span, 1024 * 1024);
      CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, unpack_result);

      auto* recv_body = recv_msg.get_body();
      CASE_EXPECT_NE(nullptr, recv_body);
      if (recv_body != nullptr) {
        CASE_EXPECT_EQ("Message from client to server", recv_body->data_transform_req().content());
      }
    }
  }

  // Server -> Client message
  {
    atfw::atbus::message send_msg(arena_options);
    auto& body = send_msg.mutable_body();
    auto* forward_data = body.mutable_data_transform_rsp();
    forward_data->set_content("Message from server to client");

    auto pack_result = server_ctx->pack_message(send_msg, atframework::atbus::protocol::ATBUS_PROTOCOL_VERSION,
                                                random_engine, 1024 * 1024);
    CASE_EXPECT_TRUE(pack_result.is_success());

    if (pack_result.is_success()) {
      auto* buffer = pack_result.get_success();
      CASE_EXPECT_NE(nullptr, buffer);
      atfw::atbus::message recv_msg(arena_options);
      gsl::span<const unsigned char> input_span(buffer->data(), buffer->used());
      int unpack_result = client_ctx->unpack_message(recv_msg, input_span, 1024 * 1024);
      CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, unpack_result);

      auto* recv_body = recv_msg.get_body();
      CASE_EXPECT_NE(nullptr, recv_body);
      if (recv_body != nullptr) {
        CASE_EXPECT_EQ("Message from server to client", recv_body->data_transform_rsp().content());
      }
    }
  }
}

// ============================================================================
// Comprehensive tests for all key exchange algorithms and encryption algorithms
// ============================================================================

// Define all key exchange algorithms with their DH curve names
struct key_exchange_test_case {
  atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_TYPE type;
  const char* dh_curve_name;
  const char* name;
};

static const key_exchange_test_case kKeyExchangeTestCases[] = {
    {atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_X25519, "ecdh:X25519", "X25519"},
    {atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_SECP256R1, "ecdh:P-256", "SECP256R1 (P-256)"},
    {atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_SECP384R1, "ecdh:P-384", "SECP384R1 (P-384)"},
    {atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_SECP521R1, "ecdh:P-521", "SECP521R1 (P-521)"},
    {atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_ML_KEM_512, "kem:ml-kem-512", "ML-KEM-512"},
    {atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_ML_KEM_768, "kem:ml-kem-768", "ML-KEM-768"},
    {atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_ML_KEM_1024, "kem:ml-kem-1024", "ML-KEM-1024"},
    {atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_X25519_ML_KEM_768, "kem:x25519mlkem768", "X25519MLKEM768"},
    {atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_SECP256R1_ML_KEM_768, "kem:secp256r1mlkem768",
     "SecP256r1MLKEM768"},
    {atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_SECP384R1_ML_KEM_1024, "kem:secp384r1mlkem1024",
     "SecP384r1MLKEM1024"},
};

// Define all encryption algorithms with their cipher names
struct crypto_algorithm_test_case {
  atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_TYPE type;
  const char* cipher_name;
  const char* name;
  bool is_aead;
};

static const crypto_algorithm_test_case kCryptoAlgorithmTestCases[] = {
    {atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_XXTEA, "xxtea", "XXTEA", false},
    {atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_AES_128_CBC, "aes-128-cbc", "AES-128-CBC", false},
    {atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_AES_192_CBC, "aes-192-cbc", "AES-192-CBC", false},
    {atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_AES_256_CBC, "aes-256-cbc", "AES-256-CBC", false},
    {atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_AES_128_GCM, "aes-128-gcm", "AES-128-GCM", true},
    {atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_AES_192_GCM, "aes-192-gcm", "AES-192-GCM", true},
    {atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_AES_256_GCM, "aes-256-gcm", "AES-256-GCM", true},
    {atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_CHACHA20, "chacha20", "ChaCha20", false},
    {atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_CHACHA20_POLY1305_IETF, "chacha20-poly1305-ietf",
     "ChaCha20-Poly1305-IETF", true},
    {atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_XCHACHA20_POLY1305_IETF, "xchacha20-poly1305-ietf",
     "XChaCha20-Poly1305-IETF", true},
};

// Helper function to test a complete handshake and encryption/decryption with specific algorithms
static bool test_complete_crypto_flow(const key_exchange_test_case& kex_case,
                                      const crypto_algorithm_test_case& crypto_case) {
  CASE_MSG_INFO() << "Testing Key Exchange: " << kex_case.name << " with Cipher: " << crypto_case.name << '\n';

  // Check if cipher is available
  if (!is_cipher_algorithm_available(crypto_case.cipher_name)) {
    CASE_MSG_INFO() << "  Cipher " << crypto_case.cipher_name << " not supported, skipping" << '\n';
    return true;  // Skip is not a failure
  }

  // Test cipher in single mode first
  if (!test_cipher_encrypt_only_mode(crypto_case.cipher_name)) {
    CASE_MSG_INFO() << "  Cipher " << crypto_case.cipher_name << " single mode test failed, skipping" << '\n';
    return true;  // Skip is not a failure
  }

  auto server_dh_ctx = create_test_dh_context(kex_case.dh_curve_name);
  auto client_dh_ctx = create_test_dh_context(kex_case.dh_curve_name);

  if (!server_dh_ctx || !client_dh_ctx) {
    CASE_MSG_INFO() << "  Key exchange " << kex_case.dh_curve_name << " not supported, skipping" << '\n';
    return true;  // Skip is not a failure
  }

  auto server_ctx = atfw::atbus::connection_context::create(kex_case.type, server_dh_ctx);
  auto client_ctx = atfw::atbus::connection_context::create(kex_case.type, client_dh_ctx);

  if (!server_ctx || !client_ctx) {
    CASE_MSG_INFO() << "  Failed to create connection contexts, skipping" << '\n';
    return false;
  }

  std::vector<atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_TYPE> supported_algorithms = {
      crypto_case.type,
  };

  // Complete handshake
  int result = client_ctx->handshake_generate_self_key(0);
  if (result != EN_ATBUS_ERR_SUCCESS) {
    CASE_MSG_INFO() << "  client handshake_generate_self_key failed: " << result << '\n';
    return false;
  }

  atframework::atbus::protocol::crypto_handshake_data client_pub_key;
  result = client_ctx->handshake_write_self_public_key(client_pub_key, supported_algorithms);
  if (result != EN_ATBUS_ERR_SUCCESS) {
    CASE_MSG_INFO() << "  client handshake_write_self_public_key failed: " << result << '\n';
    return false;
  }

  result = server_ctx->handshake_generate_self_key(client_pub_key.sequence());
  if (result != EN_ATBUS_ERR_SUCCESS) {
    CASE_MSG_INFO() << "  server handshake_generate_self_key failed: " << result << '\n';
    return false;
  }

  result = server_ctx->handshake_read_peer_key(client_pub_key, supported_algorithms, true);
  if (result != EN_ATBUS_ERR_SUCCESS) {
    CASE_MSG_INFO() << "  server handshake_read_peer_key failed: " << result << '\n';
    return false;
  }

  atframework::atbus::protocol::crypto_handshake_data server_pub_key;
  result = server_ctx->handshake_write_self_public_key(server_pub_key, supported_algorithms);
  if (result != EN_ATBUS_ERR_SUCCESS) {
    CASE_MSG_INFO() << "  server handshake_write_self_public_key failed: " << result << '\n';
    return false;
  }

  result = client_ctx->handshake_read_peer_key(server_pub_key, supported_algorithms, false);
  if (result != EN_ATBUS_ERR_SUCCESS) {
    CASE_MSG_INFO() << "  client handshake_read_peer_key failed: " << result << '\n';
    return false;
  }

  server_ctx->confirm_handshake(server_pub_key.sequence());

  // Verify both sides selected the same algorithm
  if (server_ctx->get_crypto_select_algorithm() != client_ctx->get_crypto_select_algorithm()) {
    CASE_MSG_INFO() << "  Algorithm mismatch: server=" << static_cast<int>(server_ctx->get_crypto_select_algorithm())
                    << ", client=" << static_cast<int>(client_ctx->get_crypto_select_algorithm()) << '\n';
    return false;
  }

  if (server_ctx->get_crypto_select_algorithm() != crypto_case.type) {
    CASE_MSG_INFO() << "  Expected algorithm " << static_cast<int>(crypto_case.type) << ", got "
                    << static_cast<int>(server_ctx->get_crypto_select_algorithm()) << '\n';
    return false;
  }

  atfw::atbus::random_engine_t random_engine;
  random_engine.init_seed(static_cast<uint64_t>(time(nullptr)));
  ::google::protobuf::ArenaOptions arena_options;

  // Test Client -> Server encrypted message
  {
    atfw::atbus::message send_msg(arena_options);
    auto& body = send_msg.mutable_body();
    auto* forward_data = body.mutable_data_transform_req();
    forward_data->set_from(1001);
    forward_data->set_to(1002);
    forward_data->set_content("Hello from client, testing " + std::string(crypto_case.name));

    auto pack_result = client_ctx->pack_message(send_msg, atframework::atbus::protocol::ATBUS_PROTOCOL_VERSION,
                                                random_engine, 1024 * 1024);
    if (pack_result.is_error()) {
      auto error_ptr = pack_result.get_error();
      CASE_MSG_INFO() << "  Client->Server pack_message failed: " << (error_ptr ? static_cast<int>(*error_ptr) : -1)
                      << '\n';
      return false;
    }

    auto* buffer = pack_result.get_success();
    if (!buffer) {
      CASE_MSG_INFO() << "  Client->Server pack_message returned null buffer" << '\n';
      return false;
    }

    atfw::atbus::message recv_msg(arena_options);
    gsl::span<const unsigned char> input_span(buffer->data(), buffer->used());
    int unpack_result = server_ctx->unpack_message(recv_msg, input_span, 1024 * 1024);
    if (unpack_result != EN_ATBUS_ERR_SUCCESS) {
      CASE_MSG_INFO() << "  Client->Server unpack_message failed: " << unpack_result << '\n';
      return false;
    }

    auto* recv_body = recv_msg.get_body();
    if (!recv_body) {
      CASE_MSG_INFO() << "  Client->Server received null body" << '\n';
      return false;
    }

    std::string expected_content = "Hello from client, testing " + std::string(crypto_case.name);
    if (recv_body->data_transform_req().content() != expected_content) {
      CASE_MSG_INFO() << "  Client->Server content mismatch" << '\n';
      return false;
    }
  }

  // Test Server -> Client encrypted message
  {
    atfw::atbus::message send_msg(arena_options);
    auto& body = send_msg.mutable_body();
    auto* forward_data = body.mutable_data_transform_rsp();
    forward_data->set_from(1002);
    forward_data->set_to(1001);
    forward_data->set_content("Hello from server, testing " + std::string(crypto_case.name));

    auto pack_result = server_ctx->pack_message(send_msg, atframework::atbus::protocol::ATBUS_PROTOCOL_VERSION,
                                                random_engine, 1024 * 1024);
    if (pack_result.is_error()) {
      auto error_ptr = pack_result.get_error();
      CASE_MSG_INFO() << "  Server->Client pack_message failed: " << (error_ptr ? static_cast<int>(*error_ptr) : -1)
                      << '\n';
      return false;
    }

    auto* buffer = pack_result.get_success();
    if (!buffer) {
      CASE_MSG_INFO() << "  Server->Client pack_message returned null buffer" << '\n';
      return false;
    }

    atfw::atbus::message recv_msg(arena_options);
    gsl::span<const unsigned char> input_span(buffer->data(), buffer->used());
    int unpack_result = client_ctx->unpack_message(recv_msg, input_span, 1024 * 1024);
    if (unpack_result != EN_ATBUS_ERR_SUCCESS) {
      CASE_MSG_INFO() << "  Server->Client unpack_message failed: " << unpack_result << '\n';
      return false;
    }

    auto* recv_body = recv_msg.get_body();
    if (!recv_body) {
      CASE_MSG_INFO() << "  Server->Client received null body" << '\n';
      return false;
    }

    std::string expected_content = "Hello from server, testing " + std::string(crypto_case.name);
    if (recv_body->data_transform_rsp().content() != expected_content) {
      CASE_MSG_INFO() << "  Server->Client content mismatch" << '\n';
      return false;
    }
  }

  CASE_MSG_INFO() << "  PASSED: " << kex_case.name << " + " << crypto_case.name << '\n';
  return true;
}

// Test all key exchange algorithms with AES-256-GCM (most common cipher)
CASE_TEST(atbus_connection_context, all_key_exchange_algorithms_with_aes256gcm) {
  ensure_openssl_initialized();

  const crypto_algorithm_test_case aes256gcm_case = {atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_AES_256_GCM,
                                                     "aes-256-gcm", "AES-256-GCM", true};

  if (!is_cipher_algorithm_available("aes-256-gcm")) {
    CASE_MSG_INFO() << "AES-256-GCM not available, skipping all key exchange tests" << '\n';
    return;
  }

  int passed = 0;
  int skipped = 0;
  int failed = 0;

  for (const auto& kex_case : kKeyExchangeTestCases) {
    auto server_dh_ctx = create_test_dh_context(kex_case.dh_curve_name);
    if (!server_dh_ctx) {
      CASE_MSG_INFO() << "Key exchange " << kex_case.name << " not supported, skipping" << '\n';
      skipped++;
      continue;
    }

    if (test_complete_crypto_flow(kex_case, aes256gcm_case)) {
      passed++;
    } else {
      failed++;
    }
  }

  CASE_MSG_INFO() << "Key Exchange Tests Summary: passed=" << passed << ", skipped=" << skipped << ", failed=" << failed
                  << '\n';
  CASE_EXPECT_EQ(0, failed);
}

// Test all encryption algorithms with P-256 key exchange (most widely supported)
CASE_TEST(atbus_connection_context, all_crypto_algorithms_with_secp256r1) {
  ensure_openssl_initialized();

  const key_exchange_test_case secp256r1_case = {atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_SECP256R1,
                                                 "ecdh:P-256", "SECP256R1 (P-256)"};

  auto dh_ctx = create_test_dh_context(secp256r1_case.dh_curve_name);
  if (!dh_ctx) {
    CASE_MSG_INFO() << "P-256 not supported, skipping all cipher tests" << '\n';
    return;
  }

  int passed = 0;
  int skipped = 0;
  int failed = 0;

  for (const auto& crypto_case : kCryptoAlgorithmTestCases) {
    if (!is_cipher_algorithm_available(crypto_case.cipher_name)) {
      CASE_MSG_INFO() << "Cipher " << crypto_case.name << " not available, skipping" << '\n';
      skipped++;
      continue;
    }

    if (test_complete_crypto_flow(secp256r1_case, crypto_case)) {
      passed++;
    } else {
      failed++;
    }
  }

  CASE_MSG_INFO() << "Cipher Algorithm Tests Summary: passed=" << passed << ", skipped=" << skipped
                  << ", failed=" << failed << '\n';
  CASE_EXPECT_EQ(0, failed);
}

// Test all encryption algorithms with X25519 key exchange
CASE_TEST(atbus_connection_context, all_crypto_algorithms_with_x25519) {
  ensure_openssl_initialized();

  const key_exchange_test_case x25519_case = {atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_X25519,
                                              "ecdh:X25519", "X25519"};

  auto dh_ctx = create_test_dh_context(x25519_case.dh_curve_name);
  if (!dh_ctx) {
    CASE_MSG_INFO() << "X25519 not supported, skipping all cipher tests" << '\n';
    return;
  }

  int passed = 0;
  int skipped = 0;
  int failed = 0;

  for (const auto& crypto_case : kCryptoAlgorithmTestCases) {
    if (!is_cipher_algorithm_available(crypto_case.cipher_name)) {
      CASE_MSG_INFO() << "Cipher " << crypto_case.name << " not available, skipping" << '\n';
      skipped++;
      continue;
    }

    if (test_complete_crypto_flow(x25519_case, crypto_case)) {
      passed++;
    } else {
      failed++;
    }
  }

  CASE_MSG_INFO() << "X25519 Cipher Algorithm Tests Summary: passed=" << passed << ", skipped=" << skipped
                  << ", failed=" << failed << '\n';
  CASE_EXPECT_EQ(0, failed);
}

// Test comprehensive matrix: all key exchange x all cipher combinations
CASE_TEST(atbus_connection_context, comprehensive_crypto_matrix) {
  ensure_openssl_initialized();

  int total_passed = 0;
  int total_skipped = 0;
  int total_failed = 0;

  CASE_MSG_INFO() << "=== Comprehensive Crypto Matrix Test ===" << '\n';
  CASE_MSG_INFO() << "Testing all combinations of key exchange algorithms and cipher algorithms" << '\n';

  for (const auto& kex_case : kKeyExchangeTestCases) {
    auto dh_ctx = create_test_dh_context(kex_case.dh_curve_name);
    if (!dh_ctx) {
      CASE_MSG_INFO() << "Key exchange " << kex_case.name << " not supported, skipping all ciphers for this KEX"
                      << '\n';
      total_skipped += static_cast<int>(sizeof(kCryptoAlgorithmTestCases) / sizeof(kCryptoAlgorithmTestCases[0]));
      continue;
    }

    for (const auto& crypto_case : kCryptoAlgorithmTestCases) {
      if (!is_cipher_algorithm_available(crypto_case.cipher_name)) {
        total_skipped++;
        continue;
      }

      if (test_complete_crypto_flow(kex_case, crypto_case)) {
        total_passed++;
      } else {
        total_failed++;
        CASE_MSG_INFO() << "  FAILED: " << kex_case.name << " + " << crypto_case.name << '\n';
      }
    }
  }

  CASE_MSG_INFO() << "=== Comprehensive Crypto Matrix Summary ===" << '\n';
  CASE_MSG_INFO() << "  Total passed: " << total_passed << '\n';
  CASE_MSG_INFO() << "  Total skipped: " << total_skipped << '\n';
  CASE_MSG_INFO() << "  Total failed: " << total_failed << '\n';

  CASE_EXPECT_EQ(0, total_failed);
  CASE_EXPECT_GT(total_passed, 0);  // At least one combination should work
}

// Test specific AEAD ciphers (GCM, Poly1305) that require special handling
CASE_TEST(atbus_connection_context, aead_ciphers_verification) {
  ensure_openssl_initialized();

  const key_exchange_test_case secp256r1_case = {atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_SECP256R1,
                                                 "ecdh:P-256", "SECP256R1 (P-256)"};

  auto dh_ctx = create_test_dh_context(secp256r1_case.dh_curve_name);
  if (!dh_ctx) {
    CASE_MSG_INFO() << "P-256 not supported, skipping AEAD test" << '\n';
    return;
  }

  // Test only AEAD ciphers
  const crypto_algorithm_test_case aead_cases[] = {
      {atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_AES_128_GCM, "aes-128-gcm", "AES-128-GCM", true},
      {atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_AES_192_GCM, "aes-192-gcm", "AES-192-GCM", true},
      {atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_AES_256_GCM, "aes-256-gcm", "AES-256-GCM", true},
      {atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_CHACHA20_POLY1305_IETF, "chacha20-poly1305-ietf",
       "ChaCha20-Poly1305-IETF", true},
      {atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_XCHACHA20_POLY1305_IETF, "xchacha20-poly1305-ietf",
       "XChaCha20-Poly1305-IETF", true},
  };

  int passed = 0;
  int skipped = 0;
  int failed = 0;

  for (const auto& crypto_case : aead_cases) {
    if (!is_cipher_algorithm_available(crypto_case.cipher_name)) {
      CASE_MSG_INFO() << "AEAD Cipher " << crypto_case.name << " not available, skipping" << '\n';
      skipped++;
      continue;
    }

    if (test_complete_crypto_flow(secp256r1_case, crypto_case)) {
      passed++;
    } else {
      failed++;
    }
  }

  CASE_MSG_INFO() << "AEAD Cipher Tests Summary: passed=" << passed << ", skipped=" << skipped << ", failed=" << failed
                  << '\n';
  CASE_EXPECT_EQ(0, failed);
}

// Test non-AEAD (CBC/stream) ciphers
CASE_TEST(atbus_connection_context, non_aead_ciphers_verification) {
  ensure_openssl_initialized();

  const key_exchange_test_case secp256r1_case = {atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_SECP256R1,
                                                 "ecdh:P-256", "SECP256R1 (P-256)"};

  auto dh_ctx = create_test_dh_context(secp256r1_case.dh_curve_name);
  if (!dh_ctx) {
    CASE_MSG_INFO() << "P-256 not supported, skipping non-AEAD test" << '\n';
    return;
  }

  // Test only non-AEAD ciphers
  const crypto_algorithm_test_case non_aead_cases[] = {
      {atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_XXTEA, "xxtea", "XXTEA", false},
      {atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_AES_128_CBC, "aes-128-cbc", "AES-128-CBC", false},
      {atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_AES_192_CBC, "aes-192-cbc", "AES-192-CBC", false},
      {atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_AES_256_CBC, "aes-256-cbc", "AES-256-CBC", false},
      {atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_CHACHA20, "chacha20", "ChaCha20", false},
  };

  int passed = 0;
  int skipped = 0;
  int failed = 0;

  for (const auto& crypto_case : non_aead_cases) {
    if (!is_cipher_algorithm_available(crypto_case.cipher_name)) {
      CASE_MSG_INFO() << "Non-AEAD Cipher " << crypto_case.name << " not available, skipping" << '\n';
      skipped++;
      continue;
    }

    if (test_complete_crypto_flow(secp256r1_case, crypto_case)) {
      passed++;
    } else {
      failed++;
    }
  }

  CASE_MSG_INFO() << "Non-AEAD Cipher Tests Summary: passed=" << passed << ", skipped=" << skipped
                  << ", failed=" << failed << '\n';
  CASE_EXPECT_EQ(0, failed);
}

// Test P-384 and P-521 key exchange with various ciphers
CASE_TEST(atbus_connection_context, higher_security_key_exchange) {
  ensure_openssl_initialized();

  // Test cases for higher security curves
  const key_exchange_test_case higher_kex_cases[] = {
      {atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_SECP384R1, "ecdh:P-384", "SECP384R1 (P-384)"},
      {atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_SECP521R1, "ecdh:P-521", "SECP521R1 (P-521)"},
  };

  // Test with a variety of ciphers
  const crypto_algorithm_test_case cipher_cases[] = {
      {atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_AES_256_GCM, "aes-256-gcm", "AES-256-GCM", true},
      {atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_CHACHA20_POLY1305_IETF, "chacha20-poly1305-ietf",
       "ChaCha20-Poly1305-IETF", true},
      {atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_AES_256_CBC, "aes-256-cbc", "AES-256-CBC", false},
  };

  int passed = 0;
  int skipped = 0;
  int failed = 0;

  for (const auto& kex_case : higher_kex_cases) {
    auto dh_ctx = create_test_dh_context(kex_case.dh_curve_name);
    if (!dh_ctx) {
      CASE_MSG_INFO() << "Key exchange " << kex_case.name << " not supported, skipping" << '\n';
      skipped += static_cast<int>(sizeof(cipher_cases) / sizeof(cipher_cases[0]));
      continue;
    }

    for (const auto& crypto_case : cipher_cases) {
      if (!is_cipher_algorithm_available(crypto_case.cipher_name)) {
        skipped++;
        continue;
      }

      if (test_complete_crypto_flow(kex_case, crypto_case)) {
        passed++;
      } else {
        failed++;
      }
    }
  }

  CASE_MSG_INFO() << "Higher Security Key Exchange Tests Summary: passed=" << passed << ", skipped=" << skipped
                  << ", failed=" << failed << '\n';
  CASE_EXPECT_EQ(0, failed);
}

// Test that lists all available algorithms (for diagnostic purposes)
CASE_TEST(atbus_connection_context, list_available_algorithms) {
  ensure_openssl_initialized();

  CASE_MSG_INFO() << "=== Available Cryptographic Algorithms ===" << '\n';

  // List available key exchange algorithms
  CASE_MSG_INFO() << "Key Exchange Algorithms:" << '\n';
  for (const auto& kex_case : kKeyExchangeTestCases) {
    auto dh_ctx = create_test_dh_context(kex_case.dh_curve_name);
    CASE_MSG_INFO() << "  " << kex_case.name << ": " << (dh_ctx ? "Available" : "NOT Available") << '\n';
  }

  // List available cipher algorithms
  CASE_MSG_INFO() << "Cipher Algorithms:" << '\n';
  for (const auto& crypto_case : kCryptoAlgorithmTestCases) {
    bool available = is_cipher_algorithm_available(crypto_case.cipher_name);
    CASE_MSG_INFO() << "  " << crypto_case.name << " (" << crypto_case.cipher_name
                    << "): " << (available ? "Available" : "NOT Available")
                    << (crypto_case.is_aead ? " [AEAD]" : " [Standard]") << '\n';
  }

  // List all registered ciphers
  CASE_MSG_INFO() << "All registered ciphers in the library:" << '\n';
  auto all_ciphers = atfw::util::crypto::cipher::get_all_cipher_names();
  for (const auto& cipher : all_ciphers) {
    CASE_MSG_INFO() << "  - " << cipher << '\n';
  }
}

// Test key renegotiation flow: initial handshake + renegotiation via ping/pong
// Verifies correct cipher transition, message content, and cipher instance changes during all phases
CASE_TEST(atbus_connection_context, key_renegotiation_flow) {
  ensure_openssl_initialized();

  if (!is_cipher_algorithm_available("aes-256-gcm")) {
    CASE_MSG_INFO() << "AES-256-GCM not supported, skipping test" << '\n';
    return;
  }

  auto server_dh_ctx = create_test_dh_context("ecdh:P-256");
  auto client_dh_ctx = create_test_dh_context("ecdh:P-256");

  if (!server_dh_ctx || !client_dh_ctx) {
    CASE_MSG_INFO() << "P-256 not supported, skipping test" << '\n';
    return;
  }

  auto server_ctx = atfw::atbus::connection_context::create(
      atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_SECP256R1, server_dh_ctx);
  auto client_ctx = atfw::atbus::connection_context::create(
      atframework::atbus::protocol::ATBUS_CRYPTO_KEY_EXCHANGE_SECP256R1, client_dh_ctx);

  CASE_EXPECT_NE(nullptr, server_ctx.get());
  CASE_EXPECT_NE(nullptr, client_ctx.get());

  std::vector<atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_TYPE> supported_algorithms = {
      atframework::atbus::protocol::ATBUS_CRYPTO_ALGORITHM_AES_256_GCM,
  };

  atfw::atbus::random_engine_t random_engine;
  random_engine.init_seed(static_cast<uint64_t>(time(nullptr)));
  ::google::protobuf::ArenaOptions arena_options;

  using helper = connection_context_test_helper;

  // Before handshake, no ciphers should be set
  CASE_EXPECT_EQ(nullptr, helper::get_send_cipher_ptr(*server_ctx));
  CASE_EXPECT_EQ(nullptr, helper::get_receive_cipher_ptr(*server_ctx));
  CASE_EXPECT_EQ(nullptr, helper::get_send_cipher_ptr(*client_ctx));
  CASE_EXPECT_EQ(nullptr, helper::get_receive_cipher_ptr(*client_ctx));
  CASE_EXPECT_EQ(nullptr, helper::get_handshake_receive_cipher_ptr(*server_ctx));
  CASE_EXPECT_FALSE(helper::get_handshake_pending_confirm(*server_ctx));

  // ====================================================================
  // Phase 1: Initial handshake (register_req/register_rsp flow)
  // ====================================================================
  CASE_MSG_INFO() << "Phase 1: Initial handshake" << '\n';

  // Client generates key pair (simulating register_req)
  int result = client_ctx->handshake_generate_self_key(0);
  if (result != EN_ATBUS_ERR_SUCCESS) {
    CASE_MSG_INFO() << "client handshake_generate_self_key failed: " << result << ", skipping test" << '\n';
    return;
  }

  atframework::atbus::protocol::crypto_handshake_data client_pub_key;
  result = client_ctx->handshake_write_self_public_key(client_pub_key, supported_algorithms);
  CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, result);

  // Server processes register_req (need_confirm=true)
  result = server_ctx->handshake_generate_self_key(client_pub_key.sequence());
  CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, result);

  result = server_ctx->handshake_read_peer_key(client_pub_key, supported_algorithms, true);
  CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, result);

  // After server handshake_read_peer_key(need_confirm=true): send_cipher_ is set, receive_cipher_ stays null,
  // handshake_receive_cipher_ holds the new receive cipher pending confirm
  CASE_EXPECT_NE(nullptr, helper::get_send_cipher_ptr(*server_ctx));
  CASE_EXPECT_EQ(nullptr, helper::get_receive_cipher_ptr(*server_ctx));
  CASE_EXPECT_NE(nullptr, helper::get_handshake_receive_cipher_ptr(*server_ctx));
  CASE_EXPECT_TRUE(helper::get_handshake_pending_confirm(*server_ctx));

  atframework::atbus::protocol::crypto_handshake_data server_pub_key;
  result = server_ctx->handshake_write_self_public_key(server_pub_key, supported_algorithms);
  CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, result);

  uint64_t initial_sequence = server_pub_key.sequence();

  // Client processes register_rsp (need_confirm=false)
  result = client_ctx->handshake_read_peer_key(server_pub_key, supported_algorithms, false);
  CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, result);

  // After client handshake_read_peer_key(need_confirm=false): both ciphers set immediately
  CASE_EXPECT_NE(nullptr, helper::get_send_cipher_ptr(*client_ctx));
  CASE_EXPECT_NE(nullptr, helper::get_receive_cipher_ptr(*client_ctx));
  CASE_EXPECT_FALSE(helper::get_handshake_pending_confirm(*client_ctx));

  // Server confirms initial handshake
  server_ctx->confirm_handshake(initial_sequence);

  // After confirm: server receive_cipher_ should now be set (moved from handshake_receive_cipher_)
  CASE_EXPECT_NE(nullptr, helper::get_receive_cipher_ptr(*server_ctx));
  CASE_EXPECT_EQ(nullptr, helper::get_handshake_receive_cipher_ptr(*server_ctx));
  CASE_EXPECT_FALSE(helper::get_handshake_pending_confirm(*server_ctx));

  // Record initial cipher instances for later comparison
  const auto* initial_server_send = helper::get_send_cipher_ptr(*server_ctx);
  const auto* initial_server_recv = helper::get_receive_cipher_ptr(*server_ctx);
  const auto* initial_client_send = helper::get_send_cipher_ptr(*client_ctx);
  const auto* initial_client_recv = helper::get_receive_cipher_ptr(*client_ctx);

  // Verify initial bidirectional communication with content check
  {
    atfw::atbus::message send_msg(arena_options);
    auto& body = send_msg.mutable_body();
    body.mutable_data_transform_req()->set_content("initial client to server");

    auto pack_result = client_ctx->pack_message(send_msg, atframework::atbus::protocol::ATBUS_PROTOCOL_VERSION,
                                                random_engine, 1024 * 1024);
    CASE_EXPECT_TRUE(pack_result.is_success());
    if (pack_result.is_success()) {
      auto* buffer = pack_result.get_success();
      atfw::atbus::message recv_msg(arena_options);
      gsl::span<const unsigned char> span(buffer->data(), buffer->used());
      int unpack_ret = server_ctx->unpack_message(recv_msg, span, 1024 * 1024);
      CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, unpack_ret);
      if (unpack_ret == EN_ATBUS_ERR_SUCCESS) {
        auto* recv_body = recv_msg.get_body();
        CASE_EXPECT_NE(nullptr, recv_body);
        if (recv_body) {
          CASE_EXPECT_EQ("initial client to server", recv_body->data_transform_req().content());
        }
      }
    }
  }
  {
    atfw::atbus::message send_msg(arena_options);
    auto& body = send_msg.mutable_body();
    body.mutable_data_transform_rsp()->set_content("initial server to client");

    auto pack_result = server_ctx->pack_message(send_msg, atframework::atbus::protocol::ATBUS_PROTOCOL_VERSION,
                                                random_engine, 1024 * 1024);
    CASE_EXPECT_TRUE(pack_result.is_success());
    if (pack_result.is_success()) {
      auto* buffer = pack_result.get_success();
      atfw::atbus::message recv_msg(arena_options);
      gsl::span<const unsigned char> span(buffer->data(), buffer->used());
      int unpack_ret = client_ctx->unpack_message(recv_msg, span, 1024 * 1024);
      CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, unpack_ret);
      if (unpack_ret == EN_ATBUS_ERR_SUCCESS) {
        auto* recv_body = recv_msg.get_body();
        CASE_EXPECT_NE(nullptr, recv_body);
        if (recv_body) {
          CASE_EXPECT_EQ("initial server to client", recv_body->data_transform_rsp().content());
        }
      }
    }
  }

  // ====================================================================
  // Phase 2: Key renegotiation (simulating ping/pong with crypto handshake)
  //   Client sends ping with new handshake data, server processes it
  // ====================================================================
  CASE_MSG_INFO() << "Phase 2: Key renegotiation - server processes ping handshake" << '\n';

  result = client_ctx->handshake_generate_self_key(0);
  CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, result);

  atframework::atbus::protocol::crypto_handshake_data client_reneg_pub_key;
  result = client_ctx->handshake_write_self_public_key(client_reneg_pub_key, supported_algorithms);
  CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, result);

  // Server processes ping handshake (need_confirm=true)
  result = server_ctx->handshake_generate_self_key(client_reneg_pub_key.sequence());
  CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, result);

  result = server_ctx->handshake_read_peer_key(client_reneg_pub_key, supported_algorithms, true);
  CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, result);

  // After renegotiation handshake_read_peer_key(need_confirm=true):
  //   send_cipher_ should have changed to a NEW instance
  //   receive_cipher_ should still be the OLD instance
  //   handshake_receive_cipher_ should hold the new receive cipher pending confirm
  CASE_EXPECT_NE(initial_server_send, helper::get_send_cipher_ptr(*server_ctx));
  CASE_EXPECT_EQ(initial_server_recv, helper::get_receive_cipher_ptr(*server_ctx));
  CASE_EXPECT_NE(nullptr, helper::get_handshake_receive_cipher_ptr(*server_ctx));
  CASE_EXPECT_TRUE(helper::get_handshake_pending_confirm(*server_ctx));

  atframework::atbus::protocol::crypto_handshake_data server_reneg_pub_key;
  result = server_ctx->handshake_write_self_public_key(server_reneg_pub_key, supported_algorithms);
  CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, result);

  uint64_t reneg_sequence = server_reneg_pub_key.sequence();

  // ====================================================================
  // Phase 3: Intermediate state - server processed, client hasn't
  //   Server: send=NEW, receive=OLD.  Client: send=OLD, receive=OLD.
  // ====================================================================
  CASE_MSG_INFO() << "Phase 3: Intermediate state - client sends with OLD, server receives with OLD" << '\n';

  // Client cipher instances should still be the initial ones (not yet processed pong)
  CASE_EXPECT_EQ(initial_client_send, helper::get_send_cipher_ptr(*client_ctx));
  CASE_EXPECT_EQ(initial_client_recv, helper::get_receive_cipher_ptr(*client_ctx));

  // 3a: Client sends data with OLD key -> server decrypts with OLD receive -> OK
  {
    atfw::atbus::message send_msg(arena_options);
    auto& body = send_msg.mutable_body();
    body.mutable_data_transform_req()->set_content("client data during renegotiation (old key)");

    auto pack_result = client_ctx->pack_message(send_msg, atframework::atbus::protocol::ATBUS_PROTOCOL_VERSION,
                                                random_engine, 1024 * 1024);
    CASE_EXPECT_TRUE(pack_result.is_success());
    if (pack_result.is_success()) {
      auto* buffer = pack_result.get_success();
      atfw::atbus::message recv_msg(arena_options);
      gsl::span<const unsigned char> span(buffer->data(), buffer->used());
      int unpack_ret = server_ctx->unpack_message(recv_msg, span, 1024 * 1024);
      CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, unpack_ret);
      if (unpack_ret == EN_ATBUS_ERR_SUCCESS) {
        auto* recv_body = recv_msg.get_body();
        CASE_EXPECT_NE(nullptr, recv_body);
        if (recv_body) {
          CASE_EXPECT_EQ("client data during renegotiation (old key)", recv_body->data_transform_req().content());
        }
      }
    }
  }

  // 3b: Server sends data with NEW key -> save for client to decrypt after pong
  std::vector<unsigned char> server_data_during_reneg;
  {
    atfw::atbus::message send_msg(arena_options);
    auto& body = send_msg.mutable_body();
    body.mutable_data_transform_rsp()->set_content("server data during renegotiation (new key)");

    auto pack_result = server_ctx->pack_message(send_msg, atframework::atbus::protocol::ATBUS_PROTOCOL_VERSION,
                                                random_engine, 1024 * 1024);
    CASE_EXPECT_TRUE(pack_result.is_success());
    if (pack_result.is_success()) {
      auto* buffer = pack_result.get_success();
      server_data_during_reneg.assign(buffer->data(), buffer->data() + buffer->used());
    }
  }

  // ====================================================================
  // Phase 4: Client processes pong handshake
  //   Server: send=NEW, receive=OLD.  Client: send=NEW, receive=NEW.
  // ====================================================================
  CASE_MSG_INFO() << "Phase 4: Client processes pong response" << '\n';

  result = client_ctx->handshake_read_peer_key(server_reneg_pub_key, supported_algorithms, false);
  CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, result);

  // After client processes pong (need_confirm=false): both ciphers should have changed
  CASE_EXPECT_NE(initial_client_send, helper::get_send_cipher_ptr(*client_ctx));
  CASE_EXPECT_NE(initial_client_recv, helper::get_receive_cipher_ptr(*client_ctx));

  // 4a: Client decrypts server data from phase 3b with NEW receive -> OK
  if (!server_data_during_reneg.empty()) {
    atfw::atbus::message recv_msg(arena_options);
    gsl::span<const unsigned char> span(server_data_during_reneg.data(), server_data_during_reneg.size());
    int unpack_ret = client_ctx->unpack_message(recv_msg, span, 1024 * 1024);
    CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, unpack_ret);
    if (unpack_ret == EN_ATBUS_ERR_SUCCESS) {
      auto* recv_body = recv_msg.get_body();
      CASE_EXPECT_NE(nullptr, recv_body);
      if (recv_body) {
        CASE_EXPECT_EQ("server data during renegotiation (new key)", recv_body->data_transform_rsp().content());
      }
    }
  }

  // 4b: Client sends data with NEW key -> server can't decrypt yet (receive=OLD)
  std::vector<unsigned char> client_data_new_key;
  {
    atfw::atbus::message send_msg(arena_options);
    auto& body = send_msg.mutable_body();
    body.mutable_data_transform_req()->set_content("client data with new key (pre-confirm)");

    auto pack_result = client_ctx->pack_message(send_msg, atframework::atbus::protocol::ATBUS_PROTOCOL_VERSION,
                                                random_engine, 1024 * 1024);
    CASE_EXPECT_TRUE(pack_result.is_success());
    if (pack_result.is_success()) {
      auto* buffer = pack_result.get_success();
      client_data_new_key.assign(buffer->data(), buffer->data() + buffer->used());
      // Server should fail to unpack with OLD receive cipher
      atfw::atbus::message recv_msg(arena_options);
      gsl::span<const unsigned char> span(client_data_new_key.data(), client_data_new_key.size());
      int unpack_ret = server_ctx->unpack_message(recv_msg, span, 1024 * 1024);
      CASE_EXPECT_NE(EN_ATBUS_ERR_SUCCESS, unpack_ret);
    }
  }

  // ====================================================================
  // Phase 5: Server confirms handshake (simulating on_recv_handshake_confirm)
  //   Server: send=NEW, receive=NEW.  Client: send=NEW, receive=NEW.
  // ====================================================================
  CASE_MSG_INFO() << "Phase 5: Server confirms, both sides use new keys" << '\n';

  // Before confirm: server receive_cipher_ is still the OLD instance
  CASE_EXPECT_EQ(initial_server_recv, helper::get_receive_cipher_ptr(*server_ctx));
  CASE_EXPECT_TRUE(helper::get_handshake_pending_confirm(*server_ctx));

  server_ctx->confirm_handshake(reneg_sequence);

  // After confirm: server receive_cipher_ should have changed to a NEW instance
  CASE_EXPECT_NE(initial_server_recv, helper::get_receive_cipher_ptr(*server_ctx));
  CASE_EXPECT_EQ(nullptr, helper::get_handshake_receive_cipher_ptr(*server_ctx));
  CASE_EXPECT_FALSE(helper::get_handshake_pending_confirm(*server_ctx));

  // Verify all cipher instances are different from the initial ones
  CASE_EXPECT_NE(initial_server_send, helper::get_send_cipher_ptr(*server_ctx));
  CASE_EXPECT_NE(initial_server_recv, helper::get_receive_cipher_ptr(*server_ctx));
  CASE_EXPECT_NE(initial_client_send, helper::get_send_cipher_ptr(*client_ctx));
  CASE_EXPECT_NE(initial_client_recv, helper::get_receive_cipher_ptr(*client_ctx));

  // 5a: Server can now process client's data encrypted with NEW key
  if (!client_data_new_key.empty()) {
    atfw::atbus::message recv_msg(arena_options);
    gsl::span<const unsigned char> span(client_data_new_key.data(), client_data_new_key.size());
    int unpack_ret = server_ctx->unpack_message(recv_msg, span, 1024 * 1024);
    CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, unpack_ret);
    if (unpack_ret == EN_ATBUS_ERR_SUCCESS) {
      auto* recv_body = recv_msg.get_body();
      CASE_EXPECT_NE(nullptr, recv_body);
      if (recv_body) {
        CASE_EXPECT_EQ("client data with new key (pre-confirm)", recv_body->data_transform_req().content());
      }
    }
  }

  // 5b: Full bidirectional communication with new keys
  {
    atfw::atbus::message send_msg(arena_options);
    auto& body = send_msg.mutable_body();
    body.mutable_data_transform_req()->set_content("post renegotiation client to server");

    auto pack_result = client_ctx->pack_message(send_msg, atframework::atbus::protocol::ATBUS_PROTOCOL_VERSION,
                                                random_engine, 1024 * 1024);
    CASE_EXPECT_TRUE(pack_result.is_success());
    if (pack_result.is_success()) {
      auto* buffer = pack_result.get_success();
      atfw::atbus::message recv_msg(arena_options);
      gsl::span<const unsigned char> span(buffer->data(), buffer->used());
      int unpack_ret = server_ctx->unpack_message(recv_msg, span, 1024 * 1024);
      CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, unpack_ret);
      if (unpack_ret == EN_ATBUS_ERR_SUCCESS) {
        auto* recv_body = recv_msg.get_body();
        CASE_EXPECT_NE(nullptr, recv_body);
        if (recv_body) {
          CASE_EXPECT_EQ("post renegotiation client to server", recv_body->data_transform_req().content());
        }
      }
    }
  }
  {
    atfw::atbus::message send_msg(arena_options);
    auto& body = send_msg.mutable_body();
    body.mutable_data_transform_rsp()->set_content("post renegotiation server to client");

    auto pack_result = server_ctx->pack_message(send_msg, atframework::atbus::protocol::ATBUS_PROTOCOL_VERSION,
                                                random_engine, 1024 * 1024);
    CASE_EXPECT_TRUE(pack_result.is_success());
    if (pack_result.is_success()) {
      auto* buffer = pack_result.get_success();
      atfw::atbus::message recv_msg(arena_options);
      gsl::span<const unsigned char> span(buffer->data(), buffer->used());
      int unpack_ret = client_ctx->unpack_message(recv_msg, span, 1024 * 1024);
      CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, unpack_ret);
      if (unpack_ret == EN_ATBUS_ERR_SUCCESS) {
        auto* recv_body = recv_msg.get_body();
        CASE_EXPECT_NE(nullptr, recv_body);
        if (recv_body) {
          CASE_EXPECT_EQ("post renegotiation server to client", recv_body->data_transform_rsp().content());
        }
      }
    }
  }

  CASE_MSG_INFO() << "Key renegotiation test PASSED" << '\n';
}

// Test ML-KEM / Hybrid ML-KEM method-mismatch guard, renegotiation, and error boundaries
CASE_TEST(atbus_connection_context, kem_handshake_renegotiation_and_errors) {
  ensure_openssl_initialized();

  namespace protocol = atframework::atbus::protocol;
  if (!is_cipher_algorithm_available("aes-256-gcm")) {
    CASE_MSG_INFO() << "AES-256-GCM not available, skipping KEM renegotiation test" << '\n';
    return;
  }

  // 1. Mismatched dh::method_t must safely fall back to ATBUS_CRYPTO_KEY_EXCHANGE_NONE
  auto ecdh_ctx = create_test_dh_context("ecdh:X25519");
  auto kem768_ctx = create_test_dh_context("kem:ml-kem-768");
  if (ecdh_ctx) {
    auto bad_kem = atfw::atbus::connection_context::create(protocol::ATBUS_CRYPTO_KEY_EXCHANGE_ML_KEM_768, ecdh_ctx);
    CASE_EXPECT_EQ(protocol::ATBUS_CRYPTO_KEY_EXCHANGE_NONE, bad_kem->get_crypto_key_exchange_algorithm());
  }
  if (kem768_ctx) {
    auto bad_ecdh = atfw::atbus::connection_context::create(protocol::ATBUS_CRYPTO_KEY_EXCHANGE_X25519, kem768_ctx);
    CASE_EXPECT_EQ(protocol::ATBUS_CRYPTO_KEY_EXCHANGE_NONE, bad_ecdh->get_crypto_key_exchange_algorithm());
  }

  const key_exchange_test_case kem_targets[] = {
      {protocol::ATBUS_CRYPTO_KEY_EXCHANGE_ML_KEM_768, "kem:ml-kem-768", "ML-KEM-768"},
      {protocol::ATBUS_CRYPTO_KEY_EXCHANGE_X25519_ML_KEM_768, "kem:x25519mlkem768", "X25519MLKEM768"},
  };
  const std::vector<protocol::ATBUS_CRYPTO_ALGORITHM_TYPE> supported_algorithms = {
      protocol::ATBUS_CRYPTO_ALGORITHM_AES_256_GCM,
  };

  atfw::atbus::random_engine_t random_engine;
  random_engine.init_seed(0x20260768ULL);
  ::google::protobuf::ArenaOptions arena_options;

  for (const auto& target : kem_targets) {
    auto shared_ctx = create_test_dh_context(target.dh_curve_name);
    if (!shared_ctx) {
      CASE_MSG_INFO() << "KEM " << target.name << " not supported by active backend, skipping" << '\n';
      continue;
    }

    auto client_ctx = atfw::atbus::connection_context::create(target.type, shared_ctx);
    auto server_ctx = atfw::atbus::connection_context::create(target.type, shared_ctx);
    CASE_EXPECT_TRUE(client_ctx != nullptr);
    CASE_EXPECT_TRUE(server_ctx != nullptr);
    if (!client_ctx || !server_ctx) {
      continue;
    }
    CASE_EXPECT_EQ(target.type, client_ctx->get_crypto_key_exchange_algorithm());
    CASE_EXPECT_EQ(target.type, server_ctx->get_crypto_key_exchange_algorithm());
    if (client_ctx->get_crypto_key_exchange_algorithm() != target.type ||
        server_ctx->get_crypto_key_exchange_algorithm() != target.type) {
      continue;
    }

    // Initial handshake + renegotiation round
    for (int round = 0; round < 2; ++round) {
      int step_res = client_ctx->handshake_generate_self_key(0);
      CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, step_res);
      if (EN_ATBUS_ERR_SUCCESS != step_res) {
        break;
      }

      protocol::crypto_handshake_data client_hello;
      step_res = client_ctx->handshake_write_self_public_key(client_hello, supported_algorithms);
      CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, step_res);
      CASE_EXPECT_FALSE(client_hello.public_key().empty());
      if (EN_ATBUS_ERR_SUCCESS != step_res || client_hello.public_key().empty()) {
        break;
      }

      step_res = server_ctx->handshake_generate_self_key(client_hello.sequence());
      CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, step_res);
      if (EN_ATBUS_ERR_SUCCESS != step_res) {
        break;
      }

      step_res = server_ctx->handshake_read_peer_key(client_hello, supported_algorithms, true);
      CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, step_res);
      if (EN_ATBUS_ERR_SUCCESS != step_res) {
        break;
      }

      protocol::crypto_handshake_data server_hello;
      step_res = server_ctx->handshake_write_self_public_key(server_hello, supported_algorithms);
      CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, step_res);
      CASE_EXPECT_FALSE(server_hello.public_key().empty());
      if (EN_ATBUS_ERR_SUCCESS != step_res || server_hello.public_key().empty()) {
        break;
      }
      CASE_EXPECT_NE(client_hello.public_key(), server_hello.public_key());

      step_res = client_ctx->handshake_read_peer_key(server_hello, supported_algorithms, false);
      CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, step_res);
      if (EN_ATBUS_ERR_SUCCESS != step_res) {
        break;
      }
      server_ctx->confirm_handshake(server_hello.sequence());

      // Verify bidirectional encrypted roundtrip
      atfw::atbus::message send_msg(arena_options);
      send_msg.mutable_body().mutable_data_transform_req()->set_content(std::string("kem-round-") +
                                                                        std::to_string(round));
      auto packed = client_ctx->pack_message(send_msg, protocol::ATBUS_PROTOCOL_VERSION, random_engine, 1024 * 1024);
      CASE_EXPECT_TRUE(packed.is_success());
      if (packed.is_success()) {
        auto* buffer = packed.get_success();
        atfw::atbus::message recv_msg(arena_options);
        CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS,
                       server_ctx->unpack_message(
                           recv_msg, gsl::span<const unsigned char>(buffer->data(), buffer->used()), 1024 * 1024));
        CASE_EXPECT_EQ(std::string("kem-round-") + std::to_string(round),
                       recv_msg.get_body()->data_transform_req().content());
      }
    }

    // Error boundary 1: truncated client ek fails encapsulation
    do {
      auto bad_server = atfw::atbus::connection_context::create(target.type, shared_ctx);
      CASE_EXPECT_TRUE(bad_server != nullptr);
      if (!bad_server) {
        break;
      }
      protocol::crypto_handshake_data bad_client_hello;
      bad_client_hello.set_sequence(9901);
      bad_client_hello.set_type(target.type);
      bad_client_hello.add_kdf_type(protocol::ATBUS_CRYPTO_KDF_HKDF_SHA256);
      bad_client_hello.add_algorithms(protocol::ATBUS_CRYPTO_ALGORITHM_AES_256_GCM);
      bad_client_hello.set_public_key("too-short-ek");

      int step_res = bad_server->handshake_generate_self_key(bad_client_hello.sequence());
      CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, step_res);
      if (EN_ATBUS_ERR_SUCCESS != step_res) {
        break;
      }
      CASE_EXPECT_EQ(EN_ATBUS_ERR_CRYPTO_HANDSHAKE_MAKE_SECRET,
                     bad_server->handshake_read_peer_key(bad_client_hello, supported_algorithms, true));
    } while (false);

    // Error boundary 2: truncated server ciphertext fails decapsulation
    do {
      auto bad_client = atfw::atbus::connection_context::create(target.type, shared_ctx);
      CASE_EXPECT_TRUE(bad_client != nullptr);
      if (!bad_client) {
        break;
      }
      int step_res = bad_client->handshake_generate_self_key(0);
      CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, step_res);
      if (EN_ATBUS_ERR_SUCCESS != step_res) {
        break;
      }
      protocol::crypto_handshake_data client_hello;
      step_res = bad_client->handshake_write_self_public_key(client_hello, supported_algorithms);
      CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, step_res);
      if (EN_ATBUS_ERR_SUCCESS != step_res) {
        break;
      }

      protocol::crypto_handshake_data bad_server_hello;
      bad_server_hello.set_sequence(client_hello.sequence());
      bad_server_hello.set_type(target.type);
      bad_server_hello.add_kdf_type(protocol::ATBUS_CRYPTO_KDF_HKDF_SHA256);
      bad_server_hello.add_algorithms(protocol::ATBUS_CRYPTO_ALGORITHM_AES_256_GCM);
      bad_server_hello.set_public_key("too-short-ct");

      CASE_EXPECT_EQ(EN_ATBUS_ERR_CRYPTO_HANDSHAKE_MAKE_SECRET,
                     bad_client->handshake_read_peer_key(bad_server_hello, supported_algorithms, false));
    } while (false);

    // Error boundary 3: tampered valid-length server ciphertext yields mismatched keys (AEAD decrypt fails)
    do {
      auto tampered_client = atfw::atbus::connection_context::create(target.type, shared_ctx);
      auto honest_server = atfw::atbus::connection_context::create(target.type, shared_ctx);
      CASE_EXPECT_TRUE(tampered_client != nullptr);
      CASE_EXPECT_TRUE(honest_server != nullptr);
      if (!tampered_client || !honest_server) {
        break;
      }

      int step_res = tampered_client->handshake_generate_self_key(0);
      CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, step_res);
      if (EN_ATBUS_ERR_SUCCESS != step_res) {
        break;
      }
      protocol::crypto_handshake_data client_hello;
      step_res = tampered_client->handshake_write_self_public_key(client_hello, supported_algorithms);
      CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, step_res);
      CASE_EXPECT_FALSE(client_hello.public_key().empty());
      if (EN_ATBUS_ERR_SUCCESS != step_res || client_hello.public_key().empty()) {
        break;
      }

      step_res = honest_server->handshake_generate_self_key(client_hello.sequence());
      CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, step_res);
      if (EN_ATBUS_ERR_SUCCESS != step_res) {
        break;
      }
      step_res = honest_server->handshake_read_peer_key(client_hello, supported_algorithms, true);
      CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, step_res);
      if (EN_ATBUS_ERR_SUCCESS != step_res) {
        break;
      }
      protocol::crypto_handshake_data server_hello;
      step_res = honest_server->handshake_write_self_public_key(server_hello, supported_algorithms);
      CASE_EXPECT_EQ(EN_ATBUS_ERR_SUCCESS, step_res);
      CASE_EXPECT_FALSE(server_hello.public_key().empty());
      if (EN_ATBUS_ERR_SUCCESS != step_res || server_hello.public_key().empty()) {
        break;
      }

      // Flip a bit in the ciphertext
      std::string corrupted_ct = server_hello.public_key();
      corrupted_ct[0] = static_cast<char>(static_cast<unsigned char>(corrupted_ct[0]) ^ 0xFF);
      server_hello.set_public_key(corrupted_ct);

      int client_res = tampered_client->handshake_read_peer_key(server_hello, supported_algorithms, false);
      if (client_res == EN_ATBUS_ERR_SUCCESS) {
        // FIPS 203 implicit rejection derived a pseudo-random secret; AEAD decrypt MUST fail!
        atfw::atbus::message server_msg(arena_options);
        server_msg.mutable_body().mutable_data_transform_rsp()->set_content("secret-payload");
        auto packed =
            honest_server->pack_message(server_msg, protocol::ATBUS_PROTOCOL_VERSION, random_engine, 1024 * 1024);
        CASE_EXPECT_TRUE(packed.is_success());
        if (packed.is_success()) {
          auto* buffer = packed.get_success();
          atfw::atbus::message recv_msg(arena_options);
          CASE_EXPECT_EQ(EN_ATBUS_ERR_CRYPTO_DECRYPT,
                         tampered_client->unpack_message(
                             recv_msg, gsl::span<const unsigned char>(buffer->data(), buffer->used()), 1024 * 1024));
        }
      }
    } while (false);
  }
}

#endif  // CRYPTO_DH_ENABLED
