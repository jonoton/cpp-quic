// cpp-quic - A cross-platform, header-only C++17 library that implements the QUIC transport protocol
// https://github.com/jonoton/cpp-quic
// Copyright (c) 2026 cpp-quic
// Licensed under the MIT License. SPDX-License-Identifier: MIT

#pragma once

#include <algorithm>
#include <cmath>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <climits>
#include <stdexcept>
#include <set>
#include <string>
#include <thread>
#include <unordered_map>
#include <variant>
#include <vector>

#include "cppudpnet.hpp"
#include "cpppubsub.hpp"
#include "cppasyncworker.hpp"

#ifdef _WIN32
// Undefine conflicting WinCrypt macros that clash with OpenSSL names
#undef X509_NAME
#undef X509_EXTENSIONS
#undef X509_CERT_TO_BE_SIGNED
#undef PKCS7_ISSUER_AND_SERIAL
#undef PKCS7_SIGNER_INFO
#undef OCSP_REQUEST
#undef OCSP_RESPONSE
#endif

#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/x509.h>

namespace cppquic {

constexpr int VERSION_MAJOR = 1;
constexpr int VERSION_MINOR = 16;
constexpr int VERSION_PATCH = 0;

/**
 * @brief Returns the library version as a string.
 * @return A reference to the version string in "MAJOR.MINOR.PATCH" format.
 */
inline const std::string &version() {
  static const std::string version_str = []() {
    return std::to_string(VERSION_MAJOR) + "." + std::to_string(VERSION_MINOR) +
           "." + std::to_string(VERSION_PATCH);
  }();
  return version_str;
}

// ============================================================================
// Logging
// ============================================================================

/**
 * @brief Represents the severity of a log message.
 */
enum class LogSeverity { Debug, Info, Warn, Error };

/**
 * @brief Callback type for custom logging.
 */
using LogCallback =
    std::function<void(LogSeverity severity, const std::string &className,
                       const std::string &message)>;

/**
 * @brief Performs a high-precision, CPU-friendly yield sleep until a target
 * time point is reached. Helpful for sub-millisecond pacing delays.
 */
inline void PreciseSleepUntil(std::chrono::steady_clock::time_point target) {
  while (std::chrono::steady_clock::now() < target) {
    std::this_thread::yield();
  }
}

/**
 * @brief Performs a high-precision, CPU-friendly yield sleep for a given
 * duration. Helpful for sub-millisecond pacing delays.
 */
inline void PreciseSleep(std::chrono::microseconds duration) {
  PreciseSleepUntil(std::chrono::steady_clock::now() + duration);
}

/**
 * @brief Type of self-signed certificate to generate automatically if none is
 * provided.
 */
enum class SelfSignedCertType {
  ECDSA,  // Default: Modern, fast (prime256v1)
  RSA     // Legacy: 2048-bit RSA
};

namespace internal {

/**
 * @brief Fills a buffer with cryptographically secure random bytes.
 * @throws std::runtime_error if the TLS library's CSPRNG fails.
 */
inline void SecureRandomBytes(uint8_t *out, size_t len) {
  if (len == 0) return;
  if (len > static_cast<size_t>(INT_MAX) ||
      RAND_bytes(out, static_cast<int>(len)) != 1) {
    throw std::runtime_error("RAND_bytes failed to generate random bytes");
  }
}

inline std::mutex &GetLoggerMutex() {
  static std::mutex mtx;
  return mtx;
}

inline LogCallback &GetLogger() {
  static LogCallback logger = nullptr;
  return logger;
}

inline void Log(LogSeverity severity, const std::string &className,
                const std::string &message) {
  std::lock_guard<std::mutex> lock(GetLoggerMutex());
  auto &logger = GetLogger();
  if (logger) {
    logger(severity, className, message);
  }
}

inline bool EncryptData(const std::vector<uint8_t> &key,
                        const std::vector<uint8_t> &iv,
                        const std::vector<uint8_t> &plaintext,
                        std::vector<uint8_t> &ciphertext_out,
                        const std::vector<uint8_t> &aad = {}) {
  // AES-128-GCM / AES-256-GCM with a 96-bit nonce only; anything else would
  // make OpenSSL read past the end of the key or IV.
  if ((key.size() != 16 && key.size() != 32) || iv.size() != 12) return false;

  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (!ctx) return false;

  const EVP_CIPHER *cipher =
      (key.size() == 32) ? EVP_aes_256_gcm() : EVP_aes_128_gcm();
  if (1 != EVP_EncryptInit_ex(ctx, cipher, NULL, NULL, NULL)) {
    EVP_CIPHER_CTX_free(ctx);
    return false;
  }
  if (1 != EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, iv.size(), NULL)) {
    EVP_CIPHER_CTX_free(ctx);
    return false;
  }
  if (1 != EVP_EncryptInit_ex(ctx, NULL, NULL, key.data(), iv.data())) {
    EVP_CIPHER_CTX_free(ctx);
    return false;
  }

  if (!aad.empty()) {
    int outlen = 0;
    if (1 != EVP_EncryptUpdate(ctx, NULL, &outlen, aad.data(), aad.size())) {
      EVP_CIPHER_CTX_free(ctx);
      return false;
    }
  }

  ciphertext_out.resize(plaintext.size() + 16);
  int len = 0;
  int ciphertext_len = 0;

  if (1 != EVP_EncryptUpdate(ctx, ciphertext_out.data(), &len, plaintext.data(),
                             plaintext.size())) {
    EVP_CIPHER_CTX_free(ctx);
    return false;
  }
  ciphertext_len = len;

  if (1 != EVP_EncryptFinal_ex(ctx, ciphertext_out.data() + len, &len)) {
    EVP_CIPHER_CTX_free(ctx);
    return false;
  }
  ciphertext_len += len;

  if (1 != EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16,
                               ciphertext_out.data() + ciphertext_len)) {
    EVP_CIPHER_CTX_free(ctx);
    return false;
  }
  ciphertext_out.resize(ciphertext_len + 16);

  EVP_CIPHER_CTX_free(ctx);
  return true;
}

inline bool DecryptData(const std::vector<uint8_t> &key,
                        const std::vector<uint8_t> &iv,
                        const std::vector<uint8_t> &ciphertext_with_tag,
                        std::vector<uint8_t> &plaintext_out,
                        const std::vector<uint8_t> &aad = {}) {
  if (ciphertext_with_tag.size() < 16) return false;
  if ((key.size() != 16 && key.size() != 32) || iv.size() != 12) return false;

  int ciphertext_len = ciphertext_with_tag.size() - 16;
  void *tag_ptr =
      const_cast<uint8_t *>(ciphertext_with_tag.data() + ciphertext_len);

  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (!ctx) return false;

  const EVP_CIPHER *cipher =
      (key.size() == 32) ? EVP_aes_256_gcm() : EVP_aes_128_gcm();
  if (1 != EVP_DecryptInit_ex(ctx, cipher, NULL, NULL, NULL)) {
    EVP_CIPHER_CTX_free(ctx);
    return false;
  }
  if (1 != EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, iv.size(), NULL)) {
    EVP_CIPHER_CTX_free(ctx);
    return false;
  }
  if (1 != EVP_DecryptInit_ex(ctx, NULL, NULL, key.data(), iv.data())) {
    EVP_CIPHER_CTX_free(ctx);
    return false;
  }
  if (1 != EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, tag_ptr)) {
    EVP_CIPHER_CTX_free(ctx);
    return false;
  }

  if (!aad.empty()) {
    int outlen = 0;
    if (1 != EVP_DecryptUpdate(ctx, NULL, &outlen, aad.data(), aad.size())) {
      EVP_CIPHER_CTX_free(ctx);
      return false;
    }
  }

  plaintext_out.resize(ciphertext_len);
  int len = 0;
  int plaintext_len = 0;

  if (1 != EVP_DecryptUpdate(ctx, plaintext_out.data(), &len,
                             ciphertext_with_tag.data(), ciphertext_len)) {
    EVP_CIPHER_CTX_free(ctx);
    return false;
  }
  plaintext_len = len;

  int ret = EVP_DecryptFinal_ex(ctx, plaintext_out.data() + len, &len);
  EVP_CIPHER_CTX_free(ctx);

  if (ret > 0) {
    plaintext_len += len;
    plaintext_out.resize(plaintext_len);
    return true;
  } else {
    return false;
  }
}

// QUIC variable-length integer helper functions (RFC 9000 Section 16)
inline void WriteVarInt(std::vector<uint8_t> &buf, uint64_t val) {
  if (val <= 63) {
    buf.push_back(static_cast<uint8_t>(val));
  } else if (val <= 16383) {
    buf.push_back(static_cast<uint8_t>(0x40 | ((val >> 8) & 0x3F)));
    buf.push_back(static_cast<uint8_t>(val & 0xFF));
  } else if (val <= 1073741823) {
    buf.push_back(static_cast<uint8_t>(0x80 | ((val >> 24) & 0x3F)));
    buf.push_back(static_cast<uint8_t>((val >> 16) & 0xFF));
    buf.push_back(static_cast<uint8_t>((val >> 8) & 0xFF));
    buf.push_back(static_cast<uint8_t>(val & 0xFF));
  } else {
    buf.push_back(static_cast<uint8_t>(0xC0 | ((val >> 56) & 0x3F)));
    buf.push_back(static_cast<uint8_t>((val >> 48) & 0xFF));
    buf.push_back(static_cast<uint8_t>((val >> 40) & 0xFF));
    buf.push_back(static_cast<uint8_t>((val >> 32) & 0xFF));
    buf.push_back(static_cast<uint8_t>((val >> 24) & 0xFF));
    buf.push_back(static_cast<uint8_t>((val >> 16) & 0xFF));
    buf.push_back(static_cast<uint8_t>((val >> 8) & 0xFF));
    buf.push_back(static_cast<uint8_t>(val & 0xFF));
  }
}

inline bool ReadVarInt(const uint8_t *buf, size_t len, size_t &offset,
                       uint64_t &out) {
  if (offset >= len) return false;
  uint8_t first = buf[offset];
  uint8_t type = first >> 6;
  size_t bytes_needed = 0;
  if (type == 0)
    bytes_needed = 1;
  else if (type == 1)
    bytes_needed = 2;
  else if (type == 2)
    bytes_needed = 4;
  else if (type == 3)
    bytes_needed = 8;

  if (offset + bytes_needed > len) return false;

  if (bytes_needed == 1) {
    out = first & 0x3F;
  } else if (bytes_needed == 2) {
    out = ((first & 0x3F) << 8) | buf[offset + 1];
  } else if (bytes_needed == 4) {
    out = ((first & 0x3F) << 24) | (buf[offset + 1] << 16) |
          (buf[offset + 2] << 8) | buf[offset + 3];
  } else {
    out = 0;
    out |= (static_cast<uint64_t>(first & 0x3F) << 56);
    out |= (static_cast<uint64_t>(buf[offset + 1]) << 48);
    out |= (static_cast<uint64_t>(buf[offset + 2]) << 40);
    out |= (static_cast<uint64_t>(buf[offset + 3]) << 32);
    out |= (static_cast<uint64_t>(buf[offset + 4]) << 24);
    out |= (static_cast<uint64_t>(buf[offset + 5]) << 16);
    out |= (static_cast<uint64_t>(buf[offset + 6]) << 8);
    out |= static_cast<uint64_t>(buf[offset + 7]);
  }
  offset += bytes_needed;
  return true;
}

// RFC 9001 HKDF Key Derivation functions
inline std::vector<uint8_t> HKDF_Extract(const std::vector<uint8_t> &salt,
                                         const std::vector<uint8_t> &ikm) {
  std::vector<uint8_t> prk(32);
  unsigned int prk_len = 32;
  HMAC(EVP_sha256(), salt.data(), salt.size(), ikm.data(), ikm.size(),
       prk.data(), &prk_len);
  prk.resize(prk_len);
  return prk;
}

inline std::vector<uint8_t> HKDF_Expand(const std::vector<uint8_t> &prk,
                                        const std::vector<uint8_t> &info,
                                        size_t L) {
  std::vector<uint8_t> okm;
  okm.reserve(L);
  std::vector<uint8_t> T;
  uint8_t counter = 1;
  const EVP_MD *md = (prk.size() == 48) ? EVP_sha384() : EVP_sha256();
  size_t hash_len = (prk.size() == 48) ? 48 : 32;
  while (okm.size() < L) {
    std::vector<uint8_t> input = T;
    input.insert(input.end(), info.begin(), info.end());
    input.push_back(counter);

    std::vector<uint8_t> tmp(hash_len);
    unsigned int tmp_len = hash_len;
    HMAC(md, prk.data(), prk.size(), input.data(), input.size(), tmp.data(),
         &tmp_len);
    tmp.resize(tmp_len);

    size_t remaining = L - okm.size();
    size_t to_copy = std::min(remaining, (size_t)tmp.size());
    okm.insert(okm.end(), tmp.begin(), tmp.begin() + to_copy);
    T = std::move(tmp);
    counter++;
  }
  return okm;
}

inline std::vector<uint8_t> HKDF_Expand_Label(
    const std::vector<uint8_t> &secret, const std::string &label,
    const std::vector<uint8_t> &context, size_t length) {
  std::string full_label = "tls13 " + label;
  std::vector<uint8_t> hkdf_label;
  hkdf_label.push_back(static_cast<uint8_t>((length >> 8) & 0xFF));
  hkdf_label.push_back(static_cast<uint8_t>(length & 0xFF));
  hkdf_label.push_back(static_cast<uint8_t>(full_label.size()));
  hkdf_label.insert(hkdf_label.end(), full_label.begin(), full_label.end());
  hkdf_label.push_back(static_cast<uint8_t>(context.size()));
  hkdf_label.insert(hkdf_label.end(), context.begin(), context.end());
  return HKDF_Expand(secret, hkdf_label, length);
}

inline std::vector<uint8_t> HKDF_Expand_Label_QUIC(
    const std::vector<uint8_t> &secret, const std::string &label,
    const std::vector<uint8_t> &context, size_t length) {
  std::string full_label = "tls13 quic " + label;
  std::vector<uint8_t> hkdf_label;
  hkdf_label.push_back(static_cast<uint8_t>((length >> 8) & 0xFF));
  hkdf_label.push_back(static_cast<uint8_t>(length & 0xFF));
  hkdf_label.push_back(static_cast<uint8_t>(full_label.size()));
  hkdf_label.insert(hkdf_label.end(), full_label.begin(), full_label.end());
  hkdf_label.push_back(static_cast<uint8_t>(context.size()));
  hkdf_label.insert(hkdf_label.end(), context.begin(), context.end());
  return HKDF_Expand(secret, hkdf_label, length);
}

// RFC 9001 §6.1: Header protection keys do not rotate across key updates.
inline bool DeriveNextApplicationKeys(const std::vector<uint8_t> &secret,
                                      size_t key_len,
                                      std::vector<uint8_t> &next_secret,
                                      std::vector<uint8_t> &next_key,
                                      std::vector<uint8_t> &next_iv) {
  if (secret.empty() || (key_len != 16 && key_len != 32)) {
    return false;
  }
  next_secret = HKDF_Expand_Label_QUIC(secret, "ku", {}, secret.size());
  next_key = HKDF_Expand_Label_QUIC(next_secret, "key", {}, key_len);
  next_iv = HKDF_Expand_Label_QUIC(next_secret, "iv", {}, 12);
  return next_secret.size() == secret.size() && next_key.size() == key_len &&
         next_iv.size() == 12;
}

}  // namespace internal
class QuicConnection;
namespace internal {
inline void QuicKeylogCallback(const SSL *ssl, const char *line);

inline std::vector<uint8_t> HexToBytes(const std::string &hex) {
  std::vector<uint8_t> bytes;
  bytes.reserve(hex.size() / 2);
  for (size_t i = 0; i < hex.size(); i += 2) {
    if (i + 1 < hex.size()) {
      std::string byteString = hex.substr(i, 2);
      uint8_t byte =
          static_cast<uint8_t>(std::strtol(byteString.c_str(), nullptr, 16));
      bytes.push_back(byte);
    }
  }
  return bytes;
}

inline bool ComputeHPMask(const std::vector<uint8_t> &hp_key,
                          const uint8_t *sample, uint8_t *mask_out) {
  if (hp_key.size() < 16) return false;
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (!ctx) return false;

  const EVP_CIPHER *cipher =
      (hp_key.size() == 32) ? EVP_aes_256_ecb() : EVP_aes_128_ecb();
  if (1 != EVP_EncryptInit_ex(ctx, cipher, NULL, hp_key.data(), NULL)) {
    EVP_CIPHER_CTX_free(ctx);
    return false;
  }
  EVP_CIPHER_CTX_set_padding(ctx, 0);
  int out_len = 0;
  if (1 != EVP_EncryptUpdate(ctx, mask_out, &out_len, sample, 16)) {
    EVP_CIPHER_CTX_free(ctx);
    return false;
  }
  EVP_CIPHER_CTX_free(ctx);
  return true;
}

// In-Memory Self-Signed Certificate Generation
inline bool GenerateSelfSignedCert(
    SSL_CTX *ctx, SelfSignedCertType type = SelfSignedCertType::ECDSA) {
  EVP_PKEY *pkey = nullptr;
  EVP_PKEY_CTX *pctx = nullptr;

  if (type == SelfSignedCertType::ECDSA) {
    pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
    if (!pctx) return false;
    if (EVP_PKEY_keygen_init(pctx) <= 0) {
      EVP_PKEY_CTX_free(pctx);
      return false;
    }
    if (EVP_PKEY_CTX_set_ec_paramgen_curve_nid(pctx, NID_X9_62_prime256v1) <=
        0) {
      EVP_PKEY_CTX_free(pctx);
      return false;
    }
  } else {
    pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
    if (!pctx) return false;
    if (EVP_PKEY_keygen_init(pctx) <= 0) {
      EVP_PKEY_CTX_free(pctx);
      return false;
    }
    if (EVP_PKEY_CTX_set_rsa_keygen_bits(pctx, 2048) <= 0) {
      EVP_PKEY_CTX_free(pctx);
      return false;
    }
  }

  if (EVP_PKEY_keygen(pctx, &pkey) <= 0) {
    EVP_PKEY_CTX_free(pctx);
    return false;
  }
  EVP_PKEY_CTX_free(pctx);

  X509 *x509 = X509_new();
  if (!x509) {
    EVP_PKEY_free(pkey);
    return false;
  }

  ASN1_INTEGER_set(X509_get_serialNumber(x509), 1);
  X509_gmtime_adj(X509_get_notBefore(x509), 0);
  X509_gmtime_adj(X509_get_notAfter(x509), 31536000L);  // 1 year expiry

  X509_set_pubkey(x509, pkey);

  X509_NAME *name = X509_get_subject_name(x509);
  X509_NAME_add_entry_by_txt(name, "C", MBSTRING_ASC,
                             (const unsigned char *)"US", -1, -1, 0);
  X509_NAME_add_entry_by_txt(name, "O", MBSTRING_ASC,
                             (const unsigned char *)"cppquic", -1, -1, 0);
  X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                             (const unsigned char *)"localhost", -1, -1, 0);
  X509_set_issuer_name(x509, name);

  if (X509_sign(x509, pkey, EVP_sha256()) <= 0) {
    X509_free(x509);
    EVP_PKEY_free(pkey);
    return false;
  }

  if (SSL_CTX_use_certificate(ctx, x509) <= 0) {
    X509_free(x509);
    EVP_PKEY_free(pkey);
    return false;
  }
  if (SSL_CTX_use_PrivateKey(ctx, pkey) <= 0) {
    X509_free(x509);
    EVP_PKEY_free(pkey);
    return false;
  }

  X509_free(x509);
  EVP_PKEY_free(pkey);
  return true;
}

}  // namespace internal

/**
 * @brief Sets the global logger callback.
 * @param callback The logger callback, or nullptr to clear.
 */
inline void SetLogger(LogCallback callback) {
  std::lock_guard<std::mutex> lock(internal::GetLoggerMutex());
  internal::GetLogger() = std::move(callback);
}

// ============================================================================
// Utility
// ============================================================================

/**
 * @brief A structure representing a scaled numeric value and its unit label.
 */
struct ScaledUnit {
  double value;
  const char *unit;
};

/**
 * @brief Scales a byte count to its most appropriate binary unit.
 */
inline ScaledUnit ScaleBytes(uint64_t bytes) {
  double size = static_cast<double>(bytes);
  const char *units[] = {"B", "KB", "MB", "GB", "TB"};
  int unit_idx = 0;
  while (size >= 1024.0 && unit_idx < 4) {
    size /= 1024.0;
    unit_idx++;
  }
  return {size, units[unit_idx]};
}

/**
 * @brief Scales a bit rate to its most appropriate decimal unit.
 */
inline ScaledUnit ScaleBits(double bits_per_sec) {
  double rate = bits_per_sec;
  const char *units[] = {"bps", "Kbps", "Mbps", "Gbps", "Tbps"};
  int unit_idx = 0;
  while (rate >= 1000.0 && unit_idx < 4) {
    rate /= 1000.0;
    unit_idx++;
  }
  return {rate, units[unit_idx]};
}

// ============================================================================
// Connection ID
// ============================================================================

/**
 * @brief A variable-length QUIC connection identifier (up to 20 bytes).
 */
struct ConnectionId {
  uint8_t data[20] = {0};
  uint8_t length = 8;

  bool operator==(const ConnectionId &other) const {
    if (length != other.length) return false;
    return std::memcmp(data, other.data, length) == 0;
  }

  bool operator!=(const ConnectionId &other) const { return !(*this == other); }

  bool IsZero() const {
    for (int i = 0; i < length; ++i) {
      if (data[i] != 0) return false;
    }
    return true;
  }

  std::string ToHex() const {
    static const char hex_chars[] = "0123456789abcdef";
    std::string result;
    result.reserve(length * 2);
    for (int i = 0; i < length; ++i) {
      result += hex_chars[(data[i] >> 4) & 0x0F];
      result += hex_chars[data[i] & 0x0F];
    }
    return result;
  }

  /**
   * @brief Serializes this ConnectionId into the end of a byte vector.
   */
  void Serialize(std::vector<uint8_t> &buf) const {
    buf.insert(buf.end(), data, data + length);
  }

  /**
   * @brief Deserializes a ConnectionId from a buffer at the given offset.
   * @return true on success, false if not enough bytes remain.
   */
  static bool Deserialize(const uint8_t *buf, size_t len, size_t &offset,
                          ConnectionId &out, uint8_t expected_len = 8) {
    if (offset + expected_len > len) return false;
    std::memcpy(out.data, buf + offset, expected_len);
    out.length = expected_len;
    offset += expected_len;
    return true;
  }
};

/**
 * @brief Hash function for ConnectionId.
 */
struct ConnectionIdHash {
  size_t operator()(const ConnectionId &id) const {
    size_t hash = 0;
    for (int i = 0; i < id.length; ++i) {
      hash ^= std::hash<uint8_t>{}(id.data[i]) << ((i % 8) * 4);
    }
    return hash;
  }
};

namespace internal {

// Reconstruct full packet number from truncated packet number (RFC 9000 Appendix A)
inline uint64_t DecodePacketNumber(uint64_t largest_pn, uint64_t truncated_pn,
                                   size_t pn_nbits) {
  uint64_t expected_pn = largest_pn + 1;
  uint64_t pn_win = UINT64_C(1) << pn_nbits;
  uint64_t pn_hwin = pn_win / 2;
  uint64_t pn_mask = pn_win - 1;
  uint64_t candidate_pn = (expected_pn & ~pn_mask) | truncated_pn;

  if (candidate_pn + pn_hwin <= expected_pn &&
      candidate_pn < (UINT64_C(1) << 62) - pn_win) {
    return candidate_pn + pn_win;
  }
  if (candidate_pn > expected_pn + pn_hwin && candidate_pn >= pn_win) {
    return candidate_pn - pn_win;
  }
  return candidate_pn;
}

inline ConnectionId GenerateConnectionId(uint8_t length = 8) {
  ConnectionId id;
  id.length = (length >= 1 && length <= 20) ? length : 8;
  // An all-zero ID is used as an "unset" sentinel, so never return one.
  do {
    SecureRandomBytes(id.data, id.length);
  } while (id.IsZero());
  return id;
}

}  // namespace internal

// ============================================================================
// Stream ID
// ============================================================================

/**
 * @brief QUIC stream types.
 *
 * Stream ID encoding (low 2 bits):
 *   0b00 = Client-Initiated, Bidirectional
 *   0b01 = Server-Initiated, Bidirectional
 *   0b10 = Client-Initiated, Unidirectional
 *   0b11 = Server-Initiated, Unidirectional
 */
enum class StreamType : uint8_t {
  ClientBidi = 0x00,
  ServerBidi = 0x01,
  ClientUni = 0x02,
  ServerUni = 0x03,
};

/**
 * @brief Creates a stream ID from a sequence number and type.
 */
inline uint64_t MakeStreamId(uint64_t sequence, StreamType type) {
  return (sequence << 2) | static_cast<uint64_t>(type);
}

/**
 * @brief Extracts the stream type from a stream ID.
 */
inline StreamType GetStreamType(uint64_t stream_id) {
  return static_cast<StreamType>(stream_id & 0x03);
}

/**
 * @brief Checks if a stream ID was initiated by the client.
 */
inline bool IsClientInitiated(uint64_t stream_id) {
  return (stream_id & 0x01) == 0;
}

/**
 * @brief Checks if a stream is bidirectional.
 */
inline bool IsBidirectional(uint64_t stream_id) {
  return (stream_id & 0x02) == 0;
}

// ============================================================================
// Frame Types
// ============================================================================

/**
 * @brief QUIC frame type identifiers.
 */
enum class FrameType : uint8_t {
  PADDING = 0x00,
  PING = 0x01,
  ACK = 0x02,
  RESET_STREAM = 0x04,
  STOP_SENDING = 0x05,
  CRYPTO = 0x06,
  NEW_TOKEN = 0x07,
  STREAM = 0x08,  // 0x08 to 0x0F
  MAX_DATA = 0x10,
  MAX_STREAM_DATA = 0x11,
  MAX_STREAMS_BIDI = 0x12,
  MAX_STREAMS_UNI = 0x13,
  DATA_BLOCKED = 0x14,
  STREAM_DATA_BLOCKED = 0x15,
  STREAMS_BLOCKED_BIDI = 0x16,
  STREAMS_BLOCKED_UNI = 0x17,
  NEW_CONNECTION_ID = 0x18,
  RETIRE_CONNECTION_ID = 0x19,
  PATH_CHALLENGE = 0x1a,
  PATH_RESPONSE = 0x1b,
  CONNECTION_CLOSE = 0x1c,
  CONNECTION_CLOSE_APP = 0x1d,
  HANDSHAKE_DONE = 0x1e,
};

/**
 * @brief A STREAM frame carrying ordered data for a specific stream.
 */
struct StreamFrame {
  uint64_t stream_id = 0;
  uint64_t offset = 0;
  bool fin = false;
  std::vector<uint8_t> data;
};

/**
 * @brief An ACK frame acknowledging receipt of packets.
 */
struct AckFrame {
  uint64_t largest_acknowledged = 0;
  uint64_t ack_delay_us = 0;
  std::vector<uint64_t> acknowledged_packets;
};

/**
 * @brief A CRYPTO frame for connection establishment carrying TLS messages.
 */
struct CryptoFrame {
  uint64_t offset = 0;
  std::vector<uint8_t> data;
};

/**
 * @brief A PING frame for keep-alive and RTT probing.
 */
struct PingFrame {};

/**
 * @brief A CONNECTION_CLOSE frame for graceful shutdown.
 */
struct ConnectionCloseFrame {
  uint64_t error_code = 0;
  std::string reason;
  bool is_app = false;
  uint64_t frame_type = 0;
};

/**
 * @brief A RESET_STREAM frame for abruptly terminating a stream.
 */
struct ResetStreamFrame {
  uint64_t stream_id = 0;
  uint64_t error_code = 0;
  uint64_t final_size = 0;
};

/**
 * @brief A PADDING frame for padding packets.
 */
struct PaddingFrame {};

/**
 * @brief A STOP_SENDING frame to request termination of a stream.
 */
struct StopSendingFrame {
  uint64_t stream_id = 0;
  uint64_t error_code = 0;
};

/**
 * @brief A NEW_TOKEN frame to provide a client with a token.
 */
struct NewTokenFrame {
  std::vector<uint8_t> token;
};

/**
 * @brief A MAX_DATA frame to increase connection flow control limit.
 */
struct MaxDataFrame {
  uint64_t max_data = 0;
};

/**
 * @brief A MAX_STREAM_DATA frame to increase stream flow control limit.
 */
struct MaxStreamDataFrame {
  uint64_t stream_id = 0;
  uint64_t max_stream_data = 0;
};

/**
 * @brief A MAX_STREAMS frame to increase stream limits.
 */
struct MaxStreamsFrame {
  bool unidirectional = false;
  uint64_t max_streams = 0;
};

/**
 * @brief A DATA_BLOCKED frame to signal connection flow control limit reached.
 */
struct DataBlockedFrame {
  uint64_t data_limit = 0;
};

/**
 * @brief A STREAM_DATA_BLOCKED frame to signal stream flow control limit
 * reached.
 */
struct StreamDataBlockedFrame {
  uint64_t stream_id = 0;
  uint64_t stream_data_limit = 0;
};

/**
 * @brief A STREAMS_BLOCKED frame to signal stream limit reached.
 */
struct StreamsBlockedFrame {
  bool unidirectional = false;
  uint64_t stream_limit = 0;
};

/**
 * @brief A NEW_CONNECTION_ID frame to offer an alternative Connection ID.
 */
struct NewConnectionIdFrame {
  uint64_t sequence_number = 0;
  uint64_t retire_prior_to = 0;
  ConnectionId connection_id;
  std::vector<uint8_t> stateless_reset_token;
};

/**
 * @brief A RETIRE_CONNECTION_ID frame to retire an alternative Connection ID.
 */
struct RetireConnectionIdFrame {
  uint64_t sequence_number = 0;
};

/**
 * @brief A PATH_CHALLENGE frame for path validation.
 */
struct PathChallengeFrame {
  uint8_t data[8] = {0};
};

/**
 * @brief A PATH_RESPONSE frame responding to a path challenge.
 */
struct PathResponseFrame {
  uint8_t data[8] = {0};
};

/**
 * @brief A HANDSHAKE_DONE frame signals handshake completion.
 */
struct HandshakeDoneFrame {};

namespace internal {
/**
 * @brief Best reconstruction of a received STREAM frame's type byte
 * (0x08-0x0f) for CONNECTION_CLOSE: OFF when the offset is non-zero, LEN,
 * and FIN. The exact type byte is not kept after parsing.
 */
inline uint64_t StreamFrameWireType(const StreamFrame &f) {
  return 0x08 | (f.offset != 0 ? 0x04 : 0x00) | 0x02 | (f.fin ? 0x01 : 0x00);
}
}  // namespace internal

/**
 * @brief A variant type encompassing all QUIC frame types.
 */
using QuicFrame =
    std::variant<StreamFrame, AckFrame, CryptoFrame, PingFrame,
                 ConnectionCloseFrame, ResetStreamFrame, PaddingFrame,
                 StopSendingFrame, NewTokenFrame, MaxDataFrame,
                 MaxStreamDataFrame, MaxStreamsFrame, DataBlockedFrame,
                 StreamDataBlockedFrame, StreamsBlockedFrame,
                 NewConnectionIdFrame, RetireConnectionIdFrame,
                 PathChallengeFrame, PathResponseFrame, HandshakeDoneFrame>;

// ============================================================================
// Serialization Helpers
// ============================================================================

namespace internal {

inline void WriteUint8(std::vector<uint8_t> &buf, uint8_t val) {
  buf.push_back(val);
}

inline void WriteUint16(std::vector<uint8_t> &buf, uint16_t val) {
  buf.push_back(static_cast<uint8_t>((val >> 8) & 0xFF));
  buf.push_back(static_cast<uint8_t>(val & 0xFF));
}

inline void WriteUint32(std::vector<uint8_t> &buf, uint32_t val) {
  buf.push_back(static_cast<uint8_t>((val >> 24) & 0xFF));
  buf.push_back(static_cast<uint8_t>((val >> 16) & 0xFF));
  buf.push_back(static_cast<uint8_t>((val >> 8) & 0xFF));
  buf.push_back(static_cast<uint8_t>(val & 0xFF));
}

inline void WriteUint64(std::vector<uint8_t> &buf, uint64_t val) {
  for (int i = 7; i >= 0; --i) {
    buf.push_back(static_cast<uint8_t>((val >> (i * 8)) & 0xFF));
  }
}

inline void WriteBytes(std::vector<uint8_t> &buf, const uint8_t *data,
                       size_t len) {
  buf.insert(buf.end(), data, data + len);
}

inline bool ReadUint8(const uint8_t *buf, size_t len, size_t &offset,
                      uint8_t &out) {
  if (offset + 1 > len) return false;
  out = buf[offset++];
  return true;
}

inline bool ReadUint16(const uint8_t *buf, size_t len, size_t &offset,
                       uint16_t &out) {
  if (offset + 2 > len) return false;
  out = static_cast<uint16_t>((buf[offset] << 8) | buf[offset + 1]);
  offset += 2;
  return true;
}

inline bool ReadUint32(const uint8_t *buf, size_t len, size_t &offset,
                       uint32_t &out) {
  if (offset + 4 > len) return false;
  out = static_cast<uint32_t>((buf[offset] << 24) | (buf[offset + 1] << 16) |
                              (buf[offset + 2] << 8) | buf[offset + 3]);
  offset += 4;
  return true;
}

inline bool ReadUint64(const uint8_t *buf, size_t len, size_t &offset,
                       uint64_t &out) {
  if (offset + 8 > len) return false;
  out = 0;
  for (int i = 0; i < 8; ++i) {
    out = (out << 8) | buf[offset + i];
  }
  offset += 8;
  return true;
}

// Serialize a single frame into the buffer
inline void SerializeFrame(std::vector<uint8_t> &buf, const QuicFrame &frame) {
  std::visit(
      [&buf](auto &&f) {
        using T = std::decay_t<decltype(f)>;

        if constexpr (std::is_same_v<T, StreamFrame>) {
          uint8_t type = 0x08 | 0x04 | 0x02 | (f.fin ? 0x01 : 0x00);
          WriteUint8(buf, type);
          WriteVarInt(buf, f.stream_id);
          WriteVarInt(buf, f.offset);
          WriteVarInt(buf, f.data.size());
          WriteBytes(buf, f.data.data(), f.data.size());

        } else if constexpr (std::is_same_v<T, AckFrame>) {
          WriteVarInt(buf, static_cast<uint64_t>(FrameType::ACK));
          WriteVarInt(buf, f.largest_acknowledged);
          WriteVarInt(buf, f.ack_delay_us >> 3);

          std::vector<uint64_t> pkts = f.acknowledged_packets;
          std::sort(pkts.begin(), pkts.end(), std::greater<uint64_t>());
          pkts.erase(std::unique(pkts.begin(), pkts.end()), pkts.end());

          uint64_t first_ack_range = 0;
          size_t idx = 1;
          while (idx < pkts.size() && pkts[idx] == pkts[idx - 1] - 1) {
            first_ack_range++;
            idx++;
          }

          struct AckRange {
            uint64_t gap;
            uint64_t length;
          };
          std::vector<AckRange> ranges;

          while (idx < pkts.size()) {
            uint64_t gap = (pkts[idx - 1] - pkts[idx]) - 2;
            uint64_t length = 0;
            idx++;
            while (idx < pkts.size() && pkts[idx] == pkts[idx - 1] - 1) {
              length++;
              idx++;
            }
            ranges.push_back({gap, length});
          }

          WriteVarInt(buf, ranges.size());
          WriteVarInt(buf, first_ack_range);
          for (const auto &r : ranges) {
            WriteVarInt(buf, r.gap);
            WriteVarInt(buf, r.length);
          }

        } else if constexpr (std::is_same_v<T, CryptoFrame>) {
          WriteVarInt(buf, static_cast<uint64_t>(FrameType::CRYPTO));
          WriteVarInt(buf, f.offset);
          WriteVarInt(buf, f.data.size());
          WriteBytes(buf, f.data.data(), f.data.size());

        } else if constexpr (std::is_same_v<T, PingFrame>) {
          WriteVarInt(buf, static_cast<uint64_t>(FrameType::PING));

        } else if constexpr (std::is_same_v<T, ConnectionCloseFrame>) {
          if (f.is_app) {
            WriteVarInt(buf, static_cast<uint64_t>(FrameType::CONNECTION_CLOSE_APP));
            WriteVarInt(buf, f.error_code);
            WriteVarInt(buf, f.reason.size());
            WriteBytes(buf, reinterpret_cast<const uint8_t *>(f.reason.data()),
                       f.reason.size());
          } else {
            WriteVarInt(buf, static_cast<uint64_t>(FrameType::CONNECTION_CLOSE));
            WriteVarInt(buf, f.error_code);
            WriteVarInt(buf, f.frame_type);
            WriteVarInt(buf, f.reason.size());
            WriteBytes(buf, reinterpret_cast<const uint8_t *>(f.reason.data()),
                       f.reason.size());
          }

        } else if constexpr (std::is_same_v<T, ResetStreamFrame>) {
          WriteVarInt(buf, static_cast<uint64_t>(FrameType::RESET_STREAM));
          WriteVarInt(buf, f.stream_id);
          WriteVarInt(buf, f.error_code);
          WriteVarInt(buf, f.final_size);

        } else if constexpr (std::is_same_v<T, PaddingFrame>) {
          WriteVarInt(buf, static_cast<uint64_t>(FrameType::PADDING));

        } else if constexpr (std::is_same_v<T, StopSendingFrame>) {
          WriteVarInt(buf, static_cast<uint64_t>(FrameType::STOP_SENDING));
          WriteVarInt(buf, f.stream_id);
          WriteVarInt(buf, f.error_code);

        } else if constexpr (std::is_same_v<T, NewTokenFrame>) {
          WriteVarInt(buf, static_cast<uint64_t>(FrameType::NEW_TOKEN));
          WriteVarInt(buf, f.token.size());
          WriteBytes(buf, f.token.data(), f.token.size());

        } else if constexpr (std::is_same_v<T, MaxDataFrame>) {
          WriteVarInt(buf, static_cast<uint64_t>(FrameType::MAX_DATA));
          WriteVarInt(buf, f.max_data);

        } else if constexpr (std::is_same_v<T, MaxStreamDataFrame>) {
          WriteVarInt(buf, static_cast<uint64_t>(FrameType::MAX_STREAM_DATA));
          WriteVarInt(buf, f.stream_id);
          WriteVarInt(buf, f.max_stream_data);

        } else if constexpr (std::is_same_v<T, MaxStreamsFrame>) {
          uint8_t type =
              f.unidirectional
                  ? static_cast<uint8_t>(FrameType::MAX_STREAMS_UNI)
                  : static_cast<uint8_t>(FrameType::MAX_STREAMS_BIDI);
          WriteVarInt(buf, type);
          WriteVarInt(buf, f.max_streams);

        } else if constexpr (std::is_same_v<T, DataBlockedFrame>) {
          WriteVarInt(buf, static_cast<uint64_t>(FrameType::DATA_BLOCKED));
          WriteVarInt(buf, f.data_limit);

        } else if constexpr (std::is_same_v<T, StreamDataBlockedFrame>) {
          WriteVarInt(buf,
                      static_cast<uint64_t>(FrameType::STREAM_DATA_BLOCKED));
          WriteVarInt(buf, f.stream_id);
          WriteVarInt(buf, f.stream_data_limit);

        } else if constexpr (std::is_same_v<T, StreamsBlockedFrame>) {
          uint8_t type =
              f.unidirectional
                  ? static_cast<uint8_t>(FrameType::STREAMS_BLOCKED_UNI)
                  : static_cast<uint8_t>(FrameType::STREAMS_BLOCKED_BIDI);
          WriteVarInt(buf, type);
          WriteVarInt(buf, f.stream_limit);

        } else if constexpr (std::is_same_v<T, NewConnectionIdFrame>) {
          WriteVarInt(buf, static_cast<uint64_t>(FrameType::NEW_CONNECTION_ID));
          WriteVarInt(buf, f.sequence_number);
          WriteVarInt(buf, f.retire_prior_to);
          WriteUint8(buf, f.connection_id.length);  // Real Connection ID Length
          f.connection_id.Serialize(buf);
          std::vector<uint8_t> reset_token = f.stateless_reset_token;
          reset_token.resize(16, 0);  // Ensure exactly 16 bytes
          WriteBytes(buf, reset_token.data(), 16);

        } else if constexpr (std::is_same_v<T, RetireConnectionIdFrame>) {
          WriteVarInt(buf,
                      static_cast<uint64_t>(FrameType::RETIRE_CONNECTION_ID));
          WriteVarInt(buf, f.sequence_number);

        } else if constexpr (std::is_same_v<T, PathChallengeFrame>) {
          WriteVarInt(buf, static_cast<uint64_t>(FrameType::PATH_CHALLENGE));
          WriteBytes(buf, f.data, 8);

        } else if constexpr (std::is_same_v<T, PathResponseFrame>) {
          WriteVarInt(buf, static_cast<uint64_t>(FrameType::PATH_RESPONSE));
          WriteBytes(buf, f.data, 8);

        } else if constexpr (std::is_same_v<T, HandshakeDoneFrame>) {
          WriteVarInt(buf, static_cast<uint64_t>(FrameType::HANDSHAKE_DONE));
        }
      },
      frame);
}

// Deserialize one frame from the buffer at offset. Returns false on failure.
inline bool DeserializeFrame(const uint8_t *buf, size_t len, size_t &offset,
                             QuicFrame &out) {
  uint64_t frame_type_val = 0;
  if (!ReadVarInt(buf, len, offset, frame_type_val)) return false;

  uint8_t frame_type_raw = static_cast<uint8_t>(frame_type_val);

  if (frame_type_raw >= 0x08 && frame_type_raw <= 0x0F) {
    StreamFrame f;
    f.fin = (frame_type_raw & 0x01) != 0;
    if (!ReadVarInt(buf, len, offset, f.stream_id)) return false;
    if (frame_type_raw & 0x04) {
      if (!ReadVarInt(buf, len, offset, f.offset)) return false;
    } else {
      f.offset = 0;
    }
    uint64_t data_len = 0;
    if (frame_type_raw & 0x02) {
      if (!ReadVarInt(buf, len, offset, data_len)) return false;
    } else {
      if (len < offset) return false;
      data_len = len - offset;
    }
    if (offset + data_len > len) return false;
    f.data.assign(buf + offset, buf + offset + data_len);
    offset += data_len;
    out = std::move(f);
    return true;
  }

  auto frame_type = static_cast<FrameType>(frame_type_raw);

  switch (frame_type) {
    case FrameType::PADDING: {
      out = PaddingFrame{};
      return true;
    }
    case FrameType::PING: {
      out = PingFrame{};
      return true;
    }
    case FrameType::ACK: {
      AckFrame f;
      if (!ReadVarInt(buf, len, offset, f.largest_acknowledged)) return false;
      uint64_t raw_ack_delay = 0;
      if (!ReadVarInt(buf, len, offset, raw_ack_delay)) return false;
      f.ack_delay_us = raw_ack_delay << 3;

      uint64_t ack_range_count = 0;
      if (!ReadVarInt(buf, len, offset, ack_range_count)) return false;

      uint64_t first_ack_range = 0;
      if (!ReadVarInt(buf, len, offset, first_ack_range)) return false;

      if (f.largest_acknowledged < first_ack_range) return false;

      constexpr size_t kMaxAckPackets = 1 << 16;
      if (first_ack_range >= kMaxAckPackets || ack_range_count > kMaxAckPackets) return false;

      uint64_t current_packet = f.largest_acknowledged;
      for (uint64_t i = 0; i <= first_ack_range; ++i) {
        f.acknowledged_packets.push_back(current_packet - i);
      }
      current_packet = current_packet - first_ack_range;

      for (uint64_t i = 0; i < ack_range_count; ++i) {
        uint64_t gap = 0;
        uint64_t length = 0;
        if (!ReadVarInt(buf, len, offset, gap)) return false;
        if (!ReadVarInt(buf, len, offset, length)) return false;

        if (current_packet < gap + 2) return false;
        current_packet = current_packet - gap - 2;

        if (current_packet < length) return false;
        if (f.acknowledged_packets.size() + length + 1 > kMaxAckPackets) return false;
        for (uint64_t j = 0; j <= length; ++j) {
          f.acknowledged_packets.push_back(current_packet - j);
        }
        current_packet = current_packet - length;
      }

      out = std::move(f);
      return true;
    }
    case FrameType::RESET_STREAM: {
      ResetStreamFrame f;
      if (!ReadVarInt(buf, len, offset, f.stream_id)) return false;
      if (!ReadVarInt(buf, len, offset, f.error_code)) return false;
      if (!ReadVarInt(buf, len, offset, f.final_size)) return false;
      out = std::move(f);
      return true;
    }
    case FrameType::STOP_SENDING: {
      StopSendingFrame f;
      if (!ReadVarInt(buf, len, offset, f.stream_id)) return false;
      if (!ReadVarInt(buf, len, offset, f.error_code)) return false;
      out = std::move(f);
      return true;
    }
    case FrameType::CRYPTO: {
      CryptoFrame f;
      if (!ReadVarInt(buf, len, offset, f.offset)) return false;
      uint64_t crypto_len = 0;
      if (!ReadVarInt(buf, len, offset, crypto_len)) return false;
      if (offset + crypto_len > len) return false;
      f.data.assign(buf + offset, buf + offset + crypto_len);
      offset += crypto_len;
      out = std::move(f);
      return true;
    }
    case FrameType::NEW_TOKEN: {
      NewTokenFrame f;
      uint64_t token_len = 0;
      if (!ReadVarInt(buf, len, offset, token_len)) return false;
      if (offset + token_len > len) return false;
      f.token.assign(buf + offset, buf + offset + token_len);
      offset += token_len;
      out = std::move(f);
      return true;
    }
    case FrameType::MAX_DATA: {
      MaxDataFrame f;
      if (!ReadVarInt(buf, len, offset, f.max_data)) return false;
      out = std::move(f);
      return true;
    }
    case FrameType::MAX_STREAM_DATA: {
      MaxStreamDataFrame f;
      if (!ReadVarInt(buf, len, offset, f.stream_id)) return false;
      if (!ReadVarInt(buf, len, offset, f.max_stream_data)) return false;
      out = std::move(f);
      return true;
    }
    case FrameType::MAX_STREAMS_BIDI:
    case FrameType::MAX_STREAMS_UNI: {
      MaxStreamsFrame f;
      f.unidirectional = (frame_type == FrameType::MAX_STREAMS_UNI);
      if (!ReadVarInt(buf, len, offset, f.max_streams)) return false;
      out = std::move(f);
      return true;
    }
    case FrameType::DATA_BLOCKED: {
      DataBlockedFrame f;
      if (!ReadVarInt(buf, len, offset, f.data_limit)) return false;
      out = std::move(f);
      return true;
    }
    case FrameType::STREAM_DATA_BLOCKED: {
      StreamDataBlockedFrame f;
      if (!ReadVarInt(buf, len, offset, f.stream_id)) return false;
      if (!ReadVarInt(buf, len, offset, f.stream_data_limit)) return false;
      out = std::move(f);
      return true;
    }
    case FrameType::STREAMS_BLOCKED_BIDI:
    case FrameType::STREAMS_BLOCKED_UNI: {
      StreamsBlockedFrame f;
      f.unidirectional = (frame_type == FrameType::STREAMS_BLOCKED_UNI);
      if (!ReadVarInt(buf, len, offset, f.stream_limit)) return false;
      out = std::move(f);
      return true;
    }
    case FrameType::NEW_CONNECTION_ID: {
      NewConnectionIdFrame f;
      if (!ReadVarInt(buf, len, offset, f.sequence_number)) return false;
      if (!ReadVarInt(buf, len, offset, f.retire_prior_to)) return false;
      uint8_t cid_len = 0;
      if (!ReadUint8(buf, len, offset, cid_len)) return false;
      if (cid_len < 1 || cid_len > 20) return false;
      if (!ConnectionId::Deserialize(buf, len, offset, f.connection_id,
                                     cid_len))
        return false;
      if (offset + 16 > len) return false;
      f.stateless_reset_token.assign(buf + offset, buf + offset + 16);
      offset += 16;
      out = std::move(f);
      return true;
    }
    case FrameType::RETIRE_CONNECTION_ID: {
      RetireConnectionIdFrame f;
      if (!ReadVarInt(buf, len, offset, f.sequence_number)) return false;
      out = std::move(f);
      return true;
    }
    case FrameType::PATH_CHALLENGE: {
      PathChallengeFrame f;
      if (offset + 8 > len) return false;
      std::memcpy(f.data, buf + offset, 8);
      offset += 8;
      out = std::move(f);
      return true;
    }
    case FrameType::PATH_RESPONSE: {
      PathResponseFrame f;
      if (offset + 8 > len) return false;
      std::memcpy(f.data, buf + offset, 8);
      offset += 8;
      out = std::move(f);
      return true;
    }
    case FrameType::CONNECTION_CLOSE:
    case FrameType::CONNECTION_CLOSE_APP: {
      ConnectionCloseFrame f;
      f.is_app = (frame_type_raw == static_cast<uint8_t>(FrameType::CONNECTION_CLOSE_APP));
      if (!ReadVarInt(buf, len, offset, f.error_code)) return false;
      if (!f.is_app) {
        if (!ReadVarInt(buf, len, offset, f.frame_type)) return false;
      }
      uint64_t reason_len = 0;
      if (!ReadVarInt(buf, len, offset, reason_len)) return false;
      if (offset + reason_len > len) return false;
      f.reason.assign(reinterpret_cast<const char *>(buf + offset), reason_len);
      offset += reason_len;
      out = std::move(f);
      return true;
    }
    case FrameType::HANDSHAKE_DONE: {
      out = HandshakeDoneFrame{};
      return true;
    }
    default:
      return false;  // Unknown frame type
  }
}

}  // namespace internal

// ============================================================================
// QUIC Packet
// ============================================================================

/**
 * @brief A QUIC packet containing a connection ID, packet number, and frames.
 */
class QuicConnection;

namespace internal {
int quic_set_read_secret(SSL *ssl, enum ssl_encryption_level_t level,
                         const SSL_CIPHER *cipher, const uint8_t *secret,
                         size_t secret_len);
int quic_set_write_secret(SSL *ssl, enum ssl_encryption_level_t level,
                          const SSL_CIPHER *cipher, const uint8_t *secret,
                          size_t secret_len);
int quic_add_handshake_data(SSL *ssl, enum ssl_encryption_level_t level,
                            const uint8_t *data, size_t len);
int quic_flush_flight(SSL *ssl);
int quic_send_alert(SSL *ssl, enum ssl_encryption_level_t level, uint8_t alert);

extern const SSL_QUIC_METHOD quic_method;

std::vector<uint8_t> SerializeAlpnProtos(
    const std::vector<std::string> &protos);

int QuicAlpnSelectCallback(SSL *ssl, const unsigned char **out,
                           unsigned char *outlen, const unsigned char *in,
                           unsigned int inlen, void *arg);

struct QuicTransportParameters {
  uint64_t max_idle_timeout = 0;
  uint64_t max_udp_payload_size = 65527;
  uint64_t initial_max_data = 0;
  uint64_t initial_max_stream_data_bidi_local = 0;
  uint64_t initial_max_stream_data_bidi_remote = 0;
  uint64_t initial_max_stream_data_uni = 0;
  uint64_t initial_max_streams_bidi = 0;
  uint64_t initial_max_streams_uni = 0;
  uint64_t ack_delay_exponent = 3;
  uint64_t max_ack_delay = 25;
  uint64_t active_connection_id_limit = 2;
  uint8_t stateless_reset_token[16] = {};
  ConnectionId original_destination_connection_id;
  ConnectionId initial_source_connection_id;
  ConnectionId retry_source_connection_id;

  bool has_initial_max_data = false;
  bool has_stateless_reset_token = false;
  bool has_original_destination_connection_id = false;
  bool has_initial_source_connection_id = false;
  bool has_retry_source_connection_id = false;
  bool has_preferred_address = false;
  bool has_initial_max_stream_data_bidi_local = false;
  bool has_initial_max_stream_data_bidi_remote = false;
  bool has_initial_max_stream_data_uni = false;
  bool has_initial_max_streams_bidi = false;
  bool has_initial_max_streams_uni = false;
};

/**
 * @brief Parses the peer's transport parameters (RFC 9000 §18).
 * @return False if the encoding is malformed or a parameter appears twice
 * (both TRANSPORT_PARAMETER_ERROR, §7.4).
 */
inline bool ParseTransportParameters(const uint8_t *buf, size_t len,
                                     QuicTransportParameters &params) {
  size_t offset = 0;
  std::set<uint64_t> seen;
  while (offset < len) {
    uint64_t param_id = 0;
    if (!ReadVarInt(buf, len, offset, param_id)) return false;
    uint64_t param_len = 0;
    if (!ReadVarInt(buf, len, offset, param_len)) return false;
    if (param_len > len - offset) return false;
    if (!seen.insert(param_id).second) return false;  // duplicate

    size_t val_start = offset;
    size_t val_end = offset + param_len;
    offset = val_end;

    // A varint parameter must be exactly one well-formed varint.
    auto read_varint_val = [&](uint64_t &out_val) -> bool {
      size_t vo = val_start;
      return ReadVarInt(buf, val_end, vo, out_val) && vo == val_end;
    };
    auto read_cid = [&](ConnectionId &out_cid) -> bool {
      if (param_len > 20) return false;
      out_cid.length = static_cast<uint8_t>(param_len);
      if (param_len) std::memcpy(out_cid.data, buf + val_start, param_len);
      return true;
    };

    switch (param_id) {
      case 0x00:
        if (!read_cid(params.original_destination_connection_id)) return false;
        params.has_original_destination_connection_id = true;
        break;
      case 0x0c:
        if (param_len != 0) return false;  // disable_active_migration
        break;
      case 0x0d:
        params.has_preferred_address = true;
        break;
      case 0x0f:
        if (!read_cid(params.initial_source_connection_id)) return false;
        params.has_initial_source_connection_id = true;
        break;
      case 0x10:
        if (!read_cid(params.retry_source_connection_id)) return false;
        params.has_retry_source_connection_id = true;
        break;
      case 0x01:
        if (!read_varint_val(params.max_idle_timeout)) return false;
        break;
      case 0x02:
        if (param_len != 16) return false;  // malformed parameter
        std::memcpy(params.stateless_reset_token, buf + val_start, 16);
        params.has_stateless_reset_token = true;
        break;
      case 0x03:
        if (!read_varint_val(params.max_udp_payload_size)) return false;
        break;
      case 0x04:
        if (!read_varint_val(params.initial_max_data)) return false;
          params.has_initial_max_data = true;
        break;
      case 0x05:
        if (!read_varint_val(params.initial_max_stream_data_bidi_local)) return false;
          params.has_initial_max_stream_data_bidi_local = true;
        break;
      case 0x06:
        if (!read_varint_val(params.initial_max_stream_data_bidi_remote)) return false;
          params.has_initial_max_stream_data_bidi_remote = true;
        break;
      case 0x07:
        if (!read_varint_val(params.initial_max_stream_data_uni)) return false;
          params.has_initial_max_stream_data_uni = true;
        break;
      case 0x08:
        if (!read_varint_val(params.initial_max_streams_bidi)) return false;
          params.has_initial_max_streams_bidi = true;
        break;
      case 0x09:
        if (!read_varint_val(params.initial_max_streams_uni)) return false;
          params.has_initial_max_streams_uni = true;
        break;
      case 0x0a:
        if (!read_varint_val(params.ack_delay_exponent)) return false;
        break;
      case 0x0b:
        if (!read_varint_val(params.max_ack_delay)) return false;
        break;
      case 0x0e:
        if (!read_varint_val(params.active_connection_id_limit)) return false;
        break;
      default:
        break;
    }
  }
  return true;
}

/**
 * @brief Checks the peer's transport parameters against RFC 9000 §7.3, §7.4
 * and §18.2. Connection IDs are compared with what was actually seen on the
 * wire, which authenticates them (they are protected by the TLS handshake).
 *
 * @param tp Parsed parameters from the peer.
 * @param from_server True if the peer is the server.
 * @param peer_initial_scid Source connection ID of the peer's first Initial.
 * @param client_original_dcid For a client: the DCID of its first Initial.
 * @param reason Set to the reason on failure.
 * @return False on a TRANSPORT_PARAMETER_ERROR.
 */
inline bool ValidateTransportParameters(const QuicTransportParameters &tp,
                                        bool from_server,
                                        const ConnectionId &peer_initial_scid,
                                        const ConnectionId &client_original_dcid,
                                        std::string &reason) {
  if (!from_server) {
    if (tp.has_original_destination_connection_id ||
        tp.has_stateless_reset_token || tp.has_preferred_address ||
        tp.has_retry_source_connection_id) {
      reason = "Client sent a server-only transport parameter";
      return false;
    }
  } else {
    if (!tp.has_original_destination_connection_id ||
        tp.original_destination_connection_id != client_original_dcid) {
      reason = "original_destination_connection_id missing or mismatched";
      return false;
    }
    if (tp.has_retry_source_connection_id) {
      reason = "Unexpected retry_source_connection_id (no Retry was sent)";
      return false;
    }
  }
  if (!tp.has_initial_source_connection_id ||
      tp.initial_source_connection_id != peer_initial_scid) {
    reason = "initial_source_connection_id missing or mismatched";
    return false;
  }
  if (tp.max_udp_payload_size < 1200) {
    reason = "max_udp_payload_size below 1200";
    return false;
  }
  if (tp.ack_delay_exponent > 20) {
    reason = "ack_delay_exponent above 20";
    return false;
  }
  if (tp.max_ack_delay >= (UINT64_C(1) << 14)) {
    reason = "max_ack_delay of 2^14 or more";
    return false;
  }
  if (tp.active_connection_id_limit < 2) {
    reason = "active_connection_id_limit below 2";
    return false;
  }
  if (tp.initial_max_streams_bidi > (UINT64_C(1) << 60) ||
      tp.initial_max_streams_uni > (UINT64_C(1) << 60)) {
    reason = "initial_max_streams above 2^60";
    return false;
  }
  return true;
}

void SetQuicTransportParams(SSL *ssl);

// Returns the shared singleton SSL_CTX for outgoing QUIC client connections.
// Server-side connections always supply their own ssl_ctx_ via QuicServer,
// so no server branch is needed here.
inline SSL_CTX *GetClientSSLContext() {
  static std::mutex mtx;
  std::lock_guard<std::mutex> lock(mtx);
  static SSL_CTX *client_ctx = nullptr;
  static bool initialized = false;
  if (!initialized) {
    SSL_library_init();
    OpenSSL_add_all_algorithms();
    SSL_load_error_strings();
    initialized = true;
  }
  if (!client_ctx) {
    client_ctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_min_proto_version(client_ctx, TLS1_3_VERSION);
    SSL_CTX_set_verify(client_ctx, SSL_VERIFY_NONE, nullptr);
    SSL_CTX_set_keylog_callback(client_ctx, QuicKeylogCallback);
    SSL_CTX_set_quic_method(client_ctx, &quic_method);
    SSL_CTX_set_ciphersuites(client_ctx, "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384");
  }
  return client_ctx;
}

inline void DeriveInitialKeys(const ConnectionId &dest_conn_id, bool is_server,
                              std::vector<uint8_t> &read_key,
                              std::vector<uint8_t> &read_iv,
                              std::vector<uint8_t> &read_hp,
                              std::vector<uint8_t> &write_key,
                              std::vector<uint8_t> &write_iv,
                              std::vector<uint8_t> &write_hp) {
  // RFC 9001 §5.2 — QUIC v1 initial salt
  const std::vector<uint8_t> salt = {0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34,
                                     0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8,
                                     0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a};
  std::vector<uint8_t> dest_conn_id_bytes(
      dest_conn_id.data, dest_conn_id.data + dest_conn_id.length);
  std::vector<uint8_t> initial_secret = HKDF_Extract(salt, dest_conn_id_bytes);

  std::vector<uint8_t> client_secret =
      HKDF_Expand_Label(initial_secret, "client in", {}, 32);
  std::vector<uint8_t> server_secret =
      HKDF_Expand_Label(initial_secret, "server in", {}, 32);

  if (is_server) {
    read_key = HKDF_Expand_Label(client_secret, "quic key", {}, 16);
    read_iv = HKDF_Expand_Label(client_secret, "quic iv", {}, 12);
    read_hp = HKDF_Expand_Label(client_secret, "quic hp", {}, 16);
    write_key = HKDF_Expand_Label(server_secret, "quic key", {}, 16);
    write_iv = HKDF_Expand_Label(server_secret, "quic iv", {}, 12);
    write_hp = HKDF_Expand_Label(server_secret, "quic hp", {}, 16);
  } else {
    read_key = HKDF_Expand_Label(server_secret, "quic key", {}, 16);
    read_iv = HKDF_Expand_Label(server_secret, "quic iv", {}, 12);
    read_hp = HKDF_Expand_Label(server_secret, "quic hp", {}, 16);
    write_key = HKDF_Expand_Label(client_secret, "quic key", {}, 16);
    write_iv = HKDF_Expand_Label(client_secret, "quic iv", {}, 12);
    write_hp = HKDF_Expand_Label(client_secret, "quic hp", {}, 16);
  }

  Log(LogSeverity::Info, "DeriveKeys",
      std::string(is_server ? "Server" : "Client") +
          " derived initial keys successfully.");
}

inline std::vector<uint8_t> GenerateRandomBytes(size_t len) {
  std::vector<uint8_t> res(len);
  SecureRandomBytes(res.data(), len);
  return res;
}

inline void DeriveStatelessResetToken(const ConnectionId &cid,
                                      const std::vector<uint8_t> &endpoint_secret,
                                      uint8_t token[16]) {
  const std::vector<uint8_t> default_salt = {0x73, 0x74, 0x61, 0x74, 0x65, 0x6c, 0x65,
                                             0x73, 0x73, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f,
                                             0x7f, 0x7f, 0x7f, 0x7f, 0x7f, 0x7f};
  const std::vector<uint8_t> &key =
      endpoint_secret.empty() ? default_salt : endpoint_secret;
  std::vector<uint8_t> cid_bytes(cid.data, cid.data + cid.length);
  std::vector<uint8_t> secret = HKDF_Extract(key, cid_bytes);
  std::vector<uint8_t> tok = HKDF_Expand_Label(secret, "reset token", {}, 16);
  std::memcpy(token, tok.data(), 16);
}

inline void DeriveStatelessResetToken(const ConnectionId &cid,
                                      uint8_t token[16]) {
  DeriveStatelessResetToken(cid, {}, token);
}
}  // namespace internal

using internal::QuicTransportParameters;
using internal::ParseTransportParameters;

struct QuicPacket {
  uint8_t packet_type =
      0;  // 0 = 1-RTT (Short Header), 1 = Initial, 2 = Handshake
  bool key_phase = false;
  ConnectionId connection_id;
  ConnectionId source_connection_id;
  uint64_t packet_number = 0;
  std::vector<QuicFrame> frames;

  bool IsAckEliciting() const {
    if (frames.empty()) return true;
    for (const auto &frame : frames) {
      if (!std::holds_alternative<AckFrame>(frame) &&
          !std::holds_alternative<ConnectionCloseFrame>(frame) &&
          !std::holds_alternative<PaddingFrame>(frame)) {
        return true;
      }
    }
    return false;
  }

  /**
   * @brief Serializes this packet into a byte buffer.
   */
  std::vector<uint8_t> Serialize(
      const std::vector<uint8_t> *key = nullptr,
      const std::vector<uint8_t> *iv = nullptr,
      const std::vector<uint8_t> *hp = nullptr) const {
    std::vector<uint8_t> buf;
    buf.reserve(256);

    std::vector<uint8_t> payload;
    payload.reserve(256);
    for (const auto &frame : frames) {
      internal::SerializeFrame(payload, frame);
    }

    bool is_long = (packet_type == 1 || packet_type == 2 || packet_type == 3);
    size_t pn_offset = 0;

    if (is_long) {
      // Long Header (Initial, Handshake, or 0-RTT)
      uint8_t first = 0;
      if (packet_type == 1)
        first = 0xc3;
      else if (packet_type == 2)
        first = 0xe3;
      else if (packet_type == 3)
        first = 0xd3;

      internal::WriteUint8(buf, first);
      internal::WriteUint32(buf, 0x00000001);           // Version (QUIC v1)
      internal::WriteUint8(buf, connection_id.length);  // Dest ID Len
      connection_id.Serialize(buf);
      internal::WriteUint8(buf, source_connection_id.length);  // Src ID Len
      source_connection_id.Serialize(buf);

      if (packet_type == 1) {
        internal::WriteVarInt(buf, 0);  // Token Len
      }

      // Length = Packet Number size (4 bytes) + payload size + 16 (tag size)
      uint64_t packet_len = 4 + payload.size() + (key ? 16 : 0);
      internal::WriteVarInt(buf, packet_len);

      pn_offset = buf.size();
      internal::WriteUint32(buf, static_cast<uint32_t>(packet_number));
    } else {
      // Short Header (1-RTT)
      uint8_t first = static_cast<uint8_t>(0x43 | (key_phase ? 0x04 : 0x00));
      internal::WriteUint8(buf, first);
      connection_id.Serialize(buf);
      pn_offset = buf.size();
      internal::WriteUint32(buf, static_cast<uint32_t>(packet_number));
    }

    // Null key and IV mean an unprotected packet (low-level/testing use).
    // If either is given, protection is required: never emit plaintext.
    if ((key || iv) && (!key || !iv || key->empty() || iv->empty())) {
      internal::Log(LogSeverity::Error, "QuicPacket",
                    "Missing packet protection key or IV; dropping packet");
      return {};
    }
    std::vector<uint8_t> final_payload;
    if (key && iv) {
      std::vector<uint8_t> pkt_iv = *iv;
      for (size_t i = 0; i < 8 && i < pkt_iv.size(); ++i) {
        pkt_iv[pkt_iv.size() - 1 - i] ^= (packet_number >> (i * 8)) & 0xFF;
      }
      std::vector<uint8_t> ciphertext;
      if (internal::EncryptData(*key, pkt_iv, payload, ciphertext, buf)) {
        final_payload = std::move(ciphertext);
      } else {
        internal::Log(
            LogSeverity::Error, "QuicPacket",
            "Encryption failed for packet type " + std::to_string(packet_type) +
                "; dropping packet");
        return {};
      }
    } else {
      final_payload = std::move(payload);
    }

    buf.insert(buf.end(), final_payload.begin(), final_payload.end());

    // Apply Header Protection (HP) masking
    if (hp && !hp->empty()) {
      size_t sample_offset = pn_offset + 4;
      if (buf.size() >= sample_offset + 16) {
        uint8_t mask[16];
        if (internal::ComputeHPMask(*hp, buf.data() + sample_offset, mask)) {
          buf[0] ^= (mask[0] & (is_long ? 0x0f : 0x1f));
          for (size_t i = 0; i < 4; ++i) {
            buf[pn_offset + i] ^= mask[1 + i];
          }
        }
      }
    }

    return buf;
  }

  /**
   * @brief Peeks the Connection ID from the packet data without decrypting.
   */
  static bool PeekConnectionId(const std::vector<uint8_t> &data,
                               ConnectionId &out,
                               uint8_t short_header_dcid_len = 8) {
    if (data.empty()) return false;
    uint8_t first = data[0];
    size_t offset = 0;
    if (first & 0x80) {
      // Long Header
      if (data.size() < 6) return false;
      uint8_t dest_len = data[5];
      if (dest_len > 20) return false;
      if (data.size() < 6 + dest_len) return false;
      offset = 6;
      return ConnectionId::Deserialize(data.data(), data.size(), offset, out,
                                       dest_len);
    } else {
      // Short Header
      if (data.size() < 1 + short_header_dcid_len) return false;
      offset = 1;
      return ConnectionId::Deserialize(data.data(), data.size(), offset, out,
                                       short_header_dcid_len);
    }
  }

  static std::vector<std::vector<uint8_t>> SplitCoalescedPackets(
      const std::vector<uint8_t> &data) {
    std::vector<std::vector<uint8_t>> packets;
    if (data.empty()) return packets;

    const uint8_t *buf = data.data();
    size_t len = data.size();
    size_t offset = 0;

    while (offset < len) {
      bool all_zeros = true;
      for (size_t i = offset; i < len; ++i) {
        if (buf[i] != 0) {
          all_zeros = false;
          break;
        }
      }
      if (all_zeros) break;

      size_t packet_start = offset;
      uint8_t first = 0;
      if (!internal::ReadUint8(buf, len, offset, first)) break;

      if (first & 0x80) {
        // Long Header packet
        uint32_t version = 0;
        if (!internal::ReadUint32(buf, len, offset, version)) break;

        uint8_t dest_len = 0;
        if (!internal::ReadUint8(buf, len, offset, dest_len)) break;
        if (offset + dest_len > len) break;
        offset += dest_len;

        uint8_t src_len = 0;
        if (!internal::ReadUint8(buf, len, offset, src_len)) break;
        if (offset + src_len > len) break;
        offset += src_len;

        uint8_t type = (first >> 4) & 0x03;
        if (type == 0) {  // Initial
          uint64_t token_len = 0;
          if (!internal::ReadVarInt(buf, len, offset, token_len)) break;
          if (offset + token_len > len) break;
          offset += token_len;
        }

        uint64_t packet_len = 0;
        if (!internal::ReadVarInt(buf, len, offset, packet_len)) break;
        if (offset + packet_len > len) break;
        offset += packet_len;

        size_t packet_end = offset;
        packets.push_back(
            std::vector<uint8_t>(buf + packet_start, buf + packet_end));
      } else {
        // Short Header packet (consumes the remaining datagram)
        packets.push_back(std::vector<uint8_t>(buf + packet_start, buf + len));
        break;
      }
    }
    return packets;
  }

  /**
   * @brief Unmasks a Short Header packet just enough to read its key phase bit
   * and decoded packet number without modifying any state.
   */
  static bool PeekShortHeaderKeyPhaseAndPn(const std::vector<uint8_t> &data,
                                           const std::vector<uint8_t> *hp,
                                           uint8_t expected_conn_id_len,
                                           uint64_t largest_pn,
                                           bool &key_phase_out,
                                           uint64_t &pn_out) {
    if (data.empty() || (data[0] & 0x80) != 0) return false;
    size_t pn_offset = 1 + static_cast<size_t>(expected_conn_id_len);
    size_t sample_offset = pn_offset + 4;
    if (data.size() <= pn_offset) return false;

    uint8_t first = data[0];
    uint8_t pn_bytes[4] = {0, 0, 0, 0};
    size_t avail_pn = std::min<size_t>(4, data.size() - pn_offset);
    for (size_t i = 0; i < avail_pn; ++i) {
      pn_bytes[i] = data[pn_offset + i];
    }

    if (hp && !hp->empty()) {
      if (data.size() < sample_offset + 16) return false;
      uint8_t mask[16];
      if (!internal::ComputeHPMask(*hp, data.data() + sample_offset, mask)) {
        return false;
      }
      first ^= (mask[0] & 0x1f);
      for (size_t i = 0; i < avail_pn; ++i) {
        pn_bytes[i] ^= mask[1 + i];
      }
    }

    uint8_t pn_len = (first & 0x03) + 1;
    if (pn_offset + pn_len > data.size()) return false;

    uint32_t truncated_pn = 0;
    for (size_t i = 0; i < pn_len; ++i) {
      truncated_pn = (truncated_pn << 8) | pn_bytes[i];
    }

    key_phase_out = (first & 0x04) != 0;
    pn_out = internal::DecodePacketNumber(largest_pn, truncated_pn, pn_len * 8);
    return true;
  }

  /**
   * @brief Deserializes a packet from a byte buffer.
   * @return true on success, false on malformed data.
   */
  static bool Deserialize(const std::vector<uint8_t> &data, QuicPacket &out,
                          const std::vector<uint8_t> *key = nullptr,
                          const std::vector<uint8_t> *iv = nullptr,
                          const std::vector<uint8_t> *hp = nullptr,
                          uint8_t expected_conn_id_len = 8,
                          uint64_t largest_pn = 0) {
    if (data.empty()) return false;
    const uint8_t *buf = data.data();
    size_t len = data.size();

    // Work on a copy to unmask Header Protection (HP)
    std::vector<uint8_t> dec_data = data;
    uint8_t *dec_buf = dec_data.data();

    uint8_t raw_first = dec_buf[0];
    bool is_long = (raw_first & 0x80) != 0;

    size_t pn_offset = 0;
    if (is_long) {
      size_t offset = 5;
      if (offset + 1 > len) return false;
      uint8_t dest_len = dec_buf[offset++];
      if (offset + dest_len > len) return false;
      offset += dest_len;
      if (offset + 1 > len) return false;
      uint8_t src_len = dec_buf[offset++];
      if (offset + src_len > len) return false;
      offset += src_len;

      uint8_t type = (raw_first >> 4) & 0x03;
      if (type == 0) {  // Initial
        uint64_t token_len = 0;
        if (!internal::ReadVarInt(dec_buf, len, offset, token_len))
          return false;
        if (offset + token_len > len) return false;
        offset += token_len;
      }

      uint64_t packet_len = 0;
      if (!internal::ReadVarInt(dec_buf, len, offset, packet_len)) return false;
      pn_offset = offset;
    } else {
      pn_offset = 1 + expected_conn_id_len;
    }

    size_t sample_offset = pn_offset + 4;
    if (hp && !hp->empty() && len >= sample_offset + 16) {
      uint8_t mask[16];
      if (internal::ComputeHPMask(*hp, dec_buf + sample_offset, mask)) {
        // Print detailed HP debug info

        uint8_t decrypted_first =
            raw_first ^ (mask[0] & (is_long ? 0x0f : 0x1f));
        dec_buf[0] = decrypted_first;
        uint8_t pn_len = (decrypted_first & 0x03) + 1;
        for (size_t i = 0; i < pn_len && pn_offset + i < len; ++i) {
          dec_buf[pn_offset + i] ^= mask[1 + i];
        }
      }
    }

    size_t offset = 0;
    uint8_t first = dec_buf[offset++];

    if (is_long) {
      out.key_phase = false;
      uint8_t type = (first >> 4) & 0x03;
      if (type == 0) {
        out.packet_type = 1;  // Initial
      } else if (type == 2) {
        out.packet_type = 2;  // Handshake
      } else if (type == 1) {
        out.packet_type = 3;  // 0-RTT
      } else {
        return false;
      }

      uint32_t version = 0;
      if (!internal::ReadUint32(dec_buf, len, offset, version)) return false;
      if (version != 0x00000001) return false;

      uint8_t dest_len = 0;
      if (!internal::ReadUint8(dec_buf, len, offset, dest_len)) return false;
      if (dest_len > 20) return false;
      if (!ConnectionId::Deserialize(dec_buf, len, offset, out.connection_id,
                                     dest_len))
        return false;

      uint8_t src_len = 0;
      if (!internal::ReadUint8(dec_buf, len, offset, src_len)) return false;
      if (src_len > 20) return false;
      if (!ConnectionId::Deserialize(dec_buf, len, offset,
                                     out.source_connection_id, src_len))
        return false;

      if (out.packet_type == 1) {
        uint64_t token_len = 0;
        if (!internal::ReadVarInt(dec_buf, len, offset, token_len))
          return false;
        if (token_len > 0) {
          if (offset + token_len > len) return false;
          offset += token_len;
        }
      }

      uint64_t packet_len = 0;
      if (!internal::ReadVarInt(dec_buf, len, offset, packet_len)) return false;
      if (offset + packet_len > len) return false;

      uint8_t pn_len = (first & 0x03) + 1;
      if (packet_len < pn_len) return false;
      if (offset + pn_len > len) return false;

      uint32_t pkt_num = 0;
      for (size_t i = 0; i < pn_len; ++i) {
        pkt_num = (pkt_num << 8) | dec_buf[offset++];
      }
      out.packet_number = internal::DecodePacketNumber(largest_pn, pkt_num, pn_len * 8);

      size_t payload_len = static_cast<size_t>(packet_len - pn_len);
      if (offset + payload_len > len) return false;

      std::vector<uint8_t> payload_buf(dec_buf + offset,
                                       dec_buf + offset + payload_len);
      size_t AAD_offset = offset;
      offset += payload_len;

      std::vector<uint8_t> plaintext;
      if ((key || iv) && (!key || !iv || key->empty() || iv->empty())) {
        return false;  // protection expected but no usable key
      }
      if (key && iv) {
        std::vector<uint8_t> pkt_iv = *iv;
        for (size_t i = 0; i < 8 && i < pkt_iv.size(); ++i) {
          pkt_iv[pkt_iv.size() - 1 - i] ^=
              (out.packet_number >> (i * 8)) & 0xFF;
        }
        std::vector<uint8_t> aad(dec_buf, dec_buf + AAD_offset);
        if (!internal::DecryptData(*key, pkt_iv, payload_buf, plaintext, aad)) {
          internal::Log(LogSeverity::Warn, "QuicPacket",
                        "Decryption failed for packet type " +
                            std::to_string(out.packet_type));
          return false;
        }
      } else {
        plaintext = std::move(payload_buf);
      }

      const uint8_t *p_buf = plaintext.data();
      size_t p_len = plaintext.size();
      size_t p_offset = 0;

      out.frames.clear();
      while (p_offset < p_len) {
        QuicFrame frame;
        if (!internal::DeserializeFrame(p_buf, p_len, p_offset, frame))
          return false;
        out.frames.push_back(std::move(frame));
      }
      return true;
    } else {
      // Short Header (1-RTT)
      out.packet_type = 0;
      out.key_phase = (first & 0x04) != 0;
      if (!ConnectionId::Deserialize(dec_buf, len, offset, out.connection_id,
                                     expected_conn_id_len))
        return false;

      uint8_t pn_len = (first & 0x03) + 1;
      if (offset + pn_len > len) return false;

      uint32_t pkt_num = 0;
      for (size_t i = 0; i < pn_len; ++i) {
        pkt_num = (pkt_num << 8) | dec_buf[offset++];
      }
      out.packet_number = internal::DecodePacketNumber(largest_pn, pkt_num, pn_len * 8);

      if (offset > len) return false;
      std::vector<uint8_t> payload_buf(dec_buf + offset, dec_buf + len);
      size_t AAD_offset = offset;
      offset = len;

      std::vector<uint8_t> plaintext;
      if ((key || iv) && (!key || !iv || key->empty() || iv->empty())) {
        return false;  // protection expected but no usable key
      }
      if (key && iv) {
        std::vector<uint8_t> pkt_iv = *iv;
        for (size_t i = 0; i < 8 && i < pkt_iv.size(); ++i) {
          pkt_iv[pkt_iv.size() - 1 - i] ^=
              (out.packet_number >> (i * 8)) & 0xFF;
        }
        std::vector<uint8_t> aad(dec_buf, dec_buf + AAD_offset);

        if (!internal::DecryptData(*key, pkt_iv, payload_buf, plaintext, aad)) {
          internal::Log(LogSeverity::Warn, "QuicPacket",
                        "Decryption failed for short header packet");
          return false;
        }
      } else {
        plaintext = std::move(payload_buf);
      }

      const uint8_t *p_buf = plaintext.data();
      size_t p_len = plaintext.size();
      size_t p_offset = 0;

      out.frames.clear();
      while (p_offset < p_len) {
        QuicFrame frame;
        if (!internal::DeserializeFrame(p_buf, p_len, p_offset, frame))
          return false;
        out.frames.push_back(std::move(frame));
      }
      return true;
    }
  }
};

// ============================================================================
// Stream State
// ============================================================================

/**
 * @brief Represents the state of a QUIC stream.
 */
enum class StreamState { Open, HalfClosedLocal, HalfClosedRemote, Closed };

/**
 * @brief A QUIC stream providing ordered byte-stream delivery.
 */
class QuicStream {
 public:
  /**
   * @brief Constructs a new QuicStream.
   * @param stream_id The unique identifier for the stream.
   * @param initial_recv_window Initial receive flow-control window size in
   * bytes.
   */
  QuicStream(uint64_t stream_id, uint64_t initial_recv_window = 65536)
      : stream_id_(stream_id),
        recv_window_(initial_recv_window),
        max_recv_offset_(initial_recv_window),
        max_send_offset_(65536),
        last_sent_max_recv_offset_(initial_recv_window) {}

  /**
   * @brief Checks if a MAX_STREAM_DATA frame should be sent.
   * @return True if the receive window has drained enough to trigger a flow
   * control update.
   */
  bool ShouldSendMaxStreamData() {
    std::lock_guard<std::mutex> lock(mtx_);
    return max_recv_offset_ - last_sent_max_recv_offset_ >= recv_window_ / 4;
  }

  /**
   * @brief Updates the tracking offset for the last sent MAX_STREAM_DATA.
   */
  void UpdateLastSentMaxRecvOffset() {
    std::lock_guard<std::mutex> lock(mtx_);
    last_sent_max_recv_offset_ = max_recv_offset_;
  }

  /**
   * @brief Gets the stream ID.
   * @return The unique 64-bit stream identifier.
   */
  uint64_t GetStreamId() const { return stream_id_; }

  /**
   * @brief Gets the current state of the stream.
   * @return The StreamState value.
   */
  StreamState GetState() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return state_;
  }

  /**
   * @brief Sets stream state.
   */
  void SetState(StreamState state) {
    std::lock_guard<std::mutex> lock(mtx_);
    state_ = state;
  }

  /**
   * @brief Gets maximum observed byte offset received on stream.
   */
  uint64_t GetMaxObservedOffset() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return max_observed_offset_;
  }

  /**
   * @brief Updates maximum observed byte offset received on stream.
   */
  void SetMaxObservedOffset(uint64_t offset) {
    std::lock_guard<std::mutex> lock(mtx_);
    max_observed_offset_ = std::max(max_observed_offset_, offset);
  }

  /**
   * @brief Gets the maximum allowed send offset (flow control limit set by
   * peer).
   * @return The maximum byte offset allowed to be sent.
   */
  uint64_t GetMaxSendOffset() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return max_send_offset_;
  }

  /**
   * @brief Updates the maximum send offset based on updates received from peer.
   * @param max_offset The new maximum byte offset limit.
   */
  void SetMaxSendOffset(uint64_t max_offset) {
    std::lock_guard<std::mutex> lock(mtx_);
    max_send_offset_ = std::max(max_send_offset_, max_offset);
  }

  /**
   * @brief Appends data to the stream send buffer.
   */
  void AppendWriteData(const std::vector<uint8_t> &data, bool fin = false) {
    std::lock_guard<std::mutex> lock(mtx_);
    if (state_ == StreamState::HalfClosedLocal ||
        state_ == StreamState::Closed) {
      return;
    }
    send_buffer_.insert(send_buffer_.end(), data.begin(), data.end());
    if (fin) {
      send_fin_pending_ = true;
    }
  }

  /**
   * @brief Appends string data to the stream send buffer.
   * @param data The string to send.
   * @param fin True if this is the final data for the stream.
   */
  void AppendWriteData(const std::string &data, bool fin = false) {
    std::vector<uint8_t> bytes(data.begin(), data.end());
    AppendWriteData(bytes, fin);
  }

  /**
   * @brief Pulls frames up to allowed limit from the stream send buffer.
   */
  std::vector<StreamFrame> PullWriteFrames(uint64_t max_conn_allowed) {
    std::lock_guard<std::mutex> lock(mtx_);
    if (state_ == StreamState::HalfClosedLocal ||
        state_ == StreamState::Closed) {
      return {};
    }

    uint64_t stream_allowed = 0;
    if (max_send_offset_ > send_offset_) {
      stream_allowed = max_send_offset_ - send_offset_;
    }
    uint64_t allowed = std::min(stream_allowed, max_conn_allowed);
    size_t pull_size =
        std::min(send_buffer_.size(), static_cast<size_t>(allowed));

    std::vector<StreamFrame> frames;
    const size_t max_frame_data =
        1120;  // Leave room for headers and AEAD tag in 1200 MTU
    size_t data_offset = 0;
    size_t remaining = pull_size;

    while (remaining > 0) {
      StreamFrame frame;
      frame.stream_id = stream_id_;
      frame.offset = send_offset_;

      size_t chunk = std::min(remaining, max_frame_data);
      frame.data.assign(send_buffer_.begin() + data_offset,
                        send_buffer_.begin() + data_offset + chunk);
      data_offset += chunk;
      remaining -= chunk;
      send_offset_ += chunk;

      frame.fin = false;
      frames.push_back(std::move(frame));
    }

    if (pull_size > 0) {
      send_buffer_.erase(send_buffer_.begin(),
                         send_buffer_.begin() + pull_size);
    }

    if (send_buffer_.empty() && send_fin_pending_) {
      if (frames.empty()) {
        StreamFrame frame;
        frame.stream_id = stream_id_;
        frame.offset = send_offset_;
        frame.fin = true;
        frames.push_back(std::move(frame));
      } else {
        frames.back().fin = true;
      }
      send_fin_pending_ = false;

      if (state_ == StreamState::HalfClosedRemote) {
        state_ = StreamState::Closed;
      } else {
        state_ = StreamState::HalfClosedLocal;
      }
    }

    return frames;
  }

  /**
   * @brief Writes data to the send buffer and immediately returns allowed
   * frames.
   */
  std::vector<StreamFrame> Write(const std::vector<uint8_t> &data,
                                 bool fin = false) {
    AppendWriteData(data, fin);
    return PullWriteFrames(std::numeric_limits<uint64_t>::max());
  }

  /**
   * @brief Writes string data to the send buffer and immediately returns
   * allowed frames.
   * @param data The string to write.
   * @param fin True if this is the final data for the stream.
   * @return A list of generated StreamFrames.
   */
  std::vector<StreamFrame> Write(const std::string &data, bool fin = false) {
    std::vector<uint8_t> bytes(data.begin(), data.end());
    return Write(bytes, fin);
  }

  /**
   * @brief Processes a received STREAM frame, buffering data in-order.
   * @return true if new contiguous data became available.
   */
  bool OnStreamFrame(const StreamFrame &frame) {
    std::lock_guard<std::mutex> lock(mtx_);
    if (state_ == StreamState::HalfClosedRemote ||
        state_ == StreamState::Closed) {
      return false;
    }

    if (UINT64_MAX - frame.offset < frame.data.size()) {
      return false;
    }

    if (frame.offset + frame.data.size() <= recv_offset_) {
      // Already received and processed
      if (frame.fin) {
        fin_received_ = true;
        fin_offset_ = frame.offset + frame.data.size();
        FlushRecvBuffer();
      }
      return true;
    }

    if (frame.offset + frame.data.size() > max_recv_offset_) {
      // Flow control violation
      return false;
    }

    // Handle overlapping fragment that starts before recv_offset_ (trim prefix)
    uint64_t offset = frame.offset;
    std::vector<uint8_t> data = frame.data;
    if (offset < recv_offset_) {
      size_t trim = static_cast<size_t>(recv_offset_ - offset);
      data.erase(data.begin(), data.begin() + trim);
      offset = recv_offset_;
    }

    // Buffer the frame for ordered reassembly
    recv_buffer_[offset] = std::move(data);
    if (frame.fin) {
      fin_received_ = true;
      fin_offset_ = frame.offset + frame.data.size();
    }

    // Attempt to flush contiguous data to the read buffer
    FlushRecvBuffer();
    return true;
  }

  /**
   * @brief Reads available contiguous data from the stream.
   * @param max_bytes Maximum number of bytes to read (0 = unlimited).
   * @return The available data (may be empty if none ready).
   */
  std::vector<uint8_t> Read(size_t max_bytes = 0) {
    std::lock_guard<std::mutex> lock(mtx_);
    if (read_buffer_.empty()) return {};

    size_t to_read = max_bytes > 0 ? std::min(max_bytes, read_buffer_.size())
                                   : read_buffer_.size();

    std::vector<uint8_t> result(read_buffer_.begin(),
                                read_buffer_.begin() + to_read);
    read_buffer_.erase(read_buffer_.begin(), read_buffer_.begin() + to_read);

    // Extend receive window
    max_recv_offset_ += to_read;

    return result;
  }

  /**
   * @brief Returns the number of bytes available for reading.
   */
  size_t ReadableBytes() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return read_buffer_.size();
  }

  /**
   * @brief Checks if the stream has received the FIN and all data.
   */
  bool IsFinished() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return fin_received_ && recv_buffer_.empty() && recv_offset_ == fin_offset_;
  }

  /**
   * @brief Resets the stream (abrupt termination).
   */
  void Reset(uint64_t error_code) {
    std::lock_guard<std::mutex> lock(mtx_);
    state_ = StreamState::Closed;
    error_code_ = error_code;
  }

  /**
   * @brief Returns the stream's final size, if known (from a FIN or a
   * RESET_STREAM, RFC 9000 §4.5).
   */
  bool GetFinalSize(uint64_t &out) const {
    std::lock_guard<std::mutex> lock(mtx_);
    if (!fin_received_) return false;
    out = fin_offset_;
    return true;
  }

  /**
   * @brief Records the final size carried by a RESET_STREAM frame.
   */
  void SetFinalSize(uint64_t final_size) {
    std::lock_guard<std::mutex> lock(mtx_);
    fin_received_ = true;
    fin_offset_ = final_size;
  }

  /**
   * @brief Gets the total number of bytes sent on this stream.
   * @return The send byte offset.
   */
  uint64_t GetSendOffset() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return send_offset_;
  }

  /**
   * @brief Gets the total number of contiguous bytes received and read/flushed.
   * @return The receive byte offset.
   */
  uint64_t GetRecvOffset() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return recv_offset_;
  }

  /**
   * @brief Gets the configured receive flow-control window size.
   * @return The receive window size in bytes.
   */
  uint64_t GetRecvWindow() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return recv_window_;
  }

  /**
   * @brief Gets the maximum receive byte offset currently allowed.
   * @return The maximum allowed receive offset.
   */
  uint64_t GetMaxRecvOffset() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return max_recv_offset_;
  }

  /**
   * @brief Checks if the send buffer is empty.
   * @return True if no data is pending to be serialized.
   */
  bool IsSendBufferEmpty() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return send_buffer_.empty();
  }

  /**
   * @brief Gets the number of bytes currently buffered for sending.
   * @return The send buffer size in bytes.
   */
  size_t GetSendBufferPendingSize() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return send_buffer_.size();
  }

 private:
  void FlushRecvBuffer() {
    while (!recv_buffer_.empty()) {
      auto it = recv_buffer_.begin();
      if (it->first > recv_offset_) {
        break;  // Gap
      }
      if (it->first + it->second.size() <= recv_offset_) {
        recv_buffer_.erase(it);
        continue;
      }

      size_t trim = static_cast<size_t>(recv_offset_ - it->first);
      read_buffer_.insert(read_buffer_.end(),
                          it->second.begin() + trim,
                          it->second.end());
      recv_offset_ += (it->second.size() - trim);
      recv_buffer_.erase(it);
    }

    // Check if stream is fully received
    if (fin_received_ && recv_buffer_.empty() && recv_offset_ == fin_offset_) {
      if (state_ == StreamState::HalfClosedLocal) {
        state_ = StreamState::Closed;
      } else {
        state_ = StreamState::HalfClosedRemote;
      }
    }
  }

  uint64_t stream_id_;
  mutable std::mutex mtx_;

  // Send state
  uint64_t send_offset_ = 0;
  uint64_t max_send_offset_;
  std::vector<uint8_t> send_buffer_;
  bool send_fin_pending_ = false;

  // Receive state
  uint64_t recv_offset_ = 0;
  uint64_t recv_window_;
  uint64_t max_recv_offset_;
  uint64_t last_sent_max_recv_offset_;
  std::map<uint64_t, std::vector<uint8_t>> recv_buffer_;  // offset -> data
  std::vector<uint8_t> read_buffer_;                      // contiguous data
  uint64_t max_observed_offset_ = 0;

  bool fin_received_ = false;
  uint64_t fin_offset_ = 0;

  StreamState state_ = StreamState::Open;
  uint64_t error_code_ = 0;
};

// ============================================================================
// Connection State
// ============================================================================

/**
 * @brief QUIC connection states.
 */
enum class ConnectionState { Idle, Handshaking, Connected, Draining, Closed };

/**
 * @brief Connection lifecycle event.
 */
struct ConnectionEvent {
  ConnectionId connection_id;
  cppudpnet::PeerAddress peer;
  ConnectionState state;
};

/**
 * @brief Stream lifecycle event.
 */
struct StreamEvent {
  ConnectionId connection_id;
  uint64_t stream_id = 0;
  bool opened = true;  // true = opened, false = closed
};

/**
 * @brief Asynchronous error event.
 */
struct ErrorEvent {
  int error_code = 0;
  std::string message;
};

/**
 * @brief QUIC connection statistics.
 */
struct QuicStats {
  uint64_t bytes_sent = 0;
  uint64_t bytes_received = 0;
  uint64_t packets_sent = 0;
  uint64_t packets_received = 0;
  uint64_t streams_opened = 0;
  uint64_t streams_closed = 0;
  uint64_t retransmissions = 0;
  uint64_t active_connections = 0;
};

// ============================================================================
// Congestion Control
// ============================================================================

enum class CongestionControlAlgorithm { NewReno, Cubic, ConstantWindow };

struct QuicProfile {
  CongestionControlAlgorithm cc_algorithm = CongestionControlAlgorithm::Cubic;
  size_t initial_cwnd = 10 * 1200;
  size_t max_cwnd = 16 * 1024 * 1024;
  size_t max_datagram_size = 1200;

  uint64_t initial_max_data = 1048576;
  uint64_t initial_max_stream_data = 65536;
  uint64_t max_streams_bidi = 100;
  uint64_t max_streams_uni = 100;
  uint64_t ack_delay_exponent = 3;
  uint64_t ack_packet_tolerance = 2;
  uint64_t active_connection_id_limit = 2;

  size_t pacing_burst_packets = 8;
  uint64_t pacing_delay_us = 50;

  cppudpnet::UdpProfile udp_profile;

  static QuicProfile HighThroughput() {
    QuicProfile p;
    p.cc_algorithm = CongestionControlAlgorithm::Cubic;
    p.initial_cwnd = 64 * 1200;
    p.max_cwnd = 128 * 1024 * 1024;
    p.max_datagram_size = 1200;
    p.initial_max_data = 128 * 1024 * 1024;
    p.initial_max_stream_data = 128 * 1024 * 1024;
    p.max_streams_bidi = 1000;
    p.max_streams_uni = 1000;
    p.pacing_burst_packets = 8;
    p.pacing_delay_us = 50;
    p.ack_packet_tolerance = 10;
    p.udp_profile = cppudpnet::UdpProfile::HighThroughput();
    return p;
  }

  static QuicProfile HighLatency() {
    QuicProfile p;
    p.cc_algorithm = CongestionControlAlgorithm::Cubic;
    p.initial_cwnd = 20 * 1400;
    p.max_cwnd = 32 * 1024 * 1024;
    p.max_datagram_size = 1400;
    p.initial_max_data = 64 * 1024 * 1024;
    p.initial_max_stream_data = 64 * 1024 * 1024;
    p.pacing_burst_packets = 8;
    p.pacing_delay_us = 100;
    p.ack_packet_tolerance = 4;
    p.udp_profile = cppudpnet::UdpProfile::HighLatency();
    return p;
  }

  static QuicProfile LowBandwidth() {
    QuicProfile p;
    p.cc_algorithm = CongestionControlAlgorithm::NewReno;
    p.initial_cwnd = 4 * 1200;
    p.max_cwnd = 2 * 1024 * 1024;
    p.max_datagram_size = 1200;
    p.initial_max_data = 2 * 1024 * 1024;
    p.initial_max_stream_data = 1 * 1024 * 1024;
    p.max_streams_bidi = 10;
    p.max_streams_uni = 10;
    p.pacing_burst_packets = 4;
    p.pacing_delay_us = 150;
    p.ack_packet_tolerance = 2;
    p.udp_profile = cppudpnet::UdpProfile::LowBandwidth();
    return p;
  }

  static QuicProfile ReliableLAN() {
    QuicProfile p;
    p.cc_algorithm = CongestionControlAlgorithm::Cubic;
    p.initial_cwnd = 16 * 1450;
    p.max_cwnd = 16 * 1024 * 1024;
    p.max_datagram_size = 1450;
    p.initial_max_data = 32 * 1024 * 1024;
    p.initial_max_stream_data = 16 * 1024 * 1024;
    p.pacing_burst_packets = 16;
    p.pacing_delay_us = 20;
    p.ack_packet_tolerance = 10;
    p.udp_profile = cppudpnet::UdpProfile::ReliableLAN();
    return p;
  }
};

struct LostPacketInfo {
  uint64_t packet_number;
  size_t packet_size;
  std::chrono::steady_clock::time_point send_time;
};

class CongestionController {
 public:
  virtual ~CongestionController() = default;
  virtual void OnPacketSent(uint64_t packet_number, size_t sent_bytes) = 0;
  virtual void OnPacketAcked(
      uint64_t packet_number, size_t acked_bytes,
      std::chrono::steady_clock::time_point send_time,
      std::chrono::steady_clock::time_point ack_time) = 0;
  virtual void OnPacketsLost(
      const std::vector<LostPacketInfo> &lost_packets,
      std::chrono::steady_clock::time_point loss_time) = 0;
  virtual bool CanSend(size_t next_packet_size) const = 0;
  virtual size_t GetCongestionWindow() const = 0;
  virtual size_t GetBytesInFlight() const = 0;
  virtual std::string GetName() const = 0;
};

class NewRenoCongestionController : public CongestionController {
 public:
  explicit NewRenoCongestionController(size_t max_datagram_size = 1200,
                                       size_t max_cwnd = 16 * 1024 * 1024)
      : max_datagram_size_(max_datagram_size),
        max_cwnd_(max_cwnd),
        cwnd_(10 * max_datagram_size),
        ssthresh_(std::numeric_limits<size_t>::max()),
        bytes_in_flight_(0),
        recovery_start_time_(std::chrono::steady_clock::time_point{}) {}

  void OnPacketSent(uint64_t, size_t sent_bytes) override {
    bytes_in_flight_ += sent_bytes;
  }

  void OnPacketAcked(uint64_t, size_t acked_bytes,
                     std::chrono::steady_clock::time_point send_time,
                     std::chrono::steady_clock::time_point ack_time) override {
    if (bytes_in_flight_ >= acked_bytes) {
      bytes_in_flight_ -= acked_bytes;
    } else {
      bytes_in_flight_ = 0;
    }

    if (send_time < recovery_start_time_) {
      // In recovery, do not grow window
      return;
    }

    if (cwnd_ < ssthresh_) {
      // Slow Start
      cwnd_ += acked_bytes;
    } else {
      // Congestion Avoidance
      cwnd_ += (max_datagram_size_ * acked_bytes) / cwnd_;
    }

    const size_t MAX_CWND = max_cwnd_;
    if (cwnd_ > MAX_CWND) {
      cwnd_ = MAX_CWND;
    }
  }

  void OnPacketsLost(const std::vector<LostPacketInfo> &lost_packets,
                     std::chrono::steady_clock::time_point loss_time) override {
    std::chrono::steady_clock::time_point max_send_time =
        std::chrono::steady_clock::time_point::min();
    for (const auto &pkt : lost_packets) {
      if (bytes_in_flight_ >= pkt.packet_size) {
        bytes_in_flight_ -= pkt.packet_size;
      } else {
        bytes_in_flight_ = 0;
      }
      if (pkt.send_time > max_send_time) {
        max_send_time = pkt.send_time;
      }
    }

    if (max_send_time >= recovery_start_time_) {
      recovery_start_time_ = loss_time;
      ssthresh_ = cwnd_ / 2;
      ssthresh_ = std::max(ssthresh_, 2 * max_datagram_size_);
      cwnd_ = ssthresh_;
    }
  }

  bool CanSend(size_t next_packet_size) const override {
    return bytes_in_flight_ + next_packet_size <= cwnd_;
  }

  size_t GetCongestionWindow() const override { return cwnd_; }
  size_t GetBytesInFlight() const override { return bytes_in_flight_; }
  std::string GetName() const override { return "NewReno"; }

 private:
  size_t max_datagram_size_;
  size_t max_cwnd_ = 16 * 1024 * 1024;
  size_t cwnd_;
  size_t ssthresh_;
  size_t bytes_in_flight_;
  std::chrono::steady_clock::time_point recovery_start_time_;
};

class CubicCongestionController : public CongestionController {
 public:
  explicit CubicCongestionController(size_t max_datagram_size = 1200,
                                     size_t max_cwnd = 16 * 1024 * 1024)
      : max_datagram_size_(max_datagram_size),
        max_cwnd_(max_cwnd),
        cwnd_(10 * max_datagram_size),
        ssthresh_(std::numeric_limits<size_t>::max()),
        bytes_in_flight_(0),
        C_(0.4),
        beta_(0.7),
        W_max_(0.0),
        K_(0.0),
        epoch_start_time_(std::chrono::steady_clock::now()),
        recovery_start_time_(std::chrono::steady_clock::time_point{}) {}

  void OnPacketSent(uint64_t, size_t sent_bytes) override {
    bytes_in_flight_ += sent_bytes;
  }

  void OnPacketAcked(uint64_t, size_t acked_bytes,
                     std::chrono::steady_clock::time_point send_time,
                     std::chrono::steady_clock::time_point ack_time) override {
    if (bytes_in_flight_ >= acked_bytes) {
      bytes_in_flight_ -= acked_bytes;
    } else {
      bytes_in_flight_ = 0;
    }

    if (send_time < recovery_start_time_) {
      // In recovery, do not grow window
      return;
    }

    if (cwnd_ < ssthresh_) {
      // Slow Start
      cwnd_ += acked_bytes;
    } else {
      // Congestion Avoidance
      double t =
          std::chrono::duration<double>(ack_time - epoch_start_time_).count();
      double W_max_pkts = W_max_ / max_datagram_size_;

      double W_cubic_pkts = C_ * std::pow(t - K_, 3.0) + W_max_pkts;
      double W_cubic_bytes = W_cubic_pkts * max_datagram_size_;
      if (W_cubic_bytes < static_cast<double>(max_datagram_size_)) {
        W_cubic_bytes = static_cast<double>(max_datagram_size_);
      }

      size_t cubic_increment = 0;
      if (W_cubic_bytes > cwnd_) {
        cubic_increment =
            static_cast<size_t>((W_cubic_bytes - cwnd_) * acked_bytes / cwnd_);
      }

      size_t reno_increment = (max_datagram_size_ * acked_bytes) / cwnd_;

      cwnd_ += std::max(cubic_increment, reno_increment);
    }

    const size_t MAX_CWND = max_cwnd_;
    if (cwnd_ > MAX_CWND) {
      cwnd_ = MAX_CWND;
    }
  }

  void OnPacketsLost(const std::vector<LostPacketInfo> &lost_packets,
                     std::chrono::steady_clock::time_point loss_time) override {
    std::chrono::steady_clock::time_point max_send_time =
        std::chrono::steady_clock::time_point::min();
    for (const auto &pkt : lost_packets) {
      if (bytes_in_flight_ >= pkt.packet_size) {
        bytes_in_flight_ -= pkt.packet_size;
      } else {
        bytes_in_flight_ = 0;
      }
      if (pkt.send_time > max_send_time) {
        max_send_time = pkt.send_time;
      }
    }

    if (max_send_time >= recovery_start_time_) {
      recovery_start_time_ = loss_time;
      epoch_start_time_ = loss_time;

      W_max_ = static_cast<double>(cwnd_);
      if (W_max_ < 10.0 * max_datagram_size_) {
        W_max_ = 10.0 * max_datagram_size_;
      }

      ssthresh_ = static_cast<size_t>(W_max_ * beta_);
      ssthresh_ = std::max(ssthresh_, 2 * max_datagram_size_);
      cwnd_ = ssthresh_;

      double W_max_pkts = W_max_ / max_datagram_size_;
      K_ = std::cbrt((W_max_pkts * (1.0 - beta_)) / C_);
    }
  }

  bool CanSend(size_t next_packet_size) const override {
    return bytes_in_flight_ + next_packet_size <= cwnd_;
  }

  size_t GetCongestionWindow() const override { return cwnd_; }
  size_t GetBytesInFlight() const override { return bytes_in_flight_; }
  std::string GetName() const override { return "Cubic"; }

 private:
  size_t max_datagram_size_;
  size_t max_cwnd_ = 16 * 1024 * 1024;
  size_t cwnd_;
  size_t ssthresh_;
  size_t bytes_in_flight_;
  double C_;
  double beta_;
  double W_max_;
  double K_;
  std::chrono::steady_clock::time_point epoch_start_time_;
  std::chrono::steady_clock::time_point recovery_start_time_;
};

class ConstantWindowCongestionController : public CongestionController {
 public:
  explicit ConstantWindowCongestionController(size_t max_datagram_size = 1200,
                                              size_t fixed_window = 1000 * 1200)
      : fixed_window_(fixed_window), bytes_in_flight_(0) {}

  void OnPacketSent(uint64_t, size_t sent_bytes) override {
    bytes_in_flight_ += sent_bytes;
  }

  void OnPacketAcked(uint64_t, size_t acked_bytes,
                     std::chrono::steady_clock::time_point,
                     std::chrono::steady_clock::time_point) override {
    if (bytes_in_flight_ >= acked_bytes) {
      bytes_in_flight_ -= acked_bytes;
    } else {
      bytes_in_flight_ = 0;
    }
  }

  void OnPacketsLost(const std::vector<LostPacketInfo> &lost_packets,
                     std::chrono::steady_clock::time_point) override {
    for (const auto &pkt : lost_packets) {
      if (bytes_in_flight_ >= pkt.packet_size) {
        bytes_in_flight_ -= pkt.packet_size;
      } else {
        bytes_in_flight_ = 0;
      }
    }
  }

  bool CanSend(size_t next_packet_size) const override {
    return bytes_in_flight_ + next_packet_size <= fixed_window_;
  }

  size_t GetCongestionWindow() const override { return fixed_window_; }
  size_t GetBytesInFlight() const override { return bytes_in_flight_; }
  std::string GetName() const override { return "ConstantWindow"; }

 private:
  size_t fixed_window_;
  size_t bytes_in_flight_;
};

inline std::unique_ptr<CongestionController> CreateCongestionController(
    CongestionControlAlgorithm algorithm, size_t max_datagram_size = 1200,
    size_t max_cwnd = 16 * 1024 * 1024) {
  switch (algorithm) {
    case CongestionControlAlgorithm::NewReno:
      return std::make_unique<NewRenoCongestionController>(max_datagram_size,
                                                           max_cwnd);
    case CongestionControlAlgorithm::Cubic:
      return std::make_unique<CubicCongestionController>(max_datagram_size,
                                                         max_cwnd);
    case CongestionControlAlgorithm::ConstantWindow:
      return std::make_unique<ConstantWindowCongestionController>(max_cwnd);
  }
  return std::make_unique<NewRenoCongestionController>(max_datagram_size,
                                                       max_cwnd);
}

// ============================================================================
// QUIC Connection
// ============================================================================

/**
 * @brief Represents a single QUIC connection.
 *
 * Manages streams, packet numbers, ACK tracking, and retransmission.
 */
struct QuicCryptoContext {
  SSL *ssl = nullptr;
  BIO *rbio = nullptr;
  BIO *wbio = nullptr;
  std::atomic<bool> handshake_complete{false};

  // Initial keys
  std::vector<uint8_t> initial_read_key;
  std::vector<uint8_t> initial_read_iv;
  std::vector<uint8_t> initial_read_hp;
  std::vector<uint8_t> initial_write_key;
  std::vector<uint8_t> initial_write_iv;
  std::vector<uint8_t> initial_write_hp;

  // Handshake keys
  std::vector<uint8_t> handshake_read_key;
  std::vector<uint8_t> handshake_read_iv;
  std::vector<uint8_t> handshake_read_hp;
  std::vector<uint8_t> handshake_write_key;
  std::vector<uint8_t> handshake_write_iv;
  std::vector<uint8_t> handshake_write_hp;

  // 1-RTT keys & RFC 9001 §6 Key Update state
  std::vector<uint8_t> read_secret;
  size_t read_key_len = 16;
  std::vector<uint8_t> read_key;
  std::vector<uint8_t> read_iv;
  std::vector<uint8_t> read_hp;

  std::vector<uint8_t> write_secret;
  size_t write_key_len = 16;
  std::vector<uint8_t> write_key;
  std::vector<uint8_t> write_iv;
  std::vector<uint8_t> write_hp;

  std::vector<uint8_t> prev_read_key;
  std::vector<uint8_t> prev_read_iv;
  bool has_prev_read_keys = false;
  bool key_phase = false;
  uint64_t lowest_pn_current_phase = UINT64_MAX;
  bool awaiting_key_update_ack = false;
  bool awaiting_peer_key_phase_sync = false;
  uint64_t key_update_min_sent_pn = 0;
  uint64_t key_update_count = 0;

  QuicCryptoContext() = default;
  ~QuicCryptoContext() {
    if (ssl) SSL_free(ssl);
  }

  // Prevent copying/moving
  QuicCryptoContext(const QuicCryptoContext &) = delete;
  QuicCryptoContext &operator=(const QuicCryptoContext &) = delete;
};

class QuicConnection {
 public:
  /**
   * @brief Constructs a new QuicConnection.
   * @param local_id The local connection ID.
   * @param remote_id The remote connection ID.
   * @param peer The peer's UDP network address.
   * @param is_server True if this connection acts as the server.
   * @param custom_ctx Optional custom SSL_CTX to use for TLS handshaking.
   * @param original_dest_id Original destination connection ID from initial
   * packet.
   * @param alpn_protos List of ALPN protocol strings (default: {"h3"}).
   * @param profile The QUIC profile options for settings.
   */
  QuicConnection(const ConnectionId &local_id, const ConnectionId &remote_id,
                 const cppudpnet::PeerAddress &peer, bool is_server,
                 SSL_CTX *custom_ctx = nullptr,
                 const ConnectionId &original_dest_id = ConnectionId{},
                 const std::vector<std::string> &alpn_protos = {"h3"},
                 const QuicProfile &profile = QuicProfile{},
                 const std::string &hostname = "")
      : local_connection_id_(local_id),
        remote_connection_id_(remote_id),
        peer_(peer),
        is_server_(is_server),
        original_destination_connection_id_(original_dest_id),
        profile_(profile) {
    congestion_controller_ = CreateCongestionController(
        profile.cc_algorithm, profile.max_datagram_size, profile.max_cwnd);
    max_send_data_ = profile.initial_max_data;
    if (!is_server) client_original_dcid_ = remote_id;
    local_cids_[0].id = local_id;
    peer_cids_[0].id = remote_id;
    peer_cids_[0].used = true;
    if (is_server) peer_initial_scid_ = remote_id;

    crypto_ctx_ = std::make_shared<QuicCryptoContext>();
    SSL_CTX *ctx = custom_ctx ? custom_ctx : internal::GetClientSSLContext();
    crypto_ctx_->ssl = SSL_new(ctx);
    SSL_set_app_data(crypto_ctx_->ssl, this);
    internal::SetQuicTransportParams(crypto_ctx_->ssl);
    if (!is_server) {
      std::vector<uint8_t> alpn_wire =
          internal::SerializeAlpnProtos(alpn_protos);
      SSL_set_alpn_protos(crypto_ctx_->ssl, alpn_wire.data(), alpn_wire.size());

      if (!hostname.empty()) {
        std::string normalized_host = hostname;
        if (normalized_host.size() >= 2 && normalized_host.front() == '[' &&
            normalized_host.back() == ']') {
          normalized_host =
              normalized_host.substr(1, normalized_host.size() - 2);
        }
        struct in_addr addr4;
        struct in6_addr addr6;
        bool is_ip =
            (inet_pton(AF_INET, normalized_host.c_str(), &addr4) == 1) ||
            (inet_pton(AF_INET6, normalized_host.c_str(), &addr6) == 1);
        if (!is_ip) {
          SSL_set_tlsext_host_name(crypto_ctx_->ssl, normalized_host.c_str());
          if (SSL_get_verify_mode(crypto_ctx_->ssl) & SSL_VERIFY_PEER) {
            SSL_set1_host(crypto_ctx_->ssl, normalized_host.c_str());
          }
        } else {
          if (SSL_get_verify_mode(crypto_ctx_->ssl) & SSL_VERIFY_PEER) {
            X509_VERIFY_PARAM *param = SSL_get0_param(crypto_ctx_->ssl);
            if (param) {
              X509_VERIFY_PARAM_set1_ip_asc(param, normalized_host.c_str());
            }
          }
        }
      }
    }
    if (is_server) {
      SSL_set_accept_state(crypto_ctx_->ssl);
    } else {
      SSL_set_connect_state(crypto_ctx_->ssl);
    }

    // Derive Initial keys from the client's original destination connection ID
    ConnectionId initial_id =
        original_dest_id.IsZero() ? remote_id : original_dest_id;
    internal::DeriveInitialKeys(
        initial_id, is_server, crypto_ctx_->initial_read_key,
        crypto_ctx_->initial_read_iv, crypto_ctx_->initial_read_hp,
        crypto_ctx_->initial_write_key, crypto_ctx_->initial_write_iv,
        crypto_ctx_->initial_write_hp);
    congestion_controller_ = CreateCongestionController(
        profile.cc_algorithm, profile.max_datagram_size, profile.max_cwnd);
  }

  /**
   * @brief Handles a keylog line from TLS backend.
   * @param line Keylog line content.
   */
  void HandleKeylogLine(const std::string &line) {
    std::vector<std::string> parts;
    std::string current;
    for (char c : line) {
      if (c == ' ') {
        if (!current.empty()) {
          parts.push_back(current);
          current.clear();
        }
      } else if (c != '\n' && c != '\r') {
        current += c;
      }
    }
    if (!current.empty()) {
      parts.push_back(current);
    }
    if (parts.size() < 3) return;

    std::string type = parts[0];
    std::string secret_hex = parts[2];

    if (type == "CLIENT_HANDSHAKE_TRAFFIC_SECRET") {
      std::vector<uint8_t> secret = internal::HexToBytes(secret_hex);
      size_t key_len = (secret.size() == 48) ? 32 : 16;
      size_t hp_len = (secret.size() == 48) ? 32 : 16;
      if (is_server_) {
        crypto_ctx_->handshake_read_key =
            internal::HKDF_Expand_Label_QUIC(secret, "key", {}, key_len);
        crypto_ctx_->handshake_read_iv =
            internal::HKDF_Expand_Label_QUIC(secret, "iv", {}, 12);
        crypto_ctx_->handshake_read_hp =
            internal::HKDF_Expand_Label_QUIC(secret, "hp", {}, hp_len);
      } else {
        crypto_ctx_->handshake_write_key =
            internal::HKDF_Expand_Label_QUIC(secret, "key", {}, key_len);
        crypto_ctx_->handshake_write_iv =
            internal::HKDF_Expand_Label_QUIC(secret, "iv", {}, 12);
        crypto_ctx_->handshake_write_hp =
            internal::HKDF_Expand_Label_QUIC(secret, "hp", {}, hp_len);
      }
    } else if (type == "SERVER_HANDSHAKE_TRAFFIC_SECRET") {
      std::vector<uint8_t> secret = internal::HexToBytes(secret_hex);
      size_t key_len = (secret.size() == 48) ? 32 : 16;
      size_t hp_len = (secret.size() == 48) ? 32 : 16;
      if (is_server_) {
        crypto_ctx_->handshake_write_key =
            internal::HKDF_Expand_Label_QUIC(secret, "key", {}, key_len);
        crypto_ctx_->handshake_write_iv =
            internal::HKDF_Expand_Label_QUIC(secret, "iv", {}, 12);
        crypto_ctx_->handshake_write_hp =
            internal::HKDF_Expand_Label_QUIC(secret, "hp", {}, hp_len);
      } else {
        crypto_ctx_->handshake_read_key =
            internal::HKDF_Expand_Label_QUIC(secret, "key", {}, key_len);
        crypto_ctx_->handshake_read_iv =
            internal::HKDF_Expand_Label_QUIC(secret, "iv", {}, 12);
        crypto_ctx_->handshake_read_hp =
            internal::HKDF_Expand_Label_QUIC(secret, "hp", {}, hp_len);
      }
    } else if (type == "CLIENT_TRAFFIC_SECRET_0") {
      std::vector<uint8_t> secret = internal::HexToBytes(secret_hex);
      size_t key_len = (secret.size() == 48) ? 32 : 16;
      size_t hp_len = (secret.size() == 48) ? 32 : 16;
      if (crypto_ctx_->key_update_count == 0) {
        if (is_server_) {
          crypto_ctx_->read_secret = secret;
          crypto_ctx_->read_key_len = key_len;
          crypto_ctx_->read_key =
              internal::HKDF_Expand_Label_QUIC(secret, "key", {}, key_len);
          crypto_ctx_->read_iv =
              internal::HKDF_Expand_Label_QUIC(secret, "iv", {}, 12);
          crypto_ctx_->read_hp =
              internal::HKDF_Expand_Label_QUIC(secret, "hp", {}, hp_len);
        } else {
          crypto_ctx_->write_secret = secret;
          crypto_ctx_->write_key_len = key_len;
          crypto_ctx_->write_key =
              internal::HKDF_Expand_Label_QUIC(secret, "key", {}, key_len);
          crypto_ctx_->write_iv =
              internal::HKDF_Expand_Label_QUIC(secret, "iv", {}, 12);
          crypto_ctx_->write_hp =
              internal::HKDF_Expand_Label_QUIC(secret, "hp", {}, hp_len);
        }
      }
    } else if (type == "SERVER_TRAFFIC_SECRET_0") {
      std::vector<uint8_t> secret = internal::HexToBytes(secret_hex);
      size_t key_len = (secret.size() == 48) ? 32 : 16;
      size_t hp_len = (secret.size() == 48) ? 32 : 16;
      if (crypto_ctx_->key_update_count == 0) {
        if (is_server_) {
          crypto_ctx_->write_secret = secret;
          crypto_ctx_->write_key_len = key_len;
          crypto_ctx_->write_key =
              internal::HKDF_Expand_Label_QUIC(secret, "key", {}, key_len);
          crypto_ctx_->write_iv =
              internal::HKDF_Expand_Label_QUIC(secret, "iv", {}, 12);
          crypto_ctx_->write_hp =
              internal::HKDF_Expand_Label_QUIC(secret, "hp", {}, hp_len);
        } else {
          crypto_ctx_->read_secret = secret;
          crypto_ctx_->read_key_len = key_len;
          crypto_ctx_->read_key =
              internal::HKDF_Expand_Label_QUIC(secret, "key", {}, key_len);
          crypto_ctx_->read_iv =
              internal::HKDF_Expand_Label_QUIC(secret, "iv", {}, 12);
          crypto_ctx_->read_hp =
              internal::HKDF_Expand_Label_QUIC(secret, "hp", {}, hp_len);
        }
      }
    }
  }
  /**
   * @brief Appends outgoing handshake data.
   * @param level SSL encryption level.
   * @param data Data pointer.
   * @param len Data length.
   */
  void AppendPendingHandshakeData(int level, const uint8_t *data, size_t len) {
    auto &buf = pending_handshake_data_[level];
    buf.insert(buf.end(), data, data + len);
  }

  /**
   * @brief Gets local connection ID.
   * @return ConnectionId.
   */
  ConnectionId GetLocalConnectionId() const { return local_connection_id_; }

  /**
   * @brief Checks if acting as server.
   * @return True if server.
   */
  bool IsServer() const { return is_server_; }

  /**
   * @brief Gets original destination connection ID.
   * @return Original ConnectionId.
   */
  const ConnectionId &GetOriginalDestinationConnectionId() const {
    return original_destination_connection_id_;
  }

  /**
   * @brief Gets remote connection ID.
   * @return Remote ConnectionId.
   */
  ConnectionId GetRemoteConnectionId() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return remote_connection_id_;
  }

  /**
   * @brief Sets remote connection ID (the peer's handshake connection ID,
   * sequence number 0).
   * @param id Connection ID.
   */
  void SetRemoteConnectionId(const ConnectionId &id) {
    std::lock_guard<std::mutex> lock(mtx_);
    remote_connection_id_ = id;
    auto it = peer_cids_.find(0);
    if (it != peer_cids_.end()) it->second.id = id;
    if (!is_server_ && !peer_initial_scid_set_) {
      // The SCID of the server's first Initial, checked against its
      // initial_source_connection_id transport parameter.
      peer_initial_scid_ = id;
      peer_initial_scid_set_ = true;
    }
  }

  /**
   * @brief Gets peer address.
   * @return PeerAddress.
   */
  cppudpnet::PeerAddress GetPeer() const { return peer_; }

  /**
   * @brief Sets peer address.
   * @param peer PeerAddress.
   */
  void SetPeer(const cppudpnet::PeerAddress &peer) {
    std::lock_guard<std::mutex> lock(mtx_);
    peer_ = peer;
  }

  /**
   * @brief Initiates path validation by generating and queuing a PATH_CHALLENGE
   * frame.
   * @param new_peer The candidate address.
   */
  void InitiatePathValidation(const cppudpnet::PeerAddress &new_peer) {
    std::lock_guard<std::mutex> lock(mtx_);
    path_validated_ = false;
    candidate_peer_ = new_peer;
    // RFC 9000 §8.2.1: PATH_CHALLENGE data must be unpredictable.
    internal::SecureRandomBytes(pending_challenge_, 8);
    challenge_pending_ = true;

    PathChallengeFrame challenge;
    std::memcpy(challenge.data, pending_challenge_, 8);

    std::vector<QuicFrame> frames;
    frames.push_back(std::move(challenge));
    pending_packets_.push_back(std::move(frames));
  }

  /**
   * @brief Checks if path is validated.
   * @return True if validated.
   */
  bool IsPathValidated() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return path_validated_;
  }

  /**
   * @brief Sets path validation status.
   * @param val Validation status.
   */
  void SetPathValidated(bool val) {
    std::lock_guard<std::mutex> lock(mtx_);
    path_validated_ = val;
  }

  /**
   * @brief Gets candidate peer address.
   * @return Candidate PeerAddress.
   */
  cppudpnet::PeerAddress GetCandidatePeer() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return candidate_peer_;
  }

  /**
   * @brief Sets candidate peer address.
   * @param peer Candidate PeerAddress.
   */
  void SetCandidatePeer(const cppudpnet::PeerAddress &peer) {
    std::lock_guard<std::mutex> lock(mtx_);
    candidate_peer_ = peer;
  }

  /**
   * @brief Gets pending challenge token.
   * @param out Buffer to write token to.
   */
  void GetPendingChallenge(uint8_t out[8]) const {
    std::lock_guard<std::mutex> lock(mtx_);
    std::memcpy(out, pending_challenge_, 8);
  }

  /**
   * @brief Sets pending challenge token.
   * @param in Challenge token.
   */
  void SetPendingChallenge(const uint8_t in[8]) {
    std::lock_guard<std::mutex> lock(mtx_);
    std::memcpy(pending_challenge_, in, 8);
    challenge_pending_ = true;
  }

  /**
   * @brief Checks if a path challenge is pending.
   * @return True if pending.
   */
  bool IsChallengePending() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return challenge_pending_;
  }

  /**
   * @brief Clears pending challenge status.
   */
  void ClearPendingChallenge() {
    std::lock_guard<std::mutex> lock(mtx_);
    challenge_pending_ = false;
  }

  /**
   * @brief Gets connection state.
   * @return ConnectionState.
   */
  ConnectionState GetState() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return state_;
  }

  /**
   * @brief Sets connection state.
   * @param state ConnectionState.
   */
  void SetState(ConnectionState state) {
    std::lock_guard<std::mutex> lock(mtx_);
    state_ = state;
  }

  /**
   * @brief Atomically moves the connection to Closed.
   * @return True for the caller that performed the transition, false if the
   * connection was already closed.
   */
  bool TransitionToClosed() {
    std::lock_guard<std::mutex> lock(mtx_);
    if (state_ == ConnectionState::Closed) return false;
    state_ = ConnectionState::Closed;
    return true;
  }

  /**
   * @brief Gets or creates a stream by ID.
   */
  std::shared_ptr<QuicStream> GetOrCreateStream(uint64_t stream_id) {
    std::lock_guard<std::mutex> lock(mtx_);
    auto it = streams_.find(stream_id);
    if (it != streams_.end()) return it->second;

    bool is_client_init = IsClientInitiated(stream_id);
    bool peer_initiated = is_server_ ? is_client_init : !is_client_init;
    bool bidi = IsBidirectional(stream_id);

    if (peer_initiated) {
      uint64_t stream_idx = stream_id >> 2;
      if (bidi) {
        if (stream_idx >= profile_.max_streams_bidi) {
          return nullptr;
        }
      } else {
        if (stream_idx >= profile_.max_streams_uni) {
          return nullptr;
        }
      }
    }

    auto stream = std::make_shared<QuicStream>(
        stream_id, profile_.initial_max_stream_data);
    uint64_t init_send_limit = profile_.initial_max_stream_data;
    bool locally_initiated = is_server_ ? !is_client_init : is_client_init;
    if (bidi) {
      if (locally_initiated && peer_transport_params_.has_initial_max_stream_data_bidi_local) {
        init_send_limit = peer_initial_max_stream_data_bidi_local_;
      } else if (!locally_initiated && peer_transport_params_.has_initial_max_stream_data_bidi_remote) {
        init_send_limit = peer_initial_max_stream_data_bidi_remote_;
      }
    } else {
      if (locally_initiated && peer_transport_params_.has_initial_max_stream_data_uni) {
        init_send_limit = peer_initial_max_stream_data_uni_;
      }
    }
    stream->SetMaxSendOffset(init_send_limit);
    if (peer_initiated && !bidi) {
      stream->SetState(StreamState::HalfClosedLocal);
    }
    if (locally_initiated) {
      // A local stream created directly by ID (e.g. QuicServer::SendOnStream)
      // counts as opened: advance the sequence so AllocateStreamId never
      // reuses it and late peer data after cleanup is recognised.
      uint64_t &next_seq =
          bidi ? next_stream_bidi_sequence_ : next_stream_uni_sequence_;
      next_seq = std::max(next_seq, (stream_id >> 2) + 1);
    }
    streams_[stream_id] = stream;
    total_streams_opened_++;
    return stream;
  }

  /**
   * @brief Gets a stream by ID, or nullptr if it doesn't exist.
   */
  std::shared_ptr<QuicStream> GetStream(uint64_t stream_id) const {
    std::lock_guard<std::mutex> lock(mtx_);
    auto it = streams_.find(stream_id);
    if (it != streams_.end()) return it->second;
    return nullptr;
  }

  /**
   * @brief Gets cryptographic context.
   * @return QuicCryptoContext shared pointer.
   */
  std::shared_ptr<QuicCryptoContext> GetCryptoContext() const {
    return crypto_ctx_;
  }

  /**
   * @brief Allocates the next stream ID for client or server initiated streams.
   */
  uint64_t AllocateStreamId(bool bidirectional) {
    std::lock_guard<std::mutex> lock(mtx_);
    if (bidirectional) {
      if (next_stream_bidi_sequence_ >= peer_max_streams_bidi_) {
        throw std::runtime_error("Peer bidirectional stream limit reached");
      }
    } else {
      if (next_stream_uni_sequence_ >= peer_max_streams_uni_) {
        throw std::runtime_error("Peer unidirectional stream limit reached");
      }
    }
    StreamType type;
    uint64_t seq = 0;
    if (is_server_) {
      type = bidirectional ? StreamType::ServerBidi : StreamType::ServerUni;
    } else {
      type = bidirectional ? StreamType::ClientBidi : StreamType::ClientUni;
    }
    if (bidirectional) {
      seq = next_stream_bidi_sequence_++;
    } else {
      seq = next_stream_uni_sequence_++;
    }
    uint64_t id = MakeStreamId(seq, type);
    return id;
  }

  /**
   * @brief Creates a QUIC packet from frames and assigns a packet number.
   */
  QuicPacket CreatePacketLocked(std::vector<QuicFrame> frames,
                                uint8_t packet_type = 0) {
    QuicPacket pkt;
    pkt.packet_type = packet_type;
    pkt.key_phase =
        (packet_type == 0 && crypto_ctx_ && !crypto_ctx_->write_key.empty())
            ? crypto_ctx_->key_phase
            : false;
    pkt.connection_id = remote_connection_id_;
    pkt.source_connection_id = local_connection_id_;
    pkt.packet_number = next_packet_number_++;
    pkt.frames = std::move(frames);

    // Track sent packet for retransmission only if it is ack-eliciting
    bool ack_eliciting = false;
    if (pkt.frames.empty()) {
      ack_eliciting = true;
    } else {
      for (const auto &frame : pkt.frames) {
        if (!std::holds_alternative<AckFrame>(frame) &&
            !std::holds_alternative<ConnectionCloseFrame>(frame) &&
            !std::holds_alternative<PaddingFrame>(frame)) {
          ack_eliciting = true;
          break;
        }
      }
    }
    if (ack_eliciting) {
      SentPacketInfo info;
      info.packet_number = pkt.packet_number;
      info.send_time = std::chrono::steady_clock::now();
      info.frames = pkt.frames;
      info.packet_type = pkt.packet_type;
      sent_packets_[pkt.packet_number] = std::move(info);
    }

    return pkt;
  }

  /**
   * @brief Creates a packet thread-safely.
   * @param frames Frames to include.
   * @param packet_type Encryption level packet type.
   * @return Created QuicPacket.
   */
  QuicPacket CreatePacket(std::vector<QuicFrame> frames,
                          uint8_t packet_type = 0) {
    std::lock_guard<std::mutex> lock(mtx_);
    return CreatePacketLocked(std::move(frames), packet_type);
  }

  /**
   * @brief Creates a handshake packet (ClientHello or ServerHello).
   */
  QuicPacket CreateHandshakePacket(
      const std::vector<uint8_t> &crypto_data = {}) {
    CryptoFrame cf;
    cf.offset = 0;
    cf.data = crypto_data;

    std::vector<QuicFrame> frames;
    frames.push_back(std::move(cf));
    return CreatePacket(std::move(frames), 1);  // 1 = Initial (Long Header)
  }

  /**
   * @brief Serializes packet to raw bytes and applies encryption.
   * @param pkt Packet to serialize.
   * @return Raw bytes.
   */
  std::vector<uint8_t> SerializePacket(const QuicPacket &pkt) {
    std::lock_guard<std::mutex> lock(mtx_);
    const std::vector<uint8_t> *write_key = nullptr;
    const std::vector<uint8_t> *write_iv = nullptr;
    const std::vector<uint8_t> *write_hp = nullptr;
    if (crypto_ctx_) {
      if (pkt.packet_type == 1) {
        write_key = &crypto_ctx_->initial_write_key;
        write_iv = &crypto_ctx_->initial_write_iv;
        write_hp = &crypto_ctx_->initial_write_hp;
      } else if (pkt.packet_type == 2) {
        if (crypto_ctx_->handshake_write_key.empty()) {
          // Initial keys are public; never use them for Handshake packets.
          internal::Log(LogSeverity::Error, "QuicConnection",
                        "Refusing to send Handshake packet before Handshake "
                        "keys exist");
          sent_packets_.erase(pkt.packet_number);
          return {};
        }
        write_key = &crypto_ctx_->handshake_write_key;
        write_iv = &crypto_ctx_->handshake_write_iv;
        write_hp = &crypto_ctx_->handshake_write_hp;
      } else if (pkt.packet_type == 3) {
        // 0-RTT requires keys from TLS session resumption, which is not
        // supported. Never send early data under guessable keys.
        internal::Log(LogSeverity::Error, "QuicConnection",
                      "Refusing to send 0-RTT packet: 0-RTT is not supported");
        sent_packets_.erase(pkt.packet_number);
        return {};
      } else {
        if (crypto_ctx_->write_key.empty()) {
          // 1-RTT keys are not available yet. Initial keys are derived from
          // public values, so using them here would expose the payload.
          internal::Log(LogSeverity::Error, "QuicConnection",
                        "Refusing to send 1-RTT packet before 1-RTT keys exist");
          sent_packets_.erase(pkt.packet_number);
          return {};
        }
        write_key = &crypto_ctx_->write_key;
        write_iv = &crypto_ctx_->write_iv;
        write_hp = &crypto_ctx_->write_hp;
      }
    }
    QuicPacket effective_pkt = pkt;
    if (pkt.packet_type == 0 && crypto_ctx_ && !crypto_ctx_->write_key.empty()) {
      effective_pkt.key_phase = crypto_ctx_->key_phase;
      if (crypto_ctx_->awaiting_key_update_ack &&
          pkt.packet_number < crypto_ctx_->key_update_min_sent_pn) {
        crypto_ctx_->key_update_min_sent_pn = pkt.packet_number;
      }
    }
    auto bytes = effective_pkt.Serialize(write_key, write_iv, write_hp);
    if (bytes.empty()) {
      // Never sent: don't track it for loss detection or congestion control.
      sent_packets_.erase(pkt.packet_number);
      return bytes;
    }

    auto it = sent_packets_.find(pkt.packet_number);
    if (it != sent_packets_.end()) {
      it->second.packet_size = bytes.size();
      if (congestion_controller_) {
        congestion_controller_->OnPacketSent(pkt.packet_number, bytes.size());
      }
    }
    return bytes;
  }

  /**
   * @brief Deserializes a packet and decrypts payload.
   * @param data Raw byte array.
   * @param out Output QuicPacket.
   * @param was_buffered Set to true if the packet was buffered due to key
   * unavailability.
   * @return True if decryption succeeded.
   */
  bool DeserializePacket(const std::vector<uint8_t> &data, QuicPacket &out,
                         bool &was_buffered) {
    std::lock_guard<std::mutex> lock(mtx_);
    was_buffered = false;
    const std::vector<uint8_t> *read_key = nullptr;
    const std::vector<uint8_t> *read_iv = nullptr;
    const std::vector<uint8_t> *read_hp = nullptr;
    uint8_t packet_type = 0;
    if (crypto_ctx_) {
      if (!data.empty()) {
        uint8_t first = data[0];
        if (first & 0x80) {
          uint8_t type = (first >> 4) & 0x03;
          if (type == 0)
            packet_type = 1;
          else if (type == 2)
            packet_type = 2;
          else if (type == 1)
            packet_type = 3;
        }
      }
      if (packet_type == 1) {
        read_key = &crypto_ctx_->initial_read_key;
        read_iv = &crypto_ctx_->initial_read_iv;
        read_hp = &crypto_ctx_->initial_read_hp;
      } else if (packet_type == 2) {
        // Handshake packets are only accepted under Handshake keys; Initial
        // keys are public, so accepting them would allow injection.
        if (crypto_ctx_->handshake_read_key.empty()) return false;
        read_key = &crypto_ctx_->handshake_read_key;
        read_iv = &crypto_ctx_->handshake_read_iv;
        read_hp = &crypto_ctx_->handshake_read_hp;
      } else if (packet_type == 3) {
        // 0-RTT is not supported (RFC 9001 §4.6.2): discard early data.
        return false;
      } else {
        if (!crypto_ctx_->read_key.empty()) {
          read_key = &crypto_ctx_->read_key;
          read_iv = &crypto_ctx_->read_iv;
          read_hp = &crypto_ctx_->read_hp;
        } else {
          // 1-RTT packet arrived before handshake is complete — buffer it
          // for replay once 1-RTT keys are available (RFC 9001 §5.7).
          if (pending_1rtt_packets_.size() < kMaxPending1RttPackets &&
              pending_1rtt_bytes_ + data.size() <= kMaxPending1RttBytes) {
            pending_1rtt_bytes_ += data.size();
            pending_1rtt_packets_.push_back(data);
            was_buffered = true;
          }
          return false;
        }
      }
    }
    uint8_t expected_len = local_connection_id_.length;
    uint64_t largest_pn = largest_received_packet_[packet_type];

    if (packet_type == 0 && crypto_ctx_ && !crypto_ctx_->read_key.empty()) {
      bool pkt_key_phase = false;
      uint64_t pkt_pn = 0;
      if (!QuicPacket::PeekShortHeaderKeyPhaseAndPn(
              data, &crypto_ctx_->read_hp, expected_len, largest_pn,
              pkt_key_phase, pkt_pn)) {
        return false;
      }

      if (pkt_key_phase == crypto_ctx_->key_phase) {
        bool res = QuicPacket::Deserialize(
            data, out, &crypto_ctx_->read_key, &crypto_ctx_->read_iv,
            &crypto_ctx_->read_hp, expected_len, largest_pn);
        if (res) {
          crypto_ctx_->awaiting_peer_key_phase_sync = false;
          if (out.packet_number < crypto_ctx_->lowest_pn_current_phase) {
            crypto_ctx_->lowest_pn_current_phase = out.packet_number;
          }
        } else {
          internal::Log(
              LogSeverity::Warn, "QuicConnection",
              "Deserialize failed for 1-RTT packet. size=" +
                  std::to_string(data.size()));
        }
        return res;
      }

      // Delayed / reordered packet from previous key phase (RFC 9001 §6.3)
      if (crypto_ctx_->has_prev_read_keys &&
          pkt_pn < crypto_ctx_->lowest_pn_current_phase) {
        bool res = QuicPacket::Deserialize(
            data, out, &crypto_ctx_->prev_read_key, &crypto_ctx_->prev_read_iv,
            &crypto_ctx_->read_hp, expected_len, largest_pn);
        if (!res) {
          internal::Log(
              LogSeverity::Warn, "QuicConnection",
              "Deserialize failed with previous phase keys. size=" +
                  std::to_string(data.size()));
        }
        return res;
      }

      // Peer-initiated Key Update (RFC 9001 §6.3)
      if (!crypto_ctx_->handshake_complete ||
          crypto_ctx_->awaiting_peer_key_phase_sync ||
          crypto_ctx_->read_secret.empty() ||
          crypto_ctx_->write_secret.empty()) {
        internal::Log(
            LogSeverity::Warn, "QuicConnection",
            "Rejected unexpected 1-RTT key phase flip");
        return false;
      }

      std::vector<uint8_t> next_read_secret;
      std::vector<uint8_t> next_read_key;
      std::vector<uint8_t> next_read_iv;
      if (!internal::DeriveNextApplicationKeys(
              crypto_ctx_->read_secret, crypto_ctx_->read_key_len,
              next_read_secret, next_read_key, next_read_iv)) {
        return false;
      }

      // Verify AEAD authentication before committing any key rotation!
      if (!QuicPacket::Deserialize(data, out, &next_read_key, &next_read_iv,
                                   &crypto_ctx_->read_hp, expected_len,
                                   largest_pn)) {
        internal::Log(
            LogSeverity::Warn, "QuicConnection",
            "Key update decryption failed (forged or invalid packet)");
        return false;
      }

      std::vector<uint8_t> next_write_secret;
      std::vector<uint8_t> next_write_key;
      std::vector<uint8_t> next_write_iv;
      if (!internal::DeriveNextApplicationKeys(
              crypto_ctx_->write_secret, crypto_ctx_->write_key_len,
              next_write_secret, next_write_key, next_write_iv)) {
        return false;
      }

      crypto_ctx_->prev_read_key = std::move(crypto_ctx_->read_key);
      crypto_ctx_->prev_read_iv = std::move(crypto_ctx_->read_iv);
      crypto_ctx_->has_prev_read_keys = true;

      crypto_ctx_->read_secret = std::move(next_read_secret);
      crypto_ctx_->read_key = std::move(next_read_key);
      crypto_ctx_->read_iv = std::move(next_read_iv);
      crypto_ctx_->key_phase = pkt_key_phase;
      crypto_ctx_->lowest_pn_current_phase = out.packet_number;

      crypto_ctx_->write_secret = std::move(next_write_secret);
      crypto_ctx_->write_key = std::move(next_write_key);
      crypto_ctx_->write_iv = std::move(next_write_iv);
      crypto_ctx_->key_update_min_sent_pn = next_packet_number_;
      crypto_ctx_->awaiting_key_update_ack = true;
      crypto_ctx_->awaiting_peer_key_phase_sync = false;
      crypto_ctx_->key_update_count++;
      return true;
    }

    bool res = QuicPacket::Deserialize(data, out, read_key, read_iv, read_hp,
                                       expected_len, largest_pn);
    if (!res) {
      internal::Log(
          LogSeverity::Warn, "QuicServer",
          "Deserialize failed. size=" + std::to_string(data.size()) +
              " expected_len=" + std::to_string(expected_len) +
              " key_size=" + std::to_string(read_key ? read_key->size() : 0) +
              " hp_size=" + std::to_string(read_hp ? read_hp->size() : 0) +
              " first_byte=" + std::to_string(data.empty() ? 0 : data[0]));
    }
    return res;
  }

  /**
   * @brief Deserializes a packet.
   * @param data Raw byte array.
   * @param out Output QuicPacket.
   * @return True if decryption succeeded.
   */
  bool DeserializePacket(const std::vector<uint8_t> &data, QuicPacket &out) {
    bool was_buffered = false;
    return DeserializePacket(data, out, was_buffered);
  }

  // Drains any 1-RTT packets buffered before handshake completed as raw UDP
  // datagrams.
  std::vector<std::vector<uint8_t>> DrainPending1RawPackets() {
    std::lock_guard<std::mutex> lock(mtx_);
    std::vector<std::vector<uint8_t>> result;
    std::swap(result, pending_1rtt_packets_);
    pending_1rtt_bytes_ = 0;
    return result;
  }

  // Called for each received CryptoFrame. Performs in-order stream reassembly
  // per encryption level before feeding data to the TLS layer (RFC 9000 §7.4).
  std::vector<QuicPacket> ProcessCrypto(uint64_t frame_offset,
                                        const std::vector<uint8_t> &in_data,
                                        int ssl_level = 0) {
    std::lock_guard<std::mutex> lock(mtx_);
    std::vector<QuicPacket> pkts;
    if (!crypto_ctx_ || crypto_ctx_->handshake_complete) return pkts;

    // --- CRYPTO stream reassembly (RFC 9000 §7.4) ---
    if (!in_data.empty()) {
      auto &ooo = crypto_rx_ooo_[ssl_level];
      auto &next = crypto_rx_next_offset_[ssl_level];

      if (frame_offset + in_data.size() > next) {
        uint64_t offset = frame_offset;
        std::vector<uint8_t> frag_data = in_data;
        if (offset < next) {
          size_t trim = static_cast<size_t>(next - offset);
          frag_data.erase(frag_data.begin(), frag_data.begin() + trim);
          offset = next;
        }
        ooo[offset] = std::move(frag_data);
      }

      while (!ooo.empty()) {
        auto it = ooo.begin();
        if (it->first > next) break;  // Gap – wait for missing fragment
        if (it->first + it->second.size() <= next) {
          ooo.erase(it);
          continue;
        }

        size_t trim = static_cast<size_t>(next - it->first);
        const uint8_t *data_ptr = it->second.data() + trim;
        size_t data_len = it->second.size() - trim;
        int prov_ret = SSL_provide_quic_data(
            crypto_ctx_->ssl, static_cast<ssl_encryption_level_t>(ssl_level),
            data_ptr, data_len);
        if (prov_ret <= 0) {
          char err_buf[256];
          ERR_error_string_n(ERR_get_error(), err_buf, sizeof(err_buf));
          internal::Log(
              LogSeverity::Error, "ProcessCrypto",
              std::string("SSL_provide_quic_data failed: ") + err_buf);
          break;  // Stop feeding if rejected
        }
        next += data_len;
        ooo.erase(it);
      }
    }

    pending_handshake_data_.clear();

    int ret = SSL_do_handshake(crypto_ctx_->ssl);
    if (ret <= 0) {
      int err = SSL_get_error(crypto_ctx_->ssl, ret);
      if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
        char err_buf[256];
        const char *file = nullptr;
        int line = 0;
        unsigned long e;
        while ((e = ERR_get_error_line(&file, &line)) != 0) {
          ERR_error_string_n(e, err_buf, sizeof(err_buf));
          internal::Log(LogSeverity::Error, "ProcessCrypto",
                        std::string("TLS handshake error: ") + err_buf);
        }
      }
    }

    // Level 0 (Initial) -> Initial packet (type 1)
    if (pending_handshake_data_.count(0) &&
        !pending_handshake_data_[0].empty()) {
      const auto &data = pending_handshake_data_[0];
      size_t offset = 0;
      while (offset < data.size()) {
        size_t chunk_size =
            std::min(data.size() - offset, static_cast<size_t>(900));
        CryptoFrame cf;
        cf.offset = offset;
        cf.data = std::vector<uint8_t>(data.begin() + offset,
                                       data.begin() + offset + chunk_size);
        std::vector<QuicFrame> frames;
        if (offset == 0) {
          auto ack = GenerateAckLocked(1);
          if (!ack.acknowledged_packets.empty()) {
            frames.push_back(std::move(ack));
          }
        }
        frames.push_back(std::move(cf));
        pkts.push_back(CreatePacketLocked(std::move(frames), 1));
        offset += chunk_size;
      }
    }
    // Level 2 (Handshake) -> Handshake packet (type 2)
    if (pending_handshake_data_.count(2) &&
        !pending_handshake_data_[2].empty()) {
      const auto &data = pending_handshake_data_[2];
      size_t offset = 0;
      while (offset < data.size()) {
        size_t chunk_size =
            std::min(data.size() - offset, static_cast<size_t>(900));
        CryptoFrame cf;
        cf.offset = offset;
        cf.data = std::vector<uint8_t>(data.begin() + offset,
                                       data.begin() + offset + chunk_size);
        std::vector<QuicFrame> frames;
        if (offset == 0) {
          auto ack = GenerateAckLocked(2);
          if (!ack.acknowledged_packets.empty()) {
            frames.push_back(std::move(ack));
          }
        }
        frames.push_back(std::move(cf));
        pkts.push_back(CreatePacketLocked(std::move(frames), 2));
        offset += chunk_size;
      }
    }

    if (ret == 1 || (crypto_ctx_ && crypto_ctx_->ssl && SSL_is_init_finished(crypto_ctx_->ssl))) {
      if (!is_server_ && (SSL_get_verify_mode(crypto_ctx_->ssl) & SSL_VERIFY_PEER)) {
        long vres = SSL_get_verify_result(crypto_ctx_->ssl);
        if (vres != X509_V_OK) {
          internal::Log(LogSeverity::Error, "ProcessCrypto",
                        std::string("Certificate verification failed: ") +
                            X509_verify_cert_error_string(vres));
          state_ = ConnectionState::Closed;
          return pkts;
        }
      }
      if (!ProcessPeerTransportParametersLocked()) {
        // Don't complete the handshake: drop this flight (for a client, its
        // Finished) so the peer never sees a completed handshake, and let
        // the caller close with the pending TRANSPORT_PARAMETER_ERROR.
        for (const auto &p : pkts) sent_packets_.erase(p.packet_number);
        pkts.clear();
        return pkts;
      }
      crypto_ctx_->handshake_complete = true;
      if (is_server_ && !handshake_done_sent_) {
        handshake_done_sent_ = true;
        pkts.push_back(CreatePacketLocked({HandshakeDoneFrame{}}, 0));
      }
    }
    return pkts;
  }

  /**
   * @brief Processes a received ACK frame, removing acknowledged packets.
   * @return The number of newly acknowledged packets.
   */
  size_t ProcessAck(const AckFrame &ack) {
    std::lock_guard<std::mutex> lock(mtx_);
    size_t acked = 0;
    auto now = std::chrono::steady_clock::now();
    for (auto pkt_num : ack.acknowledged_packets) {
      uint64_t target_pn = pkt_num;
      auto map_it = retransmitted_packets_.find(target_pn);
      while (map_it != retransmitted_packets_.end()) {
        target_pn = map_it->second;
        map_it = retransmitted_packets_.find(target_pn);
      }

      auto it = sent_packets_.find(target_pn);
      if (it != sent_packets_.end()) {
        if (crypto_ctx_ && crypto_ctx_->awaiting_key_update_ack &&
            it->second.packet_type == 0 &&
            target_pn >= crypto_ctx_->key_update_min_sent_pn) {
          crypto_ctx_->awaiting_key_update_ack = false;
        }
        // Update RTT estimate (RFC 9002 §5)
        double sample_ms = std::chrono::duration<double, std::milli>(
                               now - it->second.send_time)
                               .count();
        if (sample_ms > 0.0) {
          double rtt_diff = std::abs(sample_ms - smoothed_rtt_ms_);
          smoothed_rtt_ms_ = 0.875 * smoothed_rtt_ms_ + 0.125 * sample_ms;
          rtt_var_ms_ = 0.75 * rtt_var_ms_ + 0.25 * rtt_diff;
        }

        if (congestion_controller_) {
          congestion_controller_->OnPacketAcked(
              target_pn, it->second.packet_size, it->second.send_time, now);
        }
        sent_packets_.erase(it);
        acked++;

        // Clean up retransmitted_packets_ entries chain for acknowledged packet
        uint64_t curr = pkt_num;
        while (true) {
          auto rit = retransmitted_packets_.find(curr);
          if (rit == retransmitted_packets_.end()) break;
          uint64_t next_pn = rit->second;
          retransmitted_packets_.erase(rit);
          curr = next_pn;
        }
        retransmitted_packets_.erase(target_pn);
      }
    }
    return acked;
  }

  /**
   * @brief Records that a packet was received (for ACK generation).
   */
  void RecordReceivedPacket(uint64_t packet_number, uint8_t packet_type,
                            bool is_ack_eliciting = true) {
    std::lock_guard<std::mutex> lock(mtx_);
    if (packet_type > 3) return;

    bool is_retransmit_or_duplicate =
        (packet_number <= largest_received_packet_[packet_type] &&
         !received_packets_history_[packet_type].empty());

    received_packets_[packet_type].insert(packet_number);
    received_packets_history_[packet_type].insert(packet_number);

    constexpr size_t kMaxReceivedPacketsHistory = 1024;
    while (received_packets_history_[packet_type].size() > kMaxReceivedPacketsHistory) {
      received_packets_history_[packet_type].erase(
          received_packets_history_[packet_type].begin());
    }

    if (is_retransmit_or_duplicate) {
      // Re-populate received_packets_ with bounded history so the duplicate/retransmitted
      // packet can be re-ACKed properly with valid ranges (RFC 9000 §13.2.1)
      for (auto pn : received_packets_history_[packet_type]) {
        if (pn <= largest_received_packet_[packet_type]) {
          received_packets_[packet_type].insert(pn);
        }
      }
    }

    if (packet_number >= largest_received_packet_[packet_type]) {
      largest_received_packet_[packet_type] = packet_number;
      largest_received_packet_time_[packet_type] =
          std::chrono::steady_clock::now();
    }
    if (is_ack_eliciting) {
      pending_ack_eliciting_count_[packet_type]++;
    }
  }

  /**
   * @brief Gets the number of pending unacknowledged packets of a given type.
   * @param packet_type Packet number space.
   * @return Size of the pending ACK list.
   */
  size_t GetPendingAckCount(uint8_t packet_type) const {
    std::lock_guard<std::mutex> lock(mtx_);
    if (packet_type > 3) return 0;
    return pending_ack_eliciting_count_[packet_type];
  }

  /**
   * @brief Generates an ACK frame for received packets (locked context).
   */
  AckFrame GenerateAckLocked(uint8_t packet_type) {
    AckFrame ack;
    if (packet_type > 3) return ack;

    // RFC 9000: A receiver MUST NOT send an ACK frame in response to a packet
    // that is not ack-eliciting.
    if (pending_ack_eliciting_count_[packet_type] == 0) {
      return ack;
    }

    ack.largest_acknowledged = largest_received_packet_[packet_type];

    // Calculate ack_delay_us
    auto now = std::chrono::steady_clock::now();
    auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(
        now - largest_received_packet_time_[packet_type]);
    ack.ack_delay_us = elapsed.count();

    ack.acknowledged_packets.assign(received_packets_[packet_type].begin(),
                                    received_packets_[packet_type].end());
    received_packets_[packet_type].clear();
    pending_ack_eliciting_count_[packet_type] = 0;
    return ack;
  }

  /**
   * @brief Generates an ACK frame for received packets.
   * @return An AckFrame acknowledging all unacknowledged received packets.
   */
  AckFrame GenerateAck(uint8_t packet_type) {
    std::lock_guard<std::mutex> lock(mtx_);
    return GenerateAckLocked(packet_type);
  }

  /**
   * @brief Returns packets that are overdue for retransmission.
   * @param timeout Time since send after which a packet is considered lost.
   */
  std::vector<QuicPacket> GetRetransmissions(
      std::chrono::milliseconds timeout = std::chrono::milliseconds(0)) {
    std::lock_guard<std::mutex> lock(mtx_);
    // RFC 9002 §6.2.1: RTO = SRTT + max(4*RTTVAR, 1ms), floor at 200ms
    // The 200ms floor prevents sub-millisecond RTO on loopback which causes
    // exponential retransmission storms.
    double computed_rto_ms =
        smoothed_rtt_ms_ + std::max(4.0 * rtt_var_ms_, 1.0);
    computed_rto_ms = std::max(computed_rto_ms, 200.0);
    auto effective_timeout =
        (timeout.count() > 0)
            ? timeout
            : std::chrono::milliseconds(static_cast<int64_t>(computed_rto_ms));
    auto now = std::chrono::steady_clock::now();
    std::vector<QuicPacket> retransmits;

    std::vector<uint64_t> lost_packets;
    std::vector<LostPacketInfo> lost_infos;
    for (auto &[pkt_num, info] : sent_packets_) {
      if (now - info.send_time > effective_timeout) {
        lost_packets.push_back(pkt_num);
        lost_infos.push_back({pkt_num, info.packet_size, info.send_time});
      }
    }

    if (congestion_controller_ && !lost_infos.empty()) {
      congestion_controller_->OnPacketsLost(lost_infos, now);
    }

    for (auto pkt_num : lost_packets) {
      auto it = sent_packets_.find(pkt_num);
      if (it != sent_packets_.end()) {
        QuicPacket pkt;
        pkt.connection_id = remote_connection_id_;
        pkt.source_connection_id = local_connection_id_;
        pkt.packet_number = next_packet_number_++;
        pkt.frames = it->second.frames;
        pkt.packet_type = it->second.packet_type;
        pkt.key_phase =
            (pkt.packet_type == 0 && crypto_ctx_ && !crypto_ctx_->write_key.empty())
                ? crypto_ctx_->key_phase
                : false;

        // Track the new packet
        SentPacketInfo new_info;
        new_info.packet_number = pkt.packet_number;
        new_info.send_time = now;
        new_info.frames = pkt.frames;
        new_info.packet_size = it->second.packet_size;
        new_info.packet_type = pkt.packet_type;

        retransmitted_packets_[pkt_num] = pkt.packet_number;

        // Remove old, add new
        sent_packets_.erase(it);
        sent_packets_[pkt.packet_number] = std::move(new_info);

        retransmits.push_back(std::move(pkt));
        retransmit_count_++;
      }
    }

    return retransmits;
  }

  /**
   * @brief Creates a CONNECTION_CLOSE packet.
   */
  QuicPacket CreateClosePacket(uint64_t error_code = 0,
                               const std::string &reason = "",
                               bool is_app = false,
                               uint64_t frame_type = 0) {
    std::lock_guard<std::mutex> lock(mtx_);
    // Send at the highest encryption level we have keys for (RFC 9000
    // §10.2.3), so a close during the handshake still reaches the peer.
    // 1-RTT only once the handshake is complete: before that the peer may
    // not have 1-RTT keys yet, but it always has the Handshake keys.
    uint8_t packet_type = 0;
    if (crypto_ctx_ && (crypto_ctx_->write_key.empty() ||
                        (!crypto_ctx_->handshake_complete &&
                         !crypto_ctx_->handshake_write_key.empty()))) {
      packet_type = crypto_ctx_->handshake_write_key.empty() ? 1 : 2;
    }

    ConnectionCloseFrame close_frame;
    close_frame.error_code = error_code;
    close_frame.reason = reason;
    close_frame.is_app = is_app;
    close_frame.frame_type = frame_type;
    if (packet_type != 0 && is_app) {
      // An application close must not be sent in Initial or Handshake
      // packets; send APPLICATION_ERROR (0x0c) without the reason instead.
      close_frame.is_app = false;
      close_frame.error_code = 0x0c;
      close_frame.reason.clear();
      close_frame.frame_type = 0;
    }

    std::vector<QuicFrame> frames;
    frames.push_back(std::move(close_frame));
    return CreatePacketLocked(std::move(frames), packet_type);
  }

  QuicPacket CreateAppClosePacket(uint64_t error_code,
                                  const std::string &reason = "") {
    return CreateClosePacket(error_code, reason, true);
  }

  /**
   * @brief Initiates an RFC 9001 §6 1-RTT key update.
   * @return True if keys were rotated, false if handshake is incomplete or a
   * previous key update has not yet been acknowledged.
   */
  bool InitiateKeyUpdate() {
    std::lock_guard<std::mutex> lock(mtx_);
    if (!crypto_ctx_ || !crypto_ctx_->handshake_complete ||
        state_ == ConnectionState::Closed ||
        crypto_ctx_->awaiting_key_update_ack ||
        crypto_ctx_->awaiting_peer_key_phase_sync ||
        crypto_ctx_->read_secret.empty() ||
        crypto_ctx_->write_secret.empty() ||
        crypto_ctx_->read_key.empty() ||
        crypto_ctx_->write_key.empty()) {
      return false;
    }

    std::vector<uint8_t> next_write_secret, next_write_key, next_write_iv;
    std::vector<uint8_t> next_read_secret, next_read_key, next_read_iv;
    if (!internal::DeriveNextApplicationKeys(
            crypto_ctx_->write_secret, crypto_ctx_->write_key_len,
            next_write_secret, next_write_key, next_write_iv) ||
        !internal::DeriveNextApplicationKeys(
            crypto_ctx_->read_secret, crypto_ctx_->read_key_len,
            next_read_secret, next_read_key, next_read_iv)) {
      return false;
    }

    crypto_ctx_->prev_read_key = std::move(crypto_ctx_->read_key);
    crypto_ctx_->prev_read_iv = std::move(crypto_ctx_->read_iv);
    crypto_ctx_->has_prev_read_keys = true;

    crypto_ctx_->write_secret = std::move(next_write_secret);
    crypto_ctx_->write_key = std::move(next_write_key);
    crypto_ctx_->write_iv = std::move(next_write_iv);
    crypto_ctx_->read_secret = std::move(next_read_secret);
    crypto_ctx_->read_key = std::move(next_read_key);
    crypto_ctx_->read_iv = std::move(next_read_iv);

    crypto_ctx_->key_phase = !crypto_ctx_->key_phase;
    crypto_ctx_->lowest_pn_current_phase = UINT64_MAX;
    crypto_ctx_->key_update_min_sent_pn = next_packet_number_;
    crypto_ctx_->awaiting_key_update_ack = true;
    crypto_ctx_->awaiting_peer_key_phase_sync = true;
    crypto_ctx_->key_update_count++;
    return true;
  }

  /**
   * @brief Returns the current 1-RTT Key Phase bit.
   */
  bool GetKeyPhase() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return crypto_ctx_ ? crypto_ctx_->key_phase : false;
  }

  /**
   * @brief Returns the number of completed 1-RTT key updates.
   */
  uint64_t GetKeyUpdateCount() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return crypto_ctx_ ? crypto_ctx_->key_update_count : 0;
  }

  /**
   * @brief Returns true if a key update is waiting for an ACK before another
   * key update can be initiated.
   */
  bool IsKeyUpdatePendingAck() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return crypto_ctx_ ? crypto_ctx_->awaiting_key_update_ack : false;
  }

  /**
   * @brief Creates a PING packet for keep-alive.
   */
  QuicPacket CreatePingPacket() {
    std::vector<QuicFrame> frames;
    frames.push_back(PingFrame{});
    return CreatePacket(std::move(frames));
  }

  /**
   * @brief Updates the last activity timestamp.
   */
  void Touch() {
    std::lock_guard<std::mutex> lock(mtx_);
    last_activity_ = std::chrono::steady_clock::now();
  }

  /**
   * @brief Checks if the connection has been idle longer than the timeout.
   */
  bool IsIdle(std::chrono::milliseconds timeout) const {
    std::lock_guard<std::mutex> lock(mtx_);
    return std::chrono::steady_clock::now() - last_activity_ > timeout;
  }

  /**
   * @brief Gets congestion window limit.
   * @return Congestion window size in bytes.
   */
  size_t GetCongestionWindow() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return congestion_controller_
               ? congestion_controller_->GetCongestionWindow()
               : 0;
  }

  /**
   * @brief Gets total bytes in flight.
   * @return Bytes in flight.
   */
  size_t GetBytesInFlight() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return congestion_controller_ ? congestion_controller_->GetBytesInFlight()
                                  : 0;
  }

  /**
   * @brief Returns statistics for this connection.
   */
  QuicStats GetStats() const {
    std::lock_guard<std::mutex> lock(mtx_);
    QuicStats stats;
    stats.bytes_sent = bytes_sent_;
    stats.bytes_received = bytes_received_;
    stats.packets_sent = packets_sent_;
    stats.packets_received = packets_received_;
    stats.streams_opened = total_streams_opened_;
    if (state_ == ConnectionState::Closed) {
      stats.streams_closed = total_streams_opened_;
    } else {
      uint64_t closed = total_streams_closed_;
      for (const auto &[id, stream] : streams_) {
        if (stream->GetState() == StreamState::Closed) {
          closed++;
        }
      }
      stats.streams_closed = closed;
    }
    stats.retransmissions = retransmit_count_;
    return stats;
  }

  /**
   * @brief Increments total sent bytes and packets count.
   * @param bytes Bytes count to add.
   */
  void AddBytesSent(uint64_t bytes) {
    if (bytes == 0) return;  // packet was dropped, nothing was sent
    std::lock_guard<std::mutex> lock(mtx_);
    bytes_sent_ += bytes;
    packets_sent_++;
  }

  /**
   * @brief Increments total received bytes and packets count.
   * @param bytes Bytes count to add.
   */
  void AddBytesReceived(uint64_t bytes) {
    std::lock_guard<std::mutex> lock(mtx_);
    bytes_received_ += bytes;
    packets_received_++;
  }

  /**
   * @brief Gets all stream IDs.
   */
  std::vector<uint64_t> GetStreamIds() const {
    std::lock_guard<std::mutex> lock(mtx_);
    std::vector<uint64_t> ids;
    ids.reserve(streams_.size());
    for (const auto &[id, _] : streams_) {
      ids.push_back(id);
    }
    return ids;
  }

  /**
   * @brief Sets the per-stream receive window size for new streams.
   */
  void SetRecvWindowSize(uint64_t size) {
    std::lock_guard<std::mutex> lock(mtx_);
    recv_window_size_ = size;
  }

  /**
   * @brief Returns the number of unacknowledged sent packets.
   */
  size_t PendingAcks() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return sent_packets_.size();
  }

  /**
   * @brief Returns next packet number without incrementing.
   */
  uint64_t PeekNextPacketNumber() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return next_packet_number_;
  }

  /**
   * @brief Sets the congestion control algorithm.
   */
  void SetCongestionControlAlgorithm(CongestionControlAlgorithm algorithm) {
    std::lock_guard<std::mutex> lock(mtx_);
    congestion_controller_ = CreateCongestionController(algorithm);
  }

  /**
   * @brief Applies configuration settings from a QuicProfile.
   * @param profile The QuicProfile to apply.
   */
  void ApplyProfile(const QuicProfile &profile) {
    std::lock_guard<std::mutex> lock(mtx_);
    profile_ = profile;
    congestion_controller_ = CreateCongestionController(
        profile.cc_algorithm, profile.max_datagram_size, profile.max_cwnd);
    max_send_data_ = profile.initial_max_data;
  }

  /**
   * @brief Gets current profile configuration.
   * @return QuicProfile.
   */
  const QuicProfile &GetProfile() const { return profile_; }

  /**
   * @brief Returns the active congestion controller, or nullptr if none.
   */
  CongestionController *GetCongestionController() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return congestion_controller_.get();
  }

  /**
   * @brief Queue a list of frames to be sent as a packet once allowed by the
   * congestion controller.
   */
  void QueuePendingPacket(std::vector<QuicFrame> frames) {
    std::lock_guard<std::mutex> lock(mtx_);
    pending_packets_.push_back(std::move(frames));
  }

  /**
   * @brief Returns true if there are packets waiting to be sent in the queue.
   */
  bool HasPendingPackets() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return !pending_packets_.empty();
  }

  /**
   * @brief Pops the next pending packet's frames from the queue.
   */
  std::vector<QuicFrame> PopPendingPacket() {
    std::lock_guard<std::mutex> lock(mtx_);
    if (pending_packets_.empty()) return {};
    auto frames = std::move(pending_packets_.front());
    pending_packets_.pop_front();
    return frames;
  }

  /**
   * @brief Pops next packet if CC allows sending.
   * @param next_packet_size Size of packet.
   * @param out_frames Reference to vector where frames will be popped to.
   * @return True if popped successfully.
   */
  bool PopPendingPacketIfSendable(size_t next_packet_size,
                                  std::vector<QuicFrame> &out_frames) {
    std::lock_guard<std::mutex> lock(mtx_);
    if (pending_packets_.empty()) {
      return false;
    }
    // Queued frames go out in 1-RTT packets; keep them queued until the
    // handshake has produced 1-RTT write keys.
    if (crypto_ctx_ && crypto_ctx_->write_key.empty()) {
      return false;
    }
    if (congestion_controller_ &&
        !congestion_controller_->CanSend(next_packet_size)) {
      return false;
    }
    out_frames = std::move(pending_packets_.front());
    pending_packets_.pop_front();
    return true;
  }

  /**
   * @brief Checks if a packet of the specified size can be sent under
   * congestion control.
   */
  bool CanSend(size_t next_packet_size) const {
    std::lock_guard<std::mutex> lock(mtx_);
    if (!congestion_controller_) return true;
    return congestion_controller_->CanSend(next_packet_size);
  }

  /**
   * @brief Gets maximum data offset allowed to be sent.
   * @return Max send data offset.
   */
  uint64_t GetMaxSendData() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return max_send_data_;
  }

  /**
   * @brief Sets maximum data offset allowed to be sent.
   * @param val Max send data limit.
   */
  void SetMaxSendData(uint64_t val) {
    std::lock_guard<std::mutex> lock(mtx_);
    max_send_data_ = std::max(max_send_data_, val);
  }

  /**
   * @brief Updates total bytes read/flushed across all streams.
   * @param bytes Bytes count.
   */
  void AddBytesRead(size_t bytes) {
    std::lock_guard<std::mutex> lock(mtx_);
    total_stream_bytes_read_ += bytes;
  }

  bool CheckAndAddStreamBytesReceived(uint64_t bytes) {
    std::lock_guard<std::mutex> lock(mtx_);
    if (UINT64_MAX - total_stream_bytes_received_ < bytes ||
        total_stream_bytes_received_ + bytes > profile_.initial_max_data + total_stream_bytes_read_) {
      return false;
    }
    total_stream_bytes_received_ += bytes;
    return true;
  }

  uint64_t GetTotalStreamBytesReceived() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return total_stream_bytes_received_;
  }

  /**
   * @brief Gets maximum receive limit.
   * @return Max recv data offset limit.
   */
  uint64_t GetMaxRecvData() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return profile_.initial_max_data + total_stream_bytes_read_;
  }

  /**
   * @brief Configures auto flow control.
   * @param enable Auto flow control enabled state.
   */
  void SetAutoFlowControl(bool enable) {
    std::lock_guard<std::mutex> lock(mtx_);
    auto_flow_control_ = enable;
  }

  /**
   * @brief Checks if auto flow control is enabled.
   * @return True if enabled.
   */
  bool IsAutoFlowControlEnabled() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return auto_flow_control_;
  }

  /**
   * @brief Gets total stream bytes sent.
   * @return Sent bytes.
   */
  uint64_t GetTotalStreamBytesSent() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return total_stream_bytes_sent_;
  }

  /**
   * @brief Increments total stream bytes sent.
   * @param bytes Bytes sent.
   */
  void AddTotalStreamBytesSent(uint64_t bytes) {
    std::lock_guard<std::mutex> lock(mtx_);
    total_stream_bytes_sent_ += bytes;
  }

  /**
   * @brief Erases closed/finished streams to free memory.
   */
  void CleanupClosedStreams() {
    std::lock_guard<std::mutex> lock(mtx_);
    for (auto it = streams_.begin(); it != streams_.end();) {
      if (it->second->GetState() == StreamState::Closed) {
        total_streams_closed_++;
        it = streams_.erase(it);
      } else {
        ++it;
      }
    }
  }

  /**
   * @brief Pulls stream frames and queues them as packets.
   */
  void GenerateStreamPackets() {
    CleanupClosedStreams();
    std::lock_guard<std::mutex> lock(mtx_);
    for (auto &[stream_id, stream] : streams_) {
      while (true) {
        uint64_t conn_allowed = 0;
        if (max_send_data_ > total_stream_bytes_sent_) {
          conn_allowed = max_send_data_ - total_stream_bytes_sent_;
        }
        if (conn_allowed == 0) {
          static std::atomic<int> conn_blocked_count{0};
          if (conn_blocked_count++ % 5000 == 0) {
            internal::Log(LogSeverity::Info, "FlowControl",
                          std::string(is_server_ ? "Server" : "Client") +
                              ": Blocked on connection limit: max_send_data_=" +
                              std::to_string(max_send_data_) +
                              ", total_stream_bytes_sent_=" +
                              std::to_string(total_stream_bytes_sent_));
          }
          break;
        }

        auto frames = stream->PullWriteFrames(conn_allowed);
        if (frames.empty()) {
          static std::atomic<int> stream_blocked_count{0};
          if (stream_blocked_count++ % 5000 == 0 &&
              stream->GetState() == StreamState::Open &&
              !stream->IsSendBufferEmpty()) {
            internal::Log(
                LogSeverity::Info, "FlowControl",
                std::string(is_server_ ? "Server" : "Client") +
                    ": Blocked on stream/conn limit: max_send_offset_=" +
                    std::to_string(stream->GetMaxSendOffset()) +
                    ", send_offset_=" +
                    std::to_string(stream->GetSendOffset()));
          }
          break;
        }

        for (auto &sf : frames) {
          total_stream_bytes_sent_ += sf.data.size();
          std::vector<QuicFrame> quic_frames;
          quic_frames.push_back(std::move(sf));
          pending_packets_.push_back(std::move(quic_frames));
        }
      }
    }
  }

 private:
  uint64_t max_send_data_ = 1048576;  // 1MB initial limit
  uint64_t total_stream_bytes_sent_ = 0;
  uint64_t total_stream_bytes_read_ = 0;
  bool auto_flow_control_ = true;
  bool handshake_done_sent_ = false;
  struct SentPacketInfo {
    uint64_t packet_number = 0;
    std::chrono::steady_clock::time_point send_time;
    std::vector<QuicFrame> frames;
    size_t packet_size = 0;
    uint8_t packet_type = 0;
  };

  ConnectionId local_connection_id_;
  ConnectionId remote_connection_id_;
  ConnectionId original_destination_connection_id_;
  cppudpnet::PeerAddress peer_;
  bool path_validated_ = true;
  cppudpnet::PeerAddress candidate_peer_;
  uint8_t pending_challenge_[8] = {0};
  bool challenge_pending_ = false;
  bool is_server_;

  std::shared_ptr<QuicCryptoContext> crypto_ctx_;

  mutable std::mutex mtx_;

  ConnectionState state_ = ConnectionState::Idle;

  // Streams
  std::unordered_map<uint64_t, std::shared_ptr<QuicStream>> streams_;
  uint64_t next_stream_bidi_sequence_ = 0;
  uint64_t next_stream_uni_sequence_ = 0;
  uint64_t recv_window_size_ = 65536;

  // Packet numbers
  uint64_t next_packet_number_ = 0;

  // Sent packet tracking for retransmission
  std::unordered_map<uint64_t, SentPacketInfo> sent_packets_;
  std::unordered_map<uint64_t, uint64_t> retransmitted_packets_;

  // RTT estimation (RFC 9002 §5)
  double smoothed_rtt_ms_ = 100.0;  // initial conservative estimate
  double rtt_var_ms_ = 50.0;

  // Received packet tracking for ACK generation per packet number space
  std::set<uint64_t> received_packets_[4];
  std::set<uint64_t> received_packets_history_[4];
  uint64_t largest_received_packet_[4] = {0, 0, 0, 0};
  std::chrono::steady_clock::time_point largest_received_packet_time_[4] = {
      std::chrono::steady_clock::now(), std::chrono::steady_clock::now(),
      std::chrono::steady_clock::now(), std::chrono::steady_clock::now()};
  uint64_t pending_ack_eliciting_count_[4] = {0, 0, 0, 0};

  // Short-header (1-RTT) packets that arrived before handshake_complete.
  // Replayed immediately after 1-RTT keys are available.
  static constexpr size_t kMaxPending1RttPackets = 64;
  static constexpr size_t kMaxPending1RttBytes = 128 * 1024;
  size_t pending_1rtt_bytes_ = 0;
  std::vector<std::vector<uint8_t>> pending_1rtt_packets_;
  uint64_t total_stream_bytes_received_ = 0;

  // Stats
  uint64_t bytes_sent_ = 0;
  uint64_t bytes_received_ = 0;
  uint64_t packets_sent_ = 0;
  uint64_t packets_received_ = 0;
  uint64_t total_streams_opened_ = 0;
  uint64_t total_streams_closed_ = 0;
  uint64_t retransmit_count_ = 0;

  // Timing
  std::chrono::steady_clock::time_point last_activity_ =
      std::chrono::steady_clock::now();

  QuicProfile profile_;
  std::unique_ptr<CongestionController> congestion_controller_;
  std::deque<std::vector<QuicFrame>> pending_packets_;
  std::map<int, std::vector<uint8_t>> pending_handshake_data_;

  // CRYPTO stream reassembly per encryption level (RFC 9000 §7.4)
  // Maps level -> next byte offset we expect to deliver to TLS
  std::map<int, uint64_t> crypto_rx_next_offset_;
  // Out-of-order fragments: level -> map<offset, data>
  std::map<int, std::map<uint64_t, std::vector<uint8_t>>> crypto_rx_ooo_;

 public:
  /**
   * @brief Parses, validates and applies the peer's transport parameters.
   * @return False on a TRANSPORT_PARAMETER_ERROR; the reason is then stored
   * as the pending close error (see TakePendingCloseError()).
   */
  bool ProcessPeerTransportParametersLocked() {
    if (!crypto_ctx_ || !crypto_ctx_->ssl) return true;
    const uint8_t *data = nullptr;
    size_t len = 0;
    SSL_get_peer_quic_transport_params(crypto_ctx_->ssl, &data, &len);

    auto fail = [this](const std::string &why) {
      internal::Log(LogSeverity::Error, "QuicConnection",
                    "Invalid peer transport parameters: " + why);
      pending_close_code_ = kTransportParameterError;
      pending_close_reason_ = why;
      return false;
    };
    if (!data || len == 0) {
      return fail("missing quic_transport_parameters");
    }

    QuicTransportParameters tp;
    if (!ParseTransportParameters(data, len, tp)) {
      return fail("malformed or duplicate transport parameter");
    }
    std::string why;
    if (!ValidateTransportParameters(tp, !is_server_, peer_initial_scid_,
                                     client_original_dcid_, why)) {
      return fail(why);
    }

    peer_transport_params_ = tp;
    peer_transport_params_received_ = true;

    if (tp.has_stateless_reset_token && !is_server_) {
      // The token belongs to the server's handshake connection ID (seq 0).
      auto it = peer_cids_.find(0);
      if (it != peer_cids_.end()) {
        std::memcpy(it->second.token, tp.stateless_reset_token, 16);
        it->second.has_token = true;
      }
    }

    if (tp.has_initial_max_data) {
      max_send_data_ = tp.initial_max_data;
    }
    if (tp.has_initial_max_streams_bidi) {
      peer_max_streams_bidi_ = tp.initial_max_streams_bidi;
    }
    if (tp.has_initial_max_streams_uni) {
      peer_max_streams_uni_ = tp.initial_max_streams_uni;
    }
    if (tp.has_initial_max_stream_data_bidi_local) {
      peer_initial_max_stream_data_bidi_local_ =
          tp.initial_max_stream_data_bidi_local;
    }
    if (tp.has_initial_max_stream_data_bidi_remote) {
      peer_initial_max_stream_data_bidi_remote_ =
          tp.initial_max_stream_data_bidi_remote;
    }
    if (tp.has_initial_max_stream_data_uni) {
      peer_initial_max_stream_data_uni_ = tp.initial_max_stream_data_uni;
    }

    for (auto &[id, stream] : streams_) {
      bool is_client_init = IsClientInitiated(id);
      bool locally_initiated = is_server_ ? !is_client_init : is_client_init;
      bool bidi = IsBidirectional(id);
      if (bidi) {
        if (locally_initiated && tp.has_initial_max_stream_data_bidi_local) {
          stream->SetMaxSendOffset(tp.initial_max_stream_data_bidi_local);
        } else if (!locally_initiated && tp.has_initial_max_stream_data_bidi_remote) {
          stream->SetMaxSendOffset(tp.initial_max_stream_data_bidi_remote);
        }
      } else {
        if (locally_initiated && tp.has_initial_max_stream_data_uni) {
          stream->SetMaxSendOffset(tp.initial_max_stream_data_uni);
        }
      }
    }
    return true;
  }

  /**
   * @brief Returns (and clears) a transport error detected while processing
   * the handshake, such as an invalid transport parameter. The caller must
   * close the connection with it.
   */
  bool TakePendingCloseError(uint64_t &error_code, std::string &reason) {
    std::lock_guard<std::mutex> lock(mtx_);
    if (pending_close_code_ == 0) return false;
    error_code = pending_close_code_;
    reason = std::move(pending_close_reason_);
    pending_close_code_ = 0;
    pending_close_reason_.clear();
    return true;
  }

  bool ProcessPeerTransportParameters() {
    std::lock_guard<std::mutex> lock(mtx_);
    return ProcessPeerTransportParametersLocked();
  }

  const QuicTransportParameters &GetPeerTransportParameters() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return peer_transport_params_;
  }

  bool HasPeerTransportParameters() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return peer_transport_params_received_;
  }

  uint64_t GetPeerMaxStreamsBidi() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return peer_max_streams_bidi_;
  }

  uint64_t GetPeerMaxStreamsUni() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return peer_max_streams_uni_;
  }

  /**
   * @brief Applies a MAX_STREAMS frame from the peer (RFC 9000 §19.11).
   * Limits only ever increase.
   * @return False if the value exceeds 2^60 (FRAME_ENCODING_ERROR).
   */
  bool OnMaxStreams(const MaxStreamsFrame &frame) {
    if (frame.max_streams > (UINT64_C(1) << 60)) return false;
    std::lock_guard<std::mutex> lock(mtx_);
    uint64_t &limit =
        frame.unidirectional ? peer_max_streams_uni_ : peer_max_streams_bidi_;
    limit = std::max(limit, frame.max_streams);
    return true;
  }

  /**
   * @brief Derives this endpoint's stateless reset token for its local
   * connection ID from a private secret, and advertises it in the transport
   * parameters (servers only, RFC 9000 §10.3 / §18.2). Call before the
   * handshake starts.
   */
  void SetLocalStatelessResetSecret(const std::vector<uint8_t> &secret) {
    {
      std::lock_guard<std::mutex> lock(mtx_);
      cid_reset_secret_ = secret;
      internal::DeriveStatelessResetToken(local_connection_id_, secret,
                                          local_stateless_reset_token_);
      has_local_stateless_reset_token_ = true;
    }
    if (crypto_ctx_ && crypto_ctx_->ssl) {
      internal::SetQuicTransportParams(crypto_ctx_->ssl);
    }
  }

  /**
   * @brief Copies the local stateless reset token, if one has been set.
   */
  bool GetLocalStatelessResetToken(uint8_t out[16]) const {
    std::lock_guard<std::mutex> lock(mtx_);
    if (!has_local_stateless_reset_token_) return false;
    std::memcpy(out, local_stateless_reset_token_, 16);
    return true;
  }

  /**
   * @brief Sets the stateless reset token the peer will use. Normally learned
   * from the peer's stateless_reset_token transport parameter.
   */
  void SetPeerStatelessResetToken(const uint8_t token[16]) {
    std::lock_guard<std::mutex> lock(mtx_);
    auto it = peer_cids_.find(0);
    if (it == peer_cids_.end()) return;
    std::memcpy(it->second.token, token, 16);
    it->second.has_token = true;
  }

  /**
   * @brief Returns true if the datagram ends with the peer's stateless reset
   * token. Always false if the peer never provided a token.
   */
  bool IsStatelessReset(const std::vector<uint8_t> &data) const {
    std::lock_guard<std::mutex> lock(mtx_);
    if (data.size() < 21) return false;
    const uint8_t *tail = data.data() + data.size() - 16;
    // RFC 9000 §10.3.1: only tokens of connection IDs we have used and not
    // retired. A retired ID's token must not match: a reordered packet sent
    // before a rotation can legitimately draw a reset for it.
    for (const auto &[seq, pc] : peer_cids_) {
      if (pc.used && pc.has_token &&
          CRYPTO_memcmp(tail, pc.token, 16) == 0) {
        return true;
      }
    }
    return false;
  }

  // ---- Connection ID management (RFC 9000 §5.1) --------------------------

  /// Most connection IDs we keep issued to the peer at once.
  static constexpr size_t kMaxIssuedConnectionIds = 8;

  /**
   * @brief Returns true if `id` is one of our active (unretired) connection
   * IDs, so packets carrying it belong to this connection.
   */
  bool IsLocalConnectionId(const ConnectionId &id) const {
    std::lock_guard<std::mutex> lock(mtx_);
    for (const auto &[seq, lc] : local_cids_) {
      if (lc.id == id) return true;
    }
    return false;
  }

  /**
   * @brief Issues NEW_CONNECTION_ID frames until the peer holds as many of
   * our connection IDs as its active_connection_id_limit allows (capped at
   * kMaxIssuedConnectionIds). Frames are queued and go out with the next
   * 1-RTT packets.
   * @return The number of connection IDs issued.
   */
  size_t IssueConnectionIds() {
    std::lock_guard<std::mutex> lock(mtx_);
    uint64_t peer_limit = peer_transport_params_received_
                              ? peer_transport_params_.active_connection_id_limit
                              : 2;
    size_t target = static_cast<size_t>(
        std::min<uint64_t>(peer_limit, kMaxIssuedConnectionIds));
    size_t issued = 0;
    // RFC 9000 §5.1.1: no NEW_CONNECTION_ID with zero-length IDs.
    if (local_connection_id_.length == 0) return 0;
    auto in_use = [this](const ConnectionId &id) {
      if (id == local_connection_id_) return true;
      for (const auto &[seq, lc] : local_cids_) {
        if (lc.id == id) return true;
      }
      return false;
    };
    while (local_cids_.size() < target) {
      LocalCid lc;
      bool unique = false;
      // Short IDs (down to 1 byte) can collide; give up after a few tries.
      for (int attempt = 0; attempt < 16 && !unique; ++attempt) {
        lc.id = internal::GenerateConnectionId(local_connection_id_.length);
        unique = !in_use(lc.id);
      }
      if (!unique) break;
      uint64_t seq = next_local_cid_seq_++;
      if (!cid_reset_secret_.empty()) {
        internal::DeriveStatelessResetToken(lc.id, cid_reset_secret_, lc.token);
      } else {
        internal::SecureRandomBytes(lc.token, 16);
      }
      local_cids_[seq] = lc;

      NewConnectionIdFrame f;
      f.sequence_number = seq;
      f.retire_prior_to = 0;
      f.connection_id = lc.id;
      f.stateless_reset_token.assign(lc.token, lc.token + 16);
      pending_packets_.push_back({std::move(f)});
      ++issued;
    }
    return issued;
  }

  /**
   * @brief Handles a NEW_CONNECTION_ID frame (RFC 9000 §19.15).
   * Stores the connection ID, retires those below retire_prior_to (queuing
   * RETIRE_CONNECTION_ID frames) and switches away from a retired ID.
   * @return False on a protocol error (error_code/reason set).
   */
  bool OnNewConnectionId(const NewConnectionIdFrame &f, uint64_t &error_code,
                         std::string &reason) {
    std::lock_guard<std::mutex> lock(mtx_);
    if (f.retire_prior_to > f.sequence_number) {
      error_code = kFrameEncodingError;
      reason = "NEW_CONNECTION_ID retire_prior_to exceeds sequence number";
      return false;
    }
    if (f.stateless_reset_token.size() != 16) {
      error_code = kFrameEncodingError;
      reason = "NEW_CONNECTION_ID without a 16-byte reset token";
      return false;
    }

    auto existing = peer_cids_.find(f.sequence_number);
    if (existing != peer_cids_.end()) {
      // A retransmission must repeat exactly the same values.
      if (existing->second.id != f.connection_id ||
          (existing->second.has_token &&
           std::memcmp(existing->second.token,
                       f.stateless_reset_token.data(), 16) != 0)) {
        error_code = kProtocolViolation;
        reason = "NEW_CONNECTION_ID reuses a sequence number";
        return false;
      }
    } else if (retired_peer_seqs_.count(f.sequence_number)) {
      // Retransmission of one we already retired (and sent RETIRE for): the
      // frame was fully handled the first time, so ignore all of it,
      // including its retire_prior_to.
      return true;
    } else {
      for (const auto &[seq, pc] : peer_cids_) {
        if (pc.id == f.connection_id) {
          error_code = kProtocolViolation;
          reason = "NEW_CONNECTION_ID reuses a connection ID";
          return false;
        }
      }
      if (f.sequence_number < peer_retire_prior_to_) {
        // Already retired by an earlier retire_prior_to: retire at once.
        QueueRetireConnectionIdLocked(f.sequence_number);
      } else {
        PeerCid pc;
        pc.id = f.connection_id;
        std::memcpy(pc.token, f.stateless_reset_token.data(), 16);
        pc.has_token = true;
        peer_cids_[f.sequence_number] = pc;
      }
    }

    if (f.retire_prior_to > peer_retire_prior_to_) {
      peer_retire_prior_to_ = f.retire_prior_to;
      for (auto it = peer_cids_.begin();
           it != peer_cids_.end() && it->first < peer_retire_prior_to_;) {
        QueueRetireConnectionIdLocked(it->first);
        it = peer_cids_.erase(it);
      }
      // Seqs below retire_prior_to are recognised by the bound itself.
      retired_peer_seqs_.erase(
          retired_peer_seqs_.begin(),
          retired_peer_seqs_.lower_bound(peer_retire_prior_to_));
      if (active_peer_cid_seq_ < peer_retire_prior_to_ && !peer_cids_.empty()) {
        SwitchActivePeerCidLocked(peer_cids_.begin()->first);
      }
    }

    if (peer_cids_.size() > profile_.active_connection_id_limit) {
      error_code = kConnectionIdLimitError;
      reason = "Peer exceeded active_connection_id_limit";
      return false;
    }
    return true;
  }

  /**
   * @brief Handles a RETIRE_CONNECTION_ID frame (RFC 9000 §19.16) and issues
   * a replacement connection ID.
   * @param f The frame.
   * @param packet_dcid The DCID of the packet that carried the frame.
   * @return False on a protocol error (error_code/reason set).
   */
  bool OnRetireConnectionId(const RetireConnectionIdFrame &f,
                            const ConnectionId &packet_dcid,
                            uint64_t &error_code, std::string &reason) {
    {
      std::lock_guard<std::mutex> lock(mtx_);
      if (f.sequence_number >= next_local_cid_seq_) {
        error_code = kProtocolViolation;
        reason = "RETIRE_CONNECTION_ID for a sequence number never issued";
        return false;
      }
      auto it = local_cids_.find(f.sequence_number);
      if (it == local_cids_.end()) return true;  // already retired
      if (it->second.id == packet_dcid) {
        error_code = kProtocolViolation;
        reason = "RETIRE_CONNECTION_ID for the connection ID in use";
        return false;
      }
      local_cids_.erase(it);
    }
    IssueConnectionIds();
    return true;
  }

  /**
   * @brief Switches the destination connection ID used for outgoing packets
   * to an unused one from the peer, and retires the old one. Use after a
   * network change so on-path observers can't link the two paths.
   * @return False if the peer has not supplied a spare connection ID.
   */
  bool RotateRemoteConnectionId() {
    std::lock_guard<std::mutex> lock(mtx_);
    // Any unused spare will do; they may have arrived out of order.
    auto next = peer_cids_.end();
    for (auto it = peer_cids_.begin(); it != peer_cids_.end(); ++it) {
      if (it->first != active_peer_cid_seq_ && !it->second.used) {
        next = it;
        break;
      }
    }
    if (next == peer_cids_.end()) return false;
    uint64_t old_seq = active_peer_cid_seq_;
    SwitchActivePeerCidLocked(next->first);
    peer_cids_.erase(old_seq);
    retired_peer_seqs_.insert(old_seq);
    QueueRetireConnectionIdLocked(old_seq);
    return true;
  }

  /// Number of the peer's connection IDs we hold (including the active one).
  size_t GetPeerConnectionIdCount() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return peer_cids_.size();
  }

  /// Number of our connection IDs the peer may use (including the first).
  size_t GetLocalConnectionIdCount() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return local_cids_.size();
  }

  /// RFC 9000 §20.1 transport error codes.
  static constexpr uint64_t kFlowControlError = 0x03;
  static constexpr uint64_t kStreamLimitError = 0x04;
  static constexpr uint64_t kStreamStateError = 0x05;
  static constexpr uint64_t kFinalSizeError = 0x06;
  static constexpr uint64_t kFrameEncodingError = 0x07;
  static constexpr uint64_t kTransportParameterError = 0x08;
  static constexpr uint64_t kConnectionIdLimitError = 0x09;
  static constexpr uint64_t kProtocolViolation = 0x0a;

  /**
   * @brief Validates an incoming STREAM frame and returns its stream.
   *
   * Checks stream directionality, the local stream limit, stream- and
   * connection-level flow control and the final size (RFC 9000 §4.1, §4.5,
   * §4.6, §19.8). On success, connection-level received bytes are accounted
   * for.
   *
   * @param frame The received STREAM frame.
   * @param error_code Set to a transport error code if the frame violates
   * the protocol; the caller must then close the connection. Left 0 when the
   * frame is simply ignored (late data for a stream already cleaned up).
   * @param reason Set to a human-readable reason on error.
   * @return The target stream, or nullptr on error or when ignored.
   */
  std::shared_ptr<QuicStream> ValidateIncomingStreamFrame(
      const StreamFrame &frame, uint64_t &error_code, std::string &reason) {
    error_code = 0;
    reason.clear();

    if (IsLocallyInitiated(frame.stream_id) &&
        !IsBidirectional(frame.stream_id)) {
      error_code = kStreamStateError;
      reason = "STREAM frame on locally initiated unidirectional stream";
      return nullptr;
    }

    if (frame.offset > kMaxStreamOffset ||
        frame.data.size() > kMaxStreamOffset - frame.offset) {
      error_code = kFlowControlError;
      reason = "STREAM frame offset exceeds 2^62-1";
      return nullptr;
    }
    uint64_t frame_end = frame.offset + frame.data.size();

    auto stream = FindStreamForPeerFrame(frame.stream_id, error_code, reason);
    if (!stream) return nullptr;

    if (frame_end > stream->GetMaxRecvOffset()) {
      error_code = kFlowControlError;
      reason = "Stream-level flow control limit exceeded";
      return nullptr;
    }

    // RFC 9000 §4.5: once the final size is known it can't change, and no
    // data may lie beyond it.
    uint64_t final_size = 0;
    if (stream->GetFinalSize(final_size)) {
      if (frame_end > final_size || (frame.fin && frame_end != final_size)) {
        error_code = kFinalSizeError;
        reason = "STREAM frame conflicts with the stream's final size";
        return nullptr;
      }
    } else if (frame.fin && frame_end < stream->GetMaxObservedOffset()) {
      error_code = kFinalSizeError;
      reason = "FIN is below data already received";
      return nullptr;
    }

    uint64_t stream_max = stream->GetMaxObservedOffset();
    if (frame_end > stream_max) {
      if (!CheckAndAddStreamBytesReceived(frame_end - stream_max)) {
        error_code = kFlowControlError;
        reason = "Connection-level flow control limit exceeded";
        return nullptr;
      }
      stream->SetMaxObservedOffset(frame_end);
    }
    return stream;
  }

  /**
   * @brief Validates an incoming RESET_STREAM frame (RFC 9000 §4.5, §19.4)
   * and records its final size. Same contract as ValidateIncomingStreamFrame.
   */
  std::shared_ptr<QuicStream> ValidateResetStream(const ResetStreamFrame &frame,
                                                  uint64_t &error_code,
                                                  std::string &reason) {
    error_code = 0;
    reason.clear();

    if (IsLocallyInitiated(frame.stream_id) &&
        !IsBidirectional(frame.stream_id)) {
      error_code = kStreamStateError;
      reason = "RESET_STREAM for a locally initiated unidirectional stream";
      return nullptr;
    }
    if (frame.final_size > kMaxStreamOffset) {
      error_code = kFinalSizeError;
      reason = "RESET_STREAM final size exceeds 2^62-1";
      return nullptr;
    }

    auto stream = FindStreamForPeerFrame(frame.stream_id, error_code, reason);
    if (!stream) return nullptr;

    if (frame.final_size > stream->GetMaxRecvOffset()) {
      error_code = kFlowControlError;
      reason = "RESET_STREAM final size exceeds the stream window";
      return nullptr;
    }
    uint64_t known = 0;
    uint64_t stream_max = stream->GetMaxObservedOffset();
    if ((stream->GetFinalSize(known) && known != frame.final_size) ||
        frame.final_size < stream_max) {
      error_code = kFinalSizeError;
      reason = "RESET_STREAM final size conflicts with data received";
      return nullptr;
    }

    // The final size counts against connection flow control (§4.5).
    if (frame.final_size > stream_max) {
      if (!CheckAndAddStreamBytesReceived(frame.final_size - stream_max)) {
        error_code = kFlowControlError;
        reason = "Connection-level flow control limit exceeded";
        return nullptr;
      }
      stream->SetMaxObservedOffset(frame.final_size);
    }
    stream->SetFinalSize(frame.final_size);
    return stream;
  }

 private:
  static constexpr uint64_t kMaxStreamOffset = (UINT64_C(1) << 62) - 1;

  // Error found while processing the handshake, for the caller to close with.
  uint64_t pending_close_code_ = 0;
  std::string pending_close_reason_;
  // Client only: DCID of its first Initial, which the server must echo in
  // original_destination_connection_id.
  ConnectionId client_original_dcid_;
  // SCID of the peer's first Initial (RFC 9000 §7.3).
  ConnectionId peer_initial_scid_;
  bool peer_initial_scid_set_ = false;
  // The peer's sequence numbers we retired ourselves at or above
  // peer_retire_prior_to_, so retransmitted NEW_CONNECTION_IDs for them are
  // recognised (§19.15).
  std::set<uint64_t> retired_peer_seqs_;

  // Connection IDs (RFC 9000 §5.1). Sequence 0 is the handshake ID.
  struct LocalCid {
    ConnectionId id;
    uint8_t token[16] = {};
  };
  struct PeerCid {
    ConnectionId id;
    uint8_t token[16] = {};
    bool has_token = false;  // seq 0's token comes from transport params
    bool used = false;       // we have sent packets to it
  };
  std::map<uint64_t, LocalCid> local_cids_;  // ours, not yet retired
  uint64_t next_local_cid_seq_ = 1;
  std::vector<uint8_t> cid_reset_secret_;
  std::map<uint64_t, PeerCid> peer_cids_;    // the peer's, not yet retired
  uint64_t peer_retire_prior_to_ = 0;
  uint64_t active_peer_cid_seq_ = 0;

  void SwitchActivePeerCidLocked(uint64_t seq) {
    auto &pc = peer_cids_.at(seq);
    pc.used = true;
    active_peer_cid_seq_ = seq;
    remote_connection_id_ = pc.id;
  }

  void QueueRetireConnectionIdLocked(uint64_t seq) {
    RetireConnectionIdFrame r;
    r.sequence_number = seq;
    pending_packets_.push_back({r});
  }

  bool IsLocallyInitiated(uint64_t stream_id) const {
    bool is_client_init = IsClientInitiated(stream_id);
    return is_server_ ? !is_client_init : is_client_init;
  }

  /**
   * @brief Finds the stream a peer frame refers to. A peer can open its own
   * streams (subject to our stream limit) but never one of ours: a locally
   * initiated stream must already exist. Looks the stream up once under the
   * lock so a concurrent cleanup can't make us re-create it.
   */
  std::shared_ptr<QuicStream> FindStreamForPeerFrame(uint64_t stream_id,
                                                     uint64_t &error_code,
                                                     std::string &reason) {
    if (IsLocallyInitiated(stream_id)) {
      std::shared_ptr<QuicStream> stream;
      bool allocated = false;
      {
        std::lock_guard<std::mutex> lock(mtx_);
        auto it = streams_.find(stream_id);
        if (it != streams_.end()) stream = it->second;
        uint64_t next = IsBidirectional(stream_id) ? next_stream_bidi_sequence_
                                                   : next_stream_uni_sequence_;
        allocated = (stream_id >> 2) < next;
      }
      if (!stream && !allocated) {
        // RFC 9000 §19.8: a stream we have not opened yet.
        error_code = kStreamStateError;
        reason = "Frame for a locally initiated stream not yet opened";
      }
      // !stream && allocated: closed and cleaned up already, ignore.
      return stream;
    }
    auto stream = GetOrCreateStream(stream_id);
    if (!stream) {
      error_code = kStreamLimitError;
      reason = "Peer exceeded the advertised stream limit";
    }
    return stream;
  }

  uint8_t local_stateless_reset_token_[16] = {};
  bool has_local_stateless_reset_token_ = false;
  QuicTransportParameters peer_transport_params_;
  bool peer_transport_params_received_ = false;
  uint64_t peer_max_streams_bidi_ = 100;
  uint64_t peer_max_streams_uni_ = 100;
  uint64_t peer_initial_max_stream_data_bidi_local_ = 65536;
  uint64_t peer_initial_max_stream_data_bidi_remote_ = 65536;
  uint64_t peer_initial_max_stream_data_uni_ = 65536;
};

namespace internal {

inline void GetCipherKeyLengths(const SSL_CIPHER *cipher, size_t secret_len,
                                size_t &key_len, size_t &hp_len) {
  if (cipher) {
    const char *name_ptr = SSL_CIPHER_get_name(cipher);
    std::string name = name_ptr ? name_ptr : "";
    if (name == "TLS_AES_256_GCM_SHA384") {
      key_len = 32;
      hp_len = 32;
      return;
    } else if (name == "TLS_CHACHA20_POLY1305_SHA256") {
      key_len = 32;
      hp_len = 16;
      return;
    } else if (name == "TLS_AES_128_GCM_SHA256") {
      key_len = 16;
      hp_len = 16;
      return;
    }
  }
  // Fallback to secret_len check if cipher is not available or unrecognized
  key_len = (secret_len == 48) ? 32 : 16;
  hp_len = (secret_len == 48) ? 32 : 16;
}

inline void DeriveQuicKeys(const uint8_t *secret, size_t secret_len,
                           size_t key_len, size_t hp_len,
                           std::vector<uint8_t> &key, std::vector<uint8_t> &iv,
                           std::vector<uint8_t> &hp) {
  std::vector<uint8_t> secret_vec(secret, secret + secret_len);
  key = HKDF_Expand_Label_QUIC(secret_vec, "key", {}, key_len);
  iv = HKDF_Expand_Label_QUIC(secret_vec, "iv", {}, 12);
  hp = HKDF_Expand_Label_QUIC(secret_vec, "hp", {}, hp_len);
}

inline int quic_set_read_secret(SSL *ssl, enum ssl_encryption_level_t level,
                                const SSL_CIPHER *cipher, const uint8_t *secret,
                                size_t secret_len) {
  auto *conn = static_cast<::cppquic::QuicConnection *>(SSL_get_app_data(ssl));
  if (!conn) return 0;

  auto crypto_ctx = conn->GetCryptoContext();
  if (!crypto_ctx) return 0;

  size_t key_len = 16, hp_len = 16;
  internal::GetCipherKeyLengths(cipher, secret_len, key_len, hp_len);

  std::vector<uint8_t> key, iv, hp;
  internal::DeriveQuicKeys(secret, secret_len, key_len, hp_len, key, iv, hp);

  if (level == ssl_encryption_handshake) {
    crypto_ctx->handshake_read_key = key;
    crypto_ctx->handshake_read_iv = iv;
    crypto_ctx->handshake_read_hp = hp;
  } else if (level == ssl_encryption_application &&
             crypto_ctx->key_update_count == 0) {
    crypto_ctx->read_secret.assign(secret, secret + secret_len);
    crypto_ctx->read_key_len = key_len;
    crypto_ctx->read_key = key;
    crypto_ctx->read_iv = iv;
    crypto_ctx->read_hp = hp;
  }
  return 1;
}

inline int quic_set_write_secret(SSL *ssl, enum ssl_encryption_level_t level,
                                 const SSL_CIPHER *cipher,
                                 const uint8_t *secret, size_t secret_len) {
  auto *conn = static_cast<::cppquic::QuicConnection *>(SSL_get_app_data(ssl));
  if (!conn) return 0;

  auto crypto_ctx = conn->GetCryptoContext();
  if (!crypto_ctx) return 0;

  size_t key_len = 16, hp_len = 16;
  internal::GetCipherKeyLengths(cipher, secret_len, key_len, hp_len);

  std::vector<uint8_t> key, iv, hp;
  internal::DeriveQuicKeys(secret, secret_len, key_len, hp_len, key, iv, hp);

  if (level == ssl_encryption_handshake) {
    crypto_ctx->handshake_write_key = key;
    crypto_ctx->handshake_write_iv = iv;
    crypto_ctx->handshake_write_hp = hp;
  } else if (level == ssl_encryption_application &&
             crypto_ctx->key_update_count == 0) {
    crypto_ctx->write_secret.assign(secret, secret + secret_len);
    crypto_ctx->write_key_len = key_len;
    crypto_ctx->write_key = key;
    crypto_ctx->write_iv = iv;
    crypto_ctx->write_hp = hp;
  }
  return 1;
}

inline int quic_add_handshake_data(SSL *ssl, enum ssl_encryption_level_t level,
                                   const uint8_t *data, size_t len) {
  auto *conn = static_cast<::cppquic::QuicConnection *>(SSL_get_app_data(ssl));
  if (!conn) return 0;
  conn->AppendPendingHandshakeData(static_cast<int>(level), data, len);
  return 1;
}

inline int quic_flush_flight(SSL *ssl) { return 1; }

inline int quic_send_alert(SSL *ssl, enum ssl_encryption_level_t level,
                           uint8_t alert) {
  return 1;
}

inline const SSL_QUIC_METHOD quic_method = {
    nullptr,                  // set_encryption_secrets
    quic_add_handshake_data,  // add_handshake_data
    quic_flush_flight,        // flush_flight
    quic_send_alert,          // send_alert
    quic_set_read_secret,     // set_read_secret
    quic_set_write_secret     // set_write_secret
};

inline std::vector<uint8_t> SerializeAlpnProtos(
    const std::vector<std::string> &protos) {
  std::vector<uint8_t> wire;
  for (const auto &p : protos) {
    if (p.empty() || p.size() > 255) continue;
    wire.push_back(static_cast<uint8_t>(p.size()));
    wire.insert(wire.end(), p.begin(), p.end());
  }
  return wire;
}

inline int QuicAlpnSelectCallback(SSL *ssl, const unsigned char **out,
                                  unsigned char *outlen,
                                  const unsigned char *in, unsigned int inlen,
                                  void *arg) {
  for (unsigned int i = 0; i < inlen;) {
    unsigned int len = in[i];
    if (i + 1 + len > inlen) break;
    i += 1 + len;
  }
  auto *server_alpn = static_cast<const std::vector<uint8_t> *>(arg);
  if (!server_alpn || server_alpn->empty()) {
    static const unsigned char default_alpn[] = {2, 'h', '3'};
    int ret =
        SSL_select_next_proto(const_cast<unsigned char **>(out), outlen,
                              default_alpn, sizeof(default_alpn), in, inlen);
    return (ret == OPENSSL_NPN_NEGOTIATED) ? SSL_TLSEXT_ERR_OK
                                           : SSL_TLSEXT_ERR_NOACK;
  }

  int ret = SSL_select_next_proto(const_cast<unsigned char **>(out), outlen,
                                  server_alpn->data(), server_alpn->size(), in,
                                  inlen);
  return (ret == OPENSSL_NPN_NEGOTIATED) ? SSL_TLSEXT_ERR_OK
                                         : SSL_TLSEXT_ERR_NOACK;
}

inline void SetQuicTransportParams(SSL *ssl) {
  auto *conn = static_cast<::cppquic::QuicConnection *>(SSL_get_app_data(ssl));
  if (!conn) return;

  std::vector<uint8_t> params;

  auto write_param = [](std::vector<uint8_t> &buf, uint64_t id, uint64_t val) {
    WriteVarInt(buf, id);
    std::vector<uint8_t> val_buf;
    WriteVarInt(val_buf, val);
    WriteVarInt(buf, val_buf.size());
    buf.insert(buf.end(), val_buf.begin(), val_buf.end());
  };

  // 1. original_destination_connection_id (0x00)
  if (conn->IsServer()) {
    const auto &orig_dcid = conn->GetOriginalDestinationConnectionId();
    if (!orig_dcid.IsZero()) {
      WriteVarInt(params, 0x00);
      WriteVarInt(params, orig_dcid.length);
      params.insert(params.end(), orig_dcid.data,
                    orig_dcid.data + orig_dcid.length);
    }
  }

  // 2. initial_source_connection_id (0x0f)
  const auto &local_cid = conn->GetLocalConnectionId();
  WriteVarInt(params, 0x0f);
  WriteVarInt(params, local_cid.length);
  params.insert(params.end(), local_cid.data,
                local_cid.data + local_cid.length);

  // 2b. stateless_reset_token (0x02): server only (RFC 9000 §18.2)
  uint8_t reset_token[16];
  if (conn->IsServer() && conn->GetLocalStatelessResetToken(reset_token)) {
    WriteVarInt(params, 0x02);
    WriteVarInt(params, 16);
    params.insert(params.end(), reset_token, reset_token + 16);
  }

  // 3. standard parameters
  const auto &p = conn->GetProfile();
  write_param(params, 0x03, p.max_datagram_size);
  write_param(params, 0x04, p.initial_max_data);
  write_param(params, 0x05, p.initial_max_stream_data);
  write_param(params, 0x06, p.initial_max_stream_data);
  write_param(params, 0x07, p.initial_max_stream_data);
  write_param(params, 0x08, p.max_streams_bidi);
  write_param(params, 0x09, p.max_streams_uni);
  write_param(params, 0x0a, p.ack_delay_exponent);
  write_param(params, 0x0e, p.active_connection_id_limit);

  SSL_set_quic_transport_params(ssl, params.data(), params.size());
}

inline void QuicKeylogCallback(const SSL *ssl, const char *line) {
  auto *conn = static_cast<::cppquic::QuicConnection *>(SSL_get_app_data(ssl));
  if (conn) {
    conn->HandleKeylogLine(line);
  }
}

}  // namespace internal

// ============================================================================
// QUIC Server
// ============================================================================

/**
 * @brief A QUIC server that accepts connections on a bound port.
 *
 * Uses `UdpListener` internally for UDP transport.
 */
// ============================================================================
// PubSub Events
// ============================================================================

struct QuicConnectionEvent {
  std::shared_ptr<QuicConnection> connection;
  ConnectionState state;
};

struct QuicStreamDataEvent {
  std::shared_ptr<QuicConnection> connection;
  uint64_t stream_id;
  std::vector<uint8_t> data;
  bool fin;
};

// ============================================================================
// QuicServer
// ============================================================================

class QuicServer {
 public:
  /**
   * @brief Constructs a QUIC server bound to the specified port and address.
   * @param port The port to listen on.
   * @param bind_address The address to bind to (default: "0.0.0.0").
   */
  explicit QuicServer(uint16_t port,
                      const std::string &bind_address = "0.0.0.0",
                      SelfSignedCertType cert_type = SelfSignedCertType::ECDSA)
      : listener_(port, bind_address) {
    ssl_ctx_ = SSL_CTX_new(TLS_server_method());
    SSL_CTX_set_min_proto_version(ssl_ctx_, TLS1_3_VERSION);
    SSL_CTX_set_max_proto_version(ssl_ctx_, TLS1_3_VERSION);

    uint8_t ticket_key[48];
    if (RAND_bytes(ticket_key, sizeof(ticket_key)) == 1) {
      SSL_CTX_set_tlsext_ticket_keys(ssl_ctx_, ticket_key, sizeof(ticket_key));
    }
    SSL_CTX_set_keylog_callback(ssl_ctx_, internal::QuicKeylogCallback);
    SSL_CTX_set_quic_method(ssl_ctx_, &internal::quic_method);
    SSL_CTX_set_dh_auto(ssl_ctx_, 1);
    alpn_wire_ = internal::SerializeAlpnProtos(alpn_protos_);
    SSL_CTX_set_ciphersuites(ssl_ctx_, "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384");
    SSL_CTX_set_alpn_select_cb(ssl_ctx_, internal::QuicAlpnSelectCallback,
                               &alpn_wire_);
    if (!internal::GenerateSelfSignedCert(ssl_ctx_, cert_type)) {
      internal::Log(LogSeverity::Error, "QuicServer",
                    "Failed to generate self-signed certificate");
    }
  }

  /**
   * @brief Sets the ALPN protocols list.
   * @param protos List of ALPN protocol strings.
   */
  /**
   * @throws std::runtime_error if called after Start(): handshakes in
   * progress read the protocol list without a lock.
   */
  void SetAlpnProtos(const std::vector<std::string> &protos) {
    if (running_.load()) {
      throw std::runtime_error(
          "QuicServer::SetAlpnProtos must be called before Start()");
    }
    alpn_protos_ = protos;
    alpn_wire_ = internal::SerializeAlpnProtos(protos);
    SSL_CTX_set_alpn_select_cb(ssl_ctx_, internal::QuicAlpnSelectCallback,
                               &alpn_wire_);
  }

  /**
   * @brief Allows developer to configure custom certificate and private key.
   */
  void SetCertificate(const std::string &cert_path,
                      const std::string &key_path) {
    if (SSL_CTX_use_certificate_chain_file(ssl_ctx_, cert_path.c_str()) <= 0) {
      throw std::runtime_error("Failed to load certificate chain file: " +
                               cert_path);
    }
    if (SSL_CTX_use_PrivateKey_file(ssl_ctx_, key_path.c_str(),
                                    SSL_FILETYPE_PEM) <= 0) {
      throw std::runtime_error("Failed to load private key file: " + key_path);
    }
    if (SSL_CTX_check_private_key(ssl_ctx_) <= 0) {
      throw std::runtime_error(
          "Private key does not match the certificate public key");
    }
  }

  /**
   * @brief Sets the handler for new incoming connections.
   */
  void SetConnectionHandler(
      std::function<void(std::shared_ptr<QuicConnection>)> handler) {
    std::lock_guard<std::mutex> lock(handlers_mtx_);
    connection_handler_ = std::move(handler);
  }

  /**
   * @brief Sets the handler for incoming stream data.
   */
  void SetStreamDataHandler(
      std::function<void(std::shared_ptr<QuicConnection>, uint64_t stream_id,
                         const std::vector<uint8_t> &data, bool fin)>
          handler) {
    std::lock_guard<std::mutex> lock(handlers_mtx_);
    stream_data_handler_ = std::move(handler);
  }

  /**
   * @brief Sets the error handler callback.
   */
  void SetErrorHandler(
      std::function<void(int error_code, const std::string &message)> handler) {
    std::lock_guard<std::mutex> lock(handlers_mtx_);
    error_handler_ = std::move(handler);
    listener_.SetErrorHandler(handler);
  }

  /**
   * @brief Sets the handler for flow-control updates.
   */
  void SetFlowControlHandler(
      std::function<void(std::shared_ptr<QuicConnection>)> handler) {
    std::lock_guard<std::mutex> lock(handlers_mtx_);
    flow_control_handler_ = std::move(handler);
  }

  /**
   * @brief Returns the number of active connections.
   */
  size_t GetActiveConnectionCount() const {
    std::lock_guard<std::mutex> lock(connections_mtx_);
    return connections_.size();
  }

  /**
   * @brief Starts the QUIC server.
   * @throws std::runtime_error if already started.
   */
  void Start() {
    bool expected = false;
    if (!running_.compare_exchange_strong(expected, true)) {
      throw std::runtime_error("QuicServer already started");
    }

    worker_pool_ = std::make_unique<cppasyncworker::WorkerPool>(
        2, 0, [this](const std::exception_ptr &ex) {
          try {
            if (ex) std::rethrow_exception(ex);
          } catch (const std::exception &e) {
            try {
              if (error_handler_) error_handler_(0, e.what());
            } catch (const std::exception &cb_e) {
              internal::Log(LogSeverity::Error, "QuicServer",
                            std::string("error_handler threw: ") + cb_e.what());
            } catch (...) {
              internal::Log(LogSeverity::Error, "QuicServer",
                            "error_handler threw unknown exception");
            }
          } catch (...) {
            try {
              if (error_handler_)
                error_handler_(0, "Unknown exception in worker pool");
            } catch (const std::exception &cb_e) {
              internal::Log(LogSeverity::Error, "QuicServer",
                            std::string("error_handler threw: ") + cb_e.what());
            } catch (...) {
              internal::Log(LogSeverity::Error, "QuicServer",
                            "error_handler threw unknown exception");
            }
          }
        });

    conn_sub_ = broker_.Subscribe<QuicConnectionEvent>("connection_events");
    event_worker_.AddSubscription(
        conn_sub_, [this](const QuicConnectionEvent &ev) {
          (void)worker_pool_->Enqueue([this, ev]() {
            try {
              if (ev.state == ConnectionState::Connected && connection_handler_) {
                connection_handler_(ev.connection);
              }
            } catch (const std::exception &e) {
              internal::Log(LogSeverity::Error, "QuicServer",
                            std::string("connection_handler threw: ") + e.what());
            } catch (...) {
              internal::Log(LogSeverity::Error, "QuicServer",
                            "connection_handler threw unknown exception");
            }
          });
        });

    stream_sub_ = broker_.Subscribe<QuicStreamDataEvent>("stream_data_events");
    event_worker_.AddSubscription(
        stream_sub_, [this](const QuicStreamDataEvent &ev) {
          try {
            if (stream_data_handler_) {
              stream_data_handler_(ev.connection, ev.stream_id, ev.data, ev.fin);
            }
          } catch (const std::exception &e) {
            internal::Log(LogSeverity::Error, "QuicServer",
                          std::string("stream_data_handler threw: ") + e.what());
          } catch (...) {
            internal::Log(LogSeverity::Error, "QuicServer",
                          "stream_data_handler threw unknown exception");
          }
        });

    event_worker_.SetTickCallback(std::chrono::milliseconds(10),
                                  [this]() { MaintenanceLoopTick(); });

    listener_.SetDataHandler([this](uint64_t session_id,
                                    const cppudpnet::PeerAddress &peer,
                                    const std::vector<uint8_t> &data) {
      auto packets = QuicPacket::SplitCoalescedPackets(data);
      for (const auto &pkt_bytes : packets) {
        HandleIncomingPacket(peer, pkt_bytes);
      }
    });

    event_worker_.Start();
    listener_.Start();
    internal::Log(LogSeverity::Info, "QuicServer", "Started");
  }

  /**
   * @brief Stops the QUIC server.
   */
  void Stop() {
    if (!running_.exchange(false)) {
      return;
    }

    event_worker_.Stop();
    listener_.Stop();

    if (worker_pool_) {
      worker_pool_.reset();
    }

    std::lock_guard<std::mutex> lock(connections_mtx_);
    connections_.clear();
    dcid_to_conn_.clear();

    internal::Log(LogSeverity::Info, "QuicServer", "Stopped");
  }

  ~QuicServer() {
    Stop();
    if (ssl_ctx_) {
      SSL_CTX_free(ssl_ctx_);
      ssl_ctx_ = nullptr;
    }
  }

  QuicServer(const QuicServer &) = delete;
  QuicServer &operator=(const QuicServer &) = delete;

  /**
   * @brief Gets the locally bound port (useful when binding to port 0).
   */
  uint16_t GetLocalPort() const { return listener_.GetLocalPort(); }

  void SetLocalCidLength(uint8_t len) {
    local_cid_len_ = (len >= 1 && len <= 20) ? len : 8;
  }
  uint8_t GetLocalCidLength() const { return local_cid_len_; }

  const std::vector<uint8_t> &GetStatelessResetSecret() const {
    return stateless_reset_secret_;
  }
  void SetStatelessResetSecret(std::vector<uint8_t> secret) {
    stateless_reset_secret_ = std::move(secret);
  }

  /**
   * @brief Returns the event broker for subscribing to connection/stream
   * events.
   */
  cpppubsub::PubSub &GetEventBroker() { return event_broker_; }

  /**
   * @brief Returns a list of all active connections.
   * @return Vector of shared pointers to QuicConnection.
   */
  std::vector<std::shared_ptr<QuicConnection>> GetConnections() const {
    std::lock_guard<std::mutex> lock(connections_mtx_);
    std::vector<std::shared_ptr<QuicConnection>> res;
    for (const auto &[id, conn] : connections_) {
      res.push_back(conn);
    }
    return res;
  }

  /**
   * @brief Returns aggregate statistics across all connections.
   */
  QuicStats GetStats() const {
    std::lock_guard<std::mutex> lock(connections_mtx_);
    QuicStats total;
    total.active_connections = connections_.size();
    total.bytes_sent = accum_bytes_sent_;
    total.bytes_received = accum_bytes_received_;
    total.packets_sent = accum_packets_sent_;
    total.packets_received = accum_packets_received_;
    total.streams_opened = accum_streams_opened_;
    total.streams_closed = accum_streams_closed_;
    total.retransmissions = accum_retransmissions_;
    for (const auto &[id, conn] : connections_) {
      auto cs = conn->GetStats();
      total.bytes_sent += cs.bytes_sent;
      total.bytes_received += cs.bytes_received;
      total.packets_sent += cs.packets_sent;
      total.packets_received += cs.packets_received;
      total.streams_opened += cs.streams_opened;
      total.streams_closed += cs.streams_closed;
      total.retransmissions += cs.retransmissions;
    }
    return total;
  }

  /**
   * @brief Sends data on a stream within a connection.
   */
  void SendPendingPackets(std::shared_ptr<QuicConnection> conn) {
    if (!conn) return;
    size_t burst_count = 0;
    std::vector<QuicFrame> frames;
    while (conn->PopPendingPacketIfSendable(1200, frames)) {
      uint8_t pkt_type = 0;
      auto pkt = conn->CreatePacket(std::move(frames), pkt_type);
      auto bytes = conn->SerializePacket(pkt);
      conn->AddBytesSent(bytes.size());

      cppudpnet::PeerAddress dest = conn->GetPeer();
      if (!conn->IsPathValidated() && conn->IsChallengePending()) {
        dest = conn->GetCandidatePeer();
      }
      if (!bytes.empty()) listener_.Send(dest, bytes);
      burst_count++;
      const auto &profile = conn->GetProfile();
      if (profile.pacing_burst_packets > 0 && profile.pacing_delay_us > 0 &&
          burst_count % profile.pacing_burst_packets == 0) {
        PreciseSleep(std::chrono::microseconds(profile.pacing_delay_us));
      }
    }
  }

  /**
   * @brief Sends byte data on a stream.
   * @param conn Connection pointer.
   * @param stream_id ID of the stream.
   * @param data Payload to send.
   * @param fin True if this is the final data for the stream.
   */
  void SendOnStream(std::shared_ptr<QuicConnection> conn, uint64_t stream_id,
                    const std::vector<uint8_t> &data, bool fin = false) {
    auto stream = conn->GetOrCreateStream(stream_id);
    stream->AppendWriteData(data, fin);
    conn->GenerateStreamPackets();
    SendPendingPackets(conn);
  }

  /**
   * @brief Sends string data on a stream.
   */
  void SendOnStream(std::shared_ptr<QuicConnection> conn, uint64_t stream_id,
                    const std::string &data, bool fin = false) {
    std::vector<uint8_t> bytes(data.begin(), data.end());
    SendOnStream(conn, stream_id, bytes, fin);
  }

  /**
   * @brief Sets the idle timeout for connections.
   */
  void SetIdleTimeout(std::chrono::milliseconds timeout) {
    idle_timeout_ = timeout;
  }

  /**
   * @brief Sets the receive buffer size for the underlying UDP socket.
   */
  void SetRecvBufferSize(int size) { listener_.SetRecvBufferSize(size); }

  /**
   * @brief Sets the send buffer size for the underlying UDP socket.
   */
  void SetSendBufferSize(int size) { listener_.SetSendBufferSize(size); }

  /**
   * @brief Sets the congestion control algorithm to use for new connections.
   */
  void SetCongestionControlAlgorithm(CongestionControlAlgorithm algorithm) {
    cc_algorithm_ = algorithm;
  }

  /**
   * @brief Configures automatic flow control updates for new connections.
   * @param enable True to enable auto flow control.
   */
  void SetAutoFlowControl(bool enable) { auto_flow_control_ = enable; }

  /**
   * @brief Gets a connection by its connection ID.
   */
  std::shared_ptr<QuicConnection> GetConnection(const ConnectionId &id) const {
    std::lock_guard<std::mutex> lock(connections_mtx_);
    auto it = connections_.find(id);
    if (it != connections_.end()) return it->second;
    return nullptr;
  }

  /**
   * @brief Switches a connection to a fresh connection ID from the client
   * and retires the old one (RFC 9000 §5.1.2).
   * @return False if not connected or the client supplied no spare ID.
   */
  bool RotateConnectionId(std::shared_ptr<QuicConnection> conn) {
    if (!conn || conn->GetState() != ConnectionState::Connected ||
        !conn->RotateRemoteConnectionId()) {
      return false;
    }
    SendPendingPackets(conn);
    return true;
  }

  /**
   * @brief Initiates an RFC 9001 §6 key update on a connection.
   * @param conn The target connection.
   * @param send_ping If true, immediately sends an ACK-eliciting PING packet
   * protected with the new keys to trigger peer rotation and acknowledgment.
   */
  bool InitiateKeyUpdate(std::shared_ptr<QuicConnection> conn,
                         bool send_ping = true) {
    if (!conn || !conn->InitiateKeyUpdate()) {
      return false;
    }
    if (send_ping) {
      auto ping_pkt = conn->CreatePingPacket();
      auto bytes = conn->SerializePacket(ping_pkt);
      conn->AddBytesSent(bytes.size());
      if (!bytes.empty()) listener_.Send(conn->GetPeer(), bytes);
    }
    return true;
  }

 private:
  void HandleIncomingPacket(const cppudpnet::PeerAddress &peer,
                            const std::vector<uint8_t> &data) {
    ConnectionId conn_id;
    std::shared_ptr<QuicConnection> conn;
    bool is_short = !data.empty() && !(data[0] & 0x80);
    // Only an Initial packet can create a connection.
    bool is_long_initial =
        !data.empty() && (data[0] & 0x80) && ((data[0] >> 4) & 0x03) == 0;
    bool reserved_dcid = false;

    {
      std::lock_guard<std::mutex> lock(connections_mtx_);
      if (is_short) {
        for (auto &[id, c] : connections_) {
          uint8_t len = c->GetLocalConnectionId().length;
          if (data.size() >= 1 + len) {
            ConnectionId candidate;
            candidate.length = len;
            std::memcpy(candidate.data, data.data() + 1, len);
            // Any of the connection's active IDs routes to it.
            if (c->IsLocalConnectionId(candidate)) {
              conn = c;
              conn_id = candidate;
              break;
            }
          }
        }
      } else {
        if (QuicPacket::PeekConnectionId(data, conn_id, local_cid_len_)) {
          for (auto &[id, c] : connections_) {
            if (c->GetLocalConnectionId() == conn_id ||
                c->GetRemoteConnectionId() == conn_id) {
              conn = c;
              break;
            }
          }
          // Also check if conn_id matches a known client original DCID.
          // A nullptr entry means another thread is currently handling the
          // first copy of this Initial — skip this duplicate.
          if (!conn) {
            auto it = dcid_to_conn_.find(conn_id);
            if (it != dcid_to_conn_.end()) {
              conn = it->second;  // may be nullptr (in-progress guard)
              if (!conn) return;  // duplicate Initial, discard
            } else if (is_long_initial) {
              // First time we see this DCID — reserve it to prevent races
              dcid_to_conn_[conn_id] = nullptr;
              reserved_dcid = true;
            }
          }
        }
      }
    }

    if (is_short && !conn) {
      // Unknown connection: the DCID is one we issued, so it is
      // local_cid_len_ bytes long. Fall through to the stateless reset path.
      if (data.size() < 1u + local_cid_len_) return;
      conn_id.length = local_cid_len_;
      std::memcpy(conn_id.data, data.data() + 1, local_cid_len_);
    }
    if (!is_short && conn_id.IsZero() &&
        !QuicPacket::PeekConnectionId(data, conn_id, local_cid_len_)) {
      return;
    }

    // Drops the in-progress placeholder reserved above when this datagram
    // does not end up creating a connection (on every exit path, including
    // exceptions), so rejected Initials cannot grow dcid_to_conn_ without
    // bound or block a later valid Initial with the same DCID.
    struct DcidReservationGuard {
      QuicServer *server;
      const ConnectionId &id;
      const std::shared_ptr<QuicConnection> &created;
      bool active;
      ~DcidReservationGuard() {
        if (!active || created) return;
        std::lock_guard<std::mutex> lock(server->connections_mtx_);
        auto it = server->dcid_to_conn_.find(id);
        if (it != server->dcid_to_conn_.end() && !it->second) {
          server->dcid_to_conn_.erase(it);
        }
      }
    } dcid_guard{this, conn_id, conn, reserved_dcid};

    QuicPacket pkt;
    bool packet_recorded = false;
    if (conn) {
      bool was_buffered = false;
      if (!conn->DeserializePacket(data, pkt, was_buffered)) {
        if (!was_buffered) {
          internal::Log(LogSeverity::Warn, "QuicServer",
                        "Failed to deserialize packet from " + peer.ToString());
        }
        return;
      }
      conn->RecordReceivedPacket(pkt.packet_number, pkt.packet_type,
                                 pkt.IsAckEliciting());
      packet_recorded = true;
    } else {
      bool is_initial = false;
      if (!data.empty() && (data[0] & 0x80)) {
        uint8_t type = (data[0] >> 4) & 0x03;
        if (type == 0) is_initial = true;
      }

      if (!is_initial) {
        if (data.size() < 41) {
          return;
        }

        {
          // Datagrams can be handled on several worker threads at once.
          std::lock_guard<std::mutex> lock(stateless_reset_mtx_);
          auto now = std::chrono::steady_clock::now();
          // (time_point::min() would overflow `now - last`, so "never sent"
          // is tracked with a flag.)
          if (stateless_reset_sent_ &&
              now - last_stateless_reset_time_ < std::chrono::milliseconds(20)) {
            return;
          }
          stateless_reset_sent_ = true;
          last_stateless_reset_time_ = now;
        }

        uint8_t token[16];
        internal::DeriveStatelessResetToken(conn_id, stateless_reset_secret_,
                                            token);

        size_t reset_len = std::min<size_t>(data.size() - 1, 40);
        if (reset_len < 21) {
          return;
        }

        std::vector<uint8_t> reset_pkt(reset_len);
        internal::SecureRandomBytes(reset_pkt.data(), reset_len - 16);
        // Short header form: fixed bit set, header-form bit clear, random rest
        reset_pkt[0] = static_cast<uint8_t>(0x40 | (reset_pkt[0] & 0x3f));
        std::memcpy(reset_pkt.data() + reset_len - 16, token, 16);

        listener_.Send(peer, reset_pkt);
        internal::Log(
            LogSeverity::Info, "QuicServer",
            "Sent Stateless Reset to unknown client " + peer.ToString());
        return;
      }

      // Derive Initial keys to decrypt ClientHello
      std::vector<uint8_t> temp_read_key;
      std::vector<uint8_t> temp_read_iv;
      std::vector<uint8_t> temp_read_hp;
      std::vector<uint8_t> temp_write_key;
      std::vector<uint8_t> temp_write_iv;
      std::vector<uint8_t> temp_write_hp;
      internal::DeriveInitialKeys(conn_id, true, temp_read_key, temp_read_iv,
                                  temp_read_hp, temp_write_key, temp_write_iv,
                                  temp_write_hp);

      if (!QuicPacket::Deserialize(data, pkt, &temp_read_key, &temp_read_iv,
                                   &temp_read_hp)) {
        internal::Log(
            LogSeverity::Warn, "QuicServer",
            "Failed to deserialize Initial packet from " + peer.ToString());
        return;
      }
    }

    // Process frames
    for (const auto &frame : pkt.frames) {
      std::visit(
          [this, &peer, &pkt, &conn, &conn_id, &packet_recorded](auto &&f) {
            using T = std::decay_t<decltype(f)>;

            if constexpr (std::is_same_v<T, CryptoFrame>) {
              if (conn) {
                conn->Touch();
                auto pkts = conn->ProcessCrypto(
                    f.offset, f.data,
                    pkt.packet_type == 2 ? 2 : (pkt.packet_type == 0 ? 3 : 0));
                for (const auto &p_out : pkts) {
                  auto bytes = conn->SerializePacket(p_out);
                  conn->AddBytesSent(bytes.size());
                  if (!bytes.empty()) listener_.Send(peer, bytes);
                }

                uint64_t hs_error = 0;
                std::string hs_reason;
                if (conn->TakePendingCloseError(hs_error, hs_reason)) {
                  CloseConnectionWithError(conn, hs_error, hs_reason);
                  return;
                }

                auto crypto_ctx = conn->GetCryptoContext();
                if (crypto_ctx && crypto_ctx->handshake_complete &&
                    conn->GetState() == ConnectionState::Handshaking) {
                  conn->SetState(ConnectionState::Connected);
                  internal::Log(LogSeverity::Info, "QuicServer",
                                "Handshake complete. Server ready.");
                  // Give the client spare connection IDs (RFC 9000 §5.1.1).
                  conn->IssueConnectionIds();
                  SendPendingPackets(conn);
                  QuicConnectionEvent ev;
                  ev.connection = conn;
                  ev.state = ConnectionState::Connected;
                  broker_.Publish("connection_events", ev);

                  event_broker_.Publish<ConnectionEvent>(
                      "connection_events", {conn->GetLocalConnectionId(), peer,
                                            ConnectionState::Connected});

                  // Drain and replay any buffered raw 1-RTT packets now that
                  // 1-RTT keys are ready
                  auto pending = conn->DrainPending1RawPackets();
                  for (const auto &raw_pkt : pending) {
                    HandleIncomingPacket(peer, raw_pkt);
                  }
                }
              } else {
                // If conn doesn't exist, this is ClientHello (represented in
                // CryptoFrame)
                conn = HandleClientHello(peer, conn_id,
                                         pkt.source_connection_id, f);
                if (conn && !packet_recorded) {
                  conn->RecordReceivedPacket(pkt.packet_number, pkt.packet_type,
                                             pkt.IsAckEliciting());
                  packet_recorded = true;
                }
              }
            } else if constexpr (std::is_same_v<T, StreamFrame>) {
              if (conn) {
                conn->Touch();
                conn->AddBytesReceived(f.data.size());
                HandleStreamFrame(conn, f);
              }
            } else if constexpr (std::is_same_v<T, AckFrame>) {
              if (conn) {
                conn->Touch();
                conn->ProcessAck(f);
                conn->GenerateStreamPackets();
                SendPendingPackets(conn);
              }
            } else if constexpr (std::is_same_v<T, PingFrame>) {
              if (conn) {
                conn->Touch();
                SendAck(conn, pkt.packet_type);
              }
            } else if constexpr (std::is_same_v<T, ConnectionCloseFrame>) {
              if (conn && conn->TransitionToClosed()) {
                RemoveConnection(conn->GetLocalConnectionId());
                QuicConnectionEvent ev;
                ev.connection = conn;
                ev.state = ConnectionState::Closed;
                broker_.Publish("connection_events", ev);

                event_broker_.Publish<ConnectionEvent>(
                    "connection_events", {conn->GetLocalConnectionId(), peer,
                                          ConnectionState::Closed});
              }
            } else if constexpr (std::is_same_v<T, ResetStreamFrame>) {
              if (conn) {
                conn->Touch();
                uint64_t error_code = 0;
                std::string reason;
                auto stream = conn->ValidateResetStream(f, error_code, reason);
                if (stream) {
                  stream->Reset(f.error_code);
                } else if (error_code != 0) {
                  CloseConnectionWithError(conn, error_code, reason, 0x04);
                }
              }
            } else if constexpr (std::is_same_v<T, PathChallengeFrame>) {
              if (conn) {
                conn->Touch();
                PathResponseFrame resp;
                std::memcpy(resp.data, f.data, 8);
                auto pkt_out = conn->CreatePacket({resp});
                auto bytes = conn->SerializePacket(pkt_out);
                conn->AddBytesSent(bytes.size());
                if (!bytes.empty()) listener_.Send(peer, bytes);
              }
            } else if constexpr (std::is_same_v<T, PathResponseFrame>) {
              if (conn) {
                conn->Touch();
                uint8_t pending[8];
                conn->GetPendingChallenge(pending);
                if (conn->IsChallengePending() &&
                    std::memcmp(pending, f.data, 8) == 0) {
                  conn->ClearPendingChallenge();
                  conn->SetPathValidated(true);
                  conn->SetPeer(peer);
                }
              }
            } else if constexpr (std::is_same_v<T, StopSendingFrame>) {
              if (conn) {
                conn->Touch();
                auto stream = conn->GetStream(f.stream_id);
                if (stream) {
                  stream->Reset(f.error_code);
                  ResetStreamFrame reset;
                  reset.stream_id = f.stream_id;
                  reset.error_code = f.error_code;
                  reset.final_size = stream->GetSendOffset();
                  auto pkt_out = conn->CreatePacket({reset});
                  auto bytes = conn->SerializePacket(pkt_out);
                  conn->AddBytesSent(bytes.size());
                  if (!bytes.empty()) listener_.Send(conn->GetPeer(), bytes);
                }
              }
            } else if constexpr (std::is_same_v<T, MaxDataFrame>) {
              if (conn) {
                conn->Touch();
                conn->SetMaxSendData(f.max_data);
                conn->GenerateStreamPackets();
                SendPendingPackets(conn);
                if (flow_control_handler_) {
                  try {
                    flow_control_handler_(conn);
                  } catch (const std::exception &e) {
                    internal::Log(LogSeverity::Error, "QuicServer",
                                  std::string("flow_control_handler threw: ") + e.what());
                  } catch (...) {
                    internal::Log(LogSeverity::Error, "QuicServer",
                                  "flow_control_handler threw unknown exception");
                  }
                }
              }
            } else if constexpr (std::is_same_v<T, MaxStreamDataFrame>) {
              if (conn) {
                conn->Touch();
                auto stream = conn->GetStream(f.stream_id);
                if (stream) {
                  stream->SetMaxSendOffset(f.max_stream_data);
                  conn->GenerateStreamPackets();
                  SendPendingPackets(conn);
                  if (flow_control_handler_) {
                    try {
                      flow_control_handler_(conn);
                    } catch (const std::exception &e) {
                      internal::Log(LogSeverity::Error, "QuicServer",
                                    std::string("flow_control_handler threw: ") + e.what());
                    } catch (...) {
                      internal::Log(LogSeverity::Error, "QuicServer",
                                    "flow_control_handler threw unknown exception");
                    }
                  }
                }
              }
            } else if constexpr (std::is_same_v<T, NewConnectionIdFrame>) {
              if (conn) {
                conn->Touch();
                uint64_t ec = 0;
                std::string why;
                if (pkt.packet_type != 0) {
                  // RFC 9000 §12.4: only allowed in 1-RTT packets here.
                  CloseConnectionWithError(conn,
                                           QuicConnection::kProtocolViolation,
                                           "NEW_CONNECTION_ID outside 1-RTT",
                                           0x18);
                } else if (!conn->OnNewConnectionId(f, ec, why)) {
                  CloseConnectionWithError(conn, ec, why, 0x18);
                } else {
                  SendPendingPackets(conn);
                }
              }
            } else if constexpr (std::is_same_v<T, RetireConnectionIdFrame>) {
              if (conn) {
                conn->Touch();
                uint64_t ec = 0;
                std::string why;
                if (pkt.packet_type != 0) {
                  CloseConnectionWithError(conn,
                                           QuicConnection::kProtocolViolation,
                                           "RETIRE_CONNECTION_ID outside 1-RTT",
                                           0x19);
                } else if (!conn->OnRetireConnectionId(f, pkt.connection_id,
                                                       ec, why)) {
                  CloseConnectionWithError(conn, ec, why, 0x19);
                } else {
                  SendPendingPackets(conn);
                }
              }
            } else if constexpr (std::is_same_v<T, MaxStreamsFrame>) {
              if (conn) {
                conn->Touch();
                if (!conn->OnMaxStreams(f)) {
                  CloseConnectionWithError(
                      conn, QuicConnection::kFrameEncodingError,
                      "MAX_STREAMS value exceeds 2^60",
                      f.unidirectional ? 0x13 : 0x12);
                }
              }
            } else if constexpr (std::is_same_v<T, HandshakeDoneFrame>) {
              if (conn) {
                // RFC 9000 §19.20: A client MUST NOT send HANDSHAKE_DONE
                CloseConnectionWithError(conn,
                                         QuicConnection::kProtocolViolation,
                                         "HANDSHAKE_DONE received by server",
                                         0x1e);
              }
            }
          },
          frame);
      // Stop processing once the connection has been closed.
      if (conn && conn->GetState() == ConnectionState::Closed) break;
    }
    if (conn && conn->GetState() != ConnectionState::Closed &&
        pkt.IsAckEliciting())
      SendAck(conn, pkt.packet_type);
  }

  std::shared_ptr<QuicConnection> HandleClientHello(
      const cppudpnet::PeerAddress &peer, const ConnectionId &dest_id,
      const ConnectionId &src_id, const CryptoFrame &cf) {
    auto local_id = internal::GenerateConnectionId(local_cid_len_);
    auto remote_id = src_id;

    // RFC 9001 §5.2: initial keys must be derived from the client's original
    // Destination Connection ID (dest_id), not from the server's generated IDs.
    auto conn = std::make_shared<QuicConnection>(local_id, remote_id, peer,
                                                 true, ssl_ctx_, dest_id,
                                                 alpn_protos_, profile_);
    conn->SetLocalStatelessResetSecret(stateless_reset_secret_);
    conn->SetAutoFlowControl(auto_flow_control_);
    conn->SetState(ConnectionState::Handshaking);

    {
      std::lock_guard<std::mutex> lock(connections_mtx_);
      connections_[local_id] = conn;
      dcid_to_conn_[dest_id] = conn;  // Map original client DCID to this conn
    }

    // Initial packet from client: level 0 (ssl_encryption_initial)
    auto pkts = conn->ProcessCrypto(cf.offset, cf.data, 0);
    for (const auto &pkt : pkts) {
      auto bytes = conn->SerializePacket(pkt);
      conn->AddBytesSent(bytes.size());
      if (!bytes.empty()) listener_.Send(peer, bytes);
    }

    internal::Log(LogSeverity::Info, "QuicServer",
                  "New handshaking connection accepted");
    return conn;
  }

  /**
   * @brief Closes a connection because the peer violated the protocol: sends
   * CONNECTION_CLOSE with a transport error code and removes the connection.
   */
  void CloseConnectionWithError(std::shared_ptr<QuicConnection> conn,
                                uint64_t error_code, const std::string &reason,
                                uint64_t frame_type = 0) {
    // Only one thread performs the close, so CONNECTION_CLOSE and the
    // Closed events are emitted once.
    if (!conn || !conn->TransitionToClosed()) return;
    internal::Log(LogSeverity::Warn, "QuicServer",
                  "Closing connection with error " +
                      std::to_string(error_code) + ": " + reason);
    auto close_pkt = conn->CreateClosePacket(error_code, reason, false,
                                             frame_type);
    auto bytes = conn->SerializePacket(close_pkt);
    if (!bytes.empty()) {
      conn->AddBytesSent(bytes.size());
      listener_.Send(conn->GetPeer(), bytes);
    }
    RemoveConnection(conn->GetLocalConnectionId());

    QuicConnectionEvent ev;
    ev.connection = conn;
    ev.state = ConnectionState::Closed;
    broker_.Publish("connection_events", ev);
    event_broker_.Publish<ConnectionEvent>(
        "connection_events",
        {conn->GetLocalConnectionId(), conn->GetPeer(), ConnectionState::Closed});
  }

  void HandleStreamFrame(std::shared_ptr<QuicConnection> conn,
                         const StreamFrame &frame) {
    if (!conn) return;

    uint64_t error_code = 0;
    std::string reason;
    auto stream = conn->ValidateIncomingStreamFrame(frame, error_code, reason);
    if (!stream) {
      if (error_code != 0) {
        CloseConnectionWithError(conn, error_code, reason,
                                 internal::StreamFrameWireType(frame));
      }
      return;
    }

    bool ok = stream->OnStreamFrame(frame);

    // Send ACK
    SendAck(conn, 0);

    std::vector<uint8_t> data;
    bool is_finished = false;
    if (ok && (stream_data_handler_ || conn->IsAutoFlowControlEnabled())) {
      data = stream->Read(0);
      is_finished = stream->IsFinished();
    }

    if (ok && (!data.empty() || is_finished)) {
      QuicStreamDataEvent ev;
      ev.connection = conn;
      ev.stream_id = frame.stream_id;
      ev.data = data;
      ev.fin = is_finished;
      broker_.Publish("stream_data_events", ev);

      if (conn->IsAutoFlowControlEnabled()) {
        if (!data.empty() || stream->IsFinished()) {
          if (!data.empty()) {
            conn->AddBytesRead(data.size());
          }
          if (stream->ShouldSendMaxStreamData() || stream->IsFinished()) {
            stream->UpdateLastSentMaxRecvOffset();
            MaxStreamDataFrame max_stream;
            max_stream.stream_id = frame.stream_id;
            max_stream.max_stream_data = stream->GetMaxRecvOffset();

            MaxDataFrame max_data;
            max_data.max_data = conn->GetMaxRecvData();

            std::vector<QuicFrame> frames;
            frames.push_back(std::move(max_stream));
            frames.push_back(std::move(max_data));
            auto pkt = conn->CreatePacket(std::move(frames));
            auto bytes = conn->SerializePacket(pkt);
            conn->AddBytesSent(bytes.size());
            if (!bytes.empty()) listener_.Send(conn->GetPeer(), bytes);
          }
        }
      }
    }
  }

  void SendAck(std::shared_ptr<QuicConnection> conn, uint8_t packet_type,
               bool force = false) {
    if (!force && packet_type == 0 &&
        conn->GetPendingAckCount(packet_type) <
            conn->GetProfile().ack_packet_tolerance) {
      return;
    }
    auto ack = conn->GenerateAck(packet_type);
    if (ack.acknowledged_packets.empty()) return;
    std::vector<QuicFrame> frames;
    frames.push_back(std::move(ack));
    auto pkt = conn->CreatePacket(std::move(frames), packet_type);
    auto bytes = conn->SerializePacket(pkt);
    conn->AddBytesSent(bytes.size());
    if (!bytes.empty()) listener_.Send(conn->GetPeer(), bytes);
  }

  void RemoveConnection(const ConnectionId &id) {
    std::lock_guard<std::mutex> lock(connections_mtx_);
    auto it = connections_.find(id);
    if (it != connections_.end()) {
      auto conn = it->second;
      auto cs = conn->GetStats();
      accum_bytes_sent_ += cs.bytes_sent;
      accum_bytes_received_ += cs.bytes_received;
      accum_packets_sent_ += cs.packets_sent;
      accum_packets_received_ += cs.packets_received;
      accum_streams_opened_ += cs.streams_opened;
      accum_streams_closed_ += cs.streams_closed;
      accum_retransmissions_ += cs.retransmissions;
      connections_.erase(it);

      for (auto dcid_it = dcid_to_conn_.begin(); dcid_it != dcid_to_conn_.end();) {
        // Only this connection's entries: nullptr entries are in-progress
        // reservations owned by other threads (released by their guard).
        if (dcid_it->second == conn) {
          dcid_it = dcid_to_conn_.erase(dcid_it);
        } else {
          ++dcid_it;
        }
      }
    }
  }

  void MaintenanceLoopTick() {
    std::vector<std::shared_ptr<QuicConnection>> conns;
    {
      std::lock_guard<std::mutex> lock(connections_mtx_);
      for (auto &[id, conn] : connections_) {
        conns.push_back(conn);
      }
    }

    for (auto &conn : conns) {
      if (conn->GetState() != ConnectionState::Connected &&
          conn->GetState() != ConnectionState::Handshaking)
        continue;

      if (conn->GetState() == ConnectionState::Connected &&
          conn->IsIdle(idle_timeout_)) {
        if (!conn->TransitionToClosed()) continue;  // closed by another thread
        auto close_pkt = conn->CreateClosePacket(0, "Idle timeout");
        auto bytes = conn->SerializePacket(close_pkt);
        if (!bytes.empty()) listener_.Send(conn->GetPeer(), bytes);

        internal::Log(LogSeverity::Info, "QuicServer",
                      "Connection closed due to idle timeout");

        QuicConnectionEvent ev;
        ev.connection = conn;
        ev.state = ConnectionState::Closed;
        broker_.Publish("connection_events", ev);

        event_broker_.Publish<ConnectionEvent>(
            "connection_events", {conn->GetLocalConnectionId(), conn->GetPeer(),
                                  ConnectionState::Closed});

        RemoveConnection(conn->GetLocalConnectionId());
        continue;
      }

      // Flush delayed ACKs
      SendAck(conn, 0, true);

      // Process retransmissions with pacing
      auto retransmits = conn->GetRetransmissions();
      size_t retransmit_burst = 0;
      for (auto &pkt : retransmits) {
        auto bytes = conn->SerializePacket(pkt);
        if (!conn->CanSend(bytes.size())) {
          break;
        }
        conn->AddBytesSent(bytes.size());
        if (!bytes.empty()) listener_.Send(conn->GetPeer(), bytes);
        retransmit_burst++;
        const auto &profile = conn->GetProfile();
        if (profile.pacing_burst_packets > 0 && profile.pacing_delay_us > 0 &&
            retransmit_burst % profile.pacing_burst_packets == 0) {
          PreciseSleep(std::chrono::microseconds(profile.pacing_delay_us));
        }
      }

      // Drain any pending packets that were blocked by congestion control
      SendPendingPackets(conn);
    }
  }

  SSL_CTX *ssl_ctx_ = nullptr;
  std::vector<std::string> alpn_protos_ = {"h3"};
  std::vector<uint8_t> alpn_wire_;
  uint8_t local_cid_len_ = 8;
  std::vector<uint8_t> stateless_reset_secret_ = internal::GenerateRandomBytes(32);
  std::mutex stateless_reset_mtx_;
  std::chrono::steady_clock::time_point last_stateless_reset_time_{};
  bool stateless_reset_sent_ = false;
  cppudpnet::UdpListener listener_;
  cpppubsub::PubSub event_broker_;

  std::atomic<bool> running_{false};
  cpppubsub::PubSub broker_;
  cpppubsub::Worker event_worker_;
  std::unique_ptr<cppasyncworker::WorkerPool> worker_pool_;
  std::shared_ptr<cpppubsub::Subscriber<QuicConnectionEvent>> conn_sub_;
  std::shared_ptr<cpppubsub::Subscriber<QuicStreamDataEvent>> stream_sub_;

  mutable std::mutex connections_mtx_;
  std::unordered_map<ConnectionId, std::shared_ptr<QuicConnection>,
                     ConnectionIdHash>
      connections_;
  // Maps client's original Destination CID -> established connection
  // Needed to route retransmitted Initial packets to the same connection
  std::unordered_map<ConnectionId, std::shared_ptr<QuicConnection>,
                     ConnectionIdHash>
      dcid_to_conn_;

  mutable std::mutex handlers_mtx_;
  std::function<void(std::shared_ptr<QuicConnection>)> connection_handler_;
  std::function<void(std::shared_ptr<QuicConnection>, uint64_t,
                     const std::vector<uint8_t> &, bool)>
      stream_data_handler_;
  std::function<void(int, const std::string &)> error_handler_;
  std::function<void(std::shared_ptr<QuicConnection>)> flow_control_handler_;

  // Accumulated historical stats from closed connections
  uint64_t accum_bytes_sent_ = 0;
  uint64_t accum_bytes_received_ = 0;
  uint64_t accum_packets_sent_ = 0;
  uint64_t accum_packets_received_ = 0;
  uint64_t accum_streams_opened_ = 0;
  uint64_t accum_streams_closed_ = 0;
  uint64_t accum_retransmissions_ = 0;

  std::chrono::milliseconds idle_timeout_{60000};
  CongestionControlAlgorithm cc_algorithm_ = CongestionControlAlgorithm::Cubic;
  bool auto_flow_control_ = true;
  QuicProfile profile_;

 public:
  /**
   * @brief Configures the server's QUIC profile options.
   * @param profile The QuicProfile settings to apply.
   */
  void SetQuicProfile(const QuicProfile &profile) {
    profile_ = profile;
    cc_algorithm_ = profile.cc_algorithm;
    listener_.ApplyProfile(profile.udp_profile);
  }

  /**
   * @brief Gets the server's current QUIC profile configuration.
   * @return QuicProfile.
   */
  const QuicProfile &GetQuicProfile() const { return profile_; }
};

/**
 * @brief TLS configuration options for QuicClient.
 */
struct ClientTlsConfig {
  bool verify_peer = true;
  std::string ca_file;
  std::string ca_path;
  std::string server_name;
};

// ============================================================================
// QUIC Client
// ============================================================================

/**
 * @brief A QUIC client that connects to a server.
 *
 * Uses `UdpSender` internally for UDP transport.
 */
class QuicClient {
 public:
  /**
   * @brief Constructs a new QuicClient with optional TLS configuration.
   * @param tls_config Client TLS configuration (verify_peer = true by default).
   */
  explicit QuicClient(const ClientTlsConfig &tls_config = {}) {
    ssl_ctx_ = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_min_proto_version(ssl_ctx_, TLS1_3_VERSION);
    SSL_CTX_set_quic_method(ssl_ctx_, &internal::quic_method);
    SSL_CTX_set_keylog_callback(ssl_ctx_, internal::QuicKeylogCallback);
    SSL_CTX_set_ciphersuites(ssl_ctx_, "TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384");
    try {
      ApplyTlsConfig(tls_config);
    } catch (...) {
      SSL_CTX_free(ssl_ctx_);
      ssl_ctx_ = nullptr;
      throw;
    }
  }

  /**
   * @brief Configures TLS verification settings.
   */
  void SetTlsConfig(const ClientTlsConfig &tls_config) {
    ApplyTlsConfig(tls_config);
  }

  /**
   * @brief Returns current TLS verification settings.
   */
  const ClientTlsConfig &GetTlsConfig() const {
    return tls_config_;
  }

  /**
   * @brief Configures ALPN protocol list for incoming connection negotiation.
   * @param protos List of ALPN protocol strings.
   */
  void SetAlpnProtos(const std::vector<std::string> &protos) {
    alpn_protos_ = protos;
  }

  /**
   * @brief Configures whether the client accepts self-signed server
   * certificates.
   *
   * By default, peer certificates are verified (verify_peer = true). Set allow = true
   * to accept self-signed certificates without verification.
   */
  void SetAllowSelfSigned(bool allow) {
    ClientTlsConfig config = tls_config_;
    config.verify_peer = !allow;
    // Re-apply the full config so re-enabling verification also loads the
    // configured or default trust store.
    ApplyTlsConfig(config);
  }

  /**
   * @brief Applies TLS verification settings.
   * @throws std::runtime_error if the CA file/path cannot be loaded.
   */
  void ApplyTlsConfig(const ClientTlsConfig &config) {
    if (config.verify_peer) {
      // Build a fresh trust store and install it only once it has loaded, so
      // CAs from a previous config stop being trusted and a failed update
      // leaves the current store untouched.
      X509_STORE *store = X509_STORE_new();
      if (!store) {
        throw std::runtime_error("Failed to allocate X509 trust store");
      }
      if (!config.ca_file.empty() || !config.ca_path.empty()) {
        const char *ca_file = config.ca_file.empty() ? nullptr : config.ca_file.c_str();
        const char *ca_path = config.ca_path.empty() ? nullptr : config.ca_path.c_str();
        if (X509_STORE_load_locations(store, ca_file, ca_path) != 1) {
          X509_STORE_free(store);
          ERR_clear_error();
          throw std::runtime_error(
              "Failed to load CA certificates from " +
              (config.ca_file.empty() ? config.ca_path : config.ca_file));
        }
      } else if (X509_STORE_set_default_paths(store) != 1) {
        ERR_clear_error();
        internal::Log(LogSeverity::Warn, "QuicClient",
                      "Failed to load default CA verify paths");
      }
      SSL_CTX_set_cert_store(ssl_ctx_, store);  // takes ownership
      SSL_CTX_set_verify(ssl_ctx_, SSL_VERIFY_PEER, nullptr);
    } else {
      SSL_CTX_set_verify(ssl_ctx_, SSL_VERIFY_NONE, nullptr);
    }
    tls_config_ = config;
  }

  /**
   * @brief Allows developer to configure custom certificate and private key for
   * client-auth.
   * @param cert_path Path to PEM certificate chain file.
   * @param key_path Path to PEM private key file.
   */
  void SetCertificate(const std::string &cert_path,
                      const std::string &key_path) {
    if (SSL_CTX_use_certificate_chain_file(ssl_ctx_, cert_path.c_str()) <= 0) {
      throw std::runtime_error("Failed to load certificate chain file: " +
                               cert_path);
    }
    if (SSL_CTX_use_PrivateKey_file(ssl_ctx_, key_path.c_str(),
                                    SSL_FILETYPE_PEM) <= 0) {
      throw std::runtime_error("Failed to load private key file: " + key_path);
    }
    if (SSL_CTX_check_private_key(ssl_ctx_) <= 0) {
      throw std::runtime_error(
          "Private key does not match the certificate public key");
    }
  }

  /**
   * @brief Sets the handler for incoming stream data from the server.
   */
  void SetStreamDataHandler(
      std::function<void(uint64_t stream_id, const std::vector<uint8_t> &data,
                         bool fin)>
          handler) {
    std::lock_guard<std::mutex> lock(handlers_mtx_);
    stream_data_handler_ = std::move(handler);
  }

  /**
   * @brief Sets the error handler callback.
   */
  void SetErrorHandler(
      std::function<void(int error_code, const std::string &message)> handler) {
    std::lock_guard<std::mutex> lock(handlers_mtx_);
    error_handler_ = std::move(handler);
    sender_.SetErrorHandler(handler);
  }

  /**
   * @brief Sets the handler for flow-control updates.
   */
  void SetFlowControlHandler(std::function<void()> handler) {
    std::lock_guard<std::mutex> lock(handlers_mtx_);
    flow_control_handler_ = std::move(handler);
  }

  /**
   * @brief Starts the client's underlying transport.
   * @throws std::runtime_error if already started.
   */
  void Start() {
    bool expected = false;
    if (!running_.compare_exchange_strong(expected, true)) {
      throw std::runtime_error("QuicClient already started");
    }

    worker_pool_ = std::make_unique<cppasyncworker::WorkerPool>(
        1, 0, [this](const std::exception_ptr &ex) {
          try {
            if (ex) std::rethrow_exception(ex);
          } catch (const std::exception &e) {
            try {
              if (error_handler_) error_handler_(0, e.what());
            } catch (const std::exception &cb_e) {
              internal::Log(LogSeverity::Error, "QuicClient",
                            std::string("error_handler threw: ") + cb_e.what());
            } catch (...) {
              internal::Log(LogSeverity::Error, "QuicClient",
                            "error_handler threw unknown exception");
            }
          } catch (...) {
            try {
              if (error_handler_)
                error_handler_(0, "Unknown exception in worker pool");
            } catch (const std::exception &cb_e) {
              internal::Log(LogSeverity::Error, "QuicClient",
                            std::string("error_handler threw: ") + cb_e.what());
            } catch (...) {
              internal::Log(LogSeverity::Error, "QuicClient",
                            "error_handler threw unknown exception");
            }
          }
        });

    stream_sub_ = broker_.Subscribe<QuicStreamDataEvent>("stream_data_events");
    event_worker_.AddSubscription(
        stream_sub_, [this](const QuicStreamDataEvent &ev) {
          try {
            if (stream_data_handler_) {
              stream_data_handler_(ev.stream_id, ev.data, ev.fin);
            }
          } catch (const std::exception &e) {
            internal::Log(LogSeverity::Error, "QuicClient",
                          std::string("stream_data_handler threw: ") + e.what());
          } catch (...) {
            internal::Log(LogSeverity::Error, "QuicClient",
                          "stream_data_handler threw unknown exception");
          }
        });

    event_worker_.SetTickCallback(std::chrono::milliseconds(10),
                                  [this]() { MaintenanceLoopTick(); });

    sender_.Bind(0);

    sender_.SetDataHandler([this](const cppudpnet::PeerAddress &peer,
                                  const std::vector<uint8_t> &data) {
      auto packets = QuicPacket::SplitCoalescedPackets(data);
      for (const auto &pkt_bytes : packets) {
        HandleIncomingPacket(peer, pkt_bytes);
      }
    });

    sender_.SetErrorHandler([this](int code, const std::string &msg) {
      internal::Log(LogSeverity::Error, "QuicClient",
                    msg + " (code: " + std::to_string(code) + ")");
    });

    event_worker_.Start();
    sender_.Start();

    internal::Log(LogSeverity::Info, "QuicClient",
                  "Started on port " + std::to_string(sender_.GetLocalPort()));
  }

  /**
   * @brief Stops the client.
   */
  void Stop() {
    if (!running_.exchange(false)) {
      return;
    }

    event_worker_.Stop();

    std::shared_ptr<QuicConnection> conn;
    {
      std::lock_guard<std::mutex> lock(connection_mtx_);
      conn = std::move(connection_);
      connection_.reset();
    }

    // Send close to connection if active
    if (conn && conn->GetState() == ConnectionState::Connected) {
      auto close_pkt =
          conn->CreateClosePacket(0, "Client shutting down");
      auto bytes = conn->SerializePacket(close_pkt);
      if (!bytes.empty()) sender_.Send(server_address_, bytes);
      conn->SetState(ConnectionState::Closed);
    }

    sender_.Stop();
    internal::Log(LogSeverity::Info, "QuicClient", "Stopped");
  }

  ~QuicClient() {
    Stop();
    if (ssl_ctx_) {
      SSL_CTX_free(ssl_ctx_);
      ssl_ctx_ = nullptr;
    }
  }

  QuicClient(const QuicClient &) = delete;
  QuicClient &operator=(const QuicClient &) = delete;

  /**
   * @brief Connects to a QUIC server.
   * @param host The server hostname or IP address.
   * @param port The server port.
   * @param timeout_ms Timeout in milliseconds for the handshake.
   * @return true if the handshake completed successfully.
   */
  bool Connect(const std::string &host, uint16_t port,
               uint32_t timeout_ms = 5000) {
    if (!running_.load()) {
      throw std::runtime_error("QuicClient not started");
    }

    server_address_ = {host, port};
    auto local_id = internal::GenerateConnectionId();
    auto remote_id = internal::GenerateConnectionId();  // Generate randomly for
                                                        // Initial keys!

    std::string sni_host = !tls_config_.server_name.empty() ? tls_config_.server_name : host;
    auto new_conn = std::make_shared<QuicConnection>(
        local_id, remote_id, server_address_, false, ssl_ctx_, ConnectionId{},
        alpn_protos_, profile_, sni_host);
    new_conn->SetAutoFlowControl(auto_flow_control_);
    new_conn->SetState(ConnectionState::Handshaking);
    {
      std::lock_guard<std::mutex> lock(connection_mtx_);
      connection_ = new_conn;
    }

    auto pkts = new_conn->ProcessCrypto(0, {}, 0);
    for (const auto &pkt : pkts) {
      auto bytes = new_conn->SerializePacket(pkt);
      if (pkt.packet_type == 1 && !bytes.empty() && bytes.size() < 1200) {
        bytes.resize(1200, 0x00);
      }
      new_conn->AddBytesSent(bytes.size());
      if (!bytes.empty()) sender_.Send(host, port, bytes);
    }

    internal::Log(
        LogSeverity::Info, "QuicClient",
        "Sending ClientHello to " + host + ":" + std::to_string(port));

    // Wait for handshake completion using PubSub selector
    auto sub = broker_.Subscribe<QuicConnectionEvent>("connection_events");
    cpppubsub::Selector selector;
    bool completed = false;
    selector.Add(sub, [&](const QuicConnectionEvent &ev) {
      if (ev.state == ConnectionState::Connected) {
        completed = true;
      }
    });

    auto start = std::chrono::steady_clock::now();
    while (!completed &&
           new_conn->GetState() == ConnectionState::Handshaking) {
      auto elapsed = std::chrono::steady_clock::now() - start;
      auto rem = std::chrono::milliseconds(timeout_ms) -
                 std::chrono::duration_cast<std::chrono::milliseconds>(elapsed);
      if (rem.count() <= 0) break;
      selector.WaitFor(rem);
    }

    if (!completed || new_conn->GetState() != ConnectionState::Connected) {
      if (new_conn->GetState() == ConnectionState::Handshaking) {
        internal::Log(LogSeverity::Error, "QuicClient", "Handshake timed out");
        new_conn->SetState(ConnectionState::Closed);
      }
      return false;
    }

    return true;
  }

  /**
   * @brief Disconnects from the server.
   */
  void Disconnect() {
    auto conn = GetConnection();
    if (!conn || conn->GetState() != ConnectionState::Connected) {
      return;
    }

    auto close_pkt = conn->CreateClosePacket(0, "Client disconnect");
    auto bytes = conn->SerializePacket(close_pkt);
    conn->AddBytesSent(bytes.size());
    if (!bytes.empty()) sender_.Send(server_address_, bytes);
    conn->SetState(ConnectionState::Closed);

    internal::Log(LogSeverity::Info, "QuicClient", "Disconnected");
  }

  /**
   * @brief Gets or creates a stream on the current connection.
   */
  std::shared_ptr<QuicStream> GetOrCreateStream(uint64_t stream_id) {
    auto conn = GetConnection();
    if (!conn) return nullptr;
    return conn->GetOrCreateStream(stream_id);
  }

  /**
   * @brief Allocates a new stream ID.
   */
  uint64_t OpenStream(bool bidirectional = true) {
    auto conn = GetConnection();
    if (!conn) {
      throw std::runtime_error("Not connected");
    }
    uint64_t id = conn->AllocateStreamId(bidirectional);
    conn->GetOrCreateStream(id);
    return id;
  }

  /**
   * @brief Sets the congestion control algorithm to use for the connection.
   */
  void SetCongestionControlAlgorithm(CongestionControlAlgorithm algorithm) {
    cc_algorithm_ = algorithm;
    auto conn = GetConnection();
    if (conn) {
      conn->SetCongestionControlAlgorithm(algorithm);
    }
  }

  /**
   * @brief Configures automatic flow-control updates.
   * @param enable True to automatically send MAX_DATA/MAX_STREAM_DATA updates.
   */
  void SetAutoFlowControl(bool enable) {
    auto_flow_control_ = enable;
    auto conn = GetConnection();
    if (conn) {
      conn->SetAutoFlowControl(enable);
    }
  }

  /**
   * @brief Sends all packets currently queued in the connection.
   */
  void SendPendingPackets() {
    auto conn = GetConnection();
    if (!conn) return;
    size_t burst_count = 0;
    std::vector<QuicFrame> frames;
    while (conn->PopPendingPacketIfSendable(1200, frames)) {
      uint8_t pkt_type = 0;
      auto pkt = conn->CreatePacket(std::move(frames), pkt_type);
      auto bytes = conn->SerializePacket(pkt);
      conn->AddBytesSent(bytes.size());

      cppudpnet::PeerAddress dest = server_address_;
      if (!conn->IsPathValidated() &&
          conn->IsChallengePending()) {
        dest = conn->GetCandidatePeer();
      }
      if (!bytes.empty()) sender_.Send(dest, bytes);
      burst_count++;
      const auto &profile = conn->GetProfile();
      if (profile.pacing_burst_packets > 0 && profile.pacing_delay_us > 0 &&
          burst_count % profile.pacing_burst_packets == 0) {
        PreciseSleep(std::chrono::microseconds(profile.pacing_delay_us));
      }
    }
  }

  /**
   * @brief Sends data on a stream.
   * @param stream_id ID of the stream to send data on.
   * @param data Byte payload to send.
   * @param fin True if this is the final data for the stream.
   */
  void SendOnStream(uint64_t stream_id, const std::vector<uint8_t> &data,
                    bool fin = false) {
    auto conn = GetConnection();
    if (!conn ||
        (conn->GetState() != ConnectionState::Connected &&
         conn->GetState() != ConnectionState::Handshaking)) {
      return;
    }

    auto stream = conn->GetOrCreateStream(stream_id);
    stream->AppendWriteData(data, fin);
    conn->GenerateStreamPackets();
    SendPendingPackets();
  }

  /**
   * @brief Sends string data on a stream.
   */
  void SendOnStream(uint64_t stream_id, const std::string &data,
                    bool fin = false) {
    std::vector<uint8_t> bytes(data.begin(), data.end());
    SendOnStream(stream_id, bytes, fin);
  }

  /**
   * @brief Non-blocking backpressure check. Returns true if the stream has
   * enough flow-control budget to send @p bytes without blocking.
   *
   * Use this to implement application-level backpressure: if CanSendOnStream
   * returns false, the stream's flow-control window is exhausted and you
   * should wait for a MaxStreamData update before queuing more data.
   */
  bool CanSendOnStream(uint64_t stream_id, size_t bytes) const {
    auto conn = GetConnection();
    if (!conn) return false;
    auto stream = conn->GetStream(stream_id);
    if (!stream) return false;

    // Check stream-level flow control
    if (stream->GetSendOffset() + bytes > stream->GetMaxSendOffset()) {
      return false;
    }

    // Check connection-level flow control
    if (conn->GetTotalStreamBytesSent() + bytes >
        conn->GetMaxSendData()) {
      return false;
    }

    return true;
  }

  /**
   * @brief Returns the current connection, or nullptr.
   */
  std::shared_ptr<QuicConnection> GetConnection() const {
    std::lock_guard<std::mutex> lock(connection_mtx_);
    return connection_;
  }

  /**
   * @brief Switches to a fresh connection ID from the server and retires the
   * old one (RFC 9000 §5.1.2), e.g. after the client's network changed.
   * @return False if not connected or the server supplied no spare ID.
   */
  bool RotateConnectionId() {
    auto conn = GetConnection();
    if (!conn || conn->GetState() != ConnectionState::Connected ||
        !conn->RotateRemoteConnectionId()) {
      return false;
    }
    SendPendingPackets();
    return true;
  }

  /**
   * @brief Initiates an RFC 9001 §6 key update on the active connection.
   * @param send_ping If true, immediately sends an ACK-eliciting PING packet
   * protected with the new keys to trigger peer rotation and acknowledgment.
   */
  bool InitiateKeyUpdate(bool send_ping = true) {
    auto conn = GetConnection();
    if (!conn || !conn->InitiateKeyUpdate()) {
      return false;
    }
    if (send_ping) {
      auto ping_pkt = conn->CreatePingPacket();
      auto bytes = conn->SerializePacket(ping_pkt);
      conn->AddBytesSent(bytes.size());
      if (!bytes.empty()) sender_.Send(server_address_, bytes);
    }
    return true;
  }

  /**
   * @brief Returns the current 1-RTT Key Phase bit of the active connection.
   */
  bool GetKeyPhase() const {
    auto conn = GetConnection();
    return conn ? conn->GetKeyPhase() : false;
  }

  /**
   * @brief Returns the number of completed 1-RTT key updates.
   */
  uint64_t GetKeyUpdateCount() const {
    auto conn = GetConnection();
    return conn ? conn->GetKeyUpdateCount() : 0;
  }

  /**
   * @brief Returns connection state.
   */
  ConnectionState GetConnectionState() const {
    auto conn = GetConnection();
    if (!conn) return ConnectionState::Closed;
    return conn->GetState();
  }

  /**
   * @brief Returns statistics for the current connection.
   */
  QuicStats GetStats() const {
    auto conn = GetConnection();
    if (!conn) return {};
    return conn->GetStats();
  }

  /**
   * @brief Gets the locally bound port.
   */
  uint16_t GetLocalPort() const { return sender_.GetLocalPort(); }

  void SetLocalCidLength(uint8_t len) {
    local_cid_len_ = (len >= 1 && len <= 20) ? len : 8;
  }
  uint8_t GetLocalCidLength() const { return local_cid_len_; }

  /**
   * @brief Sets the receive buffer size.
   */
  void SetRecvBufferSize(int size) { sender_.SetRecvBufferSize(size); }

  /**
   * @brief Sets the send buffer size.
   */
  void SetSendBufferSize(int size) { sender_.SetSendBufferSize(size); }

 private:
  void HandleIncomingPacket(
      const cppudpnet::PeerAddress &peer,
      const std::vector<std::vector<uint8_t>>::value_type &data) {
    auto conn = GetConnection();
    ConnectionId conn_id;
    bool is_short = !data.empty() && !(data[0] & 0x80);
    if (is_short && conn) {
      uint8_t len = conn->GetLocalConnectionId().length;
      if (data.size() >= 1 + len) {
        conn_id.length = len;
        std::memcpy(conn_id.data, data.data() + 1, len);
      } else {
        return;
      }
    } else {
      if (!QuicPacket::PeekConnectionId(data, conn_id, local_cid_len_)) {
        return;
      }
    }

    if (is_short && conn && !conn->IsLocalConnectionId(conn_id)) {
      // Not addressed to one of our active connection IDs (e.g. one the
      // server retired): only a stateless reset can legitimately look so.
      if (conn->IsStatelessReset(data)) {
        internal::Log(LogSeverity::Info, "QuicClient",
                      "Stateless Reset received from server! Closing connection.");
        conn->SetState(ConnectionState::Closed);
      }
      return;
    }

    QuicPacket pkt;
    if (conn) {
      bool was_buffered = false;
      if (!conn->DeserializePacket(data, pkt, was_buffered)) {
        if (was_buffered) return;  // Suppress warning, wait for replay
        {
          // Compare against the token the server advertised in its
          // stateless_reset_token transport parameter (RFC 9000 §10.3.1).
          if (conn->IsStatelessReset(data)) {
            internal::Log(
                LogSeverity::Info, "QuicClient",
                "Stateless Reset received from server! Closing connection.");
            conn->SetState(ConnectionState::Closed);
            return;
          }
        }
        internal::Log(LogSeverity::Warn, "QuicClient",
                      "Failed to deserialize packet from server");
        return;
      }
      conn->RecordReceivedPacket(pkt.packet_number, pkt.packet_type,
                                        pkt.IsAckEliciting());
    } else {
      // Derive Initial keys to decrypt Server Initial packet
      std::vector<uint8_t> temp_read_key;
      std::vector<uint8_t> temp_read_iv;
      std::vector<uint8_t> temp_read_hp;
      std::vector<uint8_t> temp_write_key;
      std::vector<uint8_t> temp_write_iv;
      std::vector<uint8_t> temp_write_hp;
      internal::DeriveInitialKeys(conn_id, false, temp_read_key, temp_read_iv,
                                  temp_read_hp, temp_write_key, temp_write_iv,
                                  temp_write_hp);

      if (!QuicPacket::Deserialize(data, pkt, &temp_read_key, &temp_read_iv,
                                   &temp_read_hp)) {
        internal::Log(LogSeverity::Warn, "QuicClient",
                      "Failed to deserialize Initial packet from server");
        return;
      }
      if (conn) {
        conn->RecordReceivedPacket(pkt.packet_number, pkt.packet_type,
                                          pkt.IsAckEliciting());
      }
    }

    for (const auto &frame : pkt.frames) {
      std::visit(
          [this, conn, &pkt, &peer](auto &&f) {
            using T = std::decay_t<decltype(f)>;

            if constexpr (std::is_same_v<T, CryptoFrame>) {
              if (conn) {
                // Server source connection ID is updated in the connection only
                // during handshake
                if (conn->GetState() == ConnectionState::Handshaking &&
                    pkt.packet_type == 1 &&
                    !pkt.source_connection_id.IsZero()) {
                  conn->SetRemoteConnectionId(pkt.source_connection_id);
                }

                auto pkts = conn->ProcessCrypto(
                    f.offset, f.data,
                    pkt.packet_type == 2 ? 2 : (pkt.packet_type == 0 ? 3 : 0));
                for (const auto &pkt_out : pkts) {
                  auto bytes = conn->SerializePacket(pkt_out);
                  if (pkt_out.packet_type == 1 && !bytes.empty() && bytes.size() < 1200) {
                    bytes.resize(1200, 0x00);
                  }
                  conn->AddBytesSent(bytes.size());
                  if (!bytes.empty()) sender_.Send(server_address_, bytes);
                }

                uint64_t hs_error = 0;
                std::string hs_reason;
                if (conn->TakePendingCloseError(hs_error, hs_reason)) {
                  CloseConnectionWithError(conn, hs_error, hs_reason);
                  return;
                }

                auto crypto_ctx = conn->GetCryptoContext();
                if (crypto_ctx && crypto_ctx->handshake_complete &&
                    conn->GetState() == ConnectionState::Handshaking) {
                  conn->SetState(ConnectionState::Connected);
                  internal::Log(LogSeverity::Info, "QuicClient",
                                "Handshake complete. Connected to server");
                  // Give the server spare connection IDs (RFC 9000 §5.1.1).
                  conn->IssueConnectionIds();
                  SendPendingPackets();

                  QuicConnectionEvent ev;
                  ev.connection = conn;
                  ev.state = ConnectionState::Connected;
                  broker_.Publish("connection_events", ev);

                  // Drain and replay any buffered raw 1-RTT packets now that
                  // 1-RTT keys are ready
                  auto pending = conn->DrainPending1RawPackets();
                  for (const auto &raw_pkt : pending) {
                    HandleIncomingPacket(peer, raw_pkt);
                  }
                }
              }
            } else if constexpr (std::is_same_v<T, StreamFrame>) {
              if (conn) {
                conn->Touch();
                conn->AddBytesReceived(f.data.size());

                uint64_t error_code = 0;
                std::string reason;
                auto stream =
                    conn->ValidateIncomingStreamFrame(f, error_code, reason);
                if (!stream) {
                  if (error_code != 0) {
                    CloseConnectionWithError(conn, error_code, reason,
                                             internal::StreamFrameWireType(f));
                  }
                  return;
                }

                bool ok = stream->OnStreamFrame(f);

                // Send ACK
                SendAck(0);

                std::vector<uint8_t> data;
                bool is_finished = false;
                if (ok && (stream_data_handler_ ||
                           conn->IsAutoFlowControlEnabled())) {
                  data = stream->Read(0);
                  is_finished = stream->IsFinished();
                }

                if (ok && (!data.empty() || is_finished)) {
                  QuicStreamDataEvent ev;
                  ev.connection = conn;
                  ev.stream_id = f.stream_id;
                  ev.data = data;
                  ev.fin = is_finished;
                  broker_.Publish("stream_data_events", ev);

                  if (ok && conn->IsAutoFlowControlEnabled()) {
                    if (!data.empty() || is_finished) {
                      if (!data.empty()) {
                        conn->AddBytesRead(data.size());
                      }
                      if (stream->ShouldSendMaxStreamData() || is_finished) {
                        stream->UpdateLastSentMaxRecvOffset();
                        MaxStreamDataFrame max_stream;
                        max_stream.stream_id = f.stream_id;
                        max_stream.max_stream_data = stream->GetMaxRecvOffset();

                        MaxDataFrame max_data;
                        max_data.max_data = conn->GetMaxRecvData();

                        std::vector<QuicFrame> frames;
                        frames.push_back(std::move(max_stream));
                        frames.push_back(std::move(max_data));
                        auto pkt_out =
                            conn->CreatePacket(std::move(frames));
                        auto bytes = conn->SerializePacket(pkt_out);
                        conn->AddBytesSent(bytes.size());
                        if (!bytes.empty()) sender_.Send(server_address_, bytes);
                      }
                    }
                  }
                }
              }
            } else if constexpr (std::is_same_v<T, AckFrame>) {
              if (conn) {
                conn->Touch();
                conn->ProcessAck(f);
                conn->GenerateStreamPackets();
                SendPendingPackets();
                if (flow_control_handler_) {
                  try {
                    flow_control_handler_();
                  } catch (const std::exception &e) {
                    internal::Log(LogSeverity::Error, "QuicClient",
                                  std::string("flow_control_handler threw: ") + e.what());
                  } catch (...) {
                    internal::Log(LogSeverity::Error, "QuicClient",
                                  "flow_control_handler threw unknown exception");
                  }
                }
              }
            } else if constexpr (std::is_same_v<T, PingFrame>) {
              if (conn) {
                conn->Touch();
                SendAck(pkt.packet_type);
              }
            } else if constexpr (std::is_same_v<T, ConnectionCloseFrame>) {
              if (conn) {
                conn->SetState(ConnectionState::Closed);
                internal::Log(LogSeverity::Info, "QuicClient",
                              "Connection closed by server");
              }
            } else if constexpr (std::is_same_v<T, ResetStreamFrame>) {
              if (conn) {
                conn->Touch();
                uint64_t error_code = 0;
                std::string reason;
                auto stream = conn->ValidateResetStream(f, error_code, reason);
                if (stream) {
                  stream->Reset(f.error_code);
                } else if (error_code != 0) {
                  CloseConnectionWithError(conn, error_code, reason, 0x04);
                }
              }
            } else if constexpr (std::is_same_v<T, PathChallengeFrame>) {
              if (conn) {
                conn->Touch();
                PathResponseFrame resp;
                std::memcpy(resp.data, f.data, 8);
                auto pkt_out = conn->CreatePacket({resp});
                auto bytes = conn->SerializePacket(pkt_out);
                conn->AddBytesSent(bytes.size());
                if (!bytes.empty()) sender_.Send(peer, bytes);
              }
            } else if constexpr (std::is_same_v<T, PathResponseFrame>) {
              if (conn) {
                conn->Touch();
                uint8_t pending[8];
                conn->GetPendingChallenge(pending);
                if (conn->IsChallengePending() &&
                    std::memcmp(pending, f.data, 8) == 0) {
                  conn->ClearPendingChallenge();
                  conn->SetPathValidated(true);
                  conn->SetPeer(peer);
                }
              }
            } else if constexpr (std::is_same_v<T, StopSendingFrame>) {
              if (conn) {
                conn->Touch();
                auto stream = conn->GetStream(f.stream_id);
                if (stream) {
                  stream->Reset(f.error_code);
                  ResetStreamFrame reset;
                  reset.stream_id = f.stream_id;
                  reset.error_code = f.error_code;
                  reset.final_size = stream->GetSendOffset();
                  auto pkt_out = conn->CreatePacket({reset});
                  auto bytes = conn->SerializePacket(pkt_out);
                  conn->AddBytesSent(bytes.size());
                  if (!bytes.empty()) sender_.Send(server_address_, bytes);
                }
              }
            } else if constexpr (std::is_same_v<T, MaxDataFrame>) {
              if (conn) {
                conn->Touch();
                conn->SetMaxSendData(f.max_data);
                conn->GenerateStreamPackets();
                SendPendingPackets();
                if (flow_control_handler_) {
                  (void)worker_pool_->Enqueue([this]() {
                    try {
                      flow_control_handler_();
                    } catch (const std::exception &e) {
                      internal::Log(LogSeverity::Error, "QuicClient",
                                    std::string("flow_control_handler threw: ") + e.what());
                    } catch (...) {
                      internal::Log(LogSeverity::Error, "QuicClient",
                                    "flow_control_handler threw unknown exception");
                    }
                  });
                }
              }
            } else if constexpr (std::is_same_v<T, MaxStreamDataFrame>) {
              if (conn) {
                conn->Touch();
                auto stream = conn->GetStream(f.stream_id);
                if (stream) {
                  stream->SetMaxSendOffset(f.max_stream_data);
                  conn->GenerateStreamPackets();
                  SendPendingPackets();
                  if (flow_control_handler_) {
                    (void)worker_pool_->Enqueue([this]() {
                      try {
                        flow_control_handler_();
                      } catch (const std::exception &e) {
                        internal::Log(LogSeverity::Error, "QuicClient",
                                      std::string("flow_control_handler threw: ") + e.what());
                      } catch (...) {
                        internal::Log(LogSeverity::Error, "QuicClient",
                                      "flow_control_handler threw unknown exception");
                      }
                    });
                  }
                }
              }
            } else if constexpr (std::is_same_v<T, NewConnectionIdFrame>) {
              if (conn) {
                conn->Touch();
                uint64_t ec = 0;
                std::string why;
                if (pkt.packet_type != 0) {
                  // RFC 9000 §12.4: only allowed in 1-RTT packets here.
                  CloseConnectionWithError(conn,
                                           QuicConnection::kProtocolViolation,
                                           "NEW_CONNECTION_ID outside 1-RTT",
                                           0x18);
                } else if (!conn->OnNewConnectionId(f, ec, why)) {
                  CloseConnectionWithError(conn, ec, why, 0x18);
                } else {
                  SendPendingPackets();
                }
              }
            } else if constexpr (std::is_same_v<T, RetireConnectionIdFrame>) {
              if (conn) {
                conn->Touch();
                uint64_t ec = 0;
                std::string why;
                if (pkt.packet_type != 0) {
                  CloseConnectionWithError(conn,
                                           QuicConnection::kProtocolViolation,
                                           "RETIRE_CONNECTION_ID outside 1-RTT",
                                           0x19);
                } else if (!conn->OnRetireConnectionId(f, pkt.connection_id,
                                                       ec, why)) {
                  CloseConnectionWithError(conn, ec, why, 0x19);
                } else {
                  SendPendingPackets();
                }
              }
            } else if constexpr (std::is_same_v<T, MaxStreamsFrame>) {
              if (conn) {
                conn->Touch();
                if (!conn->OnMaxStreams(f)) {
                  CloseConnectionWithError(
                      conn, QuicConnection::kFrameEncodingError,
                      "MAX_STREAMS value exceeds 2^60",
                      f.unidirectional ? 0x13 : 0x12);
                }
              }
            } else if constexpr (std::is_same_v<T, HandshakeDoneFrame>) {
              if (conn) {
                conn->Touch();
                if (conn->GetState() == ConnectionState::Handshaking) {
                  conn->SetState(ConnectionState::Connected);
                  internal::Log(
                      LogSeverity::Info, "QuicClient",
                      "Handshake confirmed via HANDSHAKE_DONE frame.");
                }
              }
            }
          },
          frame);
      // Stop processing once the connection has been closed.
      if (conn && conn->GetState() == ConnectionState::Closed) break;
    }
    if (conn && conn->GetState() != ConnectionState::Closed &&
        pkt.IsAckEliciting()) {
      SendAck(pkt.packet_type);
    }
  }

  /**
   * @brief Closes the connection because the server violated the protocol:
   * sends CONNECTION_CLOSE with a transport error code.
   */
  void CloseConnectionWithError(std::shared_ptr<QuicConnection> conn,
                                uint64_t error_code, const std::string &reason,
                                uint64_t frame_type = 0) {
    if (!conn || !conn->TransitionToClosed()) return;
    internal::Log(LogSeverity::Warn, "QuicClient",
                  "Closing connection with error " +
                      std::to_string(error_code) + ": " + reason);
    auto close_pkt = conn->CreateClosePacket(error_code, reason, false,
                                             frame_type);
    auto bytes = conn->SerializePacket(close_pkt);
    if (!bytes.empty()) {
      // RFC 9000 §14.1: datagrams carrying a client Initial are padded.
      if (close_pkt.packet_type == 1 && bytes.size() < 1200) {
        bytes.resize(1200, 0x00);
      }
      conn->AddBytesSent(bytes.size());
      sender_.Send(server_address_, bytes);
    }

    QuicConnectionEvent ev;
    ev.connection = conn;
    ev.state = ConnectionState::Closed;
    broker_.Publish("connection_events", ev);
  }

  void SendAck(uint8_t packet_type, bool force = false) {
    auto conn = GetConnection();
    if (!conn) return;
    if (!force && packet_type == 0 &&
        conn->GetPendingAckCount(packet_type) <
            conn->GetProfile().ack_packet_tolerance) {
      return;
    }
    auto ack = conn->GenerateAck(packet_type);
    if (ack.acknowledged_packets.empty()) return;
    std::vector<QuicFrame> frames;
    frames.push_back(std::move(ack));
    auto pkt = conn->CreatePacket(std::move(frames), packet_type);
    auto bytes = conn->SerializePacket(pkt);
    conn->AddBytesSent(bytes.size());
    if (!bytes.empty()) sender_.Send(server_address_, bytes);
  }

  void MaintenanceLoopTick() {
    auto conn = GetConnection();
    if (!conn ||
        (conn->GetState() != ConnectionState::Connected &&
         conn->GetState() != ConnectionState::Handshaking)) {
      return;
    }

    // Flush delayed ACKs
    SendAck(0, true);

    // Process retransmissions with pacing
    auto retransmits = conn->GetRetransmissions();
    size_t retransmit_burst = 0;
    for (auto &pkt : retransmits) {
      auto bytes = conn->SerializePacket(pkt);
      if (pkt.packet_type == 1 && !bytes.empty() && bytes.size() < 1200) {
        bytes.resize(1200, 0x00);
      }
      if (!conn->CanSend(bytes.size())) {
        break;
      }
      conn->AddBytesSent(bytes.size());
      if (!bytes.empty()) sender_.Send(server_address_, bytes);
      retransmit_burst++;
      const auto &profile = conn->GetProfile();
      if (profile.pacing_burst_packets > 0 && profile.pacing_delay_us > 0 &&
          retransmit_burst % profile.pacing_burst_packets == 0) {
        PreciseSleep(std::chrono::microseconds(profile.pacing_delay_us));
      }
    }

    // Drain any pending packets that were blocked by congestion control
    SendPendingPackets();
  }

  ClientTlsConfig tls_config_;
  SSL_CTX *ssl_ctx_ = nullptr;
  std::vector<std::string> alpn_protos_ = {"h3"};
  uint8_t local_cid_len_ = 8;
  std::vector<uint8_t> stateless_reset_secret_ = internal::GenerateRandomBytes(32);
  cppudpnet::UdpSender sender_;

  std::atomic<bool> running_{false};

  cpppubsub::PubSub broker_;
  cpppubsub::Worker event_worker_;
  std::unique_ptr<cppasyncworker::WorkerPool> worker_pool_;
  std::shared_ptr<cpppubsub::Subscriber<QuicStreamDataEvent>> stream_sub_;

  cppudpnet::PeerAddress server_address_;
  mutable std::mutex connection_mtx_;
  std::shared_ptr<QuicConnection> connection_;

  mutable std::mutex handlers_mtx_;
  std::function<void(uint64_t, const std::vector<uint8_t> &, bool)>
      stream_data_handler_;
  std::function<void(int, const std::string &)> error_handler_;
  std::function<void()> flow_control_handler_;

  CongestionControlAlgorithm cc_algorithm_ = CongestionControlAlgorithm::Cubic;
  bool auto_flow_control_ = true;
  QuicProfile profile_;

 public:
  /**
   * @brief Configures the client's QUIC profile options.
   * @param profile The QuicProfile settings to apply.
   */
  void SetQuicProfile(const QuicProfile &profile) {
    profile_ = profile;
    cc_algorithm_ = profile.cc_algorithm;
    sender_.ApplyProfile(profile.udp_profile);
  }

  /**
   * @brief Gets the client's current QUIC profile configuration.
   * @return QuicProfile.
   */
  const QuicProfile &GetQuicProfile() const { return profile_; }
};

// ============================================================================
// Throughput Tracker
// ============================================================================

/**
 * @brief Sliding-window throughput tracker for QuicServer or QuicClient.
 *
 * Polls stats in the background and computes send/recv throughput
 * over a 1-second sliding window.
 */
template <typename T>
class ThroughputTracker {
 public:
  /**
   * @brief Constructs a new ThroughputTracker.
   * @param target The target object to poll stats from.
   * @param poll_interval The interval at which stats are polled.
   */
  explicit ThroughputTracker(
      T &target,
      std::chrono::milliseconds poll_interval = std::chrono::milliseconds(100))
      : target_(target), poll_interval_(poll_interval) {
    running_.store(true);
    thread_ = std::thread([this]() { PollLoop(); });
  }

  ~ThroughputTracker() {
    running_.store(false);
    poll_cv_.notify_all();
    if (thread_.joinable()) thread_.join();
  }

  ThroughputTracker(const ThroughputTracker &) = delete;
  ThroughputTracker &operator=(const ThroughputTracker &) = delete;

  /**
   * @brief Gets the send throughput calculated over the sliding window.
   * @return Send throughput in bytes per second.
   */
  double GetSendThroughputBytesPerSec() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return send_throughput_;
  }

  /**
   * @brief Gets the receive throughput calculated over the sliding window.
   * @return Receive throughput in bytes per second.
   */
  double GetRecvThroughputBytesPerSec() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return recv_throughput_;
  }

 private:
  struct Sample {
    std::chrono::steady_clock::time_point time;
    uint64_t bytes_sent;
    uint64_t bytes_received;
  };

  void PollLoop() {
    while (running_.load()) {
      auto stats = target_.GetStats();
      auto now = std::chrono::steady_clock::now();

      Sample sample;
      sample.time = now;
      sample.bytes_sent = stats.bytes_sent;
      sample.bytes_received = stats.bytes_received;

      {
        std::lock_guard<std::mutex> lock(mtx_);
        samples_.push_back(sample);

        // Remove samples older than 1 second
        auto cutoff = now - std::chrono::seconds(1);
        while (!samples_.empty() && samples_.front().time < cutoff) {
          samples_.pop_front();
        }

        // Calculate throughput
        if (samples_.size() >= 2) {
          auto &oldest = samples_.front();
          auto &newest = samples_.back();
          double elapsed =
              std::chrono::duration<double>(newest.time - oldest.time).count();
          if (elapsed > 0.0) {
            send_throughput_ =
                (newest.bytes_sent - oldest.bytes_sent) / elapsed;
            recv_throughput_ =
                (newest.bytes_received - oldest.bytes_received) / elapsed;
          }
        }
      }

      // Wait for poll_interval_, but wake immediately when destructor signals
      std::unique_lock<std::mutex> lock(poll_cv_mtx_);
      poll_cv_.wait_for(lock, poll_interval_,
                        [this] { return !running_.load(); });
    }
  }

  T &target_;
  std::chrono::milliseconds poll_interval_;
  std::atomic<bool> running_{false};
  std::thread thread_;
  std::mutex poll_cv_mtx_;
  std::condition_variable poll_cv_;

  mutable std::mutex mtx_;
  std::deque<Sample> samples_;
  double send_throughput_ = 0.0;
  double recv_throughput_ = 0.0;
};

}  // namespace cppquic
