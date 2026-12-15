#pragma once

#include <array>
#include <chrono>
#include <span>
#include <string_view>

#include <sodium.h>

#include "protocol/protocol.h"

namespace z::vault::protocol {

/** Auth v1 fixes Argon2id parameters independently of the storage header. */
inline constexpr std::size_t maximum_password_size = 4096;
inline constexpr auto challenge_lifetime = std::chrono::seconds{10};
using auth_salt = std::array<unsigned char, crypto_pwhash_SALTBYTES>;
using auth_nonce = std::array<std::byte, 32>;
using auth_proof = std::array<std::byte, crypto_auth_hmacsha256_BYTES>;

/** Versioned challenge with a per-server salt and per-request nonce. */
struct auth_challenge {
  auth_salt salt{};
  auth_nonce nonce{};
  [[nodiscard]] std::vector<std::byte> encode() const;
  [[nodiscard]] bool decode(std::span<const std::byte> bytes) noexcept;
};

/** Exact, domain-separated input to the password proof. */
class auth_transcript {
public:
  auth_transcript(const auth_challenge &challenge, message_type type,
                  std::uint64_t request_id, std::span<const std::byte> payload);
  auth_transcript(const auth_transcript &) = delete;
  auth_transcript &operator=(const auth_transcript &) = delete;
  ~auth_transcript() noexcept;

private:
  friend class password_key;
  static constexpr std::string_view domain = "ZVLT-password-v1";
  static constexpr auto size =
      domain.size() + sizeof(version) + sizeof(message_type) +
      sizeof(std::uint64_t) + crypto_pwhash_SALTBYTES +
      std::tuple_size_v<auth_nonce> + crypto_hash_sha512_BYTES;
  std::array<unsigned char, size> bytes_{};
};

/** Noncopyable key, alive for one client operation or one unlocked server. */
class password_key {
public:
  password_key(std::string_view password, const auth_salt &salt);
  password_key(const password_key &) = delete;
  password_key &operator=(const password_key &) = delete;
  ~password_key() noexcept;
  void clear() noexcept;
  void sign(const auth_transcript &message, auth_proof &proof) const;
  [[nodiscard]] bool verify(const auth_transcript &message,
                            std::span<const std::byte> proof) const noexcept;

private:
  std::array<unsigned char, crypto_auth_hmacsha256_KEYBYTES> key_{};
};

} // namespace z::vault::protocol
