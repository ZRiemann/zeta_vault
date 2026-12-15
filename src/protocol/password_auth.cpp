#include "protocol/password_auth.h"

#include <stdexcept>

#include <zpp/wire/reader.h>
#include <zpp/wire/writer.h>

namespace z::vault::protocol {
namespace {
constexpr std::uint16_t auth_version = 1;
}

std::vector<std::byte> auth_challenge::encode() const {
  std::vector<std::byte> data(sizeof(auth_version) + salt.size() +
                              nonce.size());
  z::wire::writer writer{data};
  if (!writer.write_u16(auth_version) ||
      !writer.write_bytes(std::as_bytes(std::span{salt})) ||
      !writer.write_bytes(nonce) || !writer.complete()) {
    throw std::runtime_error("challenge encoding failed");
  }
  return data;
}

bool auth_challenge::decode(std::span<const std::byte> bytes) noexcept {
  z::wire::reader reader{bytes};
  std::uint16_t format{};
  return reader.read_u16(format) && format == auth_version &&
         reader.read_bytes(std::as_writable_bytes(std::span{salt})) &&
         reader.read_bytes(nonce) && reader.complete();
}

auth_transcript::auth_transcript(const auth_challenge &challenge,
                                 message_type type, std::uint64_t request_id,
                                 std::span<const std::byte> payload) {
  auto bytes = std::as_writable_bytes(std::span{bytes_});
  z::wire::writer writer{bytes.first(bytes.size() - crypto_hash_sha512_BYTES)};
  if (!writer.write_bytes(std::as_bytes(std::span{domain})) ||
      !writer.write_u16(version) ||
      !writer.write_u16(static_cast<std::uint16_t>(type)) ||
      !writer.write_u64(request_id) ||
      !writer.write_bytes(std::as_bytes(std::span{challenge.salt})) ||
      !writer.write_bytes(challenge.nonce) || !writer.complete() ||
      crypto_hash_sha512(
          bytes_.data() + bytes_.size() - crypto_hash_sha512_BYTES,
          reinterpret_cast<const unsigned char *>(payload.data()),
          payload.size()) != 0) {
    throw std::runtime_error("authentication transcript failed");
  }
}

auth_transcript::~auth_transcript() noexcept {
  sodium_memzero(bytes_.data(), bytes_.size());
}

password_key::password_key(std::string_view password, const auth_salt &salt) {
  if (password.empty() || password.size() > maximum_password_size) {
    throw std::invalid_argument("invalid master password length");
  }
  if (crypto_pwhash(key_.data(), key_.size(), password.data(), password.size(),
                    salt.data(), crypto_pwhash_OPSLIMIT_MODERATE,
                    crypto_pwhash_MEMLIMIT_MODERATE,
                    crypto_pwhash_ALG_ARGON2ID13) != 0) {
    clear();
    throw std::runtime_error("authentication key derivation failed");
  }
}

password_key::~password_key() noexcept { clear(); }

void password_key::clear() noexcept {
  sodium_memzero(key_.data(), key_.size());
}

void password_key::sign(const auth_transcript &message,
                        auth_proof &proof) const {
  if (crypto_auth_hmacsha256(reinterpret_cast<unsigned char *>(proof.data()),
                             message.bytes_.data(), message.bytes_.size(),
                             key_.data()) != 0) {
    throw std::runtime_error("authentication proof failed");
  }
}

bool password_key::verify(const auth_transcript &message,
                          std::span<const std::byte> proof) const noexcept {
  return proof.size() == crypto_auth_hmacsha256_BYTES &&
         crypto_auth_hmacsha256_verify(
             reinterpret_cast<const unsigned char *>(proof.data()),
             message.bytes_.data(), message.bytes_.size(), key_.data()) == 0;
}

} // namespace z::vault::protocol
