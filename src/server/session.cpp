#include "server/server.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <optional>
#include <stdexcept>
#include <utility>
#include <vector>

#include <sodium.h>

#include "common/io.h"
#include "common/secret_id_pattern.h"
#include "protocol/protocol.h"

namespace z::vault {
namespace {

using protocol::message_type;
using clock_type = std::chrono::steady_clock;

class wipe_guard {
public:
  explicit wipe_guard(std::vector<std::byte> &bytes) noexcept : bytes_(bytes) {}
  wipe_guard(const wipe_guard &) = delete;
  wipe_guard &operator=(const wipe_guard &) = delete;
  ~wipe_guard() noexcept {
    if (!bytes_.empty()) {
      sodium_memzero(bytes_.data(), bytes_.size());
    }
  }

private:
  std::vector<std::byte> &bytes_;
};

/** One validated operation, including any outstanding single-use challenge. */
struct operation {
  message_type type;
  std::string id;
  std::string pattern;
  std::vector<std::byte> value;
  wipe_guard erase{value};

  explicit operation(message_type request) : type(request) {}

  [[nodiscard]] clock_type::time_point deadline() const noexcept {
    return expires_;
  }

  [[nodiscard]] bool awaiting_proof() const noexcept {
    return transcript_.has_value();
  }

  void challenge(const protocol::auth_salt &salt, std::uint64_t request_id,
                 std::span<const std::byte> payload,
                 std::vector<std::byte> &data) {
    protocol::auth_challenge challenge{salt};
    randombytes_buf(challenge.nonce.data(), challenge.nonce.size());
    auto encoded = challenge.encode();
    transcript_.emplace(challenge, type, request_id, payload);
    expires_ = clock_type::now() + protocol::challenge_lifetime;
    data = std::move(encoded);
  }

  [[nodiscard]] bool consume(const protocol::password_key &key,
                             std::span<const std::byte> proof) noexcept {
    const bool valid = transcript_ && clock_type::now() < expires_ &&
                       key.verify(*transcript_, proof);
    transcript_.reset();
    return valid;
  }

  void decode(std::span<const std::byte> payload) {
    std::string diagnostic;
    switch (type) {
    case message_type::put_secret_request:
      if (!protocol::decode_put_request(payload, id, value, diagnostic)) {
        throw std::invalid_argument(diagnostic);
      }
      break;
    case message_type::get_secret_request:
    case message_type::remove_secret_request:
      if (!protocol::decode_id_request(payload, id, diagnostic)) {
        throw std::invalid_argument(diagnostic);
      }
      break;
    case message_type::list_secrets_request:
      if (!protocol::decode_list_request(payload, pattern, diagnostic)) {
        throw std::invalid_argument(diagnostic);
      }
      break;
    case message_type::ping_request:
    case message_type::lock_request:
      if (!payload.empty()) {
        throw std::invalid_argument("request payload must be empty");
      }
      break;
    default:
      throw std::invalid_argument("invalid operation");
    }
  }

private:
  std::optional<protocol::auth_transcript> transcript_;
  clock_type::time_point expires_{clock_type::time_point::max()};
};

struct result {
  zeta_vault_status_t status{ZETA_VAULT_STATUS_OK};
  std::string diagnostic;
  secure_bytes secret;
  std::vector<std::byte> data;
  wipe_guard erase{data};

  void send(int fd, const protocol::frame_header &header) const {
    auto payload = protocol::encode_response(
        status, diagnostic,
        data.empty() ? secret.view() : std::span<const std::byte>{data});
    wipe_guard payload_guard{payload};
    auto response = protocol::encode_frame(protocol::response_type(header.type),
                                           header.request_id, payload);
    wipe_guard response_guard{response};
    std::string error;
    if (!io::write_all(fd, response, error)) {
      throw std::runtime_error(error);
    }
  }
};

void execute(const operation &request, vault_store &store,
             protocol::password_key &auth_key,
             const application_permissions *exemptions, result &response) {
  switch (request.type) {
  case message_type::ping_request:
    break;
  case message_type::put_secret_request:
    store.put(request.id, request.value);
    break;
  case message_type::get_secret_request:
    try {
      response.secret = store.get(request.id);
    } catch (const std::out_of_range &) {
      if (!exemptions || !exemptions->mask_missing(request.id)) {
        throw;
      }
      response.secret = store.synthetic_value(request.id);
    }
    break;
  case message_type::remove_secret_request:
    if (!store.remove(request.id)) {
      throw std::out_of_range("secret not found");
    }
    break;
  case message_type::list_secrets_request: {
    auto ids = store.list();
    std::erase_if(ids, [&](const auto &id) {
      return !matches_secret_id(request.pattern, id) ||
             (exemptions && !exemptions->can_list(id));
    });
    response.data = protocol::encode_id_list(ids);
    break;
  }
  case message_type::lock_request:
    auth_key.clear();
    store.lock();
    break;
  default:
    throw std::invalid_argument("invalid operation");
  }
}

} // namespace

void server::handle_client(int client_fd) {
  const auto *permissions = identify_peer(client_fd);
  std::optional<operation> request;
  std::string diagnostic;
  for (;;) {
    auto deadline =
        request ? request->deadline() : clock_type::time_point::max();
    std::array<std::byte, protocol::header_size> encoded_header{};
    if (!io::read_all(client_fd, encoded_header, diagnostic, deadline)) {
      if (diagnostic == "peer closed the connection" ||
          diagnostic == "request expired") {
        return;
      }
      throw std::runtime_error(diagnostic);
    }
    protocol::frame_header header;
    if (!protocol::decode_header(encoded_header, header, diagnostic)) {
      throw std::runtime_error(diagnostic);
    }
    (void)protocol::response_type(header.type);
    const bool proof = header.type == message_type::auth_proof_request;
    if (!proof) {
      request.reset();
      deadline = clock_type::time_point::max();
    }
    std::vector<std::byte> payload(header.payload_size);
    wipe_guard payload_guard{payload};
    if (!io::read_all(client_fd, payload, diagnostic, deadline)) {
      throw std::runtime_error(diagnostic);
    }

    result response;
    const auto now = clock_type::now();
    if (now >= failure_window_) {
      failed_proofs_ = 0;
    }
    constexpr unsigned maximum_failures = 5;
    try {
      if (proof) {
        if (request && request->consume(auth_key_, payload)) {
          execute(*request, store_, auth_key_, nullptr, response);
        } else {
          if (failed_proofs_ == 0) {
            failure_window_ = now + protocol::challenge_lifetime;
          }
          if (failed_proofs_ < maximum_failures) {
            ++failed_proofs_;
          }
          response.status = ZETA_VAULT_STATUS_ACCESS_DENIED;
          response.diagnostic = "authentication failed";
        }
      } else {
        request.emplace(header.type);
        request->decode(payload);
        if (store_.locked() && header.type != message_type::ping_request) {
          response.status = ZETA_VAULT_STATUS_LOCKED;
          response.diagnostic = "vault is locked";
        } else if (header.type == message_type::ping_request ||
                   (permissions &&
                    permissions->allows(header.type, request->id))) {
          execute(*request, store_, auth_key_, permissions, response);
        } else if (failed_proofs_ >= maximum_failures) {
          response.status = ZETA_VAULT_STATUS_ACCESS_DENIED;
          response.diagnostic = "authentication temporarily limited";
        } else {
          response.status = ZETA_VAULT_STATUS_ACCESS_DENIED;
          response.diagnostic = "master password required";
          request->challenge(salt_, header.request_id, payload, response.data);
        }
      }
    } catch (const std::invalid_argument &error) {
      response.status = ZETA_VAULT_STATUS_INVALID_ARGUMENT;
      response.diagnostic = error.what();
    } catch (const std::out_of_range &error) {
      response.status = ZETA_VAULT_STATUS_NOT_FOUND;
      response.diagnostic = error.what();
    } catch (const std::exception &) {
      response.status = ZETA_VAULT_STATUS_INTERNAL_ERROR;
      response.diagnostic = "vault operation failed";
    }
    if (request && !request->awaiting_proof()) {
      request.reset();
    }
    response.send(client_fd, header);
  }
}

} // namespace z::vault
