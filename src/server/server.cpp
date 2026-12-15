#include "server/server.h"

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <iostream>
#include <stdexcept>
#include <string>
#include <string_view>

#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#include <sodium.h>

#include "common/io.h"

namespace z::vault {
namespace {

constexpr std::size_t unix_path_capacity =
    sizeof(((sockaddr_un *)nullptr)->sun_path);

protocol::auth_salt make_salt() {
  protocol::auth_salt salt{};
  randombytes_buf(salt.data(), salt.size());
  return salt;
}

std::runtime_error system_error(std::string_view operation) {
  return std::runtime_error(std::string{operation} + ": " +
                            std::strerror(errno));
}

sockaddr_un make_address(std::string_view endpoint) {
  sockaddr_un address{};
  address.sun_family = AF_UNIX;
  std::memcpy(address.sun_path, endpoint.data(), endpoint.size());
  address.sun_path[endpoint.size()] = '\0';
  return address;
}

void remove_stale_endpoint(std::string_view endpoint) {
  struct stat metadata{};
  if (::lstat(std::string{endpoint}.c_str(), &metadata) != 0) {
    if (errno == ENOENT) {
      return;
    }
    throw system_error("lstat vault socket");
  }
  if (!S_ISSOCK(metadata.st_mode) || metadata.st_uid != ::geteuid()) {
    throw std::runtime_error(
        "vault endpoint exists but is not a socket owned by this user");
  }

  const int probe = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (probe < 0) {
    throw system_error("create vault endpoint probe");
  }
  const auto address = make_address(endpoint);
  if (::connect(probe, reinterpret_cast<const sockaddr *>(&address),
                sizeof(address)) == 0) {
    (void)::close(probe);
    throw std::runtime_error("vault endpoint is already serving clients");
  }
  const int connect_error = errno;
  (void)::close(probe);
  if (connect_error != ECONNREFUSED && connect_error != ENOENT) {
    errno = connect_error;
    throw system_error("probe vault endpoint");
  }
  if (::unlink(std::string{endpoint}.c_str()) != 0 && errno != ENOENT) {
    throw system_error("remove stale vault socket");
  }
}

} // namespace

server::server(server_config config, std::string_view password)
    : config_(std::move(config)), store_(config_.vault_path, password),
      salt_(make_salt()), auth_key_(password, salt_) {}

server::~server() noexcept { close_listener(); }

int server::run(const std::atomic_bool &stop_requested) {
  open_listener();
  std::cout << "zeta_vault server listening on " << config_.endpoint << '\n';
  while (!stop_requested) {
    pollfd descriptor{listener_, POLLIN, 0};
    const int ready = ::poll(&descriptor, 1, 500);
    if (ready < 0) {
      if (errno == EINTR) {
        continue;
      }
      throw system_error("poll vault listener");
    }
    if (ready == 0) {
      continue;
    }
    const int client = ::accept4(listener_, nullptr, nullptr, SOCK_CLOEXEC);
    if (client < 0) {
      if (errno == EINTR) {
        continue;
      }
      throw system_error("accept vault client");
    }
    std::string timeout_diagnostic;
    if (!io::set_socket_timeout(client, 5000U, timeout_diagnostic)) {
      std::cerr << "vault client timeout setup failed: " << timeout_diagnostic
                << '\n';
      (void)::close(client);
      continue;
    }
    try {
      handle_client(client);
    } catch (const std::exception &exception) {
      std::cerr << "vault client session failed: " << exception.what() << '\n';
    }
    (void)::close(client);
  }
  return 0;
}

void server::open_listener() {
  if (config_.endpoint.empty() ||
      config_.endpoint.size() >= unix_path_capacity) {
    throw std::invalid_argument("Unix socket path is empty or too long");
  }
  io::ensure_private_parent(config_.endpoint);
  remove_stale_endpoint(config_.endpoint);

  listener_ = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (listener_ < 0) {
    throw system_error("create vault listener");
  }
  const auto address = make_address(config_.endpoint);
  if (::bind(listener_, reinterpret_cast<const sockaddr *>(&address),
             sizeof(address)) != 0) {
    close_listener();
    throw system_error("bind vault listener");
  }
  owns_endpoint_ = true;
  if (::chmod(config_.endpoint.c_str(), S_IRUSR | S_IWUSR) != 0) {
    close_listener();
    throw system_error("chmod vault socket");
  }
  if (::listen(listener_, 16) != 0) {
    close_listener();
    throw system_error("listen vault socket");
  }
}

void server::close_listener() noexcept {
  if (listener_ >= 0) {
    (void)::close(listener_);
    listener_ = -1;
  }
  if (!owns_endpoint_ || config_.endpoint.empty()) {
    return;
  }

  struct stat metadata{};
  if (::lstat(config_.endpoint.c_str(), &metadata) == 0 &&
      S_ISSOCK(metadata.st_mode) && metadata.st_uid == ::geteuid()) {
    (void)::unlink(config_.endpoint.c_str());
  }
  owns_endpoint_ = false;
}

const application_permissions *server::identify_peer(int client_fd) const {
  ucred credentials{};
  socklen_t size = sizeof(credentials);
  if (::getsockopt(client_fd, SOL_SOCKET, SO_PEERCRED, &credentials, &size) !=
      0) {
    throw system_error("SO_PEERCRED");
  }
  if (size != sizeof(credentials) || credentials.uid != ::geteuid()) {
    throw std::runtime_error("client UID does not match server UID");
  }
  if (config_.permissions.empty())
    return nullptr;
  return config_.permissions.find(executable_digest(credentials.pid));
}

} // namespace z::vault
