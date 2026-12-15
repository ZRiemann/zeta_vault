#pragma once

#include <atomic>
#include <filesystem>
#include <string>
#include <string_view>

#include "protocol/password_auth.h"
#include "server/permission_registry.h"
#include "storage/vault_store.h"

namespace z::vault {

/** Configuration for the local zeta_vault server. */
struct server_config {
  std::filesystem::path vault_path;
  std::string endpoint;
  permission_registry permissions{};
};

/** Single-process local secret service. */
class server {
public:
  /** Opens the vault and derives an independent proof key during startup. */
  server(server_config config, std::string_view password);

  /** Server instances are not copyable. */
  server(const server &) = delete;

  /** Server instances are not copy assignable. */
  server &operator=(const server &) = delete;

  /** Closes the listening socket and removes its filesystem entry. */
  ~server() noexcept;

  /** Runs the accept loop until stop is requested. */
  int run(const std::atomic_bool &stop_requested);

private:
  void open_listener();
  void close_listener() noexcept;
  void handle_client(int client_fd);
  [[nodiscard]] const application_permissions *
  identify_peer(int client_fd) const;

  server_config config_;
  vault_store store_;
  protocol::auth_salt salt_;
  protocol::password_key auth_key_;
  // Shared by all connections of this single-UID, serial server.
  std::chrono::steady_clock::time_point failure_window_{};
  unsigned failed_proofs_{0};
  int listener_{-1};
  bool owns_endpoint_{false};
};

} // namespace z::vault
