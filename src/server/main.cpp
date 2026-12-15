#include <atomic>
#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>

#include <sodium.h>

#include "common/hidden_input.h"
#include "common/io.h"
#include "server/server.h"

namespace {

static_assert(std::atomic_bool::is_always_lock_free);
std::atomic_bool stop_requested{false};

void handle_signal(int) noexcept { stop_requested = true; }

/** Parsed command-line paths for the server process. */
struct command_line {
  std::string vault_path;
  std::string endpoint;
  std::string permission;
};

void print_usage(std::string_view executable) {
  std::cout
      << "Usage: " << executable
      << " [--vault PATH] [--socket PATH] [--permission PATH] [-h | --help]\n"
      << "Start the local vault server. Enter the master password "
         "interactively.\n\n"
      << "  --vault PATH   Open or create the encrypted vault file.\n"
      << "  --socket PATH  Listen on this Unix socket.\n"
      << "  --permission PATH  Load JSON password exemptions (default: none).\n"
      << "  -h, --help     Show this help and exit.\n\n"
      << "Example: " << executable << " --vault ~/private/vault.bin\n";
}

command_line parse_arguments(int argc, char **argv) {
  const char *vault_path = nullptr;
  const char *endpoint = nullptr;
  const char *permission = nullptr;
  for (int index = 1; index < argc; ++index) {
    const std::string_view argument{argv[index]};
    if (argument == "-h" || argument == "--help") {
      print_usage(argv[0]);
      std::exit(0);
    }
    if (argument == "--vault" || argument == "--socket" ||
        argument == "--permission") {
      if (++index >= argc) {
        throw std::invalid_argument(std::string{argument} +
                                    " requires a value");
      }
      if (argument == "--vault") {
        vault_path = argv[index];
      } else if (argument == "--socket") {
        endpoint = argv[index];
      } else {
        if (permission || argv[index][0] == '\0') {
          throw std::invalid_argument(
              "expected one nonempty --permission path");
        }
        permission = argv[index];
      }
      continue;
    }
    throw std::invalid_argument("unknown argument: " + std::string{argument});
  }
  return {vault_path ? vault_path : z::vault::io::default_vault_path(),
          endpoint ? endpoint : z::vault::io::default_endpoint(),
          permission ? permission : ""};
}

} // namespace

int main(int argc, char **argv) {
  try {
    if (sodium_init() < 0) {
      throw std::runtime_error("libsodium initialization failed");
    }
    const auto options = parse_arguments(argc, argv);
    const bool creating = !std::filesystem::exists(options.vault_path);

    z::vault::server_config config{options.vault_path, options.endpoint};
    if (!options.permission.empty()) {
      config.permissions =
          z::vault::permission_registry::load(options.permission);
    }
    std::unique_ptr<z::vault::server> service;
    {
      auto password = z::vault::prompt_hidden_input(
          creating ? "Create vault master password: "
                   : "Vault master password: ",
          4096, "master password");
      if (creating) {
        auto confirmation = z::vault::prompt_hidden_input(
            "Confirm vault master password: ", 4096, "master password");
        const bool matches =
            password.size() == confirmation.size() &&
            (password.empty() ||
             sodium_memcmp(password.bytes().data(), confirmation.bytes().data(),
                           password.size()) == 0);
        if (!matches) {
          throw std::runtime_error(
              "master password confirmation does not match");
        }
      }
      service = std::make_unique<z::vault::server>(std::move(config),
                                                   password.text());
    }

    if (std::signal(SIGINT, handle_signal) == SIG_ERR ||
        std::signal(SIGTERM, handle_signal) == SIG_ERR) {
      throw std::runtime_error("unable to install signal handlers");
    }
    return service->run(stop_requested);
  } catch (const std::exception &exception) {
    std::cerr << "zeta_vault_server: " << exception.what() << '\n';
    return 1;
  }
}
