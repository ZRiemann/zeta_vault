#pragma once

#include <atomic>
#include <chrono>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <thread>
#include <unistd.h>
#include <utility>

#include <gtest/gtest.h>

#include "server/server.h"

namespace z::vault::test {

/** Register the running test executable, sharing the exact production parser.
 */
inline permission_registry permissions_for_self(
    std::string_view rules =
        R"({"get":["*"],"put":["*"],"remove":["agent_test","alpha_secret","binary_secret","utf8_secret"],"list":["*"]})") {
  return permission_registry::parse(
      R"([{"name":"tests","executables":[{"sha512":")" +
      executable_digest(::getpid()) + R"("}],"permissions":)" +
      std::string{rules} + "}]");
}

/** Starts a real Unix socket server and joins it on every exit path. */
class running_server {
public:
  static constexpr std::string_view password = "integration password";
  explicit running_server(const std::filesystem::path &directory,
                          permission_registry permissions = {})
      : endpoint((directory / "vault.sock").string()),
        service_({directory / "vault.bin", endpoint, std::move(permissions)},
                 password),
        thread_([this] {
          try {
            service_.run(stop_);
          } catch (...) {
            failure_ = std::current_exception();
          }
        }) {
    for (int i = 0; i < 200; ++i) {
      if (std::filesystem::exists(endpoint)) {
        return;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds{10});
    }
    stop();
    if (failure_) {
      std::rethrow_exception(failure_);
    }
    throw std::runtime_error("server did not start");
  }
  ~running_server() noexcept {
    stop();
    EXPECT_FALSE(failure_);
  }
  running_server(const running_server &) = delete;
  running_server &operator=(const running_server &) = delete;
  const std::string endpoint;

private:
  void stop() noexcept {
    stop_ = true;
    if (thread_.joinable()) {
      thread_.join();
    }
  }
  server service_;
  std::atomic_bool stop_{false};
  std::exception_ptr failure_;
  std::thread thread_;
};

} // namespace z::vault::test
