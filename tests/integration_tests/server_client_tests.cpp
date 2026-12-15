#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>

#include <gtest/gtest.h>

#include <cstring>
#include <fstream>
#include <sys/socket.h>
#include <sys/un.h>
#include <zeta_vault/zeta_vault.hpp>

#include "common/io.h"

#include "server/server.h"
#include "test_permissions.h"

namespace z::vault {
namespace {

/** Owns a private temporary directory for an integration test. */
class temporary_directory {
public:
  /** Creates a new mode-0700 temporary directory. */
  temporary_directory() {
    path_ = std::filesystem::temp_directory_path() /
            std::filesystem::path{"zeta-vault-integration-XXXXXX"};
    std::string value = path_.string();
    value.push_back('\0');
    char *created = ::mkdtemp(value.data());
    if (created == nullptr) {
      throw std::runtime_error("mkdtemp failed");
    }
    path_ = created;
  }

  /** Temporary directories are not copyable. */
  temporary_directory(const temporary_directory &) = delete;

  /** Temporary directories are not copy assignable. */
  temporary_directory &operator=(const temporary_directory &) = delete;

  /** Removes the directory and its contents. */
  ~temporary_directory() noexcept {
    std::error_code ignored;
    std::filesystem::remove_all(path_, ignored);
  }

  /** Returns the temporary directory path. */
  [[nodiscard]] const std::filesystem::path &path() const noexcept {
    return path_;
  }

private:
  std::filesystem::path path_;
};

/** Owns a C ABI client handle for one test scope. */
class client_guard {
public:
  /** Creates an empty client guard. */
  client_guard() noexcept = default;

  /** Client guards are not copyable. */
  client_guard(const client_guard &) = delete;

  /** Client guards are not copy assignable. */
  client_guard &operator=(const client_guard &) = delete;

  /** Destroys the guarded C ABI client. */
  ~client_guard() noexcept { reset(); }

  /** Destroys the current client handle once. */
  void reset() noexcept {
    zeta_vault_client_destroy(value);
    value = nullptr;
  }

  /** Returns the address used by the C create function. */
  [[nodiscard]] zeta_vault_client_t **out() noexcept { return &value; }

  /** Returns the guarded client handle. */
  [[nodiscard]] zeta_vault_client_t *get() const noexcept { return value; }

private:
  zeta_vault_client_t *value{nullptr};
};

/** Owns a C ABI secret result for one test scope. */
class secret_guard {
public:
  /** Secret guards are not copyable. */
  secret_guard(const secret_guard &) = delete;

  /** Secret guards are not copy assignable. */
  secret_guard &operator=(const secret_guard &) = delete;

  /** Creates an empty secret result. */
  secret_guard() noexcept = default;

  /** Erases and releases the guarded result. */
  ~secret_guard() noexcept { zeta_vault_secret_free(&value); }

  /** Returns the address used by the C get function. */
  [[nodiscard]] zeta_vault_secret_t *out() noexcept { return &value; }

  /** Returns the guarded secret result. */
  [[nodiscard]] const zeta_vault_secret_t &get() const noexcept {
    return value;
  }

private:
  zeta_vault_secret_t value{};
};

/** Owns a C ABI secret identifier list for one test scope. */
class secret_id_list_guard {
public:
  /** Creates an empty identifier list. */
  secret_id_list_guard() noexcept = default;

  /** Identifier list guards are not copyable. */
  secret_id_list_guard(const secret_id_list_guard &) = delete;

  /** Identifier list guards are not copy assignable. */
  secret_id_list_guard &operator=(const secret_id_list_guard &) = delete;

  /** Releases all listed identifiers. */
  ~secret_id_list_guard() noexcept { reset(); }

  /** Releases the list and leaves it empty. */
  void reset() noexcept { zeta_vault_secret_id_list_free(&value); }

  /** Returns the address used by the C list function. */
  [[nodiscard]] zeta_vault_secret_id_list_t *out() noexcept { return &value; }

  /** Returns the guarded identifier list. */
  [[nodiscard]] const zeta_vault_secret_id_list_t &get() const noexcept {
    return value;
  }

private:
  zeta_vault_secret_id_list_t value{};
};

TEST(server_client, reports_client_creation_diagnostics) {
  temporary_directory directory;
  const auto missing_endpoint = (directory.path() / "missing.sock").string();
  zeta_vault_client_options_t options{};
  options.struct_size = sizeof(options);
  options.endpoint = missing_endpoint.c_str();

  client_guard client;
  EXPECT_EQ(zeta_vault_client_create(&options, client.out()),
            ZETA_VAULT_STATUS_IO_ERROR);
  EXPECT_EQ(client.get(), nullptr);
  const char *diagnostic = zeta_vault_client_last_error(nullptr);
  ASSERT_NE(diagnostic, nullptr);
  EXPECT_NE(std::string_view{diagnostic}.find("connect:"),
            std::string_view::npos);
}

template <class Operation>
void expect_status(zeta_vault_status_t expected, Operation operation) {
  try {
    operation();
    FAIL() << "expected a vault error";
  } catch (const error &failure) {
    EXPECT_EQ(failure.status(), expected);
  }
}

TEST(server_client,
     requires_password_per_request_and_denials_have_no_side_effects) {
  temporary_directory directory;
  test::running_server service{directory.path()};
  client vault{service.endpoint};
  constexpr auto password = test::running_server::password;
  const std::array bytes{std::byte{42}};
  vault.ping();
  expect_status(ZETA_VAULT_STATUS_ACCESS_DENIED,
                [&] { vault.put("new_id", bytes); });
  EXPECT_TRUE(vault.password_required());
  expect_status(ZETA_VAULT_STATUS_ACCESS_DENIED,
                [&] { vault.put("new_id", bytes, "wrong"); });
  EXPECT_FALSE(vault.password_required());
  EXPECT_TRUE(vault.list(password).empty());
  expect_status(ZETA_VAULT_STATUS_ACCESS_DENIED,
                [&] { (void)vault.get("new_id"); });
  expect_status(ZETA_VAULT_STATUS_NOT_FOUND,
                [&] { (void)vault.get("new_id", password); });
  expect_status(ZETA_VAULT_STATUS_INVALID_ARGUMENT,
                [&] { vault.put("new_id", bytes, ""); });
  vault.put("new_id", bytes, password);
  expect_status(ZETA_VAULT_STATUS_ACCESS_DENIED,
                [&] { (void)vault.get("new_id"); });
  EXPECT_TRUE(std::ranges::equal(vault.get("new_id", password).bytes(), bytes));
  expect_status(ZETA_VAULT_STATUS_ACCESS_DENIED,
                [&] { vault.remove("new_id"); });
  EXPECT_EQ(vault.list(password).size(), 1U);
  expect_status(ZETA_VAULT_STATUS_ACCESS_DENIED,
                [&] { (void)vault.list_matching("*id"); });
  EXPECT_TRUE(vault.password_required());
  EXPECT_EQ(vault.list_matching("*id", password),
            std::vector<std::string>{"new_id"});
  EXPECT_TRUE(vault.list_matching("absent*", password).empty());
  vault.remove("new_id", password);
  expect_status(ZETA_VAULT_STATUS_ACCESS_DENIED, [&] { (void)vault.list(); });
  EXPECT_TRUE(vault.list(password).empty());
  expect_status(ZETA_VAULT_STATUS_ACCESS_DENIED, [&] { vault.lock("bad"); });
  vault.lock(password);
  expect_status(ZETA_VAULT_STATUS_LOCKED,
                [&] { (void)vault.get("new_id", password); });
}

std::string read_hex(client &vault, std::string_view id) {
  auto secret = vault.get(id);
  if (secret.size() != 32) {
    throw std::runtime_error("unexpected result size");
  }
  std::string value{reinterpret_cast<const char *>(secret.bytes().data()),
                    secret.size()};
  EXPECT_EQ(value.find_first_not_of("0123456789abcdef"), std::string::npos);
  return value;
}

TEST(server_client, intersects_list_grants_and_masks_only_hidden_missing_ids) {
  temporary_directory directory;
  test::running_server service{
      directory.path(),
      test::permissions_for_self(
          R"({"get":["*"],"put":["*hub*","ctp_*"],"list":["ctp_*","*work*"]})")};
  client vault{service.endpoint};
  const std::array bytes{std::byte{42}};
  for (auto id : {"work_github_user", "github_user", "ctp_user", "ctp_token"}) {
    vault.put(id, bytes);
  }
  const std::vector<std::string> visible{"ctp_token", "ctp_user",
                                         "work_github_user"};
  EXPECT_EQ(vault.list(), visible);
  EXPECT_EQ(vault.list_matching("*"), visible);
  EXPECT_EQ(vault.list_matching("*user"),
            (std::vector<std::string>{"ctp_user", "work_github_user"}));
  EXPECT_EQ(vault.list_matching("*github*"),
            std::vector<std::string>{"work_github_user"});
  EXPECT_EQ(vault.list_matching("ctp_token"),
            std::vector<std::string>{"ctp_token"});
  EXPECT_TRUE(vault.list_matching("github_user").empty());
  EXPECT_FALSE(vault.password_required());
  EXPECT_TRUE(
      vault.list_matching("github*", test::running_server::password).empty());
  expect_status(ZETA_VAULT_STATUS_NOT_FOUND,
                [&] { (void)vault.get("ctp_missing"); });
  EXPECT_TRUE(read_hex(vault, "hidden") == read_hex(vault, "hidden"));
  expect_status(ZETA_VAULT_STATUS_INVALID_ARGUMENT,
                [&] { (void)vault.list_matching("**"); });
  expect_status(ZETA_VAULT_STATUS_INVALID_ARGUMENT,
                [&] { vault.put("ctp_*", bytes); });
  expect_status(ZETA_VAULT_STATUS_INVALID_ARGUMENT,
                [&] { (void)vault.get("*hub*"); });
  expect_status(ZETA_VAULT_STATUS_INVALID_ARGUMENT,
                [&] { vault.remove("*user"); });
}

TEST(server_client, masks_only_unlisted_full_reads_across_restarts) {
  temporary_directory directory;
  constexpr auto rules =
      R"({"get":["*"],"put":["item*"],"remove":["item_one"],"list":[]})";
  std::string first;
  {
    test::running_server service{directory.path(),
                                 test::permissions_for_self(rules)};
    client vault{service.endpoint};
    first = read_hex(vault, "item_one");
    EXPECT_TRUE(first == read_hex(vault, "item_one"));
    EXPECT_FALSE(first == read_hex(vault, "item_two"));
    expect_status(ZETA_VAULT_STATUS_INVALID_ARGUMENT,
                  [&] { (void)vault.get("bad-id"); });
    expect_status(ZETA_VAULT_STATUS_ACCESS_DENIED, [&] { (void)vault.list(); });
    EXPECT_TRUE(vault.list(test::running_server::password).empty());
    const std::array bytes{std::byte{12}};
    vault.put("item_two", bytes);
    EXPECT_TRUE(first == read_hex(vault, "item_one"));
    vault.put("item_one", bytes);
    EXPECT_TRUE(std::ranges::equal(vault.get("item_one").bytes(), bytes));
    vault.remove("item_one");
    EXPECT_TRUE(first == read_hex(vault, "item_one"));
    expect_status(ZETA_VAULT_STATUS_ACCESS_DENIED,
                  [&] { vault.remove("item_two"); });
    expect_status(ZETA_VAULT_STATUS_ACCESS_DENIED,
                  [&] { vault.put("other", bytes); });
  }
  {
    test::running_server service{directory.path(),
                                 test::permissions_for_self(rules)};
    client vault{service.endpoint};
    EXPECT_TRUE(first == read_hex(vault, "item_one"));
    EXPECT_EQ(vault.list(test::running_server::password),
              std::vector<std::string>{"item_two"});
    vault.lock(test::running_server::password);
    expect_status(ZETA_VAULT_STATUS_LOCKED,
                  [&] { (void)vault.get("item_one"); });
  }
  {
    test::running_server service{
        directory.path(),
        test::permissions_for_self(R"({"get":["item_*","*user","exact"]})")};
    client vault{service.endpoint};
    for (auto id : {"item_one", "a_user", "exact"}) {
      expect_status(ZETA_VAULT_STATUS_NOT_FOUND, [&] { (void)vault.get(id); });
    }
    expect_status(ZETA_VAULT_STATUS_ACCESS_DENIED,
                  [&] { (void)vault.get("other"); });
  }
}

TEST(server_client, toggles_exemptions_only_on_restart) {
  temporary_directory directory;
  const auto file = directory.path() / "permissions.json";
  const auto digest = executable_digest(::getpid());
  ASSERT_FALSE(digest.empty());
  auto configure = [&](bool group, bool executable) {
    std::ofstream output(file);
    output << std::boolalpha << R"([{"name":"test","enabled":)" << group
           << R"(,"executables":[{"enabled":)" << executable << R"(,"sha512":")"
           << digest << R"("}],"permissions":{"list":["*"]}}])";
    output.close();
    ASSERT_TRUE(output.good());
    std::filesystem::permissions(file, std::filesystem::perms::owner_read |
                                           std::filesystem::perms::owner_write);
  };
  configure(true, true);
  for (const auto &[group, executable] :
       {std::pair{false, true}, std::pair{true, false}}) {
    {
      test::running_server service{directory.path(),
                                   permission_registry::load(file)};
      configure(group, executable);
      client vault{service.endpoint};
      EXPECT_TRUE(vault.list().empty());
    }
    {
      test::running_server service{directory.path(),
                                   permission_registry::load(file)};
      configure(true, true);
      client vault{service.endpoint};
      expect_status(ZETA_VAULT_STATUS_ACCESS_DENIED,
                    [&] { (void)vault.list(); });
      EXPECT_TRUE(vault.password_required());
      EXPECT_TRUE(vault.list(test::running_server::password).empty());
    }
  }
  test::running_server service{directory.path(),
                               permission_registry::load(file)};
  EXPECT_TRUE(client{service.endpoint}.list().empty());
}

TEST(server_client, reads_permissions_once_and_rejects_unsafe_files) {
  temporary_directory directory;
  auto file = directory.path() / "permissions.json";
  EXPECT_THROW(permission_registry::load(file), std::invalid_argument);
  std::ofstream(file) << R"([{"name":"other","executables":[{"sha512":")"
                      << std::string(128, 'a')
                      << R"("}],"permissions":{"get":["*"]}}])";
  std::filesystem::permissions(file, std::filesystem::perms::owner_all);
  auto registry = permission_registry::load(file);
  std::ofstream(file) << "[]";
  EXPECT_FALSE(registry.empty());
  std::filesystem::permissions(file, std::filesystem::perms::all);
  EXPECT_THROW(permission_registry::load(file), std::invalid_argument);
  test::running_server service{directory.path(), std::move(registry)};
  client vault{service.endpoint};
  expect_status(ZETA_VAULT_STATUS_ACCESS_DENIED,
                [&] { (void)vault.get("missing"); });
  expect_status(ZETA_VAULT_STATUS_NOT_FOUND, [&] {
    (void)vault.get("missing", test::running_server::password);
  });
}

/** Test the protocol independently of the SDK's automatic proof handling. */
class protocol_peer {
public:
  explicit protocol_peer(const std::string &path) {
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    if (path.size() >= sizeof(address.sun_path)) {
      throw std::runtime_error("test path too long");
    }
    std::memcpy(address.sun_path, path.c_str(), path.size() + 1);
    fd_ = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd_ < 0) {
      throw std::runtime_error("socket failed");
    }
    std::string diagnostic;
    if (::connect(fd_, reinterpret_cast<const sockaddr *>(&address),
                  sizeof(address)) != 0 ||
        !io::set_socket_timeout(fd_, 12000, diagnostic)) {
      (void)::close(fd_);
      throw std::runtime_error("protocol peer setup failed");
    }
  }
  protocol_peer(const protocol_peer &) = delete;
  protocol_peer &operator=(const protocol_peer &) = delete;
  ~protocol_peer() noexcept { (void)::close(fd_); }

  protocol::response_payload
  exchange(protocol::message_type type, std::uint64_t id,
           std::span<const std::byte> payload = {}) const {
    std::string diagnostic;
    protocol::frame_header header;
    std::array<std::byte, protocol::header_size> bytes{};
    if (!io::write_all(fd_, protocol::encode_frame(type, id, payload),
                       diagnostic) ||
        !io::read_all(fd_, bytes, diagnostic) ||
        !protocol::decode_header(bytes, header, diagnostic) ||
        !protocol::is_matching_response(type, header.type) ||
        header.request_id != id) {
      throw std::runtime_error("protocol test frame failed");
    }
    std::vector<std::byte> data(header.payload_size);
    protocol::response_payload response;
    if (!io::read_all(fd_, data, diagnostic) ||
        !protocol::decode_response(data, response, diagnostic)) {
      throw std::runtime_error("protocol test payload failed");
    }
    return response;
  }

  protocol::auth_challenge
  challenge(protocol::message_type type, std::uint64_t id,
            std::span<const std::byte> payload = {}) const {
    const auto response = exchange(type, id, payload);
    protocol::auth_challenge challenge;
    if (response.status != ZETA_VAULT_STATUS_ACCESS_DENIED ||
        !challenge.decode(response.data)) {
      throw std::runtime_error("challenge expected");
    }
    return challenge;
  }

  bool wait_for_close() const {
    char byte{};
    return ::recv(fd_, &byte, 1, 0) == 0;
  }

private:
  int fd_{-1};
};

TEST(server_client, binds_list_proof_to_pattern) {
  using namespace protocol;
  temporary_directory directory;
  test::running_server service{directory.path()};
  protocol_peer peer{service.endpoint};
  constexpr auto type = message_type::list_secrets_request;
  const auto challenge = peer.challenge(type, 1, encode_list_request("ctp*"));
  const password_key key{test::running_server::password, challenge.salt};
  auth_proof proof{};
  key.sign(auth_transcript{challenge, type, 1, encode_list_request("*")},
           proof);
  EXPECT_EQ(peer.exchange(message_type::auth_proof_request, 2, proof).status,
            ZETA_VAULT_STATUS_ACCESS_DENIED);
}

TEST(server_client, binds_one_proof_to_one_pending_request_and_connection) {
  using namespace protocol;
  temporary_directory directory;
  test::running_server service{
      directory.path(), test::permissions_for_self(R"({"get":["allowed"]})")};
  const auto payload = encode_put_request("example", std::array{std::byte{1}});
  constexpr auto put = message_type::put_secret_request;
  constexpr auto prove = message_type::auth_proof_request;
  auth_proof proof{};
  {
    protocol_peer peer{service.endpoint};
    const auto challenge = peer.challenge(put, 1, payload);
    const password_key key{test::running_server::password, challenge.salt};
    key.sign(auth_transcript{challenge, put, 1, payload}, proof);
    EXPECT_EQ(peer.exchange(message_type::ping_request, 2).status,
              ZETA_VAULT_STATUS_OK);
    EXPECT_EQ(peer.exchange(prove, 3, proof).status,
              ZETA_VAULT_STATUS_ACCESS_DENIED);
    const auto next = peer.challenge(put, 4, payload);
    key.sign(auth_transcript{next, put, 4,
                             encode_put_request("example",
                                                std::array{std::byte{2}})},
             proof);
    EXPECT_EQ(peer.exchange(prove, 5, proof).status,
              ZETA_VAULT_STATUS_ACCESS_DENIED);
    key.sign(auth_transcript{next, put, 4, payload}, proof);
    EXPECT_EQ(peer.exchange(prove, 6, proof).status,
              ZETA_VAULT_STATUS_ACCESS_DENIED);
    const auto last = peer.challenge(put, 7, payload);
    key.sign(auth_transcript{last, put, 7, payload}, proof);
  }
  {
    protocol_peer peer{service.endpoint};
    const auto challenge = peer.challenge(put, 7, payload);
    EXPECT_EQ(peer.exchange(prove, 8, proof).status,
              ZETA_VAULT_STATUS_ACCESS_DENIED);
    const auto list = peer.challenge(message_type::list_secrets_request, 9);
    const password_key key{test::running_server::password, challenge.salt};
    key.sign(auth_transcript{list, message_type::list_secrets_request, 9, {}},
             proof);
    const auto response = peer.exchange(prove, 10, proof);
    ASSERT_EQ(response.status, ZETA_VAULT_STATUS_OK);
    EXPECT_EQ(response.data, encode_id_list({}));
    EXPECT_EQ(peer.exchange(prove, 11, proof).status,
              ZETA_VAULT_STATUS_ACCESS_DENIED);
    const auto limited = peer.exchange(put, 12, payload);
    EXPECT_EQ(limited.status, ZETA_VAULT_STATUS_ACCESS_DENIED);
    EXPECT_TRUE(limited.data.empty());
  }
  client vault{service.endpoint};
  vault.ping();
  expect_status(ZETA_VAULT_STATUS_NOT_FOUND,
                [&] { (void)vault.get("allowed"); });
  expect_status(ZETA_VAULT_STATUS_ACCESS_DENIED, [&] { (void)vault.list(); });
  EXPECT_FALSE(vault.password_required());
}

TEST(server_client, expires_idle_challenge_after_ten_seconds) {
  using namespace protocol;
  temporary_directory directory;
  test::running_server service{directory.path()};
  protocol_peer peer{service.endpoint};
  const auto started = std::chrono::steady_clock::now();
  (void)peer.challenge(message_type::lock_request, 1);
  EXPECT_TRUE(peer.wait_for_close());
  EXPECT_GE(std::chrono::steady_clock::now() - started,
            std::chrono::milliseconds{9900});
  client vault{service.endpoint};
  EXPECT_TRUE(vault.list(test::running_server::password).empty());
}

TEST(server_client, completes_secret_lifecycle_and_lock) {
  temporary_directory directory;
  test::running_server service{directory.path(), test::permissions_for_self()};
  const auto &endpoint = service.endpoint;

  zeta_vault_client_options_t options{};
  options.struct_size = sizeof(options);
  options.endpoint = endpoint.c_str();
  options.timeout_ms = 2000;
  client_guard client;
  ASSERT_EQ(zeta_vault_client_create(&options, client.out()),
            ZETA_VAULT_STATUS_OK);
  EXPECT_STREQ(zeta_vault_client_last_error(nullptr), "");
  EXPECT_FALSE(zeta_vault_client_password_required(client.get()));
  EXPECT_EQ(zeta_vault_client_lock_with_password(client.get(), nullptr, 1),
            ZETA_VAULT_STATUS_INVALID_ARGUMENT);
  const std::array<std::uint8_t, 4097> oversized{};
  EXPECT_EQ(zeta_vault_client_lock_with_password(client.get(), oversized.data(),
                                                 oversized.size()),
            ZETA_VAULT_STATUS_INVALID_ARGUMENT);

  secret_id_list_guard identifiers;
  ASSERT_EQ(zeta_vault_client_list_secrets(client.get(), identifiers.out()),
            ZETA_VAULT_STATUS_OK);
  EXPECT_EQ(identifiers.get().count, 0U);
  EXPECT_EQ(identifiers.get().items, nullptr);

  EXPECT_EQ(zeta_vault_client_list_secrets_matching_with_password(
                client.get(), "*", 1, identifiers.out(), nullptr, 1),
            ZETA_VAULT_STATUS_INVALID_ARGUMENT);
  EXPECT_STREQ(zeta_vault_client_last_error(client.get()),
               "invalid master password length");

  const std::array<std::uint8_t, 4> expected{1, 2, 3, 4};
  ASSERT_EQ(zeta_vault_client_put_secret(client.get(), "agent_test", 10,
                                         expected.data(), expected.size()),
            ZETA_VAULT_STATUS_OK);

  secret_guard secret;
  ASSERT_EQ(zeta_vault_client_put_secret(client.get(), "trader_main", 11,
                                         expected.data(), expected.size()),
            ZETA_VAULT_STATUS_OK);

  ASSERT_EQ(zeta_vault_client_list_secrets(client.get(), identifiers.out()),
            ZETA_VAULT_STATUS_OK);
  ASSERT_EQ(identifiers.get().count, 2U);
  EXPECT_STREQ(identifiers.get().items[0].data, "agent_test");
  EXPECT_EQ(identifiers.get().items[0].size, 10U);
  EXPECT_STREQ(identifiers.get().items[1].data, "trader_main");
  identifiers.reset();
  ASSERT_EQ(zeta_vault_client_list_secrets_matching(client.get(), "*test", 5,
                                                    identifiers.out()),
            ZETA_VAULT_STATUS_OK);
  ASSERT_EQ(identifiers.get().count, 1U);
  EXPECT_STREQ(identifiers.get().items[0].data, "agent_test");
  identifiers.reset();
  identifiers.reset();
  EXPECT_EQ(zeta_vault_client_list_secrets_matching(client.get(), nullptr, 1,
                                                    identifiers.out()),
            ZETA_VAULT_STATUS_INVALID_ARGUMENT);
  EXPECT_EQ(zeta_vault_client_list_secrets_matching(client.get(), "", 0,
                                                    identifiers.out()),
            ZETA_VAULT_STATUS_INVALID_ARGUMENT);
  EXPECT_EQ(identifiers.get().items, nullptr);
  EXPECT_EQ(identifiers.get().count, 0U);

  ASSERT_EQ(zeta_vault_client_get_secret(client.get(), "agent_test", 10,
                                         secret.out()),
            ZETA_VAULT_STATUS_OK);
  ASSERT_EQ(secret.get().size, expected.size());
  EXPECT_TRUE(std::equal(expected.begin(), expected.end(), secret.get().data));

  EXPECT_EQ(zeta_vault_client_remove_secret(client.get(), "agent_test", 10),
            ZETA_VAULT_STATUS_OK);
  secret_guard missing;
  EXPECT_EQ(zeta_vault_client_get_secret(client.get(), "agent_test", 10,
                                         missing.out()),
            ZETA_VAULT_STATUS_NOT_FOUND);
  EXPECT_EQ(zeta_vault_client_lock(client.get()),
            ZETA_VAULT_STATUS_ACCESS_DENIED);
  EXPECT_TRUE(zeta_vault_client_password_required(client.get()));
  constexpr std::string_view password{"integration password"};
  EXPECT_EQ(zeta_vault_client_lock_with_password(
                client.get(),
                reinterpret_cast<const std::uint8_t *>(password.data()),
                password.size()),
            ZETA_VAULT_STATUS_OK);
  EXPECT_EQ(zeta_vault_client_list_secrets(client.get(), identifiers.out()),
            ZETA_VAULT_STATUS_LOCKED);
  EXPECT_EQ(zeta_vault_client_put_secret(client.get(), "agent_test", 10,
                                         expected.data(), expected.size()),
            ZETA_VAULT_STATUS_LOCKED);

  client.reset();
}

} // namespace
} // namespace z::vault
