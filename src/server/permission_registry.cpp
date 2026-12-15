#include "server/permission_registry.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <fcntl.h>
#include <set>
#include <stdexcept>
#include <sys/stat.h>
#include <unistd.h>
#include <utility>

#include <sodium.h>
#include <zpp/json.hpp>

#include "common/secret_id_pattern.h"

namespace z::vault {
namespace {

constexpr std::size_t maximum_file_size = 1024U * 1024U;
using json_value = rapidjson::Value;

struct descriptor {
  explicit descriptor(int value) noexcept : fd(value) {}
  descriptor(const descriptor &) = delete;
  descriptor &operator=(const descriptor &) = delete;
  ~descriptor() noexcept {
    if (fd >= 0) {
      (void)::close(fd);
    }
  }
  int fd;
};

void require(bool valid, const char *message) {
  if (!valid) {
    throw std::invalid_argument(message);
  }
}

std::string_view text_of(const json_value &value) {
  require(value.IsString(), "permission: string expected");
  return {value.GetString(), value.GetStringLength()};
}

void check_fields(const json_value &object,
                  std::initializer_list<std::string_view> allowed) {
  require(object.IsObject(), "permission: object expected");
  std::set<std::string_view> seen;
  for (const auto &member : object.GetObject()) {
    const auto name = text_of(member.name);
    require(std::find(allowed.begin(), allowed.end(), name) != allowed.end(),
            "permission: unknown field");
    require(seen.insert(name).second, "permission: duplicate field");
  }
}

bool is_enabled(const json_value &object) {
  if (!object.HasMember("enabled")) {
    return true;
  }
  const auto &enabled = object["enabled"];
  require(enabled.IsBool(), "permission: enabled must be boolean");
  return enabled.GetBool();
}

std::vector<std::string> rules(const json_value &object, const char *field) {
  std::vector<std::string> result;
  if (!object.HasMember(field)) {
    return result;
  }
  const auto &items = object[field];
  require(items.IsArray(), std::string_view{field} == "list"
                               ? "permission: list requires an array, use "
                                 "[\"*\"] or [] instead of booleans"
                               : "permission: rule array expected");
  for (const auto &item : items.GetArray()) {
    const auto rule = text_of(item);
    if (std::string_view{field} == "remove") {
      require(is_valid_secret_id(rule),
              "permission: remove requires exact IDs");
    } else {
      require(is_valid_secret_id_pattern(rule),
              "permission: invalid ID pattern");
    }
    result.emplace_back(rule);
  }
  return result;
}

bool matches(const std::vector<std::string> &patterns,
             std::string_view id) noexcept {
  return std::any_of(
      patterns.begin(), patterns.end(),
      [id](std::string_view rule) { return matches_secret_id(rule, id); });
}

std::string
hex_digest(const std::array<unsigned char, crypto_hash_sha512_BYTES> &bytes) {
  std::array<char, 2 * crypto_hash_sha512_BYTES + 1> hex{};
  sodium_bin2hex(hex.data(), hex.size(), bytes.data(), bytes.size());
  return hex.data();
}

} // namespace

bool application_permissions::allows(protocol::message_type type,
                                     std::string_view id) const noexcept {
  using protocol::message_type;
  switch (type) {
  case message_type::get_secret_request:
    return matches(get, id);
  case message_type::put_secret_request:
    return matches(put, id);
  case message_type::remove_secret_request:
    return matches(remove, id);
  case message_type::list_secrets_request:
    return !list.empty();
  default:
    return false;
  }
}

bool application_permissions::can_list(std::string_view id) const noexcept {
  return matches(list, id);
}

bool application_permissions::mask_missing(std::string_view id) const noexcept {
  return std::find(get.begin(), get.end(), "*") != get.end() && !can_list(id);
}

permission_registry
permission_registry::load(const std::filesystem::path &path) {
  descriptor file{
      ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK)};
  struct stat info{};
  require(file.fd >= 0 && ::fstat(file.fd, &info) == 0 && S_ISREG(info.st_mode),
          "permission: cannot open regular file");
  require((info.st_uid == ::geteuid() || info.st_uid == 0) &&
              (info.st_mode & (S_IWGRP | S_IWOTH)) == 0,
          "permission: unsafe owner or file permissions");
  std::string contents;
  std::array<char, 8192> buffer{};
  for (;;) {
    const auto size = ::read(file.fd, buffer.data(), buffer.size());
    if (size < 0 && errno == EINTR) {
      continue;
    }
    require(size >= 0, "permission: read failed");
    if (size == 0) {
      break;
    }
    contents.append(buffer.data(), static_cast<std::size_t>(size));
    require(contents.size() <= maximum_file_size,
            "permission: file exceeds 1 MiB");
  }
  return parse(contents);
}

permission_registry permission_registry::parse(std::string_view json) {
  require(!json.empty() && json.size() <= maximum_file_size &&
              json.find('\0') == std::string_view::npos,
          "permission: invalid document");
  z::json<> document;
  document.v.Parse<rapidjson::kParseValidateEncodingFlag |
                   rapidjson::kParseIterativeFlag>(json.data(), json.size());
  require(!document.v.HasParseError() && document.v.IsArray(),
          "permission: strict JSON array expected");
  permission_registry result;
  std::set<std::string_view> names;
  for (const auto &app : document.v.GetArray()) {
    check_fields(app, {"name", "enabled", "executables", "permissions"});
    const bool app_enabled = is_enabled(app);
    require(app.HasMember("name") && app.HasMember("executables") &&
                app.HasMember("permissions"),
            "permission: missing application field");
    const auto name = text_of(app["name"]);
    require(!name.empty() && name.find('\0') == std::string_view::npos &&
                names.insert(name).second,
            "permission: invalid or duplicate name");
    const auto &permissions = app["permissions"];
    check_fields(permissions, {"get", "put", "remove", "list"});
    application_permissions grants{
        rules(permissions, "get"), rules(permissions, "put"),
        rules(permissions, "remove"), rules(permissions, "list")};
    const auto &executables = app["executables"];
    require(executables.IsArray() && !executables.Empty(),
            "permission: executables must be a nonempty array");
    const auto previous_size = result.index_.size();
    for (const auto &entry : executables.GetArray()) {
      check_fields(entry, {"sha512", "enabled"});
      const bool executable_enabled = is_enabled(entry);
      require(entry.HasMember("sha512"), "permission: missing sha512");
      const auto hex = text_of(entry["sha512"]);
      if (!app_enabled || !executable_enabled) {
        continue;
      }
      std::array<unsigned char, crypto_hash_sha512_BYTES> bytes{};
      require(hex.size() == 2 * bytes.size() &&
                  sodium_hex2bin(bytes.data(), bytes.size(), hex.data(),
                                 hex.size(), nullptr, nullptr, nullptr) == 0,
              "permission: invalid sha512");
      require(
          result.index_.emplace(hex_digest(bytes), result.applications_.size())
              .second,
          "permission: duplicate sha512");
    }
    if (result.index_.size() != previous_size) {
      result.applications_.push_back(std::move(grants));
    }
  }
  return result;
}

const application_permissions *
permission_registry::find(std::string_view digest) const {
  const auto it = index_.find(digest);
  return it == index_.end() ? nullptr : &applications_[it->second];
}

std::string executable_digest(pid_t pid) {
  if (pid <= 0) {
    return {};
  }
  const auto path = "/proc/" + std::to_string(pid) + "/exe";
  descriptor file{::open(path.c_str(), O_RDONLY | O_CLOEXEC)};
  if (file.fd < 0) {
    return {};
  }
  crypto_hash_sha512_state state{};
  if (crypto_hash_sha512_init(&state) != 0) {
    return {};
  }
  std::array<unsigned char, 64 * 1024> buffer{};
  for (;;) {
    const auto size = ::read(file.fd, buffer.data(), buffer.size());
    if (size < 0 && errno == EINTR) {
      continue;
    }
    if (size == 0) {
      break;
    }
    if (size < 0 ||
        crypto_hash_sha512_update(&state, buffer.data(),
                                  static_cast<unsigned long long>(size)) != 0) {
      return {};
    }
  }
  std::array<unsigned char, crypto_hash_sha512_BYTES> digest{};
  if (crypto_hash_sha512_final(&state, digest.data()) != 0) {
    return {};
  }
  return hex_digest(digest);
}

} // namespace z::vault
