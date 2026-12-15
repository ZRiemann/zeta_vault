#pragma once

#include <filesystem>
#include <map>
#include <string>
#include <string_view>
#include <sys/types.h>
#include <vector>

#include "protocol/protocol.h"

namespace z::vault {

/** Password exemptions shared by one or more registered binaries. */
struct application_permissions {
  std::vector<std::string> get;
  std::vector<std::string> put;
  std::vector<std::string> remove;
  std::vector<std::string> list;

  /** Checks a validated operation and identifier. */
  [[nodiscard]] bool allows(protocol::message_type type,
                            std::string_view id) const noexcept;
  /** Checks visibility of a concrete ID within an exempt list operation. */
  [[nodiscard]] bool can_list(std::string_view id) const noexcept;
  /** Whether a missing full-wildcard read must conceal this ID's absence. */
  [[nodiscard]] bool mask_missing(std::string_view id) const noexcept;
};

/** Immutable digest index loaded once before opening the vault. */
class permission_registry {
public:
  /** Loads a bounded regular file from a trusted owner. */
  static permission_registry load(const std::filesystem::path &path);
  /** Validates the complete document before publishing any permissions. */
  static permission_registry parse(std::string_view json);
  /** Looks up a lowercase hex SHA-512 digest. */
  [[nodiscard]] const application_permissions *
  find(std::string_view digest) const;
  [[nodiscard]] bool empty() const noexcept { return index_.empty(); }

private:
  std::vector<application_permissions> applications_;
  std::map<std::string, std::size_t, std::less<>> index_;
};

/** Returns the digest of the executable opened via procfs, or an empty string.
 */
[[nodiscard]] std::string executable_digest(pid_t pid);

} // namespace z::vault
