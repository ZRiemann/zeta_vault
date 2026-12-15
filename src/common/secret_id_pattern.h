#pragma once

#include "common/secret_id.h"

namespace z::vault {

/** A full-length identifier may be surrounded by two stars. */
inline constexpr std::size_t maximum_secret_id_pattern_size =
    maximum_secret_id_size + 2;

/** Accepts exact IDs and edge wildcards that can match a valid ID. */
[[nodiscard]] inline bool
is_valid_secret_id_pattern(std::string_view pattern) noexcept {
  if (pattern == "*") {
    return true;
  }
  const bool leading_star = pattern.starts_with('*');
  if (leading_star) {
    pattern.remove_prefix(1);
  }
  if (pattern.ends_with('*')) {
    pattern.remove_suffix(1);
  }
  if (!leading_star || pattern.size() >= maximum_secret_id_size) {
    return is_valid_secret_id(pattern);
  }
  // A shorter suffix or substring can follow a valid first letter.
  return !pattern.empty() &&
         pattern.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789_") ==
             std::string_view::npos;
}

/** Matches one validated pattern against a concrete identifier. */
[[nodiscard]] inline bool matches_secret_id(std::string_view pattern,
                                            std::string_view id) noexcept {
  if (pattern.starts_with('*')) {
    pattern.remove_prefix(1);
    if (pattern.ends_with('*')) {
      pattern.remove_suffix(1);
      return id.find(pattern) != std::string_view::npos;
    }
    return id.ends_with(pattern);
  }
  if (pattern.ends_with('*')) {
    pattern.remove_suffix(1);
    return id.starts_with(pattern);
  }
  return id == pattern;
}

} // namespace z::vault
