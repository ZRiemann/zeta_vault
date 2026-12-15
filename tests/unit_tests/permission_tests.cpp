#include <algorithm>
#include <array>
#include <stdexcept>
#include <string>
#include <string_view>

#include <gtest/gtest.h>

#include "common/secret_id_pattern.h"
#include "protocol/password_auth.h"
#include "server/permission_registry.h"

namespace z::vault {
namespace {
using protocol::message_type;

std::string application(std::string_view name, char digit,
                        std::string_view permissions) {
  return R"({"name":")" + std::string{name} +
         R"(","executables":[{"sha512":")" + std::string(128, digit) +
         R"("}],"permissions":)" + std::string{permissions} + "}";
}

TEST(secret_id_pattern, checks_edges_and_identifier_limits) {
  for (auto pattern :
       {"a_1", "a*", "*1", "*_1*", "*", "*a_1*", "*a_1", "a_1*"}) {
    EXPECT_TRUE(is_valid_secret_id_pattern(pattern)) << pattern;
    EXPECT_TRUE(matches_secret_id(pattern, "a_1")) << pattern;
  }
  for (auto pattern :
       {"", "**", "***", "a*b", "*a*b*", "1*", "_*", "*A", "*-*", "a**"}) {
    EXPECT_FALSE(is_valid_secret_id_pattern(pattern)) << pattern;
  }
  const std::string longest(maximum_secret_id_size, 'a');
  EXPECT_TRUE(is_valid_secret_id_pattern("*" + longest + "*"));
  EXPECT_FALSE(is_valid_secret_id_pattern("*" + longest + "a*"));
  EXPECT_FALSE(is_valid_secret_id_pattern("*_" + longest.substr(1)));
  EXPECT_TRUE(is_valid_secret_id_pattern("*_" + longest.substr(2)));
  for (auto pattern : {"a", "b*", "*a", "*b*"}) {
    EXPECT_FALSE(matches_secret_id(pattern, "a_1")) << pattern;
  }
}

TEST(permissions, groups_versions_and_limits_each_operation) {
  auto app = application(
      "one", 'A',
      R"({"get":["*"],"put":["foo","m_*","*_end"],"remove":["user","m_name"]})");
  app.insert(app.find("],"),
             R"(,{"sha512":")" + std::string(128, 'b') + R"("})");
  auto second = application(
      "two", 'c',
      R"({"list":["*"],"remove":["anything"],"get":["*_end","public_*","foo"]})");
  const auto registry =
      permission_registry::parse("[" + app + "," + second + "]");
  const auto *one = registry.find(std::string(128, 'a'));
  ASSERT_NE(one, nullptr);
  EXPECT_EQ(one, registry.find(std::string(128, 'b')));
  EXPECT_EQ(registry.find(std::string(128, 'd')), nullptr);
  EXPECT_TRUE(one->mask_missing("anything"));
  EXPECT_TRUE(one->allows(message_type::get_secret_request, "anything"));
  EXPECT_FALSE(one->allows(message_type::list_secrets_request, ""));
  EXPECT_FALSE(one->allows(message_type::lock_request, ""));
  EXPECT_TRUE(one->allows(message_type::put_secret_request, "foo"));
  EXPECT_FALSE(one->allows(message_type::put_secret_request, "foobar"));
  EXPECT_TRUE(one->allows(message_type::put_secret_request, "m_"));
  EXPECT_TRUE(one->allows(message_type::put_secret_request, "the_end"));
  EXPECT_TRUE(one->allows(message_type::remove_secret_request, "user"));
  EXPECT_TRUE(one->allows(message_type::remove_secret_request, "m_name"));
  EXPECT_FALSE(one->allows(message_type::remove_secret_request, "user_id"));

  const auto *two = registry.find(std::string(128, 'c'));
  ASSERT_NE(two, nullptr);
  EXPECT_FALSE(two->mask_missing("other"));
  EXPECT_TRUE(two->allows(message_type::list_secrets_request, ""));
  EXPECT_TRUE(two->allows(message_type::get_secret_request, "public_data"));
  EXPECT_TRUE(two->allows(message_type::get_secret_request, "a_end"));
  EXPECT_FALSE(two->allows(message_type::get_secret_request, "other"));
  EXPECT_TRUE(two->allows(message_type::remove_secret_request, "anything"));
  EXPECT_FALSE(two->allows(message_type::put_secret_request, "anything"));
}

TEST(permissions, disabled_groups_and_entries_leave_no_index) {
  const auto registry = permission_registry::parse(R"([
    {"name":"disabled","enabled":false,"permissions":{"list":["*"]},
     "executables":[{"enabled":true,"sha512":"<future>"},{"sha512":"unused"}]},
    {"name":"empty","permissions":{},
     "executables":[{"enabled":false,"sha512":"<later>"}]}
  ])");
  EXPECT_TRUE(registry.empty());
}

TEST(permissions, only_active_digests_are_indexed_and_must_be_unique) {
  const std::string active(128, 'a');
  const std::string disabled(128, 'b');
  const auto group =
      R"({"name":"mixed","enabled":true,"permissions":{"list":["*"]},
    "executables":[{"enabled":true,"sha512":")" +
      active + R"("},{"enabled":false,"sha512":")" + disabled +
      R"("},{"enabled":false,"sha512":"<future>"}]})";
  const auto other = application("other", 'A', "{}");
  auto paused = other;
  paused.insert(1, R"("enabled":false,)");
  const auto registry =
      permission_registry::parse("[" + paused + "," + group + "]");
  ASSERT_NE(registry.find(active), nullptr);
  EXPECT_TRUE(registry.find(active)->can_list("a"));
  EXPECT_EQ(registry.find(disabled), nullptr);
  EXPECT_THROW(permission_registry::parse("[" + other + "," + group + "]"),
               std::invalid_argument);
  EXPECT_THROW(permission_registry::parse("[" + paused + "," + other + "]"),
               std::invalid_argument);
  auto resumed = group;
  resumed.replace(resumed.rfind("false"), 5, "true");
  EXPECT_THROW(permission_registry::parse("[" + resumed + "]"),
               std::invalid_argument);
}

TEST(permissions, disabled_entries_still_require_valid_structure_and_rules) {
  for (const auto *entry : {R"({"enabled":false})", R"({"sha512":42})",
                            R"({"sha512":"x","enabled":0})",
                            R"({"sha512":"x","enabled":true,"enabled":false})",
                            R"({"sha512":"x","enable":false})"}) {
    const auto document =
        std::string{
            R"([{"name":"app","enabled":false,"permissions":{},"executables":[)"} +
        entry + "]}]";
    EXPECT_THROW(permission_registry::parse(document), std::invalid_argument);
  }
  for (const auto *fields :
       {R"("enabled":"false","permissions":{})",
        R"("enabled":false,"enabled":true,"permissions":{})",
        R"("enabled":false,"permissions":{"get":["a*b"]})",
        R"("enabled":false,"permissions":{"enabled":true})"}) {
    const auto document =
        std::string{
            R"([{"name":"app","executables":[{"sha512":"x","enabled":false}],)"} +
        fields + "}]";
    EXPECT_THROW(permission_registry::parse(document), std::invalid_argument);
  }
}

TEST(permissions, rejects_ambiguous_or_invalid_documents) {
  EXPECT_TRUE(permission_registry::parse("[]").empty());
  for (const auto *invalid :
       {"{}", "[//comment\n]", "[{},]", "[{}]", "[1]", "null", "[] trailing",
        "[{\"name\":\"test\",\"executables\":[],\"permissions\":{}}]"}) {
    EXPECT_THROW(permission_registry::parse(invalid), std::invalid_argument);
  }
  for (const auto *invalid : {R"({"lock":false})",
                              R"({"list":1})",
                              R"({"list":false,"list":true})",
                              R"({"put":"*"})",
                              R"({"get":[""]})",
                              R"({"get":["id-1"]})",
                              R"({"remove":["a*b"]})",
                              R"({"put":["*a*b*"]})",
                              R"({"remove":["*"]})",
                              R"({"remove":["x*"]})",
                              R"({"remove":["*x"]})",
                              R"({"remove":["*x*"]})",
                              R"({"list":true})",
                              R"({"list":false})",
                              R"({"list":["a*b"]})",
                              R"({"get":["**"]})",
                              R"({"get":["1*"]})",
                              R"({"remove":[null]})",
                              R"({"get":["a\u0000"]})",
                              "null"}) {
    EXPECT_THROW(permission_registry::parse(
                     "[" + application("one", 'a', invalid) + "]"),
                 std::invalid_argument);
  }
  const auto one = application("one", 'a', "{}");
  for (const auto &bad :
       {application("one", 'b', "{}"), application("two", 'A', "{}"),
        application("two", 'x', "{}"), application("", 'c', "{}")}) {
    EXPECT_THROW(permission_registry::parse("[" + one + "," + bad + "]"),
                 std::invalid_argument);
  }
  EXPECT_THROW(permission_registry::parse(std::string{"[]\0x", 4}),
               std::invalid_argument);
  EXPECT_THROW(
      permission_registry::parse(std::string(1024U * 1024U, ' ') + "[]"),
      std::invalid_argument);
  EXPECT_TRUE(executable_digest(-1).empty());
}

TEST(password_proof, binds_header_nonce_and_payload) {
  using namespace protocol;
  auth_challenge challenge;
  auto encoded = challenge.encode();
  EXPECT_TRUE(challenge.decode(encoded));
  encoded.front() = std::byte{2};
  EXPECT_FALSE(challenge.decode(encoded));
  encoded.front() = std::byte{1};
  encoded.push_back(std::byte{0});
  EXPECT_FALSE(challenge.decode(encoded));
  encoded.resize(20);
  EXPECT_FALSE(challenge.decode(encoded));

  const password_key key{"unit test password", challenge.salt};
  const auto payload = encode_id_request("test_id");
  constexpr auto get = message_type::get_secret_request;
  auth_proof proof{};
  key.sign(auth_transcript{challenge, get, 42, payload}, proof);
  EXPECT_TRUE(key.verify(auth_transcript{challenge, get, 42, payload}, proof));
  EXPECT_FALSE(key.verify(auth_transcript{challenge, get, 43, payload}, proof));
  EXPECT_FALSE(
      key.verify(auth_transcript{challenge, message_type::remove_secret_request,
                                 42, payload},
                 proof));
  EXPECT_FALSE(key.verify(
      auth_transcript{challenge, get, 42, encode_id_request("other")}, proof));
  EXPECT_FALSE(key.verify(auth_transcript{challenge, get, 42, payload},
                          std::span{proof}.first<31>()));
  challenge.nonce.front() = std::byte{1};
  EXPECT_FALSE(key.verify(auth_transcript{challenge, get, 42, payload}, proof));
}

} // namespace
} // namespace z::vault
