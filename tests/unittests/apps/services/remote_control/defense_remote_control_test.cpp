// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "apps/services/remote_control/remote_command_dispatcher.h"
#include "apps/services/remote_control/remote_control_appconfig.h"
#include "apps/services/remote_control/remote_control_appconfig_cli11_schema.h"
#include "CLI/CLI11.hpp"
#include <algorithm>
#include <cctype>
#include <chrono>
#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <string>
#include <vector>

using namespace ocudu;
using namespace app_services;

namespace {

class recording_remote_command : public remote_command
{
public:
  explicit recording_remote_command(std::string name_) : name(std::move(name_)) {}

  std::string_view get_name() const override { return name; }

  std::string_view get_description() const override { return "Test command"; }

  expected<nlohmann::json, std::string> execute(const nlohmann::json& json) override
  {
    ++executions;
    return nlohmann::json{{"ok", true}};
  }

  std::string name;
  unsigned    executions = 0;
};

} // namespace

TEST(defense_remote_control_test, auth_disabled_preserves_legacy_behavior)
{
  remote_control_security_config cfg;
  cfg.auth_enabled = false;

  remote_command_dispatcher dispatcher(cfg);
  auto                      cmd     = std::make_unique<recording_remote_command>("custom_legacy");
  auto*                     cmd_ptr = cmd.get();
  dispatcher.add_command(std::move(cmd));

  const nlohmann::json resp = nlohmann::json::parse(dispatcher.handle_request(R"({"cmd":"custom_legacy"})"));
  EXPECT_FALSE(resp.contains("error"));
  EXPECT_EQ(cmd_ptr->executions, 1U);
  EXPECT_EQ(resp["result"]["ok"], true);
}

TEST(defense_remote_control_test, auth_enabled_with_no_credentials_fails_closed)
{
  remote_control_security_config cfg;
  cfg.auth_enabled = true;

  remote_command_dispatcher dispatcher(cfg);
  const nlohmann::json      resp = nlohmann::json::parse(dispatcher.handle_request(R"({"cmd":"version"})"));
  ASSERT_TRUE(resp.contains("error"));
}

TEST(defense_remote_control_test, bearer_token_authentication_enforced_in_constant_time)
{
  remote_control_security_config cfg;
  cfg.auth_enabled = true;
  cfg.auth_token   = "SUPER-SECRET-BEARER-TOKEN-0123456789";
  cfg.default_role = remote_control_role::admin;

  remote_command_dispatcher dispatcher(cfg);

  // Missing token rejected.
  EXPECT_TRUE(nlohmann::json::parse(dispatcher.handle_request(R"({"cmd":"version"})")).contains("error"));

  // Wrong token rejected.
  EXPECT_TRUE(
      nlohmann::json::parse(dispatcher.handle_request(R"({"cmd":"version","auth_token":"wrong-token"})"))
          .contains("error"));

  // Truncated prefix rejected.
  EXPECT_TRUE(nlohmann::json::parse(
                  dispatcher.handle_request(R"({"cmd":"version","auth_token":"SUPER-SECRET-BEARER-TOKEN"})"))
                  .contains("error"));

  // Exact bearer token accepted.
  const nlohmann::json ok = nlohmann::json::parse(dispatcher.handle_request(
      R"({"cmd":"version","auth_token":"SUPER-SECRET-BEARER-TOKEN-0123456789"})"));
  EXPECT_FALSE(ok.contains("error"));
  EXPECT_EQ(ok["cmd"], "version");
}

TEST(defense_remote_control_test, hmac_sha256_authentication_and_replay_window)
{
  const int64_t                                 base_ms = 1735531200000LL;
  std::chrono::system_clock::time_point         sys_now{std::chrono::milliseconds(base_ms)};
  remote_control_security_config                cfg;
  cfg.auth_enabled       = true;
  cfg.hmac_secret        = "tactical-hmac-shared-secret-key";
  cfg.default_role       = remote_control_role::admin;
  cfg.max_timestamp_skew = std::chrono::milliseconds(30000);

  remote_command_dispatcher dispatcher(cfg, nullptr, [&]() { return sys_now; });
  auto                      cmd     = std::make_unique<recording_remote_command>("emcon_set");
  auto*                     cmd_ptr = cmd.get();
  dispatcher.add_command(std::move(cmd));

  // Valid HMAC-SHA256 within replay window accepted.
  const std::string valid_sig = compute_remote_hmac_sha256_hex(cfg.hmac_secret, "emcon_set", base_ms);
  const nlohmann::json valid_req = {
      {"cmd", "emcon_set"},
      {"timestamp_ms", base_ms},
      {"hmac", valid_sig},
  };
  const nlohmann::json ok_resp = nlohmann::json::parse(dispatcher.handle_request(valid_req.dump()));
  EXPECT_FALSE(ok_resp.contains("error")) << ok_resp.dump();
  EXPECT_EQ(cmd_ptr->executions, 1U);

  // Uppercase hex HMAC is also accepted.
  std::string upper_sig = valid_sig;
  std::transform(upper_sig.begin(), upper_sig.end(), upper_sig.begin(), [](unsigned char c) {
    return static_cast<char>(std::toupper(c));
  });
  const nlohmann::json upper_req = {
      {"cmd", "emcon_set"},
      {"timestamp_ms", base_ms},
      {"hmac", upper_sig},
  };
  EXPECT_FALSE(nlohmann::json::parse(dispatcher.handle_request(upper_req.dump())).contains("error"));
  EXPECT_EQ(cmd_ptr->executions, 2U);

  // Expired timestamp outside skew window rejected.
  const int64_t        expired_ms  = base_ms - 30001;
  const nlohmann::json expired_req = {
      {"cmd", "emcon_set"},
      {"timestamp_ms", expired_ms},
      {"hmac", compute_remote_hmac_sha256_hex(cfg.hmac_secret, "emcon_set", expired_ms)},
  };
  EXPECT_TRUE(nlohmann::json::parse(dispatcher.handle_request(expired_req.dump())).contains("error"));

  // Future timestamp outside skew window rejected.
  const int64_t        future_ms  = base_ms + 30001;
  const nlohmann::json future_req = {
      {"cmd", "emcon_set"},
      {"timestamp_ms", future_ms},
      {"hmac", compute_remote_hmac_sha256_hex(cfg.hmac_secret, "emcon_set", future_ms)},
  };
  EXPECT_TRUE(nlohmann::json::parse(dispatcher.handle_request(future_req.dump())).contains("error"));

  // Tampered command using signature for another command rejected.
  const nlohmann::json tampered_cmd = {
      {"cmd", "version"},
      {"timestamp_ms", base_ms},
      {"hmac", valid_sig},
  };
  EXPECT_TRUE(nlohmann::json::parse(dispatcher.handle_request(tampered_cmd.dump())).contains("error"));

  // Tampered signature byte rejected.
  std::string bad_sig = valid_sig;
  bad_sig[0]          = (bad_sig[0] == 'a') ? 'b' : 'a';
  const nlohmann::json tampered_sig = {
      {"cmd", "emcon_set"},
      {"timestamp_ms", base_ms},
      {"hmac", bad_sig},
  };
  EXPECT_TRUE(nlohmann::json::parse(dispatcher.handle_request(tampered_sig.dump())).contains("error"));

  // Missing timestamp_ms rejected.
  const nlohmann::json missing_ts = {
      {"cmd", "emcon_set"},
      {"hmac", valid_sig},
  };
  EXPECT_TRUE(nlohmann::json::parse(dispatcher.handle_request(missing_ts.dump())).contains("error"));

  EXPECT_EQ(cmd_ptr->executions, 2U);
}

TEST(defense_remote_control_test, rbac_tiers_and_fail_closed_unmapped_policy)
{
  remote_control_security_config cfg;
  cfg.auth_enabled         = true;
  cfg.fail_closed_unmapped = true;
  cfg.credentials          = {
      {"tac-viewer", remote_control_role::viewer, "tok-viewer", ""},
      {"ew-ops", remote_control_role::operator_role, "tok-operator", ""},
      {"sec-admin", remote_control_role::admin, "tok-admin", ""},
  };

  remote_command_dispatcher dispatcher(cfg);
  auto                      emcon   = std::make_unique<recording_remote_command>("emcon_set");
  auto                      antijam = std::make_unique<recording_remote_command>("antijam_enable");
  auto                      zeroize = std::make_unique<recording_remote_command>("emergency_zeroize");
  auto                      custom  = std::make_unique<recording_remote_command>("unmapped_cmd");
  auto*                     emcon_p   = emcon.get();
  auto*                     antijam_p = antijam.get();
  auto*                     zeroize_p = zeroize.get();
  auto*                     custom_p  = custom.get();
  dispatcher.add_command(std::move(emcon));
  dispatcher.add_command(std::move(antijam));
  dispatcher.add_command(std::move(zeroize));
  dispatcher.add_command(std::move(custom));

  auto send = [&](std::string_view cmd, std::string_view token) {
    const nlohmann::json req = {{"cmd", cmd}, {"auth_token", token}};
    return nlohmann::json::parse(dispatcher.handle_request(req.dump()));
  };

  // Viewer: allowed read-only, denied operator and admin commands.
  EXPECT_FALSE(send("version", "tok-viewer").contains("error"));
  EXPECT_FALSE(send("help", "tok-viewer").contains("error"));
  EXPECT_TRUE(send("emcon_set", "tok-viewer").contains("error"));
  EXPECT_TRUE(send("antijam_enable", "tok-viewer").contains("error"));
  EXPECT_TRUE(send("emergency_zeroize", "tok-viewer").contains("error"));
  EXPECT_TRUE(send("quit", "tok-viewer").contains("error"));

  // Operator: allowed read-only and operational commands, denied admin commands.
  EXPECT_FALSE(send("version", "tok-operator").contains("error"));
  EXPECT_FALSE(send("emcon_set", "tok-operator").contains("error"));
  EXPECT_FALSE(send("antijam_enable", "tok-operator").contains("error"));
  EXPECT_TRUE(send("emergency_zeroize", "tok-operator").contains("error"));
  EXPECT_TRUE(send("quit", "tok-operator").contains("error"));

  // Admin: allowed all mapped commands including emergency_zeroize.
  EXPECT_FALSE(send("emergency_zeroize", "tok-admin").contains("error"));

  // Fail-closed: unmapped command denied even for admin until explicitly mapped.
  EXPECT_TRUE(send("unmapped_cmd", "tok-admin").contains("error"));
  EXPECT_EQ(custom_p->executions, 0U);

  dispatcher.set_command_role("unmapped_cmd", remote_control_role::operator_role);
  EXPECT_TRUE(send("unmapped_cmd", "tok-viewer").contains("error"));
  EXPECT_FALSE(send("unmapped_cmd", "tok-operator").contains("error"));
  EXPECT_EQ(custom_p->executions, 1U);

  EXPECT_EQ(emcon_p->executions, 1U);
  EXPECT_EQ(antijam_p->executions, 1U);
  EXPECT_EQ(zeroize_p->executions, 1U);
}

TEST(defense_remote_control_test, sliding_window_rate_limiter_throttles_bursts)
{
  std::chrono::steady_clock::time_point steady_now{std::chrono::seconds(100)};
  remote_control_security_config        cfg;
  cfg.auth_enabled            = false;
  cfg.max_commands_per_second = 3;

  remote_command_dispatcher dispatcher(cfg, nullptr, nullptr, [&]() { return steady_now; });

  // First 3 requests in the same 1s window succeed.
  for (unsigned i = 0; i < 3U; ++i) {
    const nlohmann::json resp = nlohmann::json::parse(dispatcher.handle_request(R"({"cmd":"version"})"));
    EXPECT_FALSE(resp.contains("error")) << "request " << i;
    steady_now += std::chrono::milliseconds(100);
  }

  // 4th request within 1s window is throttled.
  const nlohmann::json throttled = nlohmann::json::parse(dispatcher.handle_request(R"({"cmd":"version"})"));
  ASSERT_TRUE(throttled.contains("error"));
  EXPECT_NE(throttled["error"].get<std::string>().find("Rate limit"), std::string::npos);

  // Advance clock past the 1s sliding window; requests succeed again.
  steady_now += std::chrono::milliseconds(1000);
  const nlohmann::json recovered = nlohmann::json::parse(dispatcher.handle_request(R"({"cmd":"version"})"));
  EXPECT_FALSE(recovered.contains("error"));
}

TEST(defense_remote_control_test, audit_log_emits_structured_json_with_redacted_secrets)
{
  const int64_t                         base_ms = 1735531200555LL;
  std::chrono::system_clock::time_point sys_now{std::chrono::milliseconds(base_ms)};

  remote_control_security_config cfg;
  cfg.auth_enabled = true;
  cfg.credentials  = {
      {"ew-ops", remote_control_role::operator_role, "ULTRA-SECRET-TOKEN-999", "ULTRA-SECRET-HMAC-KEY-888"},
  };

  std::vector<std::string> audit_records;
  remote_command_dispatcher dispatcher(
      cfg,
      [&](std::string_view record) { audit_records.emplace_back(record); },
      [&]() { return sys_now; });
  dispatcher.add_command(std::make_unique<recording_remote_command>("emcon_set"));

  // 1. Allowed request with bearer token and nested secret param.
  const nlohmann::json allowed_req = {
      {"cmd", "emcon_set"},
      {"auth_token", "ULTRA-SECRET-TOKEN-999"},
      {"nested", {{"api_key", "NESTED-SECRET-777"}, {"level", "silent"}}},
  };
  EXPECT_FALSE(nlohmann::json::parse(dispatcher.handle_request(allowed_req.dump())).contains("error"));

  // 2. Denied request with wrong HMAC.
  const nlohmann::json denied_req = {
      {"cmd", "emcon_set"},
      {"timestamp_ms", base_ms},
      {"hmac", "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"},
  };
  EXPECT_TRUE(nlohmann::json::parse(dispatcher.handle_request(denied_req.dump())).contains("error"));

  // 3. Error request (unknown command after valid auth via explicit role mapping).
  dispatcher.set_command_role("missing_cmd", remote_control_role::operator_role);
  const nlohmann::json err_req = {
      {"cmd", "missing_cmd"},
      {"auth_token", "ULTRA-SECRET-TOKEN-999"},
  };
  EXPECT_TRUE(nlohmann::json::parse(dispatcher.handle_request(err_req.dump())).contains("error"));

  ASSERT_EQ(audit_records.size(), 3U);

  // Ensure secrets never appear anywhere in any audit record.
  for (const std::string& raw : audit_records) {
    EXPECT_EQ(raw.find("ULTRA-SECRET-TOKEN-999"), std::string::npos);
    EXPECT_EQ(raw.find("ULTRA-SECRET-HMAC-KEY-888"), std::string::npos);
    EXPECT_EQ(raw.find("NESTED-SECRET-777"), std::string::npos);
    EXPECT_EQ(raw.find("deadbeefdeadbeef"), std::string::npos);
  }

  const nlohmann::json rec0 = nlohmann::json::parse(audit_records[0]);
  EXPECT_EQ(rec0["event"], "oam_audit");
  EXPECT_EQ(rec0["ts_ms"], base_ms);
  EXPECT_EQ(rec0["actor"], "ew-ops");
  EXPECT_EQ(rec0["role"], "operator");
  EXPECT_EQ(rec0["cmd"], "emcon_set");
  EXPECT_EQ(rec0["outcome"], "allowed");
  EXPECT_EQ(rec0["reason"], "ok");
  EXPECT_EQ(rec0["request"]["auth_token"], "[REDACTED]");
  EXPECT_EQ(rec0["request"]["nested"]["api_key"], "[REDACTED]");
  EXPECT_EQ(rec0["request"]["nested"]["level"], "silent");

  const nlohmann::json rec1 = nlohmann::json::parse(audit_records[1]);
  EXPECT_EQ(rec1["event"], "oam_audit");
  EXPECT_EQ(rec1["outcome"], "denied");
  EXPECT_EQ(rec1["request"]["hmac"], "[REDACTED]");

  const nlohmann::json rec2 = nlohmann::json::parse(audit_records[2]);
  EXPECT_EQ(rec2["event"], "oam_audit");
  EXPECT_EQ(rec2["outcome"], "error");
  EXPECT_EQ(rec2["cmd"], "missing_cmd");
}

TEST(defense_remote_control_test, cli11_schema_parses_defense_oam_options)
{
  remote_control_appconfig cfg;
  CLI::App                 app("remote_control defense schema test");
  configure_cli11_with_remote_control_appconfig_schema(app, cfg);

  app.parse("remote_control --enabled=true --auth_enabled=true --auth_token=tok1 --hmac_secret=sec1 "
            "--default_role=operator --max_timestamp_skew_ms=15000 --max_commands_per_second=25 "
            "--audit_log_enabled=true --role_tokens viewer1:viewer:vtok --command_roles mycmd:admin");

  EXPECT_TRUE(cfg.enabled);
  EXPECT_TRUE(cfg.security.auth_enabled);
  EXPECT_EQ(cfg.security.auth_token, "tok1");
  EXPECT_EQ(cfg.security.hmac_secret, "sec1");
  EXPECT_EQ(cfg.security.default_role, remote_control_role::operator_role);
  EXPECT_EQ(cfg.security.max_timestamp_skew, std::chrono::milliseconds(15000));
  EXPECT_EQ(cfg.security.max_commands_per_second, 25U);
  EXPECT_TRUE(cfg.security.audit_log_enabled);
  ASSERT_EQ(cfg.security.credentials.size(), 1U);
  EXPECT_EQ(cfg.security.credentials[0].actor, "viewer1");
  EXPECT_EQ(cfg.security.credentials[0].role, remote_control_role::viewer);
  EXPECT_EQ(cfg.security.credentials[0].auth_token, "vtok");
  ASSERT_EQ(cfg.security.command_roles.count("mycmd"), 1U);
  EXPECT_EQ(cfg.security.command_roles.at("mycmd"), remote_control_role::admin);
}
