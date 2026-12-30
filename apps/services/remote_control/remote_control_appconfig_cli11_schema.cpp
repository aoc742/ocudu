// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "apps/services/remote_control/remote_control_appconfig_cli11_schema.h"
#include "apps/services/remote_control/remote_control_appconfig.h"
#include "ocudu/support/cli11_utils.h"
#include <string>
#include <vector>

using namespace ocudu;

/// Parses "<actor>:<role>:<secret>" entries into remote_control_credential records.
static void parse_credential_entries(const std::vector<std::string>&         entries,
                                     bool                                    is_hmac,
                                     std::vector<remote_control_credential>& out)
{
  for (const std::string& entry : entries) {
    const std::size_t first_colon  = entry.find(':');
    const std::size_t second_colon = (first_colon == std::string::npos) ? std::string::npos : entry.find(':', first_colon + 1);
    if (first_colon == std::string::npos || second_colon == std::string::npos) {
      throw CLI::ValidationError("Credential entry must follow '<actor>:<role>:<secret>' format");
    }
    const std::string actor  = entry.substr(0, first_colon);
    const std::string role_s = entry.substr(first_colon + 1, second_colon - first_colon - 1);
    const std::string secret = entry.substr(second_colon + 1);
    const auto        role   = parse_remote_control_role(role_s);
    if (actor.empty() || !role.has_value() || secret.empty()) {
      throw CLI::ValidationError("Credential entry has invalid actor, role (viewer|operator|admin), or empty secret");
    }
    remote_control_credential cred;
    cred.actor = actor;
    cred.role  = *role;
    if (is_hmac) {
      cred.hmac_secret = secret;
    } else {
      cred.auth_token = secret;
    }
    out.push_back(std::move(cred));
  }
}

/// Parses "<cmd>:<role>" entries into the RBAC command-to-role map.
static void parse_command_role_entries(const std::vector<std::string>&                     entries,
                                       std::unordered_map<std::string, remote_control_role>& out)
{
  for (const std::string& entry : entries) {
    const std::size_t colon = entry.find(':');
    if (colon == std::string::npos) {
      throw CLI::ValidationError("Command role entry must follow '<cmd>:<role>' format");
    }
    const std::string cmd    = entry.substr(0, colon);
    const std::string role_s = entry.substr(colon + 1);
    const auto        role   = parse_remote_control_role(role_s);
    if (cmd.empty() || !role.has_value()) {
      throw CLI::ValidationError("Command role entry has empty command or invalid role (viewer|operator|admin)");
    }
    out[cmd] = *role;
  }
}

static void configure_cli11_remote_control_args(CLI::App& app, remote_control_appconfig& config)
{
  add_option(app, "--enabled", config.enabled, "Enables the Remote Control Server")->always_capture_default();
  add_option(app, "--bind_addr", config.bind_addr, "Remote Control Server bind address")->capture_default_str();
  add_option(app, "--port", config.port, "Port where the remote control server listens for incoming connections")
      ->capture_default_str()
      ->range(0, 65535);
  add_option(app,
             "--auth_enabled",
             config.security.auth_enabled,
             "Enables defense OAM authentication and fail-closed RBAC enforcement")
      ->always_capture_default();
  add_option(app, "--auth_token", config.security.auth_token, "Default bearer authentication token");
  add_option(app, "--hmac_secret", config.security.hmac_secret, "Default HMAC-SHA256 shared secret");
  add_option(app, "--default_actor", config.security.default_actor, "Default actor identity for audit records")
      ->capture_default_str();
  add_option_function<std::string>(
      app,
      "--default_role",
      [&config](const std::string& role_str) {
        const auto parsed = parse_remote_control_role(role_str);
        if (!parsed.has_value()) {
          throw CLI::ValidationError("Invalid default_role, expected viewer, operator, or admin");
        }
        config.security.default_role = *parsed;
      },
      "Default RBAC role for top-level credentials {viewer, operator, admin}")
      ->check(CLI::IsMember({"viewer", "operator", "admin"}));
  add_option_function<int64_t>(
      app,
      "--max_timestamp_skew_ms",
      [&config](int64_t skew_ms) { config.security.max_timestamp_skew = std::chrono::milliseconds(skew_ms); },
      "Maximum allowed timestamp skew in milliseconds for HMAC-signed requests")
      ->range(0, 3600000);
  add_option(app,
             "--max_commands_per_second",
             config.security.max_commands_per_second,
             "Maximum accepted commands per second (0 disables rate limiting)")
      ->capture_default_str();
  add_option(app,
             "--fail_closed_unmapped",
             config.security.fail_closed_unmapped,
             "Deny commands absent from the RBAC policy when auth_enabled is true")
      ->always_capture_default();
  add_option(app,
             "--audit_log_enabled",
             config.security.audit_log_enabled,
             "Enables structured SIEM and TAK-bridge JSON audit logging")
      ->always_capture_default();
  add_option_function<std::vector<std::string>>(
      app,
      "--role_tokens",
      [&config](const std::vector<std::string>& entries) {
        parse_credential_entries(entries, false, config.security.credentials);
      },
      "Per-role bearer tokens formatted as '<actor>:<role>:<token>'");
  add_option_function<std::vector<std::string>>(
      app,
      "--role_hmac_secrets",
      [&config](const std::vector<std::string>& entries) {
        parse_credential_entries(entries, true, config.security.credentials);
      },
      "Per-role HMAC-SHA256 secrets formatted as '<actor>:<role>:<secret>'");
  add_option_function<std::vector<std::string>>(
      app,
      "--command_roles",
      [&config](const std::vector<std::string>& entries) {
        parse_command_role_entries(entries, config.security.command_roles);
      },
      "Explicit command-to-role RBAC overrides formatted as '<cmd>:<role>'");
}

void ocudu::configure_cli11_with_remote_control_appconfig_schema(CLI::App& app, remote_control_appconfig& config)
{
  // Remote control section.
  CLI::App* remote_control_subcmd = add_subcommand(app, "remote_control", "Remote control configuration");
  configure_cli11_remote_control_args(*remote_control_subcmd, config);
  // Metrics section.
  CLI::App* metrics_subcmd = add_subcommand(app, "metrics", "Metrics configuration")->configurable();
  add_option(*metrics_subcmd, "--enable_json", config.enable_metrics_subscription, "Enable JSON metrics reporting")
      ->always_capture_default();
}
