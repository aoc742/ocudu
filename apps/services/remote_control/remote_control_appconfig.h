// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace ocudu {

/// Access control role tiers for defense OAM remote commands.
enum class remote_control_role : uint8_t {
  /// Read-only status, version, help, health, and metrics queries.
  viewer = 0,
  /// Operational RAN control commands (cell, EMCON, anti-jam, UAC, PNT).
  operator_role = 1,
  /// Destructive and security-critical commands (emergency_zeroize, quit).
  admin = 2
};

/// Returns the canonical string name for \p role.
constexpr std::string_view to_string(remote_control_role role)
{
  switch (role) {
    case remote_control_role::viewer:
      return "viewer";
    case remote_control_role::operator_role:
      return "operator";
    case remote_control_role::admin:
      return "admin";
  }
  return "unknown";
}

/// Parses a role name ("viewer", "operator", or "admin") into a remote_control_role.
inline std::optional<remote_control_role> parse_remote_control_role(std::string_view name)
{
  if (name == "viewer") {
    return remote_control_role::viewer;
  }
  if (name == "operator") {
    return remote_control_role::operator_role;
  }
  if (name == "admin") {
    return remote_control_role::admin;
  }
  return std::nullopt;
}

/// Per-principal credential binding a bearer token or HMAC secret to an actor and role.
struct remote_control_credential {
  /// Principal identifier emitted in audit records.
  std::string actor = "default";
  /// Assigned RBAC role tier.
  remote_control_role role = remote_control_role::admin;
  /// Optional bearer authentication token.
  std::string auth_token;
  /// Optional HMAC-SHA256 shared secret.
  std::string hmac_secret;
};

/// Hardened defense OAM security configuration for the remote control service.
struct remote_control_security_config {
  /// Enables authentication and RBAC enforcement. Defaults to false for baseline compatibility.
  bool auth_enabled = false;
  /// Default bearer token compared in constant time against request "auth_token".
  std::string auth_token;
  /// Default HMAC-SHA256 shared secret used to verify request "hmac" over "<cmd>:<timestamp_ms>".
  std::string hmac_secret;
  /// Default actor name for top-level credentials.
  std::string default_actor = "default";
  /// Default RBAC role granted to requests authenticated by the top-level token or HMAC secret.
  remote_control_role default_role = remote_control_role::admin;
  /// Optional multi-principal credentials with distinct actors and RBAC roles.
  std::vector<remote_control_credential> credentials;
  /// [Implementation-defined] Maximum allowed timestamp skew for HMAC-signed requests.
  std::chrono::milliseconds max_timestamp_skew{30000};
  /// Maximum accepted commands per second across the dispatcher (0 disables rate limiting).
  unsigned max_commands_per_second = 0;
  /// Explicit command-to-role RBAC policy overrides.
  std::unordered_map<std::string, remote_control_role> command_roles;
  /// Denies commands absent from the RBAC policy when auth_enabled is true.
  bool fail_closed_unmapped = true;
  /// Enables structured SIEM and TAK-bridge JSON audit log records.
  bool audit_log_enabled = false;
};

/// Remote control application configuration.
struct remote_control_appconfig {
  bool                           enabled                     = false;
  std::string                    bind_addr                   = "127.0.0.1";
  uint16_t                       port                        = 8001;
  bool                           enable_metrics_subscription = false;
  remote_control_security_config security;
};

} // namespace ocudu
