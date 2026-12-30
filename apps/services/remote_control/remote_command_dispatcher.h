// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "apps/services/remote_control/remote_command.h"
#include "apps/services/remote_control/remote_control_appconfig.h"
#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>

namespace ocudu {
namespace app_services {

/// Audit callback invoked with one single-line SIEM/TAK JSON audit record per handled request.
using remote_audit_sink = std::function<void(std::string_view json_record)>;

/// Builds an error response encoded in JSON format.
std::string build_remote_error_response(std::string_view error, std::optional<std::string> cmd = std::nullopt);

/// Computes lowercase hex HMAC-SHA256 over "<cmd>:<timestamp_ms>" using \p secret.
std::string compute_remote_hmac_sha256_hex(std::string_view secret, std::string_view cmd, int64_t timestamp_ms);

/// Compares two strings in constant time with respect to byte contents.
bool constant_time_string_equals(std::string_view lhs, std::string_view rhs);

/// Returns a copy of \p input with authentication and secret fields replaced by "[REDACTED]".
nlohmann::json redact_remote_audit_json(const nlohmann::json& input);

/// \brief Dispatches the JSON requests received by the remote control server to the registered commands.
///
/// A request is a JSON object with a mandatory "cmd" string naming the command, and an optional "version" string
/// ("MAJOR" or "MAJOR.MINOR") with the remote control interface version the client expects. A request whose version
/// is not supported is rejected. The dispatcher always provides the "version" command, which reports the application
/// and interface versions, the "help" command, which lists the available commands, and the "quit" command.
///
/// When security.auth_enabled is true, requests require either a valid constant-time bearer "auth_token" or an
/// HMAC-SHA256 signature ("hmac" + "timestamp_ms") within security.max_timestamp_skew and are authorized against a
/// fail-closed RBAC policy. Optional sliding-window rate limiting and SIEM/TAK JSON audit logging are supported.
class remote_command_dispatcher
{
public:
  using system_clock_fn = std::function<std::chrono::system_clock::time_point()>;
  using steady_clock_fn = std::function<std::chrono::steady_clock::time_point()>;

  remote_command_dispatcher();

  explicit remote_command_dispatcher(remote_control_security_config security_cfg,
                                     remote_audit_sink              audit_sink_   = nullptr,
                                     system_clock_fn                sys_clock_    = nullptr,
                                     steady_clock_fn                steady_clock_ = nullptr);

  /// Registers the given command, replacing any command with the same name.
  void add_command(std::unique_ptr<remote_command> cmd);

  /// Installs or replaces the SIEM/TAK JSON audit sink callback.
  void set_audit_sink(remote_audit_sink sink);

  /// Configures the required RBAC role for \p cmd_name.
  void set_command_role(std::string cmd_name, remote_control_role role);

  /// Handles the given JSON request and returns the JSON response.
  std::string handle_request(std::string_view request);

private:
  struct authenticated_principal {
    std::string         actor;
    remote_control_role role = remote_control_role::viewer;
  };

  /// Checks and updates the sliding-window command rate limiter. Returns true if allowed.
  bool allow_rate_limit();

  /// Authenticates a parsed request using HMAC-SHA256 or bearer token.
  expected<authenticated_principal, std::string> authenticate_request(const nlohmann::json& req,
                                                                      std::string_view      cmd_value) const;

  /// Resolves the required RBAC role for \p cmd_value, or std::nullopt when unmapped and fail-closed.
  std::optional<remote_control_role> resolve_required_role(std::string_view cmd_value) const;

  /// Emits a structured SIEM/TAK JSON audit record if audit logging or a custom sink is active.
  void emit_audit_record(std::string_view      actor,
                         std::string_view      role,
                         std::string_view      cmd,
                         std::string_view      outcome,
                         std::string_view      reason,
                         const nlohmann::json* request_json = nullptr) const;

  std::unordered_map<std::string, std::unique_ptr<remote_command>> commands;
  remote_control_security_config                                   security;
  remote_audit_sink                                                audit_sink;
  system_clock_fn                                                  sys_clock;
  steady_clock_fn                                                  steady_clock;
  std::deque<std::chrono::steady_clock::time_point>                request_timestamps;
};

} // namespace app_services
} // namespace ocudu
