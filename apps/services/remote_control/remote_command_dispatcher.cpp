// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "apps/services/remote_control/remote_command_dispatcher.h"
#include "apps/helpers/metrics/helpers.h"
#include "ocudu/ocudulog/ocudulog.h"
#include "ocudu/support/ocudu_assert.h"
#include "ocudu/support/versioning/build_info.h"
#include "ocudu/support/versioning/interface_versions.h"
#include "ocudu/support/versioning/version.h"
#include "fmt/format.h"
#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <cmath>
#include <csignal>
#include <cstdlib>
#include <iterator>
#include <mbedtls/md.h>
#include <mbedtls/platform_util.h>

using namespace ocudu;
using namespace app_services;

std::string ocudu::app_services::build_remote_error_response(std::string_view error, std::optional<std::string> cmd)
{
  nlohmann::json response;
  response["error"] = error;
  if (cmd) {
    response["cmd"] = std::move(*cmd);
  }
  response["timestamp"] = app_helpers::get_time_stamp();
  return response.dump();
}

std::string ocudu::app_services::compute_remote_hmac_sha256_hex(std::string_view secret,
                                                                std::string_view cmd,
                                                                int64_t          timestamp_ms)
{
  const std::string        payload = fmt::format("{}:{}", cmd, timestamp_ms);
  const mbedtls_md_info_t* md_info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  ocudu_assert(md_info != nullptr, "MBEDTLS_MD_SHA256 is unavailable");

  std::array<unsigned char, 32> digest{};
  const int                     rc = mbedtls_md_hmac(md_info,
                                 reinterpret_cast<const unsigned char*>(secret.data()),
                                 secret.size(),
                                 reinterpret_cast<const unsigned char*>(payload.data()),
                                 payload.size(),
                                 digest.data());
  ocudu_assert(rc == 0, "mbedtls_md_hmac failed with code {}", rc);

  std::string hex;
  hex.reserve(digest.size() * 2U);
  for (unsigned char byte : digest) {
    fmt::format_to(std::back_inserter(hex), "{:02x}", byte);
  }
  mbedtls_platform_zeroize(digest.data(), digest.size());
  return hex;
}

bool ocudu::app_services::constant_time_string_equals(std::string_view lhs, std::string_view rhs)
{
  const std::size_t max_len = std::max(lhs.size(), rhs.size());
  volatile uint8_t  diff    = (lhs.size() == rhs.size()) ? 0U : 1U;
  for (std::size_t i = 0; i < max_len; ++i) {
    const uint8_t a = (i < lhs.size()) ? static_cast<uint8_t>(lhs[i]) : 0U;
    const uint8_t b = (i < rhs.size()) ? static_cast<uint8_t>(rhs[i]) : 0U;
    diff            = static_cast<uint8_t>(diff | static_cast<uint8_t>(a ^ b));
  }
  return diff == 0U;
}

namespace {

bool is_sensitive_key(std::string_view key)
{
  std::string lower;
  lower.reserve(key.size());
  for (char c : key) {
    lower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
  }
  return lower.find("token") != std::string::npos || lower.find("hmac") != std::string::npos ||
         lower.find("secret") != std::string::npos || lower.find("password") != std::string::npos ||
         lower.find("apikey") != std::string::npos || lower.find("api_key") != std::string::npos;
}

std::string to_lower_ascii(std::string_view str)
{
  std::string out;
  out.reserve(str.size());
  for (char c : str) {
    out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
  }
  return out;
}

bool starts_with(std::string_view str, std::string_view prefix)
{
  return str.size() >= prefix.size() && str.substr(0, prefix.size()) == prefix;
}

/// Interface version split into its components.
struct interface_version {
  unsigned                major = 0;
  std::optional<unsigned> minor;
};

/// Command that reports the application and interface versions.
class version_remote_command : public remote_command
{
public:
  // See interface for documentation.
  std::string_view get_name() const override { return "version"; }

  // See interface for documentation.
  std::string_view get_description() const override { return "Report the application and interface versions"; }

  // See interface for documentation.
  expected<nlohmann::json, std::string> execute(const nlohmann::json& json) override
  {
    nlohmann::json result;
    result["app_version"]            = get_version();
    result["build_hash"]             = get_build_hash();
    result["remote_control_version"] = remote_control_interface_version;
    result["metrics_version"]        = metrics_interface_version;
    return result;
  }
};

/// Command that lists the available commands.
class help_remote_command : public remote_command
{
  const std::unordered_map<std::string, std::unique_ptr<remote_command>>& commands;

public:
  explicit help_remote_command(const std::unordered_map<std::string, std::unique_ptr<remote_command>>& commands_) :
    commands(commands_)
  {
  }

  // See interface for documentation.
  std::string_view get_name() const override { return "help"; }

  // See interface for documentation.
  std::string_view get_description() const override { return "List the available commands"; }

  // See interface for documentation.
  expected<nlohmann::json, std::string> execute(const nlohmann::json& json) override
  {
    // Sort the commands by name, the command map has no defined order.
    std::vector<const remote_command*> sorted_cmds;
    sorted_cmds.reserve(commands.size());
    for (const auto& [name, cmd] : commands) {
      sorted_cmds.push_back(cmd.get());
    }
    std::sort(sorted_cmds.begin(), sorted_cmds.end(), [](const remote_command* lhs, const remote_command* rhs) {
      return lhs->get_name() < rhs->get_name();
    });

    nlohmann::json  result;
    nlohmann::json& cmd_list = result["commands"];
    cmd_list                 = nlohmann::json::array();
    for (const auto* cmd : sorted_cmds) {
      cmd_list.push_back({{"name", cmd->get_name()}, {"description", cmd->get_description()}});
    }
    return result;
  }
};

/// Command that manages closing the application.
class quit_remote_command : public remote_command
{
public:
  // See interface for documentation.
  std::string_view get_name() const override { return "quit"; }

  // See interface for documentation.
  std::string_view get_description() const override { return "Quit application"; }

  // See interface for documentation.
  expected<nlohmann::json, std::string> execute(const nlohmann::json& json) override
  {
    std::raise(SIGTERM);
    return {};
  }
};

} // namespace

nlohmann::json ocudu::app_services::redact_remote_audit_json(const nlohmann::json& input)
{
  if (input.is_object()) {
    nlohmann::json sanitized = nlohmann::json::object();
    for (auto it = input.begin(); it != input.end(); ++it) {
      if (is_sensitive_key(it.key())) {
        sanitized[it.key()] = "[REDACTED]";
      } else {
        sanitized[it.key()] = redact_remote_audit_json(it.value());
      }
    }
    return sanitized;
  }
  if (input.is_array()) {
    nlohmann::json sanitized = nlohmann::json::array();
    for (const auto& elem : input) {
      sanitized.push_back(redact_remote_audit_json(elem));
    }
    return sanitized;
  }
  return input;
}

/// Builds a successful response encoded in JSON format, nesting a non-null payload under "result".
static std::string build_success_response(std::string_view cmd, const nlohmann::json& payload = {})
{
  nlohmann::json response;
  response["cmd"]       = cmd;
  response["timestamp"] = app_helpers::get_time_stamp();
  if (!payload.is_null()) {
    response["result"] = payload;
  }
  return response.dump();
}

/// Parses a version string with the format "MAJOR" or "MAJOR.MINOR".
static std::optional<interface_version> parse_interface_version(std::string_view str)
{
  auto parse_number = [](std::string_view number) -> std::optional<unsigned> {
    unsigned value = 0;
    auto [ptr, ec] = std::from_chars(number.data(), number.data() + number.size(), value);
    if (number.empty() || ec != std::errc() || ptr != number.data() + number.size()) {
      return std::nullopt;
    }
    return value;
  };

  interface_version version;
  auto              dot_pos = str.find('.');
  auto              major   = parse_number(str.substr(0, dot_pos));
  if (!major) {
    return std::nullopt;
  }
  version.major = *major;

  if (dot_pos != std::string_view::npos) {
    version.minor = parse_number(str.substr(dot_pos + 1));
    if (!version.minor) {
      return std::nullopt;
    }
  }
  return version;
}

/// Checks that the version requested by a client is supported by this server. The major versions must match, and a
/// requested minor version must not be newer than the one of the server.
static bool is_interface_version_supported(const interface_version& requested)
{
  auto supported = parse_interface_version(remote_control_interface_version);
  ocudu_assert(supported && supported->minor, "Invalid remote control interface version");

  if (requested.major != supported->major) {
    return false;
  }
  return !requested.minor || *requested.minor <= *supported->minor;
}

remote_command_dispatcher::remote_command_dispatcher() : remote_command_dispatcher(remote_control_security_config{}) {}

remote_command_dispatcher::remote_command_dispatcher(remote_control_security_config security_cfg,
                                                     remote_audit_sink              audit_sink_,
                                                     system_clock_fn                sys_clock_,
                                                     steady_clock_fn                steady_clock_) :
  security(std::move(security_cfg)),
  audit_sink(std::move(audit_sink_)),
  sys_clock(sys_clock_ ? std::move(sys_clock_) : []() { return std::chrono::system_clock::now(); }),
  steady_clock(steady_clock_ ? std::move(steady_clock_) : []() { return std::chrono::steady_clock::now(); })
{
  add_command(std::make_unique<version_remote_command>());
  add_command(std::make_unique<help_remote_command>(commands));
  add_command(std::make_unique<quit_remote_command>());
}

void remote_command_dispatcher::add_command(std::unique_ptr<remote_command> cmd)
{
  auto& entry = commands[std::string(cmd->get_name())];
  entry       = std::move(cmd);
}

void remote_command_dispatcher::set_audit_sink(remote_audit_sink sink)
{
  audit_sink = std::move(sink);
}

void remote_command_dispatcher::set_command_role(std::string cmd_name, remote_control_role role)
{
  security.command_roles[std::move(cmd_name)] = role;
}

bool remote_command_dispatcher::allow_rate_limit()
{
  if (security.max_commands_per_second == 0U) {
    return true;
  }
  const auto now = steady_clock();
  while (!request_timestamps.empty() && (now - request_timestamps.front()) >= std::chrono::seconds(1)) {
    request_timestamps.pop_front();
  }
  if (request_timestamps.size() >= security.max_commands_per_second) {
    return false;
  }
  request_timestamps.push_back(now);
  return true;
}

expected<remote_command_dispatcher::authenticated_principal, std::string>
remote_command_dispatcher::authenticate_request(const nlohmann::json& req, std::string_view cmd_value) const
{
  // Collect all active credential entries (top-level default plus per-role credentials).
  std::vector<remote_control_credential> active_creds = security.credentials;
  if (!security.auth_token.empty() || !security.hmac_secret.empty()) {
    remote_control_credential top;
    top.actor       = security.default_actor.empty() ? "default" : security.default_actor;
    top.role        = security.default_role;
    top.auth_token  = security.auth_token;
    top.hmac_secret = security.hmac_secret;
    active_creds.push_back(std::move(top));
  }

  if (active_creds.empty()) {
    return make_unexpected("Authentication is enabled but no credentials are configured");
  }

  std::optional<std::string_view> requested_actor;
  if (auto actor_it = req.find("actor"); actor_it != req.end()) {
    if (!actor_it->is_string()) {
      return make_unexpected("'actor' field must be a string");
    }
    requested_actor = actor_it->get_ref<const nlohmann::json::string_t&>();
  }

  // Prefer HMAC-SHA256 authentication when "hmac" is supplied.
  if (auto hmac_it = req.find("hmac"); hmac_it != req.end()) {
    if (!hmac_it->is_string()) {
      return make_unexpected("'hmac' field must be a hex string");
    }
    auto ts_it = req.find("timestamp_ms");
    if (ts_it == req.end() || !ts_it->is_number_integer()) {
      return make_unexpected("Missing or invalid 'timestamp_ms' for HMAC authentication");
    }
    const int64_t req_ts_ms = ts_it->get<int64_t>();
    const int64_t now_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(sys_clock().time_since_epoch()).count();
    const int64_t skew_ms = std::llabs(now_ms - req_ts_ms);
    if (skew_ms > security.max_timestamp_skew.count()) {
      return make_unexpected("HMAC request timestamp outside allowed replay window");
    }

    const std::string received_hmac = to_lower_ascii(hmac_it->get_ref<const nlohmann::json::string_t&>());
    std::optional<authenticated_principal> matched;
    for (const remote_control_credential& cred : active_creds) {
      if (cred.hmac_secret.empty()) {
        continue;
      }
      if (requested_actor.has_value() && cred.actor != *requested_actor) {
        continue;
      }
      std::string expected_hmac = compute_remote_hmac_sha256_hex(cred.hmac_secret, cmd_value, req_ts_ms);
      const bool  eq            = constant_time_string_equals(expected_hmac, received_hmac);
      mbedtls_platform_zeroize(expected_hmac.data(), expected_hmac.size());
      if (eq && !matched.has_value()) {
        matched = authenticated_principal{cred.actor, cred.role};
      }
    }
    if (!matched.has_value()) {
      return make_unexpected("HMAC signature verification failed");
    }
    return *matched;
  }

  // Fall back to constant-time bearer token authentication when "auth_token" is supplied.
  if (auto token_it = req.find("auth_token"); token_it != req.end()) {
    if (!token_it->is_string()) {
      return make_unexpected("'auth_token' field must be a string");
    }
    const auto& received_token = token_it->get_ref<const nlohmann::json::string_t&>();
    std::optional<authenticated_principal> matched;
    for (const remote_control_credential& cred : active_creds) {
      if (cred.auth_token.empty()) {
        continue;
      }
      if (requested_actor.has_value() && cred.actor != *requested_actor) {
        continue;
      }
      if (constant_time_string_equals(cred.auth_token, received_token) && !matched.has_value()) {
        matched = authenticated_principal{cred.actor, cred.role};
      }
    }
    if (!matched.has_value()) {
      return make_unexpected("Invalid bearer authentication token");
    }
    return *matched;
  }

  return make_unexpected("Missing authentication credentials ('auth_token' or 'hmac')");
}

std::optional<remote_control_role> remote_command_dispatcher::resolve_required_role(std::string_view cmd_value) const
{
  // Explicit policy overrides take highest precedence.
  if (auto it = security.command_roles.find(std::string(cmd_value)); it != security.command_roles.end()) {
    return it->second;
  }

  // Built-in viewer (read-only) commands.
  if (cmd_value == "version" || cmd_value == "help" || cmd_value == "defense_health" ||
      cmd_value == "metrics_subscribe" || cmd_value == "metrics_unsubscribe" || cmd_value == "status" ||
      cmd_value == "metrics" || cmd_value == "icic_status" || cmd_value == "son_status" ||
      cmd_value == "antijam_status" || cmd_value == "emcon_status" || cmd_value == "sync_hop_status" ||
      cmd_value == "ooda_status" || cmd_value == "mobility_observed_neighbors" || cmd_value == "cell_status") {
    return remote_control_role::viewer;
  }

  // Built-in operator (tactical / operational RAN control) commands.
  if (cmd_value == "cell" || starts_with(cmd_value, "cell_") || cmd_value == "emcon" ||
      starts_with(cmd_value, "emcon_") || cmd_value == "antijam" || starts_with(cmd_value, "antijam_") ||
      cmd_value == "icic_mask_set" || starts_with(cmd_value, "icic_") || starts_with(cmd_value, "son_") ||
      cmd_value == "stealth_power_set" || cmd_value == "lpi_set" || starts_with(cmd_value, "sync_hop_") ||
      starts_with(cmd_value, "ooda_") || starts_with(cmd_value, "mobility_") || starts_with(cmd_value, "trigger_") ||
      cmd_value == "uac" || starts_with(cmd_value, "uac_") || cmd_value == "pnt" || starts_with(cmd_value, "pnt_") ||
      cmd_value == "tx_gain" || cmd_value == "rx_gain" || starts_with(cmd_value, "carrier_") ||
      starts_with(cmd_value, "spectrum_")) {
    return remote_control_role::operator_role;
  }

  // Built-in admin (destructive / security-critical) commands.
  if (cmd_value == "quit" || cmd_value == "emergency_zeroize" || cmd_value == "zeroize" ||
      starts_with(cmd_value, "zeroize_") || starts_with(cmd_value, "security_")) {
    return remote_control_role::admin;
  }

  if (security.fail_closed_unmapped) {
    return std::nullopt;
  }
  return remote_control_role::admin;
}

void remote_command_dispatcher::emit_audit_record(std::string_view      actor,
                                                  std::string_view      role,
                                                  std::string_view      cmd,
                                                  std::string_view      outcome,
                                                  std::string_view      reason,
                                                  const nlohmann::json* request_json) const
{
  if (!security.audit_log_enabled && !audit_sink) {
    return;
  }

  const int64_t ts_ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(sys_clock().time_since_epoch()).count();

  nlohmann::json record;
  record["event"]   = "oam_audit";
  record["ts_ms"]   = ts_ms;
  record["actor"]   = actor;
  record["role"]    = role;
  record["cmd"]     = cmd;
  record["outcome"] = outcome;
  record["reason"]  = reason;
  if (request_json != nullptr) {
    record["request"] = redact_remote_audit_json(*request_json);
  }

  const std::string serialized = record.dump();
  if (audit_sink) {
    audit_sink(serialized);
  }
  if (security.audit_log_enabled) {
    ocudulog::fetch_basic_logger("OAM").info("{}", serialized);
  }
}

std::string remote_command_dispatcher::handle_request(std::string_view request)
{
  nlohmann::json req;

  try {
    req = nlohmann::json::parse(request);
  } catch (const nlohmann::json::parse_error& e) {
    emit_audit_record("anonymous", "none", "", "error", "json_parse_error");
    return build_remote_error_response(e.what());
  }

  std::string cmd_for_audit;
  if (auto cmd_it = req.find("cmd"); cmd_it != req.end() && cmd_it->is_string()) {
    cmd_for_audit = cmd_it->get<std::string>();
  }

  if (!allow_rate_limit()) {
    emit_audit_record("anonymous", "none", cmd_for_audit, "denied", "rate_limit_exceeded", &req);
    return build_remote_error_response(
        "Rate limit exceeded", cmd_for_audit.empty() ? std::nullopt : std::optional<std::string>(cmd_for_audit));
  }

  auto cmd_key = req.find("cmd");
  if (cmd_key == req.end()) {
    emit_audit_record("anonymous", "none", "", "error", "missing_cmd", &req);
    return build_remote_error_response("'cmd' object is missing and it is mandatory");
  }

  if (!cmd_key->is_string()) {
    emit_audit_record("anonymous", "none", "", "error", "invalid_cmd_type", &req);
    return build_remote_error_response("'cmd' object value type should be a string");
  }

  const auto& cmd_value = cmd_key.value().get_ref<const nlohmann::json::string_t&>();

  std::string actor = "anonymous";
  std::string role  = "unauthenticated";

  if (security.auth_enabled) {
    auto auth_res = authenticate_request(req, cmd_value);
    if (!auth_res.has_value()) {
      emit_audit_record("anonymous", "none", cmd_value, "denied", auth_res.error(), &req);
      return build_remote_error_response(auth_res.error(), cmd_value);
    }

    actor = auth_res->actor;
    role  = std::string(to_string(auth_res->role));

    const std::optional<remote_control_role> required_role = resolve_required_role(cmd_value);
    if (!required_role.has_value()) {
      const std::string reason = fmt::format("Command '{}' denied by fail-closed RBAC policy", cmd_value);
      emit_audit_record(actor, role, cmd_value, "denied", reason, &req);
      return build_remote_error_response(reason, cmd_value);
    }

    if (static_cast<uint8_t>(auth_res->role) < static_cast<uint8_t>(*required_role)) {
      const std::string reason = fmt::format("Insufficient RBAC role '{}' for command '{}' (requires '{}')",
                                             to_string(auth_res->role),
                                             cmd_value,
                                             to_string(*required_role));
      emit_audit_record(actor, role, cmd_value, "denied", reason, &req);
      return build_remote_error_response(reason, cmd_value);
    }
  }

  if (auto version_key = req.find("version"); version_key != req.end()) {
    if (!version_key->is_string()) {
      emit_audit_record(actor, role, cmd_value, "error", "invalid_version_type", &req);
      return build_remote_error_response("'version' object value type should be a string", cmd_value);
    }
    const auto& version_value = version_key.value().get_ref<const nlohmann::json::string_t&>();
    auto        version       = parse_interface_version(version_value);
    if (!version) {
      const std::string err =
          fmt::format("Invalid 'version' value '{}', expected 'MAJOR' or 'MAJOR.MINOR'", version_value);
      emit_audit_record(actor, role, cmd_value, "error", err, &req);
      return build_remote_error_response(err, cmd_value);
    }
    if (!is_interface_version_supported(*version)) {
      const std::string err = fmt::format("Unsupported remote control interface version '{}', the server "
                                          "implements version '{}'",
                                          version_value,
                                          remote_control_interface_version);
      emit_audit_record(actor, role, cmd_value, "error", err, &req);
      return build_remote_error_response(err, cmd_value);
    }
  }

  if (auto cmd = commands.find(cmd_value); cmd != commands.end()) {
    auto response_payload = cmd->second->execute(req);
    if (!response_payload) {
      emit_audit_record(actor, role, cmd_value, "error", response_payload.error(), &req);
      return build_remote_error_response(response_payload.error(), cmd_value);
    }

    emit_audit_record(actor, role, cmd_value, "allowed", "ok", &req);
    return build_success_response(cmd_value, response_payload.value());
  }

  const std::string err = fmt::format("Unknown command type: {}", cmd_value);
  emit_audit_record(actor, role, cmd_value, "error", err, &req);
  return build_remote_error_response(err, cmd_value);
}
