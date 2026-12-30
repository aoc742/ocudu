// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "apps/units/flexible_o_du/o_du_high/du_high/commands/defense_emcon_remote_commands.h"
#include "nlohmann/json.hpp"
#include "ocudu/adt/format.h"
#include <cmath>
#include <limits>

using namespace ocudu;

namespace {

/// Serializes an EMCON status snapshot into a JSON response object.
nlohmann::json serialize_status(const emcon_status_snapshot& st)
{
  nlohmann::json resp;
  resp["mode"]                = std::string(to_string(st.mode));
  resp["tx_muted"]            = st.tx_muted;
  resp["suppressed_slots"]    = st.suppressed_slots;
  resp["suppressed_ssbs"]     = st.suppressed_ssbs;
  resp["suppressed_sib1s"]    = st.suppressed_sib1s;
  resp["mode_transitions"]    = st.mode_transitions;
  resp["holdover_ms"]         = st.holdover_configured.count();
  resp["holdover_elapsed_ms"] = st.holdover_elapsed.count();
  resp["holdover_active"]     = st.holdover_active;
  resp["holdover_expired"]    = st.holdover_expired;
  if (st.lpi_ssb_period_override.has_value()) {
    resp["lpi_ssb_period_ms"] = st.lpi_ssb_period_override->count();
  } else {
    resp["lpi_ssb_period_ms"] = nullptr;
  }
  resp["lpi_ssb_beam_mask"] = st.lpi_ssb_beam_mask;
  if (st.lpi_sib1_rtx_period_override.has_value()) {
    resp["lpi_sib1_period_ms"] = st.lpi_sib1_rtx_period_override->count();
  } else {
    resp["lpi_sib1_period_ms"] = nullptr;
  }
  resp["on_demand_sib1_only"] = st.on_demand_sib1_only;
  resp["dl_tx_backoff_db"]    = st.dl_tx_backoff_db;
  resp["ul_sinr_backoff_db"]  = st.ul_sinr_backoff_db;
  if (st.ul_power_cap_db.has_value()) {
    resp["ul_power_cap_db"] = *st.ul_power_cap_db;
  } else {
    resp["ul_power_cap_db"] = nullptr;
  }
  return resp;
}

/// Parses a non-boolean JSON integer within [min_val, max_val].
expected<int64_t, std::string> parse_bounded_int(const nlohmann::json& value,
                                                 std::string_view      field,
                                                 int64_t               min_val,
                                                 int64_t               max_val)
{
  if (value.is_boolean() || !value.is_number_integer()) {
    return make_unexpected(fmt::format("'{}' must be an integer", field));
  }
  if (value.is_number_unsigned() &&
      value.get<uint64_t>() > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
    return make_unexpected(fmt::format("'{}' is out of range [{}, {}]", field, min_val, max_val));
  }
  const int64_t parsed = value.get<int64_t>();
  if (parsed < min_val || parsed > max_val) {
    return make_unexpected(fmt::format("'{}' value {} is out of range [{}, {}]", field, parsed, min_val, max_val));
  }
  return parsed;
}

/// Parses a non-boolean finite JSON number within [min_val, max_val].
expected<float, std::string>
parse_bounded_float(const nlohmann::json& value, std::string_view field, float min_val, float max_val)
{
  if (value.is_boolean() || !value.is_number()) {
    return make_unexpected(fmt::format("'{}' must be a numeric value", field));
  }
  const double raw = value.get<double>();
  if (!std::isfinite(raw)) {
    return make_unexpected(fmt::format("'{}' must be finite", field));
  }
  const float parsed = static_cast<float>(raw);
  if (parsed < min_val || parsed > max_val) {
    return make_unexpected(
        fmt::format("'{}' value {:.2f} is out of range [{:.2f}, {:.2f}]", field, parsed, min_val, max_val));
  }
  return parsed;
}

} // namespace

expected<nlohmann::json, std::string> emcon_set_remote_command::execute(const nlohmann::json& json)
{
  if (!json.is_object()) {
    return make_unexpected("emcon_set payload must be a JSON object");
  }

  auto mode_it = json.find("mode");
  if (mode_it == json.end()) {
    return make_unexpected("'mode' is missing and mandatory");
  }
  if (!mode_it->is_string()) {
    return make_unexpected("'mode' must be a string");
  }

  const auto parsed_mode = parse_emcon_mode(mode_it->get_ref<const nlohmann::json::string_t&>());
  if (!parsed_mode.has_value()) {
    return make_unexpected(fmt::format(
        "Invalid 'mode' value '{}'; valid modes are 'active', 'tx_minimal_beacon', 'rx_only_silent'",
        mode_it->get_ref<const nlohmann::json::string_t&>()));
  }

  std::optional<std::chrono::milliseconds> holdover;
  if (auto hold_it = json.find("holdover_ms"); hold_it != json.end()) {
    auto parsed = parse_bounded_int(*hold_it, "holdover_ms", 0, defense_emcon_limits::max_holdover.count());
    if (!parsed.has_value()) {
      return make_unexpected(parsed.error());
    }
    holdover.emplace(*parsed);
  }

  if (!handler.set_emcon_mode(*parsed_mode, holdover)) {
    return make_unexpected("Failed to apply EMCON mode transition");
  }

  return serialize_status(handler.get_status());
}

expected<nlohmann::json, std::string> emcon_status_remote_command::execute(const nlohmann::json& json)
{
  if (!json.is_null() && !json.is_object()) {
    return make_unexpected("emcon_status payload must be a JSON object or null");
  }
  return serialize_status(handler.get_status());
}

expected<nlohmann::json, std::string> lpi_set_remote_command::execute(const nlohmann::json& json)
{
  if (!json.is_object()) {
    return make_unexpected("lpi_set payload must be a JSON object");
  }

  lpi_broadcast_config cfg;
  bool                 has_any_field = false;

  if (auto ssb_period_it = json.find("ssb_period_ms"); ssb_period_it != json.end()) {
    has_any_field = true;
    if (ssb_period_it->is_null()) {
      cfg.clear_ssb_period_override = true;
    } else {
      auto parsed = parse_bounded_int(*ssb_period_it, "ssb_period_ms", 5, 160);
      if (!parsed.has_value()) {
        return make_unexpected(parsed.error());
      }
      const std::chrono::milliseconds period{*parsed};
      if (!is_valid_lpi_ssb_period(period)) {
        return make_unexpected(fmt::format(
            "Invalid 'ssb_period_ms' value {}; valid 3GPP TS 38.331 values are 5, 10, 20, 40, 80, 160", *parsed));
      }
      cfg.ssb_period_override = period;
    }
  }

  if (auto mask_it = json.find("ssb_beam_mask"); mask_it != json.end()) {
    has_any_field = true;
    if (mask_it->is_boolean() || !mask_it->is_number_integer()) {
      return make_unexpected("'ssb_beam_mask' must be an unsigned 64-bit integer");
    }
    if (mask_it->is_number_integer() && !mask_it->is_number_unsigned() && mask_it->get<int64_t>() < 0) {
      return make_unexpected("'ssb_beam_mask' must be non-negative");
    }
    cfg.ssb_beam_mask = mask_it->get<uint64_t>();
  }

  if (auto sib1_period_it = json.find("sib1_period_ms"); sib1_period_it != json.end()) {
    has_any_field = true;
    if (sib1_period_it->is_null()) {
      cfg.clear_sib1_period_override = true;
    } else {
      auto parsed = parse_bounded_int(*sib1_period_it, "sib1_period_ms", 20, 640);
      if (!parsed.has_value()) {
        return make_unexpected(parsed.error());
      }
      const std::chrono::milliseconds period{*parsed};
      if (!is_valid_lpi_sib1_period(period)) {
        return make_unexpected(fmt::format(
            "Invalid 'sib1_period_ms' value {}; valid values are 20, 40, 80, 160, 320, 640", *parsed));
      }
      cfg.sib1_rtx_period_override = period;
    }
  }

  if (auto on_demand_it = json.find("on_demand_sib1_only"); on_demand_it != json.end()) {
    has_any_field = true;
    if (!on_demand_it->is_boolean()) {
      return make_unexpected("'on_demand_sib1_only' must be a boolean");
    }
    cfg.on_demand_sib1_only = on_demand_it->get<bool>();
  }

  if (!has_any_field) {
    return make_unexpected(
        "lpi_set requires at least one of 'ssb_period_ms', 'ssb_beam_mask', 'sib1_period_ms', or 'on_demand_sib1_only'");
  }

  if (!handler.apply_lpi_config(cfg)) {
    return make_unexpected("Failed to apply LPI/LPD broadcast configuration");
  }

  return serialize_status(handler.get_status());
}

expected<nlohmann::json, std::string> stealth_power_set_remote_command::execute(const nlohmann::json& json)
{
  if (!json.is_object()) {
    return make_unexpected("stealth_power_set payload must be a JSON object");
  }

  stealth_power_config cfg;
  bool                 has_any_field = false;

  if (auto tx_it = json.find("tx_backoff_db"); tx_it != json.end()) {
    has_any_field = true;
    auto parsed = parse_bounded_float(*tx_it, "tx_backoff_db", 0.0f, defense_emcon_limits::max_dl_tx_backoff_db);
    if (!parsed.has_value()) {
      return make_unexpected(parsed.error());
    }
    cfg.dl_tx_backoff_db = *parsed;
  }

  if (auto ul_it = json.find("ul_sinr_backoff_db"); ul_it != json.end()) {
    has_any_field = true;
    auto parsed =
        parse_bounded_float(*ul_it, "ul_sinr_backoff_db", 0.0f, defense_emcon_limits::max_ul_sinr_backoff_db);
    if (!parsed.has_value()) {
      return make_unexpected(parsed.error());
    }
    cfg.ul_sinr_backoff_db = *parsed;
  }

  if (auto cap_it = json.find("ul_power_cap_db"); cap_it != json.end()) {
    has_any_field = true;
    if (cap_it->is_null()) {
      cfg.clear_ul_power_cap = true;
    } else {
      auto parsed = parse_bounded_float(
          *cap_it, "ul_power_cap_db", defense_emcon_limits::min_ul_power_cap_db, defense_emcon_limits::max_ul_power_cap_db);
      if (!parsed.has_value()) {
        return make_unexpected(parsed.error());
      }
      cfg.ul_power_cap_db = *parsed;
    }
  }

  if (!has_any_field) {
    return make_unexpected(
        "stealth_power_set requires at least one of 'tx_backoff_db', 'ul_sinr_backoff_db', or 'ul_power_cap_db'");
  }

  if (!handler.apply_stealth_power_config(cfg)) {
    return make_unexpected("Failed to apply stealth power configuration");
  }

  return serialize_status(handler.get_status());
}
