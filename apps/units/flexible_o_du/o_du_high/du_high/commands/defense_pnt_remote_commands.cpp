// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "apps/units/flexible_o_du/o_du_high/du_high/commands/defense_pnt_remote_commands.h"
#include "nlohmann/json.hpp"
#include "fmt/format.h"

using namespace ocudu;

nlohmann::json ocudu::timing_sync_status_to_json(const defense::timing_sync_status& status)
{
  return nlohmann::json{
      {"active_source", std::string(defense::to_string(status.active_source))},
      {"override_source",
       status.source_override.has_value() ? std::string(defense::to_string(*status.source_override))
                                          : std::string("auto")},
      {"state", std::string(defense::to_string(status.state))},
      {"holdover_elapsed_ms", status.holdover_elapsed.count()},
      {"estimated_phase_error_ns", status.estimated_phase_error_ns},
      {"phase_error_budget_ns", status.phase_error_budget_ns},
      {"budget_remaining_pct", status.budget_remaining_pct},
      {"time_to_budget_exceeded_ms", status.time_to_budget_exceeded.count()},
      {"active_drift_ppb", status.active_drift_ppb},
      {"spoofing_events_detected", status.spoofing_events_detected},
      {"ota_anomalies_detected", status.ota_anomalies_detected},
      {"gnss_healthy", status.gnss_healthy},
      {"csac_healthy", status.csac_healthy},
      {"ota_healthy", status.ota_healthy},
      {"gnss_quarantined", status.gnss_quarantined},
      {"quarantine_remaining_ms", status.quarantine_remaining.count()},
      {"recovery_clean_count", status.recovery_clean_count},
      {"recovery_required_samples", status.recovery_required_samples},
      {"guard_expand_recommended", status.guard_expand_recommended},
      {"rf_blanked", status.rf_blanked},
  };
}

expected<nlohmann::json, std::string> pnt_status_remote_command::execute(const nlohmann::json& json)
{
  if (!json.is_null() && !json.is_object()) {
    return make_unexpected("pnt_status payload must be a JSON object");
  }
  return timing_sync_status_to_json(supervisor.get_status());
}

expected<nlohmann::json, std::string> pnt_source_override_remote_command::execute(const nlohmann::json& json)
{
  if (!json.is_object()) {
    return make_unexpected("pnt_source_override payload must be a JSON object");
  }

  const auto source_it = json.find("source");
  if (source_it == json.end()) {
    return make_unexpected("'source' field is missing and is mandatory");
  }
  if (!source_it->is_string()) {
    return make_unexpected("'source' field value type must be a string");
  }

  const std::string&                         source_str = source_it->get_ref<const nlohmann::json::string_t&>();
  std::optional<defense::timing_sync_source> parsed_source;
  if (source_str != "auto") {
    parsed_source = defense::parse_timing_sync_source(source_str);
    if (!parsed_source.has_value()) {
      return make_unexpected(fmt::format(
          "Invalid 'source' value '{}'; expected one of: auto, gnss_ptp, csac_holdover, ota_iab_sync, freerun_degraded",
          source_str));
    }
  }

  bool clear_quarantine = false;
  if (const auto clear_it = json.find("clear_quarantine"); clear_it != json.end()) {
    if (!clear_it->is_boolean()) {
      return make_unexpected("'clear_quarantine' field value type must be a boolean");
    }
    clear_quarantine = clear_it->get<bool>();
  }

  const defense::timing_sync_status updated = supervisor.set_source_override(parsed_source, clear_quarantine);
  return timing_sync_status_to_json(updated);
}
