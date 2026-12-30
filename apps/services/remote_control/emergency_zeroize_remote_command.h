// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "apps/services/remote_control/remote_command.h"
#include "ocudu/ocudulog/ocudulog.h"
#include "ocudu/security/emergency_zeroize.h"
#include <chrono>
#include <ctime>
#include <iomanip>
#include <sstream>

namespace ocudu {

/// Remote command that deterministically wipes all registered cryptographic key stores upon explicit confirmation
/// (FIPS 140-3 Section 7.9).
class emergency_zeroize_remote_command final : public app_services::remote_command
{
public:
  explicit emergency_zeroize_remote_command(
      security::emergency_zeroize_registry& registry_ = security::emergency_zeroize_registry::instance()) :
    registry(registry_)
  {
  }

  std::string_view get_name() const override { return "emergency_zeroize"; }

  std::string_view get_description() const override
  {
    return "Deterministically zeroize all registered cryptographic key stores: {confirm: true}";
  }

  expected<nlohmann::json, std::string> execute(const nlohmann::json& json) override
  {
    auto confirm_it = json.find("confirm");
    if (confirm_it == json.end() || !confirm_it->is_boolean() || !confirm_it->get<bool>()) {
      return make_unexpected("'confirm' must be explicitly set to true to execute emergency_zeroize");
    }

    auto& logger = ocudulog::fetch_basic_logger("SEC");
    logger.warning("Executing remote emergency_zeroize command");

    const security::emergency_zeroize_report report = registry.trigger_zeroize();

    const auto unix_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(report.timestamp.time_since_epoch()).count();
    const std::time_t tt = std::chrono::system_clock::to_time_t(report.timestamp);
    std::tm           utc_tm{};
    ::gmtime_r(&tt, &utc_tm);
    std::ostringstream ts_ss;
    ts_ss << std::put_time(&utc_tm, "%Y-%m-%dT%H:%M:%SZ");

    nlohmann::json result;
    result["status"]            = "zeroized";
    result["wiped_components"]  = report.wiped_components;
    result["timestamp_utc"]     = ts_ss.str();
    result["timestamp_unix_ms"] = unix_ms;
    result["components"]        = report.component_names;
    return result;
  }

private:
  security::emergency_zeroize_registry& registry;
};

} // namespace ocudu
