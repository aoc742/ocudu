// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "apps/services/remote_control/remote_command.h"
#include "ocudu/du/du_high/defense_emcon_config.h"

namespace ocudu {

/// Remote command setting the runtime EMCON posture and optional holdover window.
class emcon_set_remote_command : public app_services::remote_command
{
  defense_emcon_handler& handler;

public:
  explicit emcon_set_remote_command(defense_emcon_handler& handler_) : handler(handler_) {}

  // See interface for documentation.
  std::string_view get_name() const override { return "emcon_set"; }

  // See interface for documentation.
  std::string_view get_description() const override
  {
    return "Sets EMCON posture (active, tx_minimal_beacon, rx_only_silent) and optional holdover_ms";
  }

  // See interface for documentation.
  expected<nlohmann::json, std::string> execute(const nlohmann::json& json) override;
};

/// Remote command reporting live EMCON, LPI/LPD, and stealth power telemetry.
class emcon_status_remote_command : public app_services::remote_command
{
  defense_emcon_handler& handler;

public:
  explicit emcon_status_remote_command(defense_emcon_handler& handler_) : handler(handler_) {}

  // See interface for documentation.
  std::string_view get_name() const override { return "emcon_status"; }

  // See interface for documentation.
  std::string_view get_description() const override
  {
    return "Returns current EMCON mode, suppression counters, holdover telemetry, LPI, and stealth power settings";
  }

  // See interface for documentation.
  expected<nlohmann::json, std::string> execute(const nlohmann::json& json) override;
};

/// Remote command configuring runtime LPI/LPD SSB and SIB1 broadcast parameters.
class lpi_set_remote_command : public app_services::remote_command
{
  defense_emcon_handler& handler;

public:
  explicit lpi_set_remote_command(defense_emcon_handler& handler_) : handler(handler_) {}

  // See interface for documentation.
  std::string_view get_name() const override { return "lpi_set"; }

  // See interface for documentation.
  std::string_view get_description() const override
  {
    return "Configures LPI/LPD ssb_period_ms, ssb_beam_mask, sib1_period_ms, and on_demand_sib1_only";
  }

  // See interface for documentation.
  expected<nlohmann::json, std::string> execute(const nlohmann::json& json) override;
};

/// Remote command configuring runtime stealth DL TX backoff and UL closed-loop power backoff/cap.
class stealth_power_set_remote_command : public app_services::remote_command
{
  defense_emcon_handler& handler;

public:
  explicit stealth_power_set_remote_command(defense_emcon_handler& handler_) : handler(handler_) {}

  // See interface for documentation.
  std::string_view get_name() const override { return "stealth_power_set"; }

  // See interface for documentation.
  std::string_view get_description() const override
  {
    return "Configures stealth tx_backoff_db, ul_sinr_backoff_db, and optional ul_power_cap_db";
  }

  // See interface for documentation.
  expected<nlohmann::json, std::string> execute(const nlohmann::json& json) override;
};

} // namespace ocudu
