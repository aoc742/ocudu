// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "apps/services/remote_control/remote_command.h"
#include "ocudu/scheduler/defense_antijam.h"

namespace ocudu {

/// Remote command that sets anti-jam PRB notching mode and manual UL/DL PRB notch masks.
class antijam_notch_set_remote_command : public app_services::remote_command
{
  scheduler_antijam_handler& handler;

public:
  explicit antijam_notch_set_remote_command(scheduler_antijam_handler& handler_) : handler(handler_) {}

  // See interface for documentation.
  std::string_view get_name() const override { return "antijam_notch_set"; }

  // See interface for documentation.
  std::string_view get_description() const override
  {
    return "Configures anti-jam mode and UL/DL notched PRB lists without restarting the cell";
  }

  // See interface for documentation.
  expected<nlohmann::json, std::string> execute(const nlohmann::json& json) override;
};

/// Remote command that reports live EW jammer classification, active notches, noise floor, and escape state.
class antijam_status_remote_command : public app_services::remote_command
{
  scheduler_antijam_handler& handler;

public:
  explicit antijam_status_remote_command(scheduler_antijam_handler& handler_) : handler(handler_) {}

  // See interface for documentation.
  std::string_view get_name() const override { return "antijam_status"; }

  // See interface for documentation.
  std::string_view get_description() const override
  {
    return "Returns anti-jam interference classification, active UL/DL PRB notches, and escape-channel state";
  }

  // See interface for documentation.
  expected<nlohmann::json, std::string> execute(const nlohmann::json& json) override;
};

/// Remote command that triggers an escape-channel RF frequency retune on a cell.
class antijam_escape_trigger_remote_command : public app_services::remote_command
{
  scheduler_antijam_handler& handler;

public:
  explicit antijam_escape_trigger_remote_command(scheduler_antijam_handler& handler_) : handler(handler_) {}

  // See interface for documentation.
  std::string_view get_name() const override { return "antijam_escape_trigger"; }

  // See interface for documentation.
  std::string_view get_description() const override
  {
    return "Triggers an escape-channel retune to a specified target DL ARFCN or next clean pre-cleared channel";
  }

  // See interface for documentation.
  expected<nlohmann::json, std::string> execute(const nlohmann::json& json) override;
};

/// Remote command that sets data-plane ICIC PRB avoidance masks (UE PDSCH/PUSCH only; control channels preserved).
class icic_mask_set_remote_command : public app_services::remote_command
{
  scheduler_antijam_handler& handler;

public:
  explicit icic_mask_set_remote_command(scheduler_antijam_handler& handler_) : handler(handler_) {}

  // See interface for documentation.
  std::string_view get_name() const override { return "icic_mask_set"; }

  // See interface for documentation.
  std::string_view get_description() const override
  {
    return "Configures zero-downtime data-plane ICIC DL/UL PRB avoidance masks (preserves SSB, CORESET#0, PRACH, PUCCH)";
  }

  // See interface for documentation.
  expected<nlohmann::json, std::string> execute(const nlohmann::json& json) override;
};

/// Remote command that reports live data-plane ICIC PRB mask and interference state for a cell.
class icic_status_remote_command : public app_services::remote_command
{
  scheduler_antijam_handler& handler;

public:
  explicit icic_status_remote_command(scheduler_antijam_handler& handler_) : handler(handler_) {}

  // See interface for documentation.
  std::string_view get_name() const override { return "icic_status"; }

  // See interface for documentation.
  std::string_view get_description() const override
  {
    return "Returns active data-plane ICIC DL/UL PRB masks, usable PRB counts, and interference telemetry";
  }

  // See interface for documentation.
  expected<nlohmann::json, std::string> execute(const nlohmann::json& json) override;
};

} // namespace ocudu
