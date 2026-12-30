// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "apps/services/remote_control/remote_command.h"
#include "ocudu/du/du_high/defense_emcon_config.h"
#include "ocudu/du/du_high/defense_ooda_engine.h"
#include "ocudu/ran/defense/sidelink_relay_controller.h"
#include "ocudu/ran/defense/timing_sync_supervisor.h"
#include "ocudu/scheduler/defense_antijam.h"
#include <memory>
#include <vector>

namespace ocudu {

/// Serializes an OODA engine status snapshot to JSON.
nlohmann::json ooda_status_to_json(const ooda_status_snapshot& status);

/// Serializes a PC5 sidelink relay controller status snapshot to JSON.
nlohmann::json sidelink_status_to_json(const defense::sidelink_status_snapshot& status);

/// Wires live DU handlers into the process OODA engine and registers OODA remote commands.
void register_mobile_ooda_commands(
    scheduler_antijam_handler*                                  antijam_ctrl,
    defense::timing_sync_supervisor*                            pnt_supervisor,
    defense_emcon_handler*                                      emcon_handler,
    std::vector<std::unique_ptr<app_services::remote_command>>& remote_cmds);

/// Registers PC5 sidelink resource pool and status remote commands.
void register_mobile_sidelink_commands(std::vector<std::unique_ptr<app_services::remote_command>>& remote_cmds);

/// Wires live DU handlers into the process OODA engine and registers OODA and sidelink remote commands.
void register_mobile_ooda_and_sidelink_commands(
    scheduler_antijam_handler*                                  antijam_ctrl,
    defense::timing_sync_supervisor*                            pnt_supervisor,
    defense_emcon_handler*                                      emcon_handler,
    std::vector<std::unique_ptr<app_services::remote_command>>& remote_cmds);

/// Remote command updating autonomous closed-loop EW OODA policy parameters.
class ooda_policy_set_remote_command final : public app_services::remote_command
{
  defense_ooda_engine& engine;

public:
  explicit ooda_policy_set_remote_command(defense_ooda_engine& engine_ = defense_ooda_engine::instance()) :
    engine(engine_)
  {
  }

  // See interface for documentation.
  std::string_view get_name() const override { return "ooda_policy_set"; }

  // See interface for documentation.
  std::string_view get_description() const override
  {
    return "Configures autonomous EW OODA policy rules and action_cooldown_ms";
  }

  // See interface for documentation.
  expected<nlohmann::json, std::string> execute(const nlohmann::json& json) override;
};

/// Remote command reporting active EW OODA policy settings, dispatch counters, and recent TAK/SIEM audit events.
class ooda_status_remote_command final : public app_services::remote_command
{
  defense_ooda_engine& engine;

public:
  explicit ooda_status_remote_command(defense_ooda_engine& engine_ = defense_ooda_engine::instance()) : engine(engine_) {}

  // See interface for documentation.
  std::string_view get_name() const override { return "ooda_status"; }

  // See interface for documentation.
  std::string_view get_description() const override
  {
    return "Returns autonomous EW OODA policy, action dispatch counts, and recent audit events";
  }

  // See interface for documentation.
  expected<nlohmann::json, std::string> execute(const nlohmann::json& json) override;
};

/// Remote command configuring a 3GPP TS 38.331 PC5 sidelink resource pool and optional U2N relay candidates.
class sidelink_pool_set_remote_command final : public app_services::remote_command
{
  defense::sidelink_relay_controller& controller;

public:
  explicit sidelink_pool_set_remote_command(
      defense::sidelink_relay_controller& controller_ = defense::sidelink_relay_controller::instance()) :
    controller(controller_)
  {
  }

  // See interface for documentation.
  std::string_view get_name() const override { return "sidelink_pool_set"; }

  // See interface for documentation.
  std::string_view get_description() const override
  {
    return "Configures a 3GPP TS 38.331 PC5 sidelink resource pool and optional U2N relay candidates";
  }

  // See interface for documentation.
  expected<nlohmann::json, std::string> execute(const nlohmann::json& json) override;
};

/// Remote command reporting active PC5 sidelink mode, configured pools, U2N relays, and EMCON handoff state.
class sidelink_status_remote_command final : public app_services::remote_command
{
  defense::sidelink_relay_controller& controller;

public:
  explicit sidelink_status_remote_command(
      defense::sidelink_relay_controller& controller_ = defense::sidelink_relay_controller::instance()) :
    controller(controller_)
  {
  }

  // See interface for documentation.
  std::string_view get_name() const override { return "sidelink_status"; }

  // See interface for documentation.
  std::string_view get_description() const override
  {
    return "Returns PC5 sidelink resource pools, U2N relay selections, and EMCON Mode-2 fallback status";
  }

  // See interface for documentation.
  expected<nlohmann::json, std::string> execute(const nlohmann::json& json) override;
};

} // namespace ocudu
