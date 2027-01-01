// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "apps/services/remote_control/remote_command.h"
#include "ocudu/ran/defense/tactical_son_planner.h"
#include "ocudu/scheduler/synchronized_freq_hop.h"
#include <memory>
#include <mutex>

namespace ocudu {

/// Thread-safe process-wide or DU-scoped runtime wrapper around defense::tactical_son_planner.
class tactical_son_runtime
{
public:
  static tactical_son_runtime& instance();

  explicit tactical_son_runtime(defense::tactical_son_config cfg = {});

  void configure(defense::tactical_son_config cfg, const defense::son_rf_plan& initial_plan);

  size_t observe_neighbor(const defense::neighbor_cell_observation& obs);

  expected<defense::son_rf_plan, std::string> compute_plan(bool force = false);

  nlohmann::json get_status_json() const;

  bool is_enabled() const;

private:
  mutable std::mutex            mtx;
  bool                          enabled = false;
  defense::tactical_son_planner planner;
};

/// Remote command that feeds a neighbor cell RF observation into the Tactical SON planner (MOB-RF-001).
class son_observe_neighbor_remote_command : public app_services::remote_command
{
  tactical_son_runtime& runtime;

public:
  explicit son_observe_neighbor_remote_command(tactical_son_runtime& runtime_) : runtime(runtime_) {}

  std::string_view get_name() const override { return "son_observe_neighbor"; }

  std::string_view get_description() const override
  {
    return "Ingests a neighbor cell (PCI, ARFCN, RSRP, PRACH root) observation into the Tactical SON planner";
  }

  expected<nlohmann::json, std::string> execute(const nlohmann::json& json) override;
};

/// Remote command that triggers a Tactical SON RF self-planning computation (MOB-RF-001).
class son_plan_remote_command : public app_services::remote_command
{
  tactical_son_runtime& runtime;

public:
  explicit son_plan_remote_command(tactical_son_runtime& runtime_) : runtime(runtime_) {}

  std::string_view get_name() const override { return "son_plan"; }

  std::string_view get_description() const override
  {
    return "Computes a conflict-minimized (ARFCN, PCI, PRACH root, TX power) plan via Tactical SON";
  }

  expected<nlohmann::json, std::string> execute(const nlohmann::json& json) override;
};

/// Remote command that returns Tactical SON planner active plan, observations, and cooldown state.
class son_status_remote_command : public app_services::remote_command
{
  tactical_son_runtime& runtime;

public:
  explicit son_status_remote_command(tactical_son_runtime& runtime_) : runtime(runtime_) {}

  std::string_view get_name() const override { return "son_status"; }

  std::string_view get_description() const override
  {
    return "Returns Tactical SON active RF plan, observed neighbor list, and replan counters";
  }

  expected<nlohmann::json, std::string> execute(const nlohmann::json& json) override;
};

/// Remote command that schedules a coordinated SFN-boundary bubble frequency hop on a cell.
class sync_hop_schedule_remote_command : public app_services::remote_command
{
  scheduler_sync_hop_handler& handler;

public:
  explicit sync_hop_schedule_remote_command(scheduler_sync_hop_handler& handler_) : handler(handler_) {}

  // See interface for documentation.
  std::string_view get_name() const override { return "sync_hop_schedule"; }

  // See interface for documentation.
  std::string_view get_description() const override
  {
    return "Schedules a coordinated SFN-boundary synchronized frequency hop for the cell and attached UEs";
  }

  // See interface for documentation.
  expected<nlohmann::json, std::string> execute(const nlohmann::json& json) override;
};

/// Remote command that reports live coordinated SFN-boundary frequency hop status and counters.
class sync_hop_status_remote_command : public app_services::remote_command
{
  scheduler_sync_hop_handler& handler;

public:
  explicit sync_hop_status_remote_command(scheduler_sync_hop_handler& handler_) : handler(handler_) {}

  // See interface for documentation.
  std::string_view get_name() const override { return "sync_hop_status"; }

  // See interface for documentation.
  std::string_view get_description() const override
  {
    return "Returns synchronized frequency hop state, target execution SFN/slot, countdown, and rollback counters";
  }

  // See interface for documentation.
  expected<nlohmann::json, std::string> execute(const nlohmann::json& json) override;
};

} // namespace ocudu
