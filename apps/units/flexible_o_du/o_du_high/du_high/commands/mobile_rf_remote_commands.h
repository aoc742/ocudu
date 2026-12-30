// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "apps/services/remote_control/remote_command.h"
#include "ocudu/scheduler/synchronized_freq_hop.h"

namespace ocudu {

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
