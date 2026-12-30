// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "apps/services/remote_control/remote_command.h"
#include "ocudu/ran/defense/timing_sync_supervisor.h"

namespace ocudu {

/// Serializes a defense PNT timing synchronization status snapshot to JSON.
nlohmann::json timing_sync_status_to_json(const defense::timing_sync_status& status);

/// Remote command returning defense PNT timing holdover, budget, and spoofing telemetry.
class pnt_status_remote_command : public app_services::remote_command
{
  defense::timing_sync_supervisor& supervisor;

public:
  explicit pnt_status_remote_command(defense::timing_sync_supervisor& supervisor_) : supervisor(supervisor_) {}

  // See interface for documentation.
  std::string_view get_name() const override { return "pnt_status"; }

  // See interface for documentation.
  std::string_view get_description() const override
  {
    return "Returns defense PNT timing synchronization, holdover, and anti-spoofing status";
  }

  // See interface for documentation.
  expected<nlohmann::json, std::string> execute(const nlohmann::json& json) override;
};

/// Remote command overriding the active PNT timing source or clearing GNSS spoofing quarantine.
class pnt_source_override_remote_command : public app_services::remote_command
{
  defense::timing_sync_supervisor& supervisor;

public:
  explicit pnt_source_override_remote_command(defense::timing_sync_supervisor& supervisor_) : supervisor(supervisor_) {}

  // See interface for documentation.
  std::string_view get_name() const override { return "pnt_source_override"; }

  // See interface for documentation.
  std::string_view get_description() const override
  {
    return "Overrides the defense PNT timing source or clears GNSS spoofing quarantine";
  }

  // See interface for documentation.
  expected<nlohmann::json, std::string> execute(const nlohmann::json& json) override;
};

} // namespace ocudu
