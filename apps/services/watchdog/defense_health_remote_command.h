// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "apps/services/remote_control/remote_command.h"
#include "apps/services/watchdog/defense_watchdog.h"

namespace ocudu {
namespace app_services {

/// Remote command returning a live JSON snapshot of defense health watchdog state, probes, and alarms.
class defense_health_remote_command : public remote_command
{
public:
  explicit defense_health_remote_command(defense_watchdog& watchdog_);

  // See interface for documentation.
  std::string_view get_name() const override { return "defense_health"; }

  // See interface for documentation.
  std::string_view get_description() const override
  {
    return "Report defense health watchdog status, component states, and active alarms";
  }

  // See interface for documentation.
  expected<nlohmann::json, std::string> execute(const nlohmann::json& json) override;

private:
  defense_watchdog& watchdog;
};

} // namespace app_services
} // namespace ocudu
