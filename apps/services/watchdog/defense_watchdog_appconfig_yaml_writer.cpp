// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "defense_watchdog_appconfig_yaml_writer.h"
#include "defense_watchdog_appconfig.h"

using namespace ocudu;
using namespace app_services;

void ocudu::app_services::fill_defense_watchdog_config_in_yaml_schema(YAML::Node&                       node,
                                                                       const defense_watchdog_appconfig& config)
{
  YAML::Node w                                  = node["watchdog"];
  w["enabled"]                                  = config.enabled;
  w["node_id"]                                  = config.node_id;
  w["late_tx_window_ms"]                        = config.late_tx_window_ms;
  w["degraded_late_tx_deadlines_per_period"]    = config.degraded_late_tx_deadlines_per_period;
  w["max_late_tx_deadlines_per_period"]         = config.max_late_tx_deadlines_per_period;
  w["degraded_executor_stall_ms"]               = config.degraded_executor_stall_ms;
  w["max_executor_stall_ms"]                    = config.max_executor_stall_ms;
  w["escalation_hysteresis_count"]              = config.escalation_hysteresis_count;
  w["recovery_hysteresis_count"]                = config.recovery_hysteresis_count;
  w["enable_systemd_notify"]                    = config.enable_systemd_notify;
  if (!config.systemd_notify_socket.empty()) {
    w["systemd_notify_socket"] = config.systemd_notify_socket;
  }
}
