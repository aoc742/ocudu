// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "apps/services/watchdog/defense_health_remote_command.h"

using namespace ocudu;
using namespace app_services;

defense_health_remote_command::defense_health_remote_command(defense_watchdog& watchdog_) : watchdog(watchdog_) {}

expected<nlohmann::json, std::string> defense_health_remote_command::execute(const nlohmann::json& json)
{
  if (auto refresh_it = json.find("refresh"); refresh_it != json.end()) {
    if (!refresh_it->is_boolean()) {
      return make_unexpected("'refresh' parameter must be a boolean");
    }
    if (refresh_it->get<bool>()) {
      watchdog.evaluate();
    }
  }

  const watchdog_health_snapshot snap = watchdog.get_snapshot();

  nlohmann::json result;
  result["node_id"]   = snap.node_id;
  result["state"]     = to_string(snap.aggregate_state);
  result["uptime_ms"] = snap.uptime.count();

  nlohmann::json components;
  components["late_tx"] = {
      {"state", to_string(snap.late_tx_state)},
      {"in_window", snap.late_tx_in_window},
      {"total", snap.total_late_tx_deadlines},
  };

  nlohmann::json execs = nlohmann::json::object();
  for (const watchdog_executor_snapshot& exec : snap.executors) {
    execs[exec.name] = {
        {"state", to_string(exec.state)},
        {"stall_ms", exec.stall.count()},
    };
  }
  components["executors"] = std::move(execs);

  nlohmann::json links = nlohmann::json::object();
  for (const watchdog_link_snapshot& link : snap.links) {
    links[std::string(to_string(link.id))] = {
        {"status", to_string(link.status)},
        {"state", to_string(link.state)},
        {"detail", link.detail},
    };
  }
  components["links"]  = std::move(links);
  result["components"] = std::move(components);

  nlohmann::json alarms = nlohmann::json::array();
  for (const watchdog_alarm& alarm : snap.active_alarms) {
    alarms.push_back({
        {"component", alarm.component},
        {"severity", to_string(alarm.severity)},
        {"detail", alarm.detail},
        {"raised_ts_ms", alarm.raised_ts_ms},
    });
  }
  result["active_alarms"] = std::move(alarms);

  result["counters"] = {
      {"evaluations", snap.total_evaluations},
      {"alarms_raised", snap.total_alarms_raised},
      {"recovery_invocations", snap.total_recovery_invocations},
      {"late_tx_total", snap.total_late_tx_deadlines},
  };
  result["systemd_notify_status"] = snap.systemd_notify_status;

  return result;
}
