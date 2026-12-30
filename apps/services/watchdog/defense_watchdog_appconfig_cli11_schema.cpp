// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "defense_watchdog_appconfig_cli11_schema.h"
#include "defense_watchdog_appconfig.h"
#include "ocudu/support/cli11_utils.h"

using namespace ocudu;
using namespace app_services;

static void configure_cli11_watchdog_args(CLI::App& app, defense_watchdog_appconfig& config)
{
  add_option(app,
             "--enabled",
             config.enabled,
             "Enables the defense operational health watchdog and defense_health OAM command")
      ->capture_default_str();
  add_option(app, "--node_id", config.node_id, "Node identifier emitted in watchdog health snapshots and alarms")
      ->capture_default_str();
  add_option(app,
             "--late_tx_window_ms",
             config.late_tx_window_ms,
             "Sliding window duration in milliseconds for counting late TX real-time deadlines")
      ->capture_default_str()
      ->check(CLI::PositiveNumber);
  add_option(app,
             "--degraded_late_tx_deadlines_per_period",
             config.degraded_late_tx_deadlines_per_period,
             "Late TX deadlines per window triggering DEGRADED state")
      ->capture_default_str();
  add_option(app,
             "--max_late_tx_deadlines_per_period",
             config.max_late_tx_deadlines_per_period,
             "Late TX deadlines per window triggering CRITICAL state")
      ->capture_default_str()
      ->check(CLI::PositiveNumber);
  add_option(app,
             "--degraded_executor_stall_ms",
             config.degraded_executor_stall_ms,
             "Executor heartbeat silence threshold in milliseconds triggering DEGRADED state")
      ->capture_default_str()
      ->check(CLI::PositiveNumber);
  add_option(app,
             "--max_executor_stall_ms",
             config.max_executor_stall_ms,
             "Executor heartbeat silence threshold in milliseconds triggering CRITICAL state")
      ->capture_default_str()
      ->check(CLI::PositiveNumber);
  add_option(app,
             "--escalation_hysteresis_count",
             config.escalation_hysteresis_count,
             "Consecutive unhealthy evaluations required before escalating a component state")
      ->capture_default_str()
      ->check(CLI::PositiveNumber);
  add_option(app,
             "--recovery_hysteresis_count",
             config.recovery_hysteresis_count,
             "Consecutive healthier evaluations required before de-escalating or clearing an alarm")
      ->capture_default_str()
      ->check(CLI::PositiveNumber);
  add_option(app,
             "--enable_systemd_notify",
             config.enable_systemd_notify,
             "Enables sending systemd NOTIFY_SOCKET datagrams during watchdog evaluation")
      ->capture_default_str();
  add_option(app,
             "--systemd_notify_socket",
             config.systemd_notify_socket,
             "Optional explicit systemd NOTIFY_SOCKET path override");
}

void ocudu::app_services::configure_cli11_with_defense_watchdog_appconfig_schema(CLI::App&                   app,
                                                                                 defense_watchdog_appconfig& config)
{
  CLI::App* watchdog_subcmd =
      add_subcommand(app, "watchdog", "Defense operational health watchdog configuration")->configurable();
  configure_cli11_watchdog_args(*watchdog_subcmd, config);
}
