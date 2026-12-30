// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "apps/services/watchdog/defense_watchdog.h"
#include <cstdint>
#include <string>

namespace ocudu {
namespace app_services {

/// Application-level YAML/CLI11 configuration for the defense operational health watchdog (DEF-OAM-002).
struct defense_watchdog_appconfig {
  /// Enables the defense health watchdog and its `defense_health` remote command.
  bool enabled = false;
  /// Node identifier emitted in health snapshots and alarms.
  std::string node_id = "ocudu-ran";
  /// Sliding window duration in milliseconds for counting late TX real-time deadlines.
  unsigned late_tx_window_ms = 1000;
  /// Late TX deadlines per window triggering DEGRADED state.
  uint64_t degraded_late_tx_deadlines_per_period = 5;
  /// Late TX deadlines per window triggering CRITICAL state.
  uint64_t max_late_tx_deadlines_per_period = 20;
  /// Executor heartbeat silence threshold in milliseconds triggering DEGRADED state.
  unsigned degraded_executor_stall_ms = 500;
  /// Executor heartbeat silence threshold in milliseconds triggering CRITICAL state.
  unsigned max_executor_stall_ms = 2000;
  /// Consecutive unhealthy evaluations required before escalating a component state.
  unsigned escalation_hysteresis_count = 1;
  /// Consecutive healthier evaluations required before de-escalating or clearing an alarm.
  unsigned recovery_hysteresis_count = 3;
  /// Enables sending systemd NOTIFY_SOCKET datagrams during evaluation.
  bool enable_systemd_notify = false;
  /// Optional explicit systemd NOTIFY_SOCKET path override.
  std::string systemd_notify_socket;

  /// Converts this YAML/CLI11 config to a runtime defense_watchdog_config.
  defense_watchdog_config to_watchdog_config() const
  {
    defense_watchdog_config cfg;
    cfg.node_id                               = node_id;
    cfg.late_tx_window                        = std::chrono::milliseconds{late_tx_window_ms};
    cfg.degraded_late_tx_deadlines_per_period = degraded_late_tx_deadlines_per_period;
    cfg.max_late_tx_deadlines_per_period      = max_late_tx_deadlines_per_period;
    cfg.degraded_executor_stall               = std::chrono::milliseconds{degraded_executor_stall_ms};
    cfg.max_executor_stall                    = std::chrono::milliseconds{max_executor_stall_ms};
    cfg.escalation_hysteresis_count           = escalation_hysteresis_count;
    cfg.recovery_hysteresis_count             = recovery_hysteresis_count;
    cfg.enable_systemd_notify                 = enable_systemd_notify;
    cfg.systemd_notify_socket                 = systemd_notify_socket;
    return cfg;
  }
};

} // namespace app_services
} // namespace ocudu
