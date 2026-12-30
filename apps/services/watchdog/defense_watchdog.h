// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include <array>
#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace ocudu {
namespace app_services {

/// Aggregate or per-component operational health state.
enum class watchdog_health_state : uint8_t {
  healthy  = 0,
  degraded = 1,
  critical = 2
};

/// Returns the canonical lowercase string name for \p state.
constexpr std::string_view to_string(watchdog_health_state state)
{
  switch (state) {
    case watchdog_health_state::healthy:
      return "healthy";
    case watchdog_health_state::degraded:
      return "degraded";
    case watchdog_health_state::critical:
      return "critical";
  }
  return "unknown";
}

/// Monitored 5G RAN transport and fronthaul interfaces.
enum class watchdog_link_id : uint8_t {
  n2_amf   = 0,
  e1_cu_up = 1,
  f1_du    = 2,
  ofh_ru   = 3
};

/// Number of monitored interface identifiers in watchdog_link_id.
constexpr std::size_t nof_watchdog_links = 4;

/// Returns the canonical identifier string for \p link.
constexpr std::string_view to_string(watchdog_link_id link)
{
  switch (link) {
    case watchdog_link_id::n2_amf:
      return "n2_amf";
    case watchdog_link_id::e1_cu_up:
      return "e1_cu_up";
    case watchdog_link_id::f1_du:
      return "f1_du";
    case watchdog_link_id::ofh_ru:
      return "ofh_ru";
  }
  return "unknown";
}

/// Operational state reported for a monitored RAN interface link.
enum class watchdog_link_status : uint8_t {
  unmonitored = 0,
  up          = 1,
  degraded    = 2,
  down        = 3
};

/// Returns the canonical lowercase string name for \p status.
constexpr std::string_view to_string(watchdog_link_status status)
{
  switch (status) {
    case watchdog_link_status::unmonitored:
      return "unmonitored";
    case watchdog_link_status::up:
      return "up";
    case watchdog_link_status::degraded:
      return "degraded";
    case watchdog_link_status::down:
      return "down";
  }
  return "unknown";
}

/// Configuration for the defense operational health watchdog.
struct defense_watchdog_config {
  /// [Implementation-defined] Node identifier emitted in JSON alarms and health snapshots.
  std::string node_id = "ocudu-ran";
  /// [Implementation-defined] Sliding window duration for counting late TX real-time deadlines.
  std::chrono::milliseconds late_tx_window{1000};
  /// [Implementation-defined] Late TX deadlines per window triggering DEGRADED state.
  uint64_t degraded_late_tx_deadlines_per_period = 5;
  /// [Implementation-defined] Late TX deadlines per window triggering CRITICAL state.
  uint64_t max_late_tx_deadlines_per_period = 20;
  /// [Implementation-defined] Executor heartbeat silence threshold triggering DEGRADED state.
  std::chrono::milliseconds degraded_executor_stall{500};
  /// [Implementation-defined] Executor heartbeat silence threshold triggering CRITICAL state.
  std::chrono::milliseconds max_executor_stall{2000};
  /// [Implementation-defined] Consecutive unhealthy evaluations required before escalating a component state.
  unsigned escalation_hysteresis_count = 1;
  /// [Implementation-defined] Consecutive healthier evaluations required before de-escalating or clearing an alarm.
  unsigned recovery_hysteresis_count = 3;
  /// Enables sending systemd NOTIFY_SOCKET datagrams during evaluation.
  bool enable_systemd_notify = false;
  /// Optional explicit systemd NOTIFY_SOCKET path override (empty uses the NOTIFY_SOCKET environment variable).
  std::string systemd_notify_socket;
};

/// Active alarm entry tracked by the defense watchdog.
struct watchdog_alarm {
  std::string           component;
  watchdog_health_state severity     = watchdog_health_state::degraded;
  std::string           detail;
  int64_t               raised_ts_ms = 0;
};

/// Snapshot of a monitored executor heartbeat probe.
struct watchdog_executor_snapshot {
  std::string               name;
  watchdog_health_state     state = watchdog_health_state::healthy;
  std::chrono::milliseconds stall{0};
};

/// Snapshot of a monitored RAN interface link.
struct watchdog_link_snapshot {
  watchdog_link_id      id     = watchdog_link_id::n2_amf;
  watchdog_link_status  status = watchdog_link_status::unmonitored;
  watchdog_health_state state  = watchdog_health_state::healthy;
  std::string           detail;
};

/// Point-in-time operational health snapshot returned by defense_watchdog::get_snapshot.
struct watchdog_health_snapshot {
  std::string                             node_id;
  watchdog_health_state                   aggregate_state = watchdog_health_state::healthy;
  std::chrono::milliseconds               uptime{0};
  watchdog_health_state                   late_tx_state           = watchdog_health_state::healthy;
  uint64_t                                late_tx_in_window       = 0;
  uint64_t                                total_late_tx_deadlines = 0;
  std::vector<watchdog_executor_snapshot> executors;
  std::array<watchdog_link_snapshot, nof_watchdog_links> links;
  std::vector<watchdog_alarm>                            active_alarms;
  uint64_t                                               total_evaluations          = 0;
  uint64_t                                               total_alarms_raised        = 0;
  uint64_t                                               total_recovery_invocations = 0;
  std::string                                            systemd_notify_status;
};

/// Callback invoked with one single-line TAK/SIEM JSON alarm event when an alarm is raised, escalated, or cleared.
using watchdog_alarm_sink = std::function<void(std::string_view json_alarm)>;

/// Callback invoked to trigger self-healing recovery when a component enters critical state.
using watchdog_recovery_callback = std::function<void(std::string_view component, std::string_view detail)>;

/// Monitors real-time TX deadlines, task executor heartbeats, and RAN interface links with hysteresis and alarms.
class defense_watchdog
{
public:
  using steady_clock_fn = std::function<std::chrono::steady_clock::time_point()>;
  using system_clock_fn = std::function<std::chrono::system_clock::time_point()>;

  explicit defense_watchdog(defense_watchdog_config cfg          = {},
                            watchdog_alarm_sink     alarm_sink_  = nullptr,
                            steady_clock_fn         steady_clk_  = nullptr,
                            system_clock_fn         system_clk_  = nullptr);

  /// Installs or replaces the structured JSON alarm sink callback.
  void set_alarm_sink(watchdog_alarm_sink sink);

  /// Registers a self-healing callback for \p component ("*" matches any critical component).
  void register_recovery_hook(std::string component, watchdog_recovery_callback callback);

  /// Records \p count late TX real-time deadline misses at the current time.
  void record_late_tx_deadline(uint64_t count = 1);

  /// Records a liveness heartbeat for the named task executor.
  void record_executor_heartbeat(std::string_view executor_name = "main");

  /// Reports the operational status of a monitored RAN interface link.
  void report_link_state(watchdog_link_id link, watchdog_link_status status, std::string_view detail = "");

  /// Evaluates all health probes, applies hysteresis, emits JSON alarms, and triggers recovery hooks.
  watchdog_health_state evaluate();

  /// Returns the current committed aggregate health state.
  watchdog_health_state get_state() const;

  /// Returns a point-in-time snapshot of aggregate health, component states, active alarms, and counters.
  watchdog_health_snapshot get_snapshot() const;

  /// Formats a systemd NOTIFY_SOCKET status payload ("WATCHDOG=1\nSTATUS=..." when non-critical).
  std::string format_systemd_notify_payload() const;

  /// Sends the formatted systemd watchdog payload to NOTIFY_SOCKET if configured. Returns true if sent.
  bool send_systemd_notify() const;

private:
  struct component_hysteresis {
    watchdog_health_state committed         = watchdog_health_state::healthy;
    unsigned              escalation_streak = 0;
    unsigned              recovery_streak   = 0;
    std::string           detail;
  };

  struct executor_entry {
    std::chrono::steady_clock::time_point last_heartbeat;
    component_hysteresis                  health;
  };

  struct link_entry {
    watchdog_link_status status = watchdog_link_status::unmonitored;
    std::string          reported_detail;
    component_hysteresis health;
  };

  struct pending_notification {
    std::string json_alarm;
    std::string recovery_component;
    std::string recovery_detail;
    bool        invoke_recovery = false;
  };

  /// Prunes expired late-TX samples outside config.late_tx_window. Caller must hold mutex.
  void prune_late_tx_locked(std::chrono::steady_clock::time_point now);

  /// Applies hysteresis to a component and appends any alarm or recovery notifications. Caller must hold mutex.
  void apply_component_transition_locked(const std::string&                 component,
                                         watchdog_health_state              raw_state,
                                         const std::string&                 detail,
                                         int64_t                            now_sys_ms,
                                         component_hysteresis&              state,
                                         std::vector<pending_notification>& out_notifications);

  /// Builds a formatted systemd NOTIFY_SOCKET payload. Caller must hold mutex.
  std::string format_systemd_notify_locked(watchdog_health_state agg_state, uint64_t late_tx_window_count) const;

  /// Computes the aggregate health state across all committed components. Caller must hold mutex.
  watchdog_health_state compute_aggregate_state_locked() const;

  mutable std::mutex                                              mutex;
  defense_watchdog_config                                         config;
  watchdog_alarm_sink                                             alarm_sink;
  steady_clock_fn                                                 steady_clk;
  system_clock_fn                                                 system_clk;
  std::chrono::steady_clock::time_point                           start_time;
  std::deque<std::pair<std::chrono::steady_clock::time_point, uint64_t>> late_tx_events;
  uint64_t                                                        late_tx_window_sum      = 0;
  uint64_t                                                        total_late_tx_deadlines = 0;
  component_hysteresis                                            late_tx_health;
  std::map<std::string, executor_entry>                           executors;
  std::array<link_entry, nof_watchdog_links>                      links;
  std::map<std::string, watchdog_alarm>                           active_alarms;
  std::unordered_map<std::string, watchdog_recovery_callback>     recovery_hooks;
  uint64_t                                                        total_evaluations          = 0;
  uint64_t                                                        total_alarms_raised        = 0;
  uint64_t                                                        total_recovery_invocations = 0;
};

} // namespace app_services
} // namespace ocudu
