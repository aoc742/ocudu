// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "apps/services/watchdog/defense_watchdog.h"
#include "nlohmann/json.hpp"
#include "ocudu/ocudulog/ocudulog.h"
#include "fmt/format.h"
#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

using namespace ocudu;
using namespace app_services;

namespace {

std::string_view severity_to_siem_string(watchdog_health_state severity)
{
  switch (severity) {
    case watchdog_health_state::healthy:
      return "info";
    case watchdog_health_state::degraded:
      return "warning";
    case watchdog_health_state::critical:
      return "critical";
  }
  return "info";
}

std::string build_alarm_json(int64_t          ts_ms,
                             std::string_view node_id,
                             std::string_view severity,
                             std::string_view component,
                             std::string_view state,
                             std::string_view detail)
{
  nlohmann::json obj;
  obj["event"]     = "watchdog_alarm";
  obj["ts_ms"]     = ts_ms;
  obj["node_id"]   = node_id;
  obj["severity"]  = severity;
  obj["component"] = component;
  obj["state"]     = state;
  obj["detail"]    = detail;
  return obj.dump();
}

} // namespace

defense_watchdog::defense_watchdog(defense_watchdog_config cfg,
                                   watchdog_alarm_sink     alarm_sink_,
                                   steady_clock_fn         steady_clk_,
                                   system_clock_fn         system_clk_) :
  config(std::move(cfg)),
  alarm_sink(std::move(alarm_sink_)),
  steady_clk(steady_clk_ ? std::move(steady_clk_) : []() { return std::chrono::steady_clock::now(); }),
  system_clk(system_clk_ ? std::move(system_clk_) : []() { return std::chrono::system_clock::now(); }),
  start_time(steady_clk())
{
  if (config.escalation_hysteresis_count == 0U) {
    config.escalation_hysteresis_count = 1U;
  }
  if (config.recovery_hysteresis_count == 0U) {
    config.recovery_hysteresis_count = 1U;
  }
}

void defense_watchdog::set_alarm_sink(watchdog_alarm_sink sink)
{
  std::lock_guard<std::mutex> lock(mutex);
  alarm_sink = std::move(sink);
}

void defense_watchdog::register_recovery_hook(std::string component, watchdog_recovery_callback callback)
{
  std::lock_guard<std::mutex> lock(mutex);
  recovery_hooks[std::move(component)] = std::move(callback);
}

void defense_watchdog::record_late_tx_deadline(uint64_t count)
{
  if (count == 0U) {
    return;
  }
  std::lock_guard<std::mutex> lock(mutex);
  const auto                  now = steady_clk();
  late_tx_events.emplace_back(now, count);
  late_tx_window_sum += count;
  total_late_tx_deadlines += count;
  prune_late_tx_locked(now);
}

void defense_watchdog::record_executor_heartbeat(std::string_view executor_name)
{
  std::lock_guard<std::mutex> lock(mutex);
  const auto                  now   = steady_clk();
  auto&                       entry = executors[std::string(executor_name)];
  entry.last_heartbeat              = now;
}

void defense_watchdog::report_link_state(watchdog_link_id link, watchdog_link_status status, std::string_view detail)
{
  std::lock_guard<std::mutex> lock(mutex);
  const std::size_t           idx = static_cast<std::size_t>(link);
  if (idx >= nof_watchdog_links) {
    return;
  }
  links[idx].status          = status;
  links[idx].reported_detail = std::string(detail);
}

void defense_watchdog::prune_late_tx_locked(std::chrono::steady_clock::time_point now)
{
  while (!late_tx_events.empty() && (now - late_tx_events.front().first) > config.late_tx_window) {
    late_tx_window_sum -= late_tx_events.front().second;
    late_tx_events.pop_front();
  }
}

void defense_watchdog::apply_component_transition_locked(const std::string&                 component,
                                                         watchdog_health_state              raw_state,
                                                         const std::string&                 detail,
                                                         int64_t                            now_sys_ms,
                                                         component_hysteresis&              state,
                                                         std::vector<pending_notification>& out_notifications)
{
  if (raw_state > state.committed) {
    state.recovery_streak = 0U;
    ++state.escalation_streak;
    if (state.escalation_streak >= config.escalation_hysteresis_count) {
      const watchdog_health_state previous = state.committed;
      state.committed                      = raw_state;
      state.escalation_streak              = 0U;
      state.detail                         = detail;

      active_alarms[component] = watchdog_alarm{component, raw_state, detail, now_sys_ms};
      ++total_alarms_raised;

      pending_notification notif;
      notif.json_alarm = build_alarm_json(
          now_sys_ms, config.node_id, severity_to_siem_string(raw_state), component, "active", detail);
      if (raw_state == watchdog_health_state::critical && previous != watchdog_health_state::critical) {
        notif.invoke_recovery    = true;
        notif.recovery_component = component;
        notif.recovery_detail    = detail;
      }
      out_notifications.push_back(std::move(notif));
    }
    return;
  }

  if (raw_state < state.committed) {
    state.escalation_streak = 0U;
    ++state.recovery_streak;
    if (state.recovery_streak >= config.recovery_hysteresis_count) {
      state.committed       = raw_state;
      state.recovery_streak = 0U;
      state.detail          = detail;

      if (raw_state == watchdog_health_state::healthy) {
        active_alarms.erase(component);
        pending_notification notif;
        notif.json_alarm = build_alarm_json(
            now_sys_ms,
            config.node_id,
            "info",
            component,
            "cleared",
            detail.empty() ? "Component recovered to healthy state" : detail);
        out_notifications.push_back(std::move(notif));
      } else {
        active_alarms[component] = watchdog_alarm{component, raw_state, detail, now_sys_ms};
        pending_notification notif;
        notif.json_alarm = build_alarm_json(
            now_sys_ms, config.node_id, severity_to_siem_string(raw_state), component, "active", detail);
        out_notifications.push_back(std::move(notif));
      }
    }
    return;
  }

  // Raw state matches committed state; reset hysteresis counters and refresh detail.
  state.escalation_streak = 0U;
  state.recovery_streak   = 0U;
  state.detail            = detail;
  if (auto it = active_alarms.find(component); it != active_alarms.end()) {
    it->second.detail = detail;
  }
}

watchdog_health_state defense_watchdog::compute_aggregate_state_locked() const
{
  watchdog_health_state agg = late_tx_health.committed;
  for (const auto& [name, entry] : executors) {
    agg = std::max(agg, entry.health.committed);
  }
  for (const link_entry& link : links) {
    agg = std::max(agg, link.health.committed);
  }
  return agg;
}

std::string defense_watchdog::format_systemd_notify_locked(watchdog_health_state agg_state,
                                                           uint64_t              late_tx_count) const
{
  const std::string status_line = fmt::format("STATUS={} state={} active_alarms={} late_tx={}",
                                              config.node_id,
                                              to_string(agg_state),
                                              active_alarms.size(),
                                              late_tx_count);
  if (agg_state == watchdog_health_state::critical) {
    return status_line;
  }
  return fmt::format("WATCHDOG=1\n{}", status_line);
}

watchdog_health_state defense_watchdog::evaluate()
{
  std::vector<pending_notification> notifications;
  watchdog_alarm_sink               sink_copy;
  std::vector<std::pair<watchdog_recovery_callback, std::pair<std::string, std::string>>> recoveries_to_run;
  watchdog_health_state                                                                   aggregate_state;
  bool                                                                                    do_systemd_notify = false;

  {
    std::lock_guard<std::mutex> lock(mutex);
    const auto                  now_steady = steady_clk();
    const int64_t               now_sys_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(system_clk().time_since_epoch()).count();
    ++total_evaluations;

    // 1. Evaluate late TX real-time deadlines.
    prune_late_tx_locked(now_steady);
    watchdog_health_state late_tx_raw = watchdog_health_state::healthy;
    std::string           late_tx_detail;
    if (config.max_late_tx_deadlines_per_period > 0U && late_tx_window_sum >= config.max_late_tx_deadlines_per_period) {
      late_tx_raw    = watchdog_health_state::critical;
      late_tx_detail = fmt::format("Late TX deadlines ({}) reached critical threshold ({}) in {}ms window",
                                   late_tx_window_sum,
                                   config.max_late_tx_deadlines_per_period,
                                   config.late_tx_window.count());
    } else if (config.degraded_late_tx_deadlines_per_period > 0U &&
               late_tx_window_sum >= config.degraded_late_tx_deadlines_per_period) {
      late_tx_raw    = watchdog_health_state::degraded;
      late_tx_detail = fmt::format("Late TX deadlines ({}) reached degraded threshold ({}) in {}ms window",
                                   late_tx_window_sum,
                                   config.degraded_late_tx_deadlines_per_period,
                                   config.late_tx_window.count());
    }
    apply_component_transition_locked(
        "late_tx", late_tx_raw, late_tx_detail, now_sys_ms, late_tx_health, notifications);

    // 2. Evaluate executor heartbeats.
    for (auto& [exec_name, entry] : executors) {
      const auto stall_ms = std::chrono::duration_cast<std::chrono::milliseconds>(now_steady - entry.last_heartbeat);
      watchdog_health_state exec_raw = watchdog_health_state::healthy;
      std::string           exec_detail;
      if (stall_ms >= config.max_executor_stall) {
        exec_raw    = watchdog_health_state::critical;
        exec_detail = fmt::format("Executor '{}' stalled for {}ms (critical threshold {}ms)",
                                  exec_name,
                                  stall_ms.count(),
                                  config.max_executor_stall.count());
      } else if (stall_ms >= config.degraded_executor_stall) {
        exec_raw    = watchdog_health_state::degraded;
        exec_detail = fmt::format("Executor '{}' heartbeat delayed {}ms (degraded threshold {}ms)",
                                  exec_name,
                                  stall_ms.count(),
                                  config.degraded_executor_stall.count());
      }
      apply_component_transition_locked(
          fmt::format("executor:{}", exec_name), exec_raw, exec_detail, now_sys_ms, entry.health, notifications);
    }

    // 3. Evaluate monitored interface links (n2_amf, e1_cu_up, f1_du, ofh_ru).
    for (std::size_t idx = 0; idx < nof_watchdog_links; ++idx) {
      const auto            link_id  = static_cast<watchdog_link_id>(idx);
      const std::string     comp     = std::string(to_string(link_id));
      link_entry&           entry    = links[idx];
      watchdog_health_state link_raw = watchdog_health_state::healthy;
      std::string           link_detail;
      if (entry.status == watchdog_link_status::down) {
        link_raw    = watchdog_health_state::critical;
        link_detail = entry.reported_detail.empty() ? fmt::format("Interface {} is down", comp) : entry.reported_detail;
      } else if (entry.status == watchdog_link_status::degraded) {
        link_raw = watchdog_health_state::degraded;
        link_detail =
            entry.reported_detail.empty() ? fmt::format("Interface {} is degraded", comp) : entry.reported_detail;
      } else {
        link_detail = entry.reported_detail;
      }
      apply_component_transition_locked(comp, link_raw, link_detail, now_sys_ms, entry.health, notifications);
    }

    // Resolve recovery callbacks while holding mutex, then invoke outside the lock.
    for (const pending_notification& notif : notifications) {
      if (!notif.invoke_recovery) {
        continue;
      }
      if (auto it = recovery_hooks.find(notif.recovery_component); it != recovery_hooks.end() && it->second) {
        ++total_recovery_invocations;
        recoveries_to_run.emplace_back(it->second, std::make_pair(notif.recovery_component, notif.recovery_detail));
      } else if (auto any_it = recovery_hooks.find("*"); any_it != recovery_hooks.end() && any_it->second) {
        ++total_recovery_invocations;
        recoveries_to_run.emplace_back(any_it->second, std::make_pair(notif.recovery_component, notif.recovery_detail));
      }
    }

    sink_copy         = alarm_sink;
    aggregate_state   = compute_aggregate_state_locked();
    do_systemd_notify = config.enable_systemd_notify;
  }

  // Emit alarms and run recovery callbacks outside the mutex to prevent re-entrancy deadlocks.
  auto& logger = ocudulog::fetch_basic_logger("WATCHDOG");
  for (const pending_notification& notif : notifications) {
    logger.warning("{}", notif.json_alarm);
    if (sink_copy) {
      sink_copy(notif.json_alarm);
    }
  }
  for (const auto& [cb, args] : recoveries_to_run) {
    cb(args.first, args.second);
  }

  if (do_systemd_notify) {
    send_systemd_notify();
  }

  return aggregate_state;
}

watchdog_health_state defense_watchdog::get_state() const
{
  std::lock_guard<std::mutex> lock(mutex);
  return compute_aggregate_state_locked();
}

watchdog_health_snapshot defense_watchdog::get_snapshot() const
{
  std::lock_guard<std::mutex> lock(mutex);
  const auto                  now = steady_clk();

  // Compute current in-window late TX count without mutating state.
  uint64_t current_late_tx = 0;
  for (const auto& [ts, count] : late_tx_events) {
    if ((now - ts) <= config.late_tx_window) {
      current_late_tx += count;
    }
  }

  watchdog_health_snapshot snap;
  snap.node_id                    = config.node_id;
  snap.aggregate_state            = compute_aggregate_state_locked();
  snap.uptime                     = std::chrono::duration_cast<std::chrono::milliseconds>(now - start_time);
  snap.late_tx_state              = late_tx_health.committed;
  snap.late_tx_in_window          = current_late_tx;
  snap.total_late_tx_deadlines    = total_late_tx_deadlines;
  snap.total_evaluations          = total_evaluations;
  snap.total_alarms_raised        = total_alarms_raised;
  snap.total_recovery_invocations = total_recovery_invocations;

  snap.executors.reserve(executors.size());
  for (const auto& [name, entry] : executors) {
    const auto stall_ms = std::chrono::duration_cast<std::chrono::milliseconds>(now - entry.last_heartbeat);
    snap.executors.push_back(watchdog_executor_snapshot{name, entry.health.committed, stall_ms});
  }

  for (std::size_t idx = 0; idx < nof_watchdog_links; ++idx) {
    snap.links[idx] = watchdog_link_snapshot{static_cast<watchdog_link_id>(idx),
                                             links[idx].status,
                                             links[idx].health.committed,
                                             links[idx].reported_detail};
  }

  snap.active_alarms.reserve(active_alarms.size());
  for (const auto& [comp, alarm] : active_alarms) {
    snap.active_alarms.push_back(alarm);
  }

  snap.systemd_notify_status = format_systemd_notify_locked(snap.aggregate_state, current_late_tx);
  return snap;
}

std::string defense_watchdog::format_systemd_notify_payload() const
{
  std::lock_guard<std::mutex> lock(mutex);
  const auto                  now = steady_clk();
  uint64_t                    current_late_tx = 0;
  for (const auto& [ts, count] : late_tx_events) {
    if ((now - ts) <= config.late_tx_window) {
      current_late_tx += count;
    }
  }
  return format_systemd_notify_locked(compute_aggregate_state_locked(), current_late_tx);
}

bool defense_watchdog::send_systemd_notify() const
{
  std::string socket_path;
  std::string payload;
  {
    std::lock_guard<std::mutex> lock(mutex);
    socket_path = config.systemd_notify_socket;
    if (socket_path.empty()) {
      const char* env_sock = std::getenv("NOTIFY_SOCKET");
      if (env_sock != nullptr) {
        socket_path = env_sock;
      }
    }
    const auto now             = steady_clk();
    uint64_t   current_late_tx = 0;
    for (const auto& [ts, count] : late_tx_events) {
      if ((now - ts) <= config.late_tx_window) {
        current_late_tx += count;
      }
    }
    payload = format_systemd_notify_locked(compute_aggregate_state_locked(), current_late_tx);
  }

  if (socket_path.empty()) {
    return false;
  }

  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  if (socket_path.size() >= sizeof(addr.sun_path)) {
    return false;
  }
  std::memcpy(addr.sun_path, socket_path.data(), socket_path.size());
  socklen_t addr_len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + socket_path.size() + 1U);
  // Linux abstract namespace Unix sockets start with '@'.
  if (socket_path[0] == '@') {
    addr.sun_path[0] = '\0';
    addr_len         = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + socket_path.size());
  }

  const int fd = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    return false;
  }
  const ssize_t sent =
      ::sendto(fd, payload.data(), payload.size(), MSG_NOSIGNAL, reinterpret_cast<const sockaddr*>(&addr), addr_len);
  ::close(fd);
  return sent == static_cast<ssize_t>(payload.size());
}
