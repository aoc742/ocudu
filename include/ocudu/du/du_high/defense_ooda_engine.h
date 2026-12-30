// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/adt/expected.h"
#include "ocudu/du/du_high/defense_emcon_config.h"
#include "ocudu/ran/defense/timing_sync_supervisor.h"
#include "ocudu/scheduler/defense_antijam.h"
#include <array>
#include <chrono>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ocudu {

/// Autonomous actions dispatched by the closed-loop EW OODA policy engine.
enum class ooda_action_type : uint8_t {
  /// Triggers an anti-jam RF escape-channel frequency retune.
  trigger_escape = 0,
  /// Switches the PNT timing supervisor source (for example to OTA IAB sync).
  switch_pnt_source,
  /// Transitions the DU Emission Control (EMCON) operating posture.
  set_emcon,
  /// Triggers an autonomous SON PCI replan upon friendly collision detection.
  replan_son,
};

/// Returns the canonical string name of an OODA action type.
inline constexpr std::string_view to_string(ooda_action_type action) noexcept
{
  switch (action) {
    case ooda_action_type::trigger_escape:
      return "trigger_escape";
    case ooda_action_type::switch_pnt_source:
      return "switch_pnt_source";
    case ooda_action_type::set_emcon:
      return "set_emcon";
    case ooda_action_type::replan_son:
      return "replan_son";
  }
  return "trigger_escape";
}

/// Parses a canonical string into an OODA action type.
inline constexpr std::optional<ooda_action_type> parse_ooda_action_type(std::string_view value) noexcept
{
  if (value == "trigger_escape") {
    return ooda_action_type::trigger_escape;
  }
  if (value == "switch_pnt_source") {
    return ooda_action_type::switch_pnt_source;
  }
  if (value == "set_emcon") {
    return ooda_action_type::set_emcon;
  }
  if (value == "replan_son") {
    return ooda_action_type::replan_son;
  }
  return std::nullopt;
}

/// Policy configuration governing autonomous closed-loop EW OODA actuation and anti-flap protection.
struct ooda_policy_config {
  /// [Implementation-defined] Default per-action anti-flap cooldown duration.
  static constexpr std::chrono::milliseconds default_action_cooldown{5000};
  /// [Implementation-defined] Default PNT holdover budget consumed percentage triggering OTA sync switch.
  static constexpr double default_auto_pnt_ota_on_holdover_pct = 70.0;
  /// [Implementation-defined] Maximum retained recent audit events in status snapshots.
  static constexpr size_t max_recent_audit_events = 32U;

  /// Enables autonomous OODA rule evaluation and callback dispatch when true.
  bool enabled = true;
  /// Triggers escape-channel hopping automatically when wideband jamming is observed.
  bool auto_escape_on_wideband = true;
  /// PNT holdover budget consumed percentage threshold in [0.0, 100.0] to switch to OTA IAB sync (0 disables).
  double auto_pnt_ota_on_holdover_pct = default_auto_pnt_ota_on_holdover_pct;
  /// Transitions to EMCON posture automatically when a critical EW or PNT threat occurs.
  bool auto_emcon_on_critical_threat = true;
  /// Triggers autonomous SON PCI replan when a friendly PCI collision is observed.
  bool auto_son_on_pci_collision = true;
  /// Minimum monotonic cooldown interval enforced independently per action type to prevent flapping.
  std::chrono::milliseconds action_cooldown = default_action_cooldown;
  /// Target EMCON mode engaged when auto_emcon_on_critical_threat triggers.
  emcon_mode critical_threat_emcon_mode = emcon_mode::rx_only_silent;
  /// Minimum consecutive wideband jamming slots before autonomous escape dispatch.
  unsigned wideband_escape_min_slots = 0U;
};

/// Unified telemetry observation snapshot fed into the EW OODA policy engine.
struct ooda_observation {
  /// Anti-jam interference and escape telemetry snapshot.
  ocudu::antijam_status antijam_status{};
  /// PNT timing synchronization, holdover, and anti-spoofing snapshot.
  ocudu::defense::timing_sync_status pnt_status{};
  /// Emission Control (EMCON) posture and holdover snapshot.
  ocudu::emcon_status_snapshot emcon_status{};
  /// Indicates that a friendly neighbor cell PCI collision was detected.
  bool friendly_pci_collision = false;
  /// Number of currently active UEs served by the DU.
  uint32_t active_ue_count = 0U;
  /// Monotonic evaluation timestamp for cooldown and anti-flap enforcement.
  std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now();
};

/// Structured record emitted for every autonomous OODA decision and forwarded to TAK/SIEM sinks.
struct ooda_action_event {
  /// Dispatched autonomous action type.
  ooda_action_type action = ooda_action_type::trigger_escape;
  /// Machine-readable trigger cause (for example "wideband_jamming_detected").
  std::string trigger_reason;
  /// Target parameter or destination for the action (for example "ota_iab_sync" or "rx_only_silent").
  std::string target_detail;
  /// Monotonically increasing audit sequence number.
  uint64_t sequence_id = 0U;
  /// Monotonic steady_clock timestamp when the action was authorized.
  std::chrono::steady_clock::time_point timestamp{};
  /// UTC wall-clock timestamp in Unix epoch milliseconds.
  int64_t unix_timestamp_ms = 0;
  /// Structured JSON audit event string ("event_type": "ooda_action") for TAK/SIEM ingestion.
  std::string audit_json;
};

/// Pluggable actuation and audit callbacks invoked outside the internal lock when OODA rules trigger.
struct ooda_action_callbacks {
  /// Invoked to trigger an anti-jam escape-channel retune.
  std::function<void(const ooda_action_event&)> on_trigger_escape;
  /// Invoked to switch the active PNT timing synchronization source.
  std::function<void(defense::timing_sync_source, const ooda_action_event&)> on_switch_pnt_source;
  /// Invoked to transition the DU EMCON operating mode.
  std::function<void(emcon_mode, const ooda_action_event&)> on_set_emcon;
  /// Invoked to initiate an autonomous SON PCI replan.
  std::function<void(const ooda_action_event&)> on_replan_son;
  /// Invoked for every dispatched action with the structured JSON audit event payload.
  std::function<void(std::string_view, const ooda_action_event&)> on_audit_event;
};

/// Immutable telemetry snapshot of OODA policy state, action counters, and recent audit history.
struct ooda_status_snapshot {
  /// Active autonomous policy configuration.
  ooda_policy_config policy{};
  /// Total number of observation snapshots evaluated.
  uint64_t evaluations_total = 0U;
  /// Total number of autonomous actions dispatched across all rule types.
  uint64_t actions_dispatched_total = 0U;
  /// Total number of candidate actions suppressed by per-action cooldown anti-flap protection.
  uint64_t actions_suppressed_cooldown = 0U;
  /// Cumulative autonomous escape-channel triggers dispatched.
  uint64_t escape_triggers = 0U;
  /// Cumulative autonomous PNT source switches dispatched.
  uint64_t pnt_switches = 0U;
  /// Cumulative autonomous EMCON mode transitions dispatched.
  uint64_t emcon_transitions = 0U;
  /// Cumulative autonomous SON PCI replan triggers dispatched.
  uint64_t son_replans = 0U;
  /// Most recent dispatched action, if any.
  std::optional<ooda_action_event> last_action;
  /// Bounded history of recent dispatched audit events ordered oldest to newest.
  std::vector<ooda_action_event> recent_audit_events;
};

/// Thread-safe autonomous closed-loop EW Observe-Orient-Decide-Act (OODA) policy engine.
class defense_ooda_engine
{
public:
  /// Returns the process-wide OODA engine singleton used by DU runtime remote commands.
  static defense_ooda_engine& instance();

  explicit defense_ooda_engine(const ooda_policy_config& policy_ = {}, ooda_action_callbacks callbacks_ = {});

  /// Validates an OODA policy configuration before applying it.
  static expected<void, std::string> validate_policy(const ooda_policy_config& cfg);

  /// Replaces the active policy configuration after validation.
  expected<void, std::string> set_policy(const ooda_policy_config& cfg);

  /// Returns a copy of the active policy configuration.
  [[nodiscard]] ooda_policy_config get_policy() const;

  /// Installs or replaces actuation and SIEM/TAK audit callbacks.
  void set_callbacks(ooda_action_callbacks callbacks_);

  /// Evaluates a unified telemetry snapshot against active policies and dispatches non-cooled-down actions.
  std::vector<ooda_action_event> evaluate(const ooda_observation& obs);

  /// Returns an immutable telemetry snapshot of policy settings, counters, and recent audit events.
  [[nodiscard]] ooda_status_snapshot get_status() const;

  /// Resets cooldown timers, counters, and audit history while retaining active policy and callbacks.
  void reset_state();

private:
  static constexpr size_t num_action_types = 4U;

  struct pending_dispatch {
    ooda_action_event                         event;
    std::optional<defense::timing_sync_source> pnt_target;
    std::optional<emcon_mode>                 emcon_target;
  };

  bool is_in_cooldown_locked(ooda_action_type action, std::chrono::steady_clock::time_point now) const noexcept;
  ooda_action_event record_action_locked(ooda_action_type        action,
                                         std::string             trigger_reason,
                                         std::string             target_detail,
                                         const ooda_observation& obs);
  static std::string build_audit_json(const ooda_action_event& event, const ooda_observation& obs);

  mutable std::mutex                                               mtx;
  ooda_policy_config                                               policy;
  ooda_action_callbacks                                            callbacks;
  std::array<std::optional<std::chrono::steady_clock::time_point>, num_action_types> last_action_times;

  uint64_t                       next_sequence_id            = 1U;
  uint64_t                       evaluations_total           = 0U;
  uint64_t                       actions_dispatched_total    = 0U;
  uint64_t                       actions_suppressed_cooldown = 0U;
  uint64_t                       escape_triggers             = 0U;
  uint64_t                       pnt_switches                = 0U;
  uint64_t                       emcon_transitions           = 0U;
  uint64_t                       son_replans                 = 0U;
  std::optional<ooda_action_event> last_action;
  std::deque<ooda_action_event>  recent_audit_events;
};

} // namespace ocudu
