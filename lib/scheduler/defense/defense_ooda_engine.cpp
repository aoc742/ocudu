// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "defense_ooda_engine.h"
#include "ocudu/ocudulog/ocudulog.h"
#include "fmt/format.h"
#include <algorithm>
#include <cmath>

using namespace ocudu;

namespace {

std::string json_escape(std::string_view input)
{
  std::string out;
  out.reserve(input.size() + 8U);
  for (char c : input) {
    switch (c) {
      case '"':
        out += "\\\"";
        break;
      case '\\':
        out += "\\\\";
        break;
      case '\b':
        out += "\\b";
        break;
      case '\f':
        out += "\\f";
        break;
      case '\n':
        out += "\\n";
        break;
      case '\r':
        out += "\\r";
        break;
      case '\t':
        out += "\\t";
        break;
      default:
        if (static_cast<unsigned char>(c) < 0x20U) {
          out += fmt::format("\\u{:04x}", static_cast<unsigned>(static_cast<unsigned char>(c)));
        } else {
          out.push_back(c);
        }
        break;
    }
  }
  return out;
}

double compute_holdover_used_pct(const defense::timing_sync_status& pnt) noexcept
{
  const double used_from_remaining = std::clamp(100.0 - pnt.budget_remaining_pct, 0.0, 100.0);
  double       used_from_error     = 0.0;
  if (pnt.phase_error_budget_ns > 0.0 && pnt.estimated_phase_error_ns > 0.0) {
    used_from_error = std::clamp((100.0 * pnt.estimated_phase_error_ns) / pnt.phase_error_budget_ns, 0.0, 100.0);
  }
  return std::max(used_from_remaining, used_from_error);
}

bool is_critical_threat(const ooda_observation& obs) noexcept
{
  const bool common_chan_wideband_jam =
      obs.antijam_status.state == jammer_state::wideband_jamming && obs.antijam_status.common_resource_jammed;
  const bool pnt_fault_blanked =
      obs.pnt_status.rf_blanked || obs.pnt_status.state == defense::timing_sync_state::fault_blanked;
  const bool compound_spoof_and_jam =
      obs.pnt_status.gnss_quarantined && obs.antijam_status.state == jammer_state::wideband_jamming;
  return common_chan_wideband_jam || pnt_fault_blanked || compound_spoof_and_jam;
}

std::string critical_threat_reason(const ooda_observation& obs)
{
  if (obs.pnt_status.rf_blanked || obs.pnt_status.state == defense::timing_sync_state::fault_blanked) {
    return "critical_pnt_budget_exhausted_rf_blanked";
  }
  if (obs.antijam_status.state == jammer_state::wideband_jamming && obs.antijam_status.common_resource_jammed) {
    return "critical_wideband_jamming_on_common_channels";
  }
  return "critical_compound_gnss_spoof_and_wideband_jamming";
}

} // namespace

defense_ooda_engine& defense_ooda_engine::instance()
{
  static defense_ooda_engine singleton;
  return singleton;
}

defense_ooda_engine::defense_ooda_engine(const ooda_policy_config& policy_, ooda_action_callbacks callbacks_) :
  policy(policy_), callbacks(std::move(callbacks_))
{
}

expected<void, std::string> defense_ooda_engine::validate_policy(const ooda_policy_config& cfg)
{
  if (!std::isfinite(cfg.auto_pnt_ota_on_holdover_pct) || cfg.auto_pnt_ota_on_holdover_pct < 0.0 ||
      cfg.auto_pnt_ota_on_holdover_pct > 100.0) {
    return make_unexpected(std::string("auto_pnt_ota_on_holdover_pct must be within [0.0, 100.0]"));
  }
  if (cfg.action_cooldown.count() < 0) {
    return make_unexpected(std::string("action_cooldown must be non-negative"));
  }
  return {};
}

expected<void, std::string> defense_ooda_engine::set_policy(const ooda_policy_config& cfg)
{
  if (auto valid = validate_policy(cfg); !valid.has_value()) {
    return make_unexpected(valid.error());
  }
  std::lock_guard<std::mutex> lock(mtx);
  policy = cfg;
  return {};
}

ooda_policy_config defense_ooda_engine::get_policy() const
{
  std::lock_guard<std::mutex> lock(mtx);
  return policy;
}

void defense_ooda_engine::set_callbacks(ooda_action_callbacks callbacks_)
{
  std::lock_guard<std::mutex> lock(mtx);
  callbacks = std::move(callbacks_);
}

bool defense_ooda_engine::is_in_cooldown_locked(ooda_action_type                      action,
                                                std::chrono::steady_clock::time_point now) const noexcept
{
  if (policy.action_cooldown.count() <= 0) {
    return false;
  }
  const auto& prev = last_action_times[static_cast<size_t>(action)];
  if (!prev.has_value()) {
    return false;
  }
  if (now <= *prev) {
    return true;
  }
  return (now - *prev) < policy.action_cooldown;
}

std::string defense_ooda_engine::build_audit_json(const ooda_action_event& event, const ooda_observation& obs)
{
  return fmt::format(
      "{{\"event_type\":\"ooda_action\",\"sequence_id\":{},\"action\":\"{}\",\"reason\":\"{}\",\"target\":\"{}\","
      "\"timestamp_unix_ms\":{},\"telemetry\":{{\"jammer_state\":\"{}\",\"jammed_prb_ratio\":{:.4f},"
      "\"common_resource_jammed\":{},\"pnt_source\":\"{}\",\"pnt_state\":\"{}\",\"pnt_budget_remaining_pct\":{:.2f},"
      "\"emcon_mode\":\"{}\",\"friendly_pci_collision\":{},\"active_ue_count\":{}}}}}",
      event.sequence_id,
      json_escape(to_string(event.action)),
      json_escape(event.trigger_reason),
      json_escape(event.target_detail),
      event.unix_timestamp_ms,
      json_escape(to_string(obs.antijam_status.state)),
      obs.antijam_status.jammed_prb_ratio,
      obs.antijam_status.common_resource_jammed ? "true" : "false",
      json_escape(defense::to_string(obs.pnt_status.active_source)),
      json_escape(defense::to_string(obs.pnt_status.state)),
      obs.pnt_status.budget_remaining_pct,
      json_escape(to_string(obs.emcon_status.mode)),
      obs.friendly_pci_collision ? "true" : "false",
      obs.active_ue_count);
}

ooda_action_event defense_ooda_engine::record_action_locked(ooda_action_type        action,
                                                            std::string             trigger_reason,
                                                            std::string             target_detail,
                                                            const ooda_observation& obs)
{
  ooda_action_event ev;
  ev.action            = action;
  ev.trigger_reason    = std::move(trigger_reason);
  ev.target_detail     = std::move(target_detail);
  ev.sequence_id       = next_sequence_id++;
  ev.timestamp         = obs.now;
  ev.unix_timestamp_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                             std::chrono::system_clock::now().time_since_epoch())
                             .count();
  ev.audit_json = build_audit_json(ev, obs);

  last_action_times[static_cast<size_t>(action)] = obs.now;
  ++actions_dispatched_total;

  switch (action) {
    case ooda_action_type::trigger_escape:
      ++escape_triggers;
      break;
    case ooda_action_type::switch_pnt_source:
      ++pnt_switches;
      break;
    case ooda_action_type::set_emcon:
      ++emcon_transitions;
      break;
    case ooda_action_type::replan_son:
      ++son_replans;
      break;
  }

  last_action = ev;
  recent_audit_events.push_back(ev);
  while (recent_audit_events.size() > ooda_policy_config::max_recent_audit_events) {
    recent_audit_events.pop_front();
  }
  return ev;
}

std::vector<ooda_action_event> defense_ooda_engine::evaluate(const ooda_observation& obs)
{
  std::vector<pending_dispatch> dispatches;
  ooda_action_callbacks         cbs_copy;

  {
    std::lock_guard<std::mutex> lock(mtx);
    ++evaluations_total;

    if (!policy.enabled) {
      return {};
    }

    cbs_copy = callbacks;

    // Rule 1: Autonomous escape-channel hopping on wideband jamming.
    if (policy.auto_escape_on_wideband && obs.antijam_status.state == jammer_state::wideband_jamming &&
        !obs.antijam_status.escape_in_cooldown &&
        obs.antijam_status.wideband_persist_slots >= policy.wideband_escape_min_slots) {
      if (is_in_cooldown_locked(ooda_action_type::trigger_escape, obs.now)) {
        ++actions_suppressed_cooldown;
      } else {
        auto ev = record_action_locked(
            ooda_action_type::trigger_escape, "wideband_jamming_detected", "escape_channel", obs);
        dispatches.push_back(pending_dispatch{std::move(ev), std::nullopt, std::nullopt});
      }
    }

    // Rule 2: Autonomous PNT failover to OTA IAB sync when holdover drift budget consumption exceeds threshold.
    if (policy.auto_pnt_ota_on_holdover_pct > 0.0 && obs.pnt_status.ota_healthy &&
        obs.pnt_status.active_source != defense::timing_sync_source::ota_iab_sync &&
        obs.pnt_status.active_source != defense::timing_sync_source::gnss_ptp &&
        obs.pnt_status.state != defense::timing_sync_state::locked) {
      const double used_pct = compute_holdover_used_pct(obs.pnt_status);
      if (used_pct >= policy.auto_pnt_ota_on_holdover_pct) {
        if (is_in_cooldown_locked(ooda_action_type::switch_pnt_source, obs.now)) {
          ++actions_suppressed_cooldown;
        } else {
          auto ev = record_action_locked(
              ooda_action_type::switch_pnt_source,
              fmt::format("pnt_holdover_budget_consumed_{:.1f}_pct", used_pct),
              std::string(defense::to_string(defense::timing_sync_source::ota_iab_sync)),
              obs);
          dispatches.push_back(pending_dispatch{std::move(ev), defense::timing_sync_source::ota_iab_sync, std::nullopt});
        }
      }
    }

    // Rule 3: Autonomous EMCON posture transition on critical EW or PNT threat.
    if (policy.auto_emcon_on_critical_threat && obs.emcon_status.mode != policy.critical_threat_emcon_mode &&
        is_critical_threat(obs)) {
      if (is_in_cooldown_locked(ooda_action_type::set_emcon, obs.now)) {
        ++actions_suppressed_cooldown;
      } else {
        auto ev = record_action_locked(ooda_action_type::set_emcon,
                                       critical_threat_reason(obs),
                                       std::string(to_string(policy.critical_threat_emcon_mode)),
                                       obs);
        dispatches.push_back(pending_dispatch{std::move(ev), std::nullopt, policy.critical_threat_emcon_mode});
      }
    }

    // Rule 4: Autonomous SON PCI replan on friendly neighbor PCI collision.
    if (policy.auto_son_on_pci_collision && obs.friendly_pci_collision) {
      if (is_in_cooldown_locked(ooda_action_type::replan_son, obs.now)) {
        ++actions_suppressed_cooldown;
      } else {
        auto ev = record_action_locked(
            ooda_action_type::replan_son, "friendly_pci_collision_detected", "pci_replan", obs);
        dispatches.push_back(pending_dispatch{std::move(ev), std::nullopt, std::nullopt});
      }
    }
  }

  // Invoke callbacks outside the engine mutex to avoid lock inversion with subsystem handlers.
  std::vector<ooda_action_event> dispatched_events;
  dispatched_events.reserve(dispatches.size());
  auto& logger = ocudulog::fetch_basic_logger("SCHED");
  for (const auto& item : dispatches) {
    logger.warning("Autonomous OODA action dispatched: {}", item.event.audit_json);
    switch (item.event.action) {
      case ooda_action_type::trigger_escape:
        if (cbs_copy.on_trigger_escape) {
          cbs_copy.on_trigger_escape(item.event);
        }
        break;
      case ooda_action_type::switch_pnt_source:
        if (cbs_copy.on_switch_pnt_source && item.pnt_target.has_value()) {
          cbs_copy.on_switch_pnt_source(*item.pnt_target, item.event);
        }
        break;
      case ooda_action_type::set_emcon:
        if (cbs_copy.on_set_emcon && item.emcon_target.has_value()) {
          cbs_copy.on_set_emcon(*item.emcon_target, item.event);
        }
        break;
      case ooda_action_type::replan_son:
        if (cbs_copy.on_replan_son) {
          cbs_copy.on_replan_son(item.event);
        }
        break;
    }
    if (cbs_copy.on_audit_event) {
      cbs_copy.on_audit_event(item.event.audit_json, item.event);
    }
    dispatched_events.push_back(item.event);
  }
  return dispatched_events;
}

ooda_status_snapshot defense_ooda_engine::get_status() const
{
  std::lock_guard<std::mutex> lock(mtx);
  ooda_status_snapshot        snap;
  snap.policy                      = policy;
  snap.evaluations_total           = evaluations_total;
  snap.actions_dispatched_total    = actions_dispatched_total;
  snap.actions_suppressed_cooldown = actions_suppressed_cooldown;
  snap.escape_triggers             = escape_triggers;
  snap.pnt_switches                = pnt_switches;
  snap.emcon_transitions           = emcon_transitions;
  snap.son_replans                 = son_replans;
  snap.last_action                 = last_action;
  snap.recent_audit_events.assign(recent_audit_events.begin(), recent_audit_events.end());
  return snap;
}

void defense_ooda_engine::reset_state()
{
  std::lock_guard<std::mutex> lock(mtx);
  for (auto& ts : last_action_times) {
    ts.reset();
  }
  next_sequence_id            = 1U;
  evaluations_total           = 0U;
  actions_dispatched_total    = 0U;
  actions_suppressed_cooldown = 0U;
  escape_triggers             = 0U;
  pnt_switches                = 0U;
  emcon_transitions           = 0U;
  son_replans                 = 0U;
  last_action.reset();
  recent_audit_events.clear();
}

ooda_observation ocudu::capture_du_ooda_observation(const scheduler_antijam_handler*       antijam_handler,
                                                    const defense::timing_sync_supervisor* pnt_supervisor,
                                                    const defense_emcon_handler*           emcon_handler,
                                                    du_cell_index_t                        cell_index,
                                                    bool                                   friendly_pci_collision,
                                                    uint32_t                               active_ue_count,
                                                    std::chrono::steady_clock::time_point  now)
{
  ooda_observation obs;
  if (antijam_handler != nullptr) {
    obs.antijam_status = antijam_handler->get_antijam_status(cell_index);
  }
  if (pnt_supervisor != nullptr) {
    obs.pnt_status = pnt_supervisor->get_status(now);
  }
  if (emcon_handler != nullptr) {
    obs.emcon_status = emcon_handler->get_status();
  }
  obs.friendly_pci_collision = friendly_pci_collision;
  obs.active_ue_count        = active_ue_count;
  obs.now                    = now;
  return obs;
}
