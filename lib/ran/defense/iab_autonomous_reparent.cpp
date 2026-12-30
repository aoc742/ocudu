// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "ocudu/ran/defense/iab_autonomous_reparent.h"
#include <algorithm>
#include <cmath>
#include <unordered_map>
#include <unordered_set>

using namespace ocudu;
using namespace ocudu::defense;

// ---------------------------------------------------------------------------
// iab_parent_selector
// ---------------------------------------------------------------------------

iab_parent_selector::iab_parent_selector(iab_parent_selector_config cfg) : cfg_(std::move(cfg))
{
  cfg_.max_hop_count   = std::max<uint8_t>(cfg_.max_hop_count, 1U);
  cfg_.max_doppler_hz  = std::max(cfg_.max_doppler_hz, 1.0F);
  if (cfg_.rsrp_ref_high_dbm <= cfg_.min_rsrp_dbm) {
    cfg_.rsrp_ref_high_dbm = cfg_.min_rsrp_dbm + 50.0F;
  }
}

void iab_parent_selector::set_primary_parent(iab_node_id_t node_id)
{
  primary_parent_ = node_id;
  secondary_parent_.reset();
  old_primary_to_release_.reset();
  phase_ = iab_reparent_phase::stable;
  reset_ttt();
}

void iab_parent_selector::set_descendant_nodes(std::vector<iab_node_id_t> descendants)
{
  descendants_ = std::move(descendants);
}

bool iab_parent_selector::would_create_loop(const iab_parent_candidate& candidate) const
{
  if (candidate.node_id == cfg_.self_node_id) {
    return true;
  }

  std::unordered_set<iab_node_id_t> seen;
  seen.reserve(candidate.ancestor_path.size() + 1U);
  seen.insert(candidate.node_id);

  for (iab_node_id_t desc : descendants_) {
    if (candidate.node_id == desc) {
      return true;
    }
  }

  for (iab_node_id_t ancestor : candidate.ancestor_path) {
    if (ancestor == cfg_.self_node_id) {
      return true;
    }
    for (iab_node_id_t desc : descendants_) {
      if (ancestor == desc) {
        return true;
      }
    }
    if (not seen.insert(ancestor).second) {
      return true;
    }
  }
  return false;
}

iab_scored_candidate iab_parent_selector::score_candidate(const iab_parent_candidate& candidate) const
{
  iab_scored_candidate result;
  result.candidate = candidate;

  if (not candidate.reachable) {
    result.eligible      = false;
    result.reject_reason = "parent_unreachable";
    return result;
  }
  if (would_create_loop(candidate)) {
    result.eligible      = false;
    result.reject_reason = "bap_routing_cycle_detected";
    return result;
  }
  if (candidate.rsrp_dbm < cfg_.min_rsrp_dbm) {
    result.eligible      = false;
    result.reject_reason = "rsrp_below_minimum";
    return result;
  }
  if (candidate.hop_count > cfg_.max_hop_count) {
    result.eligible      = false;
    result.reject_reason = "hop_count_exceeded";
    return result;
  }

  const double rsrp_norm = std::clamp(
      static_cast<double>(candidate.rsrp_dbm - cfg_.min_rsrp_dbm) /
          static_cast<double>(cfg_.rsrp_ref_high_dbm - cfg_.min_rsrp_dbm),
      0.0,
      1.0);
  const double hop_norm =
      1.0 - std::clamp(static_cast<double>(candidate.hop_count) / static_cast<double>(cfg_.max_hop_count), 0.0, 1.0);
  const double pace_norm = std::clamp(static_cast<double>(candidate.pace_tier_score), 0.0, 1.0);
  const double load_norm = 1.0 - std::clamp(static_cast<double>(candidate.load_pct) / 100.0, 0.0, 1.0);
  const double doppler_norm =
      1.0 - std::clamp(std::abs(static_cast<double>(candidate.doppler_hz)) / static_cast<double>(cfg_.max_doppler_hz),
                       0.0,
                       1.0);

  const double w_rsrp    = std::max(cfg_.weights.rsrp_weight, 0.0);
  const double w_hop     = std::max(cfg_.weights.hop_count_weight, 0.0);
  const double w_pace    = std::max(cfg_.weights.pace_tier_weight, 0.0);
  const double w_load    = std::max(cfg_.weights.load_weight, 0.0);
  const double w_doppler = std::max(cfg_.weights.doppler_weight, 0.0);
  const double w_sum     = w_rsrp + w_hop + w_pace + w_load + w_doppler;

  const double raw_score =
      w_rsrp * rsrp_norm + w_hop * hop_norm + w_pace * pace_norm + w_load * load_norm + w_doppler * doppler_norm;
  result.utility_score = w_sum > 0.0 ? (raw_score / w_sum) : 0.0;
  result.eligible      = true;
  return result;
}

std::vector<iab_scored_candidate>
iab_parent_selector::rank_candidates(span<const iab_parent_candidate> candidates) const
{
  std::vector<iab_scored_candidate> ranked;
  ranked.reserve(candidates.size());
  for (const auto& c : candidates) {
    ranked.push_back(score_candidate(c));
  }

  std::stable_sort(ranked.begin(), ranked.end(), [](const iab_scored_candidate& lhs, const iab_scored_candidate& rhs) {
    if (lhs.eligible != rhs.eligible) {
      return lhs.eligible;
    }
    if (std::abs(lhs.utility_score - rhs.utility_score) > 1e-9) {
      return lhs.utility_score > rhs.utility_score;
    }
    if (lhs.candidate.hop_count != rhs.candidate.hop_count) {
      return lhs.candidate.hop_count < rhs.candidate.hop_count;
    }
    return lhs.candidate.node_id < rhs.candidate.node_id;
  });
  return ranked;
}

bool iab_parent_selector::is_in_cooldown(time_point_t now) const
{
  if (not last_switch_completed_at_.has_value() or cfg_.switch_cooldown.count() <= 0) {
    return false;
  }
  if (now < *last_switch_completed_at_) {
    return false;
  }
  return std::chrono::duration_cast<std::chrono::milliseconds>(now - *last_switch_completed_at_) <
         cfg_.switch_cooldown;
}

void iab_parent_selector::reset_ttt()
{
  ttt_candidate_.reset();
  ttt_started_at_.reset();
}

iab_reparent_decision iab_parent_selector::evaluate(span<const iab_parent_candidate> candidates, time_point_t now)
{
  iab_reparent_decision decision;
  decision.phase            = phase_;
  decision.primary_parent   = primary_parent_;
  decision.secondary_parent = secondary_parent_;

  // Do not initiate a second migration while a make-before-break transition is in flight.
  if (phase_ != iab_reparent_phase::stable) {
    decision.reason = "reparent_in_progress";
    return decision;
  }

  const auto ranked = rank_candidates(candidates);

  const iab_scored_candidate* best_eligible = nullptr;
  const iab_scored_candidate* primary_eval  = nullptr;

  for (const auto& sc : ranked) {
    if (sc.eligible and best_eligible == nullptr) {
      best_eligible = &sc;
    }
    if (primary_parent_.has_value() and sc.candidate.node_id == *primary_parent_) {
      primary_eval = &sc;
    }
  }

  if (best_eligible == nullptr) {
    reset_ttt();
    decision.reason = "no_eligible_loop_free_parent";
    return decision;
  }

  // Initial attachment when no primary parent is assigned yet.
  if (not primary_parent_.has_value()) {
    primary_parent_         = best_eligible->candidate.node_id;
    decision.primary_parent = primary_parent_;
    decision.target_node    = primary_parent_;
    decision.primary_score  = best_eligible->utility_score;
    decision.target_score   = best_eligible->utility_score;
    decision.reason         = "initial_primary_selected";
    return decision;
  }

  const bool   primary_healthy = primary_eval != nullptr and primary_eval->eligible;
  const double primary_score   = primary_healthy ? primary_eval->utility_score : 0.0;
  decision.primary_score       = primary_score;
  decision.target_score        = best_eligible->utility_score;

  if (best_eligible->candidate.node_id == *primary_parent_) {
    reset_ttt();
    decision.reason = "primary_parent_optimal";
    return decision;
  }

  // Require utility hysteresis margin when the current primary parent remains healthy.
  if (primary_healthy and (best_eligible->utility_score < primary_score + cfg_.switch_hysteresis_margin)) {
    reset_ttt();
    decision.reason = "hysteresis_not_met";
    return decision;
  }

  // Suppress non-emergency switching during anti-ping-pong cooldown.
  if (primary_healthy and is_in_cooldown(now)) {
    reset_ttt();
    decision.reason = "switch_cooldown_active";
    return decision;
  }

  // Track Time-to-Trigger for candidate superiority when the current primary is still healthy.
  if (primary_healthy and cfg_.ttt.count() > 0) {
    if (not ttt_candidate_.has_value() or *ttt_candidate_ != best_eligible->candidate.node_id) {
      ttt_candidate_  = best_eligible->candidate.node_id;
      ttt_started_at_ = now;
      decision.target_node = best_eligible->candidate.node_id;
      decision.reason      = "ttt_started";
      return decision;
    }

    const auto elapsed =
        now >= *ttt_started_at_ ? std::chrono::duration_cast<std::chrono::milliseconds>(now - *ttt_started_at_)
                                : std::chrono::milliseconds{0};
    if (elapsed < cfg_.ttt) {
      decision.target_node = best_eligible->candidate.node_id;
      decision.reason      = "ttt_pending";
      return decision;
    }
  }

  // Initiate make-before-break migration by establishing the secondary backhaul parent first.
  phase_                    = iab_reparent_phase::adding_secondary;
  secondary_parent_         = best_eligible->candidate.node_id;
  reset_ttt();

  decision.action           = iab_reparent_action::add_secondary_parent;
  decision.phase            = phase_;
  decision.primary_parent   = primary_parent_;
  decision.secondary_parent = secondary_parent_;
  decision.target_node      = secondary_parent_;
  decision.reason           = primary_healthy ? "ttt_elapsed_make_before_break" : "primary_unhealthy_failover";
  return decision;
}

iab_reparent_decision
iab_parent_selector::on_secondary_parent_added(iab_node_id_t secondary_id, bool success, time_point_t now)
{
  (void)now;
  iab_reparent_decision decision;
  decision.primary_parent = primary_parent_;

  if (phase_ != iab_reparent_phase::adding_secondary or not secondary_parent_.has_value() or
      *secondary_parent_ != secondary_id) {
    decision.phase            = phase_;
    decision.secondary_parent = secondary_parent_;
    decision.reason           = "unexpected_secondary_add_event";
    return decision;
  }

  if (not success) {
    secondary_parent_.reset();
    phase_          = iab_reparent_phase::stable;
    decision.phase  = phase_;
    decision.reason = "secondary_add_failed_retained_primary";
    return decision;
  }

  phase_                    = iab_reparent_phase::secondary_ready;
  decision.action           = iab_reparent_action::promote_secondary_to_primary;
  decision.phase            = phase_;
  decision.secondary_parent = secondary_parent_;
  decision.target_node      = secondary_parent_;
  decision.reason           = "secondary_established_promote_route";
  return decision;
}

iab_reparent_decision
iab_parent_selector::on_secondary_promoted(iab_node_id_t new_primary_id, bool success, time_point_t now)
{
  (void)now;
  iab_reparent_decision decision;

  if (phase_ != iab_reparent_phase::secondary_ready or not secondary_parent_.has_value() or
      *secondary_parent_ != new_primary_id) {
    decision.phase            = phase_;
    decision.primary_parent   = primary_parent_;
    decision.secondary_parent = secondary_parent_;
    decision.reason           = "unexpected_secondary_promote_event";
    return decision;
  }

  if (not success) {
    secondary_parent_.reset();
    phase_                  = iab_reparent_phase::stable;
    decision.phase          = phase_;
    decision.primary_parent = primary_parent_;
    decision.reason         = "secondary_promote_failed_retained_primary";
    return decision;
  }

  old_primary_to_release_ = primary_parent_;
  primary_parent_         = new_primary_id;
  secondary_parent_.reset();
  phase_ = iab_reparent_phase::releasing_old_primary;

  decision.action         = iab_reparent_action::release_old_primary;
  decision.phase          = phase_;
  decision.primary_parent = primary_parent_;
  decision.target_node    = old_primary_to_release_;
  decision.reason         = "primary_switched_release_old_primary";
  return decision;
}

iab_reparent_decision iab_parent_selector::on_old_primary_released(iab_node_id_t old_primary_id, time_point_t now)
{
  iab_reparent_decision decision;

  if (phase_ != iab_reparent_phase::releasing_old_primary or not old_primary_to_release_.has_value() or
      *old_primary_to_release_ != old_primary_id) {
    decision.phase            = phase_;
    decision.primary_parent   = primary_parent_;
    decision.secondary_parent = secondary_parent_;
    decision.reason           = "unexpected_old_primary_release_event";
    return decision;
  }

  old_primary_to_release_.reset();
  phase_                    = iab_reparent_phase::stable;
  last_switch_completed_at_ = now;
  ++completed_switches_;

  decision.action         = iab_reparent_action::none;
  decision.phase          = phase_;
  decision.primary_parent = primary_parent_;
  decision.reason         = "make_before_break_completed";
  return decision;
}

// ---------------------------------------------------------------------------
// doppler_precompensator
// ---------------------------------------------------------------------------

doppler_precompensator::doppler_precompensator(doppler_precomp_config cfg) : cfg_(cfg)
{
  cfg_.ema_alpha          = std::clamp(cfg_.ema_alpha, 1e-4, 1.0);
  cfg_.max_abs_precomp_hz = std::max(cfg_.max_abs_precomp_hz, 0.0);
}

doppler_precomp_result doppler_precompensator::compute(const doppler_motion_sample& sample) const
{
  doppler_precomp_result res;
  if (sample.carrier_freq_hz <= 0.0) {
    return res;
  }

  const double beta               = sample.radial_velocity_mps / SPEED_OF_LIGHT_MPS;
  res.observed_doppler_hz         = beta * sample.carrier_freq_hz;
  double precomp_hz               = -res.observed_doppler_hz;
  res.precomp_freq_drift_hz_per_s = -(sample.radial_acceleration_mps2 / SPEED_OF_LIGHT_MPS) * sample.carrier_freq_hz;

  if (cfg_.max_abs_precomp_hz > 0.0 and std::abs(precomp_hz) > cfg_.max_abs_precomp_hz) {
    precomp_hz  = std::copysign(cfg_.max_abs_precomp_hz, precomp_hz);
    res.clamped = true;
  }
  res.precomp_freq_offset_hz = precomp_hz;

  // Round-trip propagation delay changes at -2 * v_radial / c seconds per second (shrinks as distance closes).
  res.ta_drift_rate_s_per_s  = -2.0 * beta;
  res.ta_drift_rate_us_per_s = res.ta_drift_rate_s_per_s * 1.0e6;

  // TS 38.213 Section 4.2: one TA command step equals 16 * 64 * T_c / 2^mu seconds.
  const unsigned mu          = to_numerology_value(sample.scs);
  const double   ta_unit_sec = (16.0 * 64.0 * NR_TC_SECONDS) / static_cast<double>(1U << mu);
  res.ta_command_units_per_s = res.ta_drift_rate_s_per_s / ta_unit_sec;
  return res;
}

doppler_precomp_result doppler_precompensator::update(const doppler_motion_sample& sample)
{
  if (not initialized_) {
    smoothed_velocity_mps_ = sample.radial_velocity_mps;
    smoothed_accel_mps2_   = sample.radial_acceleration_mps2;
    initialized_           = true;
  } else {
    smoothed_velocity_mps_ =
        cfg_.ema_alpha * sample.radial_velocity_mps + (1.0 - cfg_.ema_alpha) * smoothed_velocity_mps_;
    smoothed_accel_mps2_ =
        cfg_.ema_alpha * sample.radial_acceleration_mps2 + (1.0 - cfg_.ema_alpha) * smoothed_accel_mps2_;
  }

  doppler_motion_sample filtered = sample;
  filtered.radial_velocity_mps      = smoothed_velocity_mps_;
  filtered.radial_acceleration_mps2 = smoothed_accel_mps2_;
  return compute(filtered);
}

void doppler_precompensator::reset()
{
  initialized_           = false;
  smoothed_velocity_mps_ = 0.0;
  smoothed_accel_mps2_   = 0.0;
}

// ---------------------------------------------------------------------------
// group_handover_coordinator
// ---------------------------------------------------------------------------

group_handover_coordinator::group_handover_coordinator(group_ho_config cfg) : cfg_(cfg)
{
  cfg_.max_handovers_per_window = std::max(cfg_.max_handovers_per_window, 1U);
  if (cfg_.pacing_window.count() < 0) {
    cfg_.pacing_window = std::chrono::milliseconds{0};
  }
}

group_ho_plan group_handover_coordinator::build_plan(iab_node_id_t                 source_node_id,
                                                     iab_node_id_t                 target_node_id,
                                                     span<const group_ho_ue_entry> ues) const
{
  group_ho_plan plan;
  plan.source_node_id = source_node_id;
  plan.target_node_id = target_node_id;

  if (ues.empty()) {
    return plan;
  }

  auto normalized_entry = [](group_ho_ue_entry e) {
    e.arp_priority = std::clamp<uint8_t>(e.arp_priority, 1U, 15U);
    return e;
  };

  auto higher_priority = [](const group_ho_ue_entry& lhs, const group_ho_ue_entry& rhs) {
    if (lhs.arp_priority != rhs.arp_priority) {
      return lhs.arp_priority < rhs.arp_priority;
    }
    if (lhs.emergency_or_mps != rhs.emergency_or_mps) {
      return lhs.emergency_or_mps;
    }
    if (std::abs(lhs.rsrp_dbm - rhs.rsrp_dbm) > 1e-4F) {
      return lhs.rsrp_dbm < rhs.rsrp_dbm;
    }
    return lhs.ue_id < rhs.ue_id;
  };

  // Deduplicate UE entries, retaining the highest-priority descriptor per UE ID.
  std::unordered_map<uint32_t, group_ho_ue_entry> dedup;
  dedup.reserve(ues.size());
  for (const auto& raw : ues) {
    const group_ho_ue_entry norm = normalized_entry(raw);
    auto                    it   = dedup.find(norm.ue_id);
    if (it == dedup.end() or higher_priority(norm, it->second)) {
      dedup[norm.ue_id] = norm;
    }
  }

  std::vector<group_ho_ue_entry> ordered;
  ordered.reserve(dedup.size());
  for (const auto& [id, entry] : dedup) {
    (void)id;
    ordered.push_back(entry);
  }
  std::sort(ordered.begin(), ordered.end(), higher_priority);

  plan.total_ues = ordered.size();
  const unsigned per_window = cfg_.max_handovers_per_window;
  const size_t   nof_batches = (ordered.size() + per_window - 1U) / per_window;
  plan.batches.reserve(nof_batches);

  for (size_t b = 0; b != nof_batches; ++b) {
    group_ho_batch batch;
    batch.batch_index      = static_cast<unsigned>(b);
    batch.scheduled_offset = cfg_.pacing_window * static_cast<int64_t>(b);
    const size_t begin_idx = b * per_window;
    const size_t end_idx   = std::min(begin_idx + per_window, ordered.size());
    batch.ues.assign(ordered.begin() + static_cast<std::ptrdiff_t>(begin_idx),
                     ordered.begin() + static_cast<std::ptrdiff_t>(end_idx));
    plan.batches.push_back(std::move(batch));
  }

  if (not plan.batches.empty()) {
    plan.estimated_total_duration = plan.batches.back().scheduled_offset;
  }
  return plan;
}

void group_handover_coordinator::start_execution(group_ho_plan plan, time_point_t now)
{
  active_plan_          = std::move(plan);
  execution_started_at_ = now;
  next_batch_idx_       = 0;
  dispatched_ues_       = 0;
}

std::optional<group_ho_batch> group_handover_coordinator::pop_ready_batch(time_point_t now)
{
  if (not is_active()) {
    return std::nullopt;
  }

  const group_ho_batch& next    = active_plan_->batches[next_batch_idx_];
  const auto            elapsed = now >= execution_started_at_
                                      ? std::chrono::duration_cast<std::chrono::milliseconds>(now - execution_started_at_)
                                      : std::chrono::milliseconds{0};
  if (elapsed < next.scheduled_offset) {
    return std::nullopt;
  }

  group_ho_batch dispatched = next;
  dispatched_ues_ += dispatched.ues.size();
  ++next_batch_idx_;
  return dispatched;
}

void group_handover_coordinator::abort()
{
  active_plan_.reset();
  next_batch_idx_ = 0;
}
