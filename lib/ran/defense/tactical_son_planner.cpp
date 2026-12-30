// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "ocudu/ran/defense/tactical_son_planner.h"
#include "ocudu/ran/band_helper.h"
#include <algorithm>
#include <cmath>
#include <limits>

using namespace ocudu;
using namespace ocudu::defense;

namespace {

std::string describe_plan_resolution(const son_collision_flags& prev_flags,
                                     const son_collision_flags& new_flags,
                                     bool                       had_active,
                                     bool                       forced)
{
  if (not had_active) {
    return new_flags.any() ? "initial_plan_best_effort" : "initial_plan_conflict_free";
  }
  if (forced) {
    return "forced_replan";
  }
  if (prev_flags.exact_pci_collision and not new_flags.exact_pci_collision) {
    return "resolved_exact_pci_collision";
  }
  if (prev_flags.prach_root_overlap and not new_flags.prach_root_overlap) {
    return "resolved_prach_root_overlap";
  }
  if (prev_flags.co_channel_friendly_interference and not new_flags.co_channel_friendly_interference) {
    return "resolved_co_channel_friendly_interference";
  }
  if ((prev_flags.pci_mod3_collision or prev_flags.pci_mod6_collision or prev_flags.pci_mod30_collision) and
      not(new_flags.pci_mod3_collision or new_flags.pci_mod6_collision or new_flags.pci_mod30_collision)) {
    return "resolved_pci_mod_collision";
  }
  return new_flags.any() ? "reduced_interference_score" : "conflict_free_replan";
}

} // namespace

tactical_son_planner::tactical_son_planner(tactical_son_config cfg) : cfg_(std::move(cfg)) {}

void tactical_son_planner::reconfigure(tactical_son_config cfg)
{
  cfg_ = std::move(cfg);
  last_replan_at_.reset();
}

void tactical_son_planner::set_active_plan(const son_rf_plan& plan, std::optional<time_point_t> applied_at)
{
  active_plan_    = plan;
  last_replan_at_ = applied_at;
}

void tactical_son_planner::observe_neighbor(const neighbor_cell_observation& obs)
{
  for (auto& existing : observations_) {
    if (existing.pci == obs.pci and existing.dl_arfcn == obs.dl_arfcn) {
      existing = obs;
      return;
    }
  }
  observations_.push_back(obs);
}

size_t tactical_son_planner::prune_expired(time_point_t now)
{
  if (cfg_.observation_ttl.count() <= 0) {
    return 0U;
  }

  const size_t before = observations_.size();
  observations_.erase(std::remove_if(observations_.begin(),
                                     observations_.end(),
                                     [this, now](const neighbor_cell_observation& obs) {
                                       if (obs.observed_at == time_point_t{}) {
                                         return false;
                                       }
                                       if (now < obs.observed_at) {
                                         return false;
                                       }
                                       return std::chrono::duration_cast<std::chrono::milliseconds>(
                                                  now - obs.observed_at) > cfg_.observation_ttl;
                                     }),
                      observations_.end());
  return before - observations_.size();
}

void tactical_son_planner::clear_observations()
{
  observations_.clear();
}

bool tactical_son_planner::are_co_channel(arfcn_t lhs, arfcn_t rhs) const
{
  if (lhs == rhs) {
    return true;
  }
  if (cfg_.co_channel_guard_hz <= 0.0) {
    return false;
  }
  const double f_lhs = band_helper::nr_arfcn_to_freq(lhs);
  const double f_rhs = band_helper::nr_arfcn_to_freq(rhs);
  return std::abs(f_lhs - f_rhs) < cfg_.co_channel_guard_hz;
}

bool tactical_son_planner::prach_roots_overlap(uint16_t lhs, uint16_t rhs) const
{
  if (cfg_.prach_root_separation == 0U) {
    return false;
  }
  const uint16_t space = std::max<uint16_t>(cfg_.prach_root_space, 1U);
  const uint16_t a     = static_cast<uint16_t>(lhs % space);
  const uint16_t b     = static_cast<uint16_t>(rhs % space);
  const uint16_t diff  = a >= b ? static_cast<uint16_t>(a - b) : static_cast<uint16_t>(b - a);
  const uint16_t dist  = std::min<uint16_t>(diff, static_cast<uint16_t>(space - diff));
  return dist < cfg_.prach_root_separation;
}

double tactical_son_planner::rsrp_weight_factor(float rsrp_dbm) const
{
  // Scale penalties smoothly between -130 dBm (0.5x) and -60 dBm (1.5x) so stronger neighbors dominate selection.
  const double norm = std::clamp((static_cast<double>(rsrp_dbm) + 130.0) / 70.0, 0.0, 1.0);
  return 0.5 + norm;
}

son_rf_plan tactical_son_planner::evaluate_candidate(arfcn_t      dl_arfcn,
                                                     pci_t        pci,
                                                     uint16_t     prach_root_seq_idx,
                                                     time_point_t now) const
{
  son_rf_plan plan;
  plan.dl_arfcn                 = dl_arfcn;
  plan.pci                      = pci;
  plan.prach_root_seq_idx       = prach_root_seq_idx;
  plan.recommended_tx_power_dbm = cfg_.max_tx_power_dbm;
  plan.collision_score          = 0.0;

  float max_friendly_excess_db = 0.0F;

  for (const auto& nb : observations_) {
    if (cfg_.observation_ttl.count() > 0 and nb.observed_at != time_point_t{} and now >= nb.observed_at) {
      const auto age = std::chrono::duration_cast<std::chrono::milliseconds>(now - nb.observed_at);
      if (age > cfg_.observation_ttl) {
        continue;
      }
    }

    const bool   co_chan = are_co_channel(dl_arfcn, nb.dl_arfcn);
    const double weight  = rsrp_weight_factor(nb.rsrp_dbm);

    if (pci == nb.pci) {
      plan.collisions.exact_pci_collision = true;
      // Co-channel exact PCI collision receives full penalty; inter-frequency PCI reuse receives reduced confusion penalty.
      plan.collision_score += (co_chan ? cfg_.exact_pci_penalty : (0.25 * cfg_.exact_pci_penalty)) * weight;
    }

    if (not co_chan) {
      continue;
    }

    if ((pci % 3U) == (nb.pci % 3U)) {
      plan.collisions.pci_mod3_collision = true;
      plan.collision_score += cfg_.pci_mod3_penalty * weight;
    }
    if ((pci % 6U) == (nb.pci % 6U)) {
      plan.collisions.pci_mod6_collision = true;
      plan.collision_score += cfg_.pci_mod6_penalty * weight;
    }
    if ((pci % 30U) == (nb.pci % 30U)) {
      plan.collisions.pci_mod30_collision = true;
      plan.collision_score += cfg_.pci_mod30_penalty * weight;
    }

    if (prach_roots_overlap(prach_root_seq_idx, nb.prach_root_seq_idx)) {
      plan.collisions.prach_root_overlap = true;
      plan.collision_score += cfg_.prach_overlap_penalty * weight;
    }

    if (nb.is_friendly_blue and nb.rsrp_dbm >= cfg_.friendly_interference_rsrp_dbm) {
      plan.collisions.co_channel_friendly_interference = true;
      const float excess_db                            = nb.rsrp_dbm - cfg_.friendly_interference_rsrp_dbm;
      max_friendly_excess_db                           = std::max(max_friendly_excess_db, excess_db);
      plan.collision_score += cfg_.co_channel_friendly_penalty * (1.0 + static_cast<double>(excess_db) / 20.0);
    }
  }

  // Back off transmit power proportionally when co-channel friendly interference cannot be avoided.
  if (max_friendly_excess_db > 0.0F) {
    const float target_tx = cfg_.max_tx_power_dbm - 0.5F * max_friendly_excess_db;
    plan.recommended_tx_power_dbm = std::clamp(target_tx, cfg_.min_tx_power_dbm, cfg_.max_tx_power_dbm);
  }

  plan.reason = plan.collisions.any() ? "candidate_has_conflicts" : "conflict_free";
  return plan;
}

bool tactical_son_planner::is_in_cooldown(time_point_t now) const
{
  if (not last_replan_at_.has_value() or cfg_.replan_cooldown.count() <= 0) {
    return false;
  }
  if (now < *last_replan_at_) {
    return false;
  }
  return std::chrono::duration_cast<std::chrono::milliseconds>(now - *last_replan_at_) < cfg_.replan_cooldown;
}

expected<son_rf_plan, std::string> tactical_son_planner::compute_plan(time_point_t now, bool force_replan)
{
  if (cfg_.candidate_dl_arfcns.empty()) {
    return make_unexpected<std::string>("Mission RF pool has no candidate DL ARFCNs");
  }
  if (cfg_.candidate_pcis.empty()) {
    return make_unexpected<std::string>("Mission RF pool has no candidate PCIs");
  }
  if (cfg_.candidate_prach_roots.empty()) {
    return make_unexpected<std::string>("Mission RF pool has no candidate PRACH root sequences");
  }
  if (cfg_.min_tx_power_dbm > cfg_.max_tx_power_dbm) {
    return make_unexpected<std::string>("Minimum TX power exceeds maximum TX power");
  }

  for (pci_t pci : cfg_.candidate_pcis) {
    if (not is_valid(pci)) {
      return make_unexpected<std::string>("Mission RF pool contains an invalid PCI outside [0, 1007]");
    }
  }

  prune_expired(now);

  // Re-evaluate the active plan against current observations.
  std::optional<son_rf_plan> current_eval;
  if (active_plan_.has_value()) {
    current_eval =
        evaluate_candidate(active_plan_->dl_arfcn, active_plan_->pci, active_plan_->prach_root_seq_idx, now);
  }

  // Enforce anti-flap cooldown unless forced.
  if (current_eval.has_value() and not force_replan and is_in_cooldown(now)) {
    current_eval->reason = "cooldown_active";
    active_plan_         = *current_eval;
    return *current_eval;
  }

  // Exhaustively score every tuple in the mission RF pool with deterministic tie-breaking.
  std::optional<son_rf_plan> best_plan;
  for (arfcn_t arfcn : cfg_.candidate_dl_arfcns) {
    for (pci_t pci : cfg_.candidate_pcis) {
      for (uint16_t root : cfg_.candidate_prach_roots) {
        son_rf_plan candidate = evaluate_candidate(arfcn, pci, root, now);
        if (not best_plan.has_value()) {
          best_plan = std::move(candidate);
          continue;
        }

        const bool strictly_better_score = candidate.collision_score + 1e-9 < best_plan->collision_score;
        const bool tied_score            = std::abs(candidate.collision_score - best_plan->collision_score) <= 1e-9;
        const bool better_tx_power =
            tied_score and (candidate.recommended_tx_power_dbm > best_plan->recommended_tx_power_dbm + 1e-4F);
        const bool tied_power =
            tied_score and (std::abs(candidate.recommended_tx_power_dbm - best_plan->recommended_tx_power_dbm) <= 1e-4F);
        const bool matches_active = tied_power and active_plan_.has_value() and
                                    candidate.dl_arfcn == active_plan_->dl_arfcn and
                                    candidate.pci == active_plan_->pci and
                                    candidate.prach_root_seq_idx == active_plan_->prach_root_seq_idx;

        if (strictly_better_score or better_tx_power or matches_active) {
          best_plan = std::move(candidate);
        }
      }
    }
  }

  if (not best_plan.has_value()) {
    return make_unexpected<std::string>("Failed to evaluate any candidate RF plan");
  }

  if (current_eval.has_value()) {
    const bool same_tuple = best_plan->dl_arfcn == current_eval->dl_arfcn and best_plan->pci == current_eval->pci and
                            best_plan->prach_root_seq_idx == current_eval->prach_root_seq_idx;
    if (same_tuple) {
      best_plan->reason = current_eval->collisions.any() ? "active_plan_optimal_best_effort" : "active_plan_optimal";
      active_plan_      = *best_plan;
      return *best_plan;
    }

    const double improvement = current_eval->collision_score - best_plan->collision_score;
    if (not force_replan and not current_eval->collisions.has_hard_collision() and
        improvement < cfg_.replan_hysteresis_margin) {
      current_eval->reason = "hysteresis_retained";
      active_plan_         = *current_eval;
      return *current_eval;
    }

    best_plan->reason = describe_plan_resolution(current_eval->collisions, best_plan->collisions, true, force_replan);
  } else {
    best_plan->reason = describe_plan_resolution({}, best_plan->collisions, false, force_replan);
  }

  active_plan_    = *best_plan;
  last_replan_at_ = now;
  ++replan_count_;
  return *best_plan;
}
