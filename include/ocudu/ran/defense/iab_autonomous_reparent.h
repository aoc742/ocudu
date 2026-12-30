// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/adt/span.h"
#include "ocudu/ran/arfcn.h"
#include "ocudu/ran/pci.h"
#include "ocudu/ran/subcarrier_spacing.h"
#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ocudu {
namespace defense {

/// Identifier for an IAB donor or relay node (BAP routing address space).
using iab_node_id_t = uint32_t;

/// Speed of light in vacuum in meters per second (exact SI constant).
inline constexpr double SPEED_OF_LIGHT_MPS = 299792458.0;

/// Basic NR time unit T_c in seconds as per TS 38.211, Section 4.1 (1 / (480 kHz * 4096)).
inline constexpr double NR_TC_SECONDS = 1.0 / (480000.0 * 4096.0);

/// Candidate parent IAB donor or relay evaluated for autonomous re-parenting.
struct iab_parent_candidate {
  /// BAP node identifier of the candidate parent.
  iab_node_id_t node_id = 0;
  /// Physical Cell Identity of the candidate parent cell.
  pci_t pci = 0;
  /// Downlink NR-ARFCN of the candidate parent backhaul link.
  arfcn_t dl_arfcn{0};
  /// Measured backhaul Reference Signal Received Power in dBm.
  float rsrp_dbm = -140.0F;
  /// Hop count from this candidate parent to the IAB donor (0 for donor itself).
  uint8_t hop_count = 0;
  /// Normalized PACE backhaul transport tier score in [0.0, 1.0] (1.0 = Primary).
  float pace_tier_score = 1.0F;
  /// Parent backhaul/radio utilization percentage in [0.0, 100.0].
  float load_pct = 0.0F;
  /// Estimated Doppler frequency shift in Hz for airborne or on-the-move relays.
  float doppler_hz = 0.0F;
  /// Upstream ancestor BAP node IDs from this candidate toward the IAB donor for loop detection.
  std::vector<iab_node_id_t> ancestor_path;
  /// True when the candidate parent link is currently reachable.
  bool reachable = true;
};

/// Weighted utility coefficients for tactical IAB parent scoring.
struct iab_parent_scoring_weights {
  /// [Implementation-defined] Default utility weight for backhaul RSRP quality.
  static constexpr double DEFAULT_RSRP_WEIGHT = 0.35;
  /// [Implementation-defined] Default utility weight for minimizing donor hop count.
  static constexpr double DEFAULT_HOP_COUNT_WEIGHT = 0.20;
  /// [Implementation-defined] Default utility weight for PACE backhaul tier resilience.
  static constexpr double DEFAULT_PACE_TIER_WEIGHT = 0.20;
  /// [Implementation-defined] Default utility weight for minimizing parent load.
  static constexpr double DEFAULT_LOAD_WEIGHT = 0.15;
  /// [Implementation-defined] Default utility weight for minimizing Doppler shift.
  static constexpr double DEFAULT_DOPPLER_WEIGHT = 0.10;

  double rsrp_weight      = DEFAULT_RSRP_WEIGHT;
  double hop_count_weight = DEFAULT_HOP_COUNT_WEIGHT;
  double pace_tier_weight = DEFAULT_PACE_TIER_WEIGHT;
  double load_weight      = DEFAULT_LOAD_WEIGHT;
  double doppler_weight   = DEFAULT_DOPPLER_WEIGHT;
};

/// Configuration for the autonomous multi-hop IAB parent selector.
struct iab_parent_selector_config {
  /// [Implementation-defined] Default minimum backhaul RSRP threshold in dBm for candidate eligibility.
  static constexpr float DEFAULT_MIN_RSRP_DBM = -115.0F;
  /// [Implementation-defined] Default high-reference RSRP in dBm corresponding to maximum RSRP utility.
  static constexpr float DEFAULT_RSRP_REF_HIGH_DBM = -65.0F;
  /// [Implementation-defined] Default maximum permitted hop count to the IAB donor.
  static constexpr uint8_t DEFAULT_MAX_HOP_COUNT = 5U;
  /// [Implementation-defined] Default Doppler ceiling in Hz for utility normalization.
  static constexpr float DEFAULT_MAX_DOPPLER_HZ = 2500.0F;
  /// [Implementation-defined] Default utility hysteresis margin required to initiate parent switch.
  static constexpr double DEFAULT_SWITCH_HYSTERESIS_MARGIN = 0.08;
  /// [Implementation-defined] Default time-to-trigger before initiating make-before-break re-parenting.
  static constexpr std::chrono::milliseconds DEFAULT_TTT{500};
  /// [Implementation-defined] Default anti-ping-pong cooldown after a completed parent switch.
  static constexpr std::chrono::milliseconds DEFAULT_SWITCH_COOLDOWN{2000};

  /// BAP node identifier of the local mobile IAB node.
  iab_node_id_t self_node_id = 0;
  /// Tactical utility scoring weights.
  iab_parent_scoring_weights weights{};
  /// Minimum eligible candidate RSRP in dBm.
  float min_rsrp_dbm = DEFAULT_MIN_RSRP_DBM;
  /// High RSRP normalization ceiling in dBm.
  float rsrp_ref_high_dbm = DEFAULT_RSRP_REF_HIGH_DBM;
  /// Maximum eligible hop count to donor.
  uint8_t max_hop_count = DEFAULT_MAX_HOP_COUNT;
  /// Doppler frequency normalization ceiling in Hz.
  float max_doppler_hz = DEFAULT_MAX_DOPPLER_HZ;
  /// Utility margin by which a candidate must exceed the active primary parent.
  double switch_hysteresis_margin = DEFAULT_SWITCH_HYSTERESIS_MARGIN;
  /// Time-to-trigger duration the better candidate must sustain superiority.
  std::chrono::milliseconds ttt = DEFAULT_TTT;
  /// Minimum cooldown between completed make-before-break switches.
  std::chrono::milliseconds switch_cooldown = DEFAULT_SWITCH_COOLDOWN;
};

/// Result of scoring a single candidate parent.
struct iab_scored_candidate {
  iab_parent_candidate candidate;
  double               utility_score = 0.0;
  bool                 eligible      = false;
  std::string          reject_reason;
};

/// Make-before-break re-parenting action emitted by the selector FSM.
enum class iab_reparent_action : uint8_t {
  none = 0,
  add_secondary_parent,
  promote_secondary_to_primary,
  release_old_primary,
};

/// Returns the canonical string name of an IAB re-parenting action.
inline constexpr std::string_view to_string(iab_reparent_action action) noexcept
{
  switch (action) {
    case iab_reparent_action::none:
      return "none";
    case iab_reparent_action::add_secondary_parent:
      return "add_secondary_parent";
    case iab_reparent_action::promote_secondary_to_primary:
      return "promote_secondary_to_primary";
    case iab_reparent_action::release_old_primary:
      return "release_old_primary";
  }
  return "none";
}

/// Phase of the make-before-break IAB re-parenting state machine.
enum class iab_reparent_phase : uint8_t {
  stable = 0,
  adding_secondary,
  secondary_ready,
  releasing_old_primary,
};

/// Returns the canonical string name of an IAB re-parenting FSM phase.
inline constexpr std::string_view to_string(iab_reparent_phase phase) noexcept
{
  switch (phase) {
    case iab_reparent_phase::stable:
      return "stable";
    case iab_reparent_phase::adding_secondary:
      return "adding_secondary";
    case iab_reparent_phase::secondary_ready:
      return "secondary_ready";
    case iab_reparent_phase::releasing_old_primary:
      return "releasing_old_primary";
  }
  return "stable";
}

/// Decision emitted by the IAB parent selector on evaluation or FSM progression.
struct iab_reparent_decision {
  iab_reparent_action          action = iab_reparent_action::none;
  iab_reparent_phase           phase  = iab_reparent_phase::stable;
  std::optional<iab_node_id_t> primary_parent;
  std::optional<iab_node_id_t> secondary_parent;
  std::optional<iab_node_id_t> target_node;
  double                       primary_score = 0.0;
  double                       target_score  = 0.0;
  std::string                  reason;
};

/// Autonomous multi-hop IAB parent scorer and make-before-break re-parenting state machine.
class iab_parent_selector
{
public:
  using clock_t      = std::chrono::steady_clock;
  using time_point_t = clock_t::time_point;

  explicit iab_parent_selector(iab_parent_selector_config cfg_);

  /// Sets the current primary parent node ID directly without triggering a switch.
  void set_primary_parent(iab_node_id_t node_id);

  /// Updates the set of known downstream child or descendant BAP node IDs for loop prevention.
  void set_descendant_nodes(std::vector<iab_node_id_t> descendants);

  /// Returns true when attaching to the candidate parent would create a BAP routing cycle.
  bool would_create_loop(const iab_parent_candidate& candidate) const;

  /// Computes the tactical utility score and eligibility of a single candidate parent.
  iab_scored_candidate score_candidate(const iab_parent_candidate& candidate) const;

  /// Scores and ranks all candidate parents from highest to lowest tactical utility.
  std::vector<iab_scored_candidate> rank_candidates(span<const iab_parent_candidate> candidates) const;

  /// Evaluates candidate measurements, advances TTT, and emits make-before-break actions when triggered.
  iab_reparent_decision evaluate(span<const iab_parent_candidate> candidates, time_point_t now = clock_t::now());

  /// Reports completion of the dual-connectivity secondary parent setup stage.
  iab_reparent_decision on_secondary_parent_added(iab_node_id_t secondary_id,
                                                  bool          success,
                                                  time_point_t  now = clock_t::now());

  /// Reports completion of promoting the secondary parent to primary BAP route.
  iab_reparent_decision on_secondary_promoted(iab_node_id_t new_primary_id,
                                              bool          success,
                                              time_point_t  now = clock_t::now());

  /// Reports completion of releasing the drained former primary parent link.
  iab_reparent_decision on_old_primary_released(iab_node_id_t old_primary_id, time_point_t now = clock_t::now());

  /// Returns the current make-before-break FSM phase.
  iab_reparent_phase phase() const noexcept { return phase_; }

  /// Returns the currently active primary parent node ID.
  std::optional<iab_node_id_t> primary_parent() const noexcept { return primary_parent_; }

  /// Returns the secondary parent node ID currently involved in make-before-break migration.
  std::optional<iab_node_id_t> secondary_parent() const noexcept { return secondary_parent_; }

  /// Returns the cumulative count of completed make-before-break parent switches.
  uint64_t completed_switches() const noexcept { return completed_switches_; }

  /// Returns true when non-emergency parent switching is suppressed by cooldown.
  bool is_in_cooldown(time_point_t now = clock_t::now()) const;

private:
  void reset_ttt();

  iab_parent_selector_config   cfg_;
  std::vector<iab_node_id_t>   descendants_;
  iab_reparent_phase           phase_ = iab_reparent_phase::stable;
  std::optional<iab_node_id_t> primary_parent_;
  std::optional<iab_node_id_t> secondary_parent_;
  std::optional<iab_node_id_t> old_primary_to_release_;
  std::optional<iab_node_id_t> ttt_candidate_;
  std::optional<time_point_t>  ttt_started_at_;
  std::optional<time_point_t>  last_switch_completed_at_;
  uint64_t                     completed_switches_ = 0;
};

/// Kinematic input sample for vehicular or airborne relay Doppler and TA drift pre-compensation.
struct doppler_motion_sample {
  /// Relative radial closing velocity in m/s (positive when moving toward peer, negative when receding).
  double radial_velocity_mps = 0.0;
  /// Carrier center frequency in Hz.
  double carrier_freq_hz = 0.0;
  /// Relative radial acceleration in m/s^2 for carrier frequency drift rate prediction.
  double radial_acceleration_mps2 = 0.0;
  /// Subcarrier spacing used to express Timing Advance drift in TS 38.213 TA command units.
  subcarrier_spacing scs = subcarrier_spacing::kHz30;
};

/// Computed Doppler frequency pre-compensation and Timing Advance drift output.
struct doppler_precomp_result {
  /// Observed carrier Doppler shift in Hz (+ (v_radial / c) * f_carrier).
  double observed_doppler_hz = 0.0;
  /// Carrier frequency pre-compensation offset in Hz (- (v_radial / c) * f_carrier).
  double precomp_freq_offset_hz = 0.0;
  /// Pre-compensation frequency drift rate in Hz/s (- (a_radial / c) * f_carrier).
  double precomp_freq_drift_hz_per_s = 0.0;
  /// Round-trip propagation delay (TA) drift rate in seconds per second (-2 * v_radial / c).
  double ta_drift_rate_s_per_s = 0.0;
  /// Round-trip propagation delay (TA) drift rate in microseconds per second.
  double ta_drift_rate_us_per_s = 0.0;
  /// Timing Advance drift rate in 3GPP TS 38.213 Section 4.2 TA units (16 * 64 * T_c / 2^mu) per second.
  double ta_command_units_per_s = 0.0;
  /// True when precomp_freq_offset_hz was clamped to max_abs_precomp_hz.
  bool clamped = false;
};

/// Configuration for Doppler and Timing Advance pre-compensation.
struct doppler_precomp_config {
  /// [Implementation-defined] Default maximum absolute frequency pre-compensation magnitude in Hz (0 disables clamp).
  static constexpr double DEFAULT_MAX_ABS_PRECOMP_HZ = 0.0;
  /// [Implementation-defined] Default EMA smoothing coefficient in (0, 1] (1.0 disables smoothing).
  static constexpr double DEFAULT_EMA_ALPHA = 1.0;

  double max_abs_precomp_hz = DEFAULT_MAX_ABS_PRECOMP_HZ;
  double ema_alpha          = DEFAULT_EMA_ALPHA;
};

/// Computes carrier Doppler pre-compensation and TA drift rates for high-speed vehicular or airborne relays.
class doppler_precompensator
{
public:
  explicit doppler_precompensator(doppler_precomp_config cfg_ = {});

  /// Computes instantaneous Doppler pre-compensation and TA drift without mutating filter state.
  doppler_precomp_result compute(const doppler_motion_sample& sample) const;

  /// Updates the internal EMA filter with a new motion sample and returns smoothed pre-compensation parameters.
  doppler_precomp_result update(const doppler_motion_sample& sample);

  /// Resets internal smoothing state.
  void reset();

private:
  doppler_precomp_config cfg_;
  bool                   initialized_             = false;
  double                 smoothed_velocity_mps_   = 0.0;
  double                 smoothed_accel_mps2_     = 0.0;
};

/// UE descriptor queued for mobile IAB group handover batching.
struct group_ho_ue_entry {
  /// Unique UE identifier within the mobile IAB node.
  uint32_t ue_id = 0;
  /// Allocation and Retention Priority level (1..15 as per TS 23.501, Section 5.7.2.2; 1 is highest priority).
  uint8_t arp_priority = 15U;
  /// True for emergency or Mission Priority Service sessions prioritized ahead of equal-ARP UEs.
  bool emergency_or_mps = false;
  /// Serving RSRP in dBm used to prioritize weaker cell-edge UEs within the same ARP tier.
  float rsrp_dbm = -100.0F;
};

/// Configuration for rate-paced mobile IAB group handover batching.
struct group_ho_config {
  /// [Implementation-defined] Default maximum UEs handed over per pacing window.
  static constexpr unsigned DEFAULT_MAX_HANDOVERS_PER_WINDOW = 8U;
  /// [Implementation-defined] Default pacing interval between consecutive handover batches.
  static constexpr std::chrono::milliseconds DEFAULT_PACING_WINDOW{100};

  unsigned                  max_handovers_per_window = DEFAULT_MAX_HANDOVERS_PER_WINDOW;
  std::chrono::milliseconds pacing_window            = DEFAULT_PACING_WINDOW;
};

/// Single rate-paced batch of UEs scheduled for bulk handover execution.
struct group_ho_batch {
  unsigned                       batch_index = 0;
  std::chrono::milliseconds      scheduled_offset{0};
  std::vector<group_ho_ue_entry> ues;
};

/// Complete ARP-prioritized, rate-paced group handover plan for a moving mIAB node.
struct group_ho_plan {
  iab_node_id_t               source_node_id = 0;
  iab_node_id_t               target_node_id = 0;
  size_t                      total_ues      = 0;
  std::chrono::milliseconds   estimated_total_duration{0};
  std::vector<group_ho_batch> batches;
};

/// Batches UEs attached to a moving mIAB vehicle into ARP-ordered, rate-paced bulk handover plans.
class group_handover_coordinator
{
public:
  using clock_t      = std::chrono::steady_clock;
  using time_point_t = clock_t::time_point;

  explicit group_handover_coordinator(group_ho_config cfg_ = {});

  /// Builds an ARP-prioritized, rate-paced bulk handover plan from the active UE set.
  group_ho_plan build_plan(iab_node_id_t                source_node_id,
                           iab_node_id_t                target_node_id,
                           span<const group_ho_ue_entry> ues) const;

  /// Starts paced dispatch of a generated group handover plan at the given start time.
  void start_execution(group_ho_plan plan, time_point_t now = clock_t::now());

  /// Pops the next handover batch if its scheduled pacing window has been reached.
  std::optional<group_ho_batch> pop_ready_batch(time_point_t now = clock_t::now());

  /// Cancels any active group handover plan execution.
  void abort();

  /// Returns true while batches remain to be dispatched.
  bool is_active() const noexcept { return active_plan_.has_value() and next_batch_idx_ < active_plan_->batches.size(); }

  /// Returns the number of undispatched batches remaining in the active plan.
  size_t remaining_batches() const noexcept
  {
    return is_active() ? (active_plan_->batches.size() - next_batch_idx_) : 0U;
  }

  /// Returns the cumulative number of UEs dispatched in the current or last executed plan.
  size_t dispatched_ues() const noexcept { return dispatched_ues_; }

private:
  group_ho_config              cfg_;
  std::optional<group_ho_plan> active_plan_;
  time_point_t                 execution_started_at_{};
  size_t                       next_batch_idx_ = 0;
  size_t                       dispatched_ues_ = 0;
};

} // namespace defense
} // namespace ocudu
