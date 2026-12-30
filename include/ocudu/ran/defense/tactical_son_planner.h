// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/adt/expected.h"
#include "ocudu/ran/arfcn.h"
#include "ocudu/ran/pci.h"
#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace ocudu {
namespace defense {

/// Neighbor cell RF observation ingested by the tactical SON planner.
struct neighbor_cell_observation {
  /// Observed Physical Cell Identity (0..1007 as per TS 38.331, Section 6.3.2).
  pci_t pci = 0;
  /// Observed downlink NR-ARFCN of the neighbor cell.
  arfcn_t dl_arfcn{0};
  /// Measured neighbor Reference Signal Received Power in dBm.
  float rsrp_dbm = -140.0F;
  /// Observed PRACH logical root sequence index of the neighbor cell.
  uint16_t prach_root_seq_idx = 0;
  /// True when the neighbor belongs to a friendly blue-force tactical bubble.
  bool is_friendly_blue = true;
  /// Monotonic observation timestamp.
  std::chrono::steady_clock::time_point observed_at{};
};

/// Collision flags identified while scoring a candidate RF configuration.
struct son_collision_flags {
  /// Candidate matches an observed neighbor PCI.
  bool exact_pci_collision = false;
  /// Candidate collides modulo 3 with a co-channel neighbor PCI (PSS/PDSCH DMRS per TS 38.211, Section 7.4.2.2).
  bool pci_mod3_collision = false;
  /// Candidate collides modulo 6 with a co-channel neighbor PCI (reference-signal shift conflict).
  bool pci_mod6_collision = false;
  /// Candidate collides modulo 30 with a co-channel neighbor PCI (UL base sequence group per TS 38.211, Section 6.3.2).
  bool pci_mod30_collision = false;
  /// Candidate PRACH logical root sequence overlaps a co-channel neighbor root allocation.
  bool prach_root_overlap = false;
  /// Candidate shares a channel with a friendly blue-force neighbor above the interference threshold.
  bool co_channel_friendly_interference = false;

  /// Returns true when any collision or interference condition is active.
  bool any() const noexcept
  {
    return exact_pci_collision or pci_mod3_collision or pci_mod6_collision or pci_mod30_collision or
           prach_root_overlap or co_channel_friendly_interference;
  }

  /// Returns true when a hard collision (exact PCI or PRACH root overlap) is active.
  bool has_hard_collision() const noexcept { return exact_pci_collision or prach_root_overlap; }
};

/// Configuration for the autonomous tactical SON RF self-planner.
struct tactical_son_config {
  /// [Implementation-defined] Default minimum replanning cooldown to prevent oscillation.
  static constexpr std::chrono::milliseconds DEFAULT_REPLAN_COOLDOWN{5000};
  /// [Implementation-defined] Default time-to-live for neighbor RF observations.
  static constexpr std::chrono::milliseconds DEFAULT_OBSERVATION_TTL{60000};
  /// [Implementation-defined] Default minimum TX power floor in dBm.
  static constexpr float DEFAULT_MIN_TX_POWER_DBM = 10.0F;
  /// [Implementation-defined] Default maximum TX power ceiling in dBm.
  static constexpr float DEFAULT_MAX_TX_POWER_DBM = 30.0F;
  /// [Implementation-defined] Default co-channel frequency overlap guard in Hz.
  static constexpr double DEFAULT_CO_CHANNEL_GUARD_HZ = 20.0e6;
  /// [Implementation-defined] Default PRACH logical root sequence space for short preambles (L=139, TS 38.211).
  static constexpr uint16_t DEFAULT_PRACH_ROOT_SPACE = 138U;
  /// [Implementation-defined] Default minimum separation in logical root sequences between co-channel cells.
  static constexpr uint16_t DEFAULT_PRACH_ROOT_SEPARATION = 10U;
  /// [Implementation-defined] Default friendly co-channel RSRP threshold in dBm triggering interference mitigation.
  static constexpr float DEFAULT_FRIENDLY_INTERFERENCE_RSRP_DBM = -95.0F;
  /// [Implementation-defined] Default score improvement margin required to switch a collision-free active plan.
  static constexpr double DEFAULT_REPLAN_HYSTERESIS_MARGIN = 15.0;

  /// [Implementation-defined] Penalty weight for an exact PCI collision.
  static constexpr double DEFAULT_EXACT_PCI_PENALTY = 1000.0;
  /// [Implementation-defined] Penalty weight for a PRACH root sequence overlap.
  static constexpr double DEFAULT_PRACH_OVERLAP_PENALTY = 400.0;
  /// [Implementation-defined] Penalty weight for co-channel friendly blue-force interference.
  static constexpr double DEFAULT_CO_CHANNEL_FRIENDLY_PENALTY = 250.0;
  /// [Implementation-defined] Penalty weight for a co-channel PCI mod-3 collision.
  static constexpr double DEFAULT_PCI_MOD3_PENALTY = 120.0;
  /// [Implementation-defined] Penalty weight for a co-channel PCI mod-6 collision.
  static constexpr double DEFAULT_PCI_MOD6_PENALTY = 60.0;
  /// [Implementation-defined] Penalty weight for a co-channel PCI mod-30 collision.
  static constexpr double DEFAULT_PCI_MOD30_PENALTY = 25.0;

  /// Mission pool of authorized downlink NR-ARFCN channels.
  std::vector<arfcn_t> candidate_dl_arfcns;
  /// Mission pool of authorized Physical Cell Identities (0..1007).
  std::vector<pci_t> candidate_pcis;
  /// Mission pool of authorized PRACH logical root sequence indices.
  std::vector<uint16_t> candidate_prach_roots;
  /// Minimum permitted cell transmit power in dBm.
  float min_tx_power_dbm = DEFAULT_MIN_TX_POWER_DBM;
  /// Maximum permitted cell transmit power in dBm.
  float max_tx_power_dbm = DEFAULT_MAX_TX_POWER_DBM;
  /// Minimum interval between autonomous replans to suppress flapping.
  std::chrono::milliseconds replan_cooldown = DEFAULT_REPLAN_COOLDOWN;
  /// Expiry duration after which unseen neighbor observations are pruned.
  std::chrono::milliseconds observation_ttl = DEFAULT_OBSERVATION_TTL;
  /// Carrier frequency separation in Hz within which two ARFCNs are treated as co-channel.
  double co_channel_guard_hz = DEFAULT_CO_CHANNEL_GUARD_HZ;
  /// Total size of the PRACH logical root sequence space (138 for short L=139, 838 for long L=839).
  uint16_t prach_root_space = DEFAULT_PRACH_ROOT_SPACE;
  /// Minimum circular separation in PRACH logical root sequence indices between co-channel cells.
  uint16_t prach_root_separation = DEFAULT_PRACH_ROOT_SEPARATION;
  /// Co-channel friendly neighbor RSRP threshold in dBm above which interference penalty and power backoff apply.
  float friendly_interference_rsrp_dbm = DEFAULT_FRIENDLY_INTERFERENCE_RSRP_DBM;
  /// Minimum collision score reduction required to replan when the active plan has no hard collision.
  double replan_hysteresis_margin = DEFAULT_REPLAN_HYSTERESIS_MARGIN;
  /// Penalty added for exact PCI collision.
  double exact_pci_penalty = DEFAULT_EXACT_PCI_PENALTY;
  /// Penalty added for co-channel PRACH root sequence overlap.
  double prach_overlap_penalty = DEFAULT_PRACH_OVERLAP_PENALTY;
  /// Penalty added for co-channel friendly blue-force interference.
  double co_channel_friendly_penalty = DEFAULT_CO_CHANNEL_FRIENDLY_PENALTY;
  /// Penalty added for co-channel PCI mod-3 collision.
  double pci_mod3_penalty = DEFAULT_PCI_MOD3_PENALTY;
  /// Penalty added for co-channel PCI mod-6 collision.
  double pci_mod6_penalty = DEFAULT_PCI_MOD6_PENALTY;
  /// Penalty added for co-channel PCI mod-30 collision.
  double pci_mod30_penalty = DEFAULT_PCI_MOD30_PENALTY;
};

/// Scored RF parameter plan produced by the tactical SON planner.
struct son_rf_plan {
  /// Selected downlink NR-ARFCN.
  arfcn_t dl_arfcn{0};
  /// Selected Physical Cell Identity.
  pci_t pci = 0;
  /// Selected PRACH logical root sequence index.
  uint16_t prach_root_seq_idx = 0;
  /// Recommended cell transmit power in dBm clamped to configured limits.
  float recommended_tx_power_dbm = 0.0F;
  /// Aggregate collision and interference penalty score (0.0 indicates conflict-free).
  double collision_score = 0.0;
  /// Detailed collision flags for the selected plan.
  son_collision_flags collisions{};
  /// Human-readable summary of why this plan was selected or retained.
  std::string reason;
};

/// Autonomous tactical SON RF self-planner for PCI, PRACH root, channel, and power deconfliction.
class tactical_son_planner
{
public:
  using clock_t      = std::chrono::steady_clock;
  using time_point_t = clock_t::time_point;

  explicit tactical_son_planner(tactical_son_config cfg_);

  /// Updates the mission RF pool configuration and resets active cooldown state.
  void reconfigure(tactical_son_config cfg_);

  /// Seeds the currently active RF plan without counting as a replan event.
  void set_active_plan(const son_rf_plan& plan, std::optional<time_point_t> applied_at = std::nullopt);

  /// Records or updates a neighbor cell observation.
  void observe_neighbor(const neighbor_cell_observation& obs);

  /// Removes neighbor observations older than the configured observation TTL.
  size_t prune_expired(time_point_t now = clock_t::now());

  /// Clears all recorded neighbor observations.
  void clear_observations();

  /// Evaluates a single candidate RF tuple against all active neighbor observations.
  son_rf_plan evaluate_candidate(arfcn_t      dl_arfcn,
                                 pci_t        pci,
                                 uint16_t     prach_root_seq_idx,
                                 time_point_t now = clock_t::now()) const;

  /// Computes a conflict-minimized RF plan respecting hysteresis and anti-flap cooldown.
  expected<son_rf_plan, std::string> compute_plan(time_point_t now = clock_t::now(), bool force_replan = false);

  /// Returns true when replanning is currently suppressed by the configured cooldown.
  bool is_in_cooldown(time_point_t now = clock_t::now()) const;

  /// Returns the currently active RF plan, if one has been selected or seeded.
  const std::optional<son_rf_plan>& active_plan() const noexcept { return active_plan_; }

  /// Returns the cumulative count of autonomous or forced plan transitions.
  uint64_t replan_count() const noexcept { return replan_count_; }

  /// Returns the current list of recorded neighbor observations.
  const std::vector<neighbor_cell_observation>& observations() const noexcept { return observations_; }

  /// Returns the active planner configuration.
  const tactical_son_config& config() const noexcept { return cfg_; }

private:
  bool   are_co_channel(arfcn_t lhs, arfcn_t rhs) const;
  bool   prach_roots_overlap(uint16_t lhs, uint16_t rhs) const;
  double rsrp_weight_factor(float rsrp_dbm) const;

  tactical_son_config                    cfg_;
  std::vector<neighbor_cell_observation> observations_;
  std::optional<son_rf_plan>             active_plan_;
  std::optional<time_point_t>            last_replan_at_;
  uint64_t                               replan_count_ = 0;
};

} // namespace defense
} // namespace ocudu
