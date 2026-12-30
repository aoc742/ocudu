// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/adt/expected.h"
#include "ocudu/du/du_high/defense_emcon_config.h"
#include "ocudu/ran/resource_block.h"
#include "ocudu/ran/subcarrier_spacing.h"
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ocudu::defense {

/// 5G NR PC5 sidelink resource allocation mode as per TS 38.300, Section 5.7.2.
enum class sl_resource_allocation_mode : uint8_t {
  /// gNB-scheduled sidelink resource allocation (Mode 1).
  mode_1_scheduled = 0,
  /// UE autonomous resource selection from a pre-configured pool for off-network/EMCON operation (Mode 2).
  mode_2_autonomous = 1,
};

/// Returns the canonical string name of a sidelink resource allocation mode.
inline constexpr std::string_view to_string(sl_resource_allocation_mode mode) noexcept
{
  switch (mode) {
    case sl_resource_allocation_mode::mode_1_scheduled:
      return "mode_1_scheduled";
    case sl_resource_allocation_mode::mode_2_autonomous:
      return "mode_2_autonomous";
  }
  return "mode_1_scheduled";
}

/// 5G NR PC5 sidelink synchronization reference priority as per TS 38.331, Section 6.3.5 (sl-SyncPriority).
enum class sl_sync_ref_priority : uint8_t {
  /// Prioritize gNB/eNB timing reference.
  gnb_enb = 0,
  /// Prioritize GNSS timing reference.
  gnss = 1,
  /// Prioritize autonomous SyncRef UE timing reference during EMCON or GNSS-denied isolation.
  sync_ref_ue = 2,
};

/// Returns the canonical string name of a sidelink synchronization reference priority.
inline constexpr std::string_view to_string(sl_sync_ref_priority prio) noexcept
{
  switch (prio) {
    case sl_sync_ref_priority::gnb_enb:
      return "gnb_enb";
    case sl_sync_ref_priority::gnss:
      return "gnss";
    case sl_sync_ref_priority::sync_ref_ue:
      return "sync_ref_ue";
  }
  return "gnb_enb";
}

/// Parses a canonical string into a sidelink synchronization reference priority.
inline constexpr std::optional<sl_sync_ref_priority> parse_sl_sync_ref_priority(std::string_view value) noexcept
{
  if (value == "gnb_enb") {
    return sl_sync_ref_priority::gnb_enb;
  }
  if (value == "gnss") {
    return sl_sync_ref_priority::gnss;
  }
  if (value == "sync_ref_ue") {
    return sl_sync_ref_priority::sync_ref_ue;
  }
  return std::nullopt;
}

/// Validation constants for 3GPP TS 38.331 PC5 Sidelink resource pools and U2N relay selection.
struct sidelink_relay_limits {
  /// Minimum SL-ResourcePoolID-r16 as per TS 38.331, Section 6.3.5.
  static constexpr uint8_t min_pool_id = 1U;
  /// Maximum SL-ResourcePoolID-r16 as per TS 38.331, Section 6.3.5.
  static constexpr uint8_t max_pool_id = 16U;
  /// Maximum number of sidelink subchannels (maxNrofSubchannels-r16) as per TS 38.331, Section 6.3.5.
  static constexpr uint8_t max_num_subchannels = 27U;
  /// Minimum sidelink maximum TX power in dBm (P-Max) as per TS 38.331, Section 6.3.2.
  static constexpr int8_t min_tx_power_dbm = -30;
  /// Maximum sidelink maximum TX power in dBm (P-Max) as per TS 38.331, Section 6.3.2.
  static constexpr int8_t max_tx_power_dbm = 33;
  /// [Implementation-defined] Default minimum battery percentage for eligible U2N relay UEs.
  static constexpr uint8_t default_min_relay_battery_pct = 15U;
  /// [Implementation-defined] Default minimum relay RSRP in dBm for eligible U2N relay UEs.
  static constexpr float default_min_relay_rsrp_dbm = -120.0F;
  /// [Implementation-defined] Default maximum remote UEs served per U2N relay UE.
  static constexpr uint16_t default_max_remote_ues_per_relay = 16U;
  /// [Implementation-defined] Default number of top authorized U2N relays advertised during off-network handoff.
  static constexpr size_t default_handoff_relay_count = 3U;
};

/// Returns true if subchannel_size_prbs is a valid TS 38.331 Section 6.3.5 sl-SubchannelSize-r16 value.
inline constexpr bool is_valid_sl_subchannel_size(uint16_t subchannel_size_prbs) noexcept
{
  switch (subchannel_size_prbs) {
    case 10:
    case 12:
    case 15:
    case 20:
    case 25:
    case 50:
    case 75:
    case 100:
      return true;
    default:
      return false;
  }
}

/// Pre-configured 3GPP TS 38.331 Mode-1 / Mode-2 PC5 Sidelink resource pool parameters.
struct sl_resource_pool_config {
  /// Sidelink resource pool identifier (1..16 as per TS 38.331, Section 6.3.5).
  uint8_t pool_id = 1U;
  /// Number of contiguous PRBs per subchannel (10, 12, 15, 20, 25, 50, 75, or 100 as per TS 38.331).
  uint16_t subchannel_size_prbs = 10U;
  /// Number of subchannels in the pool (1..27 as per TS 38.331).
  uint8_t num_subchannels = 5U;
  /// Sidelink subcarrier spacing (15, 30, 60, or 120 kHz as per TS 38.211, Section 8.2).
  subcarrier_spacing scs = subcarrier_spacing::kHz30;
  /// Maximum sidelink TX power in dBm ([-30, 33] as per TS 38.331).
  int8_t max_tx_power_dbm = 23;
  /// Synchronization reference priority order for this pool.
  sl_sync_ref_priority sync_ref_priority = sl_sync_ref_priority::gnb_enb;
  /// Permits automatic Mode-2 autonomous fallback on EMCON silence or backhaul isolation when true.
  bool mode_2_fallback_enabled = true;

  bool operator==(const sl_resource_pool_config& other) const
  {
    return pool_id == other.pool_id && subchannel_size_prbs == other.subchannel_size_prbs &&
           num_subchannels == other.num_subchannels && scs == other.scs &&
           max_tx_power_dbm == other.max_tx_power_dbm && sync_ref_priority == other.sync_ref_priority &&
           mode_2_fallback_enabled == other.mode_2_fallback_enabled;
  }
  bool operator!=(const sl_resource_pool_config& other) const { return !(*this == other); }
};

/// Candidate UE-to-Network (U2N) relay UE telemetry and authorization record (TS 38.300, Section 16.12).
struct u2n_relay_candidate {
  /// Unique UE identifier (SUPI, IMSI, or tactical callsign).
  std::string ue_id;
  /// Measured sidelink/access RSRP in dBm.
  float relay_rsrp_dbm = -140.0F;
  /// Remaining battery percentage in [0, 100].
  uint8_t battery_pct = 0U;
  /// Number of remote UEs currently attached to this relay.
  uint16_t connected_remote_ues = 0U;
  /// Indicates whether the UE is cryptographically and administratively authorized to act as a U2N relay.
  bool authorized = false;

  bool operator==(const u2n_relay_candidate& other) const
  {
    return ue_id == other.ue_id && relay_rsrp_dbm == other.relay_rsrp_dbm && battery_pct == other.battery_pct &&
           connected_remote_ues == other.connected_remote_ues && authorized == other.authorized;
  }
  bool operator!=(const u2n_relay_candidate& other) const { return !(*this == other); }
};

/// Policy thresholds governing U2N relay candidate eligibility and handoff selection.
struct u2n_relay_selection_policy {
  /// Minimum battery percentage required for a candidate to be selected.
  uint8_t min_battery_pct = sidelink_relay_limits::default_min_relay_battery_pct;
  /// Minimum RSRP in dBm required for a candidate to be selected.
  float min_rsrp_dbm = sidelink_relay_limits::default_min_relay_rsrp_dbm;
  /// Maximum connected remote UEs allowed per relay before excluding it as saturated.
  uint16_t max_remote_ues_per_relay = sidelink_relay_limits::default_max_remote_ues_per_relay;
  /// Maximum number of top relays included in an EMCON/backhaul-loss handoff broadcast.
  size_t max_selected_relays = sidelink_relay_limits::default_handoff_relay_count;
};

/// Structured broadcast payload generated during EMCON or backhaul-loss off-network PC5 handoff.
struct sidelink_handoff_payload {
  /// True when autonomous Mode-2 PC5 fallback is active.
  bool mode_2_active = false;
  /// Machine-readable cause of the handoff or recovery transition.
  std::string trigger_reason;
  /// Activated PC5 resource pool, if a fallback-capable pool is configured.
  std::optional<sl_resource_pool_config> active_pool;
  /// Ranked list of top authorized U2N relay UEs for dismounted PTT/ATAK mesh continuity.
  std::vector<u2n_relay_candidate> selected_relays;
  /// Effective synchronization reference priority advertised to UEs.
  sl_sync_ref_priority effective_sync_priority = sl_sync_ref_priority::gnb_enb;
  /// Structured JSON broadcast payload ready for pre-EMCON RRC/SIB12 or tactical C2 distribution.
  std::string broadcast_json;
};

/// Immutable telemetry snapshot of the PC5 sidelink resource pool and U2N relay handoff controller.
struct sidelink_status_snapshot {
  /// Active sidelink resource allocation mode.
  sl_resource_allocation_mode active_mode = sl_resource_allocation_mode::mode_1_scheduled;
  /// True while autonomous Mode-2 fallback is engaged.
  bool mode_2_fallback_active = false;
  /// True when DU EMCON silence (rx_only_silent) is currently active.
  bool emcon_silent = false;
  /// True when backhaul isolation is currently active.
  bool backhaul_isolated = false;
  /// Identifier of the currently active sidelink pool, if any.
  std::optional<uint8_t> active_pool_id;
  /// All validated PC5 sidelink resource pools ordered by pool_id.
  std::vector<sl_resource_pool_config> configured_pools;
  /// All registered U2N relay candidates ordered by ue_id.
  std::vector<u2n_relay_candidate> relay_candidates;
  /// Ranked authorized U2N relays currently selected for off-network continuity.
  std::vector<u2n_relay_candidate> selected_relays;
  /// Total number of EMCON or backhaul-loss Mode-2 fallback activations.
  uint64_t handoff_count = 0U;
  /// Machine-readable cause of the most recent handoff or recovery transition.
  std::string last_handoff_reason;
  /// Most recently generated JSON broadcast payload.
  std::string last_broadcast_json;
};

/// Thread-safe controller managing 5G NR PC5 sidelink resource pools, U2N relay selection, and EMCON Mode-2 handoff.
class sidelink_relay_controller
{
public:
  using handoff_cb_t = std::function<void(const sidelink_handoff_payload&)>;

  /// Returns the process-wide sidelink relay controller singleton.
  static sidelink_relay_controller& instance();

  explicit sidelink_relay_controller(const u2n_relay_selection_policy& policy_ = {});

  /// Validates a 3GPP TS 38.331 PC5 sidelink resource pool configuration.
  static expected<void, std::string> validate_pool_config(const sl_resource_pool_config& cfg);

  /// Validates and inserts or updates a PC5 sidelink resource pool keyed by pool_id.
  expected<void, std::string> configure_pool(const sl_resource_pool_config& cfg);

  /// Removes a configured PC5 sidelink resource pool by pool_id, returning true if it existed.
  bool remove_pool(uint8_t pool_id);

  /// Updates the U2N relay eligibility and selection policy thresholds.
  void set_selection_policy(const u2n_relay_selection_policy& policy_);

  /// Registers or updates a candidate U2N relay UE telemetry record.
  expected<void, std::string> update_relay_candidate(const u2n_relay_candidate& candidate);

  /// Removes a candidate U2N relay UE by ue_id, returning true if it existed.
  bool remove_relay_candidate(std::string_view ue_id);

  /// Selects the single highest-scoring authorized and eligible U2N relay UE, if any.
  [[nodiscard]] std::optional<u2n_relay_candidate> select_best_relay() const;

  /// Selects up to max_count highest-scoring authorized and eligible U2N relay UEs.
  [[nodiscard]] std::vector<u2n_relay_candidate> select_top_relays(size_t max_count) const;

  /// Handles DU EMCON posture changes, activating Mode-2 PC5 fallback and U2N relay handoff on rx_only_silent.
  sidelink_handoff_payload on_emcon_mode_changed(emcon_mode mode);

  /// Handles backhaul isolation changes, activating Mode-2 PC5 fallback when isolated.
  sidelink_handoff_payload on_backhaul_state_changed(bool isolated);

  /// Registers an optional callback invoked outside the lock whenever a handoff or recovery payload is produced.
  void set_handoff_callback(handoff_cb_t cb);

  /// Returns an immutable telemetry snapshot of configured pools, relays, and handoff state.
  [[nodiscard]] sidelink_status_snapshot get_status() const;

  /// Clears pools, candidates, and handoff state while retaining the selection policy.
  void reset();

private:
  double                           score_candidate_locked(const u2n_relay_candidate& c) const noexcept;
  std::vector<u2n_relay_candidate> select_top_relays_locked(size_t max_count) const;
  std::optional<sl_resource_pool_config> select_fallback_pool_locked() const;
  std::optional<sl_resource_pool_config> select_mode1_pool_locked() const;
  sidelink_handoff_payload         recompute_handoff_locked(std::string trigger_reason);
  static std::string               build_broadcast_json(const sidelink_handoff_payload& payload);

  mutable std::mutex                      mtx;
  u2n_relay_selection_policy              policy;
  std::map<uint8_t, sl_resource_pool_config> pools;
  std::map<std::string, u2n_relay_candidate> candidates;

  sl_resource_allocation_mode active_mode            = sl_resource_allocation_mode::mode_1_scheduled;
  bool                        mode_2_fallback_active = false;
  bool                        emcon_silent           = false;
  bool                        backhaul_isolated      = false;
  std::optional<uint8_t>      active_pool_id;
  std::vector<u2n_relay_candidate> selected_relays;
  uint64_t                    handoff_count = 0U;
  std::string                 last_handoff_reason;
  std::string                 last_broadcast_json;
  handoff_cb_t                handoff_cb;
};

} // namespace ocudu::defense
