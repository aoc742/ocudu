// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/adt/expected.h"
#include "ocudu/adt/span.h"
#include "ocudu/ran/arfcn.h"
#include "ocudu/ran/du_types.h"
#include "ocudu/ran/resource_allocation/rb_bitmap.h"
#include "ocudu/ran/resource_block.h"
#include "ocudu/ran/slot_point.h"
#include "ocudu/scheduler/synchronized_freq_hop.h"
#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ocudu {

/// Classification of the uplink electromagnetic interference state.
enum class jammer_state : uint8_t {
  clean = 0,
  narrowband_jamming,
  wideband_jamming,
};

/// Returns the string representation of a jammer classification state.
inline constexpr std::string_view to_string(jammer_state state)
{
  switch (state) {
    case jammer_state::clean:
      return "clean";
    case jammer_state::narrowband_jamming:
      return "narrowband_jamming";
    case jammer_state::wideband_jamming:
      return "wideband_jamming";
  }
  return "clean";
}

/// Operating mode of the MAC anti-jam PRB notching controller.
enum class antijam_mode : uint8_t {
  disabled = 0,
  auto_detect,
  manual,
};

/// Returns the string representation of an anti-jam operating mode.
inline constexpr std::string_view to_string(antijam_mode mode)
{
  switch (mode) {
    case antijam_mode::disabled:
      return "disabled";
    case antijam_mode::auto_detect:
      return "auto";
    case antijam_mode::manual:
      return "manual";
  }
  return "disabled";
}

/// Configuration for the real-time per-PRB UL interference and jammer monitor.
struct ul_interference_monitor_config {
  /// [Implementation-defined] Default initial per-PRB noise floor in dBm.
  static constexpr float DEFAULT_INITIAL_NOISE_FLOOR_DBM = -110.0F;
  /// [Implementation-defined] Default EMA smoothing coefficient for clean PRB baseline tracking.
  static constexpr float DEFAULT_EMA_ALPHA = 0.05F;
  /// [Implementation-defined] Default interference elevation above baseline in dB to declare jamming.
  static constexpr float DEFAULT_JAM_THRESHOLD_DB = 12.0F;
  /// [Implementation-defined] Default interference elevation above baseline in dB to allow clearance.
  static constexpr float DEFAULT_CLEAR_THRESHOLD_DB = 6.0F;
  /// [Implementation-defined] Default consecutive jammed slots required to activate a PRB notch.
  static constexpr unsigned DEFAULT_DETECT_SLOTS = 5U;
  /// [Implementation-defined] Default consecutive clean slots required to release a PRB notch.
  static constexpr unsigned DEFAULT_CLEAR_SLOTS = 20U;
  /// [Implementation-defined] Default jammed PRB fraction above which jamming is classified as wideband.
  static constexpr float DEFAULT_WIDEBAND_THRESHOLD_RATIO = 0.40F;
  /// [Implementation-defined] Default consecutive PUSCH CRC failures per PRB that indicate jamming.
  static constexpr unsigned DEFAULT_CRC_FAIL_BURST_THRESHOLD = 4U;
  /// [Implementation-defined] Default synthetic interference elevation in dB on PUSCH CRC failure bursts.
  static constexpr float DEFAULT_CRC_FAIL_PENALTY_DB = 15.0F;
  /// [Implementation-defined] Default UL SINR threshold in dB below which CRC failures accelerate detection.
  static constexpr float DEFAULT_SINR_DROP_THRESHOLD_DB = -3.0F;

  /// Number of active PRBs monitored in the cell carrier or BWP (1..MAX_NOF_PRBS).
  unsigned nof_prbs = MAX_NOF_PRBS;
  /// Initial per-PRB noise floor estimate in dBm.
  float initial_noise_floor_dbm = DEFAULT_INITIAL_NOISE_FLOOR_DBM;
  /// Exponential moving average smoothing factor for non-jammed baseline tracking in (0, 1].
  float ema_alpha = DEFAULT_EMA_ALPHA;
  /// Power elevation above baseline in dB to count a PRB as jammed.
  float jam_threshold_db = DEFAULT_JAM_THRESHOLD_DB;
  /// Power elevation above baseline in dB below which a jammed PRB counts toward clearance.
  float clear_threshold_db = DEFAULT_CLEAR_THRESHOLD_DB;
  /// Consecutive jammed slot observations required to notch a PRB.
  unsigned detect_slots = DEFAULT_DETECT_SLOTS;
  /// Consecutive clean slot observations required to clear a notched PRB.
  unsigned clear_slots = DEFAULT_CLEAR_SLOTS;
  /// Fraction of active PRBs jammed above which wideband jamming is declared.
  float wideband_threshold_ratio = DEFAULT_WIDEBAND_THRESHOLD_RATIO;
  /// Consecutive PUSCH CRC failures on a PRB required to flag jamming from CRC feedback alone.
  unsigned crc_fail_burst_threshold = DEFAULT_CRC_FAIL_BURST_THRESHOLD;
  /// Synthetic interference delta in dB applied on PUSCH CRC failure bursts.
  float crc_fail_penalty_db = DEFAULT_CRC_FAIL_PENALTY_DB;
  /// UL SINR threshold in dB below which CRC failures count with accelerated detection.
  float sinr_drop_threshold_db = DEFAULT_SINR_DROP_THRESHOLD_DB;
};

/// Configuration for EW-adaptive link adaptation under active jamming.
struct antijam_link_adaptation_config {
  /// [Implementation-defined] Default MCS ceiling during narrowband jamming.
  static constexpr uint8_t DEFAULT_NARROWBAND_MCS_CAP = 12U;
  /// [Implementation-defined] Default MCS ceiling during wideband jamming.
  static constexpr uint8_t DEFAULT_WIDEBAND_MCS_CAP = 6U;
  /// [Implementation-defined] Default conservative target BLER under jamming.
  static constexpr float DEFAULT_BLER_TARGET_OVERRIDE = 0.02F;
  /// [Implementation-defined] Default outer-loop NACK step-down multiplier under jamming.
  static constexpr float DEFAULT_NACK_STEP_MULTIPLIER = 2.0F;

  /// Enables EW anti-jam link adaptation overrides when jamming is active.
  bool enabled = true;
  /// Maximum DL/UL MCS index permitted under narrowband jamming.
  uint8_t narrowband_mcs_cap = DEFAULT_NARROWBAND_MCS_CAP;
  /// Maximum DL/UL MCS index permitted under wideband jamming.
  uint8_t wideband_mcs_cap = DEFAULT_WIDEBAND_MCS_CAP;
  /// Conservative OLLA BLER target applied during jamming in (0, 0.5).
  float bler_target_override = DEFAULT_BLER_TARGET_OVERRIDE;
  /// Extra multiplier applied to OLLA step-down on NACK or CRC failure during jamming.
  float nack_step_multiplier = DEFAULT_NACK_STEP_MULTIPLIER;
  /// Enables PDSCH and PUSCH repetition boosting during jamming when Rel-16 repetition TDRA is configured.
  bool boost_repetitions = true;
};

/// Pre-cleared RF escape channel entry for frequency agility under persistent wideband jamming.
struct escape_channel_entry {
  /// Downlink NR-ARFCN of the escape channel.
  arfcn_t dl_arfcn{0};
  /// Uplink NR-ARFCN of the escape channel (equal to dl_arfcn for TDD).
  arfcn_t ul_arfcn{0};
  /// Carrier center frequency in Hz.
  double center_freq_hz = 0.0;
  /// Channel bandwidth in MHz.
  unsigned bandwidth_mhz = 20U;
  /// Selection priority (lower value indicates higher priority).
  uint8_t priority = 0U;

  bool operator==(const escape_channel_entry& other) const
  {
    return dl_arfcn == other.dl_arfcn and ul_arfcn == other.ul_arfcn and center_freq_hz == other.center_freq_hz and
           bandwidth_mhz == other.bandwidth_mhz and priority == other.priority;
  }
  bool operator!=(const escape_channel_entry& other) const { return not(*this == other); }
};

/// Configuration for automatic escape-channel frequency agility.
struct escape_channel_config {
  /// [Implementation-defined] Default consecutive wideband-jamming slots before triggering escape retune.
  static constexpr unsigned DEFAULT_ESCAPE_TRIGGER_SLOTS = 50U;
  /// [Implementation-defined] Default minimum wall-clock cooldown between escape retunes.
  static constexpr std::chrono::milliseconds DEFAULT_COOLDOWN{5000};
  /// [Implementation-defined] Default minimum slot cooldown between escape retunes.
  static constexpr unsigned DEFAULT_COOLDOWN_SLOTS = 100U;

  /// Enables automatic escape-channel hopping on persistent wideband jamming.
  bool enabled = true;
  /// Consecutive slots in wideband jamming required before automatic escape retune.
  unsigned escape_trigger_slots = DEFAULT_ESCAPE_TRIGGER_SLOTS;
  /// Minimum wall-clock cooldown between escape retunes to prevent oscillation.
  std::chrono::milliseconds cooldown = DEFAULT_COOLDOWN;
  /// Minimum slot interval between escape retunes to prevent oscillation.
  unsigned cooldown_slots = DEFAULT_COOLDOWN_SLOTS;
  /// Prioritized list of pre-cleared escape channels.
  std::vector<escape_channel_entry> channels;
};

/// Combined anti-jam configuration for a cell.
struct antijam_config {
  /// Initial operating mode of the anti-jam controller.
  antijam_mode mode = antijam_mode::auto_detect;
  /// Protects SSB and CORESET#0 CRBs from being masked out of the DL resource grid.
  bool protect_common_resources = true;
  /// Mirror auto-detected UL jammed PRBs into DL notching for TDD reciprocal channels.
  bool mirror_ul_notch_to_dl = false;
  /// Real-time UL interference monitor configuration.
  ul_interference_monitor_config monitor;
  /// EW link adaptation configuration.
  antijam_link_adaptation_config link_adaptation;
  /// Escape-channel frequency agility configuration.
  escape_channel_config escape;
};

/// Telemetry snapshot of the anti-jam subsystem for a cell.
struct antijam_status {
  /// Current jammer classification.
  jammer_state state = jammer_state::clean;
  /// Current operating mode.
  antijam_mode mode = antijam_mode::auto_detect;
  /// Active UL PRB notch mask applied to the cell resource grid.
  crb_bitmap active_ul_notch_mask;
  /// Active DL PRB notch mask applied to the cell resource grid.
  crb_bitmap active_dl_notch_mask;
  /// Protected DL common resource mask (SSB and CORESET#0 CRBs).
  crb_bitmap protected_common_mask;
  /// True when detected interference or a requested DL notch overlaps protected SSB or CORESET#0 CRBs.
  bool common_resource_jammed = false;
  /// Mean baseline noise floor across active PRBs in dBm.
  float mean_baseline_noise_dbm = ul_interference_monitor_config::DEFAULT_INITIAL_NOISE_FLOOR_DBM;
  /// Fraction of active PRBs currently classified as jammed in [0.0, 1.0].
  float jammed_prb_ratio = 0.0F;
  /// Cumulative count of jam onset events detected by the monitor.
  uint64_t total_jam_events = 0;
  /// Cumulative count of completed escape-channel retunes.
  uint64_t total_escape_retunes = 0;
  /// Consecutive slots spent in wideband jamming.
  unsigned wideband_persist_slots = 0;
  /// True when escape-channel retuning is currently suppressed by anti-flap cooldown.
  bool escape_in_cooldown = false;
  /// True when an escape channel has been selected and activated.
  bool has_active_escape_channel = false;
  /// Active escape channel when has_active_escape_channel is true.
  escape_channel_entry active_escape_channel{};
};

/// Operator command to update PRB notching mode and manual notch masks for a cell.
struct antijam_notch_command {
  du_cell_index_t cell_index = to_du_cell_index(0);
  antijam_mode    mode       = antijam_mode::manual;
  crb_bitmap      ul_notch_mask;
  crb_bitmap      dl_notch_mask;
};

/// Operator command to trigger an escape-channel retune for a cell.
struct antijam_escape_command {
  du_cell_index_t        cell_index = to_du_cell_index(0);
  std::optional<arfcn_t> target_dl_arfcn;
  bool                   force = false;
};

/// Operator command to update data-plane ICIC PRB avoidance masks (UE PDSCH/PUSCH only; control channels preserved).
struct icic_prb_mask_command {
  du_cell_index_t           cell_index = to_du_cell_index(0);
  std::optional<crb_bitmap> dl_masked_prbs;
  std::optional<crb_bitmap> ul_masked_prbs;
  bool                      clear = false;
};

/// Telemetry snapshot of the data-plane ICIC PRB partitioning state for a cell.
struct icic_prb_status {
  du_cell_index_t cell_index = to_du_cell_index(0);
  uint16_t        nof_dl_prbs = 0;
  uint16_t        nof_ul_prbs = 0;
  crb_bitmap      active_dl_icic_mask;
  crb_bitmap      active_ul_icic_mask;
  antijam_status  antijam{};
};

/// Runtime control interface for cell anti-jam notching, status queries, escape-channel retuning, and synchronized hopping.
class scheduler_antijam_handler : public scheduler_sync_hop_handler
{
public:
  virtual ~scheduler_antijam_handler() = default;

  /// Applies an operator PRB notch mode and mask command to the target cell.
  virtual void handle_antijam_notch_command(const antijam_notch_command& cmd) {}

  /// Returns the latest anti-jam status snapshot for the target cell.
  virtual antijam_status get_antijam_status(du_cell_index_t cell_index) const { return {}; }

  /// Triggers an escape-channel frequency retune on the target cell.
  virtual expected<escape_channel_entry, std::string> trigger_antijam_escape(const antijam_escape_command& cmd)
  {
    return make_unexpected<std::string>("Anti-jam escape control not supported");
  }

  /// Feeds a per-PRB UL power/RSSI observation vector in dBm to the target cell monitor.
  virtual void handle_ul_prb_interference_report(du_cell_index_t   cell_index,
                                                 slot_point        sl_rx,
                                                 span<const float> prb_power_dbm)
  {
  }

  /// Updates the anti-jam configuration for the target cell.
  virtual void configure_antijam(du_cell_index_t cell_index, const antijam_config& cfg) {}

  /// Applies a data-plane ICIC PRB avoidance mask (UE PDSCH/PUSCH only; preserves SSB, CORESET#0, PRACH, and PUCCH).
  virtual expected<icic_prb_status, std::string> handle_icic_mask_command(const icic_prb_mask_command& cmd)
  {
    return make_unexpected<std::string>("ICIC PRB mask control not supported");
  }

  /// Returns the latest data-plane ICIC PRB mask status snapshot for the target cell.
  virtual icic_prb_status get_icic_status(du_cell_index_t cell_index) const { return {}; }
};

} // namespace ocudu
