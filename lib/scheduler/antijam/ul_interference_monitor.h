// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/ocudulog/ocudulog.h"
#include "ocudu/ran/resource_allocation/rb_interval.h"
#include "ocudu/scheduler/defense_antijam.h"
#include <array>
#include <atomic>
#include <optional>

namespace ocudu {

/// Lock-free telemetry snapshot produced by \c ul_interference_monitor.
struct ul_interference_snapshot {
  jammer_state state                   = jammer_state::clean;
  crb_bitmap   jammed_mask;
  float        mean_baseline_noise_dbm = ul_interference_monitor_config::DEFAULT_INITIAL_NOISE_FLOOR_DBM;
  float        jammed_prb_ratio        = 0.0F;
  uint64_t     total_jam_events        = 0;
};

/// Real-time per-PRB uplink interference and narrowband/wideband jammer detector.
class ul_interference_monitor
{
public:
  explicit ul_interference_monitor(const ul_interference_monitor_config& cfg_,
                                   du_cell_index_t                       cell_index_ = to_du_cell_index(0));

  /// Reconfigures detector thresholds and resets per-PRB tracking state.
  void reconfigure(const ul_interference_monitor_config& cfg_);

  /// Resets all detected jam flags, streaks, and baseline estimates to initial values.
  void reset();

  /// Ingests per-PRB UL power or RSSI observations in dBm for a received slot.
  void observe_prb_power(slot_point sl_rx, span<const float> prb_power_dbm);

  /// Ingests a PUSCH CRC outcome covering a CRB interval with optional SINR and RSRP estimates.
  void observe_pusch_crc(slot_point           sl_rx,
                         crb_interval         grant_crbs,
                         bool                 tb_crc_success,
                         std::optional<float> ul_sinr_db   = std::nullopt,
                         std::optional<float> ul_rsrp_dbfs = std::nullopt);

  /// Advances slot-based holdover timers so CRC-only notched PRBs automatically release for re-probing when
  /// live per-PRB RF power reports are absent.
  void on_slot(slot_point sl_tx);

  /// Returns the current jammer classification.
  jammer_state state() const { return current_state; }

  /// Returns the current bitmap of detected jammed PRBs.
  const crb_bitmap& jammed_prb_mask() const { return jammed_mask; }

  /// Returns the current jammed PRB fraction in [0.0, 1.0].
  float jammed_prb_ratio() const { return current_jammed_ratio; }

  /// Returns the mean EMA baseline noise floor across active PRBs in dBm.
  float mean_baseline_noise_dbm() const { return current_mean_baseline_dbm; }

  /// Returns the EMA baseline noise floor estimate for a specific PRB in dBm.
  float prb_baseline_noise_dbm(unsigned prb) const;

  /// Returns the cumulative number of detected PRB jam onset events.
  uint64_t total_jam_events() const { return jam_event_count; }

  /// Returns a lock-free consistent snapshot safe to call from non-RT telemetry threads.
  ul_interference_snapshot get_snapshot() const;

  /// Returns the active monitor configuration.
  const ul_interference_monitor_config& config() const { return cfg; }

private:
  void update_classification_and_snapshot(slot_point sl_rx);
  void publish_snapshot();

  du_cell_index_t                cell_index;
  ul_interference_monitor_config cfg;
  ocudulog::basic_logger&        logger;

  /// Per-PRB EMA noise floor baseline in dBm.
  std::array<float, MAX_NOF_PRBS> baseline_noise_dbm{};
  /// Latest per-PRB observed power in dBm.
  std::array<float, MAX_NOF_PRBS> last_power_dbm{};
  /// Consecutive slots exceeding jam threshold per PRB.
  std::array<uint16_t, MAX_NOF_PRBS> jam_streak{};
  /// Consecutive slots below clearance threshold per PRB.
  std::array<uint16_t, MAX_NOF_PRBS> clear_streak{};
  /// Consecutive PUSCH CRC failure count per PRB.
  std::array<uint16_t, MAX_NOF_PRBS> crc_fail_streak{};
  /// Remaining holdover slots before a CRC-only notched PRB auto-releases for re-probing.
  std::array<uint32_t, MAX_NOF_PRBS> crc_notch_ttl_slots{};

  /// Active jammed PRB bitmap.
  crb_bitmap jammed_mask;
  /// Subset of jammed PRBs confirmed by live per-PRB RF power reports (governed by power hysteresis).
  crb_bitmap power_jammed_mask;
  /// Current jammer classification.
  jammer_state current_state = jammer_state::clean;
  /// Fraction of active PRBs currently jammed.
  float current_jammed_ratio = 0.0F;
  /// Mean baseline noise floor across active PRBs in dBm.
  float current_mean_baseline_dbm = ul_interference_monitor_config::DEFAULT_INITIAL_NOISE_FLOOR_DBM;
  /// Total jam onset events observed.
  uint64_t jam_event_count = 0;

  /// Seqlock sequence counter for wait-free RT publication and lock-free reads.
  mutable std::atomic<uint64_t> snapshot_seq{0};
  /// Published snapshot protected by snapshot_seq.
  ul_interference_snapshot published_snapshot;
};

} // namespace ocudu
