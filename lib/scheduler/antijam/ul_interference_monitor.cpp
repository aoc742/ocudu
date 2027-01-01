// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "ul_interference_monitor.h"
#include <algorithm>
#include <cmath>
#include <type_traits>

using namespace ocudu;

static_assert(std::is_trivially_copyable_v<ul_interference_snapshot>,
              "ul_interference_snapshot must be trivially copyable for seqlock publication");

static ul_interference_monitor_config sanitize_config(const ul_interference_monitor_config& in)
{
  ul_interference_monitor_config out = in;
  out.nof_prbs                       = std::clamp(out.nof_prbs, 1U, static_cast<unsigned>(MAX_NOF_PRBS));
  out.ema_alpha                      = std::clamp(out.ema_alpha, 1e-4F, 1.0F);
  out.jam_threshold_db               = std::max(out.jam_threshold_db, 0.5F);
  out.clear_threshold_db             = std::min(out.clear_threshold_db, out.jam_threshold_db);
  out.detect_slots                   = std::max(out.detect_slots, 1U);
  out.clear_slots                    = std::max(out.clear_slots, 1U);
  out.wideband_threshold_ratio       = std::clamp(out.wideband_threshold_ratio, 0.01F, 1.0F);
  out.crc_fail_burst_threshold       = std::max(out.crc_fail_burst_threshold, 1U);
  out.crc_fail_penalty_db            = std::max(out.crc_fail_penalty_db, out.jam_threshold_db);
  return out;
}

ul_interference_monitor::ul_interference_monitor(const ul_interference_monitor_config& cfg_,
                                                 du_cell_index_t                       cell_index_) :
  cell_index(cell_index_),
  cfg(sanitize_config(cfg_)),
  logger(ocudulog::fetch_basic_logger("SCHED")),
  jammed_mask(cfg.nof_prbs),
  power_jammed_mask(cfg.nof_prbs)
{
  reset();
}

void ul_interference_monitor::reconfigure(const ul_interference_monitor_config& cfg_)
{
  cfg = sanitize_config(cfg_);
  jammed_mask.resize(cfg.nof_prbs);
  power_jammed_mask.resize(cfg.nof_prbs);
  reset();
}

void ul_interference_monitor::reset()
{
  baseline_noise_dbm.fill(cfg.initial_noise_floor_dbm);
  last_power_dbm.fill(cfg.initial_noise_floor_dbm);
  jam_streak.fill(0U);
  clear_streak.fill(0U);
  crc_fail_streak.fill(0U);
  crc_notch_ttl_slots.fill(0U);
  jammed_mask.reset();
  power_jammed_mask.reset();
  current_state             = jammer_state::clean;
  current_jammed_ratio      = 0.0F;
  current_mean_baseline_dbm = cfg.initial_noise_floor_dbm;
  jam_event_count           = 0;
  publish_snapshot();
}

void ul_interference_monitor::observe_prb_power(slot_point sl_rx, span<const float> prb_power_dbm)
{
  const unsigned count = std::min<unsigned>(cfg.nof_prbs, static_cast<unsigned>(prb_power_dbm.size()));
  if (count == 0U) {
    return;
  }

  for (unsigned prb = 0; prb != count; ++prb) {
    const float power_dbm = prb_power_dbm[prb];
    if (not std::isfinite(power_dbm)) {
      continue;
    }

    last_power_dbm[prb] = power_dbm;
    const float delta   = power_dbm - baseline_noise_dbm[prb];

    if (not jammed_mask.test(prb)) {
      if (delta >= cfg.jam_threshold_db) {
        // Freeze baseline EMA while a PRB exceeds the jam threshold so sustained jamming cannot drift the floor.
        clear_streak[prb] = 0U;
        if (jam_streak[prb] < cfg.detect_slots) {
          ++jam_streak[prb];
        }
        if (jam_streak[prb] >= cfg.detect_slots) {
          jammed_mask.set(prb);
          power_jammed_mask.set(prb);
          crc_notch_ttl_slots[prb] = 0U;
          ++jam_event_count;
        }
      } else {
        jam_streak[prb] = 0U;
        baseline_noise_dbm[prb] += cfg.ema_alpha * (power_dbm - baseline_noise_dbm[prb]);
      }
    } else {
      if (delta <= cfg.clear_threshold_db) {
        if (clear_streak[prb] < cfg.clear_slots) {
          ++clear_streak[prb];
        }
        if (clear_streak[prb] >= cfg.clear_slots) {
          jammed_mask.reset(prb);
          power_jammed_mask.reset(prb);
          crc_notch_ttl_slots[prb] = 0U;
          jam_streak[prb]          = 0U;
          clear_streak[prb]        = 0U;
          crc_fail_streak[prb]     = 0U;
          baseline_noise_dbm[prb] += cfg.ema_alpha * (power_dbm - baseline_noise_dbm[prb]);
        }
      } else {
        clear_streak[prb] = 0U;
        // Live RF power confirms interference remains above the clearance threshold, so defer to power hysteresis.
        power_jammed_mask.set(prb);
        crc_notch_ttl_slots[prb] = 0U;
      }
    }
  }

  update_classification_and_snapshot(sl_rx);
}

void ul_interference_monitor::observe_pusch_crc(slot_point           sl_rx,
                                                crb_interval         grant_crbs,
                                                bool                 tb_crc_success,
                                                std::optional<float> ul_sinr_db,
                                                std::optional<float> ul_rsrp_dbfs)
{
  (void)ul_rsrp_dbfs;
  const unsigned prb_start = std::min<unsigned>(grant_crbs.start(), cfg.nof_prbs);
  const unsigned prb_stop  = std::min<unsigned>(grant_crbs.stop(), cfg.nof_prbs);
  if (prb_start >= prb_stop) {
    return;
  }

  const bool low_sinr = ul_sinr_db.has_value() and std::isfinite(*ul_sinr_db) and
                        (*ul_sinr_db <= cfg.sinr_drop_threshold_db);
  const unsigned burst_threshold =
      low_sinr ? std::max(1U, cfg.crc_fail_burst_threshold / 2U) : cfg.crc_fail_burst_threshold;

  for (unsigned prb = prb_start; prb != prb_stop; ++prb) {
    if (tb_crc_success) {
      crc_fail_streak[prb] = 0U;
      if (jammed_mask.test(prb) and not low_sinr) {
        if (clear_streak[prb] < cfg.clear_slots) {
          ++clear_streak[prb];
        }
        if (clear_streak[prb] >= cfg.clear_slots) {
          jammed_mask.reset(prb);
          power_jammed_mask.reset(prb);
          crc_notch_ttl_slots[prb] = 0U;
          jam_streak[prb]          = 0U;
          clear_streak[prb]        = 0U;
        }
      }
    } else {
      clear_streak[prb] = 0U;
      if (crc_fail_streak[prb] < std::numeric_limits<uint16_t>::max()) {
        ++crc_fail_streak[prb];
      }
      if (not jammed_mask.test(prb) and crc_fail_streak[prb] >= burst_threshold) {
        jammed_mask.set(prb);
        crc_notch_ttl_slots[prb] = cfg.crc_notch_hold_slots;
        jam_streak[prb]          = static_cast<uint16_t>(cfg.detect_slots);
        last_power_dbm[prb]      = baseline_noise_dbm[prb] + cfg.crc_fail_penalty_db;
        ++jam_event_count;
      } else if (jammed_mask.test(prb) and not power_jammed_mask.test(prb)) {
        crc_notch_ttl_slots[prb] = cfg.crc_notch_hold_slots;
      }
    }
  }

  update_classification_and_snapshot(sl_rx);
}

void ul_interference_monitor::on_slot(slot_point sl_tx)
{
  if (cfg.crc_notch_hold_slots == 0U or jammed_mask.none()) {
    return;
  }

  bool released_any = false;
  for (unsigned prb = 0U; prb != cfg.nof_prbs; ++prb) {
    if (not jammed_mask.test(prb) or power_jammed_mask.test(prb) or crc_notch_ttl_slots[prb] == 0U) {
      continue;
    }
    --crc_notch_ttl_slots[prb];
    if (crc_notch_ttl_slots[prb] == 0U) {
      jammed_mask.reset(prb);
      jam_streak[prb]      = 0U;
      clear_streak[prb]    = 0U;
      crc_fail_streak[prb] = 0U;
      last_power_dbm[prb]  = baseline_noise_dbm[prb];
      released_any         = true;
    }
  }

  if (released_any) {
    update_classification_and_snapshot(sl_tx);
  }
}

float ul_interference_monitor::prb_baseline_noise_dbm(unsigned prb) const
{
  if (prb >= cfg.nof_prbs) {
    return cfg.initial_noise_floor_dbm;
  }
  return baseline_noise_dbm[prb];
}

ul_interference_snapshot ul_interference_monitor::get_snapshot() const
{
  ul_interference_snapshot copy;
  for (;;) {
    const uint64_t seq_before = snapshot_seq.load(std::memory_order_acquire);
    if ((seq_before & 1ULL) != 0ULL) {
      continue;
    }
    copy = published_snapshot;
    std::atomic_thread_fence(std::memory_order_acquire);
    const uint64_t seq_after = snapshot_seq.load(std::memory_order_relaxed);
    if (seq_before == seq_after) {
      return copy;
    }
  }
}

void ul_interference_monitor::update_classification_and_snapshot(slot_point sl_rx)
{
  float baseline_sum = 0.0F;
  for (unsigned prb = 0; prb != cfg.nof_prbs; ++prb) {
    baseline_sum += baseline_noise_dbm[prb];
  }
  current_mean_baseline_dbm = baseline_sum / static_cast<float>(cfg.nof_prbs);

  const size_t nof_jammed = jammed_mask.count();
  current_jammed_ratio    = static_cast<float>(nof_jammed) / static_cast<float>(cfg.nof_prbs);

  const jammer_state prev_state = current_state;
  if (nof_jammed == 0U) {
    current_state = jammer_state::clean;
  } else if (current_jammed_ratio > cfg.wideband_threshold_ratio) {
    current_state = jammer_state::wideband_jamming;
  } else {
    current_state = jammer_state::narrowband_jamming;
  }

  if (current_state != prev_state) {
    logger.warning("cell={} slot={}: EW UL jammer state transition {} -> {} (jammed_prbs={}/{}, ratio={:.2f}, "
                   "baseline_dbm={:.1f})",
                   cell_index,
                   sl_rx,
                   to_string(prev_state),
                   to_string(current_state),
                   nof_jammed,
                   cfg.nof_prbs,
                   current_jammed_ratio,
                   current_mean_baseline_dbm);
  }

  publish_snapshot();
}

void ul_interference_monitor::publish_snapshot()
{
  const uint64_t seq = snapshot_seq.load(std::memory_order_relaxed);
  snapshot_seq.store(seq + 1ULL, std::memory_order_relaxed);
  std::atomic_thread_fence(std::memory_order_release);

  published_snapshot.state                   = current_state;
  published_snapshot.jammed_mask             = jammed_mask;
  published_snapshot.mean_baseline_noise_dbm = current_mean_baseline_dbm;
  published_snapshot.jammed_prb_ratio        = current_jammed_ratio;
  published_snapshot.total_jam_events        = jam_event_count;

  snapshot_seq.store(seq + 2ULL, std::memory_order_release);
}
