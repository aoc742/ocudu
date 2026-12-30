// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/du/du_high/defense_emcon_config.h"
#include "ocudu/mac/mac_config.h"
#include "ocudu/mac/mac_ue_configurator.h"
#include "ocudu/ocudulog/ocudulog.h"
#include "ocudu/ran/du_types.h"
#include "ocudu/support/ocudu_assert.h"
#include <array>
#include <atomic>
#include <chrono>

namespace ocudu {

/// \brief Metrics used as reference to detect/trigger RLF.
struct rlf_metrics {
  unsigned max_consecutive_dl_kos;
  unsigned max_consecutive_ul_kos;
  unsigned max_consecutive_csi_dtx;
};

/// \brief Detector of RLFs in the MAC, based on HARQ-ACK and CRC indications.
class rlf_detector
{
  // Each mac_rlf_cause indexes one KO counter dimension, so its values must stay contiguous from 0.
  static_assert(static_cast<size_t>(mac_rlf_cause::max_consecutive_harq_kos) == 0 and
                    static_cast<size_t>(mac_rlf_cause::max_consecutive_crc_kos) == 1 and
                    static_cast<size_t>(mac_rlf_cause::max_consecutive_csi_dtx) == 2,
                "mac_rlf_cause values must be contiguous from 0 to index the KO counters");

public:
  rlf_detector(const mac_expert_config& expert_cfg, task_executor& ctrl_exec_) :
    fast_bh_rlf_ms(expert_cfg.fast_bh_rlf_ms), ctrl_exec(ctrl_exec_), logger(ocudulog::fetch_basic_logger("MAC"))
  {
    max_consecutive_kos.resize(expert_cfg.configs.size());
    for (auto mac_cfg_it = expert_cfg.configs.begin(); mac_cfg_it != expert_cfg.configs.end(); ++mac_cfg_it) {
      max_consecutive_kos[std::distance(expert_cfg.configs.begin(), mac_cfg_it)] =
          rlf_metrics{.max_consecutive_dl_kos  = mac_cfg_it->max_consecutive_dl_kos,
                      .max_consecutive_ul_kos  = mac_cfg_it->max_consecutive_ul_kos,
                      .max_consecutive_csi_dtx = mac_cfg_it->max_consecutive_csi_dtx};
    }
  }

  void add_ue(du_ue_index_t ue_index, mac_ue_radio_link_notifier& notifier, bool is_iab_mt = true)
  {
    ocudu_assert(ue_index < MAX_NOF_DU_UES, "Invalid ue_index={}", ue_index);

    // Reset UE counters. As they are not under use, we can use relaxed memory ordering.
    ues[ue_index].ko_counters[0].store(0, std::memory_order_relaxed);
    ues[ue_index].ko_counters[1].store(0, std::memory_order_relaxed);
    ues[ue_index].ko_counters[2].store(0, std::memory_order_relaxed);
    ues[ue_index].fast_epoch.fetch_add(1ULL, std::memory_order_acq_rel);
    ues[ue_index].first_fast_ko_ns.store(0, std::memory_order_relaxed);
    ues[ue_index].fast_ko_count.store(0, std::memory_order_relaxed);
    ues[ue_index].fast_rlf_active.store(false, std::memory_order_relaxed);
    ues[ue_index].is_iab_mt.store(is_iab_mt, std::memory_order_release);

    // Save notifier that is going to be used to report RLFs.
    ues[ue_index].notifier.store(&notifier, std::memory_order_release);
  }

  void set_ue_is_iab_mt(du_ue_index_t ue_index, bool is_iab_mt)
  {
    ocudu_assert(ue_index < MAX_NOF_DU_UES, "Invalid ue_index={}", ue_index);
    ues[ue_index].is_iab_mt.store(is_iab_mt, std::memory_order_release);
  }

  void rem_ue(du_ue_index_t ue_index, du_cell_index_t cell_index)
  {
    ocudu_assert(ue_index < MAX_NOF_DU_UES, "Invalid ue_index={}", ue_index);

    // Remove notifier first so concurrent ticks/events see nullptr.
    ues[ue_index].notifier.store(nullptr, std::memory_order_release);

    // We store max+1, meaning that no NOK will reach counter==max, and trigger the notifier.
    auto& cell = max_consecutive_kos[cell_index];
    ues[ue_index].ko_counters[0].store(cell.max_consecutive_dl_kos + 1, std::memory_order_relaxed);
    ues[ue_index].ko_counters[1].store(cell.max_consecutive_ul_kos + 1, std::memory_order_relaxed);
    ues[ue_index].ko_counters[2].store(cell.max_consecutive_csi_dtx + 1, std::memory_order_relaxed);
    ues[ue_index].fast_epoch.fetch_add(1ULL, std::memory_order_acq_rel);
    ues[ue_index].first_fast_ko_ns.store(0, std::memory_order_relaxed);
    ues[ue_index].fast_ko_count.store(0, std::memory_order_relaxed);
    ues[ue_index].fast_rlf_active.store(false, std::memory_order_relaxed);
    ues[ue_index].is_iab_mt.store(false, std::memory_order_release);
  }

  void handle_ack(du_ue_index_t ue_index, du_cell_index_t cell_index, bool ack)
  {
    handle_event(cell_index, ue_index, mac_rlf_cause::max_consecutive_harq_kos, ack);
  }

  void handle_crc(du_ue_index_t ue_index, du_cell_index_t cell_index, bool crc)
  {
    handle_event(cell_index, ue_index, mac_rlf_cause::max_consecutive_crc_kos, crc);
  }

  void handle_csi(du_ue_index_t ue_index, du_cell_index_t cell_index, bool csi_decoded)
  {
    handle_event(cell_index, ue_index, mac_rlf_cause::max_consecutive_csi_dtx, csi_decoded);
  }

  void handle_crnti_ce(du_ue_index_t ue_index)
  {
    // Note: The detection of a C-RNTI CE cancels any previous MAC-detected RLF.

    ues[ue_index].ko_counters[0].store(0, std::memory_order_relaxed);
    ues[ue_index].ko_counters[1].store(0, std::memory_order_relaxed);
    ues[ue_index].ko_counters[2].store(0, std::memory_order_relaxed);
    ues[ue_index].fast_epoch.fetch_add(1ULL, std::memory_order_acq_rel);
    ues[ue_index].first_fast_ko_ns.store(0, std::memory_order_relaxed);
    ues[ue_index].fast_ko_count.store(0, std::memory_order_relaxed);
    const bool was_fast_rlf = ues[ue_index].fast_rlf_active.exchange(false, std::memory_order_acq_rel);
    if (not ctrl_exec.defer([this, ue_index, was_fast_rlf]() {
          auto* notifier = ues[ue_index].notifier.load(std::memory_order_acquire);
          if (notifier != nullptr) {
            if (was_fast_rlf) {
              notifier->on_fast_bh_rlf_recovered();
            }
            notifier->on_crnti_ce_received();
          }
        })) {
      logger.warning(
          "ue={}: Unable to report CRNTI CE to cancel any previous RLF detection. Cause: Task queue is full");
    }
  }

  /// Attaches an optional defense EMCON handler to pause RLF detection during transient EMCON holdover.
  void set_emcon_handler(const defense_emcon_handler* handler)
  {
    emcon_handler.store(handler, std::memory_order_release);
  }

  /// Evaluates fast NR-DC BH KO duration on slot ticks (lock-free, zero heap allocation).
  void tick_fast_bh_rlf(std::chrono::steady_clock::time_point now_tp)
  {
    if (fast_bh_rlf_ms == 0U) {
      return;
    }
    if (const auto* emcon = emcon_handler.load(std::memory_order_acquire);
        emcon != nullptr && emcon->is_holdover_active()) {
      return;
    }
    const uint64_t now_ns = current_steady_ns(now_tp);
    for (size_t i = 0; i != ues.size(); ++i) {
      if (ues[i].notifier.load(std::memory_order_acquire) == nullptr ||
          !ues[i].is_iab_mt.load(std::memory_order_acquire)) {
        continue;
      }
      if (ues[i].first_fast_ko_ns.load(std::memory_order_relaxed) == 0ULL ||
          ues[i].fast_rlf_active.load(std::memory_order_relaxed)) {
        continue;
      }
      maybe_trigger_fast_bh_rlf(to_du_ue_index(static_cast<unsigned>(i)), now_ns);
    }
  }

private:
  static constexpr unsigned min_fast_ko_count = 4U;

  static uint64_t current_steady_ns(std::chrono::steady_clock::time_point tp = std::chrono::steady_clock::now())
  {
    const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(tp.time_since_epoch()).count();
    return (ns > 0) ? static_cast<uint64_t>(ns) : 1ULL;
  }

  void maybe_trigger_fast_bh_rlf(du_ue_index_t ue_index, uint64_t now_ns)
  {
    if (fast_bh_rlf_ms == 0U) {
      return;
    }
    auto& u = ues[ue_index];
    if (!u.is_iab_mt.load(std::memory_order_acquire)) {
      return;
    }
    const uint64_t ep1      = u.fast_epoch.load(std::memory_order_acquire);
    const uint64_t start_ns = u.first_fast_ko_ns.load(std::memory_order_acquire);
    const unsigned ko_cnt   = u.fast_ko_count.load(std::memory_order_acquire);
    if (start_ns == 0ULL || ko_cnt < min_fast_ko_count) {
      return;
    }
    const uint64_t threshold_ns = static_cast<uint64_t>(fast_bh_rlf_ms) * 1000000ULL;
    if (now_ns < start_ns || (now_ns - start_ns) < threshold_ns) {
      return;
    }
    if (u.fast_epoch.load(std::memory_order_acquire) != ep1) {
      return;
    }
    if (u.fast_rlf_active.exchange(true, std::memory_order_acq_rel)) {
      return;
    }
    if (u.fast_epoch.load(std::memory_order_acquire) != ep1) {
      u.fast_rlf_active.store(false, std::memory_order_release);
      return;
    }
    if (not ctrl_exec.defer([this, ue_index, ep1]() {
          auto* notifier = ues[ue_index].notifier.load(std::memory_order_acquire);
          if (notifier == nullptr || ues[ue_index].fast_epoch.load(std::memory_order_acquire) != ep1 ||
              !ues[ue_index].fast_rlf_active.load(std::memory_order_acquire)) {
            return;
          }
          notifier->on_fast_bh_rlf_detected();
        })) {
      u.fast_rlf_active.store(false, std::memory_order_release);
    }
  }

  void handle_event(du_cell_index_t cell_index, du_ue_index_t ue_index, mac_rlf_cause cause, bool valid)
  {
    ocudu_assert(ue_index < MAX_NOF_DU_UES, "Invalid ue_index={}", ue_index);
    auto& u          = ues[ue_index];
    auto& ko_counter = u.ko_counters[(size_t)cause];

    if (valid) {
      // Reset counter back to zero and bump epoch before clearing fast KO state so concurrent ticks bail cleanly.
      ko_counter.store(0, std::memory_order::memory_order_relaxed);
      u.fast_epoch.fetch_add(1ULL, std::memory_order_acq_rel);
      u.first_fast_ko_ns.store(0, std::memory_order_relaxed);
      u.fast_ko_count.store(0, std::memory_order_relaxed);
      if (fast_bh_rlf_ms > 0U && u.fast_rlf_active.exchange(false, std::memory_order_acq_rel)) {
        (void)ctrl_exec.defer([this, ue_index]() {
          auto* notifier = ues[ue_index].notifier.load(std::memory_order_acquire);
          if (notifier != nullptr && !ues[ue_index].fast_rlf_active.load(std::memory_order_acquire)) {
            notifier->on_fast_bh_rlf_recovered();
          }
        });
      }
      return;
    }

    // Pause RLF KO accumulation during active EMCON silence holdover so UE contexts are preserved.
    if (const auto* emcon = emcon_handler.load(std::memory_order_acquire);
        emcon != nullptr && emcon->is_holdover_active()) {
      return;
    }

    if (fast_bh_rlf_ms > 0U && u.is_iab_mt.load(std::memory_order_acquire)) {
      const uint64_t now_ns   = current_steady_ns();
      uint64_t       expected = 0ULL;
      (void)u.first_fast_ko_ns.compare_exchange_strong(expected, now_ns, std::memory_order_acq_rel);
      u.fast_ko_count.fetch_add(1U, std::memory_order_acq_rel);
      maybe_trigger_fast_bh_rlf(ue_index, now_ns);
    }

    // Increment consecutive KOs.
    unsigned       current_count = ko_counter.fetch_add(1, std::memory_order::memory_order_relaxed) + 1;
    const unsigned max_kos       = get_max_kos(cell_index, cause);

    // Note: We use != instead of < to ensure only one notification is sent.
    if (current_count != max_kos) {
      return;
    }

    if (not ctrl_exec.defer([this, cell_index, ue_index, cause]() {
          auto* notifier = ues[ue_index].notifier.load(std::memory_order_acquire);
          if (notifier == nullptr) {
            // UE likely removed while we were enqueueing this task. No need to notify RLF.
            return;
          }
          const unsigned ko_count = get_max_kos(cell_index, cause);
          const char*    ev_str   = cause == mac_rlf_cause::max_consecutive_harq_kos
                                        ? "HARQ-ACK KOs"
                                        : (cause == mac_rlf_cause::max_consecutive_crc_kos ? "CRC KOs" : "undecoded CSIs");
          logger.info("ue={}: RLF detected. Cause: {} consecutive {}", ue_index, ko_count, ev_str);

          // Notify upper layers.
          notifier->on_rlf_detected(cause);
        })) {
      logger.warning("ue={}: Failed to handle RLF detection. Cause: Task queue is full");
      ko_counter.store(0, std::memory_order_relaxed);
    }
  }

  unsigned get_max_kos(du_cell_index_t cell_index, mac_rlf_cause cause) const
  {
    const auto& cell = max_consecutive_kos[cell_index];
    return cause == mac_rlf_cause::max_consecutive_harq_kos
               ? cell.max_consecutive_dl_kos
               : (cause == mac_rlf_cause::max_consecutive_crc_kos ? cell.max_consecutive_ul_kos
                                                                  : cell.max_consecutive_csi_dtx);
  }

  // DL for index 0, UL for index 1, CSI for index 2 in each cell.
  static_vector<rlf_metrics, MAX_NOF_DU_CELLS> max_consecutive_kos;
  uint32_t                                     fast_bh_rlf_ms = 0;
  task_executor&                               ctrl_exec;
  ocudulog::basic_logger&                      logger;
  std::atomic<const defense_emcon_handler*>    emcon_handler{nullptr};

  struct ue_context {
    // DL for index 0, UL for index 1, CSI for index 2.
    std::array<std::atomic<unsigned>, 3>         ko_counters{};
    std::atomic<uint64_t>                        fast_epoch{0};
    std::atomic<uint64_t>                        first_fast_ko_ns{0};
    std::atomic<unsigned>                        fast_ko_count{0};
    std::atomic<bool>                            fast_rlf_active{false};
    std::atomic<bool>                            is_iab_mt{false};
    std::atomic<mac_ue_radio_link_notifier*>     notifier{nullptr};
  };

  std::array<ue_context, MAX_NOF_DU_UES> ues;
};

} // namespace ocudu
