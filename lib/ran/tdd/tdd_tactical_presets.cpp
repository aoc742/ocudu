// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "ocudu/ran/tdd/tdd_tactical_presets.h"
#include "ocudu/ran/slot_point.h"
#include "ocudu/support/ocudu_assert.h"

using namespace ocudu;

const char* ocudu::to_string(tactical_tdd_preset preset)
{
  switch (preset) {
    case tactical_tdd_preset::isr_ul_heavy_5ms:
      return "isr_ul_heavy_5ms";
    case tactical_tdd_preset::isr_ul_heavy_2p5ms:
      return "isr_ul_heavy_2p5ms";
    case tactical_tdd_preset::balanced_tactical_5ms:
      return "balanced_tactical_5ms";
  }
  return "isr_ul_heavy_5ms";
}

std::optional<tactical_tdd_preset> ocudu::parse_tactical_tdd_preset(std::string_view value)
{
  if (value == "isr_ul_heavy_5ms") {
    return tactical_tdd_preset::isr_ul_heavy_5ms;
  }
  if (value == "isr_ul_heavy_2p5ms") {
    return tactical_tdd_preset::isr_ul_heavy_2p5ms;
  }
  if (value == "balanced_tactical_5ms") {
    return tactical_tdd_preset::balanced_tactical_5ms;
  }
  return std::nullopt;
}

tdd_ul_dl_config_common ocudu::make_tactical_tdd_config(tactical_tdd_preset preset, subcarrier_spacing scs)
{
  tdd_ul_dl_config_common cfg{};
  cfg.ref_scs = scs;

  const unsigned slots_per_ms = get_nof_slots_per_subframe(scs);

  switch (preset) {
    case tactical_tdd_preset::isr_ul_heavy_5ms: {
      // 5 ms periodicity: 2 DL + 1 S (6 DL, 4 guard, 4 UL) + 7 UL at 30 kHz (scaled for other numerologies).
      const unsigned period_slots = 5U * slots_per_ms;
      if (scs == subcarrier_spacing::kHz15) {
        // 5 slots total: 1 DL + 1 S (10 DL, 2 guard, 2 UL) + 3 UL so CSI-RS fits in the special slot.
        cfg.pattern1 = tdd_ul_dl_pattern{.dl_ul_tx_period_nof_slots = period_slots,
                                         .nof_dl_slots              = 1,
                                         .nof_dl_symbols            = 10,
                                         .nof_ul_slots              = 3,
                                         .nof_ul_symbols            = 2};
      } else {
        const unsigned dl_slots = slots_per_ms;
        const unsigned ul_slots = period_slots - dl_slots - 1U;
        cfg.pattern1            = tdd_ul_dl_pattern{.dl_ul_tx_period_nof_slots = period_slots,
                                         .nof_dl_slots              = dl_slots,
                                         .nof_dl_symbols            = 6,
                                         .nof_ul_slots              = ul_slots,
                                         .nof_ul_symbols            = 4};
      }
      break;
    }

    case tactical_tdd_preset::isr_ul_heavy_2p5ms: {
      // 2.5 ms periodicity (requires >= 30 kHz SCS for integer slot count; falls back to 5 ms at 15 kHz).
      if (scs == subcarrier_spacing::kHz15) {
        cfg.pattern1 = tdd_ul_dl_pattern{.dl_ul_tx_period_nof_slots = 5,
                                         .nof_dl_slots              = 1,
                                         .nof_dl_symbols            = 10,
                                         .nof_ul_slots              = 3,
                                         .nof_ul_symbols            = 2};
      } else {
        const unsigned period_slots = (5U * slots_per_ms) / 2U;
        const unsigned dl_slots     = slots_per_ms / 2U;
        const unsigned ul_slots     = period_slots - dl_slots - 1U;
        // 10 DL symbols in S accommodates CSI-RS symbols {4, 8} when nof_dl_slots == 1 (DSUUU) while retaining 2 UL
        // symbols for SRS and 2 guard symbols.
        cfg.pattern1 = tdd_ul_dl_pattern{.dl_ul_tx_period_nof_slots = period_slots,
                                         .nof_dl_slots              = dl_slots,
                                         .nof_dl_symbols            = 10,
                                         .nof_ul_slots              = ul_slots,
                                         .nof_ul_symbols            = 2};
      }
      break;
    }

    case tactical_tdd_preset::balanced_tactical_5ms: {
      // 5 ms periodicity: DDDD-S-S-UUUU (4 full DL + 2 transition/special + 4 full UL at 30 kHz).
      const unsigned period_slots = 5U * slots_per_ms;
      if (scs == subcarrier_spacing::kHz15) {
        cfg.pattern1 = tdd_ul_dl_pattern{.dl_ul_tx_period_nof_slots = period_slots,
                                         .nof_dl_slots              = 2,
                                         .nof_dl_symbols            = 8,
                                         .nof_ul_slots              = 2,
                                         .nof_ul_symbols            = 4};
      } else {
        const unsigned dl_slots = 2U * slots_per_ms;
        const unsigned ul_slots = 2U * slots_per_ms;
        cfg.pattern1            = tdd_ul_dl_pattern{.dl_ul_tx_period_nof_slots = period_slots,
                                         .nof_dl_slots              = dl_slots,
                                         .nof_dl_symbols            = 8,
                                         .nof_ul_slots              = ul_slots,
                                         .nof_ul_symbols            = 4};
      }
      break;
    }
  }

  return cfg;
}

tdd_duty_cycle_metrics ocudu::compute_tdd_duty_cycle(const tdd_ul_dl_config_common& cfg, cyclic_prefix cp)
{
  tdd_duty_cycle_metrics metrics{};
  const unsigned         period_slots = nof_slots_per_tdd_period(cfg);
  const unsigned         syms_per_slot = get_nsymb_per_slot(cp);

  metrics.period_slots  = period_slots;
  metrics.total_symbols = period_slots * syms_per_slot;

  for (unsigned slot = 0; slot != period_slots; ++slot) {
    metrics.dl_symbols += get_active_tdd_dl_symbols(cfg, slot, cp).length();
    metrics.ul_symbols += get_active_tdd_ul_symbols(cfg, slot, cp).length();
  }

  if (metrics.total_symbols >= metrics.dl_symbols + metrics.ul_symbols) {
    metrics.guard_symbols = metrics.total_symbols - metrics.dl_symbols - metrics.ul_symbols;
  }

  if (metrics.total_symbols > 0U) {
    metrics.dl_duty_cycle = static_cast<double>(metrics.dl_symbols) / static_cast<double>(metrics.total_symbols);
    metrics.ul_duty_cycle = static_cast<double>(metrics.ul_symbols) / static_cast<double>(metrics.total_symbols);
  }
  if (metrics.dl_symbols > 0U) {
    metrics.ul_to_dl_ratio = static_cast<double>(metrics.ul_symbols) / static_cast<double>(metrics.dl_symbols);
  }

  return metrics;
}

bool ocudu::is_ul_heavy_tdd_pattern(const tdd_ul_dl_config_common& cfg, cyclic_prefix cp)
{
  const tdd_duty_cycle_metrics metrics = compute_tdd_duty_cycle(cfg, cp);
  return metrics.ul_symbols > metrics.dl_symbols;
}
