// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/ran/cyclic_prefix.h"
#include "ocudu/ran/subcarrier_spacing.h"
#include "ocudu/ran/tdd/tdd_ul_dl_config.h"
#include <optional>
#include <string_view>

namespace ocudu {

/// [Implementation-defined] Named tactical TDD UL/DL presets optimized for ISR uplink-heavy and balanced missions.
enum class tactical_tdd_preset {
  /// 5 ms period, 2 DL + 1 S + 7 UL at 30 kHz SCS (DDSSUUUUUU-class, ~73% UL duty cycle).
  isr_ul_heavy_5ms = 0,
  /// 2.5 ms period, 1 DL + 1 S + 3 UL at 30 kHz SCS (DSUUU, low-latency ISR uplink-heavy, ~63% UL duty cycle).
  isr_ul_heavy_2p5ms,
  /// 5 ms period, 4 DL + 2 S/F + 4 UL at 30 kHz SCS (DDDDSSUUUU, symmetric tactical throughput).
  balanced_tactical_5ms,
};

/// Returns the canonical string name of the given tactical TDD preset.
const char* to_string(tactical_tdd_preset preset);

/// Parses a tactical TDD preset string ("isr_ul_heavy_5ms", "isr_ul_heavy_2p5ms", "balanced_tactical_5ms").
std::optional<tactical_tdd_preset> parse_tactical_tdd_preset(std::string_view value);

/// Symbol-level UL/DL duty-cycle metrics computed over one full TDD period.
struct tdd_duty_cycle_metrics {
  unsigned period_slots  = 0;
  unsigned total_symbols = 0;
  unsigned dl_symbols    = 0;
  unsigned ul_symbols    = 0;
  unsigned guard_symbols = 0;
  double   dl_duty_cycle = 0.0;
  double   ul_duty_cycle = 0.0;
  double   ul_to_dl_ratio = 0.0;
};

/// Builds a 3GPP TS 38.331 TDD-UL-DL-ConfigCommon for the requested tactical preset and reference SCS.
tdd_ul_dl_config_common make_tactical_tdd_config(tactical_tdd_preset preset,
                                                 subcarrier_spacing  scs = subcarrier_spacing::kHz30);

/// Computes exact OFDM symbol-level DL, UL, and guard duty-cycle metrics for a TDD UL/DL configuration.
tdd_duty_cycle_metrics compute_tdd_duty_cycle(const tdd_ul_dl_config_common& cfg,
                                              cyclic_prefix                  cp = cyclic_prefix::NORMAL);

/// Returns true when active UL symbols strictly exceed active DL symbols in the given TDD pattern.
bool is_ul_heavy_tdd_pattern(const tdd_ul_dl_config_common& cfg, cyclic_prefix cp = cyclic_prefix::NORMAL);

} // namespace ocudu
