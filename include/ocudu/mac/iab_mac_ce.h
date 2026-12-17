// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/adt/static_vector.h"
#include "ocudu/scheduler/config/logical_channel_group.h"
#include <algorithm>
#include <array>
#include <cstdint>

namespace ocudu {

/// TS 38.321 §6.1.3.21 / §6.1.3.25 - Timing Delta (T_delta) MAC CE payload (2 octets fixed).
struct timing_delta_ce_payload {
  static constexpr uint16_t max_t_delta = 1199;

  uint16_t t_delta = 0;

  constexpr bool is_valid() const noexcept { return t_delta <= max_t_delta; }

  constexpr bool operator==(const timing_delta_ce_payload& rhs) const noexcept { return t_delta == rhs.t_delta; }
  constexpr bool operator!=(const timing_delta_ce_payload& rhs) const noexcept { return not(*this == rhs); }
};

/// \brief Case-7 Timing Advance Offset MAC CE (TS 38.321 Section 6.1.3.39 / Rel-18 IAB Timing Alignment).
/// 2-byte fixed payload: 11-bit T_offset,2 (0..1199 in units of Tc*64/...) MSB-first in bits 15..5 + 5 reserved bits.
struct case7_ta_offset_ce_payload {
  static constexpr uint16_t max_t_offset_2 = 1199;

  uint16_t t_offset_2 = 0;

  constexpr bool is_valid() const noexcept { return t_offset_2 <= max_t_offset_2; }

  constexpr bool operator==(const case7_ta_offset_ce_payload& rhs) const noexcept
  {
    return t_offset_2 == rhs.t_offset_2;
  }
  constexpr bool operator!=(const case7_ta_offset_ce_payload& rhs) const noexcept { return not(*this == rhs); }
};

/// TS 38.321 §6.1.3.22 / §6.1.3.28 / §6.1.3.29 - Desired / Provided Guard Symbols MAC CE payload (4 octets fixed).
struct guard_symbols_ce_payload {
  static constexpr uint8_t max_serving_cell_id = 31;
  static constexpr uint8_t max_scs             = 3;
  static constexpr uint8_t max_nmb_gs          = 4;

  uint8_t                serving_cell_id = 0;
  uint8_t                scs             = 0;
  std::array<uint8_t, 8> nmb_gs{};

  constexpr bool is_valid() const noexcept
  {
    if (serving_cell_id > max_serving_cell_id or scs > max_scs) {
      return false;
    }
    return std::all_of(nmb_gs.begin(), nmb_gs.end(), [](uint8_t v) { return v <= max_nmb_gs; });
  }

  constexpr bool operator==(const guard_symbols_ce_payload& rhs) const noexcept
  {
    return serving_cell_id == rhs.serving_cell_id and scs == rhs.scs and nmb_gs == rhs.nmb_gs;
  }
  constexpr bool operator!=(const guard_symbols_ce_payload& rhs) const noexcept { return not(*this == rhs); }
};

/// Rel-17 Extended 256-LCG BSR report entry (TS 38.321 §6.1.3.1 / §6.1.3.26).
struct ext_lcg_bsr_report {
  ext_lcg_id_t lcg_id{0};
  uint8_t      buffer_size = 0;
};

using ext_lcg_bsr_report_list = static_vector<ext_lcg_bsr_report, MAX_NOF_IAB_LCGS>;

} // namespace ocudu
