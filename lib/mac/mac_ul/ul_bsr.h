// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/adt/byte_buffer.h"
#include "ocudu/adt/expected.h"
#include "ocudu/adt/span.h"
#include "ocudu/adt/static_vector.h"
#include "ocudu/adt/to_array.h"
#include "ocudu/mac/bsr_config.h"
#include "ocudu/mac/iab_mac_ce.h"

namespace ocudu {

/// UL BSR Report for a single Logical Channel Group
struct lcg_bsr_report {
  lcg_id_t lcg_id;
  uint8_t  buffer_size;
};

/// List of reported UL BSRs
using lcg_bsr_report_list = static_vector<lcg_bsr_report, MAX_NOF_LCGS>;

/// Decode Short BSR
inline lcg_bsr_report decode_sbsr(byte_buffer_view payload)
{
  ocudu_sanity_check(not payload.empty(), "Trying to decode SBSR but payload is empty.");
  lcg_bsr_report sbsr = {};
  sbsr.lcg_id         = uint_to_lcg_id((payload[0] & 0xe0U) >> 5U);
  sbsr.buffer_size    = payload[0] & 0x1fU;
  return sbsr;
}

struct long_bsr_report {
  lcg_bsr_report_list list; /// one entry for each reported LCG
};

/// Decode Long BSR
expected<long_bsr_report> decode_lbsr(bsr_format format, byte_buffer_view payload);

/// Decode 8-LCG Pre-emptive BSR (LCID=34, eLCID=255 / 0xFF, TS 38.321 §6.1.3.26).
expected<long_bsr_report> decode_preemptive_bsr(byte_buffer_view payload);

/// Decode Rel-17 256-LCG Extended Long / Extended Long Truncated / Extended Pre-emptive BSR (248 / 246 / 249).
expected<ext_lcg_bsr_report_list> decode_ext_lbsr(bsr_format format, byte_buffer_view payload);

/// Encode 8-LCG Pre-emptive BSR payload (1 + K bytes). Returns bytes written, or 0 on error.
size_t encode_preemptive_bsr(span<const lcg_bsr_report> reports, span<uint8_t> out);

/// Encode Rel-17 256-LCG Extended BSR payload (32 + K bytes). Returns bytes written, or 0 on error.
size_t encode_ext_lbsr(bsr_format format, span<const ext_lcg_bsr_report> reports, span<uint8_t> out);

/// Encode / Decode Guard Symbols MAC CE payload (4 octets, TS 38.321 §6.1.3.22).
size_t                             encode_guard_symbols_ce(const guard_symbols_ce_payload& ce, span<uint8_t> out);
expected<guard_symbols_ce_payload> decode_guard_symbols_ce(byte_buffer_view payload);

/// Encode / Decode Timing Delta (T_delta) MAC CE payload (2 octets, TS 38.321 §6.1.3.21).
size_t                            encode_timing_delta_ce(const timing_delta_ce_payload& ce, span<uint8_t> out);
expected<timing_delta_ce_payload> decode_timing_delta_ce(byte_buffer_view payload);

/// Encode / Decode Case-7 TA Offset (T_offset,2) MAC CE payload (2 octets, TS 38.321 §6.1.3.39).
size_t                               encode_case7_ta_offset_ce(const case7_ta_offset_ce_payload& ce, span<uint8_t> out);
expected<case7_ta_offset_ce_payload> decode_case7_ta_offset_ce(byte_buffer_view payload);

/// Converts the buffer size field of a BSR (5 or 8-bit Buffer Size field) into Nof Bytes.
/// \param buff_size_index The buffer size field contained in the MAC PDU.
/// \param format The BSR format that determines the buffer size field length.
/// \return The actual buffer size level in Bytes.
uint32_t buff_size_field_to_bytes(size_t buff_size_index, bsr_format format);

} // namespace ocudu
