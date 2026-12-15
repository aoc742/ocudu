// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/adt/byte_buffer.h"
#include "ocudu/adt/expected.h"
#include "ocudu/adt/span.h"
#include "ocudu/adt/static_vector.h"
#include "ocudu/bap/bap_types.h"
#include <cstddef>
#include <cstdint>

namespace ocudu {

/// Errors returned by BAP PDU codec functions.
enum class bap_pdu_error_t : uint8_t {
  empty_pdu = 0,
  truncated_header,
  malformed_length,
  invalid_field,
  not_a_data_pdu,
  not_a_ctrl_pdu,
  reserved_pdu_type,
  buffer_too_small,
  too_many_entries,
  alloc_failed
};

/// BAP Control PDU types (TS 38.340 §6.2.1 Table 6.2.1-1).
enum class bap_ctrl_pdu_type_t : uint8_t {
  fc_per_bh_rlc_ch           = 0,
  fc_per_routing_id          = 1,
  fc_polling                 = 2,
  bh_rlf_indication          = 3,
  bh_rlf_recovery_indication = 4
};

/// Decoded 3-byte BAP Data PDU header (TS 38.340 §6.2.2).
struct bap_data_header_t {
  bap_routing_id_t routing_id;

  friend constexpr bool operator==(const bap_data_header_t& lhs, const bap_data_header_t& rhs) noexcept
  {
    return lhs.routing_id == rhs.routing_id;
  }
  friend constexpr bool operator!=(const bap_data_header_t& lhs, const bap_data_header_t& rhs) noexcept
  {
    return !(lhs == rhs);
  }
};

/// Decoded/encoded BAP Control PDU (TS 38.340 §6.2.3–§6.2.7).
struct bap_ctrl_pdu_t {
  bap_ctrl_pdu_type_t                                         type = bap_ctrl_pdu_type_t::fc_polling;
  static_vector<bap_fc_bh_rlc_ch_entry_t, BAP_MAX_FC_ENTRIES> ch_entries;
  static_vector<bap_fc_routing_id_entry_t, BAP_MAX_FC_ENTRIES> route_entries;
};

/// Returns true if the PDU is a BAP Data PDU (D/C == 1), false if Control PDU (D/C == 0).
expected<bool, bap_pdu_error_t> is_bap_data_pdu(const byte_buffer_view& pdu) noexcept;

/// Decodes a 3-byte BAP Data PDU header from a contiguous span (TS 38.340 §6.2.2).
expected<bap_data_header_t, bap_pdu_error_t> decode_bap_data_header(span<const uint8_t> pdu) noexcept;

/// Decodes a 3-byte BAP Data PDU header from a byte_buffer_view without heap allocation.
expected<bap_data_header_t, bap_pdu_error_t> decode_bap_data_header(const byte_buffer_view& pdu) noexcept;

/// Encodes a 3-byte BAP Data PDU header into out_3b (TS 38.340 §6.2.2).
error_type<bap_pdu_error_t> encode_bap_data_header(span<uint8_t> out_3b, const bap_data_header_t& hdr) noexcept;

/// Prepends a 3-byte BAP Data PDU header onto sdu. Uses segment headroom (zero-alloc when >= 3B headroom).
error_type<bap_pdu_error_t> prepend_bap_data_header(byte_buffer& sdu, const bap_data_header_t& hdr);

/// Decodes and strips the 3-byte BAP Data PDU header in O(1) via trim_head().
expected<bap_data_header_t, bap_pdu_error_t> strip_bap_data_header(byte_buffer& pdu) noexcept;

/// Rewrites the first 3 bytes of an existing BAP Data PDU in-place without segment allocation.
error_type<bap_pdu_error_t> rewrite_bap_data_header_in_place(byte_buffer& pdu, const bap_routing_id_t& new_id) noexcept;

/// Decodes a BAP Control PDU from a contiguous span (TS 38.340 §6.2.3–§6.2.7).
/// Returns reserved_pdu_type for PDU types 0x5..0xF per TS 38.340 §6.2.1.
expected<bap_ctrl_pdu_t, bap_pdu_error_t> decode_bap_ctrl_pdu(span<const uint8_t> pdu) noexcept;

/// Decodes a BAP Control PDU from a byte_buffer_view using stack-only scratch storage.
expected<bap_ctrl_pdu_t, bap_pdu_error_t> decode_bap_ctrl_pdu(const byte_buffer_view& pdu) noexcept;

/// Encodes a BAP Control PDU into a caller-provided span, returning bytes written.
expected<size_t, bap_pdu_error_t> encode_bap_ctrl_pdu(span<uint8_t> out, const bap_ctrl_pdu_t& pdu) noexcept;

/// Encodes a BAP Control PDU into a newly created byte_buffer.
expected<byte_buffer, bap_pdu_error_t> encode_bap_ctrl_pdu(const bap_ctrl_pdu_t& pdu);

} // namespace ocudu
