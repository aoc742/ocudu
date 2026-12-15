// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "ocudu/bap/bap_pdu.h"
#include <algorithm>
#include <array>

using namespace ocudu;

namespace {

constexpr size_t BAP_MAX_CTRL_PDU_BYTES = BAP_CTRL_HDR_LEN + BAP_MAX_FC_ENTRIES * BAP_FC_PER_ROUTE_ENTRY_LEN;

constexpr bool is_valid_avail_buf_kb(uint32_t avail_kb) noexcept
{
  return avail_kb <= MAX_BAP_AVAIL_BUF_KB;
}

} // namespace

expected<bool, bap_pdu_error_t> ocudu::is_bap_data_pdu(const byte_buffer_view& pdu) noexcept
{
  if (pdu.empty()) {
    return make_unexpected(bap_pdu_error_t::empty_pdu);
  }
  const uint8_t b0 = *pdu.begin();
  return (b0 & 0x80U) != 0U;
}

expected<bap_data_header_t, bap_pdu_error_t> ocudu::decode_bap_data_header(span<const uint8_t> pdu) noexcept
{
  if (pdu.empty()) {
    return make_unexpected(bap_pdu_error_t::empty_pdu);
  }
  if ((pdu[0] & 0x80U) == 0U) {
    return make_unexpected(bap_pdu_error_t::not_a_data_pdu);
  }
  if (pdu.size() < BAP_DATA_HDR_LEN) {
    return make_unexpected(bap_pdu_error_t::truncated_header);
  }

  // TS 38.340 §6.2.2: Ignore R bits (pdu[0] bits 6..4) on RX.
  const auto dest = static_cast<uint16_t>((static_cast<uint16_t>(pdu[0] & 0x0FU) << 6U) | ((pdu[1] >> 2U) & 0x3FU));
  const auto path = static_cast<uint16_t>((static_cast<uint16_t>(pdu[1] & 0x03U) << 8U) | pdu[2]);

  return bap_data_header_t{bap_routing_id_t{bap_address_t{dest}, bap_path_id_t{path}}};
}

expected<bap_data_header_t, bap_pdu_error_t> ocudu::decode_bap_data_header(const byte_buffer_view& pdu) noexcept
{
  if (pdu.empty()) {
    return make_unexpected(bap_pdu_error_t::empty_pdu);
  }
  std::array<uint8_t, BAP_DATA_HDR_LEN> hdr_bytes{};
  const size_t                          copied = copy_segments(pdu, hdr_bytes);
  return decode_bap_data_header(span<const uint8_t>{hdr_bytes.data(), copied});
}

error_type<bap_pdu_error_t> ocudu::encode_bap_data_header(span<uint8_t>            out_3b,
                                                          const bap_data_header_t& hdr) noexcept
{
  if (out_3b.size() < BAP_DATA_HDR_LEN) {
    return make_unexpected(bap_pdu_error_t::buffer_too_small);
  }
  if (!hdr.routing_id.is_valid()) {
    return make_unexpected(bap_pdu_error_t::invalid_field);
  }

  const uint16_t dest = hdr.routing_id.bap_address.value();
  const uint16_t path = hdr.routing_id.path_id.value();

  out_3b[0] = static_cast<uint8_t>(0x80U | ((dest >> 6U) & 0x0FU));
  out_3b[1] = static_cast<uint8_t>(((dest & 0x3FU) << 2U) | ((path >> 8U) & 0x03U));
  out_3b[2] = static_cast<uint8_t>(path & 0xFFU);

  return default_success_t{};
}

error_type<bap_pdu_error_t> ocudu::prepend_bap_data_header(byte_buffer& sdu, const bap_data_header_t& hdr)
{
  std::array<uint8_t, BAP_DATA_HDR_LEN> hdr_bytes{};
  auto                                  enc_res = encode_bap_data_header(hdr_bytes, hdr);
  if (!enc_res.has_value()) {
    return make_unexpected(enc_res.error());
  }
  if (!sdu.prepend(span<const uint8_t>{hdr_bytes})) {
    return make_unexpected(bap_pdu_error_t::alloc_failed);
  }
  return default_success_t{};
}

expected<bap_data_header_t, bap_pdu_error_t> ocudu::strip_bap_data_header(byte_buffer& pdu) noexcept
{
  auto hdr = decode_bap_data_header(byte_buffer_view{pdu});
  if (!hdr.has_value()) {
    return make_unexpected(hdr.error());
  }
  pdu.trim_head(BAP_DATA_HDR_LEN);
  return hdr;
}

error_type<bap_pdu_error_t> ocudu::rewrite_bap_data_header_in_place(byte_buffer&            pdu,
                                                                    const bap_routing_id_t& new_id) noexcept
{
  if (pdu.empty()) {
    return make_unexpected(bap_pdu_error_t::empty_pdu);
  }
  if ((*pdu.begin() & 0x80U) == 0U) {
    return make_unexpected(bap_pdu_error_t::not_a_data_pdu);
  }
  if (pdu.length() < BAP_DATA_HDR_LEN) {
    return make_unexpected(bap_pdu_error_t::truncated_header);
  }

  std::array<uint8_t, BAP_DATA_HDR_LEN> hdr_bytes{};
  auto                                  enc_res = encode_bap_data_header(hdr_bytes, bap_data_header_t{new_id});
  if (!enc_res.has_value()) {
    return make_unexpected(enc_res.error());
  }

  auto it = pdu.begin();
  *it     = hdr_bytes[0];
  ++it;
  *it = hdr_bytes[1];
  ++it;
  *it = hdr_bytes[2];
  return default_success_t{};
}

expected<bap_ctrl_pdu_t, bap_pdu_error_t> ocudu::decode_bap_ctrl_pdu(span<const uint8_t> pdu) noexcept
{
  if (pdu.empty()) {
    return make_unexpected(bap_pdu_error_t::empty_pdu);
  }
  if ((pdu[0] & 0x80U) != 0U) {
    return make_unexpected(bap_pdu_error_t::not_a_ctrl_pdu);
  }

  const auto raw_type = static_cast<uint8_t>((pdu[0] >> 3U) & 0x0FU);
  // TS 38.340 §6.2.1: Reserved PDU types (0x5..0xF) are ignored on RX.
  if (raw_type > static_cast<uint8_t>(bap_ctrl_pdu_type_t::bh_rlf_recovery_indication)) {
    return make_unexpected(bap_pdu_error_t::reserved_pdu_type);
  }

  bap_ctrl_pdu_t out{};
  out.type = static_cast<bap_ctrl_pdu_type_t>(raw_type);

  const size_t body_len = pdu.size() - BAP_CTRL_HDR_LEN;
  switch (out.type) {
    case bap_ctrl_pdu_type_t::fc_per_bh_rlc_ch: {
      if (body_len < BAP_FC_PER_CH_ENTRY_LEN || (body_len % BAP_FC_PER_CH_ENTRY_LEN) != 0U) {
        return make_unexpected(bap_pdu_error_t::malformed_length);
      }
      const size_t n = body_len / BAP_FC_PER_CH_ENTRY_LEN;
      if (n > BAP_MAX_FC_ENTRIES) {
        return make_unexpected(bap_pdu_error_t::too_many_entries);
      }
      for (size_t i = 0; i < n; ++i) {
        const size_t   off   = BAP_CTRL_HDR_LEN + i * BAP_FC_PER_CH_ENTRY_LEN;
        const uint16_t ch_id = static_cast<uint16_t>((static_cast<uint16_t>(pdu[off]) << 8U) | pdu[off + 1]);
        const uint32_t kb    = (static_cast<uint32_t>(pdu[off + 2]) << 16U) |
                            (static_cast<uint32_t>(pdu[off + 3]) << 8U) | static_cast<uint32_t>(pdu[off + 4]);
        out.ch_entries.push_back(bap_fc_bh_rlc_ch_entry_t{bh_rlc_channel_id_t{ch_id}, kb});
      }
      return out;
    }
    case bap_ctrl_pdu_type_t::fc_per_routing_id: {
      if (body_len < BAP_FC_PER_ROUTE_ENTRY_LEN || (body_len % BAP_FC_PER_ROUTE_ENTRY_LEN) != 0U) {
        return make_unexpected(bap_pdu_error_t::malformed_length);
      }
      const size_t n = body_len / BAP_FC_PER_ROUTE_ENTRY_LEN;
      if (n > BAP_MAX_FC_ENTRIES) {
        return make_unexpected(bap_pdu_error_t::too_many_entries);
      }
      for (size_t i = 0; i < n; ++i) {
        const size_t off = BAP_CTRL_HDR_LEN + i * BAP_FC_PER_ROUTE_ENTRY_LEN;
        // TS 38.340 §6.2.4: Ignore top 4 R bits (pdu[off] bits 7..4) on RX.
        const auto dest =
            static_cast<uint16_t>((static_cast<uint16_t>(pdu[off] & 0x0FU) << 6U) | ((pdu[off + 1] >> 2U) & 0x3FU));
        const auto path = static_cast<uint16_t>((static_cast<uint16_t>(pdu[off + 1] & 0x03U) << 8U) | pdu[off + 2]);
        const uint32_t kb = (static_cast<uint32_t>(pdu[off + 3]) << 16U) |
                            (static_cast<uint32_t>(pdu[off + 4]) << 8U) | static_cast<uint32_t>(pdu[off + 5]);
        out.route_entries.push_back(
            bap_fc_routing_id_entry_t{bap_routing_id_t{bap_address_t{dest}, bap_path_id_t{path}}, kb});
      }
      return out;
    }
    case bap_ctrl_pdu_type_t::fc_polling:
    case bap_ctrl_pdu_type_t::bh_rlf_indication:
    case bap_ctrl_pdu_type_t::bh_rlf_recovery_indication: {
      if (body_len != 0U) {
        return make_unexpected(bap_pdu_error_t::malformed_length);
      }
      return out;
    }
  }
  return make_unexpected(bap_pdu_error_t::reserved_pdu_type);
}

expected<bap_ctrl_pdu_t, bap_pdu_error_t> ocudu::decode_bap_ctrl_pdu(const byte_buffer_view& pdu) noexcept
{
  if (pdu.empty()) {
    return make_unexpected(bap_pdu_error_t::empty_pdu);
  }
  if (pdu.length() > BAP_MAX_CTRL_PDU_BYTES) {
    // Validate header/type first so reserved/non-control types report accurately even if oversized.
    std::array<uint8_t, BAP_CTRL_HDR_LEN> hdr_only{*pdu.begin()};
    if ((hdr_only[0] & 0x80U) != 0U) {
      return make_unexpected(bap_pdu_error_t::not_a_ctrl_pdu);
    }
    const auto raw_type = static_cast<uint8_t>((hdr_only[0] >> 3U) & 0x0FU);
    if (raw_type > static_cast<uint8_t>(bap_ctrl_pdu_type_t::bh_rlf_recovery_indication)) {
      return make_unexpected(bap_pdu_error_t::reserved_pdu_type);
    }
    if (raw_type == static_cast<uint8_t>(bap_ctrl_pdu_type_t::fc_per_bh_rlc_ch)) {
      const size_t body_len = pdu.length() - BAP_CTRL_HDR_LEN;
      if ((body_len % BAP_FC_PER_CH_ENTRY_LEN) != 0U) {
        return make_unexpected(bap_pdu_error_t::malformed_length);
      }
      return make_unexpected(bap_pdu_error_t::too_many_entries);
    }
    if (raw_type == static_cast<uint8_t>(bap_ctrl_pdu_type_t::fc_per_routing_id)) {
      const size_t body_len = pdu.length() - BAP_CTRL_HDR_LEN;
      if ((body_len % BAP_FC_PER_ROUTE_ENTRY_LEN) != 0U) {
        return make_unexpected(bap_pdu_error_t::malformed_length);
      }
      return make_unexpected(bap_pdu_error_t::too_many_entries);
    }
    return make_unexpected(bap_pdu_error_t::malformed_length);
  }

  std::array<uint8_t, BAP_MAX_CTRL_PDU_BYTES> scratch{};
  const size_t                                copied = copy_segments(pdu, scratch);
  return decode_bap_ctrl_pdu(span<const uint8_t>{scratch.data(), copied});
}

expected<size_t, bap_pdu_error_t> ocudu::encode_bap_ctrl_pdu(span<uint8_t> out, const bap_ctrl_pdu_t& pdu) noexcept
{
  const auto raw_type = static_cast<uint8_t>(pdu.type);
  if (raw_type > static_cast<uint8_t>(bap_ctrl_pdu_type_t::bh_rlf_recovery_indication)) {
    return make_unexpected(bap_pdu_error_t::invalid_field);
  }

  size_t needed = BAP_CTRL_HDR_LEN;
  switch (pdu.type) {
    case bap_ctrl_pdu_type_t::fc_per_bh_rlc_ch:
      if (pdu.ch_entries.empty()) {
        return make_unexpected(bap_pdu_error_t::invalid_field);
      }
      if (pdu.ch_entries.size() > BAP_MAX_FC_ENTRIES) {
        return make_unexpected(bap_pdu_error_t::too_many_entries);
      }
      needed += pdu.ch_entries.size() * BAP_FC_PER_CH_ENTRY_LEN;
      break;
    case bap_ctrl_pdu_type_t::fc_per_routing_id:
      if (pdu.route_entries.empty()) {
        return make_unexpected(bap_pdu_error_t::invalid_field);
      }
      if (pdu.route_entries.size() > BAP_MAX_FC_ENTRIES) {
        return make_unexpected(bap_pdu_error_t::too_many_entries);
      }
      needed += pdu.route_entries.size() * BAP_FC_PER_ROUTE_ENTRY_LEN;
      break;
    case bap_ctrl_pdu_type_t::fc_polling:
    case bap_ctrl_pdu_type_t::bh_rlf_indication:
    case bap_ctrl_pdu_type_t::bh_rlf_recovery_indication:
      break;
  }

  if (out.size() < needed) {
    return make_unexpected(bap_pdu_error_t::buffer_too_small);
  }

  // Validate fields before writing output.
  if (pdu.type == bap_ctrl_pdu_type_t::fc_per_bh_rlc_ch) {
    for (const auto& entry : pdu.ch_entries) {
      if (!is_valid_avail_buf_kb(entry.avail_buf_size_kb)) {
        return make_unexpected(bap_pdu_error_t::invalid_field);
      }
    }
  } else if (pdu.type == bap_ctrl_pdu_type_t::fc_per_routing_id) {
    for (const auto& entry : pdu.route_entries) {
      if (!entry.routing_id.is_valid() || !is_valid_avail_buf_kb(entry.avail_buf_size_kb)) {
        return make_unexpected(bap_pdu_error_t::invalid_field);
      }
    }
  }

  out[0] = static_cast<uint8_t>((raw_type & 0x0FU) << 3U);

  if (pdu.type == bap_ctrl_pdu_type_t::fc_per_bh_rlc_ch) {
    for (size_t i = 0; i < pdu.ch_entries.size(); ++i) {
      const size_t   off   = BAP_CTRL_HDR_LEN + i * BAP_FC_PER_CH_ENTRY_LEN;
      const uint16_t ch_id = pdu.ch_entries[i].ch_id.value();
      const uint32_t kb    = pdu.ch_entries[i].avail_buf_size_kb;
      out[off]             = static_cast<uint8_t>((ch_id >> 8U) & 0xFFU);
      out[off + 1]         = static_cast<uint8_t>(ch_id & 0xFFU);
      out[off + 2]         = static_cast<uint8_t>((kb >> 16U) & 0xFFU);
      out[off + 3]         = static_cast<uint8_t>((kb >> 8U) & 0xFFU);
      out[off + 4]         = static_cast<uint8_t>(kb & 0xFFU);
    }
  } else if (pdu.type == bap_ctrl_pdu_type_t::fc_per_routing_id) {
    for (size_t i = 0; i < pdu.route_entries.size(); ++i) {
      const size_t   off  = BAP_CTRL_HDR_LEN + i * BAP_FC_PER_ROUTE_ENTRY_LEN;
      const uint16_t dest = pdu.route_entries[i].routing_id.bap_address.value();
      const uint16_t path = pdu.route_entries[i].routing_id.path_id.value();
      const uint32_t kb   = pdu.route_entries[i].avail_buf_size_kb;
      out[off]            = static_cast<uint8_t>((dest >> 6U) & 0x0FU);
      out[off + 1]        = static_cast<uint8_t>(((dest & 0x3FU) << 2U) | ((path >> 8U) & 0x03U));
      out[off + 2]        = static_cast<uint8_t>(path & 0xFFU);
      out[off + 3]        = static_cast<uint8_t>((kb >> 16U) & 0xFFU);
      out[off + 4]        = static_cast<uint8_t>((kb >> 8U) & 0xFFU);
      out[off + 5]        = static_cast<uint8_t>(kb & 0xFFU);
    }
  }

  return needed;
}

expected<byte_buffer, bap_pdu_error_t> ocudu::encode_bap_ctrl_pdu(const bap_ctrl_pdu_t& pdu)
{
  std::array<uint8_t, BAP_MAX_CTRL_PDU_BYTES> scratch{};
  auto                                        len_res = encode_bap_ctrl_pdu(scratch, pdu);
  if (!len_res.has_value()) {
    return make_unexpected(len_res.error());
  }
  auto buf_res = byte_buffer::create(span<const uint8_t>{scratch.data(), len_res.value()});
  if (!buf_res.has_value()) {
    return make_unexpected(bap_pdu_error_t::alloc_failed);
  }
  return std::move(buf_res.value());
}
