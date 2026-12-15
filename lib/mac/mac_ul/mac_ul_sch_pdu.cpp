// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "mac_ul_sch_pdu.h"
#include "ocudu/ocudulog/ocudulog.h"

using namespace ocudu;

error_type<std::string> mac_ul_sch_subpdu::unpack(const byte_buffer& subpdu)
{
  byte_buffer_reader reader = subpdu;
  return unpack(reader);
}

error_type<std::string> mac_ul_sch_subpdu::unpack(byte_buffer_reader& subpdu_reader)
{
  unsigned subpdu_len = subpdu_reader.length();
  if (subpdu_len == 0) {
    return make_unexpected(std::string{"Empty subPDU."});
  }
  payload_view = {};

  // Skip R, read F bit and LCID
  F_bit                  = (*subpdu_reader & 0x40U) > 0;
  const uint8_t raw_lcid = *subpdu_reader & 0x3fU;
  ++subpdu_reader;
  header_length = 1;

  if (raw_lcid == lcid_ul_sch_t::EXT_LCID_2_OCTET) {
    // 2-octet eLCID subheader: 4 octets (F=0) or 5 octets (F=1).
    const unsigned req_hdr_len = F_bit ? 5U : 4U;
    if (subpdu_len < req_hdr_len) {
      return make_unexpected(std::string{"Not enough bytes remaining in PDU to decode 2-octet eLCID subheader."});
    }
    const uint16_t elcid_hi = static_cast<uint16_t>(*subpdu_reader) << 8U;
    ++subpdu_reader;
    const uint16_t elcid_16 = elcid_hi | static_cast<uint16_t>(*subpdu_reader);
    ++subpdu_reader;
    lcid_val = lcid_ul_sch_t::from_bh_lcid(from_wire_elcid_16(elcid_16));
    header_length += 2;

    uint32_t sdu_length = static_cast<uint32_t>(*subpdu_reader);
    ++subpdu_reader;
    header_length++;
    if (F_bit) {
      sdu_length = (sdu_length << 8U) | (static_cast<uint32_t>(*subpdu_reader) & 0xffU);
      ++subpdu_reader;
      header_length++;
    }
    if (sdu_length == 0) {
      return make_unexpected(std::string{"Zero-length 2-octet eLCID SDU is invalid."});
    }
    if (subpdu_len < static_cast<unsigned>(header_length) + sdu_length) {
      return make_unexpected(fmt::format("Not enough bytes remaining in PDU to decode SDU payload ({} < {}).",
                                         subpdu_len - header_length,
                                         sdu_length));
    }
    payload_view = subpdu_reader.split_and_advance(sdu_length);
    return {};
  }

  if (raw_lcid == lcid_ul_sch_t::EXT_LCID_1_OCTET) {
    if (subpdu_len < 2U) {
      return make_unexpected(std::string{"Not enough bytes remaining in PDU to decode 1-octet eLCID subheader."});
    }
    const auto elcid = static_cast<elcid_ul_sch_t>(*subpdu_reader);
    ++subpdu_reader;
    header_length++;
    lcid_val = lcid_ul_sch_t::from_elcid(elcid);
  } else {
    lcid_val = raw_lcid;
  }

  if (not lcid_val.is_valid_lcid()) {
    return make_unexpected(fmt::format("Unrecognized lcid={}.", lcid_val));
  }

  uint32_t sdu_length = 0;
  if (lcid_val.has_length_field()) {
    // Variable-sized MAC CEs or SDUs

    const unsigned min_hdr_with_len = static_cast<unsigned>(header_length) + (F_bit ? 2U : 1U);
    if (subpdu_len < min_hdr_with_len) {
      return make_unexpected(fmt::format("Not enough bytes remaining in PDU to decode length prefix."));
    }

    // Read first length byte
    sdu_length = (uint32_t)*subpdu_reader;
    ++subpdu_reader;
    header_length++;

    if (F_bit) {
      // add second length byte
      sdu_length = sdu_length << 8U | ((uint32_t)*subpdu_reader & 0xffU);
      ++subpdu_reader;
      header_length++;
    }

    if (subpdu_len < header_length + sdu_length) {
      return make_unexpected(fmt::format("Not enough bytes remaining in PDU to decode SDU payload ({} < {}).",
                                         subpdu_len - header_length,
                                         sdu_length));
    }
    payload_view = subpdu_reader.split_and_advance(sdu_length);
  } else {
    // Fixed-sized MAC CEs
    if (lcid_val == lcid_ul_sch_t::PADDING) {
      // set subPDU length to rest of PDU
      // 1 Byte R/LCID MAC subheader
      payload_view  = subpdu_reader.view();
      subpdu_reader = {};
    } else {
      sdu_length = lcid_val.sizeof_ce();

      if (subpdu_len < header_length + sdu_length) {
        return make_unexpected(fmt::format("Not enough bytes remaining in PDU to decode CE payload ({} < {}).",
                                           subpdu_len - header_length,
                                           sdu_length));
      }
      payload_view = subpdu_reader.split_and_advance(sdu_length);
    }
  }
  return {};
}

void mac_ul_sch_pdu::clear()
{
  subpdus.clear();
}

error_type<std::string> mac_ul_sch_pdu::unpack(const byte_buffer& payload)
{
  byte_buffer_reader reader = payload;
  while (not reader.empty()) {
    if (subpdus.full()) {
      ocudulog::fetch_basic_logger("MAC", true)
          .warning("Maximum number of subPDUs per UL MAC PDU limit of {} was reached.", (unsigned)MAX_SUBPDUS_PER_PDU);
      return {};
    }

    mac_ul_sch_subpdu&      subpdu = subpdus.emplace_back();
    error_type<std::string> ret    = subpdu.unpack(reader);
    if (not ret.has_value()) {
      // Discard all decoded subPDUs.
      clear();
      return ret;
    }
  }

  return {};
}
