// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "ocudu/bap/bap_mapping.h"
#include "ocudu/bap/bap_pdu.h"
#include "ocudu/ocudulog/ocudulog.h"
#include <array>
#include <cstddef>
#include <cstdint>

using namespace ocudu;

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
  ocudulog::fetch_basic_logger("ALL").set_level(ocudulog::basic_levels::none);
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
  if (size > 16384U) {
    return 0;
  }

  span<const uint8_t> raw_span(data, size);
  byte_buffer         raw_bb{byte_buffer::fallback_allocation_tag{}, raw_span};

  auto is_data = is_bap_data_pdu(byte_buffer_view{raw_bb});
  if (!is_data.has_value()) {
    return 0;
  }

  if (*is_data) {
    auto hdr_span = decode_bap_data_header(raw_span);
    auto hdr_bb   = decode_bap_data_header(byte_buffer_view{raw_bb});
    if (hdr_span.has_value() && hdr_bb.has_value()) {
      std::array<uint8_t, BAP_DATA_HDR_LEN> enc{};
      (void)encode_bap_data_header(enc, *hdr_span);
      (void)rewrite_bap_data_header_in_place(raw_bb, hdr_bb->routing_id);
      if (strip_bap_data_header(raw_bb).has_value()) {
        (void)parse_ip_packet_header(byte_buffer_view{raw_bb});
      }
    }
  } else {
    auto ctrl_span = decode_bap_ctrl_pdu(raw_span);
    auto ctrl_bb   = decode_bap_ctrl_pdu(byte_buffer_view{raw_bb});
    if (ctrl_span.has_value()) {
      std::array<uint8_t, 512> out{};
      (void)encode_bap_ctrl_pdu(out, *ctrl_span);
    }
    (void)ctrl_bb;
  }

  (void)parse_ip_packet_header(raw_span);
  return 0;
}
