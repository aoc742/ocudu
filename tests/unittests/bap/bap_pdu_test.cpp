// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "ocudu/bap/bap_pdu.h"
#include "fmt/format.h"
#include <array>
#include <gtest/gtest.h>
#include <string>
#include <vector>

using namespace ocudu;

namespace {

std::vector<uint8_t> hex_to_bytes(const char* hex)
{
  std::string          s(hex);
  std::vector<uint8_t> out;
  out.reserve(s.size() / 2);
  for (size_t i = 0; i + 1 < s.size(); i += 2) {
    out.push_back(static_cast<uint8_t>(std::stoul(s.substr(i, 2), nullptr, 16)));
  }
  return out;
}

std::string bytes_to_hex(span<const uint8_t> bytes)
{
  static constexpr char kHex[] = "0123456789abcdef";
  std::string           out;
  out.reserve(bytes.size() * 2);
  for (uint8_t b : bytes) {
    out.push_back(kHex[(b >> 4U) & 0x0FU]);
    out.push_back(kHex[b & 0x0FU]);
  }
  return out;
}

std::string bb_to_hex(const byte_buffer& bb)
{
  std::vector<uint8_t> tmp(bb.length());
  copy_segments(bb, tmp);
  return bytes_to_hex(tmp);
}

// Authoritative TS 38.340 Golden Vectors (SPEC_PHASE1.md §3.3).
// Kept identical with docs/iab/test_vectors/bap_pdus.json and tests/fuzz/bap/seeds.py.
struct golden_vector_t {
  const char* name;
  const char* hex;
};

constexpr golden_vector_t kGoldenVectors[] = {
    {"data_zero_addr_zero_path", "800000"},
    {"data_addr_10_path_3_ipv4_ping", "80280345b8001400010000401100000a3501140a35010b"},
    {"data_max_addr_max_path", "8fffffdeadbeef"},
    {"data_reserved_bits_set_rx", "f02803cafe"},
    {"ctrl_fc_per_bh_rlc_ch_single", "000102001000"},
    {"ctrl_fc_per_bh_rlc_ch_multi", "000001000000ffffffffff"},
    {"ctrl_fc_per_routing_id_multi", "080028030002000fffffffffff"},
    {"ctrl_fc_polling", "10"},
    {"ctrl_bh_rlf_indication", "18"},
    {"ctrl_bh_rlf_recovery_indication", "20"},
    {"ctrl_reserved_type_15", "78aabb"},
};

constexpr const char* kMalformedVectors[] = {
    "",
    "80",
    "8000",
    "00",
    "000102",
    "08",
    "080028",
    "10ff",
};

} // namespace

TEST(bap_pdu_test, golden_data_vectors_encode_decode)
{
  // 1. data_zero_addr_zero_path
  {
    const auto expected_bytes = hex_to_bytes(kGoldenVectors[0].hex);
    std::array<uint8_t, BAP_DATA_HDR_LEN> enc{};
    ASSERT_TRUE(encode_bap_data_header(enc, bap_data_header_t{bap_routing_id_t{bap_address_t{0}, bap_path_id_t{0}}})
                    .has_value());
    EXPECT_EQ(bytes_to_hex(enc), kGoldenVectors[0].hex);

    auto dec = decode_bap_data_header(expected_bytes);
    ASSERT_TRUE(dec.has_value());
    EXPECT_EQ(dec->routing_id.bap_address, bap_address_t{0});
    EXPECT_EQ(dec->routing_id.path_id, bap_path_id_t{0});
  }

  // 2. data_addr_10_path_3_ipv4_ping
  {
    const auto expected_bytes = hex_to_bytes(kGoldenVectors[1].hex);
    const auto ip_payload     = hex_to_bytes("45b8001400010000401100000a3501140a35010b");
    auto       sdu            = byte_buffer::create(ip_payload).value();
    ASSERT_TRUE(prepend_bap_data_header(sdu, bap_data_header_t{bap_routing_id_t{bap_address_t{10}, bap_path_id_t{3}}})
                    .has_value());
    EXPECT_EQ(bb_to_hex(sdu), kGoldenVectors[1].hex);

    auto dec = decode_bap_data_header(byte_buffer_view{sdu});
    ASSERT_TRUE(dec.has_value());
    EXPECT_EQ(dec->routing_id.bap_address, bap_address_t{10});
    EXPECT_EQ(dec->routing_id.path_id, bap_path_id_t{3});

    auto stripped_hdr = strip_bap_data_header(sdu);
    ASSERT_TRUE(stripped_hdr.has_value());
    EXPECT_EQ(stripped_hdr->routing_id.bap_address, bap_address_t{10});
    EXPECT_EQ(stripped_hdr->routing_id.path_id, bap_path_id_t{3});
    EXPECT_EQ(bb_to_hex(sdu), "45b8001400010000401100000a3501140a35010b");
    EXPECT_EQ(expected_bytes.size(), 23U);
  }

  // 3. data_max_addr_max_path
  {
    const auto payload = hex_to_bytes("deadbeef");
    auto       sdu     = byte_buffer::create(payload).value();
    ASSERT_TRUE(
        prepend_bap_data_header(sdu, bap_data_header_t{bap_routing_id_t{bap_address_t{1023}, bap_path_id_t{1023}}})
            .has_value());
    EXPECT_EQ(bb_to_hex(sdu), kGoldenVectors[2].hex);

    auto dec = decode_bap_data_header(byte_buffer_view{sdu});
    ASSERT_TRUE(dec.has_value());
    EXPECT_EQ(dec->routing_id.bap_address, bap_address_t{1023});
    EXPECT_EQ(dec->routing_id.path_id, bap_path_id_t{1023});
  }

  // 4. data_reserved_bits_set_rx (R bits ignored on RX)
  {
    const auto wire = hex_to_bytes(kGoldenVectors[3].hex);
    auto       bb   = byte_buffer::create(wire).value();
    auto       is_d = is_bap_data_pdu(byte_buffer_view{bb});
    ASSERT_TRUE(is_d.has_value());
    EXPECT_TRUE(*is_d);

    auto hdr = strip_bap_data_header(bb);
    ASSERT_TRUE(hdr.has_value());
    EXPECT_EQ(hdr->routing_id.bap_address, bap_address_t{10});
    EXPECT_EQ(hdr->routing_id.path_id, bap_path_id_t{3});
    EXPECT_EQ(bb_to_hex(bb), "cafe");
  }
}

TEST(bap_pdu_test, golden_control_vectors_encode_decode)
{
  // 5. ctrl_fc_per_bh_rlc_ch_single
  {
    bap_ctrl_pdu_t pdu{};
    pdu.type = bap_ctrl_pdu_type_t::fc_per_bh_rlc_ch;
    pdu.ch_entries.push_back(bap_fc_bh_rlc_ch_entry_t{bh_rlc_channel_id_t{0x0102}, 0x001000});

    auto enc = encode_bap_ctrl_pdu(pdu);
    ASSERT_TRUE(enc.has_value());
    EXPECT_EQ(bb_to_hex(*enc), kGoldenVectors[4].hex);

    auto dec = decode_bap_ctrl_pdu(byte_buffer_view{*enc});
    ASSERT_TRUE(dec.has_value());
    EXPECT_EQ(dec->type, bap_ctrl_pdu_type_t::fc_per_bh_rlc_ch);
    ASSERT_EQ(dec->ch_entries.size(), 1U);
    EXPECT_EQ(dec->ch_entries[0].ch_id, bh_rlc_channel_id_t{0x0102});
    EXPECT_EQ(dec->ch_entries[0].avail_buf_size_kb, 4096U);
  }

  // 6. ctrl_fc_per_bh_rlc_ch_multi
  {
    bap_ctrl_pdu_t pdu{};
    pdu.type = bap_ctrl_pdu_type_t::fc_per_bh_rlc_ch;
    pdu.ch_entries.push_back(bap_fc_bh_rlc_ch_entry_t{bh_rlc_channel_id_t{1}, 0});
    pdu.ch_entries.push_back(bap_fc_bh_rlc_ch_entry_t{bh_rlc_channel_id_t{65535}, 16777215});

    auto enc = encode_bap_ctrl_pdu(pdu);
    ASSERT_TRUE(enc.has_value());
    EXPECT_EQ(bb_to_hex(*enc), kGoldenVectors[5].hex);

    auto dec = decode_bap_ctrl_pdu(byte_buffer_view{*enc});
    ASSERT_TRUE(dec.has_value());
    ASSERT_EQ(dec->ch_entries.size(), 2U);
    EXPECT_EQ(dec->ch_entries[0].ch_id, bh_rlc_channel_id_t{1});
    EXPECT_EQ(dec->ch_entries[0].avail_buf_size_kb, 0U);
    EXPECT_EQ(dec->ch_entries[1].ch_id, bh_rlc_channel_id_t{65535});
    EXPECT_EQ(dec->ch_entries[1].avail_buf_size_kb, 16777215U);
  }

  // 7. ctrl_fc_per_routing_id_multi
  {
    bap_ctrl_pdu_t pdu{};
    pdu.type = bap_ctrl_pdu_type_t::fc_per_routing_id;
    pdu.route_entries.push_back(
        bap_fc_routing_id_entry_t{bap_routing_id_t{bap_address_t{10}, bap_path_id_t{3}}, 512});
    pdu.route_entries.push_back(
        bap_fc_routing_id_entry_t{bap_routing_id_t{bap_address_t{1023}, bap_path_id_t{1023}}, 16777215});

    auto enc = encode_bap_ctrl_pdu(pdu);
    ASSERT_TRUE(enc.has_value());
    EXPECT_EQ(bb_to_hex(*enc), kGoldenVectors[6].hex);

    auto dec = decode_bap_ctrl_pdu(byte_buffer_view{*enc});
    ASSERT_TRUE(dec.has_value());
    EXPECT_EQ(dec->type, bap_ctrl_pdu_type_t::fc_per_routing_id);
    ASSERT_EQ(dec->route_entries.size(), 2U);
    EXPECT_EQ(dec->route_entries[0].routing_id, (bap_routing_id_t{bap_address_t{10}, bap_path_id_t{3}}));
    EXPECT_EQ(dec->route_entries[0].avail_buf_size_kb, 512U);
    EXPECT_EQ(dec->route_entries[1].routing_id, (bap_routing_id_t{bap_address_t{1023}, bap_path_id_t{1023}}));
    EXPECT_EQ(dec->route_entries[1].avail_buf_size_kb, 16777215U);
  }

  // 8. ctrl_fc_polling
  {
    bap_ctrl_pdu_t pdu{};
    pdu.type = bap_ctrl_pdu_type_t::fc_polling;
    auto enc = encode_bap_ctrl_pdu(pdu);
    ASSERT_TRUE(enc.has_value());
    EXPECT_EQ(bb_to_hex(*enc), kGoldenVectors[7].hex);

    auto dec = decode_bap_ctrl_pdu(byte_buffer_view{*enc});
    ASSERT_TRUE(dec.has_value());
    EXPECT_EQ(dec->type, bap_ctrl_pdu_type_t::fc_polling);
  }

  // 9. ctrl_bh_rlf_indication
  {
    bap_ctrl_pdu_t pdu{};
    pdu.type = bap_ctrl_pdu_type_t::bh_rlf_indication;
    auto enc = encode_bap_ctrl_pdu(pdu);
    ASSERT_TRUE(enc.has_value());
    EXPECT_EQ(bb_to_hex(*enc), kGoldenVectors[8].hex);

    auto dec = decode_bap_ctrl_pdu(byte_buffer_view{*enc});
    ASSERT_TRUE(dec.has_value());
    EXPECT_EQ(dec->type, bap_ctrl_pdu_type_t::bh_rlf_indication);
  }

  // 10. ctrl_bh_rlf_recovery_indication
  {
    bap_ctrl_pdu_t pdu{};
    pdu.type = bap_ctrl_pdu_type_t::bh_rlf_recovery_indication;
    auto enc = encode_bap_ctrl_pdu(pdu);
    ASSERT_TRUE(enc.has_value());
    EXPECT_EQ(bb_to_hex(*enc), kGoldenVectors[9].hex);

    auto dec = decode_bap_ctrl_pdu(byte_buffer_view{*enc});
    ASSERT_TRUE(dec.has_value());
    EXPECT_EQ(dec->type, bap_ctrl_pdu_type_t::bh_rlf_recovery_indication);
  }

  // 11. ctrl_reserved_type_15
  {
    const auto wire = hex_to_bytes(kGoldenVectors[10].hex);
    auto       bb   = byte_buffer::create(wire).value();
    auto       is_d = is_bap_data_pdu(byte_buffer_view{bb});
    ASSERT_TRUE(is_d.has_value());
    EXPECT_FALSE(*is_d);

    auto dec = decode_bap_ctrl_pdu(wire);
    ASSERT_FALSE(dec.has_value());
    EXPECT_EQ(dec.error(), bap_pdu_error_t::reserved_pdu_type);
  }
}

TEST(bap_pdu_test, malformed_vectors_rejected_cleanly)
{
  // 12. Malformed vectors: "", "80", "8000", "00", "000102", "08", "080028", "10ff"
  {
    auto empty_res = decode_bap_data_header(span<const uint8_t>{});
    ASSERT_FALSE(empty_res.has_value());
    EXPECT_EQ(empty_res.error(), bap_pdu_error_t::empty_pdu);

    auto empty_ctrl = decode_bap_ctrl_pdu(span<const uint8_t>{});
    ASSERT_FALSE(empty_ctrl.has_value());
    EXPECT_EQ(empty_ctrl.error(), bap_pdu_error_t::empty_pdu);
  }

  for (size_t i = 1; i < sizeof(kMalformedVectors) / sizeof(kMalformedVectors[0]); ++i) {
    const auto bytes = hex_to_bytes(kMalformedVectors[i]);
    if ((bytes[0] & 0x80U) != 0U) {
      auto res = decode_bap_data_header(bytes);
      ASSERT_FALSE(res.has_value()) << "Expected failure for malformed data vector " << kMalformedVectors[i];
      EXPECT_EQ(res.error(), bap_pdu_error_t::truncated_header);
    } else {
      auto res = decode_bap_ctrl_pdu(bytes);
      ASSERT_FALSE(res.has_value()) << "Expected failure for malformed ctrl vector " << kMalformedVectors[i];
      EXPECT_EQ(res.error(), bap_pdu_error_t::malformed_length);
    }
  }
}

TEST(bap_pdu_test, headroom_zero_alloc_and_in_place_rewrite)
{
  const std::array<uint8_t, 4> payload{0x11, 0x22, 0x33, 0x44};
  byte_buffer                  sdu = byte_buffer::create(payload).value();
  ASSERT_TRUE(sdu.is_contiguous());
  const uint8_t* orig_payload_ptr = &(*sdu.begin());

  // Prepending 3-byte BAP header uses DEFAULT_FIRST_SEGMENT_HEADROOM without segment allocation.
  ASSERT_TRUE(prepend_bap_data_header(sdu, bap_data_header_t{bap_routing_id_t{bap_address_t{7}, bap_path_id_t{12}}})
                  .has_value());
  EXPECT_TRUE(sdu.is_contiguous());
  EXPECT_EQ(sdu.length(), 7U);
  EXPECT_EQ(&(*(sdu.begin() + BAP_DATA_HDR_LEN)), orig_payload_ptr);

  // In-place rewrite updates the first 3 bytes without moving the payload pointer.
  ASSERT_TRUE(rewrite_bap_data_header_in_place(sdu, bap_routing_id_t{bap_address_t{99}, bap_path_id_t{456}}).has_value());
  EXPECT_EQ(&(*(sdu.begin() + BAP_DATA_HDR_LEN)), orig_payload_ptr);

  auto hdr = strip_bap_data_header(sdu);
  ASSERT_TRUE(hdr.has_value());
  EXPECT_EQ(hdr->routing_id.bap_address, bap_address_t{99});
  EXPECT_EQ(hdr->routing_id.path_id, bap_path_id_t{456});
  EXPECT_EQ(sdu.length(), 4U);
  EXPECT_EQ(&(*sdu.begin()), orig_payload_ptr);
}

TEST(bap_pdu_test, fragmented_byte_buffer_and_reserved_bits)
{
  // Construct fragmented 2-segment byte_buffer across the 3-byte header boundary.
  byte_buffer frag = byte_buffer::create(std::array<uint8_t, 1>{0x80}).value();
  ASSERT_TRUE(frag.append(std::array<uint8_t, 2>{0x28, 0x03}));
  ASSERT_TRUE(frag.append(std::array<uint8_t, 2>{0xde, 0xad}));

  auto hdr = decode_bap_data_header(byte_buffer_view{frag});
  ASSERT_TRUE(hdr.has_value());
  EXPECT_EQ(hdr->routing_id.bap_address, bap_address_t{10});
  EXPECT_EQ(hdr->routing_id.path_id, bap_path_id_t{3});

  // Control PDU RX ignores R bits in byte 0 (0x17 = fc_polling with R=0b111) and R bits in routing sub-entry (0xF0).
  const auto fc_poll_r = hex_to_bytes("17");
  auto       dec_poll  = decode_bap_ctrl_pdu(fc_poll_r);
  ASSERT_TRUE(dec_poll.has_value());
  EXPECT_EQ(dec_poll->type, bap_ctrl_pdu_type_t::fc_polling);

  const auto fc_route_r = hex_to_bytes("0af02803000200");
  auto       dec_route  = decode_bap_ctrl_pdu(fc_route_r);
  ASSERT_TRUE(dec_route.has_value());
  EXPECT_EQ(dec_route->type, bap_ctrl_pdu_type_t::fc_per_routing_id);
  ASSERT_EQ(dec_route->route_entries.size(), 1U);
  EXPECT_EQ(dec_route->route_entries[0].routing_id, (bap_routing_id_t{bap_address_t{10}, bap_path_id_t{3}}));
  EXPECT_EQ(dec_route->route_entries[0].avail_buf_size_kb, 512U);
}

TEST(bap_pdu_test, encoder_bounds_and_formatters)
{
  std::array<uint8_t, 2> small_buf{};
  auto                   err = encode_bap_data_header(small_buf, bap_data_header_t{bap_routing_id_t{bap_address_t{1}, bap_path_id_t{1}}});
  ASSERT_FALSE(err.has_value());
  EXPECT_EQ(err.error(), bap_pdu_error_t::buffer_too_small);

  std::array<uint8_t, 3> ok_buf{};
  auto err_addr = encode_bap_data_header(ok_buf, bap_data_header_t{bap_routing_id_t{bap_address_t{1024}, bap_path_id_t{0}}});
  ASSERT_FALSE(err_addr.has_value());
  EXPECT_EQ(err_addr.error(), bap_pdu_error_t::invalid_field);

  auto err_path = encode_bap_data_header(ok_buf, bap_data_header_t{bap_routing_id_t{bap_address_t{0}, bap_path_id_t{1024}}});
  ASSERT_FALSE(err_path.has_value());
  EXPECT_EQ(err_path.error(), bap_pdu_error_t::invalid_field);

  // Empty FC feedback rejected on TX.
  bap_ctrl_pdu_t empty_fc{};
  empty_fc.type = bap_ctrl_pdu_type_t::fc_per_bh_rlc_ch;
  auto err_fc   = encode_bap_ctrl_pdu(empty_fc);
  ASSERT_FALSE(err_fc.has_value());
  EXPECT_EQ(err_fc.error(), bap_pdu_error_t::invalid_field);

  // Over-24-bit available buffer rejected on TX.
  empty_fc.ch_entries.push_back(bap_fc_bh_rlc_ch_entry_t{bh_rlc_channel_id_t{1}, MAX_BAP_AVAIL_BUF_KB + 1U});
  err_fc = encode_bap_ctrl_pdu(empty_fc);
  ASSERT_FALSE(err_fc.has_value());
  EXPECT_EQ(err_fc.error(), bap_pdu_error_t::invalid_field);

  // Reserved PDU type on RX (0x5..0xF).
  for (uint8_t t = 5; t <= 15; ++t) {
    const std::array<uint8_t, 1> wire{static_cast<uint8_t>(t << 3U)};
    auto                         res = decode_bap_ctrl_pdu(wire);
    ASSERT_FALSE(res.has_value());
    EXPECT_EQ(res.error(), bap_pdu_error_t::reserved_pdu_type);
  }

  // fmt::formatter checks
  EXPECT_EQ(fmt::format("{}", bap_address_t{42}), "42");
  EXPECT_EQ(fmt::format("{}", INVALID_BAP_ADDRESS), "invalid");
  EXPECT_EQ(fmt::format("{}", bap_routing_id_t{bap_address_t{10}, bap_path_id_t{3}}), "(addr=10, path=3)");
  EXPECT_EQ(fmt::format("{}", bh_rlc_channel_id_t{7}), "bh_ch=7");
}
