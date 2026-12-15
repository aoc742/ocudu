// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "ocudu/bap/bap_mapping.h"
#include "ocudu/adt/byte_buffer.h"
#include <arpa/inet.h>
#include <gtest/gtest.h>

using namespace ocudu;

namespace {

std::array<uint8_t, 20> make_ipv4_pkt(std::array<uint8_t, 4> dst, uint8_t dscp, uint8_t ecn = 0)
{
  std::array<uint8_t, 20> pkt{};
  pkt[0]  = 0x45U;
  pkt[1]  = static_cast<uint8_t>(((dscp & 0x3FU) << 2U) | (ecn & 0x03U));
  pkt[3]  = 20U;
  pkt[8]  = 64U;
  pkt[9]  = 17U;
  pkt[12] = 10U;
  pkt[13] = 53U;
  pkt[14] = 1U;
  pkt[15] = 20U;
  pkt[16] = dst[0];
  pkt[17] = dst[1];
  pkt[18] = dst[2];
  pkt[19] = dst[3];
  return pkt;
}

std::array<uint8_t, 40> make_ipv6_pkt(std::array<uint8_t, 16> dst, uint8_t dscp, uint32_t flow_label, uint8_t ecn = 0)
{
  std::array<uint8_t, 40> pkt{};
  const uint8_t           tc = static_cast<uint8_t>(((dscp & 0x3FU) << 2U) | (ecn & 0x03U));
  pkt[0]                     = static_cast<uint8_t>(0x60U | ((tc >> 4U) & 0x0FU));
  pkt[1]                     = static_cast<uint8_t>(((tc & 0x0FU) << 4U) | ((flow_label >> 16U) & 0x0FU));
  pkt[2]                     = static_cast<uint8_t>((flow_label >> 8U) & 0xFFU);
  pkt[3]                     = static_cast<uint8_t>(flow_label & 0xFFU);
  pkt[6]                     = 17U;
  pkt[7]                     = 64U;
  std::copy(dst.begin(), dst.end(), pkt.begin() + 24);
  return pkt;
}

} // namespace

TEST(bap_mapping_test, parse_ipv4_and_ipv6_headers_with_fragmented_byte_buffer)
{
  const auto ipv4 = make_ipv4_pkt({10, 53, 1, 11}, 46, 0x03);
  auto       info4 = parse_ip_packet_header(ipv4);
  ASSERT_TRUE(info4.valid);
  EXPECT_FALSE(info4.is_ipv6);
  EXPECT_EQ(info4.dscp, 46U);
  EXPECT_EQ(info4.dst_addr[0], 10U);
  EXPECT_EQ(info4.dst_addr[1], 53U);
  EXPECT_EQ(info4.dst_addr[2], 1U);
  EXPECT_EQ(info4.dst_addr[3], 11U);

  const std::array<uint8_t, 16> v6_dst{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0x42};
  const auto                    ipv6  = make_ipv6_pkt(v6_dst, 34, 0xABCDE, 0x02);
  auto                          info6 = parse_ip_packet_header(ipv6);
  ASSERT_TRUE(info6.valid);
  EXPECT_TRUE(info6.is_ipv6);
  EXPECT_EQ(info6.dscp, 34U);
  EXPECT_EQ(info6.ipv6_flow_label, 0xABCDEU);
  EXPECT_TRUE(std::equal(v6_dst.begin(), v6_dst.end(), info6.dst_addr.begin()));

  // Multi-segment byte_buffer_view parsing.
  byte_buffer bb = byte_buffer::create(span<const uint8_t>{ipv6.data(), 10}).value();
  ASSERT_TRUE(bb.append(span<const uint8_t>{ipv6.data() + 10, 30}));
  auto info6_bb = parse_ip_packet_header(byte_buffer_view{bb});
  ASSERT_TRUE(info6_bb.valid);
  EXPECT_EQ(info6_bb.dscp, 34U);
  EXPECT_EQ(info6_bb.ipv6_flow_label, 0xABCDEU);

  // Invalid / truncated packets rejected cleanly.
  EXPECT_FALSE(parse_ip_packet_header(span<const uint8_t>{ipv4.data(), 19}).valid);
  EXPECT_FALSE(parse_ip_packet_header(span<const uint8_t>{ipv6.data(), 39}).valid);
  std::array<uint8_t, 20> bad_ihl = ipv4;
  bad_ihl[0]                      = 0x44U;
  EXPECT_FALSE(parse_ip_packet_header(bad_ihl).valid);
}

TEST(bap_mapping_test, ip_prefix_matching_and_edge_cases)
{
  const std::array<uint8_t, 4> pkt_ip{10, 53, 129, 4};

  // /0 matches all IPv4, zero-UB.
  EXPECT_TRUE(bap_ip_addr_t::from_ipv4_bytes({0, 0, 0, 0}, 0).matches(pkt_ip, false));
  // /17 matches top 17 bits: 10.53.128.0/17 -> bit 7 of octet 2 is 1 (129 & 0x80 == 128).
  EXPECT_TRUE(bap_ip_addr_t::from_ipv4_bytes({10, 53, 128, 0}, 17).matches(pkt_ip, false));
  EXPECT_FALSE(bap_ip_addr_t::from_ipv4_bytes({10, 53, 0, 0}, 17).matches(pkt_ip, false));
  // from_ipv4_be consistency check.
  EXPECT_TRUE(bap_ip_addr_t::from_ipv4_be(htonl(0x0A358104U), 32).matches(pkt_ip, false));
  // Family mismatch and oversized span rejected.
  EXPECT_FALSE(bap_ip_addr_t::from_ipv4_bytes({10, 53, 129, 4}, 32).matches(pkt_ip, true));
  std::array<uint8_t, 16> oversized{};
  EXPECT_FALSE(bap_ip_addr_t::from_ipv4_bytes({0, 0, 0, 0}, 0).matches(oversized, false));
}

TEST(bap_mapping_test, traffic_map_precedence_and_non_up_fallback)
{
  bap_traffic_map_table tbl;
  tbl.set_default_ul(bap_routing_id_t{bap_address_t{0}, bap_path_id_t{1}}, bap_address_t{1}, bh_rlc_channel_id_t{10});

  // Broad /16 rule
  bap_traffic_map_entry_t broad{};
  broad.dst_ip     = bap_ip_addr_t::from_ipv4_bytes({10, 53, 0, 0}, 16);
  broad.routing_id = bap_routing_id_t{bap_address_t{10}, bap_path_id_t{1}};
  broad.next_hop   = bap_address_t{2};
  broad.egress_ch  = bh_rlc_channel_id_t{20};
  ASSERT_TRUE(tbl.add_ip_mapping(broad));

  // Specific /24 + DSCP 46 rule
  bap_traffic_map_entry_t specific{};
  specific.dst_ip = bap_ip_addr_t::from_ipv4_bytes({10, 53, 1, 0}, 24);
  specific.dscp_list.push_back(46);
  specific.routing_id = bap_routing_id_t{bap_address_t{10}, bap_path_id_t{2}};
  specific.next_hop   = bap_address_t{3};
  specific.egress_ch  = bh_rlc_channel_id_t{30};
  ASSERT_TRUE(tbl.add_ip_mapping(specific));

  // IPv6 Flow Label rule
  const std::array<uint8_t, 16> v6_dst{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0x42};
  bap_traffic_map_entry_t       v6_rule{};
  v6_rule.dst_ip          = bap_ip_addr_t::from_ipv6_bytes(v6_dst, 64);
  v6_rule.ipv6_flow_label = 0x12345U;
  v6_rule.dscp_list.push_back(34);
  v6_rule.routing_id = bap_routing_id_t{bap_address_t{20}, bap_path_id_t{4}};
  v6_rule.next_hop   = bap_address_t{4};
  v6_rule.egress_ch  = bh_rlc_channel_id_t{40};
  ASSERT_TRUE(tbl.add_ip_mapping(v6_rule));

  // Matches /24 + DSCP 46 over /16 wildcard.
  const auto info_ef = parse_ip_packet_header(make_ipv4_pkt({10, 53, 1, 11}, 46));
  auto       res_ef  = tbl.lookup_ip(info_ef);
  ASSERT_TRUE(res_ef.has_value());
  EXPECT_EQ(res_ef->routing_id, specific.routing_id);
  EXPECT_EQ(res_ef->egress_ch, bh_rlc_channel_id_t{30});

  // Same /24 IP with DSCP 0 falls back to /16 wildcard rule.
  const auto info_be = parse_ip_packet_header(make_ipv4_pkt({10, 53, 1, 11}, 0));
  auto       res_be  = tbl.lookup_ip(info_be);
  ASSERT_TRUE(res_be.has_value());
  EXPECT_EQ(res_be->routing_id, broad.routing_id);

  // Unmatched IP falls back to default_ul.
  const auto info_def = parse_ip_packet_header(make_ipv4_pkt({192, 168, 1, 1}, 0));
  auto       res_def  = tbl.lookup_ip(info_def);
  ASSERT_TRUE(res_def.has_value());
  EXPECT_EQ(res_def->routing_id, (bap_routing_id_t{bap_address_t{0}, bap_path_id_t{1}}));

  // IPv6 Flow Label + DSCP match.
  const auto info_v6 = parse_ip_packet_header(make_ipv6_pkt(v6_dst, 34, 0x12345U));
  auto       res_v6  = tbl.lookup_ip(info_v6);
  ASSERT_TRUE(res_v6.has_value());
  EXPECT_EQ(res_v6->routing_id, v6_rule.routing_id);
  EXPECT_EQ(res_v6->egress_ch, bh_rlc_channel_id_t{40});

  // Non-UP traffic mapping precedence: exact -> all -> default_ul.
  ASSERT_TRUE(tbl.add_or_update_non_up_mapping(
      bap_non_up_traffic_type_t::all,
      bap_non_up_map_target_t{bap_routing_id_t{bap_address_t{0}, bap_path_id_t{8}}, bap_address_t{5}, bh_rlc_channel_id_t{50}}));
  ASSERT_TRUE(tbl.add_or_update_non_up_mapping(
      bap_non_up_traffic_type_t::f1ap_ue_associated,
      bap_non_up_map_target_t{bap_routing_id_t{bap_address_t{0}, bap_path_id_t{9}}, bap_address_t{6}, bh_rlc_channel_id_t{60}}));

  EXPECT_EQ(tbl.lookup_non_up(bap_non_up_traffic_type_t::f1ap_ue_associated)->egress_ch, bh_rlc_channel_id_t{60});
  EXPECT_EQ(tbl.lookup_non_up(bap_non_up_traffic_type_t::non_f1)->egress_ch, bh_rlc_channel_id_t{50});
}

TEST(bap_mapping_test, transit_map_specificity_precedence)
{
  bap_transit_map_table tbl;
  tbl.set_default_ul_channel(bh_rlc_channel_id_t{99});

  // Populate all 4 wildcard/exact levels for next_hop=20.
  ASSERT_TRUE(tbl.add_or_update_mapping(
      bap_transit_map_key_t{INVALID_BAP_ADDRESS, std::nullopt, bap_address_t{20}}, bh_rlc_channel_id_t{4}));
  ASSERT_TRUE(tbl.add_or_update_mapping(
      bap_transit_map_key_t{INVALID_BAP_ADDRESS, bh_rlc_channel_id_t{7}, bap_address_t{20}}, bh_rlc_channel_id_t{3}));
  ASSERT_TRUE(tbl.add_or_update_mapping(
      bap_transit_map_key_t{bap_address_t{10}, std::nullopt, bap_address_t{20}}, bh_rlc_channel_id_t{2}));
  ASSERT_TRUE(tbl.add_or_update_mapping(
      bap_transit_map_key_t{bap_address_t{10}, bh_rlc_channel_id_t{7}, bap_address_t{20}}, bh_rlc_channel_id_t{1}));

  // 1. Exact
  EXPECT_EQ(tbl.lookup(bap_address_t{10}, bh_rlc_channel_id_t{7}, bap_address_t{20}), bh_rlc_channel_id_t{1});
  // 2. Wildcard ingress
  EXPECT_EQ(tbl.lookup(bap_address_t{10}, bh_rlc_channel_id_t{8}, bap_address_t{20}), bh_rlc_channel_id_t{2});
  // 3. Wildcard prior
  EXPECT_EQ(tbl.lookup(bap_address_t{11}, bh_rlc_channel_id_t{7}, bap_address_t{20}), bh_rlc_channel_id_t{3});
  // 4. Wildcard both
  EXPECT_EQ(tbl.lookup(bap_address_t{11}, bh_rlc_channel_id_t{8}, bap_address_t{20}), bh_rlc_channel_id_t{4});
  // 5. Fallback default_ul_ch for unmapped next_hop
  EXPECT_EQ(tbl.lookup(bap_address_t{11}, bh_rlc_channel_id_t{8}, bap_address_t{30}), bh_rlc_channel_id_t{99});
}
