// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "lib/rrc/ue/rrc_asn1_converters.h"
#include "lib/rrc/ue/rrc_asn1_helpers.h"
#include "lib/rrc/ue/rrc_ue_helpers.h"
#include "tests/test_doubles/rrc/redcap_ue_capability_fixture.h"
#include "ocudu/asn1/asn1_dispatch.h"
#include "ocudu/asn1/rrc_nr/ul_dcch_msg_ies.h"
#include "ocudu/ran/five_g_s_tmsi.h"
#include <gtest/gtest.h>

using namespace ocudu;
using namespace ocudu::ocucp;

/// Test five-g-s-tmsi conversion
TEST(rrc_asn1_helpers_test, test_five_g_s_tmsi_converter_for_valid_five_g_s_tmsi)
{
  // use known a Five-G-S-TMSI
  asn1::fixed_bitstring<48> asn1_five_g_s_tmsi;
  asn1_five_g_s_tmsi.from_number(278099133963U);

  five_g_s_tmsi_t five_g_s_tmsi = asn1_to_five_g_s_tmsi(asn1_five_g_s_tmsi);

  ASSERT_EQ(1U, five_g_s_tmsi.get_amf_set_id());
  ASSERT_EQ(0U, five_g_s_tmsi.get_amf_pointer());
  ASSERT_EQ(3221227019U, five_g_s_tmsi.get_five_g_tmsi());
}

/// Test five-g-s-tmsi conversion with concatenation
TEST(rrc_asn1_helpers_test, test_five_g_s_tmsi_concatenation_for_valid_five_g_s_tmsi)
{
  // use known Five-G-S-TMSI-Par1 and Five-G-S-TMSI-Part2
  asn1::fixed_bitstring<39> asn1_five_g_s_tmsi_part1;
  asn1_five_g_s_tmsi_part1.from_number(278099133963);

  asn1::fixed_bitstring<9> asn1_five_g_s_tmsi_part_2;
  asn1_five_g_s_tmsi_part_2.from_number(0);

  five_g_s_tmsi_t five_g_s_tmsi = asn1_to_five_g_s_tmsi(asn1_five_g_s_tmsi_part1, asn1_five_g_s_tmsi_part_2);

  ASSERT_EQ(1U, five_g_s_tmsi.get_amf_set_id());
  ASSERT_EQ(0U, five_g_s_tmsi.get_amf_pointer());
  ASSERT_EQ(3221227019U, five_g_s_tmsi.get_five_g_tmsi());
}

/// Test amf-identifier decoding
TEST(rrc_asn1_helpers_test, test_amf_identifier_converter_for_valid_amf_id)
{
  // use known a amf-identifier
  asn1::rrc_nr::registered_amf_s registered_amf;
  registered_amf.amf_id.from_number(0xf511b2);

  amf_identifier_t amf_id = asn1_to_amf_identifier(registered_amf.amf_id);

  ASSERT_EQ(245U, amf_id.amf_region_id);
  ASSERT_EQ(70U, amf_id.amf_set_id);
  ASSERT_EQ(50U, amf_id.amf_pointer);
}

/// Test that a UE capability RAT container list survives a conversion to the common type and back.
TEST(rrc_asn1_helpers_test, test_ue_cap_rat_container_list_converter_round_trip)
{
  asn1::rrc_nr::ue_cap_rat_container_list_l asn1_capabilities_list;
  asn1_capabilities_list.resize(2);
  asn1_capabilities_list[0].rat_type.value = asn1::rrc_nr::rat_type_opts::options::nr;
  ASSERT_TRUE(asn1_capabilities_list[0].ue_cap_rat_container.append(std::array<uint8_t, 3>{0x11, 0x22, 0x33}));
  asn1_capabilities_list[1].rat_type.value = asn1::rrc_nr::rat_type_opts::options::eutra;
  ASSERT_TRUE(asn1_capabilities_list[1].ue_cap_rat_container.append(std::array<uint8_t, 2>{0xaa, 0xbb}));

  // Convert to the common type.
  rrc_ue_cap_rat_container_list_t capabilities_list = asn1_to_ue_cap_rat_container_list(asn1_capabilities_list);

  ASSERT_EQ(2U, capabilities_list.size());
  ASSERT_EQ(rat_type_t::nr, capabilities_list[0].rat_type);
  ASSERT_EQ(asn1_capabilities_list[0].ue_cap_rat_container, capabilities_list[0].ue_cap_rat_container);
  ASSERT_EQ(rat_type_t::eutra, capabilities_list[1].rat_type);
  ASSERT_EQ(asn1_capabilities_list[1].ue_cap_rat_container, capabilities_list[1].ue_cap_rat_container);

  // Convert back to ASN.1.
  asn1::rrc_nr::ue_cap_rat_container_list_l asn1_result = ue_cap_rat_container_list_to_asn1(capabilities_list);

  ASSERT_EQ(asn1_capabilities_list.size(), asn1_result.size());
  for (unsigned i = 0, e = asn1_capabilities_list.size(); i != e; ++i) {
    ASSERT_EQ(asn1_capabilities_list[i].rat_type, asn1_result[i].rat_type);
    ASSERT_EQ(asn1_capabilities_list[i].ue_cap_rat_container, asn1_result[i].ue_cap_rat_container);
  }
}

/// Test that the common UE capability RAT container list never exceeds the ASN.1 list bound.
TEST(rrc_asn1_helpers_test, test_ue_cap_rat_container_list_converter_respects_capacity)
{
  asn1::rrc_nr::ue_cap_rat_container_list_l asn1_capabilities_list;
  asn1_capabilities_list.resize(MAX_NOF_UE_CAP_RAT_CONTAINERS + 2);
  for (auto& asn1_container : asn1_capabilities_list) {
    asn1_container.rat_type.value = asn1::rrc_nr::rat_type_opts::options::nr;
  }

  rrc_ue_cap_rat_container_list_t capabilities_list = asn1_to_ue_cap_rat_container_list(asn1_capabilities_list);

  ASSERT_EQ(MAX_NOF_UE_CAP_RAT_CONTAINERS, capabilities_list.size());
}

TEST(rrc_asn1_helpers_test, redcap_capabilities_retain_optional_pdcp_sn_and_drb_support)
{
  auto                      encoded = test_helpers::make_captured_redcap_nr_capability();
  asn1::rrc_nr::ue_nr_cap_s cap;
  asn1::cbit_ref            reader{encoded};
  ASSERT_EQ(asn1::unpack(cap, reader), asn1::OCUDUASN_SUCCESS);
  auto          next = [](auto& value) -> auto& { return value.non_crit_ext; };
  auto&         r17  = next(next(next(next(next(next(next(next(next(next(cap))))))))));
  rrc_ue_logger logger{"RRC", {cu_cp_ue_index_t::min, to_rnti(0x4601)}};
  for (bool long_sn : {false, true}) {
    for (bool drbs16 : {false, true}) {
      cap.pdcp_params.long_sn_red_cap_r17_present                 = long_sn;
      r17.red_cap_params_r17.support_of16_drb_red_cap_r17_present = drbs16;
      auto decoded                                                = get_capabilities(cap, logger);
      ASSERT_TRUE(decoded.redcap.has_value());
      EXPECT_EQ(decoded.redcap->pdcp_long_sn_supported, long_sn);
      EXPECT_EQ(decoded.redcap->support_of_16_drb, drbs16);
    }
  }
}

TEST(rrc_asn1_helpers_test, optional_redcap_features_without_identity_do_not_mark_an_ordinary_ue)
{
  auto                      encoded = test_helpers::make_captured_redcap_nr_capability();
  asn1::rrc_nr::ue_nr_cap_s cap;
  asn1::cbit_ref            reader{encoded};
  ASSERT_EQ(asn1::unpack(cap, reader), asn1::OCUDUASN_SUCCESS);
  auto          next = [](auto& value) -> auto& { return value.non_crit_ext; };
  auto&         r17  = next(next(next(next(next(next(next(next(next(next(cap))))))))));
  rrc_ue_logger logger{"RRC", {cu_cp_ue_index_t::min, to_rnti(0x4601)}};
  r17.red_cap_params_r17.support_of_red_cap_r17_present = false;
  EXPECT_FALSE(get_capabilities(cap, logger).redcap.has_value());
  r17.red_cap_params_r17.support_of_red_cap_r17_present = true;
  r17.red_cap_params_r17_present                        = false;
  EXPECT_FALSE(get_capabilities(cap, logger).redcap.has_value());
  r17.red_cap_params_r17_present = true;
  cap.non_crit_ext_present       = false;
  EXPECT_FALSE(get_capabilities(cap, logger).redcap.has_value());
}

TEST(rrc_asn1_helpers_test, malformed_nr_container_does_not_hide_a_later_valid_container)
{
  asn1::rrc_nr::ue_cap_rat_container_list_l list;
  list.resize(3);
  list[0].rat_type             = asn1::rrc_nr::rat_type_opts::nr;
  list[0].ue_cap_rat_container = byte_buffer::create({0xff}).value();
  list[1].rat_type             = asn1::rrc_nr::rat_type_opts::eutra;
  list[1].ue_cap_rat_container = byte_buffer::create({0xff}).value();
  list[2].rat_type             = asn1::rrc_nr::rat_type_opts::nr;
  list[2].ue_cap_rat_container = test_helpers::make_captured_redcap_nr_capability();
  rrc_ue_logger logger{"RRC", {cu_cp_ue_index_t::min, to_rnti(0x4601)}};
  auto          capabilities = get_capabilities(list, logger);
  ASSERT_TRUE(capabilities.has_value());
  EXPECT_TRUE(capabilities->redcap.has_value());
  list.resize(2);
  EXPECT_FALSE(get_capabilities(list, logger).has_value());
}

TEST(rrc_asn1_helpers_test, iab_capabilities_decoded_from_ue_nr_cap)
{
  auto                      encoded = test_helpers::make_captured_redcap_nr_capability();
  asn1::rrc_nr::ue_nr_cap_s cap;
  asn1::cbit_ref            reader{encoded};
  ASSERT_EQ(asn1::unpack(cap, reader), asn1::OCUDUASN_SUCCESS);
  rrc_ue_logger logger{"RRC", {cu_cp_ue_index_t::min, to_rnti(0x4601)}};

  // Baseline capture is not IAB capable.
  EXPECT_FALSE(get_capabilities(cap, logger).is_iab_capable);

  // MAC lcid-ext-IAB-r16.
  cap.mac_params_present                                     = true;
  cap.mac_params.mac_params_common_present                   = true;
  cap.mac_params.mac_params_common.lcid_ext_iab_r16_present  = true;
  EXPECT_TRUE(get_capabilities(cap, logger).is_iab_capable);

  // BAP-Parameters-r16 in v1610.
  cap.mac_params.mac_params_common.lcid_ext_iab_r16_present = false;
  auto& v1610 = cap.non_crit_ext.non_crit_ext.non_crit_ext.non_crit_ext.non_crit_ext.non_crit_ext;
  v1610.bap_params_r16_present = true;
  EXPECT_TRUE(get_capabilities(cap, logger).is_iab_capable);
}

TEST(rrc_asn1_helpers_test, rrc_reconfiguration_iab_bap_ip_and_cell_group_round_trip)
{
  // Pack CellGroupConfig with BAP address, BH RLC channels (standard + extended LCID >= 320), and IAB resources.
  asn1::rrc_nr::cell_group_cfg_s cg;
  cg.cell_group_id = 0;

  std::vector<rrc_bh_rlc_channel_cfg> bh_chs;
  bh_chs.push_back(rrc_bh_rlc_channel_cfg{.bh_rlc_channel_id = 1, .bh_logical_channel_id = 12, .priority = 3});
  bh_chs.push_back(rrc_bh_rlc_channel_cfg{.bh_rlc_channel_id = 2, .bh_logical_channel_id = 320, .priority = 2});
  std::vector<rrc_iab_resource_cfg_r17> res_cfgs;
  res_cfgs.push_back(rrc_iab_resource_cfg_r17{.iab_resource_cfg_id            = 7,
                                            .slot_list                      = {0, 1, 2},
                                            .periodicity_slot_list          = rrc_iab_resource_cfg_r17::periodicity_t::ms10,
                                            .slot_list_subcarrier_spacing_idx = 1});

  const std::vector<uint16_t> bh_rel{9};
  const std::vector<uint32_t> res_rel{11};
  fill_asn1_cell_group_cfg_iab(cg, 0x0abU, bh_chs, bh_rel, res_cfgs, res_rel);

  byte_buffer packed_cg;
  {
    asn1::bit_ref bref(packed_cg);
    ASSERT_EQ(asn1::pack(bref, cg), asn1::OCUDUASN_SUCCESS);
  }

  rrc_reconfiguration_procedure_request req;
  req.non_crit_ext.emplace();
  req.non_crit_ext->master_cell_group = packed_cg.copy();

  rrc_bap_config bap_cfg;
  bap_cfg.bap_address                = 0x0abU;
  bap_cfg.default_ul_bap_routing_id  = rrc_bap_routing_id{.bap_address = 0x001U, .bap_path_id = 0x002U};
  bap_cfg.default_ul_bh_rlc_channel  = 1U;
  bap_cfg.flow_ctrl_feedback_type    = rrc_bap_config::flow_ctrl_feedback_type_t::per_bh_rlc_ch;
  req.bap_cfg_r16                    = bap_cfg;

  rrc_iab_ip_addr_cfg_list ip_list;
  ip_list.to_add_mod_list.push_back(rrc_iab_ip_addr_cfg{.ip_address_idx      = 1,
                                                        .ipv4_address        = std::array<uint8_t, 4>{10, 53, 3, 2},
                                                        .usage               = rrc_iab_ip_addr_cfg::ip_usage_t::f1_c,
                                                        .donor_du_bap_address = 0x001U});
  ip_list.to_release_list.push_back(3);
  req.iab_ip_addr_cfg_list_r16 = ip_list;

  asn1::rrc_nr::dl_dcch_msg_s dl_dcch;
  auto&                       reconf = dl_dcch.msg.set_c1().set_rrc_recfg();
  fill_asn1_rrc_reconfiguration_msg(reconf, 2, req);

  byte_buffer packed_dl;
  {
    asn1::bit_ref bref(packed_dl);
    ASSERT_EQ(asn1::pack(bref, dl_dcch), asn1::OCUDUASN_SUCCESS);
  }

  asn1::rrc_nr::dl_dcch_msg_s decoded_dl;
  {
    asn1::cbit_ref cref(packed_dl);
    ASSERT_EQ(asn1::unpack(decoded_dl, cref), asn1::OCUDUASN_SUCCESS);
  }

  const auto& ies = decoded_dl.msg.c1().rrc_recfg().crit_exts.rrc_recfg();
  ASSERT_TRUE(ies.non_crit_ext_present);
  EXPECT_EQ(ies.non_crit_ext.master_cell_group, packed_cg);

  // Unpack masterCellGroup verbatim and check BAP/BH-RLC/IAB-ResCfg fields.
  asn1::rrc_nr::cell_group_cfg_s decoded_cg;
  {
    asn1::cbit_ref cref(ies.non_crit_ext.master_cell_group);
    ASSERT_EQ(asn1::unpack(decoded_cg, cref), asn1::OCUDUASN_SUCCESS);
  }
  ASSERT_TRUE(decoded_cg.bap_address_r16_present);
  EXPECT_EQ(decoded_cg.bap_address_r16.to_number(), 0x0abU);
  ASSERT_TRUE(decoded_cg.bh_rlc_ch_to_add_mod_list_r16.is_present());
  ASSERT_EQ(decoded_cg.bh_rlc_ch_to_add_mod_list_r16->size(), 2U);
  EXPECT_EQ((*decoded_cg.bh_rlc_ch_to_add_mod_list_r16)[0].bh_lc_ch_id_r16.type(),
            asn1::rrc_nr::bh_lc_ch_id_r16_c::types_opts::bh_lc_ch_id_r16);
  EXPECT_EQ((*decoded_cg.bh_rlc_ch_to_add_mod_list_r16)[1].bh_lc_ch_id_r16.type(),
            asn1::rrc_nr::bh_lc_ch_id_r16_c::types_opts::bh_lc_ch_id_ext_r16);
  EXPECT_EQ((*decoded_cg.bh_rlc_ch_to_add_mod_list_r16)[1].bh_lc_ch_id_r16.bh_lc_ch_id_ext_r16(), 320U);
  ASSERT_TRUE(decoded_cg.iab_res_cfg_to_add_mod_list_r17.is_present());
  EXPECT_EQ((*decoded_cg.iab_res_cfg_to_add_mod_list_r17)[0].iab_res_cfg_id_r17, 7U);

  const auto& v1610 = ies.non_crit_ext.non_crit_ext.non_crit_ext.non_crit_ext;
  ASSERT_TRUE(v1610.bap_cfg_r16_present);
  ASSERT_EQ(v1610.bap_cfg_r16.type(), asn1::setup_release_c<asn1::rrc_nr::bap_cfg_r16_s>::types_opts::setup);
  EXPECT_EQ(v1610.bap_cfg_r16.setup().bap_address_r16.to_number(), 0x0abU);
  EXPECT_EQ(v1610.bap_cfg_r16.setup().default_ul_bap_routing_id_r16.bap_path_id_r16.to_number(), 0x002U);
  ASSERT_TRUE(v1610.iab_ip_address_cfg_list_r16_present);
  ASSERT_EQ(v1610.iab_ip_address_cfg_list_r16.iab_ip_address_to_add_mod_list_r16.size(), 1U);
  EXPECT_EQ(
      v1610.iab_ip_address_cfg_list_r16.iab_ip_address_to_add_mod_list_r16[0].iab_ip_address_r16.ip_v4_address_r16().to_number(),
      0x0a350302U);
}

TEST(rrc_asn1_helpers_test, iab_dci_2_5_search_space_and_availability_comb_match_ts38213_and_slot0_monitoring)
{
  asn1::rrc_nr::serving_cell_cfg_s scell;
  rrc_availability_ind_r16         avail;
  avail.ai_rnti_r16             = 0xfff0U;
  avail.dci_payload_size_ai_r16 = 16U;
  rrc_availability_combinations_per_cell_r16 pc;
  pc.per_cell_idx           = 0U;
  pc.iab_du_cell_id         = 0x002U;
  pc.position_in_dci_ai_r16 = 0U;
  pc.combinations.push_back({0U, {0U}});
  pc.combinations.push_back({1U, {7U}});
  pc.combinations.push_back({2U, {1U}});
  pc.combinations.push_back({3U, {2U}});
  avail.to_add_mod_list.push_back(std::move(pc));

  std::vector<rrc_search_space_ext_r16_dci_2_5> ss_list;
  ss_list.push_back({.search_space_id         = 3U,
                     .coreset_id_r16          = 0U,
                     .nrof_candidates_al4     = 2U,
                     .monitoring_period_slots = 20U,
                     .monitoring_slot_offset  = 2U});

  // Pre-populate base SearchSpaces 1 and 2 so we verify 1:1 array index alignment of SearchSpaceExt-r16.
  scell.init_dl_bwp_present          = true;
  scell.init_dl_bwp.pdcch_cfg_present = true;
  {
    auto& pdcch_init = scell.init_dl_bwp.pdcch_cfg.set_setup();
    asn1::rrc_nr::search_space_s ss1{};
    ss1.search_space_id = 1U;
    asn1::rrc_nr::search_space_s ss2{};
    ss2.search_space_id = 2U;
    pdcch_init.search_spaces_to_add_mod_list.push_back(ss1);
    pdcch_init.search_spaces_to_add_mod_list.push_back(ss2);
  }

  fill_asn1_serving_cell_iab_tdd(scell, std::nullopt, avail, std::nullopt, ss_list);

  // PER pack/unpack roundtrip of ServingCellConfig carrying DCI 2_5 SearchSpaceExt-r16.
  asn1::rrc_nr::serving_cell_cfg_s unpacked_scell;
  {
    byte_buffer   buf{byte_buffer::fallback_allocation_tag{}};
    asn1::bit_ref bref(buf);
    ASSERT_EQ(asn1::pack(bref, scell), asn1::OCUDUASN_SUCCESS);
    asn1::cbit_ref cbref(buf);
    ASSERT_EQ(asn1::unpack(unpacked_scell, cbref), asn1::OCUDUASN_SUCCESS);
  }

  EXPECT_FALSE(unpacked_scell.tdd_ul_dl_cfg_ded_iab_mt_r16.is_present());
  ASSERT_TRUE(unpacked_scell.pdcch_serving_cell_cfg_present);
  const auto& ai = unpacked_scell.pdcch_serving_cell_cfg.setup().availability_ind_r16->setup();
  ASSERT_EQ(ai.available_comb_to_add_mod_list_r16.size(), 1U);
  ASSERT_EQ(ai.available_comb_to_add_mod_list_r16[0].availability_combinations_r16.size(), 4U);
  EXPECT_EQ(ai.available_comb_to_add_mod_list_r16[0].availability_combinations_r16[1].res_availability_r16[0], 7U);

  const auto& pdcch = unpacked_scell.init_dl_bwp.pdcch_cfg.setup();
  ASSERT_EQ(pdcch.search_spaces_to_add_mod_list.size(), 3U);
  EXPECT_EQ(pdcch.search_spaces_to_add_mod_list[2].search_space_id, 3U);
  EXPECT_EQ(pdcch.search_spaces_to_add_mod_list[2].coreset_id, 0U);
  EXPECT_EQ(pdcch.search_spaces_to_add_mod_list[2].monitoring_slot_periodicity_and_offset.type().value,
            asn1::rrc_nr::search_space_s::monitoring_slot_periodicity_and_offset_c_::types_opts::sl20);
  EXPECT_EQ(pdcch.search_spaces_to_add_mod_list[2].monitoring_slot_periodicity_and_offset.sl20(), 2U);
  EXPECT_FALSE(pdcch.search_spaces_to_add_mod_list[2].search_space_type_present);
  // 14-bit MSB-first bitstring: 0x2000 encodes symbol 0 ("10000000000000" binary / "8000" in PER hex).
  EXPECT_EQ(pdcch.search_spaces_to_add_mod_list[2].monitoring_symbols_within_slot.to_number(), 0x2000U);
  EXPECT_EQ(pdcch.search_spaces_to_add_mod_list[2].monitoring_symbols_within_slot.to_string(), "10000000000000");

  ASSERT_TRUE(pdcch.search_spaces_to_add_mod_list_ext_r16.is_present());
  ASSERT_EQ(pdcch.search_spaces_to_add_mod_list_ext_r16->size(), 3U);
  EXPECT_FALSE((*pdcch.search_spaces_to_add_mod_list_ext_r16)[0].search_space_type_r16_present);
  EXPECT_FALSE((*pdcch.search_spaces_to_add_mod_list_ext_r16)[1].search_space_type_r16_present);
  const auto& ext = (*pdcch.search_spaces_to_add_mod_list_ext_r16)[2];
  ASSERT_TRUE(ext.search_space_type_r16_present);
  EXPECT_TRUE(ext.search_space_type_r16.common_r16.dci_format2_5_r16.nrof_candidates_iab_r16.aggregation_level4_r16_present);
  EXPECT_EQ(ext.search_space_type_r16.common_r16.dci_format2_5_r16.nrof_candidates_iab_r16.aggregation_level4_r16,
            asn1::rrc_nr::search_space_ext_r16_s::search_space_type_r16_s_::common_r16_s_::dci_format2_5_r16_s_::
                nrof_candidates_iab_r16_s_::aggregation_level4_r16_opts::n2);
}
