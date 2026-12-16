// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "du_manager_test_helpers.h"
#include "lib/du/du_high/du_manager/converters/asn1_sys_info_packer.h"
#include "ocudu/asn1/rrc_nr/bcch_dl_sch_msg.h"
#include "ocudu/du/du_cell_config_helpers.h"
#include "tests/ocudu_test_requirements.h"
#include "ocudu/adt/format.h"
#include "ocudu/asn1/rrc_nr/sys_info.h"
#include "ocudu/ran/sib/system_info_config.h"
#include <chrono>
#include <gtest/gtest.h>
#include <string>

using namespace ocudu;
using namespace odu;

TEST(srs_sib19_test, make_asn1_rrc_cell_sib19_buffer)
{
  OCUDU_TEST_REQUIREMENTS("DU-NTN-SI-1");

  sib19_info sib19;
  sib19.ntn_cfg.emplace();
  sib19.ntn_cfg->cell_specific_koffset.emplace(std::chrono::milliseconds(260));
  sib19.ntn_cfg->ephemeris_info.emplace();
  std::get<ecef_coordinates_t>(sib19.ntn_cfg->ephemeris_info.value()).position_x  = 1 * 1.3;
  std::get<ecef_coordinates_t>(sib19.ntn_cfg->ephemeris_info.value()).position_y  = 2 * 1.3;
  std::get<ecef_coordinates_t>(sib19.ntn_cfg->ephemeris_info.value()).position_z  = 3 * 1.3;
  std::get<ecef_coordinates_t>(sib19.ntn_cfg->ephemeris_info.value()).velocity_vx = 4 * 0.06;
  std::get<ecef_coordinates_t>(sib19.ntn_cfg->ephemeris_info.value()).velocity_vy = 5 * 0.06;
  std::get<ecef_coordinates_t>(sib19.ntn_cfg->ephemeris_info.value()).velocity_vz = 6 * 0.06;
  // Call the function being tested
  std::string js_str;
  auto        buf = asn1_packer::pack_sib19(sib19, &js_str);

  // Check that the buffer is not empty
  EXPECT_FALSE(buf.empty());

  // Check that the JSON string is not empty
  EXPECT_FALSE(js_str.empty());

  // Decode the buffer to verify its contents
  asn1::cbit_ref            bref(buf);
  asn1::rrc_nr::sib19_r17_s sib19_decoded;
  asn1::OCUDUASN_CODE       ret = asn1::unpack(sib19_decoded, bref);
  EXPECT_EQ(ret, asn1::OCUDUASN_SUCCESS);

  // Check that the decoded SIB19 matches the SIB19 configuration used in the test
  EXPECT_TRUE(sib19_decoded.ntn_cfg_r17_present);
  EXPECT_EQ(sib19_decoded.ntn_cfg_r17.cell_specific_koffset_r17, sib19.ntn_cfg->cell_specific_koffset->count());
  EXPECT_TRUE(sib19_decoded.ntn_cfg_r17.ephemeris_info_r17_present);
  EXPECT_EQ(sib19_decoded.ntn_cfg_r17.ephemeris_info_r17.position_velocity_r17().position_x_r17,
            std::get<ecef_coordinates_t>(sib19.ntn_cfg->ephemeris_info.value()).position_x / 1.3);
}

TEST(sib1_iab_test, sib1_encodes_iab_support_mobile_iab_and_barring)
{
  du_cell_config cfg = config_helpers::make_default_du_cell_config();

  // Baseline legacy cell: no IAB flags set.
  {
    byte_buffer         buf = asn1_packer::pack_sib1(cfg);
    asn1::cbit_ref      bref(buf);
    asn1::rrc_nr::sib1_s sib1;
    ASSERT_EQ(asn1::unpack(sib1, bref), asn1::OCUDUASN_SUCCESS);
    EXPECT_FALSE(sib1.cell_access_related_info.plmn_id_info_list[0].iab_support_r16_present);
    EXPECT_FALSE(sib1.cell_access_related_info.plmn_id_info_list[0].mobile_iab_support_r18_present);
    EXPECT_FALSE(sib1.non_crit_ext_present);
  }

  // Enabled IAB + Mobile-IAB + mobileIAB-Cell without barring.
  cfg.iab.iab_support        = true;
  cfg.iab.mobile_iab_support = true;
  cfg.iab.mobile_iab_cell    = true;
  {
    byte_buffer         buf = asn1_packer::pack_sib1(cfg);
    asn1::cbit_ref      bref(buf);
    asn1::rrc_nr::sib1_s sib1;
    ASSERT_EQ(asn1::unpack(sib1, bref), asn1::OCUDUASN_SUCCESS);
    EXPECT_TRUE(sib1.cell_access_related_info.plmn_id_info_list[0].iab_support_r16_present);
    EXPECT_TRUE(sib1.cell_access_related_info.plmn_id_info_list[0].mobile_iab_support_r18_present);
    ASSERT_TRUE(sib1.non_crit_ext_present);
    const auto& v1800 = sib1.non_crit_ext.non_crit_ext.non_crit_ext.non_crit_ext.non_crit_ext;
    EXPECT_TRUE(v1800.mobile_iab_cell_r18_present);
  }

  // Barred IAB / Mobile-IAB suppresses SIB1 presence flags.
  cfg.iab.iab_barred        = true;
  cfg.iab.mobile_iab_barred = true;
  {
    byte_buffer         buf = asn1_packer::pack_sib1(cfg);
    asn1::cbit_ref      bref(buf);
    asn1::rrc_nr::sib1_s sib1;
    ASSERT_EQ(asn1::unpack(sib1, bref), asn1::OCUDUASN_SUCCESS);
    EXPECT_FALSE(sib1.cell_access_related_info.plmn_id_info_list[0].iab_support_r16_present);
    EXPECT_FALSE(sib1.cell_access_related_info.plmn_id_info_list[0].mobile_iab_support_r18_present);
    EXPECT_FALSE(sib1.non_crit_ext.non_crit_ext.non_crit_ext.non_crit_ext.non_crit_ext.mobile_iab_cell_r18_present);
  }
}

TEST(sib1_iab_test, du_cell_manager_handle_iab_barring_update_repacks_sib1)
{
  du_cell_config cell_cfg      = config_helpers::make_default_du_cell_config();
  cell_cfg.iab.iab_support        = true;
  cell_cfg.iab.mobile_iab_support = true;
  cell_cfg.iab.mobile_iab_cell    = true;
  std::vector<du_cell_config> cells{cell_cfg};
  du_manager_test_bench       bench{cells};

  auto unpack_sib1 = [&bench]() {
    const auto&                    si = bench.cell_mng.get_sys_info(to_du_cell_index(0));
    asn1::cbit_ref                 bref(si.sib1);
    asn1::rrc_nr::bcch_dl_sch_msg_s bcch_msg;
    EXPECT_EQ(asn1::unpack(bcch_msg, bref), asn1::OCUDUASN_SUCCESS);
    EXPECT_EQ(bcch_msg.msg.type(), asn1::rrc_nr::bcch_dl_sch_msg_type_c::types_opts::c1);
    EXPECT_EQ(bcch_msg.msg.c1().type(), asn1::rrc_nr::bcch_dl_sch_msg_type_c::c1_c_::types_opts::sib_type1);
    return bcch_msg.msg.c1().sib_type1();
  };

  {
    auto sib1 = unpack_sib1();
    EXPECT_TRUE(sib1.cell_access_related_info.plmn_id_info_list[0].iab_support_r16_present);
    EXPECT_TRUE(sib1.cell_access_related_info.plmn_id_info_list[0].mobile_iab_support_r18_present);
  }

  bench.cell_mng.handle_iab_barring_update(to_du_cell_index(0), true, std::nullopt);
  {
    auto sib1 = unpack_sib1();
    EXPECT_FALSE(sib1.cell_access_related_info.plmn_id_info_list[0].iab_support_r16_present);
    EXPECT_TRUE(sib1.cell_access_related_info.plmn_id_info_list[0].mobile_iab_support_r18_present);
  }

  bench.cell_mng.handle_iab_barring_update(to_du_cell_index(0), std::nullopt, true);
  {
    auto sib1 = unpack_sib1();
    EXPECT_FALSE(sib1.cell_access_related_info.plmn_id_info_list[0].iab_support_r16_present);
    EXPECT_FALSE(sib1.cell_access_related_info.plmn_id_info_list[0].mobile_iab_support_r18_present);
  }

  bench.cell_mng.handle_iab_barring_update(to_du_cell_index(0), false, false);
  {
    auto sib1 = unpack_sib1();
    EXPECT_TRUE(sib1.cell_access_related_info.plmn_id_info_list[0].iab_support_r16_present);
    EXPECT_TRUE(sib1.cell_access_related_info.plmn_id_info_list[0].mobile_iab_support_r18_present);
  }
}
