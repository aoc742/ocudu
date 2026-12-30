// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "apps/units/flexible_o_du/o_du_high/du_high/commands/defense_uac_remote_commands.h"
#include "du_manager_test_helpers.h"
#include "lib/du/du_high/du_manager/converters/asn1_sys_info_packer.h"
#include "ocudu/asn1/rrc_nr/bcch_dl_sch_msg.h"
#include "ocudu/asn1/rrc_nr/sys_info.h"
#include "ocudu/du/du_cell_config_helpers.h"
#include "ocudu/du/du_high/du_manager/du_configurator.h"
#include "ocudu/ran/sib/uac_barring_config.h"
#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

using namespace ocudu;
using namespace odu;

namespace {

class capturing_uac_du_configurator : public du_configurator
{
public:
  std::optional<du_param_config_request> last_req;
  bool                                   next_success = true;

  async_task<du_mac_sched_control_config_response>
  configure_ue_mac_scheduler(const du_mac_sched_control_config&) override
  {
    return launch_async([](coro_context<async_task<du_mac_sched_control_config_response>>& ctx) {
      CORO_BEGIN(ctx);
      CORO_RETURN(du_mac_sched_control_config_response{});
    });
  }

  du_param_config_response handle_sync_operator_config(const du_param_config_request& req) override
  {
    last_req = req;
    return du_param_config_response{next_success};
  }

  async_task<du_param_config_response> handle_operator_config(const du_param_config_request&, task_executor&) override
  {
    return launch_async([](coro_context<async_task<du_param_config_response>>& ctx) {
      CORO_BEGIN(ctx);
      CORO_RETURN(du_param_config_response{true});
    });
  }

  void handle_ntn_param_update(du_ntn_param_update_request) override {}
};

asn1::rrc_nr::sib1_s unpack_bcch_sib1(const byte_buffer& sib1_pdu)
{
  asn1::cbit_ref                  bref(sib1_pdu);
  asn1::rrc_nr::bcch_dl_sch_msg_s bcch_msg;
  EXPECT_EQ(asn1::unpack(bcch_msg, bref), asn1::OCUDUASN_SUCCESS);
  EXPECT_EQ(bcch_msg.msg.type(), asn1::rrc_nr::bcch_dl_sch_msg_type_c::types_opts::c1);
  EXPECT_EQ(bcch_msg.msg.c1().type(), asn1::rrc_nr::bcch_dl_sch_msg_type_c::c1_c_::types_opts::sib_type1);
  return bcch_msg.msg.c1().sib_type1();
}

} // namespace

// ============================================================================
// DEF-DDIL-003: SIB1 UAC Access-Identity Barring Encoding & Roundtrip Tests
// ============================================================================

TEST(defense_uac_sib_test, sib1_uac_barring_absent_by_default_and_roundtrips_mission_exemptions)
{
  du_cell_config cfg = config_helpers::make_default_du_cell_config();

  // Baseline: UAC barring disabled leaves uac-BarringInfo absent.
  {
    byte_buffer          buf = asn1_packer::pack_sib1(cfg);
    asn1::cbit_ref       bref(buf);
    asn1::rrc_nr::sib1_s sib1;
    ASSERT_EQ(asn1::unpack(sib1, bref), asn1::OCUDUASN_SUCCESS);
    EXPECT_FALSE(sib1.uac_barr_info_present);
  }

  // Enable Mission Priority UAC barring: bar normal UEs (factor p00, 128 s) while exempting AI 1, 2, 11-15 (mask 0x00).
  cfg.uac_barring.enabled                         = true;
  cfg.uac_barring.uac_barring_factor              = uac_barring_factor_t::p00;
  cfg.uac_barring.uac_barring_time_s              = 128;
  cfg.uac_barring.uac_barring_for_access_identity = UAC_AI_MASK_ALL_MISSION_EXEMPT;
  {
    byte_buffer          buf = asn1_packer::pack_sib1(cfg);
    asn1::cbit_ref       bref(buf);
    asn1::rrc_nr::sib1_s sib1;
    ASSERT_EQ(asn1::unpack(sib1, bref), asn1::OCUDUASN_SUCCESS);
    ASSERT_TRUE(sib1.uac_barr_info_present);
    ASSERT_EQ(sib1.uac_barr_info.uac_barr_info_set_list.size(), 1U);
    const auto& set0 = sib1.uac_barr_info.uac_barr_info_set_list[0];
    EXPECT_EQ(set0.uac_barr_factor.value, asn1::rrc_nr::uac_barr_info_set_s::uac_barr_factor_opts::p00);
    EXPECT_EQ(set0.uac_barr_time.value, asn1::rrc_nr::uac_barr_info_set_s::uac_barr_time_opts::s128);
    EXPECT_EQ(set0.uac_barr_for_access_id.to_number(), 0x00U);
    EXPECT_EQ(set0.uac_barr_for_access_id.to_string(), "0000000");

    // Default categories 3 (MO signalling) and 7 (MO data) map to set 1.
    ASSERT_EQ(sib1.uac_barr_info.uac_barr_for_common.size(), 2U);
    EXPECT_EQ(sib1.uac_barr_info.uac_barr_for_common[0].access_category, 3U);
    EXPECT_EQ(sib1.uac_barr_info.uac_barr_for_common[0].uac_barr_info_set_idx, 1U);
    EXPECT_EQ(sib1.uac_barr_info.uac_barr_for_common[1].access_category, 7U);
    EXPECT_EQ(sib1.uac_barr_info.uac_barr_for_common[1].uac_barr_info_set_idx, 1U);
  }

  // Selective multi-set policy: AI 1 & 2 barred (bits 6,5 = 1), AI 11-15 exempt (bits 4..0 = 0) => 0x60 ("1100000").
  cfg.uac_barring.info_sets = {
      uac_barring_info_set_config{.uac_barring_factor              = uac_barring_factor_t::p00,
                                  .uac_barring_time_s              = 64,
                                  .uac_barring_for_access_identity = static_cast<uint8_t>(UAC_AI_BIT_1 | UAC_AI_BIT_2)},
      uac_barring_info_set_config{.uac_barring_factor              = uac_barring_factor_t::p50,
                                  .uac_barring_time_s              = 16,
                                  .uac_barring_for_access_identity = UAC_AI_MASK_ALL_MISSION_EXEMPT},
  };
  cfg.uac_barring.per_cat_list = {
      uac_barring_per_cat_config{.access_category = 3, .uac_barring_info_set_index = 1},
      uac_barring_per_cat_config{.access_category = 7, .uac_barring_info_set_index = 2},
  };
  {
    byte_buffer          buf = asn1_packer::pack_sib1(cfg);
    asn1::cbit_ref       bref(buf);
    asn1::rrc_nr::sib1_s sib1;
    ASSERT_EQ(asn1::unpack(sib1, bref), asn1::OCUDUASN_SUCCESS);
    ASSERT_TRUE(sib1.uac_barr_info_present);
    ASSERT_EQ(sib1.uac_barr_info.uac_barr_info_set_list.size(), 2U);
    EXPECT_EQ(sib1.uac_barr_info.uac_barr_info_set_list[0].uac_barr_for_access_id.to_number(), 0x60U);
    EXPECT_EQ(sib1.uac_barr_info.uac_barr_info_set_list[0].uac_barr_for_access_id.to_string(), "1100000");
    EXPECT_EQ(sib1.uac_barr_info.uac_barr_info_set_list[1].uac_barr_factor.value,
              asn1::rrc_nr::uac_barr_info_set_s::uac_barr_factor_opts::p50);
    EXPECT_EQ(sib1.uac_barr_info.uac_barr_info_set_list[1].uac_barr_time.value,
              asn1::rrc_nr::uac_barr_info_set_s::uac_barr_time_opts::s16);
    EXPECT_EQ(sib1.uac_barr_info.uac_barr_info_set_list[1].uac_barr_for_access_id.to_number(), 0x00U);
    ASSERT_EQ(sib1.uac_barr_info.uac_barr_for_common.size(), 2U);
    EXPECT_EQ(sib1.uac_barr_info.uac_barr_for_common[1].uac_barr_info_set_idx, 2U);
  }
}

TEST(defense_uac_sib_test, du_cell_manager_dynamically_updates_and_clears_uac_barring_in_sib1)
{
  du_cell_config              cell_cfg = config_helpers::make_default_du_cell_config();
  std::vector<du_cell_config> cells{cell_cfg};
  du_manager_test_bench       bench{cells};

  // Initial SIB1 has no UAC barring.
  {
    auto sib1 = unpack_bcch_sib1(bench.cell_mng.get_sys_info(to_du_cell_index(0)).sib1);
    EXPECT_FALSE(sib1.uac_barr_info_present);
  }

  // Dynamically activate UAC barring via du_cell_param_config_request.
  du_cell_param_config_request activate_req;
  activate_req.nr_cgi                                       = cell_cfg.nr_cgi;
  activate_req.uac_barring.emplace();
  activate_req.uac_barring->enabled                         = true;
  activate_req.uac_barring->uac_barring_factor              = uac_barring_factor_t::p05;
  activate_req.uac_barring->uac_barring_time_s              = 256;
  activate_req.uac_barring->uac_barring_for_access_identity = 0x00U;

  auto res = bench.cell_mng.handle_cell_reconf_request(activate_req);
  ASSERT_TRUE(res.has_value());
  EXPECT_TRUE(res->sched_notif_required);
  EXPECT_TRUE(res->cu_notif_required);

  {
    auto sib1 = unpack_bcch_sib1(bench.cell_mng.get_sys_info(to_du_cell_index(0)).sib1);
    ASSERT_TRUE(sib1.uac_barr_info_present);
    ASSERT_EQ(sib1.uac_barr_info.uac_barr_info_set_list.size(), 1U);
    EXPECT_EQ(sib1.uac_barr_info.uac_barr_info_set_list[0].uac_barr_factor.value,
              asn1::rrc_nr::uac_barr_info_set_s::uac_barr_factor_opts::p05);
    EXPECT_EQ(sib1.uac_barr_info.uac_barr_info_set_list[0].uac_barr_time.value,
              asn1::rrc_nr::uac_barr_info_set_s::uac_barr_time_opts::s256);
    EXPECT_EQ(sib1.uac_barr_info.uac_barr_info_set_list[0].uac_barr_for_access_id.to_number(), 0x00U);
  }

  // Dynamically clear UAC barring without restarting cell.
  du_cell_param_config_request clear_req;
  clear_req.nr_cgi               = cell_cfg.nr_cgi;
  clear_req.uac_barring.emplace();
  clear_req.uac_barring->enabled = false;

  auto clear_res = bench.cell_mng.handle_cell_reconf_request(clear_req);
  ASSERT_TRUE(clear_res.has_value());
  EXPECT_TRUE(clear_res->sched_notif_required);

  {
    auto sib1 = unpack_bcch_sib1(bench.cell_mng.get_sys_info(to_du_cell_index(0)).sib1);
    EXPECT_FALSE(sib1.uac_barr_info_present);
  }
}

TEST(defense_uac_sib_test, uac_barring_set_remote_command_validates_and_dispatches)
{
  capturing_uac_du_configurator cfgtr;
  uac_barring_remote_command    cmd(cfgtr);

  EXPECT_EQ(cmd.get_name(), "uac_barring_set");

  // Valid single-cell activation with 7-bit string mask (AI 11-15 exempt).
  {
    nlohmann::json req = {{"plmn", "00101"},
                          {"nci", uint64_t{6733824}},
                          {"enabled", true},
                          {"uac_barring_factor", "p00"},
                          {"uac_barring_time_s", 64},
                          {"uac_barring_for_access_identity", "1100000"},
                          {"per_cat_list", nlohmann::json::array({3, 7})}};
    auto           res = cmd.execute(req);
    ASSERT_TRUE(res.has_value()) << res.error();
    ASSERT_TRUE(cfgtr.last_req.has_value());
    ASSERT_EQ(cfgtr.last_req->cells.size(), 1U);
    ASSERT_TRUE(cfgtr.last_req->cells[0].uac_barring.has_value());
    const auto& uac = *cfgtr.last_req->cells[0].uac_barring;
    EXPECT_TRUE(uac.enabled);
    EXPECT_EQ(uac.uac_barring_factor, uac_barring_factor_t::p00);
    EXPECT_EQ(uac.uac_barring_time_s, 64U);
    EXPECT_EQ(uac.uac_barring_for_access_identity, 0x60U);
    ASSERT_EQ(uac.per_cat_list.size(), 2U);
    EXPECT_EQ(uac.per_cat_list[0].access_category, 3U);
    EXPECT_EQ(uac.per_cat_list[1].access_category, 7U);
  }

  // Valid clear command (broadcast to all active cells).
  {
    nlohmann::json req = {{"enabled", false}};
    auto           res = cmd.execute(req);
    ASSERT_TRUE(res.has_value()) << res.error();
    ASSERT_TRUE(cfgtr.last_req.has_value());
    ASSERT_EQ(cfgtr.last_req->cells.size(), 1U);
    EXPECT_FALSE(cfgtr.last_req->cells[0].nr_cgi.has_value());
    ASSERT_TRUE(cfgtr.last_req->cells[0].uac_barring.has_value());
    EXPECT_FALSE(cfgtr.last_req->cells[0].uac_barring->enabled);
  }

  // Negative validation checks.
  EXPECT_FALSE(cmd.execute(nlohmann::json{{"uac_barring_factor", "p00"}}).has_value()); // missing 'enabled'
  EXPECT_FALSE(cmd.execute(nlohmann::json{{"enabled", true}, {"uac_barring_factor", "p99"}}).has_value());
  EXPECT_FALSE(cmd.execute(nlohmann::json{{"enabled", true}, {"uac_barring_time_s", 10}}).has_value());
  EXPECT_FALSE(cmd.execute(nlohmann::json{{"enabled", true}, {"uac_barring_for_access_identity", 128}}).has_value());
  EXPECT_FALSE(
      cmd.execute(nlohmann::json{{"enabled", true}, {"uac_barring_for_access_identity", "0001"}}).has_value());
  EXPECT_FALSE(
      cmd.execute(nlohmann::json{{"enabled", true}, {"per_cat_list", nlohmann::json::array({64})}}).has_value());
}
