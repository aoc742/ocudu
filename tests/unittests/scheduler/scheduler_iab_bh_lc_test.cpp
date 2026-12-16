// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "tests/test_doubles/scheduler/cell_config_builder_profiles.h"
#include "tests/test_doubles/scheduler/scheduler_config_helper.h"
#include "tests/unittests/scheduler/test_utils/scheduler_test_simulator.h"
#include "ocudu/ran/du_types.h"
#include "ocudu/ran/duplex_mode.h"
#include <gtest/gtest.h>

using namespace ocudu;

class scheduler_iab_bh_lc_test : public scheduler_test_simulator, public ::testing::Test
{
protected:
  scheduler_iab_bh_lc_test() : scheduler_test_simulator(4, subcarrier_spacing::kHz30)
  {
    params = cell_config_builder_profiles::create(duplex_mode::TDD);
    this->add_cell(sched_config_helper::make_default_sched_cell_configuration_request(params));

    // Create IAB-MT UE (ue_index=0) with legacy SRB1 + DRB1 AND BH RLC channels 320 & 65855.
    auto ue_req = sched_config_helper::create_default_sched_ue_creation_request(cell_cfg(to_du_cell_index(0)).params,
                                                                                {LCID_MIN_DRB});
    ue_req.ue_index = to_du_ue_index(0);
    ue_req.crnti    = to_rnti(0x4601);

    bh_logical_channel_config bh_low{};
    bh_low.lcid     = ext_lcid_t{320};
    bh_low.lc_group = ext_lcg_id_t{10};
    bh_low.qos.emplace();
    bh_low.qos->qos.priority = qos_prio_level_t{5};
    bh_low.qos->arp_priority = arp_prio_level_t{1};

    bh_logical_channel_config bh_high{};
    bh_high.lcid     = ext_lcid_t{65855};
    bh_high.lc_group = ext_lcg_id_t{200};
    bh_high.qos.emplace();
    bh_high.qos->qos.priority = qos_prio_level_t{2};
    bh_high.qos->arp_priority = arp_prio_level_t{1};

    bh_logical_channel_config bh_lcg1{};
    bh_lcg1.lcid     = ext_lcid_t{321};
    bh_lcg1.lc_group = ext_lcg_id_t{1};
    bh_lcg1.qos.emplace();
    bh_lcg1.qos->qos.priority = qos_prio_level_t{5};
    bh_lcg1.qos->arp_priority = arp_prio_level_t{1};

    ue_req.cfg.bh_lc_config_list = {bh_low, bh_high, bh_lcg1};
    this->add_ue(ue_req);
  }

  cell_config_builder_params params;
};

TEST_F(scheduler_iab_bh_lc_test, schedules_bh_dl_elcid_and_legacy_drb_without_regression)
{
  // Enable auto UCI/CRC so UE exits fallback and receives HARQ ACKs cleanly.
  this->auto_uci = true;
  this->auto_crc = true;

  // Push BH DL buffer status for eLCID=320 and verify DL PDSCH schedules it as a BH SDU.
  sched->handle_bh_dl_buffer_state_indication(
      bh_dl_buffer_state_indication_message{to_du_ue_index(0), ext_lcid_t{320}, 200});

  bool saw_bh_dl_grant = false;
  for (unsigned slot_cnt = 0; slot_cnt < 100 and not saw_bh_dl_grant; ++slot_cnt) {
    this->run_slot();
    if (cell_cfg(to_du_cell_index(0)).is_dl_enabled(this->last_result_slot())) {
      for (const auto& ue_grant : last_sched_result(to_du_cell_index(0))->dl.ue_grants) {
        for (const auto& tb : ue_grant.tb_list) {
          for (const auto& lc : tb.lc_chs_to_sched) {
            if (lc.lcid.is_bh_sdu() and lc.lcid.to_ext_lcid() == ext_lcid_t{320} and lc.sched_bytes > 0) {
              saw_bh_dl_grant = true;
            }
          }
        }
      }
    }
  }
  EXPECT_TRUE(saw_bh_dl_grant);

  // Verify legacy DRB on the same UE still schedules normally without hitting BH assertions.
  this->push_dl_buffer_state(dl_buffer_state_indication_message{to_du_ue_index(0), LCID_MIN_DRB, 300});
  bool saw_legacy_dl_grant = false;
  for (unsigned slot_cnt = 0; slot_cnt < 100 and not saw_legacy_dl_grant; ++slot_cnt) {
    this->run_slot();
    if (cell_cfg(to_du_cell_index(0)).is_dl_enabled(this->last_result_slot())) {
      for (const auto& ue_grant : last_sched_result(to_du_cell_index(0))->dl.ue_grants) {
        for (const auto& tb : ue_grant.tb_list) {
          for (const auto& lc : tb.lc_chs_to_sched) {
            if (lc.lcid.is_sdu() and not lc.lcid.is_bh_sdu() and lc.lcid.to_lcid() == LCID_MIN_DRB and
                lc.sched_bytes > 0) {
              saw_legacy_dl_grant = true;
            }
          }
        }
      }
    }
  }
  EXPECT_TRUE(saw_legacy_dl_grant);
}

TEST_F(scheduler_iab_bh_lc_test, schedules_ul_grant_on_iab_ext_lcg_bsr_and_zeroes_unmentioned_on_trunc)
{
  this->auto_uci = true;
  this->auto_crc = true;

  // Report UL BSR for extended LCG=200 (LCG > 7).
  ul_iab_bsr_indication_message bsr_msg{};
  bsr_msg.cell_index = to_du_cell_index(0);
  bsr_msg.ue_index   = to_du_ue_index(0);
  bsr_msg.crnti      = to_rnti(0x4601);
  bsr_msg.type       = bsr_format::EXTENDED_LONG_BSR;
  bsr_msg.reported_lcgs.push_back(ul_iab_bsr_lcg_report{ext_lcg_id_t{200}, 5000});
  sched->handle_ul_iab_bsr_indication(bsr_msg);

  bool saw_ul_grant = false;
  for (unsigned slot_cnt = 0; slot_cnt < 100 and not saw_ul_grant; ++slot_cnt) {
    this->run_slot();
    if (find_ue_ul_pdcch(to_rnti(0x4601)) != nullptr) {
      saw_ul_grant = true;
    }
  }
  EXPECT_TRUE(saw_ul_grant);

  // Send Extended Long Truncated BSR mentioning only LCG=10 (0 bytes) -> LCG=200 must be zeroed.
  ul_iab_bsr_indication_message trunc_msg{};
  trunc_msg.cell_index = to_du_cell_index(0);
  trunc_msg.ue_index   = to_du_ue_index(0);
  trunc_msg.crnti      = to_rnti(0x4601);
  trunc_msg.type       = bsr_format::EXTENDED_LONG_TRUNC_BSR;
  trunc_msg.reported_lcgs.push_back(ul_iab_bsr_lcg_report{ext_lcg_id_t{10}, 0});
  sched->handle_ul_iab_bsr_indication(trunc_msg);

  // Run enough slots to drain any previously allocated HARQs; verify no new UL grants keep firing forever.
  for (unsigned slot_cnt = 0; slot_cnt < 30; ++slot_cnt) {
    this->run_slot();
  }
  unsigned grants_after_zero = 0;
  for (unsigned slot_cnt = 0; slot_cnt < 20; ++slot_cnt) {
    this->run_slot();
    if (find_ue_ul_pdcch(to_rnti(0x4601)) != nullptr) {
      ++grants_after_zero;
    }
  }
  EXPECT_EQ(grants_after_zero, 0U);
}

TEST_F(scheduler_iab_bh_lc_test, schedules_full_ul_grant_on_standard_short_bsr_for_bh_ext_lcg)
{
  this->auto_uci = true;
  this->auto_crc = true;

  // Report standard Short BSR for LCG=1 configured only as an IAB BH-RLC extended LCG (ext_lcg_id_t{1}).
  ul_bsr_indication_message sbsr_msg{};
  sbsr_msg.cell_index = to_du_cell_index(0);
  sbsr_msg.ue_index   = to_du_ue_index(0);
  sbsr_msg.crnti      = to_rnti(0x4601);
  sbsr_msg.type       = bsr_format::SHORT_BSR;
  sbsr_msg.reported_lcgs.push_back(ul_bsr_lcg_report{uint_to_lcg_id(1), 5000});
  sched->handle_ul_bsr_indication(sbsr_msg);

  unsigned max_pusch_tb_bytes = 0;
  for (unsigned slot_cnt = 0; slot_cnt < 100 and max_pusch_tb_bytes <= 512U; ++slot_cnt) {
    this->run_slot();
    for (const auto& pusch : last_sched_result(to_du_cell_index(0))->ul.puschs) {
      if (pusch.pusch_cfg.rnti == to_rnti(0x4601)) {
        max_pusch_tb_bytes = std::max(max_pusch_tb_bytes, pusch.pusch_cfg.tb_size_bytes.value());
      }
    }
  }
  EXPECT_GT(max_pusch_tb_bytes, 512U) << "Short BSR on BH ext_lcg=1 must schedule a full dynamic UL grant";
}
