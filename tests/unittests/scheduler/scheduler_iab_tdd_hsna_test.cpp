// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "tests/test_doubles/scheduler/cell_config_builder_profiles.h"
#include "tests/test_doubles/scheduler/scheduler_config_helper.h"
#include "tests/unittests/scheduler/test_utils/indication_generators.h"
#include "tests/unittests/scheduler/test_utils/scheduler_test_simulator.h"
#include "ocudu/ran/du_types.h"
#include "ocudu/ran/duplex_mode.h"
#include <gtest/gtest.h>

using namespace ocudu;

namespace {

class scheduler_iab_tdd_hsna_test : public scheduler_test_simulator, public ::testing::Test
{
protected:
  scheduler_iab_tdd_hsna_test() : scheduler_test_simulator(4, subcarrier_spacing::kHz30)
  {
    params = cell_config_builder_profiles::create(duplex_mode::TDD);
    this->add_cell(sched_config_helper::make_default_sched_cell_configuration_request(params));

    auto ue_req     = sched_config_helper::create_default_sched_ue_creation_request(cell_cfg(to_du_cell_index(0)).params,
                                                                                    {LCID_MIN_DRB});
    ue_req.ue_index = to_du_ue_index(0);
    ue_req.crnti    = to_rnti(0x4601);

    bh_logical_channel_config bh{};
    bh.lcid     = ext_lcid_t{320};
    bh.lc_group = ext_lcg_id_t{10};
    bh.qos.emplace();
    bh.qos->qos.priority = qos_prio_level_t{3};
    bh.qos->arp_priority = arp_prio_level_t{1};
    ue_req.cfg.bh_lc_config_list = {bh};

    this->add_ue(ue_req);
    this->auto_uci = true;
    this->auto_crc = true;
  }

  cell_config_builder_params params;
};

} // namespace

TEST_F(scheduler_iab_tdd_hsna_test, dci_2_5_scheduled_on_ai_rnti_and_na_slots_suppress_ue_grants)
{
  // Mark every slot as Not-Available and enable DCI 2_5 every 10 slots.
  sched_cell_iab_hsna_update hsna{};
  hsna.cell_index                  = to_du_cell_index(0);
  hsna.enabled                     = true;
  hsna.enforce_strict_soft_dci_2_5 = true;
  hsna.period_slots                = 10;
  hsna.slots.resize(10,
                    iab_hsna_slot_config{iab_hsna_resource_type::not_available,
                                         iab_hsna_resource_type::not_available,
                                         iab_hsna_resource_type::not_available});
  hsna.dci_2_5_cfg.enabled           = true;
  hsna.dci_2_5_cfg.ai_rnti           = to_rnti(0xFFF0);
  hsna.dci_2_5_cfg.payload_size_bits = 16;
  hsna.dci_2_5_cfg.field_width_bits  = 4;
  hsna.dci_2_5_cfg.period_slots      = 10;
  hsna.dci_2_5_cfg.active_ai_index   = 1;

  sched->handle_iab_hsna_config_update(hsna);
  this->push_dl_buffer_state(dl_buffer_state_indication_message{to_du_ue_index(0), LCID_MIN_DRB, 1000});

  bool     saw_dci_2_5 = false;
  unsigned ue_dl_count = 0;
  unsigned ue_ul_count = 0;
  for (unsigned s = 0; s < 40; ++s) {
    this->run_slot();
    const auto* res = last_sched_result(to_du_cell_index(0));
    if (const auto* pdcch = this->find_ue_dl_pdcch(to_rnti(0xFFF0)); pdcch != nullptr) {
      EXPECT_EQ(pdcch->dci.type(), dci_dl_rnti_config_type::ai_rnti_f2_5);
      EXPECT_EQ(pdcch->dci.as_ai_rnti_f2_5().payload_size_bits, 16U);
      ASSERT_EQ(pdcch->dci.as_ai_rnti_f2_5().ai_indices.size(), 1U);
      EXPECT_EQ(pdcch->dci.as_ai_rnti_f2_5().ai_indices[0], 1U);
      saw_dci_2_5 = true;
    }
    if (find_ue_pdsch(to_rnti(0x4601), *res) != nullptr) {
      ++ue_dl_count;
    }
    if (find_ue_pusch(to_rnti(0x4601), *res) != nullptr) {
      ++ue_ul_count;
    }
  }
  EXPECT_TRUE(saw_dci_2_5);
  EXPECT_EQ(ue_dl_count, 0U) << "NA-marked slots must suppress UE PDSCH grants";
  EXPECT_EQ(ue_ul_count, 0U) << "NA-marked slots must suppress UE PUSCH grants";

  // Switch pattern to Hard -> UE DL grant must schedule cleanly.
  hsna.slots.assign(10,
                    iab_hsna_slot_config{iab_hsna_resource_type::hard,
                                         iab_hsna_resource_type::hard,
                                         iab_hsna_resource_type::hard});
  sched->handle_iab_hsna_config_update(hsna);

  bool saw_dl_on_hard = false;
  for (unsigned s = 0; s < 60 and not saw_dl_on_hard; ++s) {
    this->run_slot();
    if (find_ue_pdsch(to_rnti(0x4601), *last_sched_result(to_du_cell_index(0))) != nullptr) {
      saw_dl_on_hard = true;
    }
  }
  EXPECT_TRUE(saw_dl_on_hard);
}

TEST_F(scheduler_iab_tdd_hsna_test, strict_soft_gating_preemptive_bsr_and_desired_guard_symbols)
{
  // Strict Soft with active_ai_index=0 (IA off) must block UE grants; active_ai_index=1 allows them.
  sched_cell_iab_hsna_update hsna{};
  hsna.cell_index                  = to_du_cell_index(0);
  hsna.enabled                     = true;
  hsna.enforce_strict_soft_dci_2_5 = true;
  hsna.period_slots                = 10;
  hsna.slots.resize(10,
                    iab_hsna_slot_config{iab_hsna_resource_type::soft,
                                         iab_hsna_resource_type::soft,
                                         iab_hsna_resource_type::soft});
  hsna.dci_2_5_cfg.enabled         = true;
  hsna.dci_2_5_cfg.active_ai_index = 0; // IA inactive
  sched->handle_iab_hsna_config_update(hsna);

  this->push_dl_buffer_state(dl_buffer_state_indication_message{to_du_ue_index(0), LCID_MIN_DRB, 800});
  for (unsigned s = 0; s < 20; ++s) {
    this->run_slot();
    EXPECT_EQ(find_ue_pdsch(to_rnti(0x4601), *last_sched_result(to_du_cell_index(0))), nullptr);
  }

  // Flip DCI 2_5 active_ai_index=1 -> Soft resources become IA and DL/Pre-BSR UL schedule.
  hsna.dci_2_5_cfg.active_ai_index = 1;
  sched->handle_iab_hsna_config_update(hsna);

  guard_symbols_ce_payload gs{};
  gs.serving_cell_id = 0;
  gs.scs             = 1;
  gs.nmb_gs          = {2, 2, 2, 2, 2, 2, 2, 2};
  sched->handle_ul_desired_guard_symbols_indication(to_du_ue_index(0), gs);

  ul_iab_bsr_indication_message pre_bsr{};
  pre_bsr.cell_index = to_du_cell_index(0);
  pre_bsr.ue_index   = to_du_ue_index(0);
  pre_bsr.crnti      = to_rnti(0x4601);
  pre_bsr.type       = bsr_format::PREEMPTIVE_BSR;
  pre_bsr.reported_lcgs.push_back(ul_iab_bsr_lcg_report{ext_lcg_id_t{10}, 2048});
  sched->handle_ul_preemptive_bsr_indication(pre_bsr);

  bool saw_dl = false;
  bool saw_ul = false;
  for (unsigned s = 0; s < 80 and (not saw_dl or not saw_ul); ++s) {
    this->run_slot();
    const auto* res = last_sched_result(to_du_cell_index(0));
    if (find_ue_pdsch(to_rnti(0x4601), *res) != nullptr) {
      saw_dl = true;
    }
    if (find_ue_pusch(to_rnti(0x4601), *res) != nullptr) {
      saw_ul = true;
    }
  }
  EXPECT_TRUE(saw_dl);
  EXPECT_TRUE(saw_ul);
}

TEST_F(scheduler_iab_tdd_hsna_test, donor_du_schedules_dci_2_5_even_when_hsna_self_gating_is_disabled)
{
  // Re-initialize cell=0 with initial DCI 2_5 config (Donor DU mode: hsna.enabled=false, dci_2_5_cfg.enabled=true).
  scheduler_test_simulator donor_sim(4, subcarrier_spacing::kHz30);
  auto                     cell_req = sched_config_helper::make_default_sched_cell_configuration_request(params);
  sched_cell_iab_hsna_update hsna_init{};
  hsna_init.cell_index                  = to_du_cell_index(0);
  hsna_init.enabled                     = false;
  hsna_init.dci_2_5_cfg.enabled         = true;
  hsna_init.dci_2_5_cfg.ai_rnti         = to_rnti(0xFFF0);
  hsna_init.dci_2_5_cfg.payload_size_bits = 16;
  hsna_init.dci_2_5_cfg.field_width_bits  = 4;
  hsna_init.dci_2_5_cfg.period_slots    = 20;
  hsna_init.dci_2_5_cfg.active_ai_index = 1;
  cell_req.iab_hsna_cfg                 = hsna_init;
  donor_sim.add_cell(cell_req);

  auto ue_req     = sched_config_helper::create_default_sched_ue_creation_request(cell_req.ran, {LCID_MIN_DRB});
  ue_req.ue_index = to_du_ue_index(0);
  ue_req.crnti    = to_rnti(0x4602);
  donor_sim.add_ue(ue_req);
  donor_sim.push_dl_buffer_state(dl_buffer_state_indication_message{to_du_ue_index(0), LCID_MIN_DRB, 1000});

  bool saw_dci_2_5 = false;
  bool saw_dl      = false;
  for (unsigned s = 0; s < 45; ++s) {
    donor_sim.run_slot();
    const auto* res = donor_sim.last_sched_result(to_du_cell_index(0));
    if (const auto* pdcch = donor_sim.find_ue_dl_pdcch(to_rnti(0xFFF0)); pdcch != nullptr) {
      EXPECT_EQ(pdcch->dci.type(), dci_dl_rnti_config_type::ai_rnti_f2_5);
      ASSERT_EQ(pdcch->dci.as_ai_rnti_f2_5().ai_indices.size(), 1U);
      EXPECT_EQ(pdcch->dci.as_ai_rnti_f2_5().ai_indices[0], 1U);
      saw_dci_2_5 = true;
    }
    if (find_ue_pdsch(to_rnti(0x4602), *res) != nullptr) {
      saw_dl = true;
    }
  }
  EXPECT_TRUE(saw_dci_2_5);
  EXPECT_TRUE(saw_dl);
}

TEST_F(scheduler_iab_tdd_hsna_test, hard_dl_schedules_hard_ul_via_k2_fallback_for_fallback_and_connected_ues)
{
  // Replicate child IAB-DU H/S/NA mask on 6D-1F-3U (period 20):
  // [0..9]=NA, [10,11,12]=Hard DL, [13,14,15]=Soft DL (blocked with strict_soft + dci_2_5=false),
  // [16]=NA, [17,18]=Hard UL, [19]=Soft UL (blocked).
  // DL slots 10,11,12 have empty common_pusch_td_res_indices() in DL-heavy TDD and must schedule Hard UL [17,18] via
  // k2={5,6,7} fallback for both fallback-mode UEs (SR) and connected-mode UEs (BSR).
  scheduler_test_sim_config sim_cfg;
  sim_cfg.tx_rx_delay = 4;
  sim_cfg.max_scs     = subcarrier_spacing::kHz30;
  sim_cfg.start_slot  = slot_point(1, 0);
  sim_cfg.auto_uci    = true;
  sim_cfg.auto_crc    = true;
  scheduler_test_simulator hsna_sim(sim_cfg);

  auto                       tdd_params = cell_config_builder_profiles::create(duplex_mode::TDD);
  auto                       cell_req   = sched_config_helper::make_default_sched_cell_configuration_request(tdd_params);
  sched_cell_iab_hsna_update hsna{};
  hsna.cell_index                  = to_du_cell_index(0);
  hsna.enabled                     = true;
  hsna.enforce_strict_soft_dci_2_5 = true;
  hsna.period_slots                = 20;
  hsna.slots.resize(20,
                    iab_hsna_slot_config{iab_hsna_resource_type::not_available,
                                         iab_hsna_resource_type::not_available,
                                         iab_hsna_resource_type::not_available});
  for (unsigned s : {10U, 11U, 12U, 17U, 18U}) {
    hsna.slots[s] = iab_hsna_slot_config{
        iab_hsna_resource_type::hard, iab_hsna_resource_type::hard, iab_hsna_resource_type::hard};
  }
  for (unsigned s : {13U, 14U, 15U, 19U}) {
    hsna.slots[s] = iab_hsna_slot_config{
        iab_hsna_resource_type::soft, iab_hsna_resource_type::soft, iab_hsna_resource_type::soft};
  }
  hsna.dci_2_5_cfg.enabled = false;
  cell_req.iab_hsna_cfg    = hsna;
  hsna_sim.add_cell(cell_req);

  // 1) Fallback-mode UE triggered by SR on PUCCH.
  auto fb_ue_req                                                = sched_config_helper::create_default_sched_ue_creation_request(cell_req.ran, {});
  fb_ue_req.ue_index                                            = to_du_ue_index(0);
  fb_ue_req.crnti                                               = to_rnti(0x4601);
  fb_ue_req.starts_in_fallback                                  = true;
  fb_ue_req.ul_ccch_slot_rx                                     = slot_point(1, 17);
  fb_ue_req.cfg.cells->at(0).ded->rrm.pucch.sr_offset           = 17;
  fb_ue_req.cfg.cells->at(0).ded->init_bwp().ul.pucch.sr_offset = 17;
  hsna_sim.add_ue(fb_ue_req, /*config_applied=*/false);

  bool saw_fb_pdcch = false;
  bool saw_fb_ul    = false;
  bool sent_fb_sr   = false;
  for (unsigned s = 0; s < 120 and not saw_fb_ul; ++s) {
    hsna_sim.run_slot();
    const auto* res = hsna_sim.last_sched_result(to_du_cell_index(0));
    if (res == nullptr) {
      continue;
    }
    const slot_point sl = hsna_sim.last_result_slot();
    if (not sent_fb_sr) {
      for (const pucch_info& pucch : res->ul.pucchs) {
        if (pucch.crnti == to_rnti(0x4601) and pucch.uci_bits.sr_bits != sr_nof_bits::no_sr) {
          uci_indication uci;
          uci.cell_index = to_du_cell_index(0);
          uci.slot_rx    = sl;
          auto pdu       = test_helper::create_uci_indication_pdu(to_du_ue_index(0), pucch);
          if (std::holds_alternative<uci_indication::uci_pdu::uci_pucch_f0_or_f1_pdu>(pdu.pdu)) {
            auto& f01 = std::get<uci_indication::uci_pdu::uci_pucch_f0_or_f1_pdu>(pdu.pdu);
            if (not f01.harqs.empty()) {
              f01.harqs[0] = mac_harq_ack_report_status::ack;
            }
            f01.sr_detected = true;
            sent_fb_sr      = true;
            uci.ucis.push_back(pdu);
            hsna_sim.sched->handle_uci_indication(uci);
            break;
          }
        }
      }
    }
    if (hsna_sim.find_ue_ul_pdcch(to_rnti(0x4601)) != nullptr) {
      const unsigned mod20 = sl.count() % 20U;
      EXPECT_TRUE(mod20 >= 10U and mod20 <= 12U) << "Fallback UL PDCCH scheduled on non-Hard-DL slot " << sl.count();
      saw_fb_pdcch = true;
    }
    if (find_ue_pusch(to_rnti(0x4601), *res) != nullptr) {
      const unsigned mod20 = sl.count() % 20U;
      EXPECT_TRUE(mod20 == 17U or mod20 == 18U) << "Fallback PUSCH scheduled on non-Hard-UL slot " << sl.count();
      saw_fb_ul = true;
    }
  }
  EXPECT_TRUE(sent_fb_sr);
  EXPECT_TRUE(saw_fb_pdcch);
  EXPECT_TRUE(saw_fb_ul);

  // 2) Connected-mode UE triggered by UL BSR.
  auto conn_ue_req               = sched_config_helper::create_default_sched_ue_creation_request(cell_req.ran, {LCID_MIN_DRB});
  conn_ue_req.ue_index           = to_du_ue_index(1);
  conn_ue_req.crnti              = to_rnti(0x4602);
  conn_ue_req.starts_in_fallback = false;
  hsna_sim.add_ue(conn_ue_req);

  ul_bsr_indication_message bsr{};
  bsr.cell_index = to_du_cell_index(0);
  bsr.ue_index   = to_du_ue_index(1);
  bsr.crnti      = to_rnti(0x4602);
  bsr.type       = bsr_format::SHORT_BSR;
  bsr.reported_lcgs.push_back(ul_bsr_lcg_report{uint_to_lcg_id(0), 2048});
  hsna_sim.push_bsr(bsr);

  bool saw_conn_pdcch = false;
  bool saw_conn_ul    = false;
  for (unsigned s = 0; s < 120 and not saw_conn_ul; ++s) {
    hsna_sim.run_slot();
    const auto* res = hsna_sim.last_sched_result(to_du_cell_index(0));
    if (res == nullptr) {
      continue;
    }
    const slot_point sl = hsna_sim.last_result_slot();
    if (hsna_sim.find_ue_ul_pdcch(to_rnti(0x4602)) != nullptr) {
      const unsigned mod20 = sl.count() % 20U;
      EXPECT_TRUE(mod20 >= 10U and mod20 <= 12U) << "Connected UL PDCCH scheduled on non-Hard-DL slot " << sl.count();
      saw_conn_pdcch = true;
    }
    if (find_ue_pusch(to_rnti(0x4602), *res) != nullptr) {
      const unsigned mod20 = sl.count() % 20U;
      EXPECT_TRUE(mod20 == 17U or mod20 == 18U) << "Connected PUSCH scheduled on non-Hard-UL slot " << sl.count();
      saw_conn_ul = true;
    }
  }
  EXPECT_TRUE(saw_conn_pdcch);
  EXPECT_TRUE(saw_conn_ul);
}

TEST_F(scheduler_iab_tdd_hsna_test, band_n78_ssb_coreset0_dur3_schedules_dci_2_5_on_slot_offset_2)
{
  // Band n78 Case C places SSB#0 at symbols [2,6) on slot 0 and SIB1 on slot % 40 == 1, both colliding with CORESET#0
  // (dur=3 symbols [0,3)) when slot_offset=0 or 1. Verify slot_offset=2 schedules DCI 2_5 cleanly at slot % 20 == 2.
  cell_config_builder_params n78_params = cell_config_builder_profiles::create(duplex_mode::TDD);
  n78_params.dl_carrier.band            = nr_band::n78;
  n78_params.dl_carrier.arfcn_f_ref     = 632628;
  n78_params.dl_carrier.carrier_bw      = bs_channel_bandwidth::MHz20;
  n78_params.scs_common                 = subcarrier_spacing::kHz30;
  n78_params.cs0_index                  = coreset0_index{6};
  n78_params.ss0_index                  = 0;
  n78_params.offset_to_point_a.reset();
  n78_params.k_ssb.reset();
  n78_params.auto_derive_params();

  scheduler_test_sim_config sim_cfg;
  sim_cfg.tx_rx_delay = 4;
  sim_cfg.max_scs     = subcarrier_spacing::kHz30;
  sim_cfg.start_slot  = slot_point(1, 0);
  scheduler_test_simulator sim_n78(sim_cfg);

  auto cell_req = sched_config_helper::make_default_sched_cell_configuration_request(n78_params);
  cell_req.ran.ssb_cfg.ssb_period        = ssb_periodicity::ms10;
  sched_cell_iab_hsna_update hsna_init{};
  hsna_init.cell_index                  = to_du_cell_index(0);
  hsna_init.enabled                     = false;
  hsna_init.dci_2_5_cfg.enabled         = true;
  hsna_init.dci_2_5_cfg.ai_rnti         = to_rnti(0xFFF0);
  hsna_init.dci_2_5_cfg.payload_size_bits = 16;
  hsna_init.dci_2_5_cfg.field_width_bits  = 4;
  hsna_init.dci_2_5_cfg.period_slots    = 20;
  hsna_init.dci_2_5_cfg.slot_offset     = 2;
  hsna_init.dci_2_5_cfg.active_ai_index = 1;
  cell_req.iab_hsna_cfg                 = hsna_init;
  sim_n78.add_cell(cell_req);

  unsigned dci_hits = 0;
  for (unsigned s = 0; s < 45; ++s) {
    sim_n78.run_slot();
    if (const auto* pdcch = sim_n78.find_ue_dl_pdcch(to_rnti(0xFFF0)); pdcch != nullptr) {
      EXPECT_EQ(sim_n78.last_result_slot().count() % 20U, 2U);
      ++dci_hits;
    }
  }
  EXPECT_GE(dci_hits, 2U);
}

TEST_F(scheduler_iab_tdd_hsna_test, guard_symbols_switching_slot_preserves_tdra_and_tbs_agreement)
{
  // TDD switching slot with short special/partial TDRA rows available: verify guard symbols trims via TDRA selection
  // (never post-TDRA mutation), so PDSCH/PUSCH symbols match DCI TDRA index and HARQ ReTx succeeds.
  sched_cell_iab_hsna_update hsna{};
  hsna.cell_index                  = to_du_cell_index(0);
  hsna.enabled                     = true;
  hsna.enforce_strict_soft_dci_2_5 = false;
  hsna.period_slots                = 20;
  // Slots 0..5 DL (5 = switching DL before NA slot 6), Slot 6 NA, Slots 7..19 Hard (so 10..15 are normal gs=0 slots).
  for (unsigned i = 0; i < 20; ++i) {
    if (i == 6U) {
      hsna.slots.push_back(iab_hsna_slot_config{
          iab_hsna_resource_type::not_available, iab_hsna_resource_type::not_available, iab_hsna_resource_type::not_available});
    } else {
      hsna.slots.push_back(
          iab_hsna_slot_config{iab_hsna_resource_type::hard, iab_hsna_resource_type::hard, iab_hsna_resource_type::hard});
    }
  }
  sched->handle_iab_hsna_config_update(hsna);

  guard_symbols_ce_payload gs{};
  gs.serving_cell_id = 0;
  gs.scs             = 1;
  gs.nmb_gs          = {2, 2, 2, 2, 2, 2, 2, 2};
  sched->handle_ul_desired_guard_symbols_indication(to_du_ue_index(0), gs);

  this->push_dl_buffer_state(dl_buffer_state_indication_message{to_du_ue_index(0), LCID_MIN_DRB, 500000});
  const auto& pdsch_td_list = cell_cfg(to_du_cell_index(0))
                                  .params.dl_cfg_common.init_dl_bwp.pdsch_common.pdsch_td_alloc_list;

  bool                        saw_switching_dl                 = false;
  bool                        saw_switching_retx_on_normal     = false;
  bool                        verified_dl                      = false;
  std::optional<unsigned>     switching_newtx_symbols;
  std::optional<units::bytes> switching_newtx_tbs;
  std::optional<uint8_t>      switching_newtx_harq;

  // NACK HARQ feedback once the switching-slot NewTx is scheduled so ReTx runs on a normal (gs == 0) DL slot.
  this->register_uci_handler([&](uci_indication& uci_ind) {
    if (!switching_newtx_harq.has_value() || saw_switching_retx_on_normal) {
      return;
    }
    for (auto& pdu : uci_ind.ucis) {
      if (auto* f01 = std::get_if<uci_indication::uci_pdu::uci_pucch_f0_or_f1_pdu>(&pdu.pdu)) {
        for (auto& bit : f01->harqs) {
          if (bit == mac_harq_ack_report_status::ack) {
            bit = mac_harq_ack_report_status::nack;
          }
        }
      } else if (auto* f234 = std::get_if<uci_indication::uci_pdu::uci_pucch_f2_or_f3_or_f4_pdu>(&pdu.pdu)) {
        for (auto& bit : f234->harqs) {
          if (bit == mac_harq_ack_report_status::ack) {
            bit = mac_harq_ack_report_status::nack;
          }
        }
      }
    }
  });

  for (unsigned s = 0; s < 40; ++s) {
    this->run_slot();
    const auto*      res = last_sched_result(to_du_cell_index(0));
    const slot_point sl  = last_result_slot();
    if (const dl_msg_alloc* pdsch = find_ue_pdsch(to_rnti(0x4601), *res); pdsch != nullptr) {
      const auto* pdcch = find_ue_dl_pdcch(to_rnti(0x4601));
      ASSERT_NE(pdcch, nullptr);
      const unsigned td_idx = pdcch->dci.type() == dci_dl_rnti_config_type::c_rnti_f1_0
                                  ? pdcch->dci.as_c_rnti_f1_0().time_resource
                                  : pdcch->dci.as_c_rnti_f1_1().time_resource;
      ASSERT_LT(td_idx, pdsch_td_list.size());
      EXPECT_EQ(pdsch->pdsch_cfg.symbols, pdsch_td_list[td_idx].symbols);
      if (sl.count() % 20U == 5U) {
        EXPECT_LE(pdsch->pdsch_cfg.symbols.stop(), 12U);
        saw_switching_dl = true;
        if (!switching_newtx_harq.has_value() && pdsch->pdsch_cfg.codewords[0].new_data) {
          switching_newtx_harq    = static_cast<uint8_t>(pdsch->pdsch_cfg.harq_id);
          switching_newtx_symbols = pdsch->pdsch_cfg.symbols.length();
          switching_newtx_tbs     = pdsch->pdsch_cfg.codewords[0].tb_size_bytes;
        }
      } else if (switching_newtx_harq.has_value() &&
                 static_cast<uint8_t>(pdsch->pdsch_cfg.harq_id) == *switching_newtx_harq &&
                 !pdsch->pdsch_cfg.codewords[0].new_data) {
        EXPECT_EQ(pdsch->pdsch_cfg.symbols.length(), *switching_newtx_symbols);
        EXPECT_EQ(pdsch->pdsch_cfg.codewords[0].tb_size_bytes, *switching_newtx_tbs);
        saw_switching_retx_on_normal = true;
      }
      verified_dl = true;
    }
  }
  EXPECT_TRUE(verified_dl);
  EXPECT_TRUE(saw_switching_dl);
  EXPECT_TRUE(saw_switching_retx_on_normal);
}

TEST_F(scheduler_iab_tdd_hsna_test, common_and_uci_schedulers_skip_iab_na_slots)
{
  // Mark slots 8 and 9 (TDD UL slots) as Not-Available and verify PUCCH SR/UCI is never emitted on them.
  sched_cell_iab_hsna_update hsna{};
  hsna.cell_index   = to_du_cell_index(0);
  hsna.enabled      = true;
  hsna.period_slots = 10;
  for (unsigned i = 0; i < 10; ++i) {
    if (i >= 8U) {
      hsna.slots.push_back(iab_hsna_slot_config{
          iab_hsna_resource_type::not_available, iab_hsna_resource_type::not_available, iab_hsna_resource_type::not_available});
    } else {
      hsna.slots.push_back(
          iab_hsna_slot_config{iab_hsna_resource_type::hard, iab_hsna_resource_type::hard, iab_hsna_resource_type::hard});
    }
  }
  sched->handle_iab_hsna_config_update(hsna);

  for (unsigned s = 0; s < 30; ++s) {
    this->run_slot();
    const auto* res = last_sched_result(to_du_cell_index(0));
    if (res != nullptr && (last_result_slot().count() % 10U) >= 8U) {
      EXPECT_TRUE(res->ul.pucchs.empty());
    }
  }
}
