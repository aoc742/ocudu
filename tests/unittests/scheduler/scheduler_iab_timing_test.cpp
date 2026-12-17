// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "tests/test_doubles/scheduler/cell_config_builder_profiles.h"
#include "tests/test_doubles/scheduler/scheduler_config_helper.h"
#include "tests/unittests/scheduler/test_utils/indication_generators.h"
#include "tests/unittests/scheduler/test_utils/scheduler_test_simulator.h"
#include "ocudu/mac/iab_mac_ce.h"
#include "ocudu/ran/du_types.h"
#include "ocudu/ran/duplex_mode.h"
#include "ocudu/scheduler/config/scheduler_expert_config_factory.h"
#include <gtest/gtest.h>
#include <optional>
#include <vector>

using namespace ocudu;

namespace {

scheduler_expert_config make_iab_timing_sched_cfg(iab_timing_alignment_mode mode,
                                                  unsigned                  min_delta_steps = 2,
                                                  unsigned                  prohibit_ms     = 200)
{
  scheduler_expert_config cfg                  = config_helpers::make_default_scheduler_expert_config();
  cfg.ue.ta_control.measurement_period         = 10;
  cfg.ue.ta_control.measurement_prohibit_period = 0;
  cfg.ue.ta_control.ta_cmd_offset_threshold    = 1;
  cfg.ue.ta_control.outlier_detection_zscore_threshold = 0.0F;
  cfg.ue.ta_control.timing_alignment_mode      = mode;
  cfg.ue.ta_control.min_delta_steps            = min_delta_steps;
  cfg.ue.ta_control.t_delta_prohibit_timer_ms  = prohibit_ms;
  return cfg;
}

class iab_timing_harness : public scheduler_test_simulator
{
public:
  explicit iab_timing_harness(iab_timing_alignment_mode mode,
                              bool                      is_iab_mt,
                              n_ta_offset               ta_off          = n_ta_offset::n25600,
                              unsigned                  min_delta_steps = 2,
                              unsigned                  prohibit_ms     = 200) :
    scheduler_test_simulator(make_iab_timing_sched_cfg(mode, min_delta_steps, prohibit_ms),
                             4,
                             subcarrier_spacing::kHz30)
  {
    params = cell_config_builder_profiles::create(duplex_mode::TDD);
    auto cell_req = sched_config_helper::make_default_sched_cell_configuration_request(params);
    cell_req.ran.ta_offset = ta_off;
    this->add_cell(cell_req);

    auto ue_req =
        sched_config_helper::create_default_sched_ue_creation_request(cell_cfg(to_du_cell_index(0)).params, {LCID_MIN_DRB});
    ue_req.ue_index      = ue_idx;
    ue_req.crnti         = to_rnti(0x4601);
    ue_req.cfg.is_iab_mt = is_iab_mt;
    this->add_ue(ue_req);
  }

  void feed_uci_ta(int ta_offset_tc)
  {
    const auto* res = last_sched_result(to_du_cell_index(0));
    if (res == nullptr) {
      return;
    }
    for (const pucch_info& pucch : res->ul.pucchs) {
      if (pucch.format() == pucch_format::FORMAT_1 and pucch.uci_bits.sr_bits != sr_nof_bits::no_sr) {
        continue;
      }
      uci_indication uci_ind{};
      uci_ind.cell_index = to_du_cell_index(0);
      uci_ind.slot_rx    = this->last_result_slot();
      uci_ind.ucis.push_back(test_helper::create_uci_indication_pdu(ue_idx, pucch));
      if (auto* f0_f1 = std::get_if<uci_indication::uci_pdu::uci_pucch_f0_or_f1_pdu>(&uci_ind.ucis[0].pdu)) {
        f0_f1->ul_sinr_dB          = 30.0F;
        f0_f1->time_advance_offset = phy_time_unit::from_units_of_Tc(ta_offset_tc);
      } else if (auto* f2_f3_f4 =
                     std::get_if<uci_indication::uci_pdu::uci_pucch_f2_or_f3_or_f4_pdu>(&uci_ind.ucis[0].pdu)) {
        f2_f3_f4->ul_sinr_dB          = 30.0F;
        f2_f3_f4->time_advance_offset = phy_time_unit::from_units_of_Tc(ta_offset_tc);
      }
      this->sched->handle_uci_indication(uci_ind);
    }
  }

  void collect_scheduled_ces(std::vector<uint16_t>& t_deltas, std::vector<uint16_t>& case7_offsets)
  {
    if (not cell_cfg(to_du_cell_index(0)).is_dl_enabled(this->last_result_slot())) {
      return;
    }
    const auto* res = last_sched_result(to_du_cell_index(0));
    if (res == nullptr) {
      return;
    }
    for (const auto& ue_grant : res->dl.ue_grants) {
      for (const auto& tb_info : ue_grant.tb_list) {
        for (const auto& lc_info : tb_info.lc_chs_to_sched) {
          if (lc_info.lcid.is_elcid()) {
            if (lc_info.lcid.to_elcid() == elcid_dl_sch_t::TIMING_DELTA) {
              t_deltas.push_back(std::get<timing_delta_ce_payload>(lc_info.ce_payload).t_delta);
            } else if (lc_info.lcid.to_elcid() == elcid_dl_sch_t::CASE7_TA_OFFSET) {
              case7_offsets.push_back(std::get<case7_ta_offset_ce_payload>(lc_info.ce_payload).t_offset_2);
            }
          }
        }
      }
    }
  }

  const du_ue_index_t      ue_idx = to_du_ue_index(0);
  cell_config_builder_params params;
};

} // namespace

TEST(scheduler_iab_timing_test, case1_iab_mt_emits_timing_delta_with_half_n_ta_offset_bias)
{
  iab_timing_harness    sim(iab_timing_alignment_mode::case1, true, n_ta_offset::n25600);
  std::vector<uint16_t> t_deltas;
  std::vector<uint16_t> case7_offsets;

  sim.push_dl_buffer_state(dl_buffer_state_indication_message{sim.ue_idx, LCID_MIN_DRB, 100000});
  for (unsigned i = 0; i < 120; ++i) {
    sim.run_slot();
    sim.collect_scheduled_ces(t_deltas, case7_offsets);
    sim.feed_uci_ta(0);
  }

  ASSERT_FALSE(t_deltas.empty());
  EXPECT_TRUE(case7_offsets.empty());
  // For n_ta_offset=25600 Tc and residual 0 Tc: (-12800 - (-17664)) / 32 = 152.
  EXPECT_EQ(t_deltas.front(), 152U);
}

TEST(scheduler_iab_timing_test, non_iab_ue_never_receives_timing_delta_or_case7_ce)
{
  iab_timing_harness    sim(iab_timing_alignment_mode::case7, false, n_ta_offset::n25600);
  std::vector<uint16_t> t_deltas;
  std::vector<uint16_t> case7_offsets;

  sim.push_dl_buffer_state(dl_buffer_state_indication_message{sim.ue_idx, LCID_MIN_DRB, 100000});
  for (unsigned i = 0; i < 120; ++i) {
    sim.run_slot();
    sim.collect_scheduled_ces(t_deltas, case7_offsets);
    sim.feed_uci_ta(2048);
  }

  EXPECT_TRUE(t_deltas.empty());
  EXPECT_TRUE(case7_offsets.empty());
}

TEST(scheduler_iab_timing_test, case6_iab_mt_uses_zero_bias_and_tc_scaled_residual)
{
  iab_timing_harness    sim(iab_timing_alignment_mode::case6, true, n_ta_offset::n25600);
  std::vector<uint16_t> t_deltas;
  std::vector<uint16_t> case7_offsets;

  sim.push_dl_buffer_state(dl_buffer_state_indication_message{sim.ue_idx, LCID_MIN_DRB, 100000});
  // Sub-TA_CMD residual (+128 Tc -> TA_CMD step = 0 at 30kHz where 1 step = 512 Tc):
  // t_delta_tc = -128 / 2 = -64 Tc -> (-64 - (-17664)) / 32 = 550.
  for (unsigned i = 0; i < 120; ++i) {
    sim.run_slot();
    sim.collect_scheduled_ces(t_deltas, case7_offsets);
    sim.feed_uci_ta(128);
  }

  ASSERT_FALSE(t_deltas.empty());
  EXPECT_TRUE(case7_offsets.empty());
  EXPECT_EQ(t_deltas.front(), 550U);
}

TEST(scheduler_iab_timing_test, case7_iab_mt_emits_both_timing_delta_and_case7_offset_and_respects_prohibit)
{
  iab_timing_harness    sim(iab_timing_alignment_mode::case7, true, n_ta_offset::n25600, 2, 200);
  std::vector<uint16_t> t_deltas;
  std::vector<uint16_t> case7_offsets;

  sim.push_dl_buffer_state(dl_buffer_state_indication_message{sim.ue_idx, LCID_MIN_DRB, 200000});
  // Run 120 slots (60 ms at 30 kHz, well within 200 ms prohibit window): should emit at most once.
  for (unsigned i = 0; i < 120; ++i) {
    sim.run_slot();
    sim.collect_scheduled_ces(t_deltas, case7_offsets);
    sim.feed_uci_ta(128);
  }

  ASSERT_EQ(t_deltas.size(), 1U);
  ASSERT_EQ(case7_offsets.size(), 1U);
  EXPECT_EQ(t_deltas.front(), 550U);
  EXPECT_EQ(case7_offsets.front(), 152U);

  // Feed a larger residual change while still inside the 200ms (= 400 slots at 30kHz) prohibit window:
  // should NOT emit a second Timing Delta yet.
  for (unsigned i = 0; i < 100; ++i) {
    sim.run_slot();
    sim.collect_scheduled_ces(t_deltas, case7_offsets);
    sim.feed_uci_ta(-128);
  }
  EXPECT_EQ(t_deltas.size(), 1U);
}

TEST(scheduler_iab_timing_test, idle_window_expires_before_sudden_skew_converges_without_dilution)
{
  // Set prohibit_ms = 50 (100 slots at 30 kHz) and measurement_period = 10 slots.
  iab_timing_harness    sim(iab_timing_alignment_mode::case6, true, n_ta_offset::n25600, 2, 50);
  std::vector<uint16_t> t_deltas;
  std::vector<uint16_t> case7_offsets;

  // Run 500 slots (~250 ms, well past the 50 ms prohibit and across dozens of idle measurement periods) with 0 Tc skew.
  // First window emits initial t_delta = 552; subsequent idle windows must expire cleanly without accumulating zeros.
  for (unsigned i = 0; i < 500; ++i) {
    if (i % 100 == 0) {
      sim.push_dl_buffer_state(dl_buffer_state_indication_message{sim.ue_idx, LCID_MIN_DRB, 100000});
    }
    sim.run_slot();
    sim.collect_scheduled_ces(t_deltas, case7_offsets);
    sim.feed_uci_ta(0);
  }
  ASSERT_EQ(t_deltas.size(), 1U);
  EXPECT_EQ(t_deltas.back(), 552U);

  // Inject a sudden sub-TA_CMD timing skew (+192 Tc -> t_delta_tc = -96 Tc -> target t_delta = 549, 3 steps from 552).
  // Without idle-window expiration, the ~400 accumulated zeros would dilute the average for hundreds of slots.
  // With idle-window expiration, t_delta must converge to exact 549 within 40 slots.
  sim.push_dl_buffer_state(dl_buffer_state_indication_message{sim.ue_idx, LCID_MIN_DRB, 100000});
  for (unsigned i = 0; i < 40; ++i) {
    sim.run_slot();
    sim.collect_scheduled_ces(t_deltas, case7_offsets);
    sim.feed_uci_ta(192);
  }

  ASSERT_EQ(t_deltas.size(), 2U);
  EXPECT_EQ(t_deltas.back(), 549U);
  EXPECT_TRUE(case7_offsets.empty());
}
