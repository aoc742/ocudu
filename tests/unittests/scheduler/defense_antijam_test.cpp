// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "apps/units/flexible_o_du/o_du_high/du_high/commands/defense_antijam_remote_commands.h"
#include "lib/scheduler/antijam/antijam_controller.h"
#include "lib/scheduler/antijam/escape_channel_controller.h"
#include "lib/scheduler/antijam/ul_interference_monitor.h"
#include "lib/scheduler/cell/resource_grid.h"
#include "lib/scheduler/pucch_scheduling/pucch_collision_manager.h"
#include "lib/scheduler/ue_context/ue_channel_state_manager.h"
#include "lib/scheduler/ue_context/ue_link_adaptation_controller.h"
#include "nlohmann/json.hpp"
#include "test_utils/config_generators.h"
#include "test_utils/indication_generators.h"
#include "test_utils/result_test_helpers.h"
#include "test_utils/scheduler_test_simulator.h"
#include "tests/ocudu_test_requirements.h"
#include "tests/test_doubles/scheduler/cell_config_builder_profiles.h"
#include "tests/test_doubles/scheduler/scheduler_config_helper.h"
#include "ocudu/scheduler/config/scheduler_expert_config_factory.h"
#include "ocudu/scheduler/defense_antijam.h"
#include <gtest/gtest.h>
#include <limits>
#include <vector>

#ifdef OCUDU_TEST_HAS_ZEROMQ
#include "lib/radio/zmq/radio_session_zmq_impl.h"
#include "ocudu/radio/capabilities/radio_rx_frequency_control.h"
#include "ocudu/radio/capabilities/radio_tx_frequency_control.h"
#include "ocudu/radio/radio_factory.h"
#include "ocudu/support/executors/inline_task_executor.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

using namespace ocudu;

namespace {

std::vector<float> make_power_vec(unsigned nof_prbs, float floor_dbm)
{
  return std::vector<float>(nof_prbs, floor_dbm);
}

#ifdef OCUDU_TEST_HAS_ZEROMQ
class dummy_radio_event_notifier final : public radio_event_notifier
{
public:
  void on_radio_rt_event(const event_description& description) override { (void)description; }
};

class zmq_ru_center_freq_adapter final : public ru_center_frequency_controller
{
public:
  zmq_ru_center_freq_adapter(radio_tx_frequency_control* tx_ctrl_, radio_rx_frequency_control* rx_ctrl_) :
    tx_ctrl(tx_ctrl_), rx_ctrl(rx_ctrl_)
  {
  }

  bool set_tx_center_frequency(unsigned sector_id, double center_freq_Hz) override
  {
    return tx_ctrl != nullptr and tx_ctrl->set_tx_freq(sector_id, center_freq_Hz);
  }

  bool set_rx_center_frequency(unsigned sector_id, double center_freq_Hz) override
  {
    return rx_ctrl != nullptr and rx_ctrl->set_rx_freq(sector_id, center_freq_Hz);
  }

private:
  radio_tx_frequency_control* tx_ctrl;
  radio_rx_frequency_control* rx_ctrl;
};

int reserve_ephemeral_tcp_port()
{
  int fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0) {
    return -1;
  }
  sockaddr_in addr{};
  addr.sin_family      = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  addr.sin_port        = 0;
  if (::bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
    ::close(fd);
    return -1;
  }
  socklen_t len = sizeof(addr);
  if (::getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &len) != 0) {
    ::close(fd);
    return -1;
  }
  const int port = ntohs(addr.sin_port);
  ::close(fd);
  return port;
}
#endif

} // namespace

// ============================================================================
// DEF-AJ-001: Real-Time Per-PRB UL Interference & Jammer Monitor
// ============================================================================

TEST(defense_antijam_test, def_aj_001_narrowband_spike_and_baseline_freeze)
{
  OCUDU_TEST_REQUIREMENTS("DEF-AJ-001");

  ul_interference_monitor_config cfg;
  cfg.nof_prbs                = 52U;
  cfg.initial_noise_floor_dbm = -110.0F;
  cfg.ema_alpha               = 0.1F;
  cfg.jam_threshold_db        = 12.0F;
  cfg.clear_threshold_db      = 6.0F;
  cfg.detect_slots            = 4U;
  cfg.clear_slots             = 5U;
  cfg.wideband_threshold_ratio = 0.40F;

  ul_interference_monitor mon(cfg);
  ASSERT_EQ(mon.state(), jammer_state::clean);
  ASSERT_TRUE(mon.jammed_prb_mask().none());

  // Feed clean background slots slightly higher than initial floor (-108 dBm); EMA should adapt smoothly.
  slot_point sl(1, 0);
  auto       clean_pwr = make_power_vec(52U, -108.0F);
  for (unsigned i = 0; i != 10U; ++i) {
    mon.observe_prb_power(sl++, clean_pwr);
  }
  EXPECT_EQ(mon.state(), jammer_state::clean);
  const float baseline_before = mon.prb_baseline_noise_dbm(20U);
  EXPECT_GT(baseline_before, -110.0F);
  EXPECT_LT(baseline_before, -107.9F);

  // Inject narrowband jammer on PRBs 20..23 (+20 dB above baseline) for detect_slots - 1 slots -> not yet notched.
  auto jammed_pwr = clean_pwr;
  for (unsigned p = 20U; p <= 23U; ++p) {
    jammed_pwr[p] = baseline_before + 20.0F;
  }
  for (unsigned i = 0; i != cfg.detect_slots - 1U; ++i) {
    mon.observe_prb_power(sl++, jammed_pwr);
    EXPECT_EQ(mon.state(), jammer_state::clean);
    EXPECT_TRUE(mon.jammed_prb_mask().none());
  }

  // On the detect_slots-th consecutive slot, PRBs 20..23 are flagged jammed and state becomes narrowband_jamming.
  mon.observe_prb_power(sl++, jammed_pwr);
  EXPECT_EQ(mon.state(), jammer_state::narrowband_jamming);
  EXPECT_EQ(mon.jammed_prb_mask().count(), 4U);
  for (unsigned p = 20U; p <= 23U; ++p) {
    EXPECT_TRUE(mon.jammed_prb_mask().test(p));
    // Baseline EMA must remain frozen while jammed.
    EXPECT_FLOAT_EQ(mon.prb_baseline_noise_dbm(p), baseline_before);
  }
  EXPECT_EQ(mon.total_jam_events(), 4U);

  // Verify lock-free snapshot matches monitor state.
  const ul_interference_snapshot snap = mon.get_snapshot();
  EXPECT_EQ(snap.state, jammer_state::narrowband_jamming);
  EXPECT_EQ(snap.jammed_mask.count(), 4U);
  EXPECT_EQ(snap.total_jam_events, 4U);
}

TEST(defense_antijam_test, def_aj_001_hysteresis_clearance_prevents_oscillation)
{
  OCUDU_TEST_REQUIREMENTS("DEF-AJ-001");

  ul_interference_monitor_config cfg;
  cfg.nof_prbs                = 52U;
  cfg.initial_noise_floor_dbm = -110.0F;
  cfg.ema_alpha               = 0.05F;
  cfg.jam_threshold_db        = 12.0F;
  cfg.clear_threshold_db      = 6.0F;
  cfg.detect_slots            = 3U;
  cfg.clear_slots             = 5U;

  ul_interference_monitor mon(cfg);
  slot_point              sl(1, 0);

  auto pwr = make_power_vec(52U, -110.0F);
  pwr[15]  = -95.0F; // +15 dB above baseline.
  for (unsigned i = 0; i != cfg.detect_slots; ++i) {
    mon.observe_prb_power(sl++, pwr);
  }
  ASSERT_EQ(mon.state(), jammer_state::narrowband_jamming);
  ASSERT_TRUE(mon.jammed_prb_mask().test(15));

  // Reduce jammer into hysteresis band (+9 dB, between clear_threshold_db=6 and jam_threshold_db=12).
  // Must remain notched indefinitely without oscillating.
  pwr[15] = -101.0F;
  for (unsigned i = 0; i != 15U; ++i) {
    mon.observe_prb_power(sl++, pwr);
    EXPECT_TRUE(mon.jammed_prb_mask().test(15));
    EXPECT_EQ(mon.state(), jammer_state::narrowband_jamming);
  }

  // Drop below clear_threshold_db (+2 dB) for clear_slots - 1 slots, then inject 1 re-spike -> streak resets.
  pwr[15] = -108.0F;
  for (unsigned i = 0; i != cfg.clear_slots - 1U; ++i) {
    mon.observe_prb_power(sl++, pwr);
    EXPECT_TRUE(mon.jammed_prb_mask().test(15));
  }
  pwr[15] = -100.0F;
  mon.observe_prb_power(sl++, pwr);
  EXPECT_TRUE(mon.jammed_prb_mask().test(15));

  // Now hold clean for full clear_slots -> clears back to clean.
  pwr[15] = -109.0F;
  for (unsigned i = 0; i != cfg.clear_slots - 1U; ++i) {
    mon.observe_prb_power(sl++, pwr);
    EXPECT_TRUE(mon.jammed_prb_mask().test(15));
  }
  mon.observe_prb_power(sl++, pwr);
  EXPECT_FALSE(mon.jammed_prb_mask().test(15));
  EXPECT_EQ(mon.state(), jammer_state::clean);
}

TEST(defense_antijam_test, def_aj_001_wideband_classification_and_crc_burst)
{
  OCUDU_TEST_REQUIREMENTS("DEF-AJ-001");

  ul_interference_monitor_config cfg;
  cfg.nof_prbs                 = 50U;
  cfg.initial_noise_floor_dbm  = -110.0F;
  cfg.jam_threshold_db         = 12.0F;
  cfg.clear_threshold_db       = 6.0F;
  cfg.detect_slots             = 2U;
  cfg.clear_slots              = 3U;
  cfg.wideband_threshold_ratio = 0.40F;
  cfg.crc_fail_burst_threshold = 4U;
  cfg.sinr_drop_threshold_db   = -3.0F;

  ul_interference_monitor mon(cfg);
  slot_point              sl(1, 0);

  // Jam 20/50 PRBs = 40.0% (not strictly > 40%) -> narrowband_jamming.
  auto pwr = make_power_vec(50U, -110.0F);
  for (unsigned p = 0U; p != 20U; ++p) {
    pwr[p] = -90.0F;
  }
  mon.observe_prb_power(sl++, pwr);
  mon.observe_prb_power(sl++, pwr);
  EXPECT_EQ(mon.state(), jammer_state::narrowband_jamming);
  EXPECT_FLOAT_EQ(mon.jammed_prb_ratio(), 0.40F);

  // Jam one more PRB (21/50 = 42% > 40%) -> wideband_jamming.
  pwr[20] = -90.0F;
  mon.observe_prb_power(sl++, pwr);
  mon.observe_prb_power(sl++, pwr);
  EXPECT_EQ(mon.state(), jammer_state::wideband_jamming);
  EXPECT_GT(mon.jammed_prb_ratio(), 0.40F);

  // Verify PUSCH CRC failure burst detection on a fresh monitor (low SINR accelerates detection to burst/2 = 2).
  mon.reset();
  ASSERT_EQ(mon.state(), jammer_state::clean);
  mon.observe_pusch_crc(sl++, crb_interval{30, 35}, false, -6.0F);
  EXPECT_EQ(mon.state(), jammer_state::clean);
  mon.observe_pusch_crc(sl++, crb_interval{30, 35}, false, -6.0F);
  EXPECT_EQ(mon.state(), jammer_state::narrowband_jamming);
  for (unsigned p = 30U; p != 35U; ++p) {
    EXPECT_TRUE(mon.jammed_prb_mask().test(p));
  }
}

// ============================================================================
// DEF-AJ-002: Dynamic Anti-Jam PRB Notching in Resource Grid & Cell Scheduler
// ============================================================================

TEST(defense_antijam_test, def_aj_002_resource_grid_notch_blocks_collisions_and_survives_clear_and_pucch_free)
{
  OCUDU_TEST_REQUIREMENTS("DEF-AJ-002");

  scs_specific_carrier carrier{};
  carrier.scs               = subcarrier_spacing::kHz30;
  carrier.offset_to_carrier = 0U;
  carrier.carrier_bandwidth = 51U;

  carrier_subslot_resource_grid grid(carrier);
  carrier_subslot_resource_grid ignore_grid(carrier);

  crb_bitmap notch(51U);
  notch.set(10);
  notch.set(11);
  notch.set(12);
  grid.set_prb_notch_mask(notch);
  EXPECT_EQ(grid.get_prb_notch_mask(), notch);

  // Notched PRBs appear in used_crbs() and used_prbs().
  const crb_bitmap used_c = grid.used_crbs(crb_interval{0, 51}, ofdm_symbol_range{0, 14});
  const prb_bitmap used_p = grid.used_prbs(crb_interval{5, 51}, ofdm_symbol_range{2, 6});
  EXPECT_TRUE(used_c.test(10));
  EXPECT_TRUE(used_c.test(11));
  EXPECT_TRUE(used_c.test(12));
  EXPECT_FALSE(used_c.test(9));
  EXPECT_FALSE(used_c.test(13));
  EXPECT_TRUE(used_p.test(5)); // CRB 10 - BWP start 5 = PRB 5.
  EXPECT_TRUE(used_p.test(6));
  EXPECT_TRUE(used_p.test(7));

  // collides() returns true for interval and CRB list even when ignore_rg contains the same CRBs.
  ignore_grid.fill(ofdm_symbol_range{0, 14}, crb_interval{10, 13});
  EXPECT_TRUE(grid.collides(ofdm_symbol_range{0, 14}, crb_interval{10, 13}));
  EXPECT_TRUE(grid.collides(ofdm_symbol_range{0, 14}, crb_interval{10, 13}, &ignore_grid));
  const std::array<uint16_t, 2> crb_list = {8, 11};
  EXPECT_TRUE(grid.collides(ofdm_symbol_range{0, 1}, crb_list));
  EXPECT_FALSE(grid.collides(ofdm_symbol_range{0, 14}, crb_interval{0, 10}));

  // Normal fills and clears NEVER erase the persistent PRB notch mask.
  grid.fill(ofdm_symbol_range{0, 14}, crb_interval{0, 20});
  grid.clear(ofdm_symbol_range{0, 14}, crb_interval{10, 13});
  EXPECT_TRUE(grid.collides(ofdm_symbol_range{0, 14}, crb_interval{10, 13}));
  grid.clear(ofdm_symbol_range{0, 14}, crb_list);
  EXPECT_TRUE(grid.collides(ofdm_symbol_range{0, 14}, crb_interval{11, 12}));
  grid.clear();
  EXPECT_TRUE(grid.collides(ofdm_symbol_range{0, 14}, crb_interval{10, 13}));
  EXPECT_EQ(grid.get_prb_notch_mask(), notch);

  // Verify PUCCH collision manager rejects notched PUCCH PRBs and free() never erases an active notch.
  scheduler_expert_config                 sched_cfg = config_helpers::make_default_scheduler_expert_config();
  test_helpers::test_sched_config_manager cfg_mng(sched_cfg);
  const cell_configuration&               cell_cfg =
      *cfg_mng.add_cell(sched_config_helper::make_default_sched_cell_configuration_request());
  cell_resource_allocator res_alloc(cell_cfg);
  pucch_collision_manager pucch_cm(cell_cfg);

  slot_point sl(to_numerology_value(cell_cfg.scs_common()), 0);
  res_alloc.slot_indication(sl);
  pucch_cm.slot_indication(sl);

  const auto&          pucch_res = cell_cfg.bwp_res[to_bwp_id(0)].ul().pucch.common[0];
  const auto&          ul_bwp    = cell_cfg.params.ul_cfg_common.init_ul_bwp.generic_params;
  const unsigned       crb0      = prb_to_crb(ul_bwp, pucch_res.prbs().start());
  const rnti_t         test_rnti = to_rnti(0x4601);

  // First allocate without notch -> succeeds.
  ASSERT_TRUE(pucch_cm.alloc(res_alloc[0], pucch_res, test_rnti).has_value());

  // Apply UL notch covering the PUCCH resource CRB, then free the PUCCH -> notch MUST survive free().
  crb_bitmap ul_notch(cell_cfg.nof_ul_prbs);
  ul_notch.set(crb0);
  res_alloc.set_ul_prb_notch_mask(ul_notch);
  EXPECT_TRUE(pucch_cm.free(res_alloc[0], pucch_res, test_rnti));
  EXPECT_TRUE(res_alloc[0].ul_res_grid.collides(ul_bwp.scs, pucch_res.syms, crb_interval{crb0, crb0 + 1U}));

  // Attempting to re-allocate that PUCCH resource on the notched PRB must be blocked!
  auto retry = pucch_cm.alloc(res_alloc[0], pucch_res, test_rnti);
  EXPECT_FALSE(retry.has_value());
  EXPECT_EQ(retry.error(), pucch_alloc_failure::UL_GRANT_COLLISION);

  // Clearing the notch explicitly restores normal allocation.
  res_alloc.clear_ul_prb_notch_mask();
  EXPECT_TRUE(pucch_cm.alloc(res_alloc[0], pucch_res, test_rnti).has_value());
}

TEST(defense_antijam_test, def_aj_002_cell_scheduler_avoids_notched_prbs_and_protects_ssb_coreset0)
{
  OCUDU_TEST_REQUIREMENTS("DEF-AJ-002");

  scheduler_test_simulator sim(scheduler_test_sim_config{.max_scs  = subcarrier_spacing::kHz15,
                                                         .auto_uci = true,
                                                         .auto_crc = true});
  auto cell_req = sched_config_helper::make_default_sched_cell_configuration_request();
  sim.add_cell(cell_req);

  const du_ue_index_t ue_idx  = to_du_ue_index(0);
  const rnti_t        ue_rnti = to_rnti(0x4601);
  auto                ue_req  = sched_config_helper::create_default_sched_ue_creation_request(cell_req.ran, {LCID_MIN_DRB});
  ue_req.ue_index             = ue_idx;
  ue_req.crnti                = ue_rnti;
  sim.add_ue(ue_req);

  // Verify SSB/CORESET0 protection guardrail: attempting to notch protected common DL PRBs reports
  // common_resource_jammed=true while excluding protected CRBs from active_dl_notch_mask.
  const antijam_status init_status = sim.sched->get_antijam_status(to_du_cell_index(0));
  ASSERT_TRUE(init_status.protected_common_mask.any());
  const int protected_crb = init_status.protected_common_mask.find_lowest(0, init_status.protected_common_mask.size());
  ASSERT_GE(protected_crb, 0);

  // Choose non-protected DL PRBs (upper edge of 52-PRB carrier: CRBs 40..47) and UL PRBs (CRBs 20..27).
  const unsigned nof_dl_prbs = sim.cell_cfg().nof_dl_prbs;
  const unsigned nof_ul_prbs = sim.cell_cfg().nof_ul_prbs;
  ASSERT_GE(nof_dl_prbs, 50U);
  ASSERT_GE(nof_ul_prbs, 50U);

  antijam_notch_command cmd;
  cmd.cell_index = to_du_cell_index(0);
  cmd.mode       = antijam_mode::manual;
  cmd.ul_notch_mask.resize(nof_ul_prbs);
  cmd.dl_notch_mask.resize(nof_dl_prbs);
  for (unsigned p = 20U; p != 28U; ++p) {
    cmd.ul_notch_mask.set(p);
  }
  for (unsigned p = 40U; p != 48U; ++p) {
    if (not init_status.protected_common_mask.test(p)) {
      cmd.dl_notch_mask.set(p);
    }
  }
  // Intentionally include one protected common CRB in the requested DL notch to test the guardrail.
  cmd.dl_notch_mask.set(static_cast<size_t>(protected_crb));
  sim.sched->handle_antijam_notch_command(cmd);

  // Push DL buffer state and UL BSR so the scheduler generates both PDSCH and PUSCH grants.
  dl_buffer_state_indication_message dl_bo{ue_idx, LCID_MIN_DRB, 20000U};
  sim.push_dl_buffer_state(dl_bo);
  ul_bsr_indication_message bsr{};
  bsr.cell_index = to_du_cell_index(0);
  bsr.ue_index   = ue_idx;
  bsr.crnti      = ue_rnti;
  bsr.type       = bsr_format::LONG_BSR;
  bsr.reported_lcgs.push_back(ul_bsr_lcg_report{uint_to_lcg_id(0), 20000U});
  sim.push_bsr(bsr);

  unsigned observed_pdsch_grants = 0U;
  unsigned observed_pusch_grants = 0U;

  // Run enough slots for UE creation, DL/UL grants, and verify zero overlap with active notched CRBs.
  for (unsigned i = 0; i != 40U; ++i) {
    sim.run_slot();
    const antijam_status     st  = sim.sched->get_antijam_status(to_du_cell_index(0));
    const sched_result_copy* res = sim.last_sched_result(to_du_cell_index(0));
    ASSERT_NE(res, nullptr);

    // Guardrail check: protected common CRB is flagged as jammed but NOT notched in the DL grid.
    EXPECT_TRUE(st.common_resource_jammed);
    EXPECT_FALSE(st.active_dl_notch_mask.test(static_cast<size_t>(protected_crb)));

    for (const dl_msg_alloc& g : res->dl.ue_grants) {
      if (g.pdsch_cfg.rnti != ue_rnti or g.pdsch_cfg.bwp_cfg == nullptr) {
        continue;
      }
      ++observed_pdsch_grants;
      const unsigned bwp_start = g.pdsch_cfg.bwp_cfg->crbs.start();
      if (g.pdsch_cfg.rbs.is_type1()) {
        const vrb_interval vrbs = g.pdsch_cfg.rbs.type1();
        for (unsigned crb = bwp_start + vrbs.start(); crb != bwp_start + vrbs.stop(); ++crb) {
          EXPECT_FALSE(st.active_dl_notch_mask.test(crb))
              << "PDSCH grant overlapped notched DL CRB " << crb;
        }
      }
    }

    for (const ul_sched_info& g : res->ul.puschs) {
      if (g.pusch_cfg.rnti != ue_rnti or g.pusch_cfg.bwp_cfg == nullptr) {
        continue;
      }
      ++observed_pusch_grants;
      const unsigned bwp_start = g.pusch_cfg.bwp_cfg->crbs.start();
      if (g.pusch_cfg.rbs.is_type1()) {
        const vrb_interval vrbs = g.pusch_cfg.rbs.type1();
        for (unsigned crb = bwp_start + vrbs.start(); crb != bwp_start + vrbs.stop(); ++crb) {
          EXPECT_FALSE(st.active_ul_notch_mask.test(crb))
              << "PUSCH grant overlapped notched UL CRB " << crb;
        }
      }
    }
  }

  EXPECT_GT(observed_pdsch_grants, 0U);
  EXPECT_GT(observed_pusch_grants, 0U);

  // Switch back to closed-loop auto mode and inject UL narrowband interference on PRBs 30..34.
  antijam_notch_command auto_cmd;
  auto_cmd.cell_index = to_du_cell_index(0);
  auto_cmd.mode       = antijam_mode::auto_detect;
  sim.sched->handle_antijam_notch_command(auto_cmd);

  auto jam_pwr = make_power_vec(nof_ul_prbs, -110.0F);
  for (unsigned p = 30U; p != 35U; ++p) {
    jam_pwr[p] = -85.0F;
  }
  for (unsigned i = 0; i != 6U; ++i) {
    sim.sched->handle_ul_prb_interference_report(to_du_cell_index(0), sim.last_result_slot(), jam_pwr);
    sim.run_slot();
  }

  const antijam_status auto_st = sim.sched->get_antijam_status(to_du_cell_index(0));
  EXPECT_EQ(auto_st.mode, antijam_mode::auto_detect);
  EXPECT_EQ(auto_st.state, jammer_state::narrowband_jamming);
  for (unsigned p = 30U; p != 35U; ++p) {
    EXPECT_TRUE(auto_st.active_ul_notch_mask.test(p));
  }
}

// ============================================================================
// DEF-AJ-003: EW-Adaptive Link Adaptation, Escape-Channel Agility & ZMQ Retune
// ============================================================================

TEST(defense_antijam_test, def_aj_003_ew_link_adaptation_mcs_cap_nack_backoff_and_repetitions)
{
  OCUDU_TEST_REQUIREMENTS("DEF-AJ-003");

  scheduler_expert_config sched_cfg = config_helpers::make_default_scheduler_expert_config();
  sched_cfg.ue.initial_cqi          = 15U;
  sched_cfg.ue.initial_ul_sinr      = 25.0F;
  sched_cfg.ue.olla_cqi_inc         = 0.01F;
  sched_cfg.ue.olla_dl_target_bler  = 0.1F;
  sched_cfg.ue.olla_ul_snr_inc      = 0.05F;
  sched_cfg.ue.olla_ul_target_bler  = 0.1F;
  sched_cfg.ue.pdsch_cqi_rep_threshold = 0.0F; // Disabled in nominal mode.
  sched_cfg.ue.pusch_force_rep         = false;
  sched_cfg.ue.pusch_sinr_rep_threshold.reset();

  test_helpers::test_sched_config_manager cfg_mng(sched_cfg);
  auto cell_req = sched_config_helper::make_default_sched_cell_configuration_request();
  // Configure Rel-16 PDSCH & PUSCH repetition TDRA rows so repetition boost is eligible.
  cell_req.rrm = make_cell_rrm_config(cell_req.ran);
  const auto& dl_common_tdra = cell_req.ran.dl_cfg_common.init_dl_bwp.pdsch_common.pdsch_td_alloc_list;
  cell_req.rrm.pdsch.rep_td_alloc_list.assign(dl_common_tdra.begin(), dl_common_tdra.end());
  cell_req.rrm.pdsch.rep_td_alloc_list.push_back(dl_common_tdra.front());

  const cell_configuration& cell_cfg = *cfg_mng.add_cell(cell_req);
  auto ue_req                        = sched_config_helper::create_default_sched_ue_creation_request(cell_req.ran);
  (*ue_req.cfg.cells)[0].ded->rrm.pdsch.max_nof_repetitions = 4U;
  auto&       pusch_ded_cfg = (*ue_req.cfg.cells)[0].ded->serv_cell_cfg.ul_config->init_ul_bwp.pusch_cfg.value();
  const auto& ul_common_tdra = cell_req.ran.ul_cfg_common.init_ul_bwp.pusch_cfg_common->pusch_td_alloc_list;
  for (const auto& alloc : ul_common_tdra) {
    pusch_ded_cfg.pusch_td_alloc_list.push_back(alloc);
  }
  pusch_time_domain_resource_allocation pusch_rep_alloc = ul_common_tdra.front();
  pusch_rep_alloc.nof_repetitions                       = 4U;
  pusch_ded_cfg.pusch_td_alloc_list.push_back(pusch_rep_alloc);

  const ue_configuration* ue_cfg_ptr = cfg_mng.add_ue(ue_req);
  ASSERT_NE(ue_cfg_ptr, nullptr);
  const ue_cell_configuration& ue_cell_cfg = ue_cfg_ptr->pcell_cfg();

  ue_channel_state_manager      ch_state(cell_cfg.expert_cfg.ue, ue_cell_cfg.get_nof_dl_ports());
  ue_link_adaptation_controller la_nominal(cell_cfg, ch_state);
  ue_link_adaptation_controller la_ew(cell_cfg, ch_state);

  // Baseline high CQI/SNR yields high nominal MCS (> 20).
  const auto nom_dl_mcs = la_nominal.calculate_dl_mcs(pdsch_mcs_table::qam64);
  ASSERT_TRUE(nom_dl_mcs.has_value());
  EXPECT_GT(nom_dl_mcs->value(), 20U);
  const sch_mcs_index nom_ul_mcs = la_nominal.calculate_ul_mcs(pusch_mcs_table::qam64, false);
  EXPECT_GT(nom_ul_mcs.value(), 20U);

  // Enable EW anti-jam mode with MCS cap = 10 and conservative BLER target = 0.02.
  la_ew.set_antijam_mode(true, 10U, 0.02F);
  EXPECT_TRUE(la_ew.is_antijam_mode_enabled());
  EXPECT_EQ(la_ew.antijam_mcs_cap(), 10U);

  const auto ew_dl_mcs = la_ew.calculate_dl_mcs(pdsch_mcs_table::qam64);
  ASSERT_TRUE(ew_dl_mcs.has_value());
  EXPECT_LE(ew_dl_mcs->value(), 10U);
  const sch_mcs_index ew_ul_mcs = la_ew.calculate_ul_mcs(pusch_mcs_table::qam64, false);
  EXPECT_LE(ew_ul_mcs.value(), 10U);

  // Verify faster outer-loop step-down on NACK / CRC fail under EW anti-jam mode.
  la_nominal.handle_dl_ack_info(false, sch_mcs_index{10}, pdsch_mcs_table::qam64, sch_mcs_index{10});
  la_ew.handle_dl_ack_info(false, sch_mcs_index{10}, pdsch_mcs_table::qam64, sch_mcs_index{10});
  EXPECT_LT(la_ew.dl_cqi_offset(), la_nominal.dl_cqi_offset() * 4.0F);

  // Verify low-SINR UL CRC failure still drives aggressive OLLA backoff in EW mode (even below olla_ul_min_pusch_snr).
  la_nominal.handle_ul_crc_info(false, sch_mcs_index{10}, pusch_mcs_table::qam64, sch_mcs_index{10}, -15.0F);
  la_ew.handle_ul_crc_info(false, sch_mcs_index{10}, pusch_mcs_table::qam64, sch_mcs_index{10}, -15.0F);
  EXPECT_LT(la_ew.ul_snr_offset_db(), la_nominal.ul_snr_offset_db());

  // Verify PDSCH and PUSCH repetition boosting on dedicated SearchSpace (DCI 1_1 / 0_1).
  const search_space_info* ded_ss = nullptr;
  for (unsigned id = 0; id != MAX_NOF_SEARCH_SPACES; ++id) {
    const search_space_info* ss = ue_cell_cfg.find_search_space(to_search_space_id(id));
    if (ss != nullptr and not ss->cfg->is_common_search_space()) {
      ded_ss = ss;
      break;
    }
  }
  ASSERT_NE(ded_ss, nullptr);
  EXPECT_FALSE(la_nominal.select_pdsch_repetition_count(*ded_ss).has_value());
  EXPECT_FALSE(la_nominal.select_pusch_repetition_count(*ded_ss).has_value());
  EXPECT_EQ(la_ew.select_pdsch_repetition_count(*ded_ss), std::optional<uint8_t>{4U});
  EXPECT_EQ(la_ew.select_pusch_repetition_count(*ded_ss), std::optional<uint8_t>{4U});

  // Disabling anti-jam mode restores nominal ceiling and disables repetition boost.
  la_ew.set_antijam_mode(false);
  EXPECT_FALSE(la_ew.is_antijam_mode_enabled());
  EXPECT_GT(la_ew.calculate_dl_mcs(pdsch_mcs_table::qam64)->value(), 10U);
  EXPECT_FALSE(la_ew.select_pdsch_repetition_count(*ded_ss).has_value());
}

TEST(defense_antijam_test, def_aj_003_escape_channel_selection_cooldown_and_failure_handling)
{
  OCUDU_TEST_REQUIREMENTS("DEF-AJ-003");

  escape_channel_config cfg;
  cfg.enabled              = true;
  cfg.escape_trigger_slots = 5U;
  cfg.cooldown             = std::chrono::milliseconds{500};
  cfg.cooldown_slots       = 10U;
  // Unsorted priorities to verify automatic ascending priority sorting (0 = highest).
  cfg.channels = {
      escape_channel_entry{arfcn_t{640000}, arfcn_t{640000}, 3600.0e6, 20U, 2U},
      escape_channel_entry{arfcn_t{634000}, arfcn_t{634000}, 3510.0e6, 20U, 0U},
      escape_channel_entry{arfcn_t{636000}, arfcn_t{636000}, 3540.0e6, 20U, 1U},
  };

  escape_channel_controller ctrl(cfg);
  std::vector<escape_channel_entry> retune_history;
  bool                              allow_retune = true;
  ctrl.set_retune_callback([&](const escape_channel_entry& entry) {
    if (not allow_retune) {
      return false;
    }
    retune_history.push_back(entry);
    return true;
  });

  slot_point sl(1, 0);
  auto       t0 = escape_channel_controller::clock_t::now();

  // Wideband persistence interrupted before escape_trigger_slots resets the counter.
  for (unsigned i = 0; i != 4U; ++i) {
    EXPECT_FALSE(ctrl.on_slot(sl++, jammer_state::wideband_jamming, t0).has_value());
  }
  EXPECT_FALSE(ctrl.on_slot(sl++, jammer_state::narrowband_jamming, t0).has_value());
  EXPECT_EQ(ctrl.wideband_persist_slots(), 0U);

  // Sustained wideband jamming for escape_trigger_slots triggers hop to priority-0 channel (634000).
  std::optional<escape_channel_entry> triggered;
  for (unsigned i = 0; i != 5U; ++i) {
    triggered = ctrl.on_slot(sl++, jammer_state::wideband_jamming, t0);
  }
  ASSERT_TRUE(triggered.has_value());
  EXPECT_EQ(triggered->dl_arfcn, arfcn_t{634000});
  EXPECT_EQ(ctrl.total_retunes(), 1U);
  EXPECT_TRUE(ctrl.is_in_cooldown(t0));

  // Immediate re-trigger during cooldown is suppressed (both auto and manual).
  auto blocked = ctrl.trigger_escape(std::nullopt, t0 + std::chrono::milliseconds{100}, false);
  EXPECT_FALSE(blocked.has_value());
  for (unsigned i = 0; i != 9U; ++i) {
    EXPECT_FALSE(ctrl.on_slot(sl++, jammer_state::wideband_jamming, t0 + std::chrono::milliseconds{100}).has_value());
  }
  EXPECT_EQ(ctrl.total_retunes(), 1U);

  // After BOTH slot cooldown (10 slots) and wall-clock cooldown (500 ms) expire, next wideband burst hops to
  // priority-1 channel (636000) and marks previous channel (634000) tainted.
  const auto t1 = t0 + std::chrono::milliseconds{600};
  triggered.reset();
  for (unsigned i = 0; i != 5U; ++i) {
    if (auto res = ctrl.on_slot(sl++, jammer_state::wideband_jamming, t1); res.has_value()) {
      triggered = res;
    }
  }
  ASSERT_TRUE(triggered.has_value());
  EXPECT_EQ(triggered->dl_arfcn, arfcn_t{636000});
  EXPECT_EQ(ctrl.total_retunes(), 2U);

  // Retune callback failure must NOT alter active channel or increment retune count.
  allow_retune = false;
  const auto t2 = t1 + std::chrono::milliseconds{600};
  auto       fail_res = ctrl.trigger_escape(arfcn_t{640000}, t2, true);
  EXPECT_FALSE(fail_res.has_value());
  EXPECT_EQ(ctrl.total_retunes(), 2U);
  ASSERT_TRUE(ctrl.active_channel().has_value());
  EXPECT_EQ(ctrl.active_channel()->dl_arfcn, arfcn_t{636000});
}

#ifdef OCUDU_TEST_HAS_ZEROMQ
TEST(defense_antijam_test, def_aj_003_zmq_radio_runtime_center_frequency_retune)
{
  OCUDU_TEST_REQUIREMENTS("DEF-AJ-003");

  const int port = reserve_ephemeral_tcp_port();
  ASSERT_GT(port, 0);
  const std::string addr = fmt::format("tcp://127.0.0.1:{}", port);

  radio_configuration::channel ch_cfg{};
  ch_cfg.freq.center_frequency_Hz = 3489.42e6;
  ch_cfg.gain_dB                  = 0.0;
  ch_cfg.args                     = addr;

  radio_configuration::stream stream_cfg{};
  stream_cfg.channels.push_back(ch_cfg);

  radio_configuration::radio radio_cfg{};
  radio_cfg.tx_streams.push_back(stream_cfg);
  radio_cfg.rx_streams.push_back(stream_cfg);
  radio_cfg.sampling_rate_Hz = 23.04e6;
  radio_cfg.tx_mode          = radio_configuration::transmission_mode::continuous;
  radio_cfg.log_level        = ocudulog::basic_levels::warning;

  inline_task_executor       exec;
  dummy_radio_event_notifier notifier;
  radio_session_zmq_impl     zmq_session(radio_cfg, exec, notifier);
  ASSERT_TRUE(zmq_session.is_successful());
  EXPECT_DOUBLE_EQ(zmq_session.get_tx_freq(0), 3489.42e6);
  EXPECT_DOUBLE_EQ(zmq_session.get_rx_freq(0), 3489.42e6);

  radio_capabilities_registry& caps    = zmq_session.get_capabilities_registry();
  auto*                        tx_ctrl = caps.get<radio_tx_frequency_control>();
  auto*                        rx_ctrl = caps.get<radio_rx_frequency_control>();
  ASSERT_NE(tx_ctrl, nullptr);
  ASSERT_NE(rx_ctrl, nullptr);

  // Bind ZMQ frequency controllers through ru_center_frequency_controller into escape_channel_controller.
  zmq_ru_center_freq_adapter ru_freq_ctrl(tx_ctrl, rx_ctrl);
  escape_channel_config      esc_cfg;
  esc_cfg.cooldown       = std::chrono::milliseconds{0};
  esc_cfg.cooldown_slots = 0U;
  esc_cfg.channels       = {
      escape_channel_entry{arfcn_t{636000}, arfcn_t{636000}, 3540.0e6, 20U, 0U},
  };
  escape_channel_controller esc_ctrl(esc_cfg);
  esc_ctrl.bind_ru_center_frequency_controller(&ru_freq_ctrl, 0U);

  auto retune_res = esc_ctrl.trigger_escape();
  ASSERT_TRUE(retune_res.has_value());
  EXPECT_DOUBLE_EQ(zmq_session.get_tx_freq(0), 3540.0e6);
  EXPECT_DOUBLE_EQ(zmq_session.get_rx_freq(0), 3540.0e6);

  // Negative checks on ZMQ frequency controls.
  EXPECT_FALSE(tx_ctrl->set_tx_freq(1, 3540.0e6));
  EXPECT_FALSE(rx_ctrl->set_rx_freq(1, 3540.0e6));
  EXPECT_FALSE(tx_ctrl->set_tx_freq(0, -1.0));
  EXPECT_FALSE(rx_ctrl->set_rx_freq(0, std::numeric_limits<double>::quiet_NaN()));

  zmq_session.stop();
}
#endif

// ============================================================================
// DEF-AJ-004: Runtime Defense Remote Commands (JSON Validation & Execution)
// ============================================================================

TEST(defense_antijam_test, def_aj_004_remote_commands_validation_and_execution)
{
  OCUDU_TEST_REQUIREMENTS("DEF-AJ-004");

  scheduler_test_simulator sim(scheduler_test_sim_config{.max_scs = subcarrier_spacing::kHz15});
  auto cell_req = sched_config_helper::make_default_sched_cell_configuration_request();
  sim.add_cell(cell_req);

  // Configure pre-cleared escape channels on cell 0.
  antijam_config aj_cfg;
  aj_cfg.escape.cooldown       = std::chrono::milliseconds{5000};
  aj_cfg.escape.cooldown_slots = 50U;
  aj_cfg.escape.channels       = {
      escape_channel_entry{arfcn_t{636000}, arfcn_t{636000}, 3540.0e6, 20U, 0U},
      escape_channel_entry{arfcn_t{640000}, arfcn_t{640000}, 3600.0e6, 20U, 1U},
  };
  sim.sched->configure_antijam(to_du_cell_index(0), aj_cfg);

  antijam_notch_set_remote_command      notch_cmd(*sim.sched);
  antijam_status_remote_command         status_cmd(*sim.sched);
  antijam_escape_trigger_remote_command escape_cmd(*sim.sched);

  EXPECT_EQ(notch_cmd.get_name(), "antijam_notch_set");
  EXPECT_EQ(status_cmd.get_name(), "antijam_status");
  EXPECT_EQ(escape_cmd.get_name(), "antijam_escape_trigger");

  // 1. Valid antijam_notch_set in manual mode.
  const nlohmann::json set_req = {
      {"ul_prbs", {10, 11, 12}},
      {"dl_prbs", {40, 41, 42}},
      {"mode", "manual"},
  };
  auto set_res = notch_cmd.execute(set_req);
  ASSERT_TRUE(set_res.has_value()) << set_res.error();
  EXPECT_EQ(set_res.value()["mode"], "manual");
  EXPECT_EQ(set_res.value()["ul_notched_count"], 3U);
  EXPECT_EQ(set_res.value()["dl_notched_count"], 3U);

  sim.run_slot();

  // 2. Verify antijam_status returns accurate JSON telemetry.
  auto st_res = status_cmd.execute(nlohmann::json::object());
  ASSERT_TRUE(st_res.has_value()) << st_res.error();
  EXPECT_EQ(st_res.value()["jammer_state"], "clean");
  EXPECT_EQ(st_res.value()["mode"], "manual");
  EXPECT_EQ(st_res.value()["active_ul_notched_prbs"], nlohmann::json({10, 11, 12}));
  EXPECT_TRUE(st_res.value().contains("baseline_noise_floor_dbm"));
  EXPECT_TRUE(st_res.value().contains("total_jam_events"));
  EXPECT_EQ(st_res.value()["escape_channel"]["state"], "idle");

  // 3. Valid antijam_escape_trigger with explicit target_dl_arfcn.
  auto esc_res = escape_cmd.execute(nlohmann::json{{"target_dl_arfcn", 636000}});
  ASSERT_TRUE(esc_res.has_value()) << esc_res.error();
  EXPECT_EQ(esc_res.value()["dl_arfcn"], 636000U);
  EXPECT_DOUBLE_EQ(esc_res.value()["center_freq_hz"].get<double>(), 3540.0e6);

  // Verify status reflects retuned/cooldown state.
  st_res = status_cmd.execute(nlohmann::json::object());
  ASSERT_TRUE(st_res.has_value());
  EXPECT_EQ(st_res.value()["escape_channel"]["state"], "cooldown");
  EXPECT_EQ(st_res.value()["escape_channel"]["active_dl_arfcn"], 636000U);
  EXPECT_EQ(st_res.value()["escape_channel"]["total_retunes"], 1U);

  // Cooldown blocks unforced auto-escape, while force=true auto-selects next clean channel (640000).
  EXPECT_FALSE(escape_cmd.execute(nlohmann::json::object()).has_value());
  auto force_esc = escape_cmd.execute(nlohmann::json{{"force", true}});
  ASSERT_TRUE(force_esc.has_value()) << force_esc.error();
  EXPECT_EQ(force_esc.value()["dl_arfcn"], 640000U);

  // 4. Negative JSON validation checks.
  EXPECT_FALSE(notch_cmd.execute(nlohmann::json::array()).has_value());
  EXPECT_FALSE(notch_cmd.execute(nlohmann::json::object()).has_value());
  EXPECT_FALSE(notch_cmd.execute(nlohmann::json{{"mode", "invalid_mode"}}).has_value());
  EXPECT_FALSE(notch_cmd.execute(nlohmann::json{{"mode", "manual"}, {"ul_prbs", {275}}}).has_value());
  EXPECT_FALSE(notch_cmd.execute(nlohmann::json{{"mode", "manual"}, {"ul_prbs", {-1}}}).has_value());
  EXPECT_FALSE(notch_cmd.execute(nlohmann::json{{"mode", "manual"}, {"dl_prbs", "not_an_array"}}).has_value());
  EXPECT_FALSE(status_cmd.execute(nlohmann::json{{"cell_index", 9999}}).has_value());
  EXPECT_FALSE(escape_cmd.execute(nlohmann::json{{"target_dl_arfcn", 999999}, {"force", true}}).has_value());
  EXPECT_FALSE(escape_cmd.execute(nlohmann::json{{"target_dl_arfcn", "bad_type"}}).has_value());
}

// ============================================================================
// DEF-AJ-005: Startup Enablement, UL Common Control / RA Immunity & Auto-Recovery
// ============================================================================

TEST(defense_antijam_test, def_aj_005_disabled_by_default_ignores_crc_failures_and_never_notches)
{
  OCUDU_TEST_REQUIREMENTS("DEF-AJ-001", "DEF-AJ-002");

  // Default scheduler_expert_config has antijam_enabled = false -> antijam_controller starts disabled.
  scheduler_test_simulator sim(scheduler_test_sim_config{.max_scs  = subcarrier_spacing::kHz15,
                                                         .auto_uci = true,
                                                         .auto_crc = false});
  auto cell_req = sched_config_helper::make_default_sched_cell_configuration_request();
  sim.add_cell(cell_req);

  const antijam_status init_st = sim.sched->get_antijam_status(to_du_cell_index(0));
  EXPECT_EQ(init_st.mode, antijam_mode::disabled);
  EXPECT_EQ(init_st.state, jammer_state::clean);
  EXPECT_TRUE(init_st.active_ul_notch_mask.none());
  EXPECT_TRUE(init_st.active_dl_notch_mask.none());
  EXPECT_TRUE(init_st.protected_ul_common_mask.any());

  const du_ue_index_t ue_idx  = to_du_ue_index(0);
  const rnti_t        ue_rnti = to_rnti(0x4601);
  auto                ue_req  = sched_config_helper::create_default_sched_ue_creation_request(cell_req.ran, {LCID_MIN_DRB});
  ue_req.ue_index             = ue_idx;
  ue_req.crnti                = ue_rnti;
  sim.add_ue(ue_req);

  ul_bsr_indication_message bsr{};
  bsr.cell_index = to_du_cell_index(0);
  bsr.ue_index   = ue_idx;
  bsr.crnti      = ue_rnti;
  bsr.type       = bsr_format::LONG_BSR;
  bsr.reported_lcgs.push_back(ul_bsr_lcg_report{uint_to_lcg_id(0), 20000U});
  sim.push_bsr(bsr);

  // Inject repeated failing PUSCH CRCs at very low SINR AND high UL interference power reports while disabled.
  auto jam_pwr = make_power_vec(sim.cell_cfg().nof_ul_prbs, -80.0F);
  unsigned injected_failed_crcs = 0U;
  for (unsigned i = 0; i != 30U; ++i) {
    sim.run_slot();
    sim.sched->handle_ul_prb_interference_report(to_du_cell_index(0), sim.last_result_slot(), jam_pwr);
    const sched_result_copy* res = sim.last_sched_result(to_du_cell_index(0));
    ASSERT_NE(res, nullptr);
    for (const ul_sched_info& pusch : res->ul.puschs) {
      if (pusch.pusch_cfg.rnti == ue_rnti) {
        ul_crc_indication crc_ind{};
        crc_ind.cell_index = to_du_cell_index(0);
        crc_ind.sl_rx      = sim.last_result_slot();
        ul_crc_pdu_indication pdu{};
        pdu.ue_index       = ue_idx;
        pdu.rnti           = ue_rnti;
        pdu.harq_id        = pusch.pusch_cfg.harq_id;
        pdu.tb_crc_success = false;
        pdu.ul_sinr_dB     = -10.0F;
        crc_ind.crcs.push_back(pdu);
        sim.sched->handle_crc_indication(crc_ind);
        ++injected_failed_crcs;
      }
    }
  }
  EXPECT_GT(injected_failed_crcs, 0U);

  const antijam_status disabled_st = sim.sched->get_antijam_status(to_du_cell_index(0));
  EXPECT_EQ(disabled_st.mode, antijam_mode::disabled);
  EXPECT_EQ(disabled_st.state, jammer_state::clean);
  EXPECT_TRUE(disabled_st.active_ul_notch_mask.none());
  EXPECT_TRUE(disabled_st.active_dl_notch_mask.none());
  EXPECT_EQ(disabled_st.total_jam_events, 0U);

  // Switching to auto_detect activates monitoring; switching back to disabled resets jammer state and clears notches.
  antijam_notch_command auto_cmd;
  auto_cmd.cell_index = to_du_cell_index(0);
  auto_cmd.mode       = antijam_mode::auto_detect;
  sim.sched->handle_antijam_notch_command(auto_cmd);
  sim.run_slot();
  for (unsigned i = 0; i != 6U; ++i) {
    sim.sched->handle_ul_prb_interference_report(to_du_cell_index(0), sim.last_result_slot(), jam_pwr);
    sim.run_slot();
  }
  EXPECT_NE(sim.sched->get_antijam_status(to_du_cell_index(0)).state, jammer_state::clean);

  antijam_notch_command disable_cmd;
  disable_cmd.cell_index = to_du_cell_index(0);
  disable_cmd.mode       = antijam_mode::disabled;
  sim.sched->handle_antijam_notch_command(disable_cmd);
  sim.run_slot();
  const antijam_status cleared_st = sim.sched->get_antijam_status(to_du_cell_index(0));
  EXPECT_EQ(cleared_st.mode, antijam_mode::disabled);
  EXPECT_EQ(cleared_st.state, jammer_state::clean);
  EXPECT_TRUE(cleared_st.active_ul_notch_mask.none());
  EXPECT_TRUE(cleared_st.active_dl_notch_mask.none());
}

TEST(defense_antijam_test, def_aj_005_ul_pucch_protection_and_wideband_ra_attach_immunity)
{
  OCUDU_TEST_REQUIREMENTS("DEF-AJ-002");

  scheduler_expert_config sched_cfg = config_helpers::make_default_scheduler_expert_config();
  sched_cfg.antijam_enabled         = true;
  scheduler_test_simulator sim(scheduler_test_sim_config{.sched_cfg = sched_cfg,
                                                         .max_scs   = subcarrier_spacing::kHz15,
                                                         .auto_uci  = true,
                                                         .auto_crc  = true});
  auto cell_req = sched_config_helper::make_default_sched_cell_configuration_request();
  sim.add_cell(cell_req);

  const antijam_status init_st = sim.sched->get_antijam_status(to_du_cell_index(0));
  ASSERT_EQ(init_st.mode, antijam_mode::auto_detect);
  ASSERT_TRUE(init_st.protected_ul_common_mask.any());

  // Attempt to manually notch EVERY UL PRB in the cell (including band-edge PUCCH and all interior PRBs).
  const unsigned        nof_ul_prbs = sim.cell_cfg().nof_ul_prbs;
  antijam_notch_command full_ul_cmd;
  full_ul_cmd.cell_index = to_du_cell_index(0);
  full_ul_cmd.mode       = antijam_mode::manual;
  full_ul_cmd.ul_notch_mask.resize(nof_ul_prbs);
  full_ul_cmd.ul_notch_mask.fill(0, nof_ul_prbs);
  sim.sched->handle_antijam_notch_command(full_ul_cmd);
  sim.run_slot();

  const antijam_status notch_st = sim.sched->get_antijam_status(to_du_cell_index(0));
  EXPECT_TRUE(notch_st.common_resource_jammed);
  // Every protected UL PUCCH CRB must remain unnotched.
  notch_st.protected_ul_common_mask.for_each(0, notch_st.protected_ul_common_mask.size(), [&](size_t crb) {
    EXPECT_FALSE(notch_st.active_ul_notch_mask.test(crb))
        << "Protected UL PUCCH CRB " << crb << " was notched out of UL grid";
  });
  // Non-PUCCH interior PRBs are still notched for normal UE data.
  EXPECT_GT(notch_st.active_ul_notch_mask.count(), 0U);

  // 1. Trigger a fresh 4-step RACH while ALL interior UL PRBs are notched -> RAR + Msg3 PUSCH MUST still be scheduled!
  const rnti_t            tc_rnti = to_rnti(0x4602);
  rach_indication_message rach_ind{to_du_cell_index(0), sim.next_slot_rx(), {{0, 0, {}}}};
  rach_ind.occasions[0].preambles.push_back({1U, tc_rnti, phy_time_unit{}});
  sim.sched->handle_rach_indication(rach_ind);

  bool rar_scheduled  = false;
  bool msg3_scheduled = false;
  for (unsigned i = 0; i != 30U and not(rar_scheduled and msg3_scheduled); ++i) {
    sim.run_slot();
    const sched_result_copy* res = sim.last_sched_result(to_du_cell_index(0));
    ASSERT_NE(res, nullptr);
    if (not res->dl.rar_grants.empty()) {
      rar_scheduled = true;
    }
    for (const ul_sched_info& pusch : res->ul.puschs) {
      if (pusch.pusch_cfg.rnti == tc_rnti) {
        msg3_scheduled = true;
      }
    }
  }
  EXPECT_TRUE(rar_scheduled) << "RAR PDSCH was starved under wideband UL anti-jam notch";
  EXPECT_TRUE(msg3_scheduled) << "Msg3 PUSCH was starved under wideband UL anti-jam notch";

  // 2. Create a fallback UE (post-Msg3 UL-CCCH) and verify Msg4 ConRes CE + common PUCCH HARQ-ACK are scheduled!
  auto ue_req               = sched_config_helper::create_default_sched_ue_creation_request(cell_req.ran, {});
  ue_req.ue_index           = to_du_ue_index(0);
  ue_req.crnti              = tc_rnti;
  ue_req.starts_in_fallback = true;
  ue_req.ul_ccch_slot_rx    = sim.next_slot.without_hyper_sfn();
  sim.add_ue(ue_req, false);

  bool conres_scheduled       = false;
  bool common_pucch_scheduled = false;
  for (unsigned i = 0; i != 30U and not(conres_scheduled and common_pucch_scheduled); ++i) {
    sim.run_slot();
    const sched_result_copy* res = sim.last_sched_result(to_du_cell_index(0));
    ASSERT_NE(res, nullptr);
    if (const dl_msg_alloc* pdsch = find_ue_pdsch(tc_rnti, *res); pdsch != nullptr) {
      for (const auto& tb : pdsch->tb_list) {
        for (const auto& lc : tb.lc_chs_to_sched) {
          if (lc.lcid == lcid_dl_sch_t::UE_CON_RES_ID) {
            conres_scheduled = true;
          }
        }
      }
    }
    for (const pucch_info& pucch : res->ul.pucchs) {
      if (pucch.crnti == tc_rnti and pucch.uci_bits.harq_ack_nof_bits > 0) {
        common_pucch_scheduled = true;
      }
    }
  }
  EXPECT_TRUE(conres_scheduled) << "Msg4 ConRes CE was starved under wideband UL anti-jam notch";
  EXPECT_TRUE(common_pucch_scheduled) << "Common PUCCH HARQ-ACK for Msg4 ConRes CE was blocked by UL anti-jam notch";
}

TEST(defense_antijam_test, def_aj_005_crc_notch_auto_recovers_after_holdover_without_power_reports)
{
  OCUDU_TEST_REQUIREMENTS("DEF-AJ-001", "DEF-AJ-002");

  // Part 1: Direct monitor test for CRC-only holdover decay vs power-confirmed hysteresis.
  ul_interference_monitor_config cfg;
  cfg.nof_prbs                 = 51U;
  cfg.initial_noise_floor_dbm  = -110.0F;
  cfg.jam_threshold_db         = 12.0F;
  cfg.clear_threshold_db       = 6.0F;
  cfg.detect_slots             = 2U;
  cfg.clear_slots              = 3U;
  cfg.crc_fail_burst_threshold = 4U;
  cfg.sinr_drop_threshold_db   = -3.0F;
  cfg.crc_notch_hold_slots     = 20U;

  ul_interference_monitor mon(cfg);
  slot_point              sl(1, 0);

  // Trigger CRC-only notch on PRBs [10..16) via 2 low-SINR CRC failures.
  mon.observe_pusch_crc(sl++, crb_interval{10, 16}, false, -6.0F);
  mon.observe_pusch_crc(sl++, crb_interval{10, 16}, false, -6.0F);
  ASSERT_EQ(mon.state(), jammer_state::narrowband_jamming);
  ASSERT_EQ(mon.jammed_prb_mask().count(), 6U);

  // Advance holdover - 1 slots -> still jammed.
  for (unsigned i = 0; i != cfg.crc_notch_hold_slots - 1U; ++i) {
    mon.on_slot(sl++);
    EXPECT_EQ(mon.state(), jammer_state::narrowband_jamming);
    EXPECT_EQ(mon.jammed_prb_mask().count(), 6U);
  }
  // On the holdover-th slot -> automatically released back to clean for re-probing!
  mon.on_slot(sl++);
  EXPECT_EQ(mon.state(), jammer_state::clean);
  EXPECT_TRUE(mon.jammed_prb_mask().none());

  // Confirm power-detected notches are governed by power hysteresis, NOT prematurely cleared by CRC TTL.
  auto jam_pwr = make_power_vec(51U, -110.0F);
  jam_pwr[25]  = -90.0F;
  mon.observe_prb_power(sl++, jam_pwr);
  mon.observe_prb_power(sl++, jam_pwr);
  ASSERT_TRUE(mon.jammed_prb_mask().test(25));
  for (unsigned i = 0; i != cfg.crc_notch_hold_slots * 2U; ++i) {
    mon.on_slot(sl++);
  }
  EXPECT_TRUE(mon.jammed_prb_mask().test(25));
  EXPECT_EQ(mon.state(), jammer_state::narrowband_jamming);

  // Confirm live RF power above clear_threshold_db upgrades a CRC-only notch into power-governed hysteresis.
  mon.reset();
  mon.observe_pusch_crc(sl++, crb_interval{18, 20}, false, -6.0F);
  mon.observe_pusch_crc(sl++, crb_interval{18, 20}, false, -6.0F);
  ASSERT_TRUE(mon.jammed_prb_mask().test(18));
  auto mid_pwr = make_power_vec(51U, -110.0F);
  mid_pwr[18]  = -101.0F; // +9 dB: above clear_threshold_db (+6 dB), confirming ongoing interference.
  mon.observe_prb_power(sl++, mid_pwr);
  for (unsigned i = 0; i != cfg.crc_notch_hold_slots * 2U; ++i) {
    mon.on_slot(sl++);
  }
  EXPECT_TRUE(mon.jammed_prb_mask().test(18));
  EXPECT_FALSE(mon.jammed_prb_mask().test(19));

  // Confirm crc_notch_hold_slots == 0 disables slot-based auto-release cleanly without underflow.
  ul_interference_monitor_config no_decay_cfg = cfg;
  no_decay_cfg.crc_notch_hold_slots           = 0U;
  mon.reconfigure(no_decay_cfg);
  mon.observe_pusch_crc(sl++, crb_interval{10, 12}, false, -6.0F);
  mon.observe_pusch_crc(sl++, crb_interval{10, 12}, false, -6.0F);
  ASSERT_TRUE(mon.jammed_prb_mask().test(10));
  for (unsigned i = 0; i != 50U; ++i) {
    mon.on_slot(sl++);
  }
  EXPECT_TRUE(mon.jammed_prb_mask().test(10));

  // Part 2: End-to-end scheduler test: CRC burst notches PRBs, then slot holdover automatically re-enables them.
  scheduler_expert_config sched_cfg = config_helpers::make_default_scheduler_expert_config();
  sched_cfg.antijam_enabled         = true;
  scheduler_test_simulator sim(scheduler_test_sim_config{.sched_cfg = sched_cfg,
                                                         .max_scs   = subcarrier_spacing::kHz15,
                                                         .auto_uci  = true,
                                                         .auto_crc  = false});
  auto cell_req = sched_config_helper::make_default_sched_cell_configuration_request();
  sim.add_cell(cell_req);

  antijam_config aj_cfg;
  aj_cfg.mode                         = antijam_mode::auto_detect;
  aj_cfg.monitor.crc_notch_hold_slots = 30U;
  sim.sched->configure_antijam(to_du_cell_index(0), aj_cfg);

  const du_ue_index_t ue_idx  = to_du_ue_index(0);
  const rnti_t        ue_rnti = to_rnti(0x4601);
  auto                ue_req  = sched_config_helper::create_default_sched_ue_creation_request(cell_req.ran, {LCID_MIN_DRB});
  ue_req.ue_index             = ue_idx;
  ue_req.crnti                = ue_rnti;
  sim.add_ue(ue_req);

  ul_bsr_indication_message bsr{};
  bsr.cell_index = to_du_cell_index(0);
  bsr.ue_index   = ue_idx;
  bsr.crnti      = ue_rnti;
  bsr.type       = bsr_format::LONG_BSR;
  bsr.reported_lcgs.push_back(ul_bsr_lcg_report{uint_to_lcg_id(0), 20000U});
  sim.push_bsr(bsr);

  // Inject failing low-SINR CRCs on real scheduled PUSCHs until the monitor transitions to jamming.
  bool jammed_by_crc = false;
  for (unsigned i = 0; i != 40U and not jammed_by_crc; ++i) {
    sim.run_slot();
    const sched_result_copy* res = sim.last_sched_result(to_du_cell_index(0));
    ASSERT_NE(res, nullptr);
    for (const ul_sched_info& pusch : res->ul.puschs) {
      if (pusch.pusch_cfg.rnti == ue_rnti) {
        ul_crc_indication crc_ind{};
        crc_ind.cell_index = to_du_cell_index(0);
        crc_ind.sl_rx      = sim.last_result_slot();
        ul_crc_pdu_indication pdu{};
        pdu.ue_index       = ue_idx;
        pdu.rnti           = ue_rnti;
        pdu.harq_id        = pusch.pusch_cfg.harq_id;
        pdu.tb_crc_success = false;
        pdu.ul_sinr_dB     = -8.0F;
        crc_ind.crcs.push_back(pdu);
        sim.sched->handle_crc_indication(crc_ind);
      }
    }
    if (sim.sched->get_antijam_status(to_du_cell_index(0)).state != jammer_state::clean) {
      jammed_by_crc = true;
    }
  }
  ASSERT_TRUE(jammed_by_crc) << "Expected failing UL CRCs to trigger anti-jam notching";

  // Stop injecting CRC failures and advance past crc_notch_hold_slots -> PRBs must auto-recover to clean!
  for (unsigned i = 0; i != 40U; ++i) {
    sim.run_slot();
  }
  const antijam_status recovered_st = sim.sched->get_antijam_status(to_du_cell_index(0));
  EXPECT_EQ(recovered_st.state, jammer_state::clean);
  EXPECT_TRUE(recovered_st.active_ul_notch_mask.none());
}
