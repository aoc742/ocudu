// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "apps/units/flexible_o_du/o_du_high/du_high/commands/defense_pnt_remote_commands.h"
#include "du_manager_test_helpers.h"
#include "lib/du/du_high/du_manager/du_ue/du_ue_manager.h"
#include "lib/du/du_high/du_manager/metrics/du_procedure_metrics_collector.h"
#include "lib/du/du_high/iab/du_iab_manager.h"
#include "ocudu/du/du_cell_config_helpers.h"
#include "ocudu/ocudulog/ocudulog.h"
#include "ocudu/ran/defense/timing_sync_supervisor.h"
#include <chrono>
#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <vector>

using namespace ocudu;
using namespace ocudu::defense;
using namespace ocudu::odu;
using namespace std::chrono_literals;

namespace {

using test_clock = timing_sync_supervisor::clock;
using time_point = timing_sync_supervisor::time_point;

constexpr int64_t sec_to_ns(int64_t seconds)
{
  return seconds * 1000000000LL;
}

class mock_ru_timing_sync_actuator final : public iab_ru_timing_sync_handler
{
public:
  bool set_sfn0_fine_offset(unsigned /*sector_id*/, int64_t offset_samples) override
  {
    offsets.push_back(offset_samples);
    return true;
  }

  int64_t get_sfn0_fine_offset(unsigned /*sector_id*/) const override
  {
    return offsets.empty() ? 0 : offsets.back();
  }

  double get_sampling_rate_hz(unsigned /*sector_id*/) const override { return 23.04e6; }

  std::vector<int64_t> offsets;
};

} // namespace

TEST(defense_timing_sync_supervisor_test, def_pnt_001_priority_hierarchy_and_automatic_fallback)
{
  timing_sync_supervisor_config cfg;
  cfg.csac_available      = true;
  cfg.gnss_sample_timeout = 5000ms;
  cfg.ota_sample_timeout  = 5000ms;

  timing_sync_supervisor sup(cfg, &ocudulog::fetch_basic_logger("TEST"));
  const time_point       t0{std::chrono::seconds{1000}};

  // Initial state with CSAC present and no GNSS lock yet.
  auto st = sup.tick(t0);
  EXPECT_EQ(st.active_source, timing_sync_source::csac_holdover);
  EXPECT_EQ(st.state, timing_sync_state::holdover);

  // Feed standby OTA IAB sync sample: CSAC still takes priority over OTA IAB.
  auto ota_res = sup.on_ota_sync_sample(t0 + 1s, 120, true);
  EXPECT_TRUE(ota_res.accepted);
  EXPECT_FALSE(ota_res.apply_to_phy);
  EXPECT_EQ(ota_res.reject_reason, timing_reject_reason::source_not_selected);
  EXPECT_EQ(ota_res.status.active_source, timing_sync_source::csac_holdover);
  EXPECT_TRUE(ota_res.status.ota_healthy);

  // Lock onto GNSS/PTP (highest priority).
  auto gnss_res = sup.on_gnss_ptp_sample(t0 + 2s, sec_to_ns(1002), true);
  EXPECT_TRUE(gnss_res.accepted);
  EXPECT_TRUE(gnss_res.apply_to_phy);
  EXPECT_EQ(gnss_res.status.active_source, timing_sync_source::gnss_ptp);
  EXPECT_EQ(gnss_res.status.state, timing_sync_state::locked);

  // GNSS loses lock -> immediate fallback to csac_holdover.
  auto gnss_lost = sup.on_gnss_ptp_sample(t0 + 3s, sec_to_ns(1003), false);
  EXPECT_FALSE(gnss_lost.accepted);
  EXPECT_EQ(gnss_lost.reject_reason, timing_reject_reason::source_unlocked);
  EXPECT_EQ(gnss_lost.status.active_source, timing_sync_source::csac_holdover);
  EXPECT_EQ(gnss_lost.status.state, timing_sync_state::holdover);

  // CSAC fails while OTA is healthy -> automatic fallback to ota_iab_sync.
  st = sup.on_csac_health(false, t0 + 4s);
  EXPECT_EQ(st.active_source, timing_sync_source::ota_iab_sync);
  EXPECT_EQ(st.state, timing_sync_state::ota_assisted);

  // OTA sample expires after ota_sample_timeout (last OTA at t0+1s, timeout 5s -> expires at t0+6s).
  st = sup.tick(t0 + 7s);
  EXPECT_EQ(st.active_source, timing_sync_source::freerun_degraded);
  EXPECT_EQ(st.state, timing_sync_state::degraded);
  EXPECT_FALSE(st.ota_healthy);

  // CSAC recovers -> climbs back to csac_holdover.
  st = sup.on_csac_health(true, t0 + 8s);
  EXPECT_EQ(st.active_source, timing_sync_source::csac_holdover);
  EXPECT_EQ(st.state, timing_sync_state::holdover);

  // Clean GNSS returns -> climbs back to gnss_ptp (locked).
  gnss_res = sup.on_gnss_ptp_sample(t0 + 9s, sec_to_ns(1009), true);
  EXPECT_TRUE(gnss_res.accepted);
  EXPECT_TRUE(gnss_res.apply_to_phy);
  EXPECT_EQ(gnss_res.status.active_source, timing_sync_source::gnss_ptp);
  EXPECT_EQ(gnss_res.status.state, timing_sync_state::locked);
  EXPECT_EQ(gnss_res.status.holdover_elapsed, 0ms);
  EXPECT_DOUBLE_EQ(gnss_res.status.estimated_phase_error_ns, 0.0);
}

TEST(defense_timing_sync_supervisor_test, def_pnt_001_holdover_drift_accumulation_and_budget_countdown)
{
  timing_sync_supervisor_config cfg;
  cfg.local_oscillator             = holdover_oscillator_type::csac;
  cfg.csac_available               = true;
  cfg.csac_drift_ppb               = 0.05;   // 0.05 ns/s -> 1500 ns budget takes 30,000 s.
  cfg.phase_error_budget_ns        = 1500.0; // TS 38.104 TDD ±1.5 us.
  cfg.gnss_sample_timeout          = 5000ms;
  cfg.guard_expand_threshold_ratio = 0.70;

  timing_sync_supervisor sup(cfg);
  const time_point       t0{std::chrono::seconds{5000}};

  // Lock onto GNSS at t0.
  ASSERT_TRUE(sup.on_gnss_ptp_sample(t0, sec_to_ns(5000), true).accepted);

  // Advance 10,005 s without GNSS samples: GNSS times out at t0 + 5 s, leaving 10,000 s of CSAC holdover.
  auto st = sup.tick(t0 + std::chrono::seconds{10005});
  EXPECT_EQ(st.active_source, timing_sync_source::csac_holdover);
  EXPECT_EQ(st.state, timing_sync_state::holdover);
  EXPECT_EQ(st.holdover_elapsed, std::chrono::milliseconds{10000000});
  EXPECT_NEAR(st.estimated_phase_error_ns, 500.0, 1e-6);
  EXPECT_NEAR(st.budget_remaining_pct, 100.0 * 1000.0 / 1500.0, 1e-6);
  EXPECT_EQ(st.time_to_budget_exceeded, std::chrono::milliseconds{20000000});

  // Verify TCXO freerun oscillator model accumulates faster drift when CSAC fails.
  timing_sync_supervisor_config tcxo_cfg;
  tcxo_cfg.csac_available        = false;
  tcxo_cfg.tcxo_drift_ppb        = 50.0; // 50 ns/s -> 1500 ns takes 30 s.
  tcxo_cfg.phase_error_budget_ns = 1500.0;

  timing_sync_supervisor tcxo_sup(tcxo_cfg);
  tcxo_sup.tick(t0);
  auto tcxo_st = tcxo_sup.tick(t0 + 10s);
  EXPECT_EQ(tcxo_st.active_source, timing_sync_source::freerun_degraded);
  EXPECT_EQ(tcxo_st.holdover_elapsed, 10000ms);
  EXPECT_NEAR(tcxo_st.estimated_phase_error_ns, 500.0, 1e-6);
  EXPECT_EQ(tcxo_st.time_to_budget_exceeded, 20000ms);

  // Verify quadratic aging term adds expected phase error over extended holdover.
  timing_sync_supervisor_config aging_cfg;
  aging_cfg.csac_available          = true;
  aging_cfg.csac_drift_ppb          = 1.0;
  aging_cfg.drift_aging_ppb_per_day = 8.64; // 0.0001 ppb/s -> 0.5 * 0.0001 * 1000^2 = 50 ns after 1000 s.
  aging_cfg.phase_error_budget_ns   = 5000.0;

  timing_sync_supervisor aging_sup(aging_cfg);
  aging_sup.tick(t0);
  auto aging_st = aging_sup.tick(t0 + std::chrono::seconds{1000});
  EXPECT_NEAR(aging_st.estimated_phase_error_ns, 1000.0 + 50.0, 1e-6);
}

TEST(defense_timing_sync_supervisor_test, def_pnt_002_gnss_phase_step_jump_spoofing_rejected_and_quarantined)
{
  timing_sync_supervisor_config cfg;
  cfg.csac_available            = true;
  cfg.max_phase_step_ns         = 500;
  cfg.max_freq_slew_ppb_per_s   = 50.0;
  cfg.spoof_quarantine_duration = 60000ms;
  cfg.recovery_clean_samples    = 5;

  timing_sync_supervisor sup(cfg, &ocudulog::fetch_basic_logger("TEST"));
  const time_point       t0{std::chrono::seconds{2000}};

  // Clean 1 Hz GNSS lock.
  ASSERT_TRUE(sup.on_gnss_ptp_sample(t0, sec_to_ns(2000), true).apply_to_phy);
  auto s1 = sup.on_gnss_ptp_sample(t0 + 1s, sec_to_ns(2001) + 10, true);
  EXPECT_TRUE(s1.accepted);
  EXPECT_TRUE(s1.apply_to_phy);
  EXPECT_EQ(s1.status.spoofing_events_detected, 0U);

  // Inject spoofed +1200 ns phase step jump (> 500 ns limit).
  auto spoof = sup.on_gnss_ptp_sample(t0 + 2s, sec_to_ns(2002) + 1210, true);
  EXPECT_FALSE(spoof.accepted);
  EXPECT_FALSE(spoof.apply_to_phy);
  EXPECT_TRUE(spoof.spoofing_flagged);
  EXPECT_EQ(spoof.reject_reason, timing_reject_reason::phase_step_exceeded);
  EXPECT_EQ(spoof.measured_step_ns, 1200);
  EXPECT_EQ(spoof.status.spoofing_events_detected, 1U);
  EXPECT_TRUE(spoof.status.gnss_quarantined);
  EXPECT_EQ(spoof.status.quarantine_remaining, 60000ms);
  EXPECT_EQ(spoof.status.active_source, timing_sync_source::csac_holdover);
  EXPECT_EQ(spoof.status.state, timing_sync_state::holdover);
}

TEST(defense_timing_sync_supervisor_test, def_pnt_002_gnss_frequency_slew_meaconing_spoofing_rejected)
{
  timing_sync_supervisor_config cfg;
  cfg.csac_available            = true;
  cfg.max_phase_step_ns         = 500;
  cfg.max_freq_slew_ppb_per_s   = 50.0;
  cfg.spoof_quarantine_duration = 60000ms;

  timing_sync_supervisor sup(cfg, &ocudulog::fetch_basic_logger("TEST"));
  const time_point       t0{std::chrono::seconds{3000}};

  ASSERT_TRUE(sup.on_gnss_ptp_sample(t0, sec_to_ns(3000), true).apply_to_phy);
  // Small normal drift: +5 ns over 1 s -> 5 ppb, slew = 5 ppb/s (clean).
  ASSERT_TRUE(sup.on_gnss_ptp_sample(t0 + 1s, sec_to_ns(3001) + 5, true).apply_to_phy);

  // Meaconing pull-off: +200 ns over 1 s (below 500 ns step threshold, but slew = |200 - 5| / 1 = 195 ppb/s > 50 ppb/s).
  auto meacon = sup.on_gnss_ptp_sample(t0 + 2s, sec_to_ns(3002) + 205, true);
  EXPECT_FALSE(meacon.accepted);
  EXPECT_FALSE(meacon.apply_to_phy);
  EXPECT_TRUE(meacon.spoofing_flagged);
  EXPECT_EQ(meacon.reject_reason, timing_reject_reason::freq_slew_exceeded);
  EXPECT_NEAR(meacon.measured_slew_ppb_per_s, 195.0, 1e-6);
  EXPECT_EQ(meacon.status.spoofing_events_detected, 1U);
  EXPECT_TRUE(meacon.status.gnss_quarantined);
  EXPECT_EQ(meacon.status.active_source, timing_sync_source::csac_holdover);
}

TEST(defense_timing_sync_supervisor_test, def_pnt_002_quarantine_enforcement_and_clean_sample_recovery)
{
  timing_sync_supervisor_config cfg;
  cfg.csac_available            = true;
  cfg.csac_drift_ppb            = 0.05;
  cfg.max_phase_step_ns         = 500;
  cfg.max_freq_slew_ppb_per_s   = 50.0;
  cfg.spoof_quarantine_duration = 60000ms;
  cfg.recovery_clean_samples    = 5;

  timing_sync_supervisor sup(cfg, &ocudulog::fetch_basic_logger("TEST"));
  const time_point       t0{std::chrono::seconds{4000}};

  // Establish clean GNSS lock.
  ASSERT_TRUE(sup.on_gnss_ptp_sample(t0, sec_to_ns(4000), true).apply_to_phy);
  ASSERT_TRUE(sup.on_gnss_ptp_sample(t0 + 1s, sec_to_ns(4001), true).apply_to_phy);

  // Trigger spoofing quarantine at t0 + 2s (quarantine expires at t0 + 62s).
  auto spoof = sup.on_gnss_ptp_sample(t0 + 2s, sec_to_ns(4002) + 2500, true);
  ASSERT_TRUE(spoof.spoofing_flagged);
  ASSERT_EQ(spoof.status.spoofing_events_detected, 1U);

  // Samples during active quarantine are rejected even if clean.
  auto mid_q = sup.on_gnss_ptp_sample(t0 + 30s, sec_to_ns(4030), true);
  EXPECT_FALSE(mid_q.accepted);
  EXPECT_FALSE(mid_q.apply_to_phy);
  EXPECT_EQ(mid_q.reject_reason, timing_reject_reason::source_quarantined);
  EXPECT_EQ(mid_q.status.quarantine_remaining, 32000ms);

  // After quarantine expires (t0 + 63s), persistent spoofed bias (+5000 ns) re-quarantines GNSS.
  auto still_spoofed = sup.on_gnss_ptp_sample(t0 + 63s, sec_to_ns(4063) + 5000, true);
  EXPECT_FALSE(still_spoofed.accepted);
  EXPECT_TRUE(still_spoofed.spoofing_flagged);
  EXPECT_EQ(still_spoofed.reject_reason, timing_reject_reason::phase_step_exceeded);
  EXPECT_EQ(still_spoofed.status.spoofing_events_detected, 2U);
  EXPECT_EQ(still_spoofed.status.quarantine_remaining, 60000ms);

  // After second quarantine expires (t0 + 123s), feed 4 clean samples matching CSAC-predicted true time.
  for (uint32_t i = 0; i < 4; ++i) {
    const int64_t sec = 124 + static_cast<int64_t>(i);
    auto          rec = sup.on_gnss_ptp_sample(t0 + std::chrono::seconds{sec}, sec_to_ns(4000 + sec), true);
    EXPECT_FALSE(rec.accepted);
    EXPECT_FALSE(rec.apply_to_phy);
    EXPECT_EQ(rec.reject_reason, timing_reject_reason::recovery_pending);
    EXPECT_TRUE(rec.status.gnss_quarantined);
    EXPECT_EQ(rec.status.recovery_clean_count, i + 1);
    EXPECT_EQ(rec.status.active_source, timing_sync_source::csac_holdover);
  }

  // 5th consecutive clean sample completes recovery and re-locks onto gnss_ptp.
  auto relock = sup.on_gnss_ptp_sample(t0 + std::chrono::seconds{128}, sec_to_ns(4128), true);
  EXPECT_TRUE(relock.accepted);
  EXPECT_TRUE(relock.apply_to_phy);
  EXPECT_EQ(relock.reject_reason, timing_reject_reason::none);
  EXPECT_FALSE(relock.status.gnss_quarantined);
  EXPECT_EQ(relock.status.recovery_clean_count, 0U);
  EXPECT_EQ(relock.status.active_source, timing_sync_source::gnss_ptp);
  EXPECT_EQ(relock.status.state, timing_sync_state::locked);
  EXPECT_DOUBLE_EQ(relock.status.estimated_phase_error_ns, 0.0);
}

TEST(defense_timing_sync_supervisor_test, def_pnt_003_guard_expand_at_70_pct_and_rf_blanking_above_100_pct)
{
  timing_sync_supervisor_config cfg;
  cfg.local_oscillator             = holdover_oscillator_type::ocxo;
  cfg.csac_available               = true;
  cfg.ocxo_drift_ppb               = 5.0; // 5 ns/s -> 70% (1050 ns) at 210 s, 100% (1500 ns) at 300 s.
  cfg.phase_error_budget_ns        = 1500.0;
  cfg.guard_expand_threshold_ratio = 0.70;
  cfg.blank_rf_on_budget_exceeded  = true;

  timing_sync_supervisor sup(cfg, &ocudulog::fetch_basic_logger("TEST"));

  unsigned                                             guard_expand_count = 0;
  std::vector<bool>                                    rf_blank_events;
  std::vector<std::pair<timing_sync_state, timing_sync_state>> state_transitions;

  sup.set_policy_callbacks(timing_sync_policy_callbacks{
      .on_guard_expand_recommended =
          [&](const timing_sync_status& s) {
            ++guard_expand_count;
            // Verify re-entrant status query inside callback does not deadlock.
            EXPECT_TRUE(sup.get_status().guard_expand_recommended);
            EXPECT_GE(s.estimated_phase_error_ns, 1050.0);
          },
      .on_rf_blanking_change = [&](bool blank_rf, const timing_sync_status&) { rf_blank_events.push_back(blank_rf); },
      .on_state_transition   = [&](timing_sync_state prev, timing_sync_state next, const timing_sync_status&) {
        state_transitions.emplace_back(prev, next);
      }});

  const time_point t0{std::chrono::seconds{6000}};
  ASSERT_TRUE(sup.on_gnss_ptp_sample(t0, sec_to_ns(6000), true).accepted);
  // Explicit GNSS unlock enters holdover at t0 + 1 s.
  ASSERT_FALSE(sup.on_gnss_ptp_sample(t0 + 1s, sec_to_ns(6001), false).accepted);

  // At 209 s holdover: 1045 ns (< 1050 ns) -> still holdover, no alarm.
  auto st = sup.tick(t0 + std::chrono::seconds{210});
  EXPECT_EQ(st.state, timing_sync_state::holdover);
  EXPECT_FALSE(st.guard_expand_recommended);
  EXPECT_FALSE(st.rf_blanked);
  EXPECT_EQ(guard_expand_count, 0U);

  // At 210 s holdover: 1050 ns (70%) -> degraded + guard-expand callback fires once.
  st = sup.tick(t0 + std::chrono::seconds{211});
  EXPECT_EQ(st.state, timing_sync_state::degraded);
  EXPECT_TRUE(st.guard_expand_recommended);
  EXPECT_FALSE(st.rf_blanked);
  EXPECT_EQ(guard_expand_count, 1U);
  EXPECT_TRUE(rf_blank_events.empty());

  // At 300 s holdover: 1500 ns (100% boundary) -> still degraded, guard-expand does not refire.
  st = sup.tick(t0 + std::chrono::seconds{301});
  EXPECT_EQ(st.state, timing_sync_state::degraded);
  EXPECT_DOUBLE_EQ(st.budget_remaining_pct, 0.0);
  EXPECT_FALSE(st.rf_blanked);
  EXPECT_EQ(guard_expand_count, 1U);

  // At 301 s holdover: 1505 ns (> 1500 ns budget) -> fault_blanked + RF blanking engaged.
  st = sup.tick(t0 + std::chrono::seconds{302});
  EXPECT_EQ(st.state, timing_sync_state::fault_blanked);
  EXPECT_TRUE(st.rf_blanked);
  EXPECT_EQ(st.time_to_budget_exceeded, 0ms);
  ASSERT_EQ(rf_blank_events.size(), 1U);
  EXPECT_TRUE(rf_blank_events[0]);

  // Recovering clean GNSS disengages RF blanking and returns to locked state.
  auto recovered = sup.on_gnss_ptp_sample(t0 + std::chrono::seconds{303}, sec_to_ns(6303), true);
  EXPECT_TRUE(recovered.accepted);
  EXPECT_EQ(recovered.status.state, timing_sync_state::locked);
  EXPECT_FALSE(recovered.status.rf_blanked);
  EXPECT_FALSE(recovered.status.guard_expand_recommended);
  ASSERT_EQ(rf_blank_events.size(), 2U);
  EXPECT_FALSE(rf_blank_events[1]);
  EXPECT_FALSE(state_transitions.empty());
}

TEST(defense_timing_sync_supervisor_test, def_pnt_003_blank_rf_disabled_stays_degraded_without_blanking)
{
  timing_sync_supervisor_config cfg;
  cfg.csac_available              = false;
  cfg.tcxo_drift_ppb              = 50.0;
  cfg.phase_error_budget_ns       = 1500.0;
  cfg.blank_rf_on_budget_exceeded = false;

  timing_sync_supervisor sup(cfg);
  bool                   rf_blank_called = false;
  sup.set_policy_callbacks(timing_sync_policy_callbacks{
      .on_rf_blanking_change = [&](bool, const timing_sync_status&) { rf_blank_called = true; }});

  const time_point t0{std::chrono::seconds{7000}};
  sup.tick(t0);
  auto st = sup.tick(t0 + 40s); // 2000 ns > 1500 ns budget.
  EXPECT_EQ(st.state, timing_sync_state::degraded);
  EXPECT_TRUE(st.guard_expand_recommended);
  EXPECT_FALSE(st.rf_blanked);
  EXPECT_FALSE(rf_blank_called);
}

TEST(defense_timing_sync_supervisor_test, def_pnt_003_du_iab_manager_timing_bridge_gating)
{
  std::vector<du_cell_config>    cells{config_helpers::make_default_du_cell_config()};
  du_manager_test_bench          bench(cells);
  du_procedure_metrics_collector proc_metrics{false};
  bench.params.ran.iab.role                      = du_iab_role::iab_du;
  bench.params.ran.iab.bap_address               = 0x002U;
  bench.params.ran.iab.donor_bap_address         = 0x001U;
  bench.params.ran.iab.parent_bap_address        = 0x001U;
  bench.params.ran.iab.max_slew_samples_per_step = 32;

  auto ue_mng = std::make_unique<du_ue_manager>(
      bench.params, bench.mem_resources, bench.cell_res_alloc, bench.cell_mng, proc_metrics);
  du_iab_manager iab_mng(bench.params.ran.iab, *ue_mng, bench.logger, {}, /*auto_create_tun=*/false);

  mock_ru_timing_sync_actuator ru_sync;
  iab_mng.set_ru_timing_sync_handler(&ru_sync);

  timing_sync_supervisor_config pnt_cfg;
  pnt_cfg.csac_available              = true;
  pnt_cfg.max_phase_step_ns           = 500;
  pnt_cfg.max_ota_phase_step_ns       = 500;
  pnt_cfg.max_ota_freq_slew_ppb_per_s = 1000.0;
  pnt_cfg.tcxo_drift_ppb              = 50.0;
  pnt_cfg.phase_error_budget_ns       = 1500.0;
  timing_sync_supervisor supervisor(pnt_cfg, &bench.logger);
  iab_mng.set_timing_sync_supervisor(&supervisor);
  EXPECT_EQ(iab_mng.get_timing_sync_supervisor(), &supervisor);

  const time_point t0{std::chrono::seconds{8000}};

  // While GNSS is locked, OTA IAB timing updates feed standby health but must NOT overwrite RU SFN0 offset.
  ASSERT_TRUE(supervisor.on_gnss_ptp_sample(t0, sec_to_ns(8000), true).apply_to_phy);
  iab_ipc_timing_sync_t sync{};
  sync.ta_ns      = 0ULL;
  sync.t_delta_ns = 200LL;
  iab_mng.apply_timing_sync(sync, t0 + 1s);
  EXPECT_TRUE(ru_sync.offsets.empty());
  EXPECT_EQ(iab_mng.get_current_sfn0_offset_samples(), 0);
  EXPECT_TRUE(supervisor.get_status().ota_healthy);

  // Trigger GNSS spoofing + CSAC failure so OTA IAB sync becomes the active source.
  ASSERT_TRUE(supervisor.on_gnss_ptp_sample(t0 + 2s, sec_to_ns(8002) + 3000, true).spoofing_flagged);
  auto st = supervisor.on_csac_health(false, t0 + 2s);
  EXPECT_EQ(st.active_source, timing_sync_source::ota_iab_sync);
  EXPECT_EQ(st.state, timing_sync_state::ota_assisted);

  // Valid incremental OTA update (+200 ns step -> total 400 ns -> ~9 samples at 23.04 Msps) applies to RU.
  sync.t_delta_ns = 400LL;
  iab_mng.apply_timing_sync(sync, t0 + 3s);
  ASSERT_EQ(ru_sync.offsets.size(), 1U);
  EXPECT_EQ(ru_sync.offsets[0], 9);
  EXPECT_EQ(iab_mng.get_current_sfn0_offset_samples(), 9);

  // Anomalous OTA step jump (+50,000 ns) is rejected by supervisor and never reaches RU SFN0 actuator.
  sync.t_delta_ns = 50400LL;
  iab_mng.apply_timing_sync(sync, t0 + 4s);
  EXPECT_EQ(ru_sync.offsets.size(), 1U);
  EXPECT_EQ(iab_mng.get_current_sfn0_offset_samples(), 9);
  EXPECT_EQ(supervisor.get_status().ota_anomalies_detected, 1U);

  // When supervisor enters fault_blanked (forced freerun past budget), OTA updates are suppressed from RU.
  supervisor.set_source_override(timing_sync_source::freerun_degraded, false, t0 + 5s);
  st = supervisor.tick(t0 + 40s); // 35 s * 50 ppb = 1750 ns > 1500 ns -> fault_blanked.
  ASSERT_EQ(st.state, timing_sync_state::fault_blanked);
  ASSERT_TRUE(st.rf_blanked);

  sync.t_delta_ns = 500LL;
  iab_mng.apply_timing_sync(sync, t0 + 41s);
  EXPECT_EQ(ru_sync.offsets.size(), 1U);
  EXPECT_EQ(iab_mng.get_current_sfn0_offset_samples(), 9);

  iab_mng.stop();
}

TEST(defense_timing_sync_supervisor_test, def_pnt_004_remote_commands_status_override_and_validation)
{
  timing_sync_supervisor_config cfg;
  cfg.csac_available            = true;
  cfg.ocxo_drift_ppb            = 5.0;
  cfg.local_oscillator          = holdover_oscillator_type::ocxo;
  cfg.phase_error_budget_ns     = 1500.0;
  cfg.spoof_quarantine_duration = 60000ms;

  timing_sync_supervisor             supervisor(cfg);
  pnt_status_remote_command          status_cmd(supervisor);
  pnt_source_override_remote_command override_cmd(supervisor);

  EXPECT_EQ(status_cmd.get_name(), "pnt_status");
  EXPECT_EQ(override_cmd.get_name(), "pnt_source_override");

  const time_point t0{std::chrono::seconds{9000}};
  ASSERT_TRUE(supervisor.on_gnss_ptp_sample(t0, sec_to_ns(9000), true).apply_to_phy);

  // Query pnt_status while locked.
  auto res = status_cmd.execute(nlohmann::json::object());
  ASSERT_TRUE(res.has_value());
  EXPECT_EQ(res.value().at("active_source"), "gnss_ptp");
  EXPECT_EQ(res.value().at("override_source"), "auto");
  EXPECT_EQ(res.value().at("state"), "locked");
  EXPECT_EQ(res.value().at("holdover_elapsed_ms"), 0);
  EXPECT_DOUBLE_EQ(res.value().at("estimated_phase_error_ns").get<double>(), 0.0);
  EXPECT_DOUBLE_EQ(res.value().at("budget_remaining_pct").get<double>(), 100.0);
  EXPECT_EQ(res.value().at("spoofing_events_detected"), 0U);
  EXPECT_FALSE(res.value().at("gnss_quarantined").get<bool>());
  EXPECT_FALSE(res.value().at("rf_blanked").get<bool>());

  // Inject spoofing jump -> verify quarantine telemetry via pnt_status.
  ASSERT_TRUE(supervisor.on_gnss_ptp_sample(t0 + 1s, sec_to_ns(9001) + 5000, true).spoofing_flagged);
  supervisor.tick(t0 + 11s); // 10 s * 5 ppb = 50 ns holdover error, 50 s quarantine left.

  res = status_cmd.execute(nlohmann::json::object());
  ASSERT_TRUE(res.has_value());
  EXPECT_EQ(res.value().at("active_source"), "csac_holdover");
  EXPECT_EQ(res.value().at("state"), "holdover");
  EXPECT_EQ(res.value().at("holdover_elapsed_ms"), 10000);
  EXPECT_NEAR(res.value().at("estimated_phase_error_ns").get<double>(), 50.0, 1e-6);
  EXPECT_EQ(res.value().at("spoofing_events_detected"), 1U);
  EXPECT_TRUE(res.value().at("gnss_quarantined").get<bool>());
  EXPECT_EQ(res.value().at("quarantine_remaining_ms"), 50000);

  // Override to freerun_degraded without clearing quarantine.
  auto ov = override_cmd.execute({{"source", "freerun_degraded"}, {"clear_quarantine", false}});
  ASSERT_TRUE(ov.has_value());
  EXPECT_EQ(ov.value().at("active_source"), "freerun_degraded");
  EXPECT_EQ(ov.value().at("override_source"), "freerun_degraded");
  EXPECT_EQ(ov.value().at("state"), "degraded");
  EXPECT_TRUE(ov.value().at("gnss_quarantined").get<bool>());

  // Override to gnss_ptp WITHOUT clear_quarantine must not unlock quarantined GNSS.
  ov = override_cmd.execute({{"source", "gnss_ptp"}, {"clear_quarantine", false}});
  ASSERT_TRUE(ov.has_value());
  EXPECT_EQ(ov.value().at("override_source"), "gnss_ptp");
  EXPECT_NE(ov.value().at("active_source"), "gnss_ptp");
  EXPECT_TRUE(ov.value().at("gnss_quarantined").get<bool>());

  // Override to auto WITH clear_quarantine=true clears quarantine and permits clean GNSS re-lock.
  ov = override_cmd.execute({{"source", "auto"}, {"clear_quarantine", true}});
  ASSERT_TRUE(ov.has_value());
  EXPECT_EQ(ov.value().at("override_source"), "auto");
  EXPECT_FALSE(ov.value().at("gnss_quarantined").get<bool>());
  EXPECT_EQ(ov.value().at("quarantine_remaining_ms"), 0);

  ASSERT_TRUE(supervisor.on_gnss_ptp_sample(t0 + 12s, sec_to_ns(9012), true).apply_to_phy);
  res = status_cmd.execute(nlohmann::json::object());
  ASSERT_TRUE(res.has_value());
  EXPECT_EQ(res.value().at("active_source"), "gnss_ptp");
  EXPECT_EQ(res.value().at("state"), "locked");

  // Negative input validation tests.
  EXPECT_FALSE(status_cmd.execute(nlohmann::json::array()).has_value());
  EXPECT_FALSE(override_cmd.execute(nlohmann::json::array()).has_value());
  EXPECT_FALSE(override_cmd.execute(nlohmann::json::object()).has_value());
  EXPECT_FALSE(override_cmd.execute({{"source", 123}}).has_value());
  EXPECT_FALSE(override_cmd.execute({{"source", "invalid_clock"}}).has_value());
  EXPECT_FALSE(override_cmd.execute({{"source", "auto"}, {"clear_quarantine", "yes"}}).has_value());
}
