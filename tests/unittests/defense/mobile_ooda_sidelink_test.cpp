// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "apps/units/flexible_o_du/o_du_high/du_high/commands/mobile_ooda_remote_commands.h"
#include "lib/scheduler/defense/defense_ooda_engine.h"
#include "ocudu/du/du_high/defense_ooda_engine.h"
#include "ocudu/ran/defense/sidelink_relay_controller.h"
#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

using namespace ocudu;

namespace {

std::chrono::steady_clock::time_point t0()
{
  return std::chrono::steady_clock::time_point{std::chrono::seconds{1000}};
}

// ============================================================================
// MOB-ATT-002: Autonomous Closed-Loop EW OODA Policy Engine
// ============================================================================

TEST(mobile_ooda_sidelink_test, mob_att_002_wideband_jamming_triggers_escape_and_json_audit)
{
  ooda_policy_config cfg;
  cfg.enabled                 = true;
  cfg.auto_escape_on_wideband = true;
  cfg.action_cooldown         = std::chrono::milliseconds{5000};

  unsigned                 escape_calls = 0;
  std::vector<std::string> audit_payloads;
  ooda_action_callbacks    cbs;
  cbs.on_trigger_escape = [&](const ooda_action_event&) { ++escape_calls; };
  cbs.on_audit_event    = [&](std::string_view json_str, const ooda_action_event&) {
    audit_payloads.emplace_back(json_str);
  };

  defense_ooda_engine engine(cfg, cbs);

  ooda_observation obs;
  obs.antijam_status.state            = jammer_state::wideband_jamming;
  obs.antijam_status.jammed_prb_ratio = 0.65F;
  obs.active_ue_count                 = 4;
  obs.now                             = t0();

  const auto events = engine.evaluate(obs);
  ASSERT_EQ(events.size(), 1U);
  EXPECT_EQ(events[0].action, ooda_action_type::trigger_escape);
  EXPECT_EQ(escape_calls, 1U);
  ASSERT_EQ(audit_payloads.size(), 1U);

  // Verify structured JSON audit payload parses cleanly for TAK/SIEM ingestion.
  const nlohmann::json parsed = nlohmann::json::parse(audit_payloads[0]);
  EXPECT_EQ(parsed["event_type"], "ooda_action");
  EXPECT_EQ(parsed["action"], "trigger_escape");
  EXPECT_EQ(parsed["reason"], "wideband_jamming_detected");
  EXPECT_EQ(parsed["target"], "escape_channel");
  EXPECT_EQ(parsed["telemetry"]["jammer_state"], "wideband_jamming");
  EXPECT_EQ(parsed["telemetry"]["active_ue_count"], 4U);
}

TEST(mobile_ooda_sidelink_test, mob_att_002_pnt_holdover_70_pct_switches_to_ota_sync)
{
  ooda_policy_config cfg;
  cfg.enabled                      = true;
  cfg.auto_pnt_ota_on_holdover_pct = 70.0;
  cfg.action_cooldown              = std::chrono::milliseconds{5000};

  std::optional<defense::timing_sync_source> switched_source;
  ooda_action_callbacks                      cbs;
  cbs.on_switch_pnt_source = [&](defense::timing_sync_source src, const ooda_action_event&) { switched_source = src; };

  defense_ooda_engine engine(cfg, cbs);

  // 50% holdover consumed (< 70%) must NOT trigger switch.
  ooda_observation obs_ok;
  obs_ok.pnt_status.active_source        = defense::timing_sync_source::csac_holdover;
  obs_ok.pnt_status.state                = defense::timing_sync_state::holdover;
  obs_ok.pnt_status.ota_healthy          = true;
  obs_ok.pnt_status.budget_remaining_pct = 50.0;
  obs_ok.now                             = t0();
  EXPECT_TRUE(engine.evaluate(obs_ok).empty());
  EXPECT_FALSE(switched_source.has_value());

  // 70% consumed but OTA unhealthy must NOT switch blindly to unavailable OTA.
  ooda_observation obs_no_ota            = obs_ok;
  obs_no_ota.pnt_status.budget_remaining_pct = 30.0;
  obs_no_ota.pnt_status.ota_healthy      = false;
  obs_no_ota.now                         = t0() + std::chrono::seconds{1};
  EXPECT_TRUE(engine.evaluate(obs_no_ota).empty());
  EXPECT_FALSE(switched_source.has_value());

  // 70% consumed (budget_remaining_pct=30.0) with healthy OTA triggers autonomous switch to ota_iab_sync.
  ooda_observation obs_trigger               = obs_no_ota;
  obs_trigger.pnt_status.ota_healthy         = true;
  obs_trigger.pnt_status.estimated_phase_error_ns = 1050.0;
  obs_trigger.pnt_status.phase_error_budget_ns    = 1500.0;
  obs_trigger.now                            = t0() + std::chrono::seconds{2};
  const auto events                          = engine.evaluate(obs_trigger);
  ASSERT_EQ(events.size(), 1U);
  EXPECT_EQ(events[0].action, ooda_action_type::switch_pnt_source);
  ASSERT_TRUE(switched_source.has_value());
  EXPECT_EQ(*switched_source, defense::timing_sync_source::ota_iab_sync);
}

TEST(mobile_ooda_sidelink_test, mob_att_002_friendly_pci_collision_and_critical_threat_emcon)
{
  ooda_policy_config cfg;
  cfg.enabled                       = true;
  cfg.auto_escape_on_wideband       = false;
  cfg.auto_emcon_on_critical_threat = true;
  cfg.auto_son_on_pci_collision     = true;
  cfg.action_cooldown               = std::chrono::milliseconds{3000};

  unsigned                  son_calls = 0;
  std::optional<emcon_mode> emcon_target;
  ooda_action_callbacks     cbs;
  cbs.on_replan_son = [&](const ooda_action_event&) { ++son_calls; };
  cbs.on_set_emcon  = [&](emcon_mode mode, const ooda_action_event&) { emcon_target = mode; };

  defense_ooda_engine engine(cfg, cbs);

  // Friendly PCI collision triggers autonomous SON replan.
  ooda_observation obs_pci;
  obs_pci.friendly_pci_collision = true;
  obs_pci.now                    = t0();
  const auto pci_events          = engine.evaluate(obs_pci);
  ASSERT_EQ(pci_events.size(), 1U);
  EXPECT_EQ(pci_events[0].action, ooda_action_type::replan_son);
  EXPECT_EQ(son_calls, 1U);

  // Critical threat (wideband jamming overlapping SSB/CORESET#0) triggers autonomous EMCON silence.
  ooda_observation obs_crit;
  obs_crit.antijam_status.state                  = jammer_state::wideband_jamming;
  obs_crit.antijam_status.common_resource_jammed = true;
  obs_crit.emcon_status.mode                     = emcon_mode::active;
  obs_crit.now                                   = t0() + std::chrono::seconds{1};
  const auto crit_events                         = engine.evaluate(obs_crit);
  ASSERT_EQ(crit_events.size(), 1U);
  EXPECT_EQ(crit_events[0].action, ooda_action_type::set_emcon);
  ASSERT_TRUE(emcon_target.has_value());
  EXPECT_EQ(*emcon_target, emcon_mode::rx_only_silent);
}

TEST(mobile_ooda_sidelink_test, mob_att_002_per_action_cooldown_anti_flap_protection)
{
  ooda_policy_config cfg;
  cfg.enabled                 = true;
  cfg.auto_escape_on_wideband = true;
  cfg.auto_son_on_pci_collision = true;
  cfg.action_cooldown         = std::chrono::milliseconds{5000};

  unsigned              escape_calls = 0;
  unsigned              son_calls    = 0;
  ooda_action_callbacks cbs;
  cbs.on_trigger_escape = [&](const ooda_action_event&) { ++escape_calls; };
  cbs.on_replan_son     = [&](const ooda_action_event&) { ++son_calls; };

  defense_ooda_engine engine(cfg, cbs);

  ooda_observation obs;
  obs.antijam_status.state = jammer_state::wideband_jamming;
  obs.now                  = t0();

  // First wideband trigger dispatches immediately.
  EXPECT_EQ(engine.evaluate(obs).size(), 1U);
  EXPECT_EQ(escape_calls, 1U);

  // Second wideband observation 2 seconds later is suppressed by 5 s anti-flap cooldown.
  obs.now = t0() + std::chrono::milliseconds{2000};
  EXPECT_TRUE(engine.evaluate(obs).empty());
  EXPECT_EQ(escape_calls, 1U);

  // Independent action type (SON replan) is NOT blocked by escape's cooldown.
  obs.friendly_pci_collision = true;
  obs.now                    = t0() + std::chrono::milliseconds{3000};
  const auto mixed           = engine.evaluate(obs);
  ASSERT_EQ(mixed.size(), 1U);
  EXPECT_EQ(mixed[0].action, ooda_action_type::replan_son);
  EXPECT_EQ(son_calls, 1U);
  EXPECT_EQ(escape_calls, 1U);

  // After 5000 ms cooldown elapses from t0, escape triggers again.
  obs.friendly_pci_collision = false;
  obs.now                    = t0() + std::chrono::milliseconds{5000};
  const auto after_cd        = engine.evaluate(obs);
  ASSERT_EQ(after_cd.size(), 1U);
  EXPECT_EQ(after_cd[0].action, ooda_action_type::trigger_escape);
  EXPECT_EQ(escape_calls, 2U);

  const ooda_status_snapshot status = engine.get_status();
  EXPECT_EQ(status.escape_triggers, 2U);
  EXPECT_EQ(status.son_replans, 1U);
  EXPECT_EQ(status.actions_suppressed_cooldown, 2U);
}

TEST(mobile_ooda_sidelink_test, mob_att_002_remote_commands_ooda_policy_set_and_status)
{
  defense_ooda_engine            engine;
  ooda_policy_set_remote_command set_cmd(engine);
  ooda_status_remote_command     status_cmd(engine);

  EXPECT_EQ(set_cmd.get_name(), "ooda_policy_set");
  EXPECT_EQ(status_cmd.get_name(), "ooda_status");

  nlohmann::json update{
      {"enabled", true},
      {"auto_escape_on_wideband", true},
      {"auto_pnt_ota_on_holdover_pct", 65.5},
      {"auto_emcon_on_critical_threat", false},
      {"action_cooldown_ms", 8000},
  };
  auto res = set_cmd.execute(update);
  ASSERT_TRUE(res.has_value()) << res.error();
  EXPECT_EQ((*res)["policy"]["enabled"], true);
  EXPECT_DOUBLE_EQ((*res)["policy"]["auto_pnt_ota_on_holdover_pct"].get<double>(), 65.5);
  EXPECT_EQ((*res)["policy"]["auto_emcon_on_critical_threat"], false);
  EXPECT_EQ((*res)["policy"]["action_cooldown_ms"], 8000);

  // Invalid threshold (> 100%) and negative cooldown must be rejected.
  EXPECT_FALSE(set_cmd.execute(nlohmann::json{{"auto_pnt_ota_on_holdover_pct", 105.0}}).has_value());
  EXPECT_FALSE(set_cmd.execute(nlohmann::json{{"action_cooldown_ms", -10}}).has_value());

  // Trigger an event and inspect ooda_status JSON output.
  ooda_observation obs;
  obs.antijam_status.state = jammer_state::wideband_jamming;
  obs.now                  = t0();
  (void)engine.evaluate(obs);

  auto st = status_cmd.execute(nlohmann::json::object());
  ASSERT_TRUE(st.has_value()) << st.error();
  EXPECT_EQ((*st)["evaluations_total"], 1U);
  EXPECT_EQ((*st)["actions_dispatched_total"], 1U);
  EXPECT_EQ((*st)["escape_triggers"], 1U);
  EXPECT_EQ((*st)["recent_audit_events"].size(), 1U);
  EXPECT_EQ((*st)["last_action"]["action"], "trigger_escape");
}

// ============================================================================
// MOB-ATT-003: 5G NR Sidelink PC5 Resource Pool & EMCON U2N Relay Handoff
// ============================================================================

TEST(mobile_ooda_sidelink_test, mob_att_003_pc5_resource_pool_ts38331_validation)
{
  defense::sidelink_relay_controller ctrl;

  // Valid 3GPP TS 38.331 pool (10 PRBs x 5 subchannels = 50 PRBs, 30 kHz SCS, 23 dBm).
  defense::sl_resource_pool_config valid_pool;
  valid_pool.pool_id                 = 1;
  valid_pool.subchannel_size_prbs    = 10;
  valid_pool.num_subchannels         = 5;
  valid_pool.scs                     = subcarrier_spacing::kHz30;
  valid_pool.max_tx_power_dbm        = 23;
  valid_pool.sync_ref_priority       = defense::sl_sync_ref_priority::gnb_enb;
  valid_pool.mode_2_fallback_enabled = true;
  EXPECT_TRUE(ctrl.configure_pool(valid_pool).has_value());

  // Invalid pool_id (0 or 17).
  auto bad_id    = valid_pool;
  bad_id.pool_id = 0;
  EXPECT_FALSE(ctrl.configure_pool(bad_id).has_value());
  bad_id.pool_id = 17;
  EXPECT_FALSE(ctrl.configure_pool(bad_id).has_value());

  // Invalid TS 38.331 subchannel size (e.g., 14 PRBs).
  auto bad_sub                 = valid_pool;
  bad_sub.subchannel_size_prbs = 14;
  EXPECT_FALSE(ctrl.configure_pool(bad_sub).has_value());

  // Exceeds max carrier PRBs (100 x 3 = 300 > 275).
  auto bad_prbs                 = valid_pool;
  bad_prbs.subchannel_size_prbs = 100;
  bad_prbs.num_subchannels      = 3;
  EXPECT_FALSE(ctrl.configure_pool(bad_prbs).has_value());

  // Invalid SCS (240 kHz not supported on NR sidelink).
  auto bad_scs = valid_pool;
  bad_scs.scs  = subcarrier_spacing::kHz240;
  EXPECT_FALSE(ctrl.configure_pool(bad_scs).has_value());

  // Out-of-range TX power (> 33 dBm or < -30 dBm).
  auto bad_pwr            = valid_pool;
  bad_pwr.max_tx_power_dbm = 34;
  EXPECT_FALSE(ctrl.configure_pool(bad_pwr).has_value());
  bad_pwr.max_tx_power_dbm = -31;
  EXPECT_FALSE(ctrl.configure_pool(bad_pwr).has_value());
}

TEST(mobile_ooda_sidelink_test, mob_att_003_u2n_relay_selection_ranks_authorized_candidates)
{
  defense::sidelink_relay_controller ctrl;

  // Unauthorized UE with highest signal must NEVER be selected.
  ASSERT_TRUE(ctrl.update_relay_candidate({"ue-rogue", -60.0F, 100, 0, false}).has_value());
  // Authorized UE with critically low battery (< 15%) is filtered out.
  ASSERT_TRUE(ctrl.update_relay_candidate({"ue-lowbatt", -70.0F, 10, 0, true}).has_value());
  // Authorized UE saturated at max_remote_ues_per_relay (16) is filtered out.
  ASSERT_TRUE(ctrl.update_relay_candidate({"ue-full", -70.0F, 90, 16, true}).has_value());
  // Two eligible authorized relays: alpha has better RSRP, battery, and lower load than bravo.
  ASSERT_TRUE(ctrl.update_relay_candidate({"ue-bravo", -95.0F, 55, 6, true}).has_value());
  ASSERT_TRUE(ctrl.update_relay_candidate({"ue-alpha", -75.0F, 90, 1, true}).has_value());

  const auto best = ctrl.select_best_relay();
  ASSERT_TRUE(best.has_value());
  EXPECT_EQ(best->ue_id, "ue-alpha");

  const auto ranked = ctrl.select_top_relays(3U);
  ASSERT_EQ(ranked.size(), 2U);
  EXPECT_EQ(ranked[0].ue_id, "ue-alpha");
  EXPECT_EQ(ranked[1].ue_id, "ue-bravo");
}

TEST(mobile_ooda_sidelink_test, mob_att_003_emcon_and_backhaul_loss_mode2_handoff_and_recovery)
{
  defense::sidelink_relay_controller ctrl;

  // Configure pool 1 (Mode-1 only) and pool 2 (Mode-2 fallback enabled).
  defense::sl_resource_pool_config pool1{1, 10, 5, subcarrier_spacing::kHz30, 23, defense::sl_sync_ref_priority::gnb_enb, false};
  defense::sl_resource_pool_config pool2{2, 15, 4, subcarrier_spacing::kHz30, 23, defense::sl_sync_ref_priority::gnb_enb, true};
  ASSERT_TRUE(ctrl.configure_pool(pool1).has_value());
  ASSERT_TRUE(ctrl.configure_pool(pool2).has_value());

  ASSERT_TRUE(ctrl.update_relay_candidate({"squad-lead-1", -78.0F, 88, 2, true}).has_value());
  ASSERT_TRUE(ctrl.update_relay_candidate({"squad-lead-2", -84.0F, 72, 1, true}).has_value());
  ASSERT_TRUE(ctrl.update_relay_candidate({"unauth-ue", -65.0F, 99, 0, false}).has_value());

  unsigned handoff_cb_count = 0;
  ctrl.set_handoff_callback([&](const defense::sidelink_handoff_payload&) { ++handoff_cb_count; });

  // Enter EMCON rx_only_silent -> activates Mode-2 on pool 2 with sync_ref_ue priority and ranked authorized relays.
  const auto emcon_payload = ctrl.on_emcon_mode_changed(emcon_mode::rx_only_silent);
  EXPECT_TRUE(emcon_payload.mode_2_active);
  EXPECT_EQ(emcon_payload.trigger_reason, "emcon_rx_only_silent");
  ASSERT_TRUE(emcon_payload.active_pool.has_value());
  EXPECT_EQ(emcon_payload.active_pool->pool_id, 2U);
  EXPECT_EQ(emcon_payload.effective_sync_priority, defense::sl_sync_ref_priority::sync_ref_ue);
  ASSERT_EQ(emcon_payload.selected_relays.size(), 2U);
  EXPECT_EQ(emcon_payload.selected_relays[0].ue_id, "squad-lead-1");
  EXPECT_EQ(handoff_cb_count, 1U);

  // Verify structured JSON broadcast payload for dismounted PTT/ATAK mesh.
  const nlohmann::json bcast = nlohmann::json::parse(emcon_payload.broadcast_json);
  EXPECT_EQ(bcast["event_type"], "sidelink_pc5_handoff");
  EXPECT_EQ(bcast["sl_mode"], "mode_2_autonomous");
  EXPECT_EQ(bcast["mode_2_active"], true);
  EXPECT_EQ(bcast["resource_pool"]["pool_id"], 2U);
  EXPECT_EQ(bcast["u2n_relays"].size(), 2U);
  EXPECT_EQ(bcast["u2n_relays"][0]["ue_id"], "squad-lead-1");

  // Backhaul also drops while silent -> stays in Mode-2.
  const auto bh_drop = ctrl.on_backhaul_state_changed(true);
  EXPECT_TRUE(bh_drop.mode_2_active);

  // EMCON recovers to active, but backhaul is still isolated -> remains in Mode-2!
  const auto partial_rec = ctrl.on_emcon_mode_changed(emcon_mode::active);
  EXPECT_TRUE(partial_rec.mode_2_active);
  EXPECT_EQ(partial_rec.trigger_reason, "backhaul_isolated");

  // Backhaul recovers -> restores Mode-1 scheduled operation.
  const auto full_rec = ctrl.on_backhaul_state_changed(false);
  EXPECT_FALSE(full_rec.mode_2_active);
  EXPECT_EQ(full_rec.trigger_reason, "backhaul_recovered");
  const auto status = ctrl.get_status();
  EXPECT_EQ(status.active_mode, defense::sl_resource_allocation_mode::mode_1_scheduled);
  EXPECT_FALSE(status.mode_2_fallback_active);
  EXPECT_EQ(status.handoff_count, 1U);
}

TEST(mobile_ooda_sidelink_test, mob_att_003_remote_commands_sidelink_pool_set_and_status)
{
  defense::sidelink_relay_controller ctrl;
  sidelink_pool_set_remote_command   set_cmd(ctrl);
  sidelink_status_remote_command     status_cmd(ctrl);

  EXPECT_EQ(set_cmd.get_name(), "sidelink_pool_set");
  EXPECT_EQ(status_cmd.get_name(), "sidelink_status");

  nlohmann::json req{
      {"pool_id", 3},
      {"subchannel_size_prbs", 20},
      {"num_subchannels", 4},
      {"scs_khz", 30},
      {"max_tx_power_dbm", 23},
      {"sync_ref_priority", "gnss"},
      {"mode_2_fallback_enabled", true},
      {"relay_candidates",
       nlohmann::json::array({
           {{"ue_id", "relay-01"},
            {"relay_rsrp_dbm", -80.0},
            {"battery_pct", 85},
            {"connected_remote_ues", 2},
            {"authorized", true}},
       })},
      {"emcon_mode", "rx_only_silent"},
  };

  auto res = set_cmd.execute(req);
  ASSERT_TRUE(res.has_value()) << res.error();
  EXPECT_EQ((*res)["active_mode"], "mode_2_autonomous");
  EXPECT_EQ((*res)["mode_2_fallback_active"], true);
  EXPECT_EQ((*res)["active_pool_id"], 3U);
  EXPECT_EQ((*res)["configured_pools"].size(), 1U);
  EXPECT_EQ((*res)["selected_relays"].size(), 1U);
  EXPECT_EQ((*res)["selected_relays"][0]["ue_id"], "relay-01");

  // Reject invalid TS 38.331 pool parameters via remote command.
  nlohmann::json bad_req{{"pool_id", 4}, {"subchannel_size_prbs", 17}, {"num_subchannels", 2}};
  EXPECT_FALSE(set_cmd.execute(bad_req).has_value());

  auto st = status_cmd.execute(nlohmann::json::object());
  ASSERT_TRUE(st.has_value()) << st.error();
  EXPECT_EQ((*st)["handoff_count"], 1U);
  EXPECT_FALSE((*st)["last_broadcast_json"].get<std::string>().empty());
}

} // namespace
