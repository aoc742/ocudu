// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "tests/ocudu_test_requirements.h"
#include "ocudu/ran/defense/iab_autonomous_reparent.h"
#include "ocudu/ran/defense/tactical_son_planner.h"
#include <chrono>
#include <cmath>
#include <gtest/gtest.h>

using namespace ocudu;
using namespace ocudu::defense;

namespace {

tactical_son_config make_default_son_config()
{
  tactical_son_config cfg;
  cfg.candidate_dl_arfcns   = {arfcn_t{632628}, arfcn_t{636000}, arfcn_t{640000}};
  cfg.candidate_pcis        = {10, 11, 13, 25, 37};
  cfg.candidate_prach_roots = {1, 20, 50, 90};
  cfg.min_tx_power_dbm      = 12.0F;
  cfg.max_tx_power_dbm      = 30.0F;
  cfg.replan_cooldown       = std::chrono::milliseconds{5000};
  cfg.observation_ttl       = std::chrono::milliseconds{30000};
  return cfg;
}

} // namespace

// ---------------------------------------------------------------------------
// MOB-RF-001: Autonomous RF Self-Planning & Tactical SON
// ---------------------------------------------------------------------------

TEST(mobile_autonomous_rf_test, mob_rf_001_initial_conflict_free_plan)
{
  OCUDU_TEST_REQUIREMENTS("MOB-RF-001");

  tactical_son_planner planner(make_default_son_config());
  const auto           t0  = tactical_son_planner::clock_t::now();
  const auto           res = planner.compute_plan(t0);

  ASSERT_TRUE(res.has_value()) << res.error();
  EXPECT_DOUBLE_EQ(res->collision_score, 0.0);
  EXPECT_FALSE(res->collisions.any());
  EXPECT_FLOAT_EQ(res->recommended_tx_power_dbm, 30.0F);
  EXPECT_EQ(res->dl_arfcn, arfcn_t{632628});
  EXPECT_EQ(res->pci, 10U);
  EXPECT_EQ(res->prach_root_seq_idx, 1U);
  EXPECT_EQ(planner.replan_count(), 1U);
}

TEST(mobile_autonomous_rf_test, mob_rf_001_resolves_exact_pci_collision)
{
  OCUDU_TEST_REQUIREMENTS("MOB-RF-001");

  tactical_son_config cfg = make_default_son_config();
  cfg.candidate_dl_arfcns = {arfcn_t{632628}};
  cfg.candidate_pcis      = {10, 25};
  cfg.candidate_prach_roots = {1, 50};
  cfg.replan_cooldown     = std::chrono::milliseconds{0};

  tactical_son_planner planner(cfg);
  const auto           t0 = tactical_son_planner::clock_t::now();

  son_rf_plan seeded;
  seeded.dl_arfcn                 = arfcn_t{632628};
  seeded.pci                      = 10;
  seeded.prach_root_seq_idx       = 1;
  seeded.recommended_tx_power_dbm = 30.0F;
  planner.set_active_plan(seeded);

  // Incoming bubble shares the same ARFCN, PCI 10, and PRACH root 1.
  planner.observe_neighbor(neighbor_cell_observation{.pci                = 10,
                                                     .dl_arfcn           = arfcn_t{632628},
                                                     .rsrp_dbm           = -82.0F,
                                                     .prach_root_seq_idx = 1,
                                                     .is_friendly_blue   = false,
                                                     .observed_at        = t0});

  const son_rf_plan eval_bad = planner.evaluate_candidate(arfcn_t{632628}, 10, 1, t0);
  EXPECT_TRUE(eval_bad.collisions.exact_pci_collision);
  EXPECT_TRUE(eval_bad.collisions.prach_root_overlap);
  EXPECT_GT(eval_bad.collision_score, 1000.0);

  const auto plan = planner.compute_plan(t0);
  ASSERT_TRUE(plan.has_value()) << plan.error();
  EXPECT_EQ(plan->pci, 25U);
  EXPECT_EQ(plan->prach_root_seq_idx, 50U);
  EXPECT_FALSE(plan->collisions.exact_pci_collision);
  EXPECT_FALSE(plan->collisions.prach_root_overlap);
  EXPECT_EQ(plan->reason, "resolved_exact_pci_collision");
}

TEST(mobile_autonomous_rf_test, mob_rf_001_avoids_pci_mod3_mod6_mod30_collisions)
{
  OCUDU_TEST_REQUIREMENTS("MOB-RF-001");

  tactical_son_config cfg;
  cfg.candidate_dl_arfcns   = {arfcn_t{632628}};
  // Neighbor PCI is 30 (mod3=0, mod6=0, mod30=0):
  // - PCI 60: collides mod3, mod6, mod30
  // - PCI 36: collides mod3, mod6 (not mod30)
  // - PCI 33: collides mod3 (not mod6, not mod30)
  // - PCI 31: conflict-free across mod3, mod6, mod30
  cfg.candidate_pcis        = {60, 36, 33, 31};
  cfg.candidate_prach_roots = {50};
  cfg.replan_cooldown       = std::chrono::milliseconds{0};

  tactical_son_planner planner(cfg);
  const auto           t0 = tactical_son_planner::clock_t::now();

  planner.observe_neighbor(neighbor_cell_observation{.pci                = 30,
                                                     .dl_arfcn           = arfcn_t{632628},
                                                     .rsrp_dbm           = -85.0F,
                                                     .prach_root_seq_idx = 1,
                                                     .is_friendly_blue   = false,
                                                     .observed_at        = t0});

  const auto eval_60 = planner.evaluate_candidate(arfcn_t{632628}, 60, 50, t0);
  EXPECT_FALSE(eval_60.collisions.exact_pci_collision);
  EXPECT_TRUE(eval_60.collisions.pci_mod3_collision);
  EXPECT_TRUE(eval_60.collisions.pci_mod6_collision);
  EXPECT_TRUE(eval_60.collisions.pci_mod30_collision);

  const auto eval_36 = planner.evaluate_candidate(arfcn_t{632628}, 36, 50, t0);
  EXPECT_TRUE(eval_36.collisions.pci_mod3_collision);
  EXPECT_TRUE(eval_36.collisions.pci_mod6_collision);
  EXPECT_FALSE(eval_36.collisions.pci_mod30_collision);

  const auto eval_33 = planner.evaluate_candidate(arfcn_t{632628}, 33, 50, t0);
  EXPECT_TRUE(eval_33.collisions.pci_mod3_collision);
  EXPECT_FALSE(eval_33.collisions.pci_mod6_collision);
  EXPECT_FALSE(eval_33.collisions.pci_mod30_collision);

  EXPECT_GT(eval_60.collision_score, eval_36.collision_score);
  EXPECT_GT(eval_36.collision_score, eval_33.collision_score);

  const auto plan = planner.compute_plan(t0);
  ASSERT_TRUE(plan.has_value()) << plan.error();
  EXPECT_EQ(plan->pci, 31U);
  EXPECT_DOUBLE_EQ(plan->collision_score, 0.0);
  EXPECT_FALSE(plan->collisions.any());
}

TEST(mobile_autonomous_rf_test, mob_rf_001_resolves_prach_root_overlap_with_wraparound)
{
  OCUDU_TEST_REQUIREMENTS("MOB-RF-001");

  tactical_son_config cfg;
  cfg.candidate_dl_arfcns   = {arfcn_t{632628}};
  cfg.candidate_pcis        = {11};
  cfg.candidate_prach_roots = {2, 134, 70};
  cfg.prach_root_space      = 138U;
  cfg.prach_root_separation = 10U;

  tactical_son_planner planner(cfg);
  const auto           t0 = tactical_son_planner::clock_t::now();

  // Neighbor uses root 136; in mod-138 circular space, distance to 2 is 4 (<10) and distance to 134 is 2 (<10).
  planner.observe_neighbor(neighbor_cell_observation{.pci                = 30,
                                                     .dl_arfcn           = arfcn_t{632628},
                                                     .rsrp_dbm           = -88.0F,
                                                     .prach_root_seq_idx = 136,
                                                     .is_friendly_blue   = false,
                                                     .observed_at        = t0});

  EXPECT_TRUE(planner.evaluate_candidate(arfcn_t{632628}, 11, 2, t0).collisions.prach_root_overlap);
  EXPECT_TRUE(planner.evaluate_candidate(arfcn_t{632628}, 11, 134, t0).collisions.prach_root_overlap);
  EXPECT_FALSE(planner.evaluate_candidate(arfcn_t{632628}, 11, 70, t0).collisions.prach_root_overlap);

  const auto plan = planner.compute_plan(t0);
  ASSERT_TRUE(plan.has_value()) << plan.error();
  EXPECT_EQ(plan->prach_root_seq_idx, 70U);
  EXPECT_DOUBLE_EQ(plan->collision_score, 0.0);
}

TEST(mobile_autonomous_rf_test, mob_rf_001_co_channel_friendly_interference_shift_and_power_backoff)
{
  OCUDU_TEST_REQUIREMENTS("MOB-RF-001");

  tactical_son_config cfg = make_default_son_config();
  cfg.replan_cooldown     = std::chrono::milliseconds{0};

  tactical_son_planner planner(cfg);
  const auto           t0 = tactical_son_planner::clock_t::now();

  // Friendly blue-force bubble drives onto ARFCN 632628 at strong RSRP (-75 dBm > -95 dBm threshold).
  planner.observe_neighbor(neighbor_cell_observation{.pci                = 55,
                                                     .dl_arfcn           = arfcn_t{632628},
                                                     .rsrp_dbm           = -75.0F,
                                                     .prach_root_seq_idx = 80,
                                                     .is_friendly_blue   = true,
                                                     .observed_at        = t0});

  const auto eval_co = planner.evaluate_candidate(arfcn_t{632628}, 11, 20, t0);
  EXPECT_TRUE(eval_co.collisions.co_channel_friendly_interference);
  // Excess is (-75 - (-95)) = 20 dB -> TX power backs off by 0.5 * 20 = 10 dB (30 -> 20 dBm).
  EXPECT_FLOAT_EQ(eval_co.recommended_tx_power_dbm, 20.0F);

  // Planner autonomously moves to clean alternate ARFCN 636000 at full power.
  const auto shifted = planner.compute_plan(t0);
  ASSERT_TRUE(shifted.has_value()) << shifted.error();
  EXPECT_EQ(shifted->dl_arfcn, arfcn_t{636000});
  EXPECT_DOUBLE_EQ(shifted->collision_score, 0.0);
  EXPECT_FLOAT_EQ(shifted->recommended_tx_power_dbm, 30.0F);

  // When all channels are occupied by friendly blue-force bubbles, verify TX power clamps cleanly to [min, max].
  tactical_son_config single_chan_cfg;
  single_chan_cfg.candidate_dl_arfcns            = {arfcn_t{632628}};
  single_chan_cfg.candidate_pcis                 = {11};
  single_chan_cfg.candidate_prach_roots          = {20};
  single_chan_cfg.min_tx_power_dbm               = 15.0F;
  single_chan_cfg.max_tx_power_dbm               = 30.0F;
  single_chan_cfg.friendly_interference_rsrp_dbm = -95.0F;

  tactical_son_planner constrained(single_chan_cfg);
  constrained.observe_neighbor(neighbor_cell_observation{.pci                = 55,
                                                         .dl_arfcn           = arfcn_t{632628},
                                                         .rsrp_dbm           = -50.0F,
                                                         .prach_root_seq_idx = 80,
                                                         .is_friendly_blue   = true,
                                                         .observed_at        = t0});
  const auto backed_off = constrained.compute_plan(t0);
  ASSERT_TRUE(backed_off.has_value());
  EXPECT_TRUE(backed_off->collisions.co_channel_friendly_interference);
  EXPECT_FLOAT_EQ(backed_off->recommended_tx_power_dbm, 15.0F);
}

TEST(mobile_autonomous_rf_test, mob_rf_001_cooldown_hysteresis_and_force_replan)
{
  OCUDU_TEST_REQUIREMENTS("MOB-RF-001");

  tactical_son_config cfg = make_default_son_config();
  cfg.replan_cooldown     = std::chrono::milliseconds{5000};
  cfg.replan_hysteresis_margin = 40.0;

  tactical_son_planner planner(cfg);
  const auto           t0 = tactical_son_planner::clock_t::now();

  const auto p0 = planner.compute_plan(t0);
  ASSERT_TRUE(p0.has_value());
  EXPECT_EQ(p0->dl_arfcn, arfcn_t{632628});
  EXPECT_EQ(p0->pci, 10U);
  EXPECT_TRUE(planner.is_in_cooldown(t0 + std::chrono::milliseconds{1000}));

  // Introduce exact PCI collision during cooldown: autonomous replan is held off until cooldown expires.
  planner.observe_neighbor(neighbor_cell_observation{.pci                = 10,
                                                     .dl_arfcn           = arfcn_t{632628},
                                                     .rsrp_dbm           = -80.0F,
                                                     .prach_root_seq_idx = 1,
                                                     .is_friendly_blue   = true,
                                                     .observed_at        = t0 + std::chrono::milliseconds{1000}});

  const auto during_cd = planner.compute_plan(t0 + std::chrono::milliseconds{2000}, false);
  ASSERT_TRUE(during_cd.has_value());
  EXPECT_EQ(during_cd->dl_arfcn, arfcn_t{632628});
  EXPECT_EQ(during_cd->pci, 10U);
  EXPECT_EQ(during_cd->reason, "cooldown_active");
  EXPECT_EQ(planner.replan_count(), 1U);

  // Forced replan overrides cooldown immediately.
  const auto forced = planner.compute_plan(t0 + std::chrono::milliseconds{2500}, true);
  ASSERT_TRUE(forced.has_value());
  EXPECT_EQ(forced->dl_arfcn, arfcn_t{636000});
  EXPECT_EQ(forced->reason, "forced_replan");
  EXPECT_EQ(planner.replan_count(), 2U);

  // After cooldown expires, a weak mod-30-only neighbor below hysteresis margin does not trigger a replan.
  const auto t_after = t0 + std::chrono::milliseconds{8000};
  planner.clear_observations();
  planner.observe_neighbor(neighbor_cell_observation{.pci                = 40, // 40 % 30 == 10 % 30
                                                     .dl_arfcn           = arfcn_t{636000},
                                                     .rsrp_dbm           = -125.0F,
                                                     .prach_root_seq_idx = 90,
                                                     .is_friendly_blue   = false,
                                                     .observed_at        = t_after});
  // Configure small mod-3/mod-6 weights so only mod-30 penalty (~15 < 40 hysteresis) applies.
  tactical_son_config hyst_cfg = cfg;
  hyst_cfg.candidate_dl_arfcns = {arfcn_t{636000}};
  hyst_cfg.candidate_pcis      = {10, 11};
  hyst_cfg.candidate_prach_roots = {1};
  hyst_cfg.pci_mod3_penalty    = 0.0;
  hyst_cfg.pci_mod6_penalty    = 0.0;
  hyst_cfg.pci_mod30_penalty   = 20.0;
  hyst_cfg.replan_hysteresis_margin = 50.0;
  tactical_son_planner hyst_planner(hyst_cfg);
  son_rf_plan          active;
  active.dl_arfcn           = arfcn_t{636000};
  active.pci                = 10;
  active.prach_root_seq_idx = 1;
  hyst_planner.set_active_plan(active);
  hyst_planner.observe_neighbor(neighbor_cell_observation{.pci                = 40,
                                                          .dl_arfcn           = arfcn_t{636000},
                                                          .rsrp_dbm           = -110.0F,
                                                          .prach_root_seq_idx = 90,
                                                          .is_friendly_blue   = false,
                                                          .observed_at        = t_after});

  const auto held = hyst_planner.compute_plan(t_after);
  ASSERT_TRUE(held.has_value());
  EXPECT_EQ(held->pci, 10U);
  EXPECT_EQ(held->reason, "hysteresis_retained");
}

TEST(mobile_autonomous_rf_test, mob_rf_001_ttl_expiry_and_invalid_pool_rejection)
{
  OCUDU_TEST_REQUIREMENTS("MOB-RF-001");

  tactical_son_config empty_cfg;
  tactical_son_planner bad_planner(empty_cfg);
  EXPECT_FALSE(bad_planner.compute_plan().has_value());

  tactical_son_config invalid_pci_cfg = make_default_son_config();
  invalid_pci_cfg.candidate_pcis      = {INVALID_PCI};
  tactical_son_planner bad_pci_planner(invalid_pci_cfg);
  EXPECT_FALSE(bad_pci_planner.compute_plan().has_value());

  tactical_son_config inv_pwr_cfg = make_default_son_config();
  inv_pwr_cfg.min_tx_power_dbm    = 35.0F;
  inv_pwr_cfg.max_tx_power_dbm    = 20.0F;
  tactical_son_planner bad_pwr_planner(inv_pwr_cfg);
  EXPECT_FALSE(bad_pwr_planner.compute_plan().has_value());

  tactical_son_config cfg = make_default_son_config();
  cfg.observation_ttl     = std::chrono::milliseconds{10000};
  tactical_son_planner planner(cfg);
  const auto           t0 = tactical_son_planner::clock_t::now();

  planner.observe_neighbor(neighbor_cell_observation{
      .pci = 10, .dl_arfcn = arfcn_t{632628}, .rsrp_dbm = -75.0F, .prach_root_seq_idx = 1, .observed_at = t0});
  EXPECT_EQ(planner.observations().size(), 1U);
  EXPECT_EQ(planner.prune_expired(t0 + std::chrono::milliseconds{15000}), 1U);
  EXPECT_TRUE(planner.observations().empty());
}

// ---------------------------------------------------------------------------
// MOB-RF-003: Autonomous Multi-Hop IAB Re-Parenting, Doppler & Group HO
// ---------------------------------------------------------------------------

TEST(mobile_autonomous_rf_test, mob_rf_003_weighted_tactical_utility_scoring)
{
  OCUDU_TEST_REQUIREMENTS("MOB-RF-003");

  iab_parent_selector_config cfg;
  cfg.self_node_id = 100;
  iab_parent_selector selector(cfg);

  // Donor A: strong RSRP, 0 hops, Primary PACE fiber, low load, stationary.
  iab_parent_candidate donor_a{
      .node_id         = 1,
      .pci             = 1,
      .dl_arfcn        = arfcn_t{632628},
      .rsrp_dbm        = -75.0F,
      .hop_count       = 0,
      .pace_tier_score = 1.0F,
      .load_pct        = 15.0F,
      .doppler_hz      = 0.0F,
      .ancestor_path   = {},
      .reachable       = true,
  };

  // Relay B: slightly stronger RSRP (-72 dBm), but 3 hops, Contingency PACE (0.5), 80% load, high UAV Doppler.
  iab_parent_candidate relay_b{
      .node_id         = 2,
      .pci             = 2,
      .dl_arfcn        = arfcn_t{632628},
      .rsrp_dbm        = -72.0F,
      .hop_count       = 3,
      .pace_tier_score = 0.5F,
      .load_pct        = 80.0F,
      .doppler_hz      = 1800.0F,
      .ancestor_path   = {10, 5, 1},
      .reachable       = true,
  };

  const std::vector<iab_parent_candidate> cands  = {relay_b, donor_a};
  const auto                              ranked = selector.rank_candidates(cands);
  ASSERT_EQ(ranked.size(), 2U);
  EXPECT_TRUE(ranked[0].eligible);
  EXPECT_TRUE(ranked[1].eligible);
  EXPECT_EQ(ranked[0].candidate.node_id, 1U);
  EXPECT_GT(ranked[0].utility_score, ranked[1].utility_score);
}

TEST(mobile_autonomous_rf_test, mob_rf_003_cycle_and_loop_free_ancestor_rejection)
{
  OCUDU_TEST_REQUIREMENTS("MOB-RF-003");

  iab_parent_selector_config cfg;
  cfg.self_node_id = 42;
  iab_parent_selector selector(cfg);
  selector.set_descendant_nodes({77, 88});

  // Self candidate.
  iab_parent_candidate self_loop{
      .node_id = 42, .rsrp_dbm = -65.0F, .hop_count = 0, .pace_tier_score = 1.0F, .ancestor_path = {}};
  // Upstream ancestor path passes through self_node_id (42 -> 50 -> 42 cycle).
  iab_parent_candidate ancestor_cycle{
      .node_id = 50, .rsrp_dbm = -65.0F, .hop_count = 1, .pace_tier_score = 1.0F, .ancestor_path = {42, 1}};
  // Ancestor path contains duplicate node ID (already looped upstream).
  iab_parent_candidate dup_cycle{
      .node_id = 51, .rsrp_dbm = -65.0F, .hop_count = 2, .pace_tier_score = 1.0F, .ancestor_path = {10, 11, 10}};
  // Candidate is a known downstream child of self.
  iab_parent_candidate child_loop{
      .node_id = 77, .rsrp_dbm = -65.0F, .hop_count = 1, .pace_tier_score = 1.0F, .ancestor_path = {99, 1}};
  // Clean loop-free parent.
  iab_parent_candidate clean_parent{
      .node_id = 20, .rsrp_dbm = -90.0F, .hop_count = 1, .pace_tier_score = 0.8F, .ancestor_path = {1}};

  EXPECT_TRUE(selector.would_create_loop(self_loop));
  EXPECT_TRUE(selector.would_create_loop(ancestor_cycle));
  EXPECT_TRUE(selector.would_create_loop(dup_cycle));
  EXPECT_TRUE(selector.would_create_loop(child_loop));
  EXPECT_FALSE(selector.would_create_loop(clean_parent));

  const auto sc_cycle = selector.score_candidate(ancestor_cycle);
  EXPECT_FALSE(sc_cycle.eligible);
  EXPECT_EQ(sc_cycle.reject_reason, "bap_routing_cycle_detected");

  const std::vector<iab_parent_candidate> cands = {self_loop, ancestor_cycle, dup_cycle, child_loop, clean_parent};
  const auto decision = selector.evaluate(cands, iab_parent_selector::clock_t::now());
  ASSERT_TRUE(decision.primary_parent.has_value());
  EXPECT_EQ(*decision.primary_parent, 20U);
}

TEST(mobile_autonomous_rf_test, mob_rf_003_make_before_break_ttt_hysteresis_fsm)
{
  OCUDU_TEST_REQUIREMENTS("MOB-RF-003");

  iab_parent_selector_config cfg;
  cfg.self_node_id             = 100;
  cfg.switch_hysteresis_margin = 0.10;
  cfg.ttt                      = std::chrono::milliseconds{500};
  cfg.switch_cooldown          = std::chrono::milliseconds{2000};

  iab_parent_selector selector(cfg);
  selector.set_primary_parent(10);

  const auto t0 = iab_parent_selector::clock_t::now();

  iab_parent_candidate p10{
      .node_id = 10, .rsrp_dbm = -95.0F, .hop_count = 2, .pace_tier_score = 0.6F, .load_pct = 50.0F, .ancestor_path = {1}};
  iab_parent_candidate p20_marginal{
      .node_id = 20, .rsrp_dbm = -93.0F, .hop_count = 2, .pace_tier_score = 0.6F, .load_pct = 45.0F, .ancestor_path = {1}};
  iab_parent_candidate p20_strong{
      .node_id = 20, .rsrp_dbm = -70.0F, .hop_count = 0, .pace_tier_score = 1.0F, .load_pct = 10.0F, .ancestor_path = {}};

  // Marginal improvement below hysteresis must not start TTT.
  const std::vector<iab_parent_candidate> marginal_cands = {p10, p20_marginal};
  const std::vector<iab_parent_candidate> strong_cands   = {p10, p20_strong};
  auto                                    d              = selector.evaluate(marginal_cands, t0);
  EXPECT_EQ(d.action, iab_reparent_action::none);
  EXPECT_EQ(d.reason, "hysteresis_not_met");

  // Strong parent starts TTT timer at t0 + 100 ms.
  d = selector.evaluate(strong_cands, t0 + std::chrono::milliseconds{100});
  EXPECT_EQ(d.action, iab_reparent_action::none);
  EXPECT_EQ(d.reason, "ttt_started");

  // Still inside 500 ms TTT at t0 + 400 ms.
  d = selector.evaluate(strong_cands, t0 + std::chrono::milliseconds{400});
  EXPECT_EQ(d.action, iab_reparent_action::none);
  EXPECT_EQ(d.reason, "ttt_pending");

  // TTT elapsed at t0 + 650 ms -> step 1: add_secondary_parent.
  d = selector.evaluate(strong_cands, t0 + std::chrono::milliseconds{650});
  EXPECT_EQ(d.action, iab_reparent_action::add_secondary_parent);
  EXPECT_EQ(d.phase, iab_reparent_phase::adding_secondary);
  ASSERT_TRUE(d.target_node.has_value());
  EXPECT_EQ(*d.target_node, 20U);
  EXPECT_EQ(*selector.primary_parent(), 10U);

  // Step 2: secondary established -> promote_secondary_to_primary.
  d = selector.on_secondary_parent_added(20, true, t0 + std::chrono::milliseconds{700});
  EXPECT_EQ(d.action, iab_reparent_action::promote_secondary_to_primary);
  EXPECT_EQ(d.phase, iab_reparent_phase::secondary_ready);
  ASSERT_TRUE(d.target_node.has_value());
  EXPECT_EQ(*d.target_node, 20U);

  // Step 3: secondary promoted -> release_old_primary (10).
  d = selector.on_secondary_promoted(20, true, t0 + std::chrono::milliseconds{750});
  EXPECT_EQ(d.action, iab_reparent_action::release_old_primary);
  EXPECT_EQ(d.phase, iab_reparent_phase::releasing_old_primary);
  ASSERT_TRUE(d.primary_parent.has_value());
  EXPECT_EQ(*d.primary_parent, 20U);
  ASSERT_TRUE(d.target_node.has_value());
  EXPECT_EQ(*d.target_node, 10U);

  // Step 4: old primary released -> stable + cooldown active.
  d = selector.on_old_primary_released(10, t0 + std::chrono::milliseconds{800});
  EXPECT_EQ(d.action, iab_reparent_action::none);
  EXPECT_EQ(d.phase, iab_reparent_phase::stable);
  EXPECT_EQ(selector.completed_switches(), 1U);
  EXPECT_TRUE(selector.is_in_cooldown(t0 + std::chrono::milliseconds{1500}));

  // Immediate switch back to a third strong parent during cooldown is suppressed while primary 20 is healthy.
  iab_parent_candidate p30_even_stronger{
      .node_id = 30, .rsrp_dbm = -65.0F, .hop_count = 0, .pace_tier_score = 1.0F, .load_pct = 0.0F, .ancestor_path = {}};
  p20_strong.rsrp_dbm                                = -100.0F;
  const std::vector<iab_parent_candidate> third_cands = {p20_strong, p30_even_stronger};
  d                                                  = selector.evaluate(third_cands, t0 + std::chrono::milliseconds{1500});
  EXPECT_EQ(d.action, iab_reparent_action::none);
  EXPECT_EQ(d.reason, "switch_cooldown_active");
}

TEST(mobile_autonomous_rf_test, mob_rf_003_make_before_break_rollback_and_emergency_failover)
{
  OCUDU_TEST_REQUIREMENTS("MOB-RF-003");

  iab_parent_selector_config cfg;
  cfg.self_node_id    = 100;
  cfg.ttt             = std::chrono::milliseconds{0};
  cfg.switch_cooldown = std::chrono::milliseconds{5000};

  iab_parent_selector selector(cfg);
  selector.set_primary_parent(10);
  const auto t0 = iab_parent_selector::clock_t::now();

  iab_parent_candidate p10{.node_id = 10, .rsrp_dbm = -105.0F, .hop_count = 2, .pace_tier_score = 0.5F};
  iab_parent_candidate p20{.node_id = 20, .rsrp_dbm = -70.0F, .hop_count = 0, .pace_tier_score = 1.0F};

  const std::vector<iab_parent_candidate> init_cands = {p10, p20};
  auto                                    d          = selector.evaluate(init_cands, t0);
  EXPECT_EQ(d.action, iab_reparent_action::add_secondary_parent);

  // Secondary setup failure cleanly retains original primary 10.
  d = selector.on_secondary_parent_added(20, false, t0 + std::chrono::milliseconds{50});
  EXPECT_EQ(d.phase, iab_reparent_phase::stable);
  EXPECT_EQ(*selector.primary_parent(), 10U);
  EXPECT_FALSE(selector.secondary_parent().has_value());

  // If primary becomes unreachable, immediate failover triggers without waiting for TTT/cooldown.
  p10.reachable                                       = false;
  const std::vector<iab_parent_candidate> fail_cands  = {p10, p20};
  d                                                   = selector.evaluate(fail_cands, t0 + std::chrono::milliseconds{100});
  EXPECT_EQ(d.action, iab_reparent_action::add_secondary_parent);
  EXPECT_EQ(d.reason, "primary_unhealthy_failover");
}

TEST(mobile_autonomous_rf_test, mob_rf_003_doppler_precompensation_and_ta_drift)
{
  OCUDU_TEST_REQUIREMENTS("MOB-RF-003");

  doppler_precompensator precomp;

  // UAV relay approaching at 100 m/s (~360 km/h) on 3.5 GHz carrier (SCS 30 kHz), accelerating at 5 m/s^2.
  doppler_motion_sample sample;
  sample.radial_velocity_mps      = 100.0;
  sample.carrier_freq_hz          = 3.5e9;
  sample.radial_acceleration_mps2 = 5.0;
  sample.scs                      = subcarrier_spacing::kHz30;

  const doppler_precomp_result res = precomp.compute(sample);
  const double                 expected_doppler = (100.0 / SPEED_OF_LIGHT_MPS) * 3.5e9;
  EXPECT_NEAR(res.observed_doppler_hz, expected_doppler, 1e-6);
  EXPECT_NEAR(res.precomp_freq_offset_hz, -expected_doppler, 1e-6);
  EXPECT_NEAR(res.precomp_freq_drift_hz_per_s, -(5.0 / SPEED_OF_LIGHT_MPS) * 3.5e9, 1e-6);

  // Round-trip TA drift rate = -2 * v / c = -667.128 ns/s = -0.667128 us/s.
  const double expected_ta_s_per_s = -2.0 * (100.0 / SPEED_OF_LIGHT_MPS);
  EXPECT_NEAR(res.ta_drift_rate_s_per_s, expected_ta_s_per_s, 1e-12);
  EXPECT_NEAR(res.ta_drift_rate_us_per_s, expected_ta_s_per_s * 1e6, 1e-6);
  // For SCS=30 kHz (mu=1), 1 TA unit = 16 * 64 * T_c / 2 = 260.4167 ns -> ~ -2.5618 TA units/s.
  EXPECT_NEAR(res.ta_command_units_per_s, -2.56177, 1e-3);
  EXPECT_FALSE(res.clamped);

  // Verify safety clamping on extreme velocity and EMA smoothing.
  doppler_precompensator clamped_precomp(doppler_precomp_config{.max_abs_precomp_hz = 500.0, .ema_alpha = 0.5});
  const auto             clamped_res = clamped_precomp.update(sample);
  EXPECT_TRUE(clamped_res.clamped);
  EXPECT_DOUBLE_EQ(clamped_res.precomp_freq_offset_hz, -500.0);
}

TEST(mobile_autonomous_rf_test, mob_rf_003_group_handover_arp_ordering_and_rate_pacing)
{
  OCUDU_TEST_REQUIREMENTS("MOB-RF-003");

  group_ho_config cfg;
  cfg.max_handovers_per_window = 3U;
  cfg.pacing_window            = std::chrono::milliseconds{100};
  group_handover_coordinator coord(cfg);

  const std::vector<group_ho_ue_entry> ues = {
      {.ue_id = 101, .arp_priority = 15, .emergency_or_mps = false, .rsrp_dbm = -90.0F},
      {.ue_id = 102, .arp_priority = 5, .emergency_or_mps = false, .rsrp_dbm = -85.0F},
      {.ue_id = 103, .arp_priority = 1, .emergency_or_mps = false, .rsrp_dbm = -80.0F},
      {.ue_id = 104, .arp_priority = 1, .emergency_or_mps = true, .rsrp_dbm = -75.0F},
      {.ue_id = 105, .arp_priority = 5, .emergency_or_mps = false, .rsrp_dbm = -105.0F},
      {.ue_id = 106, .arp_priority = 10, .emergency_or_mps = false, .rsrp_dbm = -95.0F},
      {.ue_id = 107, .arp_priority = 2, .emergency_or_mps = false, .rsrp_dbm = -88.0F},
      // Duplicate UE 105 with worse priority should be deduplicated keeping ARP 5.
      {.ue_id = 105, .arp_priority = 12, .emergency_or_mps = false, .rsrp_dbm = -80.0F},
  };

  const group_ho_plan plan = coord.build_plan(10, 20, ues);
  EXPECT_EQ(plan.source_node_id, 10U);
  EXPECT_EQ(plan.target_node_id, 20U);
  EXPECT_EQ(plan.total_ues, 7U);
  ASSERT_EQ(plan.batches.size(), 3U);
  EXPECT_EQ(plan.estimated_total_duration, std::chrono::milliseconds{200});

  // Batch 0 (t+0ms): UE 104 (ARP 1 + MPS), UE 103 (ARP 1), UE 107 (ARP 2).
  ASSERT_EQ(plan.batches[0].ues.size(), 3U);
  EXPECT_EQ(plan.batches[0].scheduled_offset, std::chrono::milliseconds{0});
  EXPECT_EQ(plan.batches[0].ues[0].ue_id, 104U);
  EXPECT_EQ(plan.batches[0].ues[1].ue_id, 103U);
  EXPECT_EQ(plan.batches[0].ues[2].ue_id, 107U);

  // Batch 1 (t+100ms): UE 105 (ARP 5, weaker RSRP -105), UE 102 (ARP 5, -85), UE 106 (ARP 10).
  ASSERT_EQ(plan.batches[1].ues.size(), 3U);
  EXPECT_EQ(plan.batches[1].scheduled_offset, std::chrono::milliseconds{100});
  EXPECT_EQ(plan.batches[1].ues[0].ue_id, 105U);
  EXPECT_EQ(plan.batches[1].ues[1].ue_id, 102U);
  EXPECT_EQ(plan.batches[1].ues[2].ue_id, 106U);

  // Batch 2 (t+200ms): UE 101 (ARP 15).
  ASSERT_EQ(plan.batches[2].ues.size(), 1U);
  EXPECT_EQ(plan.batches[2].scheduled_offset, std::chrono::milliseconds{200});
  EXPECT_EQ(plan.batches[2].ues[0].ue_id, 101U);

  // Verify rate-paced stateful dispatch blocks early pop and releases batches on window boundaries.
  const auto t0 = group_handover_coordinator::clock_t::now();
  coord.start_execution(plan, t0);
  EXPECT_TRUE(coord.is_active());
  EXPECT_EQ(coord.remaining_batches(), 3U);

  auto b0 = coord.pop_ready_batch(t0);
  ASSERT_TRUE(b0.has_value());
  EXPECT_EQ(b0->batch_index, 0U);
  EXPECT_FALSE(coord.pop_ready_batch(t0 + std::chrono::milliseconds{50}).has_value());

  auto b1 = coord.pop_ready_batch(t0 + std::chrono::milliseconds{100});
  ASSERT_TRUE(b1.has_value());
  EXPECT_EQ(b1->batch_index, 1U);
  EXPECT_FALSE(coord.pop_ready_batch(t0 + std::chrono::milliseconds{199}).has_value());

  auto b2 = coord.pop_ready_batch(t0 + std::chrono::milliseconds{200});
  ASSERT_TRUE(b2.has_value());
  EXPECT_EQ(b2->batch_index, 2U);
  EXPECT_FALSE(coord.is_active());
  EXPECT_EQ(coord.dispatched_ues(), 7U);
}
