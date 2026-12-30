// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "cu_cp_test_environment.h"
#include "cu_cp_test_messages.h"
#include "lib/cu_cp/ue_manager/ue_manager_impl.h"
#include "lib/cu_cp/up_resource_manager/up_resource_manager_impl.h"
#include "tests/test_doubles/f1ap/f1ap_test_message_validators.h"
#include "tests/test_doubles/f1ap/f1ap_test_messages.h"
#include "ocudu/asn1/f1ap/f1ap_pdu_contents.h"
#include "ocudu/asn1/rrc_nr/dl_ccch_msg.h"
#include "ocudu/cu_cp/cu_cp_qos_config_helpers.h"
#include "ocudu/cu_cp/defense_ddil_config.h"
#include "ocudu/f1ap/cu_cp/f1ap_cu_configuration_update.h"
#include "ocudu/gateways/satcom_ddil_profile.h"
#include "ocudu/support/executors/manual_task_worker.h"
#include <gtest/gtest.h>

using namespace ocudu;
using namespace ocucp;

namespace {

ngap_pdu_session_resource_setup_request make_arp_pdu_session_setup(pdu_session_id_t psi,
                                                                   qos_flow_id_t    qfi,
                                                                   five_qi_t        five_qi,
                                                                   arp_prio_level_t arp_prio,
                                                                   bool             may_preempt,
                                                                   bool             is_preemptable)
{
  ngap_pdu_session_resource_setup_request msg = generate_pdu_session_resource_setup(cu_cp_ue_index_t::min, psi, qfi);
  auto&                                   qos =
      msg.pdu_session_res_setup_items[psi].qos_flow_setup_request_items[qfi].qos_flow_level_qos_params;
  qos.qos_desc                                        = non_dyn_5qi_descriptor{.five_qi = five_qi};
  qos.alloc_retention_prio.prio_level_arp             = arp_prio;
  qos.alloc_retention_prio.may_trigger_preemption     = may_preempt;
  qos.alloc_retention_prio.is_preemptable             = is_preemptable;
  return msg;
}

class defense_ddil_holdover_test : public cu_cp_test_environment, public ::testing::Test
{
public:
  explicit defense_ddil_holdover_test(cu_cp_test_env_params env_params = {}) :
    cu_cp_test_environment(std::move(env_params))
  {
  }
};

class defense_ddil_holdover_enabled_test : public defense_ddil_holdover_test
{
public:
  defense_ddil_holdover_enabled_test() :
    defense_ddil_holdover_test([]() {
      cu_cp_test_env_params env_params;
      env_params.ddil.amf_holdover_enabled                 = true;
      env_params.ddil.amf_holdover_timeout                 = std::chrono::milliseconds{5000};
      env_params.ddil.preserve_active_sessions_on_amf_loss = true;
      env_params.ddil.bar_new_registrations_during_holdover = true;
      env_params.ddil.failover_to_backup_amf               = true;
      return env_params;
    }())
  {
  }
};

class defense_ddil_holdover_short_timeout_test : public defense_ddil_holdover_test
{
public:
  defense_ddil_holdover_short_timeout_test() :
    defense_ddil_holdover_test([]() {
      cu_cp_test_env_params env_params;
      env_params.ddil.amf_holdover_enabled                 = true;
      env_params.ddil.amf_holdover_timeout                 = std::chrono::milliseconds{250};
      env_params.ddil.preserve_active_sessions_on_amf_loss = true;
      env_params.ddil.bar_new_registrations_during_holdover = true;
      env_params.ddil.failover_to_backup_amf               = true;
      return env_params;
    }())
  {
  }
};

class defense_ddil_holdover_disabled_test : public defense_ddil_holdover_test
{
public:
  defense_ddil_holdover_disabled_test() : defense_ddil_holdover_test(cu_cp_test_env_params{}) {}
};

} // namespace

// ============================================================================
// DEF-DDIL-001: AMF Holdover / Autonomous Edge Survival & Recovery Tests
// ============================================================================

TEST_F(defense_ddil_holdover_enabled_test, amf_loss_preserves_active_ue_and_skips_cell_deactivation_then_recovers)
{
  run_ng_setup();

  auto du_ret = connect_new_du();
  ASSERT_TRUE(du_ret.has_value());
  unsigned du_idx = du_ret.value();
  ASSERT_TRUE(run_f1_setup(du_idx));

  auto cu_up_ret = connect_new_cu_up();
  ASSERT_TRUE(cu_up_ret.has_value());
  ASSERT_TRUE(run_e1_setup(cu_up_ret.value()));

  const gnb_du_ue_f1ap_id_t du_ue_f1ap_id = int_to_gnb_du_ue_f1ap_id(0);
  const rnti_t              crnti         = to_rnti(0x4601);
  ASSERT_TRUE(connect_new_ue(du_idx, du_ue_f1ap_id, crnti));

  // Drop N2 association to AMF while holdover is enabled.
  ASSERT_TRUE(drop_amf_connection(0));
  ASSERT_FALSE(get_cu_cp().get_ng_handler().amfs_are_connected());

  // Verify NO immediate UE Context Release Command or cell deactivation is sent to DU.
  f1ap_message f1ap_pdu;
  ASSERT_FALSE(wait_for_f1ap_tx_pdu(du_idx, f1ap_pdu, std::chrono::milliseconds{100}));

  // Verify active UE context remains alive in CU-CP during holdover.
  auto report = get_cu_cp().get_metrics_handler().request_metrics_report();
  ASSERT_EQ(report.ues.size(), 1U);

  // Verify holdover telemetry counters.
  amf_holdover_metrics metrics = get_cu_cp().get_amf_holdover_metrics();
  EXPECT_TRUE(metrics.active);
  EXPECT_EQ(metrics.holdover_entries, 1U);
  EXPECT_GE(metrics.sessions_preserved, 1U);
  EXPECT_EQ(metrics.successful_recoveries, 0U);
  EXPECT_EQ(metrics.timeout_releases, 0U);

  // Verify new UE registrations on the lost PLMN are barred during holdover while existing UE stays alive.
  {
    const gnb_du_ue_f1ap_id_t du_ue_f1ap_id_2 = int_to_gnb_du_ue_f1ap_id(1);
    const rnti_t              crnti_2         = to_rnti(0x4602);
    get_du(du_idx).push_ul_pdu(test_helpers::generate_init_ul_rrc_message_transfer(du_ue_f1ap_id_2, crnti_2));

    ASSERT_TRUE(wait_for_f1ap_tx_pdu(du_idx, f1ap_pdu));
    ASSERT_TRUE(test_helpers::is_valid_ue_context_release_command(f1ap_pdu));

    const auto& ue_rel = f1ap_pdu.pdu.init_msg().value.ue_context_release_cmd();
    auto        rel_complete = test_helpers::generate_ue_context_release_complete(
        int_to_gnb_cu_ue_f1ap_id(ue_rel->gnb_cu_ue_f1ap_id), du_ue_f1ap_id_2);
    get_du(du_idx).push_ul_pdu(rel_complete);

    // Original UE must still be preserved.
    report = get_cu_cp().get_metrics_handler().request_metrics_report();
    ASSERT_EQ(report.ues.size(), 1U);
  }

  // Reconnect AMF before holdover timeout expires.
  ASSERT_TRUE(reconnect_amf(0));
  ASSERT_TRUE(tick_until(
      std::chrono::milliseconds{1500}, [this]() { return get_cu_cp().get_ng_handler().amfs_are_connected(); }, false));

  // Holdover must resolve cleanly with preserved UE still active.
  metrics = get_cu_cp().get_amf_holdover_metrics();
  EXPECT_FALSE(metrics.active);
  EXPECT_EQ(metrics.holdover_entries, 1U);
  EXPECT_EQ(metrics.successful_recoveries, 1U);
  EXPECT_EQ(metrics.timeout_releases, 0U);

  report = get_cu_cp().get_metrics_handler().request_metrics_report();
  ASSERT_EQ(report.ues.size(), 1U);
}

TEST_F(defense_ddil_holdover_short_timeout_test, amf_holdover_timeout_triggers_graceful_release_and_deactivation)
{
  run_ng_setup();

  auto du_ret = connect_new_du();
  ASSERT_TRUE(du_ret.has_value());
  unsigned du_idx = du_ret.value();
  ASSERT_TRUE(run_f1_setup(du_idx));

  auto cu_up_ret = connect_new_cu_up();
  ASSERT_TRUE(cu_up_ret.has_value());
  ASSERT_TRUE(run_e1_setup(cu_up_ret.value()));

  const gnb_du_ue_f1ap_id_t du_ue_f1ap_id = int_to_gnb_du_ue_f1ap_id(0);
  const rnti_t              crnti         = to_rnti(0x4601);
  ASSERT_TRUE(connect_new_ue(du_idx, du_ue_f1ap_id, crnti));

  ASSERT_TRUE(drop_amf_connection(0));

  // Before the 250 ms holdover expires, UE must remain alive.
  f1ap_message f1ap_pdu;
  ASSERT_FALSE(wait_for_f1ap_tx_pdu(du_idx, f1ap_pdu, std::chrono::milliseconds{100}));
  ASSERT_EQ(get_cu_cp().get_metrics_handler().request_metrics_report().ues.size(), 1U);

  // Advance past the 250 ms holdover timeout: CU-CP must release the UE and deactivate the cell.
  ASSERT_TRUE(wait_for_f1ap_tx_pdu(du_idx, f1ap_pdu, std::chrono::milliseconds{500}));
  ASSERT_TRUE(test_helpers::is_valid_ue_context_release_command(f1ap_pdu));
  const auto& ue_rel = f1ap_pdu.pdu.init_msg().value.ue_context_release_cmd();
  get_du(du_idx).push_ul_pdu(test_helpers::generate_ue_context_release_complete(
      int_to_gnb_cu_ue_f1ap_id(ue_rel->gnb_cu_ue_f1ap_id), du_ue_f1ap_id));

  ASSERT_TRUE(wait_for_f1ap_tx_pdu(du_idx, f1ap_pdu, std::chrono::milliseconds{500}));
  ASSERT_TRUE(test_helpers::is_valid_gnb_cu_configuration_update(f1ap_pdu));
  get_du(du_idx).push_ul_pdu(test_helpers::generate_gnb_cu_configuration_update_acknowledgement({}));

  EXPECT_TRUE(get_cu_cp().get_metrics_handler().request_metrics_report().ues.empty());

  amf_holdover_metrics metrics = get_cu_cp().get_amf_holdover_metrics();
  EXPECT_FALSE(metrics.active);
  EXPECT_EQ(metrics.holdover_entries, 1U);
  EXPECT_EQ(metrics.successful_recoveries, 0U);
  EXPECT_EQ(metrics.timeout_releases, 1U);
}

TEST_F(defense_ddil_holdover_disabled_test, baseline_disabled_holdover_immediately_releases_ue_on_amf_loss)
{
  run_ng_setup();

  auto du_ret = connect_new_du();
  ASSERT_TRUE(du_ret.has_value());
  unsigned du_idx = du_ret.value();
  ASSERT_TRUE(run_f1_setup(du_idx));

  auto cu_up_ret = connect_new_cu_up();
  ASSERT_TRUE(cu_up_ret.has_value());
  ASSERT_TRUE(run_e1_setup(cu_up_ret.value()));

  const gnb_du_ue_f1ap_id_t du_ue_f1ap_id = int_to_gnb_du_ue_f1ap_id(0);
  const rnti_t              crnti         = to_rnti(0x4601);
  ASSERT_TRUE(connect_new_ue(du_idx, du_ue_f1ap_id, crnti));

  ASSERT_TRUE(drop_amf_connection(0));

  // Baseline mode releases UE immediately.
  f1ap_message f1ap_pdu;
  ASSERT_TRUE(wait_for_f1ap_tx_pdu(du_idx, f1ap_pdu, std::chrono::milliseconds{100}));
  ASSERT_TRUE(test_helpers::is_valid_ue_context_release_command(f1ap_pdu));

  const auto& ue_rel = f1ap_pdu.pdu.init_msg().value.ue_context_release_cmd();
  get_du(du_idx).push_ul_pdu(test_helpers::generate_ue_context_release_complete(
      int_to_gnb_cu_ue_f1ap_id(ue_rel->gnb_cu_ue_f1ap_id), du_ue_f1ap_id));

  ASSERT_TRUE(wait_for_f1ap_tx_pdu(du_idx, f1ap_pdu, std::chrono::milliseconds{100}));
  ASSERT_TRUE(test_helpers::is_valid_gnb_cu_configuration_update(f1ap_pdu));
  get_du(du_idx).push_ul_pdu(test_helpers::generate_gnb_cu_configuration_update_acknowledgement({}));

  amf_holdover_metrics metrics = get_cu_cp().get_amf_holdover_metrics();
  EXPECT_FALSE(metrics.active);
  EXPECT_EQ(metrics.holdover_entries, 0U);
}

// ============================================================================
// DEF-DDIL-002: SATCOM High-Latency / Lossy DDIL Transport Profile Tests
// ============================================================================

TEST(defense_satcom_ddil_profile_test, presets_roundtrip_and_scale_monotonically_across_orbits)
{
  const std::array<ddil_transport_profile, 4> profiles = {ddil_transport_profile::terrestrial,
                                                          ddil_transport_profile::leo_satcom,
                                                          ddil_transport_profile::meo_satcom,
                                                          ddil_transport_profile::geo_satcom};

  std::chrono::milliseconds prev_rto{0};
  std::chrono::milliseconds prev_ngap{0};

  for (ddil_transport_profile p : profiles) {
    auto parsed = parse_ddil_transport_profile(to_string(p));
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(*parsed, p);

    ddil_transport_preset preset = get_ddil_transport_preset(p);
    auto                  valid  = validate_satcom_ddil_profile(preset.sctp, preset.ran_timers, p);
    EXPECT_TRUE(valid.has_value()) << (valid.has_value() ? "" : valid.error());

    EXPECT_GT(preset.sctp.rto_initial, prev_rto);
    EXPECT_GT(preset.ran_timers.ngap_procedure_timeout, prev_ngap);
    prev_rto  = preset.sctp.rto_initial;
    prev_ngap = preset.ran_timers.ngap_procedure_timeout;
  }

  EXPECT_FALSE(parse_ddil_transport_profile("deep_space").has_value());

  // Verify apply_ddil_transport_profile populates unset SCTP fields without clobbering explicit overrides.
  sctp_network_gateway_config sctp_cfg;
  sctp_cfg.rto_max = std::chrono::milliseconds{20000};
  apply_ddil_transport_profile(sctp_cfg, ddil_transport_profile::geo_satcom, /*override_existing=*/false);
  EXPECT_EQ(sctp_cfg.rto_initial, std::chrono::milliseconds{2500});
  EXPECT_EQ(sctp_cfg.rto_min, std::chrono::milliseconds{1500});
  EXPECT_EQ(sctp_cfg.rto_max, std::chrono::milliseconds{20000});
  EXPECT_EQ(sctp_cfg.assoc_max_rxt, 20);

  // With override_existing=true, preset replaces existing value.
  apply_ddil_transport_profile(sctp_cfg, ddil_transport_profile::leo_satcom, /*override_existing=*/true);
  EXPECT_EQ(sctp_cfg.rto_initial, std::chrono::milliseconds{500});
  EXPECT_EQ(sctp_cfg.rto_max, std::chrono::milliseconds{4000});
  EXPECT_EQ(sctp_cfg.assoc_max_rxt, 12);
}

TEST(defense_satcom_ddil_profile_test, validator_rejects_underprovisioned_satcom_and_invalid_rrc_timers)
{
  const ddil_transport_preset terrestrial = get_ddil_transport_preset(ddil_transport_profile::terrestrial);
  const ddil_transport_preset geo         = get_ddil_transport_preset(ddil_transport_profile::geo_satcom);

  // Terrestrial SCTP timers are too aggressive for GEO SATCOM (>= 600 ms RTT).
  EXPECT_FALSE(
      validate_satcom_ddil_profile(terrestrial.sctp, geo.ran_timers, ddil_transport_profile::geo_satcom).has_value());

  // RTO.Initial < RTO.Min violates RFC 4960.
  {
    ddil_sctp_profile bad_sctp = geo.sctp;
    bad_sctp.rto_initial       = std::chrono::milliseconds{1000};
    EXPECT_FALSE(validate_satcom_ddil_profile(bad_sctp, geo.ran_timers, ddil_transport_profile::geo_satcom).has_value());
  }

  // NGAP timeout below 4x RTT is rejected.
  {
    ddil_ran_timer_profile bad_timers = geo.ran_timers;
    bad_timers.ngap_procedure_timeout = std::chrono::milliseconds{1000};
    EXPECT_FALSE(validate_satcom_ddil_profile(geo.sctp, bad_timers, ddil_transport_profile::geo_satcom).has_value());
  }

  // Illegal TS 38.331 T300 value (e.g., 777 ms) is rejected.
  {
    ddil_ran_timer_profile bad_timers = geo.ran_timers;
    bad_timers.rrc_t300               = std::chrono::milliseconds{777};
    EXPECT_FALSE(validate_satcom_ddil_profile(geo.sctp, bad_timers, ddil_transport_profile::geo_satcom).has_value());
  }
}

// ============================================================================
// DEF-DDIL-003: Mission Priority & ARP Preemption Admission Control Tests
// ============================================================================

TEST(defense_arp_preemption_test, intra_ue_preemption_evicts_lowest_priority_preemptable_victim)
{
  up_resource_manager_cfg cfg;
  cfg.five_qi_config         = config_helpers::make_default_cu_cp_qos_config_list();
  cfg.max_nof_drbs_per_ue    = 2;
  cfg.arp_preemption_enabled = true;

  up_resource_manager mgr(cfg);

  // Setup Session 1 (ARP 10, preemptable) and Session 2 (ARP 14, preemptable).
  {
    auto req1 = make_arp_pdu_session_setup(
        uint_to_pdu_session_id(1), uint_to_qos_flow_id(1), uint_to_five_qi(9), 10, false, true);
    ASSERT_TRUE(mgr.validate_request(req1.pdu_session_res_setup_items));
    auto upd1 = mgr.calculate_update(req1.pdu_session_res_setup_items, {});
    ASSERT_EQ(upd1.pdu_sessions_to_setup_list.size(), 1U);
    up_config_update_result res1;
    res1.pdu_sessions_added_list.push_back(upd1.pdu_sessions_to_setup_list.at(uint_to_pdu_session_id(1)));
    mgr.apply_config_update(res1);
  }
  {
    auto req2 = make_arp_pdu_session_setup(
        uint_to_pdu_session_id(2), uint_to_qos_flow_id(2), uint_to_five_qi(9), 14, false, true);
    ASSERT_TRUE(mgr.validate_request(req2.pdu_session_res_setup_items));
    auto upd2 = mgr.calculate_update(req2.pdu_session_res_setup_items, {});
    ASSERT_EQ(upd2.pdu_sessions_to_setup_list.size(), 1U);
    up_config_update_result res2;
    res2.pdu_sessions_added_list.push_back(upd2.pdu_sessions_to_setup_list.at(uint_to_pdu_session_id(2)));
    mgr.apply_config_update(res2);
  }
  ASSERT_EQ(mgr.get_nof_drbs(), 2U);

  // Incoming Mission Critical C2 bearer (ARP 1, may_trigger_preemption=true, 5QI 69) hits max_nof_drbs_per_ue=2.
  auto mission_req = make_arp_pdu_session_setup(
      uint_to_pdu_session_id(3), uint_to_qos_flow_id(3), uint_to_five_qi(69), 1, true, false);
  ASSERT_TRUE(mgr.validate_request(mission_req.pdu_session_res_setup_items));
  up_config_update upd = mgr.calculate_update(mission_req.pdu_session_res_setup_items, {});

  // Must preempt Session 2 (ARP 14, lowest priority) and admit Session 3 (ARP 1).
  ASSERT_EQ(upd.pdu_sessions_to_setup_list.size(), 1U);
  ASSERT_EQ(upd.preempted_drbs.size(), 1U);
  EXPECT_EQ(upd.preempted_drbs[0].pdu_session_id, uint_to_pdu_session_id(2));
  EXPECT_EQ(upd.preempted_drbs[0].prio_level_arp, 14U);
  ASSERT_EQ(upd.pdu_sessions_to_remove_list.size(), 1U);
  EXPECT_EQ(upd.pdu_sessions_to_remove_list[0], uint_to_pdu_session_id(2));

  up_config_update_result res;
  res.pdu_sessions_added_list.push_back(upd.pdu_sessions_to_setup_list.at(uint_to_pdu_session_id(3)));
  res.pdu_sessions_removed_list = upd.pdu_sessions_to_remove_list;
  mgr.apply_config_update(res);

  EXPECT_EQ(mgr.get_nof_drbs(), 2U);
  EXPECT_TRUE(mgr.has_pdu_session(uint_to_pdu_session_id(1)));
  EXPECT_FALSE(mgr.has_pdu_session(uint_to_pdu_session_id(2)));
  EXPECT_TRUE(mgr.has_pdu_session(uint_to_pdu_session_id(3)));
}

TEST(defense_arp_preemption_test, refuses_to_evict_non_preemptable_or_equal_higher_priority_bearers)
{
  up_resource_manager_cfg cfg;
  cfg.five_qi_config         = config_helpers::make_default_cu_cp_qos_config_list();
  cfg.max_nof_drbs_per_ue    = 1;
  cfg.arp_preemption_enabled = true;

  // Case 1: Active bearer is non-preemptable (is_preemptable=false).
  {
    up_resource_manager mgr(cfg);
    auto                req1 = make_arp_pdu_session_setup(
        uint_to_pdu_session_id(1), uint_to_qos_flow_id(1), uint_to_five_qi(9), 14, false, false);
    auto upd1 = mgr.calculate_update(req1.pdu_session_res_setup_items, {});
    up_config_update_result res1;
    res1.pdu_sessions_added_list.push_back(upd1.pdu_sessions_to_setup_list.at(uint_to_pdu_session_id(1)));
    mgr.apply_config_update(res1);

    auto req2 = make_arp_pdu_session_setup(
        uint_to_pdu_session_id(2), uint_to_qos_flow_id(2), uint_to_five_qi(69), 1, true, false);
    auto upd2 = mgr.calculate_update(req2.pdu_session_res_setup_items, {});
    EXPECT_TRUE(upd2.pdu_sessions_to_setup_list.empty());
    EXPECT_TRUE(upd2.preempted_drbs.empty());
  }

  // Case 2: Active bearer is preemptable, but has equal or higher priority (ARP 2 vs incoming ARP 2 and ARP 5).
  {
    up_resource_manager mgr(cfg);
    auto                req1 = make_arp_pdu_session_setup(
        uint_to_pdu_session_id(1), uint_to_qos_flow_id(1), uint_to_five_qi(69), 2, false, true);
    auto upd1 = mgr.calculate_update(req1.pdu_session_res_setup_items, {});
    up_config_update_result res1;
    res1.pdu_sessions_added_list.push_back(upd1.pdu_sessions_to_setup_list.at(uint_to_pdu_session_id(1)));
    mgr.apply_config_update(res1);

    // Equal priority (ARP 2): must not preempt.
    auto eq_req = make_arp_pdu_session_setup(
        uint_to_pdu_session_id(2), uint_to_qos_flow_id(2), uint_to_five_qi(69), 2, true, false);
    EXPECT_TRUE(mgr.calculate_update(eq_req.pdu_session_res_setup_items, {}).pdu_sessions_to_setup_list.empty());

    // Lower priority (ARP 5): must not preempt.
    auto low_req = make_arp_pdu_session_setup(
        uint_to_pdu_session_id(3), uint_to_qos_flow_id(3), uint_to_five_qi(9), 5, true, false);
    EXPECT_TRUE(mgr.calculate_update(low_req.pdu_session_res_setup_items, {}).pdu_sessions_to_setup_list.empty());

    // Higher priority (ARP 1) WITHOUT may_trigger_preemption: must not preempt.
    auto no_cap_req = make_arp_pdu_session_setup(
        uint_to_pdu_session_id(4), uint_to_qos_flow_id(4), uint_to_five_qi(69), 1, false, false);
    EXPECT_TRUE(mgr.calculate_update(no_cap_req.pdu_session_res_setup_items, {}).pdu_sessions_to_setup_list.empty());
  }

  // Case 3: Feature flag arp_preemption_enabled=false preserves baseline rejection.
  {
    up_resource_manager_cfg disabled_cfg = cfg;
    disabled_cfg.arp_preemption_enabled  = false;
    up_resource_manager mgr(disabled_cfg);

    auto req1 = make_arp_pdu_session_setup(
        uint_to_pdu_session_id(1), uint_to_qos_flow_id(1), uint_to_five_qi(9), 14, false, true);
    auto upd1 = mgr.calculate_update(req1.pdu_session_res_setup_items, {});
    up_config_update_result res1;
    res1.pdu_sessions_added_list.push_back(upd1.pdu_sessions_to_setup_list.at(uint_to_pdu_session_id(1)));
    mgr.apply_config_update(res1);

    auto req2 = make_arp_pdu_session_setup(
        uint_to_pdu_session_id(2), uint_to_qos_flow_id(2), uint_to_five_qi(69), 1, true, false);
    EXPECT_TRUE(mgr.calculate_update(req2.pdu_session_res_setup_items, {}).pdu_sessions_to_setup_list.empty());
  }
}

TEST(defense_arp_preemption_test, cross_ue_victim_selector_picks_lowest_priority_victim_on_same_cell)
{
  timer_manager      timers;
  manual_task_worker worker{64};

  ue_manager_config ue_cfg{};
  ue_cfg.gnb_id                  = {411, 22};
  ue_cfg.max_nof_ues             = 16;
  ue_cfg.drb_config              = config_helpers::make_default_cu_cp_qos_config_list();
  ue_cfg.max_nof_drbs_per_ue     = 8;
  ue_cfg.arp_preemption_enabled  = true;
  ue_cfg.max_total_drbs_per_cell = 2;

  ue_manager ue_mng(ue_cfg,
                    ue_manager_dependencies{
                        .timers = timers, .cu_cp_executor = worker, .logger = ocudulog::fetch_basic_logger("CU-CP")});

  const cu_cp_du_index_t du0 = cu_cp_du_index_t::min;
  const pci_t            pci0 = 1;
  const pci_t            pci1 = 2;

  cu_cp_ue_index_t ue_a = ue_mng.add_ue(du0);
  cu_cp_ue_index_t ue_b = ue_mng.add_ue(du0);
  cu_cp_ue_index_t ue_c = ue_mng.add_ue(du0);
  cu_cp_ue_index_t ue_d = ue_mng.add_ue(du0);

  ASSERT_TRUE(ue_mng.update_ue_context(ue_a, int_to_gnb_du_id(0), pci0, to_rnti(0x4601), to_du_cell_index(0)));
  ASSERT_TRUE(ue_mng.update_ue_context(ue_b, int_to_gnb_du_id(0), pci0, to_rnti(0x4602), to_du_cell_index(0)));
  ASSERT_TRUE(ue_mng.update_ue_context(ue_c, int_to_gnb_du_id(0), pci1, to_rnti(0x4603), to_du_cell_index(1)));
  ASSERT_TRUE(ue_mng.update_ue_context(ue_d, int_to_gnb_du_id(0), pci0, to_rnti(0x4604), to_du_cell_index(0)));

  auto install_bearer = [&](cu_cp_ue_index_t idx, arp_prio_level_t prio, bool preemptable) {
    cu_cp_ue* ue  = ue_mng.find_ue(idx);
    auto      req = make_arp_pdu_session_setup(
        uint_to_pdu_session_id(1), uint_to_qos_flow_id(1), uint_to_five_qi(9), prio, false, preemptable);
    auto upd = ue->get_up_resource_manager().calculate_update(req.pdu_session_res_setup_items, {});
    up_config_update_result res;
    res.pdu_sessions_added_list.push_back(upd.pdu_sessions_to_setup_list.at(uint_to_pdu_session_id(1)));
    ue->get_up_resource_manager().apply_config_update(res);
  };

  // UE A on cell 0: ARP 8, preemptable.
  install_bearer(ue_a, 8, true);
  // UE B on cell 0: ARP 13, preemptable (lowest priority on cell 0).
  install_bearer(ue_b, 13, true);
  // UE C on cell 1: ARP 15, preemptable (different cell, must NOT be selected for cell 0).
  install_bearer(ue_c, 15, true);

  EXPECT_EQ(ue_mng.get_total_nof_drbs_in_cell(du0, pci0), 2U);
  EXPECT_EQ(ue_mng.get_total_nof_drbs_in_cell(du0, pci1), 1U);

  auto victim = ue_mng.find_cross_ue_preemptable_victim(du0, pci0, ue_d, 1);
  ASSERT_TRUE(victim.has_value());
  EXPECT_EQ(victim->ue_index, ue_b);
  EXPECT_EQ(victim->prio_level_arp, 13U);

  // If incoming ARP priority is 13 (not strictly higher than UE B's 13), no victim on cell 0 is eligible.
  EXPECT_FALSE(ue_mng.find_cross_ue_preemptable_victim(du0, pci0, ue_d, 13).has_value());
}
