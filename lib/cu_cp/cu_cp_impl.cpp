// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "cu_cp_impl.h"
#include "../rrc/ue/rrc_asn1_helpers.h"
#include "bounded_executor_dispatch.h"
#include "du_processor/du_processor_impl.h"
#include "du_processor/du_processor_repository.h"
#include "eps_fallback/eps_fallback_helpers.h"
#include "metrics_handler/metrics_handler_impl.h"
#include "mobility_manager/mobility_manager_helpers.h"
#include "routines/amf_connection_loss_routine.h"
#include "routines/cell_activation_routine.h"
#include "routines/cell_barring_routine.h"
#include "routines/cell_deactivation_routine.h"
#include "routines/cell_lifecycle_target.h"
#include "routines/iab/iab_route_update_routine.h"
#include "routines/initial_context_setup_routine.h"
#include "routines/mobility/conditional_handover_cancellation_routine.h"
#include "routines/mobility/conditional_handover_coordinator_routine.h"
#include "routines/mobility/conditional_handover_source_routine.h"
#include "routines/mobility/conditional_handover_target_routine.h"
#include "routines/mobility/inter_cu_conditional_handover_source_completion_routine.h"
#include "routines/mobility/inter_cu_conditional_handover_target_execution_routine.h"
#include "routines/mobility/inter_cu_handover_execution_target_routine.h"
#include "routines/mobility/inter_cu_handover_source_routine.h"
#include "routines/mobility/inter_cu_handover_target_routine.h"
#include "routines/mobility/intra_cu_handover_routine.h"
#include "routines/mobility/intra_cu_handover_target_routine.h"
#include "routines/mobility/mobility_helpers.h"
#include "routines/mobility/retrieved_context_path_switch_routine.h"
#include "routines/mobility/retrieved_context_resume_routine.h"
#include "routines/mobility/retrieved_context_setup_routine.h"
#include "routines/mobility/ue_context_retrieval_helpers.h"
#include "routines/mobility/ue_context_retrieval_new_node_routine.h"
#include "routines/pdu_session_resource_modification_routine.h"
#include "routines/pdu_session_resource_release_routine.h"
#include "routines/pdu_session_resource_setup_routine.h"
#include "routines/positioning/location_measurement_indication_routine.h"
#include "routines/positioning/trp_information_exchange_routine.h"
#include "routines/reestablishment_context_modification_routine.h"
#include "routines/ue_amf_context_release_request_routine.h"
#include "routines/ue_context_release_routine.h"
#include "routines/ue_removal_routine.h"
#include "routines/ue_resume_routine.h"
#include "routines/ue_suspend_routine.h"
#include "routines/ue_transaction_info_release_routine.h"
#include "routines/write_replace_warning_routine.h"
#include "ocudu/adt/format.h"
#include "ocudu/asn1/rrc_nr/cell_group_config.h"
#include "ocudu/asn1/rrc_nr/rrc_nr.h"
#include "ocudu/cu_cp/cu_cp_ntn_ref_time_store.h"
#include "ocudu/f1ap/cu_cp/f1ap_cu.h"
#include "ocudu/nrppa/nrppa.h"
#include "ocudu/nrppa/nrppa_factory.h"
#include "ocudu/ntn/ntn_configuration_manager.h"
#include "ocudu/ran/cause/common.h"
#include "ocudu/ran/cause/e1ap_cause_converters.h"
#include "ocudu/ran/cause/ngap_cause.h"
#include "ocudu/ran/cu_cp_location_reporting_types.h"
#include "ocudu/ran/plmn_identity.h"
#include "ocudu/ran/time/radio_frame.h"
#include "ocudu/security/iab_ipsec_xfrm.h"
#include "ocudu/support/async/async_no_op_task.h"
#include "ocudu/support/async/coroutine.h"
#include "ocudu/support/synchronization/sync_event.h"
#include "ocudu/xnap/xnap.h"
#include <arpa/inet.h>
#include <chrono>
#include <dlfcn.h>
#include <future>
#include <thread>

using namespace ocudu;
using namespace ocucp;

static void assert_cu_cp_configuration_valid(const cu_cp_configuration& cfg)
{
  ocudu_assert(!cfg.ngap.amfs.empty(), "No NGAPs configured");
  report_error_if_not(cfg.admission.max_nof_dus <= CU_CP_MAX_NOF_DUS, "Invalid max number of DUs");
  report_error_if_not(cfg.admission.max_nof_cu_ups <= CU_CP_MAX_NOF_CU_UPS, "Invalid max number of CU-UPs");
}

static void assert_cu_cp_dependencies_valid(const cu_cp_configuration& cfg, const cu_cp_dependencies& dependencies)
{
  ocudu_assert(std::all_of(dependencies.n2_gws.begin(),
                           dependencies.n2_gws.end(),
                           [](const auto* n2_gw) { return n2_gw != nullptr; }),
               "Invalid N2 GW client handler");

  if (!cfg.xnap.peers.empty()) {
    ocudu_assert(!dependencies.xnc_gws.empty(), "No Xn-C gateways configured for XNAP peers");
  }
}

static std::vector<supported_tracking_area>
extract_supported_tas(const std::vector<cu_cp_configuration::amf_configuration>& ngap_cfgs)
{
  std::vector<supported_tracking_area> supported_tas;
  for (const auto& ngap_cfg : ngap_cfgs) {
    for (const auto& supported_ta : ngap_cfg.supported_tas) {
      supported_tas.push_back(supported_ta);
    }
  }
  return supported_tas;
}

static std::vector<nr_cell_identity>
create_nr_cell_identities(const std::optional<ocudu_ntn::ntn_configuration_manager_config>& cfg)
{
  if (!cfg.has_value() || cfg->cells.empty()) {
    return {};
  }

  std::vector<nr_cell_identity> ntn_cell_ids;

  ntn_cell_ids.reserve(cfg->cells.size());
  for (const ocudu_ntn::ntn_cell_config& ntn_cell : cfg->cells) {
    ntn_cell_ids.push_back(ntn_cell.nr_cgi.nci);
  }

  return ntn_cell_ids;
}

cu_cp_impl::cu_cp_impl(const cu_cp_configuration& config_, const cu_cp_dependencies& dependencies) :
  cfg(config_),
  xnc_gws(dependencies.xnc_gws),
  cu_cp_executor(dependencies.cu_cp_executor),
  timers(dependencies.timers),
  metrics_notifier(dependencies.metrics_notifier),
  ue_mng(ue_manager_config{.gnb_id                  = cfg.node.gnb_id,
                           .max_nof_ues             = cfg.admission.max_nof_ues,
                           .drb_config              = cfg.bearers.drb_config,
                           .max_nof_drbs_per_ue     = cfg.admission.max_nof_drbs_per_ue,
                           .int_algo_pref_list      = cfg.security.int_algo_pref_list,
                           .enc_algo_pref_list      = cfg.security.enc_algo_pref_list,
                           .crypto_policy           = cfg.security.crypto_policy,
                           .enable_rrc_metrics      = cfg.metrics.layers_cfg.enable_rrc_metrics,
                           .ue                      = cfg.ue,
                           .arp_preemption_enabled  = cfg.ddil.arp_preemption_enabled,
                           .max_total_drbs_per_cell = cfg.ddil.max_total_drbs_per_cell},
         ue_manager_dependencies{.timers         = dependencies.timers,
                                 .cu_cp_executor = dependencies.cu_cp_executor,
                                 .logger         = ocudulog::fetch_basic_logger("CU-UEMNG")}),
  cell_ctrl(logical_cell_controller_configuration{.ran_node_name = cfg.node.ran_node_name, .cells = cfg.cells},
            logical_cell_controller_dependencies{.du_db              = du_db,
                                                 .ue_mng             = ue_mng,
                                                 .common_task_sched  = common_task_sched,
                                                 .ue_release_handler = *this,
                                                 .cu_cp_executor     = dependencies.cu_cp_executor,
                                                 .timers             = dependencies.timers}),

  cell_meas_mng(cfg.mobility.meas_mgr_config,
                cell_meas_manager_dependencies{.mobility_mng_notifier = cell_meas_mobility_notifier,
                                               .ue_mng                = ue_mng,
                                               .logger                = logger}),
  ntn_ref_time_store(create_nr_cell_identities(cfg.ntn)),
  du_db(du_repository_config{.gnb_id                         = cfg.node.gnb_id,
                             .ran_node_name                  = cfg.node.ran_node_name,
                             .ngaps                          = cfg.ngap.amfs,
                             .max_nof_dus                    = cfg.admission.max_nof_dus,
                             .srb2_cfg                       = cfg.bearers.srb2_cfg,
                             .drb_config                     = cfg.bearers.drb_config,
                             .int_algo_pref_list             = cfg.security.int_algo_pref_list,
                             .enc_algo_pref_list             = cfg.security.enc_algo_pref_list,
                             .force_reestablishment_fallback = cfg.rrc.force_reestablishment_fallback,
                             .force_resume_fallback          = cfg.rrc.force_resume_fallback,
                             .rrc_procedure_guard_time_ms    = cfg.rrc.rrc_procedure_guard_time_ms,
                             .rrc_reject_wait_time           = cfg.rrc.rrc_reject_wait_time,
                             .rrc_version                    = cfg.rrc.rrc_version,
                             .enable_rrc_metrics             = cfg.metrics.layers_cfg.enable_rrc_metrics,
                             .f1ap =
                                 [](const cu_cp_configuration& c) {
                                   f1ap_configuration f1ap_cfg = c.f1ap;
                                   if (c.iab.enabled and f1ap_cfg.proc_timeout < std::chrono::milliseconds{5000}) {
                                     f1ap_cfg.proc_timeout = std::chrono::milliseconds{5000};
                                   }
                                   return f1ap_cfg;
                                 }(cfg),
                             .ntn_location_mappings          = cfg.ntn_location_mappings,
                             .default_bap_address            = cfg.iab.default_bap_address,
                             .f1_ip_pool_prefix              = cfg.iab.f1_ip_pool_prefix,
                             .iab                            = cfg.iab},
        du_repository_dependencies{.cu_cp_executor           = dependencies.cu_cp_executor,
                                   .timers                   = dependencies.timers,
                                   .cu_cp_du_handler         = *this,
                                   .meas_config_handler      = get_cu_cp_measurement_config_handler(),
                                   .ue_removal_handler       = get_cu_cp_ue_removal_handler(),
                                   .ue_context_handler       = get_cu_cp_ue_context_handler(),
                                   .common_task_sched        = common_task_sched,
                                   .ue_mng                   = ue_mng,
                                   .du_conn_notif            = conn_notifier,
                                   .ref_time_report_notifier = ntn_ref_time_store,
                                   .logger                   = logger}),
  cu_up_db(cu_up_repository_config{.e1ap           = cfg.e1ap,
                                   .max_nof_cu_ups = cfg.admission.max_nof_cu_ups,
                                   .max_nof_ues    = cfg.admission.max_nof_ues},
           cu_up_repository_dependencies{.cu_cp_executor    = dependencies.cu_cp_executor,
                                         .timers            = dependencies.timers,
                                         .e1ap_ev_notifier  = e1ap_ev_notifier,
                                         .common_task_sched = common_task_sched,
                                         .logger            = logger}),
  paging_handler(paging_message_handler_dependencies{.dus = du_db, .logger = logger}),
  ngap_db(ngap_repository_config{.gnb_id                      = cfg.node.gnb_id,
                                 .ran_node_name               = cfg.node.ran_node_name,
                                 .procedure_timeout           = cfg.ngap.procedure_timeout,
                                 .request_pdu_session_timeout = cfg.ue.request_pdu_session_timeout,
                                 .ngaps                       = cfg.ngap.amfs,
                                 .enable_ngap_metrics         = cfg.metrics.layers_cfg.enable_ngap_metrics},
          ngap_repository_dependencies{.cu_cp_executor = cu_cp_executor,
                                       .timers         = timers,
                                       .n2_gws         = dependencies.n2_gws,
                                       .logger         = logger,
                                       .cu_cp_notifier = get_cu_cp_ngap_handler(),
                                       .paging_handler = paging_handler}),
  xnap_db(xnap_repository_config{.number_of_xnaps = static_cast<unsigned>(cfg.xnap.peers.size())},
          xnap_repository_dependencies{.cu_cp_notifier = get_cu_cp_xnap_handler(),
                                       .timers         = dependencies.timers,
                                       .cu_cp_executor = dependencies.cu_cp_executor,
                                       .logger         = ocudulog::fetch_basic_logger("CU-CP")}),
  mobility_mng(cfg.mobility.mobility_mgr_config,
               mobility_manager_dependencies{.cu_cp_notifier = mobility_manager_ev_notifier,
                                             .ngap_db        = ngap_db,
                                             .du_db          = du_db,
                                             .xnap_db        = xnap_db,
                                             .ue_mng         = ue_mng,
                                             .cell_meas_mng  = cell_meas_mng,
                                             .logger         = logger}),
  controller(
      cu_cp_controller_config{.max_nof_dus = cfg.admission.max_nof_dus, .max_nof_cu_ups = cfg.admission.max_nof_cu_ups},
      cu_cp_controller_dependencies{.cu_cp_notifier    = get_cu_cp_amf_reconnection_handler(),
                                    .common_task_sched = common_task_sched,
                                    .ngaps             = ngap_db,
                                    .cu_ups            = cu_up_db,
                                    .dus               = du_db,
                                    .xncs              = xnap_db,
                                    .xnc_gws           = xnc_gws,
                                    .ctrl_exec         = dependencies.cu_cp_executor,
                                    .timers            = timers,
                                    .logger            = logger,
                                    .ng_setup_notifier = dependencies.ng_setup_notifier}),
  metrics_hdlr(metrics_handler_impl_dependencies{.cu_cp_exec       = cu_cp_executor,
                                                 .timers           = timers,
                                                 .ue_handler       = ue_mng,
                                                 .du_handler       = du_db,
                                                 .ngap_handler     = ngap_db,
                                                 .mobility_handler = mobility_mng,
                                                 .logger           = logger}),
  cu_cp_cfgtr(mobility_manager_ev_notifier, du_db, ngap_db, ue_mng)
{
  assert_cu_cp_configuration_valid(cfg);
  assert_cu_cp_dependencies_valid(cfg, dependencies);

  if (cfg.iab.enabled) {
    iab_topo_mng =
        std::make_unique<iab_topology_manager>(cfg.iab.default_bap_address, cfg.iab.f1_ip_pool_prefix, logger);
    iab_topo_mng->configure_nrdc(cfg.iab.nrdc_enabled, cfg.iab.scg_dscp_list);
  }

  nrppa_entity = create_nrppa(
      extract_supported_tas(cfg.ngap.amfs), nrppa_cu_cp_ev_notifier, common_task_sched, timers, cu_cp_executor);

  // Connect event notifiers to layers.
  nrppa_cu_cp_ev_notifier.connect_cu_cp(get_cu_cp_nrppa_handler());
  mobility_manager_ev_notifier.connect_cu_cp(get_cu_cp_mobility_manager_handler());
  e1ap_ev_notifier.connect_cu_cp(get_cu_cp_e1ap_handler());
  cell_meas_mobility_notifier.connect_mobility_manager(mobility_mng);

  conn_notifier.connect_node_connection_handler(controller);

  // Create the NTN components when the configuration carries NTN cells. The reference time store is wired as the
  // CU-CP reference time notifier (read by the DU processors when a DU reports Reference Time Information), and the
  // configuration manager periodically refreshes the NTN neighbor cell info of the measurement configuration.
  if (cfg.ntn.has_value() && !cfg.ntn->cells.empty()) {
    std::vector<nr_cell_identity> ntn_cell_ids;
    ntn_cell_ids.reserve(cfg.ntn->cells.size());
    for (const ocudu_ntn::ntn_cell_config& ntn_cell : cfg.ntn->cells) {
      ntn_cell_ids.push_back(ntn_cell.nr_cgi.nci);
    }

    ntn_config_manager = create_cu_cp_ntn_configuration_manager(
        *cfg.ntn, ntn_ref_time_store, get_ntn_meas_update_handler(), timers, cu_cp_executor);
  }
}

cu_cp_impl::~cu_cp_impl()
{
  stop();
}

void cu_cp_impl::start()
{
  std::promise<void> p;
  std::future<void>  fut = p.get_future();

  if (!cu_cp_executor.execute([this, &p]() {
        // Start statistics report timer.
        statistics_report_timer = timers.create_unique_timer(cu_cp_executor);
        statistics_report_timer.set(cfg.metrics.statistics_report_period,
                                    [this]() { on_statistics_report_timer_expired(); });
        statistics_report_timer.run();
        if (metrics_notifier && cfg.metrics.metrics_report_period.count() != 0) {
          periodic_metric_report_request metric_cfg{.period          = cfg.metrics.metrics_report_period,
                                                    .report_notifier = metrics_notifier};
          metrics_session = metrics_hdlr.create_periodic_report_session(metric_cfg);
        }

        // Start AMF connection procedure.
        controller.amf_connection_handler().connect_to_amf(&p, cfg.ngap.amf_reconnection_retry_time);
      })) {
    report_fatal_error("Failed to initiate CU-CP setup");
  }
  // Block waiting for CU-CP setup to complete.
  fut.get();

  // Start the NTN periodic updates. Dispatched from this thread on purpose: the manager blocks waiting on the CU-CP
  // executor, so calling it from within a task running on it would deadlock.
  if (ntn_config_manager != nullptr) {
    ntn_config_manager->start();
  }

  // Setup succeeded, add XNAPs and try to connect to peers.
  if (!cu_cp_executor.execute([this]() {
        xnap_configuration xnc_cfg{.procedure_timeout  = cfg.xnap.procedure_timeout,
                                   .reconnect_timer    = cfg.xnap.reconnect_timer,
                                   .gnb_id             = cfg.node.gnb_id,
                                   .tai_support_list   = ngap_db.get_supported_tracking_areas(),
                                   .guami_list         = ngap_db.get_served_guamis(),
                                   .no_connection_init = cfg.xnap.no_connection_init};

        uint32_t xnc_idx = 0;
        for (const auto& xnap : cfg.xnap.peers) {
          const auto      peer_idx    = uint_to_xnc_peer_index(xnc_idx);
          xnap_interface* xnap_entity = xnap_db.add_xnap(peer_idx, xnap.peer_addrs, xnc_cfg);
          if (xnap_entity == nullptr) {
            report_fatal_error("Failed to create XNAP entity for peer address {}",
                               xnap.peer_addrs.empty() ? transport_layer_address{} : xnap.peer_addrs.front());
          }
          auto gw_it = cfg.xnap.peer_to_gateway.find(peer_idx);
          if (gw_it != cfg.xnap.peer_to_gateway.end() && xnc_gateway_index_to_uint(gw_it->second) < xnc_gws.size()) {
            controller.xnc_connection_handler().register_peer_gateway(peer_idx, gw_it->second);
          }
          ++xnc_idx;
        }

        // Initialize CU-CP XNC connection procedures.
        controller.xnc_connection_handler().start(xnc_cfg);
      })) {
    report_fatal_error("Failed to initiate XNC CU-CP setup");
  }
}

void cu_cp_impl::stop()
{
  bool already_stopped = stopped.exchange(true);
  if (already_stopped) {
    return;
  }
  logger.info("Stopping CU-CP...");

  // Stop the NTN periodic updates before anything else. Dispatched from this thread on purpose: the manager blocks
  // waiting on the CU-CP executor, so calling it from within the task below would deadlock.
  if (ntn_config_manager != nullptr) {
    ntn_config_manager->stop();
  }

  // Shut down components from within CU-CP executor.
  sync_event ev;
  while (!cu_cp_executor.execute([this, token = ev.get_token()]() {
    // Stop statistics gathering.
    statistics_report_timer.stop();
    for (auto& [amf_idx, timer] : amf_holdover_timers) {
      timer.stop();
    }
    amf_holdover_timers.clear();
    if (metrics_session != nullptr) {
      metrics_session->stop();
    }
    iab_route_task_sched.clear_pending_tasks();
    iab_e1_task_sched.clear_pending_tasks();
    iab_route_update_pending = false;
  })) {
    logger.debug("Failed to dispatch CU-CP stop task. Retrying...");
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
  }
  ev.wait();

  controller.stop();
  logger.info("CU-CP stopped successfully");
}

ngap_message_handler* cu_cp_impl::get_ngap_message_handler(cu_cp_amf_index_t amf_index)
{
  return ngap_db.find_ngap(amf_index);
}

bool cu_cp_impl::amfs_are_connected()
{
  if (cfg.ngap.no_core) {
    return true;
  }

  const auto ngaps = ngap_db.get_ngaps();
  return std::all_of(ngaps.begin(), ngaps.end(), [this](const auto& entry) {
    return controller.amf_connection_handler().is_amf_connected(entry.first);
  });
}

void cu_cp_impl::handle_bearer_context_release_request(const cu_cp_bearer_context_release_request& msg)
{
  cu_cp_ue* ue = ue_mng.find_du_ue(msg.ue_index);
  ocudu_assert(ue != nullptr, "ue={}: Could not find DU UE", msg.ue_index);

  if (ue->get_handover_ue_release_timer().is_running()) {
    logger.debug("ue={}: Ignoring Bearer Context Release Request. Cause: Ongoing handover for this UE", msg.ue_index);
    return;
  }

  request_ue_release(*ue, e1ap_to_ngap_cause(msg.cause));
}

void cu_cp_impl::handle_bearer_context_inactivity_notification(const e1ap_inactivity_notification& msg)
{
  if (msg.ue_inactive) {
    cu_cp_ue* ue = ue_mng.find_du_ue(msg.ue_index);
    ocudu_assert(ue != nullptr, "ue={}: Could not find DU UE", msg.ue_index);

    if (ue->get_handover_ue_release_timer().is_running()) {
      logger.debug("ue={}: Ignoring Bearer Context Inactivity Notification. Cause: Ongoing handover for this UE",
                   msg.ue_index);
      return;
    }

    if (ue->get_rrc_ue()->get_rrc_state() != rrc_state::connected) {
      // The UE is already inactive or in the process of being suspended. A duplicate or late notification must not
      // trigger a second RRC inactive transition, which would double-count the RRC connection metrics.
      logger.debug("ue={}: Ignoring Bearer Context Inactivity Notification. Cause: UE is not in RRC connected state",
                   msg.ue_index);
      return;
    }

    auto* ngap = ngap_db.find_ngap(ue->get_ue_context().amf_index);
    if (ngap == nullptr) {
      logger.warning("ue={}: Dropping Bearer Context Inactivity Notification. NGAP not found for amf_index={}",
                     msg.ue_index,
                     ue->get_ue_context().amf_index);
      return;
    }

    // Get Core Network Assist Info for Inactive if present.
    std::optional<cu_cp_core_network_assist_info_for_inactive> cn_assist_info_for_inactive =
        ngap->get_cn_assist_info_for_inactive(msg.ue_index);

    // To set the UE as inactive, the following conditions must be met:
    // 1. RRC Inactive must be configured in CU-CP.
    // 2. RRC Inactive must be supported by the UE.
    // 3. The Core Network Assist Info for Inactive from the AMF must be present.
    // Otherwise the RAN Paging procedure cannot be performed.
    if (cfg.ue.enable_rrc_inactive && ue->get_rrc_ue()->is_rrc_inactive_supported() &&
        cn_assist_info_for_inactive.has_value()) {
      // Set UE as inactive.
      std::optional<i_rntis_t> i_rntis = ue_mng.set_inactive(ue->get_ue_index());
      if (i_rntis.has_value()) {
        logger.debug("ue={}: Set UE as inactive with {} {}",
                     msg.ue_index,
                     i_rntis.value().short_i_rnti,
                     i_rntis.value().full_i_rnti);

        du_processor& du_proc = du_db.get_du_processor(ue->get_du_index());

        // Add all local cells to RAN area cells.
        // Note: Support for configurable ran area cells is left as future work.
        rrc_inactivity_context inactivity_ctx{.i_rntis                 = i_rntis.value(),
                                              .next_hop_chaining_count = ue->get_security_manager().get_ncc(),
                                              .ran_paging_cycle        = cfg.ue.ran_paging_cycle,
                                              .ran_notification_area_info =
                                                  du_proc.get_rrc_du_handler().get_ran_area_cells(),
                                              .t380 = cfg.ue.t380};

        rrc_ue_release_context release_context =
            ue->get_rrc_ue()->get_rrc_ue_release_context(true, std::nullopt, inactivity_ctx);

        // Schedule on UE task scheduler.
        ue->get_task_sched().schedule_async_task(launch_async<ue_suspend_routine>(
            ue->get_ue_index(),
            std::move(release_context),
            cu_up_db.find_cu_up_processor(ue->get_cu_up_index())->get_e1ap_bearer_context_manager(),
            du_db.get_du_processor(ue->get_du_index()).get_f1ap_handler(),
            du_db.get_du_processor(ue->get_du_index()).get_rrc_du_handler().get_rrc_du_connection_event_handler(),
            ngap->get_ngap_control_message_handler(),
            get_cu_cp_ue_context_handler(),
            logger));
      }
    } else {
      // Inactivity is not possible, so the UE must be released.
      if (!cfg.ue.enable_rrc_inactive || !ue->get_rrc_ue()->is_rrc_inactive_supported()) {
        logger.debug("ue={}: Releasing UE due to inactivity notification. RRC Inactive is not {}",
                     msg.ue_index,
                     cfg.ue.enable_rrc_inactive ? "supported by the UE" : "configured");
      } else {
        logger.debug("ue={}: Releasing UE due to inactivity notification. RRC Inactive is not possible without Core "
                     "Network Assist Info for Inactive",
                     msg.ue_index);
      }

      request_ue_release(*ue, ngap_cause_radio_network_t::user_inactivity);
    }
  } else {
    logger.debug("Inactivity notification level not supported");
  }
}

void cu_cp_impl::handle_dl_data_notification(cu_cp_ue_index_t ue_index)
{
  std::optional<full_i_rnti_t> full_i_rnti = ue_mng.get_full_i_rnti(ue_index);
  if (!full_i_rnti.has_value()) {
    logger.warning("ue={}: Dropping DL Data Notification. I-RNTI for UE not found", ue_index);
    return;
  }

  // Send paging message.
  send_ran_paging(ue_index, full_i_rnti.value());
}

void cu_cp_impl::handle_e1_release_request(cu_cp_cu_up_index_t cu_up_index)
{
  // TODO
}

bool cu_cp_impl::handle_ue_setup_request(cu_cp_ue_index_t ue_index, establishment_cause_t establishment_cause)
{
  if (pending_iab_e1_sync && cu_up_db.get_nof_cu_ups() > 0) {
    schedule_iab_e1_up_tnl_update();
  }

  cu_cp_ue* ue = ue_mng.find_ue(ue_index);
  if (ue == nullptr) {
    logger.warning("ue={}: Could not find UE", ue_index);
    return false;
  }

  // The overload of an AMF rejects RRC connection establishments (TS 38.413 section 8.7.7.2).
  std::optional<std::vector<cu_cp_amf_index_t>> rejecting_amfs = controller.admit_ue_setup(establishment_cause);
  if (not rejecting_amfs.has_value()) {
    logger.info("ue={}: Rejecting UE. Cause: Every connected AMF rejects the UE because of an overload", ue_index);
    return false;
  }
  ue->get_ue_context().overload_rejecting_amfs = std::move(rejecting_amfs);
  return true;
}

bool cu_cp_impl::handle_ue_setup_complete_received(cu_cp_ue_index_t ue_index, const amf_selection_request& request)
{
  amf_selection_request selection_request = request;
  if (cu_cp_ue* ue = ue_mng.find_ue(ue_index); ue != nullptr) {
    auto& ue_ctxt                          = ue->get_ue_context();
    ue_ctxt.is_iab_node                    = request.iab_node_indication || request.mobile_iab_node_indication;
    ue_ctxt.is_mobile_iab_node             = request.mobile_iab_node_indication;
    selection_request.overload_rejecting_amfs = ue_ctxt.overload_rejecting_amfs;
  }

  // Pre-send NGAP gate: enforce local IAB / Mobile-IAB enablement before sending InitialUEMessage to AMF.
  if (request.mobile_iab_node_indication && !(cfg.iab.enabled && cfg.iab.mobile_iab_enabled)) {
    logger.warning("ue={}: Rejecting Mobile-IAB-MT. Cause: CU-CP iab.enabled/mobile_iab_enabled is disabled", ue_index);
    return false;
  }
  if (request.iab_node_indication && !request.mobile_iab_node_indication && !cfg.iab.enabled) {
    logger.warning("ue={}: Rejecting IAB-MT. Cause: CU-CP iab.enabled is disabled", ue_index);
    return false;
  }

  std::optional<cu_cp_amf_index_t> amf_index = controller.select_amf(selection_request);
  if (not amf_index.has_value()) {
    logger.warning("ue={}: No connected AMF for PLMN {} accepts the UE, rejecting UE", ue_index, request.plmn);
    return false;
  }

  // Enforce NGSetupResponse IAB-Supported / MobileIAB-Supported unless lab-only open5gs fallback is enabled.
  if (request.iab_node_indication || request.mobile_iab_node_indication) {
    if (ngap_interface* ngap = ngap_db.find_ngap(amf_index.value()); ngap != nullptr) {
      const ngap_context_t& ngap_ctx = ngap->get_ngap_context();
      if (request.mobile_iab_node_indication && !ngap_ctx.amf_mobile_iab_supported &&
          !cfg.iab.iab_allow_unauth_open5gs) {
        logger.warning("ue={}: Rejecting Mobile-IAB-MT. Cause: AMF did not advertise MobileIAB-Supported and "
                       "iab_allow_unauth_open5gs=false",
                       ue_index);
        return false;
      }
      if (!request.mobile_iab_node_indication && !ngap_ctx.amf_iab_supported && !cfg.iab.iab_allow_unauth_open5gs) {
        logger.warning("ue={}: Rejecting IAB-MT. Cause: AMF did not advertise IAB-Supported and "
                       "iab_allow_unauth_open5gs=false",
                       ue_index);
        return false;
      }
    }
  }

  if (!ue_mng.set_plmn(ue_index, request.plmn)) {
    logger.error("ue={}: Could not set PLMN {}", ue_index, request.plmn);
    return false;
  }

  logger.debug("ue={}: Selected amf_index={}", ue_index, amf_index.value());
  return bind_ue_to_amf(ue_index, amf_index.value());
}

bool cu_cp_impl::bind_ue_to_amf(cu_cp_ue_index_t ue_index, cu_cp_amf_index_t amf_index)
{
  ngap_interface* ngap = ngap_db.find_ngap(amf_index);
  if (ngap == nullptr) {
    logger.warning("ue={}: Could not bind UE to amf_index={}. NGAP not found", ue_index, amf_index);
    return false;
  }
  cu_cp_ue* ue = ue_mng.find_ue(ue_index);
  if (ue == nullptr) {
    logger.warning("ue={}: Could not bind UE to amf_index={}. UE not found", ue_index, amf_index);
    return false;
  }

  ue->get_ue_context().amf_index = amf_index;

  // Connect NGAP to RRC UE to NGAP adapter.
  logger.debug("ue={}: Connecting NGAP (amf_index={}) to RRC UE adapter", ue_index, amf_index);
  ue_mng.get_rrc_ue_ngap_adapter(ue_index).connect_ngap(ngap);
  return true;
}

bool cu_cp_impl::handle_handover_target_ue_amf_binding(cu_cp_ue_index_t source_ue_index,
                                                       cu_cp_ue_index_t target_ue_index)
{
  cu_cp_ue* source_ue = ue_mng.find_ue(source_ue_index);
  if (source_ue == nullptr) {
    logger.warning("ue={}: Could not find source UE", source_ue_index);
    return false;
  }

  if (not ue_mng.set_plmn(target_ue_index, source_ue->get_ue_context().plmn)) {
    return false;
  }
  return bind_ue_to_amf(target_ue_index, source_ue->get_ue_context().amf_index);
}

bool cu_cp_impl::bind_retrieved_ue_to_amf(cu_cp_ue_index_t ue_index)
{
  cu_cp_ue* ue = ue_mng.find_du_ue(ue_index);
  if (ue == nullptr) {
    logger.warning("ue={}: Could not bind retrieved UE to an AMF. UE not found", ue_index);
    return false;
  }
  if (not ue->get_context_retrieval_context().has_value()) {
    logger.warning("ue={}: Could not bind retrieved UE to an AMF. Retrieved context not found", ue_index);
    return false;
  }

  // The UE keeps the AMF of its GUAMI, or gets another AMF of the same AMF Set (TS 23.501 section 5.21.2.3). The
  // retrieval fails if no AMF of the AMF Set serves the UE (TS 38.300 section 9.2.2.1).
  const guami_t&                   guami     = ue->get_context_retrieval_context()->guami;
  std::optional<cu_cp_amf_index_t> amf_index = controller.select_amf_for_guami(guami);
  if (not amf_index.has_value()) {
    logger.warning(
        "ue={}: No AMF found for the retrieved GUAMI (plmn={} amf_region_id={} amf_set_id={} amf_pointer={})",
        ue_index,
        guami.plmn,
        guami.amf_region_id,
        guami.amf_set_id,
        guami.amf_pointer);
    return false;
  }

  if (not ue_mng.set_plmn(ue_index, guami.plmn)) {
    return false;
  }
  return bind_ue_to_amf(ue_index, amf_index.value());
}

rrc_ue_reestablishment_context_response cu_cp_impl::handle_rrc_reestablishment_request(pci_t            old_pci,
                                                                                       rnti_t           old_c_rnti,
                                                                                       reest_cause_t    reest_cause,
                                                                                       cu_cp_ue_index_t ue_index)
{
  rrc_ue_reestablishment_context_response reest_context{};

  cu_cp_ue_index_t old_ue_index = ue_mng.get_ue_index(old_pci, old_c_rnti);
  if (old_ue_index == cu_cp_ue_index_t::invalid || old_ue_index == ue_index) {
    return reest_context;
  }

  auto* const old_ue = ue_mng.find_du_ue(old_ue_index);
  if (old_ue == nullptr) {
    logger.debug("ue={}: Could not find UE", old_ue_index);
    return reest_context;
  }

  // Stop the UE release timer if it is running.
  if (old_ue->get_handover_ue_release_timer().is_running()) {
    logger.debug("ue={}: Stopping handover UE release timer", old_ue_index);
    old_ue->get_handover_ue_release_timer().stop();
  }

  // Cancel any ongoing handover transaction for the UE.
  if (old_ue->get_ho_context().has_value()) {
    logger.warning("ue={}: Cancelling handover to target ue={}. Cause: RRC Reestablishment Request on ue={} with "
                   "reest_cause={}",
                   old_ue_index,
                   old_ue->get_ho_context()->target_ue_index,
                   ue_index,
                   reest_cause);

    auto* const target_ue = ue_mng.find_du_ue(old_ue->get_ho_context()->target_ue_index);
    if (target_ue == nullptr) {
      logger.debug("ue={}: Could not find UE", old_ue->get_ho_context()->target_ue_index);
    } else {
      target_ue->get_rrc_ue()->cancel_handover_reconfiguration_transaction(
          old_ue->get_ho_context().value().rrc_reconfig_transaction_id);
    }
  }

  // Cancel any ongoing CHO on this UE (as source). Each candidate's target routine observes the cancellation and
  // self-releases.
  if (old_ue->get_cho_context().has_value() &&
      old_ue->get_cho_context()->role == cu_cp_ue_cho_context::role_t::source &&
      !old_ue->get_cho_context()->candidates.empty()) {
    logger.warning("ue={}: Cancelling CHO. Cause: RRC Reestablishment Request on ue={} with reest_cause={}",
                   old_ue_index,
                   ue_index,
                   reest_cause);
    cancel_cho_candidates(*old_ue, ue_mng, &xnap_db);
    old_ue->get_cho_context()->clear();
  }

  // Normal UEs require a DRB and SRB2 for RRC reestablishment; 0-DRB IAB-MTs only require SRB1 + IAB context.
  if (not old_ue->get_ue_context().is_iab_node) {
    if (old_ue->get_up_resource_manager().get_drbs().empty()) {
      logger.debug("ue={}: No DRB setup for this UE - rejecting RRC reestablishment", old_ue_index);
      reest_context.ue_index = old_ue_index;
      return reest_context;
    }

    auto srbs = old_ue->get_rrc_ue()->get_srbs();
    if (std::find(srbs.begin(), srbs.end(), srb_id_t::srb2) == srbs.end()) {
      logger.debug("ue={}: SRB2 not setup for this UE - rejecting RRC reestablishment", old_ue_index);
      reest_context.ue_index = old_ue_index;
      return reest_context;
    }
  }

  auto* rrc_ue = old_ue->get_rrc_ue();
  if (rrc_ue == nullptr) {
    logger.debug("ue={}: RRC UE not found for this UE - rejecting RRC reestablishment", old_ue_index);
    reest_context.ue_index = old_ue_index;
    return reest_context;
  }

  // Get RRC Reestablishment UE Context from old UE.
  reest_context                       = rrc_ue->get_context();
  reest_context.old_ue_fully_attached = true;
  reest_context.ue_index              = old_ue_index;

  return reest_context;
}

async_task<rrc_ue_context_retrieval_response>
cu_cp_impl::handle_ue_context_retrieval_required(cu_cp_ue_index_t                        ue_index,
                                                 const rrc_ue_context_retrieval_request& request)
{
  return launch_async([this, ue_index, request, response = rrc_ue_context_retrieval_response{}](
                          coro_context<async_task<rrc_ue_context_retrieval_response>>& ctx) mutable {
    CORO_BEGIN(ctx);

    CORO_AWAIT_VALUE(response,
                     launch_async<ue_context_retrieval_new_node_routine>(request, ue_index, xnap_db, ue_mng, logger));

    // Bind the UE before the RRC answers it, so that the UE falls back to RRC Setup if no AMF of the retrieved GUAMI is
    // connected.
    if (response.success and not bind_retrieved_ue_to_amf(ue_index)) {
      cu_cp_ue* ue = ue_mng.find_du_ue(ue_index);
      if (ue != nullptr) {
        // The UE falls back to RRC Setup, so it leaves the peer that holds its context.
        xnap_interface* xnap = xnap_db.find_xnap(ue->get_xnc_peer_index());
        if (xnap != nullptr) {
          xnap->get_xnap_ue_context_removal_handler().remove_ue_context(ue_index);
        }
        ue->set_xnc_peer_index(xnc_peer_index_t::invalid);
        ue->get_context_retrieval_context().reset();
      }
      response = rrc_ue_context_retrieval_response{};
    }

    CORO_RETURN(std::move(response));
  });
}

async_task<bool> cu_cp_impl::handle_rrc_reestablishment_context_modification_required(cu_cp_ue_index_t ue_index)
{
  cu_cp_ue* ue = ue_mng.find_du_ue(ue_index);
  ocudu_assert(ue != nullptr, "ue={}: Could not find DU UE", ue_index);

  // A context retrieved from a peer is established at the CU-UP from the retrieved PDU sessions, and the user plane
  // is moved over to this node (TS 38.423 section 8.2.4).
  if (ue->get_context_retrieval_context().has_value()) {
    // A CU-UP is selected on the first bearer setup for this UE.
    if (ue->get_cu_up_index() == cu_cp_cu_up_index_t::invalid) {
      ue->set_cu_up_index(cu_up_db.select_cu_up());
    }
    if (ue->get_cu_up_index() == cu_cp_cu_up_index_t::invalid) {
      logger.warning("ue={}: Could not find a CU-UP to serve the UE", ue_index);
      return launch_no_op_task(false);
    }

    ngap_interface* ngap = ngap_db.find_ngap(ue->get_ue_context().amf_index);
    if (ngap == nullptr) {
      logger.warning("ue={}: Could not find NGAP for the UE's AMF", ue_index);
      return launch_no_op_task(false);
    }

    return launch_async<retrieved_context_setup_routine>(
        *ue,
        cu_up_db.find_cu_up_processor(ue->get_cu_up_index())->get_e1ap_bearer_context_manager(),
        du_db.get_du_processor(ue->get_du_index()).get_f1ap_handler(),
        *ngap,
        xnap_db.find_xnap(ue->get_xnc_peer_index()),
        ue_mng.get_ue_config(),
        cfg.security.default_security_indication,
        logger);
  }

  e1ap_bearer_context_manager* e1ap_bearer_mng = nullptr;
  if (ue->get_cu_up_index() != cu_cp_cu_up_index_t::invalid) {
    if (auto* cu_up_proc = cu_up_db.find_cu_up_processor(ue->get_cu_up_index()); cu_up_proc != nullptr) {
      e1ap_bearer_mng = &cu_up_proc->get_e1ap_bearer_context_manager();
    }
  }
  const bool allow_no_cu_up =
      ue->get_ue_context().is_iab_node and ue->get_up_resource_manager().get_nof_pdu_sessions() == 0;
  ocudu_assert(e1ap_bearer_mng != nullptr or allow_no_cu_up,
               "ue={}: could not find CU-UP of the UE",
               ue_index);

  return launch_async<reestablishment_context_modification_routine>(
      ue_index,
      ue->get_security_manager().get_up_as_config(),
      e1ap_bearer_mng,
      du_db.get_du_processor(ue->get_du_index()).get_f1ap_handler(),
      ue->get_rrc_ue(),
      get_cu_cp_rrc_ue_interface(),
      ue->get_task_sched(),
      ue->get_up_resource_manager(),
      get_cu_cp_location_manager_handler(),
      logger,
      iab_topo_mng.get(),
      ue->get_ue_context().is_iab_node);
}

void cu_cp_impl::handle_rrc_reestablishment_failure(const cu_cp_ue_context_release_request& request)
{
  auto* ue = ue_mng.find_ue(request.ue_index);
  if (ue != nullptr) {
    ue->get_task_sched().schedule_async_task(handle_ue_context_release(request));
  };
}

void cu_cp_impl::handle_rrc_reestablishment_complete(cu_cp_ue_index_t old_ue_index)
{
  auto* ue = ue_mng.find_ue(old_ue_index);
  if (ue != nullptr) {
    ue->get_task_sched().schedule_async_task(handle_ue_removal_request(old_ue_index));
  };
}

async_task<bool> cu_cp_impl::handle_ue_context_transfer(cu_cp_ue_index_t ue_index, cu_cp_ue_index_t old_ue_index)
{
  if (ue_mng.find_ue(ue_index) == nullptr) {
    logger.warning("ue={} not found", ue_index);
    return launch_async([](coro_context<async_task<bool>>& ctx) {
      CORO_BEGIN(ctx);
      CORO_RETURN(false);
    });
  }

  cu_cp_ue* old_ue = ue_mng.find_du_ue(old_ue_index);
  if (old_ue == nullptr) {
    logger.warning("Old UE index={} got removed", old_ue_index);
    return launch_async([](coro_context<async_task<bool>>& ctx) {
      CORO_BEGIN(ctx);
      CORO_RETURN(false);
    });
  }

  const bool old_is_zero_drb_iab =
      old_ue->get_ue_context().is_iab_node and old_ue->get_up_resource_manager().get_nof_pdu_sessions() == 0;
  if (cu_up_db.get_nof_cu_ups() == 0 and not old_is_zero_drb_iab) {
    logger.warning("No CU-UP connected");
    return launch_async([](coro_context<async_task<bool>>& ctx) {
      CORO_BEGIN(ctx);
      CORO_RETURN(false);
    });
  }

  // Cancel all ongoing RRC transactions of the old UE.
  old_ue->get_rrc_ue()->get_rrc_ue_control_message_handler().cancel_all_transactions();

  // Task to run in old UE task scheduler.
  auto handle_ue_context_transfer_impl = [this, ue_index, old_ue_index]() {
    if (ue_mng.find_du_ue(old_ue_index) == nullptr) {
      logger.warning("Old UE index={} got removed", old_ue_index);
      return false;
    }

    auto*      source_ue = ue_mng.find_du_ue(old_ue_index);
    const bool is_zero_drb_iab =
        source_ue->get_ue_context().is_iab_node and source_ue->get_up_resource_manager().get_nof_pdu_sessions() == 0;
    if (not is_zero_drb_iab and source_ue->get_cu_up_index() == cu_cp_cu_up_index_t::invalid) {
      logger.warning("ue={}: could not find CU-UP of the old UE", old_ue_index);
      return false;
    }

    if (ue_mng.find_du_ue(ue_index) == nullptr) {
      logger.warning("UE index={} got removed", ue_index);
      return false;
    }

    auto* ue = ue_mng.find_du_ue(ue_index);

    // Check the NGAP and the PLMN of the old UE before the transfer starts. The new UE keeps the AMF of the old UE.
    const cu_cp_amf_index_t amf_index = source_ue->get_ue_context().amf_index;
    auto*                   ngap      = ngap_db.find_ngap(amf_index);
    if (ngap == nullptr) {
      logger.warning("ue={}: Can't transfer UE context. Cause: NGAP not found for amf_index={}", ue_index, amf_index);
      return false;
    }

    // Transfer the PLMN selected by the old UE.
    if (not ue_mng.set_plmn(ue_index, source_ue->get_ue_context().plmn)) {
      logger.warning("ue={}: Can't transfer UE context. Cause: PLMN {} of the old UE is not allowed",
                     ue_index,
                     source_ue->get_ue_context().plmn);
      return false;
    }

    // Transfer CU-UP index (only UEs with PDU sessions have an E1AP UE context).
    if (source_ue->get_up_resource_manager().get_nof_pdu_sessions() != 0 and
        source_ue->get_cu_up_index() != cu_cp_cu_up_index_t::invalid) {
      ue->set_cu_up_index(source_ue->get_cu_up_index());
    } else {
      ue->set_cu_up_index(cu_cp_cu_up_index_t::invalid);
    }

    // Transfer source F1AP UE context to F1AP.
    if (source_ue->get_du_index() == ue->get_du_index()) {
      const bool result = du_db.get_du_processor(source_ue->get_du_index())
                              .get_f1ap_handler()
                              .handle_ue_id_update(ue_index, old_ue_index);
      if (not result) {
        logger.warning("The F1AP UE context of the old UE index {} does not exist", old_ue_index);
        return false;
      }
    }

    // Transfer NGAP UE Context to new UE and remove the old context.
    if (not ngap->update_ue_index(ue_index, old_ue_index, ue_mng.find_ue(ue_index)->get_ngap_cu_cp_ue_notifier())) {
      return false;
    }

    if (not bind_ue_to_amf(ue_index, amf_index)) {
      return false;
    }

    // Transfer E1AP UE Context to new UE and remove old context if present.
    if (ue->get_cu_up_index() != cu_cp_cu_up_index_t::invalid) {
      cu_up_db.find_cu_up_processor(source_ue->get_cu_up_index())->update_ue_index(ue_index, old_ue_index);
    }

    // Transfer NRPPA UE Context (if any) to new UE and remove old context.
    nrppa_entity->get_nrppa_ue_context_removal_handler().update_ue_index(
        ue_index, old_ue_index, ue_mng.find_ue(ue_index)->get_nrppa_cu_cp_ue_notifier());

    // Transfer location reporting configuration from source UE to new UE.
    ue->get_location_manager().set_config(source_ue->get_location_manager().get_config());

    // Transfer UE AMBR from source UE to new UE.
    ue->set_ue_ambr(source_ue->get_ue_ambr());

    // Transfer IAB state and migrate parent topology binding before old_ue_index is deleted.
    ue->get_ue_context().is_iab_node           = source_ue->get_ue_context().is_iab_node;
    ue->get_ue_context().is_mobile_iab_node    = source_ue->get_ue_context().is_mobile_iab_node;
    ue->get_ue_context().iab_authorized        = source_ue->get_ue_context().iab_authorized;
    ue->get_ue_context().iab_stage1_configured = source_ue->get_ue_context().iab_stage1_configured;
    ue->get_ue_context().iab_other_info        = source_ue->get_ue_context().iab_other_info;
    if (source_ue->get_ue_context().is_iab_node and iab_topo_mng != nullptr) {
      const cu_cp_du_index_t new_parent_du_idx = ue->get_du_index();
      const uint16_t         new_parent_bap =
          iab_topo_mng->find_bap_by_du_index(new_parent_du_idx).value_or(iab_topo_mng->donor_bap_address());
      (void)iab_topo_mng->migrate_iab_mt_parent(old_ue_index, ue_index, new_parent_du_idx, new_parent_bap, 1);
    }

    return true;
  };

  // Task that the caller will use to sync with the old UE task scheduler.
  struct transfer_context_task {
    transfer_context_task(cu_cp_impl& parent_, cu_cp_ue_index_t old_ue_index_, unique_function<bool()> callable) :
      parent(parent_),
      old_ue_index(old_ue_index_),
      task([this, callable = std::move(callable)]() { transfer_successful = callable(); })
    {
    }

    void operator()(coro_context<async_task<bool>>& ctx)
    {
      CORO_BEGIN(ctx);

      CORO_AWAIT_VALUE(
          const bool task_run,
          parent.ue_mng.get_task_sched().dispatch_and_await_task_completion(old_ue_index, std::move(task)));

      CORO_RETURN(task_run and transfer_successful);
    }

    cu_cp_impl&      parent;
    cu_cp_ue_index_t old_ue_index;
    unique_task      task;

    bool transfer_successful = false;
  };

  return launch_async<transfer_context_task>(*this, old_ue_index, handle_ue_context_transfer_impl);
}

void cu_cp_impl::handle_handover_reconfiguration_sent(const cu_cp_intra_cu_handover_target_request& request)
{
  if (ue_mng.find_du_ue(request.target_ue_index) == nullptr) {
    logger.warning("UE index={} got removed", request.target_ue_index);
    return;
  }

  cu_cp_ue* ue = ue_mng.find_du_ue(request.target_ue_index);

  ue->get_task_sched().schedule_async_task(
      launch_async<intra_cu_handover_target_routine>(request,
                                                     cu_up_db,
                                                     du_db.get_du_processor(ue->get_du_index()).get_f1ap_handler(),
                                                     *this,
                                                     get_cu_cp_ue_removal_handler(),
                                                     *this,
                                                     get_cu_cp_location_manager_handler(),
                                                     ue_mng,
                                                     mobility_mng,
                                                     logger));
}

void cu_cp_impl::handle_cho_reconfiguration_sent(const cu_cp_cho_target_request& request)
{
  if (ue_mng.find_du_ue(request.target_ue_index) == nullptr) {
    logger.warning("CHO target UE index={} got removed", request.target_ue_index);
    return;
  }

  cu_cp_ue* ue = ue_mng.find_du_ue(request.target_ue_index);

  // Schedule conditional_handover_target_routine on the target UE's task scheduler.
  ue->get_task_sched().schedule_async_task(launch_async<conditional_handover_target_routine>(
      request, ue_mng, du_db, cu_up_db, *this, *this, mobility_mng, logger));
}

async_task<bool> cu_cp_impl::handle_handover_ue_context_push(cu_cp_ue_index_t source_ue_index,
                                                             cu_cp_ue_index_t target_ue_index)
{
  if (ue_mng.find_ue(source_ue_index) == nullptr) {
    logger.warning("ue={}: could not find source UE of the target ue={}", source_ue_index, target_ue_index);
    return launch_no_op_task(false);
  }

  // Task to run in source UE task scheduler.
  auto handle_handover_ue_context_push_impl = [this, source_ue_index, target_ue_index]() {
    auto* source_ue = ue_mng.find_ue(source_ue_index);
    if (source_ue == nullptr) {
      logger.warning("ue={}: could not find source UE of the target ue={}", source_ue_index, target_ue_index);
      return false;
    }

    auto* ue = ue_mng.find_ue(target_ue_index);
    if (ue == nullptr) {
      logger.warning("ue={}: could not find target UE", target_ue_index);
      return false;
    }

    auto* ngap = ngap_db.find_ngap(ue->get_ue_context().amf_index);
    if (ngap == nullptr) {
      logger.warning("ue={}: could not find NGAP of the target UE for amf_index={}",
                     target_ue_index,
                     ue->get_ue_context().amf_index);
      return false;
    }

    // Transfer NGAP UE Context to new UE and remove the old context.
    if (!ngap->update_ue_index(target_ue_index, source_ue_index, ue->get_ngap_cu_cp_ue_notifier())) {
      return false;
    }
    // Transfer the CU-UP and the E1AP UE context of the source UE, and remove the old context. A UE without PDU
    // sessions has no E1AP UE context. Its target UE gets no CU-UP, so that its next PDU session setup selects one.
    if (source_ue->get_up_resource_manager().get_nof_pdu_sessions() != 0) {
      ue->set_cu_up_index(source_ue->get_cu_up_index());
      cu_up_db.find_cu_up_processor(ue->get_cu_up_index())->update_ue_index(target_ue_index, source_ue_index);
    } else {
      ue->set_cu_up_index(cu_cp_cu_up_index_t::invalid);
    }

    // Transfer NRPPA UE Context (if any) to new UE and remove old context.
    nrppa_entity->get_nrppa_ue_context_removal_handler().update_ue_index(
        target_ue_index, source_ue_index, ue->get_nrppa_cu_cp_ue_notifier());

    // Transfer location reporting configuration and UE AMBR from source UE to target UE.
    ue->get_location_manager().set_config(source_ue->get_location_manager().get_config());
    ue->set_ue_ambr(source_ue->get_ue_ambr());

    // Transfer IAB metadata from source UE to target UE.
    ue->get_ue_context().is_iab_node           = source_ue->get_ue_context().is_iab_node;
    ue->get_ue_context().is_mobile_iab_node    = source_ue->get_ue_context().is_mobile_iab_node;
    ue->get_ue_context().iab_authorized        = source_ue->get_ue_context().iab_authorized;
    ue->get_ue_context().iab_stage1_configured = source_ue->get_ue_context().iab_stage1_configured;
    ue->get_ue_context().iab_other_info        = source_ue->get_ue_context().iab_other_info;

    return true;
  };

  if (source_ue_index == target_ue_index) {
    // The caller already runs in the source UE task scheduler. A dispatch to it would wait for the caller itself.
    return launch_no_op_task(handle_handover_ue_context_push_impl());
  }

  async_task<bool> push_task =
      launch_async([impl = std::move(handle_handover_ue_context_push_impl)](coro_context<async_task<bool>>& ctx) {
        CORO_BEGIN(ctx);
        CORO_RETURN(impl());
      });

  // Run the push in the source UE task scheduler, so that it does not interleave with a source UE procedure, e.g. a
  // UE context release. If such a procedure removes the source UE, the source UE task scheduler drops the push.
  return launch_async([dispatched = ue_mng.get_task_sched().dispatch_and_await_task_completion(
                           source_ue_index, std::move(push_task))](coro_context<async_task<bool>>& ctx) mutable {
    CORO_BEGIN(ctx);
    CORO_AWAIT_VALUE(const auto result, dispatched);
    CORO_RETURN(result.has_value() and result.value());
  });
}

void cu_cp_impl::trigger_release(pci_t                                      source_pci,
                                 rnti_t                                     rnti,
                                 std::optional<cu_cp_release_redirect_info> redirect_info)
{
  cu_cp_ue_index_t ue_index = ue_mng.get_ue_index(source_pci, rnti);
  if (ue_index == cu_cp_ue_index_t::invalid) {
    logger.warning("Could not trigger release, UE invalid. rnti={} pci={}", rnti, source_pci);
    return;
  }
  cu_cp_ue* u = ue_mng.find_du_ue(ue_index);
  if (u == nullptr) {
    logger.error("ue={}: Could not find UE for release", ue_index);
    return;
  }
  if (redirect_info.has_value()) {
    logger.info("ue={}: Triggering RRC Release with redirection to {}", ue_index, *redirect_info);
  } else {
    logger.info("ue={}: Triggering RRC Release", ue_index);
  }

  cu_cp_ue_context_release_request request;
  request.ue_index = ue_index;
  request.cause =
      redirect_info.has_value() ? ngap_cause_radio_network_t::redirection : ngap_cause_radio_network_t::unspecified;
  request.redirect_info = redirect_info;

  u->get_task_sched().schedule_async_task(handle_ue_context_release(request));
}

async_task<void> cu_cp_impl::handle_ue_context_release(const cu_cp_ue_context_release_request& request)
{
  auto* ue = ue_mng.find_ue(request.ue_index);
  if (ue == nullptr) {
    logger.warning("ue={}: Could not find UE", request.ue_index);
    return launch_async([](coro_context<async_task<void>>& ctx) {
      CORO_BEGIN(ctx);
      CORO_RETURN();
    });
  }

  // Suppress legacy RLF UE release when an NR-DC IAB-MT still has a surviving SCG leg;
  // mark the failed MCG BH link inactive in topology manager so child IAB-DU F1 stays alive.
  const auto& uectxt = ue->get_ue_context();
  if (uectxt.is_iab_node and uectxt.nrdc_scg_active and
      std::holds_alternative<ngap_cause_radio_network_t>(request.cause) and
      std::get<ngap_cause_radio_network_t>(request.cause) == ngap_cause_radio_network_t::radio_conn_with_ue_lost) {
    logger.info("ue={}: Suppressing legacy RLF UE release — NR-DC SCG leg remains active (preserving IAB-DU F1)",
                request.ue_index);
    if (iab_topo_mng != nullptr) {
      if (auto bap_opt = iab_topo_mng->find_bap_by_ue_index(request.ue_index); bap_opt.has_value()) {
        if (const auto* node = iab_topo_mng->find_node(*bap_opt);
            node != nullptr and node->parent_bap_address.has_value()) {
          iab_topo_mng->set_bh_link_active(*node->parent_bap_address, *bap_opt, false);
          schedule_iab_route_update();
        }
      }
    }
    return launch_async([](coro_context<async_task<void>>& ctx) {
      CORO_BEGIN(ctx);
      CORO_RETURN();
    });
  }

  // Store redirect target in UE context; it will be picked up by ue_context_release_routine after the AMF
  // responds to the NGAP UE Context Release Request (NGAP has no field for redirectedCarrierInfo).
  // Keep the target of an earlier request if this request has none.
  if (request.redirect_info.has_value()) {
    ue->get_ue_context().pending_redirect_info = request.redirect_info;
  }

  auto* ngap = ngap_db.find_ngap(ue->get_ue_context().amf_index);

  return launch_async<ue_amf_context_release_request_routine>(
      request, ngap ? &ngap->get_ngap_control_message_handler() : nullptr, *this, logger);
}

async_task<void> cu_cp_impl::handle_access_success(const cu_cp_access_success_indication& msg)
{
  return launch_async<conditional_handover_source_routine>(msg, ue_mng, &xnap_db, logger);
}

async_task<rrc_resume_request_response> cu_cp_impl::handle_rrc_resume_request(const rrc_resume_request& request)
{
  cu_cp_ue* ue = ue_mng.find_du_ue(request.ue_index);
  ocudu_assert(ue != nullptr, "ue={}: Could not find DU UE", request.ue_index);

  // Stop RAN paging timer if it is running.
  unique_timer& ran_paging_timer = ue->get_ran_paging_timer();
  if (ran_paging_timer.is_running()) {
    logger.debug("ue={}: Stopping RAN paging timer", request.ue_index);
    ran_paging_timer.stop();
  }

  // Stop RNA update timer if it is running.
  unique_timer& rna_update_timer = ue->get_rna_update_timer();
  if (rna_update_timer.is_running()) {
    logger.debug("ue={}: Stopping RNA update timer", request.ue_index);
    rna_update_timer.stop();
  }

  // A context retrieved from a peer is established at the CU-UP and the DU from the retrieved PDU sessions
  // (TS 38.423 section 8.2.4).
  if (ue->get_context_retrieval_context().has_value()) {
    // A CU-UP is selected on the first bearer setup for this UE.
    if (ue->get_cu_up_index() == cu_cp_cu_up_index_t::invalid) {
      ue->set_cu_up_index(cu_up_db.select_cu_up());
    }
    if (ue->get_cu_up_index() == cu_cp_cu_up_index_t::invalid) {
      logger.warning("ue={}: Could not find a CU-UP to serve the UE", request.ue_index);
      return launch_no_op_task(rrc_resume_request_response{});
    }

    return launch_async<retrieved_context_resume_routine>(
        request,
        *ue,
        cu_up_db.find_cu_up_processor(ue->get_cu_up_index())->get_e1ap_bearer_context_manager(),
        du_db.get_du_processor(ue->get_du_index()),
        cfg.ue,
        cfg.security.default_security_indication,
        logger);
  }

  ocudu_assert(
      ue->get_cu_up_index() != cu_cp_cu_up_index_t::invalid, "ue={}: could not find CU-UP of the UE", request.ue_index);

  return launch_async<ue_resume_routine>(request,
                                         cfg.ue,
                                         du_db.get_du_processor(ue->get_du_index()),
                                         get_cu_cp_ue_context_handler(),
                                         cu_up_db.find_cu_up_processor(ue->get_cu_up_index())->get_e1ap_handler(),
                                         ue_mng,
                                         get_cu_cp_location_manager_handler(),
                                         logger);
}

async_task<bool> cu_cp_impl::handle_retrieved_context_path_switch_required(cu_cp_ue_index_t ue_index)
{
  cu_cp_ue* ue = ue_mng.find_du_ue(ue_index);
  ocudu_assert(ue != nullptr, "ue={}: Could not find DU UE", ue_index);

  if (!ue->get_context_retrieval_context().has_value() ||
      !ue->get_context_retrieval_context()->path_switch_request.has_value()) {
    logger.warning("ue={}: No retrieved context to switch the path for", ue_index);
    return launch_no_op_task(false);
  }

  ngap_interface* ngap = ngap_db.find_ngap(ue->get_ue_context().amf_index);
  if (ngap == nullptr) {
    logger.warning("ue={}: Could not find NGAP for the UE's AMF", ue_index);
    return launch_no_op_task(false);
  }

  ocudu_assert(
      ue->get_cu_up_index() != cu_cp_cu_up_index_t::invalid, "ue={}: could not find CU-UP of the UE", ue_index);

  return launch_async<retrieved_context_path_switch_routine>(
      *ue,
      ue->get_context_retrieval_context()->path_switch_request.value(),
      cu_up_db.find_cu_up_processor(ue->get_cu_up_index())->get_e1ap_bearer_context_manager(),
      *ngap,
      xnap_db.find_xnap(ue->get_xnc_peer_index()),
      logger);
}

void cu_cp_impl::handle_ran_paging_required(cu_cp_ue_index_t ue_index)
{
  std::optional<full_i_rnti_t> full_i_rnti = ue_mng.get_full_i_rnti(ue_index);
  if (!full_i_rnti.has_value()) {
    logger.warning("ue={}: Dropping DL NAS transport message. I-RNTI for UE not found", ue_index);
    return;
  }

  // Send paging message.
  send_ran_paging(ue_index, full_i_rnti.value());
}

void cu_cp_impl::handle_location_measurement_indication(cu_cp_ue_index_t ue_index)
{
  cu_cp_ue* ue = ue_mng.find_du_ue(ue_index);
  if (ue == nullptr) {
    logger.warning("ue={}: Dropping LocationMeasurementIndication. UE not found", ue_index);
    return;
  }

  ue->get_task_sched().schedule_async_task(launch_async<location_measurement_indication_routine>(
      ue_index, du_db.get_du_processor(ue->get_du_index()).get_f1ap_handler(), *ue->get_rrc_ue(), logger));
}

void cu_cp_impl::handle_iab_other_info_received(cu_cp_ue_index_t ue_index, const rrc_iab_other_info& info)
{
  cu_cp_ue* ue = ue_mng.find_du_ue(ue_index);
  if (ue == nullptr) {
    logger.warning("ue={}: Dropping IABOtherInformation-r16. UE not found", ue_index);
    return;
  }

  auto& ue_ctxt = ue->get_ue_context();
  if (!(ue_ctxt.is_iab_node || ue_ctxt.is_mobile_iab_node) || !cfg.iab.enabled ||
      (ue_ctxt.is_mobile_iab_node && !cfg.iab.mobile_iab_enabled)) {
    logger.warning("ue={}: Dropping IABOtherInformation-r16 from non-IAB or disabled IAB/mIAB UE", ue_index);
    return;
  }

  ue_ctxt.iab_other_info = info;
  if (!ue_ctxt.iab_authorized) {
    logger.debug("ue={}: Stored IABOtherInformation-r16 before InitialContextSetup authorization; deferring Stage-1",
                 ue_index);
    return;
  }
  if (ue_ctxt.iab_stage1_configured) {
    logger.debug("ue={}: IAB Stage-1 already configured; ignoring duplicate trigger", ue_index);
    return;
  }

  auto find_stage1_handler = [this](cu_cp_du_index_t du_idx) -> cu_cp_iab_stage1_handler* {
    auto it = iab_stage1_handlers.find(du_idx);
    return it != iab_stage1_handlers.end() ? it->second : nullptr;
  };
  if (find_stage1_handler(ue->get_du_index()) == nullptr) {
    return;
  }

  ue_ctxt.iab_stage1_configured = true;
  ue->get_task_sched().schedule_async_task(launch_async(
      [this,
       ue_index,
       find_stage1_handler,
       hdlr       = static_cast<cu_cp_iab_stage1_handler*>(nullptr),
       mobile     = false,
       other_info = std::optional<rrc_iab_other_info>{}](coro_context<async_task<void>>& ctx) mutable {
        CORO_BEGIN(ctx);
        {
          cu_cp_ue* u = ue_mng.find_du_ue(ue_index);
          if (u == nullptr || !u->get_ue_context().iab_authorized) {
            logger.debug("ue={}: Skipping queued Stage-1 configuration; UE missing or unauthorized", ue_index);
            CORO_EARLY_RETURN();
          }
          hdlr = find_stage1_handler(u->get_du_index());
          if (hdlr == nullptr) {
            u->get_ue_context().iab_stage1_configured = false;
            logger.debug("ue={}: Skipping queued Stage-1 configuration; DU Stage-1 handler unregistered", ue_index);
            CORO_EARLY_RETURN();
          }
          mobile     = u->get_ue_context().is_mobile_iab_node;
          other_info = u->get_ue_context().iab_other_info;
        }
        CORO_AWAIT(hdlr->configure_iab_stage1_node(ue_index, mobile, other_info));
        CORO_RETURN();
      }));
}

bool cu_cp_impl::handle_handover_request(cu_cp_ue_index_t ue_index, const security::security_context& sec_ctxt)
{
  cu_cp_ue* ue = ue_mng.find_ue(ue_index);
  if (ue == nullptr) {
    logger.debug("ue={}: Could not find UE", ue_index);
    return false;
  }

  if (!ue->get_security_manager().init_handover_security_context(sec_ctxt)) {
    logger.info("ue={}: Security context initialization failed", ue_index);
    return false;
  }

  return true;
}

async_task<expected<ngap_init_context_setup_response, ngap_init_context_setup_failure>>
cu_cp_impl::handle_new_initial_context_setup_request(const ngap_init_context_setup_request& request)
{
  cu_cp_ue* ue = ue_mng.find_du_ue(request.ue_index);
  ocudu_assert(ue != nullptr, "ue={}: Could not find UE", request.ue_index);
  rrc_ue_interface* rrc_ue = ue->get_rrc_ue();
  ocudu_assert(rrc_ue != nullptr, "ue={}: Could not find RRC UE", request.ue_index);

  auto* ngap = ngap_db.find_ngap(ue->get_ue_context().amf_index);
  if (ngap == nullptr) {
    logger.warning("ue={}: Initial context setup failed. Cause: NGAP not found for amf_index={}",
                   request.ue_index,
                   ue->get_ue_context().amf_index);
    return launch_async(
        [](coro_context<async_task<expected<ngap_init_context_setup_response, ngap_init_context_setup_failure>>>& ctx) {
          CORO_BEGIN(ctx);
          CORO_RETURN(make_unexpected(ngap_init_context_setup_failure{}));
        });
  }

  initial_context_setup_iab_context iab_ctx;
  iab_ctx.iab_cfg            = cfg.iab;
  iab_ctx.du_index           = ue->get_du_index();
  iab_ctx.is_iab_node        = ue->get_ue_context().is_iab_node;
  iab_ctx.is_mobile_iab_node = ue->get_ue_context().is_mobile_iab_node;
  const cu_cp_ue_index_t ue_idx = request.ue_index;
  iab_ctx.is_ue_valid = [this, ue_idx]() { return ue_mng.find_du_ue(ue_idx) != nullptr; };
  iab_ctx.mark_iab_authorized = [this, ue_idx]() {
    if (cu_cp_ue* u = ue_mng.find_du_ue(ue_idx); u != nullptr) {
      u->get_ue_context().iab_authorized = true;
    }
  };
  iab_ctx.try_start_stage1 = [this, ue_idx]() {
    if (cu_cp_ue* u = ue_mng.find_du_ue(ue_idx); u != nullptr && !u->get_ue_context().iab_stage1_configured) {
      u->get_ue_context().iab_stage1_configured = true;
      return true;
    }
    return false;
  };
  iab_ctx.get_other_info = [this, ue_idx]() -> std::optional<rrc_iab_other_info> {
    if (cu_cp_ue* u = ue_mng.find_du_ue(ue_idx); u != nullptr) {
      return u->get_ue_context().iab_other_info;
    }
    return std::nullopt;
  };
  iab_ctx.find_stage1_handler = [this](cu_cp_du_index_t du_idx) -> cu_cp_iab_stage1_handler* {
    auto it = iab_stage1_handlers.find(du_idx);
    return it != iab_stage1_handlers.end() ? it->second : nullptr;
  };
  iab_ctx.on_auth_failure_release = [this, ue_idx](const ngap_cause_t& cause) {
    if (cu_cp_ue* u = ue_mng.find_ue(ue_idx); u != nullptr) {
      request_ue_release(*u, cause);
    }
  };

  return launch_async<initial_context_setup_routine>(request,
                                                     *rrc_ue,
                                                     ngap->get_ngap_ue_radio_cap_management_handler(),
                                                     ngap->get_ngap_location_reporting_handler(),
                                                     ue->get_security_manager(),
                                                     ue->get_location_manager(),
                                                     du_db.get_du_processor(ue->get_du_index()).get_f1ap_handler(),
                                                     get_cu_cp_ngap_handler(),
                                                     logger,
                                                     std::move(iab_ctx));
}

async_task<expected<ngap_ue_context_modification_response, ngap_ue_context_modification_failure>>
cu_cp_impl::handle_new_ue_context_modification_request(const ngap_ue_context_modification_request& request)
{
  cu_cp_ue* ue = ue_mng.find_du_ue(request.ue_index);
  ocudu_assert(ue != nullptr, "ue={}: Could not find UE", request.ue_index);
  rrc_ue_interface* rrc_ue = ue->get_rrc_ue();
  ocudu_assert(rrc_ue != nullptr, "ue={}: Could not find RRC UE", request.ue_index);

  auto* ngap = ngap_db.find_ngap(ue->get_ue_context().amf_index);
  if (ngap == nullptr) {
    logger.warning("ue={}: UE context modification failed. Cause: NGAP not found for amf_index={}",
                   request.ue_index,
                   ue->get_ue_context().amf_index);
    return launch_async(
        [](coro_context<
            async_task<expected<ngap_ue_context_modification_response, ngap_ue_context_modification_failure>>>& ctx) {
          CORO_BEGIN(ctx);
          CORO_RETURN(make_unexpected(ngap_ue_context_modification_failure{}));
        });
  }

  // Enforce explicit IAB / Mobile-IAB Not Authorized from UEContextModificationRequest.
  const auto& ue_ctxt = ue->get_ue_context();
  const bool  revoked_mobile =
      ue_ctxt.is_mobile_iab_node && request.mobile_iab_authorized.has_value() && !*request.mobile_iab_authorized;
  const bool revoked_iab = ue_ctxt.is_iab_node && request.iab_authorized.has_value() && !*request.iab_authorized;
  if (revoked_mobile || revoked_iab) {
    ue->get_ue_context().iab_authorized = false;
    const ngap_cause_t cause = revoked_mobile ? ngap_cause_t{cause_nas_t::mobile_iab_not_authorized}
                                              : ngap_cause_t{cause_nas_t::iab_not_authorized};
    logger.warning("ue={}: Rejecting UEContextModificationRequest due to IAB/mIAB Not Authorized (cause={})",
                   request.ue_index,
                   cause);
    request_ue_release(*ue, cause);
    ngap_ue_context_modification_failure fail_msg{request.ue_index, cause};
    return launch_async(
        [fail_msg](coro_context<
                   async_task<expected<ngap_ue_context_modification_response, ngap_ue_context_modification_failure>>>&
                       ctx) mutable {
          CORO_BEGIN(ctx);
          CORO_RETURN(make_unexpected(fail_msg));
        });
  }

  // Create UE context modification response.
  ngap_ue_context_modification_response mod_response;

  // Fill RRC state. Note: The NGAP RRC state only differentiates between inactive and connected.
  rrc_state state = ue->get_rrc_ue()->get_rrc_state();
  if (state != rrc_state::idle) {
    mod_response.rrc_state.emplace();
    if (state == rrc_state::inactive) {
      mod_response.rrc_state = ngap_rrc_state::inactive;
    } else {
      mod_response.rrc_state = ngap_rrc_state::connected;
    }
  }

  // Fill user location information if RRC UE context is available.
  if (ue->get_rrc_ue() != nullptr) {
    const auto& cell_ctx = ue->get_rrc_ue()->get_cell_context();
    mod_response.user_location_info.emplace();
    mod_response.user_location_info->nr_cgi   = {ue->get_ue_context().plmn, cell_ctx.cgi.nci};
    mod_response.user_location_info->tai      = {ue->get_ue_context().plmn, cell_ctx.tac};
    mod_response.user_location_info->tac_list = cell_ctx.tac_list;
    ue->get_rrc_ue()->fill_ue_derived_location(*mod_response.user_location_info);
  }

  return launch_async(
      [mod_response](coro_context<
                     async_task<expected<ngap_ue_context_modification_response, ngap_ue_context_modification_failure>>>&
                         ctx) mutable {
        CORO_BEGIN(ctx);
        CORO_RETURN(mod_response);
      });
}

async_task<ngap_pdu_session_resource_setup_response>
cu_cp_impl::handle_new_pdu_session_resource_setup_request(ngap_pdu_session_resource_setup_request& request)
{
  cu_cp_ue* ue = ue_mng.find_du_ue(request.ue_index);
  ocudu_assert(ue != nullptr, "ue={}: Could not find DU UE", request.ue_index);

  // Select a CU-UP to serve the UE if it is not already assigned.
  if (ue->get_cu_up_index() == cu_cp_cu_up_index_t::invalid) {
    ue->set_cu_up_index(cu_up_db.select_cu_up());
  }
  ocudu_assert(ue->get_cu_up_index() != cu_cp_cu_up_index_t::invalid,
               "ue={}: could not find a CU-UP to serve the UE",
               request.ue_index);
  const size_t drbs_before = ue->get_up_resource_manager().get_nof_drbs();

  // Reject the IMS voice QoS flows if the CU-CP moves the UE to E-UTRA (TS 23.502 section 4.13.6.1).
  std::optional<cu_cp_release_redirect_info> eps_fallback_redirect;
  if (cfg.eps_fallback.has_value() and has_new_ims_voice_qos_flow(request, ue->get_up_resource_manager())) {
    eps_fallback_redirect = get_eps_fallback_redirection(*ue);
  }
  eps_fallback_rejections rejections;
  if (eps_fallback_redirect.has_value()) {
    rejections = remove_new_ims_voice_qos_flows(request, ue->get_up_resource_manager());
  }

  auto& bearer_ctxt_mng = cu_up_db.find_cu_up_processor(ue->get_cu_up_index())->get_e1ap_bearer_context_manager();
  auto& du_f1ap_handler = du_db.get_du_processor(ue->get_du_index()).get_f1ap_handler();

  // Enforce optional cell-level DRB admission cap and cross-UE ARP preemption (DEF-DDIL-003).
  std::optional<ngap_pdu_session_resource_release_command> cross_ue_victim_release;
  if (cfg.ddil.max_total_drbs_per_cell.has_value() && !request.pdu_session_res_setup_items.empty()) {
    size_t           needed_drbs         = 0;
    bool             incoming_may_preempt = false;
    arp_prio_level_t best_incoming_prio  = 15;
    five_qi_t        incoming_five_qi    = five_qi_t::invalid;
    for (const auto& item : request.pdu_session_res_setup_items) {
      for (const auto& flow : item.qos_flow_setup_request_items) {
        needed_drbs++;
        const auto& arp = flow.qos_flow_level_qos_params.alloc_retention_prio;
        if (arp.may_trigger_preemption) {
          incoming_may_preempt = true;
          if (arp.prio_level_arp <= best_incoming_prio) {
            best_incoming_prio = arp.prio_level_arp;
            incoming_five_qi   = flow.qos_flow_level_qos_params.qos_desc.get_5qi();
          }
        }
      }
    }

    const size_t current_cell_drbs = ue_mng.get_total_nof_drbs_in_cell(ue->get_du_index(), ue->get_pci());
    if (current_cell_drbs + needed_drbs > *cfg.ddil.max_total_drbs_per_cell) {
      bool admitted_via_preemption = false;
      if (cfg.ddil.arp_preemption_enabled && incoming_may_preempt) {
        auto victim = ue_mng.find_cross_ue_preemptable_victim(
            ue->get_du_index(), ue->get_pci(), request.ue_index, best_incoming_prio);
        if (victim.has_value()) {
          logger.warning("ARP cross-UE preemption audit: evicting victim [ue={}, pdu_session_id={}, drb_id={}, "
                         "arp_prio={}, 5qi={}] to admit incoming [ue={}, arp_prio={}, 5qi={}] (cell_drbs={}/{})",
                         victim->ue_index,
                         victim->pdu_session_id,
                         victim->drb_id,
                         victim->prio_level_arp,
                         victim->five_qi,
                         request.ue_index,
                         best_incoming_prio,
                         incoming_five_qi,
                         current_cell_drbs,
                         *cfg.ddil.max_total_drbs_per_cell);

          ngap_pdu_session_resource_release_command       rel_cmd;
          rel_cmd.ue_index = victim->ue_index;
          ngap_pdu_session_res_to_release_item_rel_cmd rel_item;
          rel_item.pdu_session_id                              = victim->pdu_session_id;
          rel_item.pdu_session_res_release_cmd_transfer.cause = ngap_cause_radio_network_t::radio_res_not_available;
          rel_cmd.pdu_session_res_to_release_list_rel_cmd.emplace(rel_item.pdu_session_id, rel_item);
          cross_ue_victim_release = std::move(rel_cmd);
          admitted_via_preemption = true;
        }
      }

      if (!admitted_via_preemption) {
        logger.warning("ue={}: Rejecting PDUSessionResourceSetupRequest: cell DRB cap reached ({}/{}) and no eligible "
                       "preemptable victim exists",
                       request.ue_index,
                       current_cell_drbs,
                       *cfg.ddil.max_total_drbs_per_cell);
        ngap_pdu_session_resource_setup_response rejected;
        for (const auto& item : request.pdu_session_res_setup_items) {
          ngap_pdu_session_res_setup_failed_item failed_item;
          failed_item.pdu_session_id              = item.pdu_session_id;
          failed_item.unsuccessful_transfer.cause = ngap_cause_radio_network_t::radio_res_not_available;
          rejected.pdu_session_res_failed_to_setup_items.emplace(failed_item.pdu_session_id, failed_item);
        }
        return launch_no_op_task(std::move(rejected));
      }
    }
  }

  std::optional<async_task<ngap_pdu_session_resource_setup_response>> pdu_setup_task;
  if (request.pdu_session_res_setup_items.empty()) {
    // Pass the NAS PDU of the request to the UE (TS 38.413 sections 8.2.1.2 and 8.3.1.2).
    if (!request.nas_pdu.empty() and ue->get_rrc_ue() != nullptr) {
      ue->get_rrc_ue()->handle_dl_nas_transport_message(request.nas_pdu.copy());
    }
  } else if (!cross_ue_victim_release.has_value()) {
    pdu_setup_task = launch_async<pdu_session_resource_setup_routine>(request,
                                                                      ue_mng.get_ue_config(),
                                                                      ue->get_security_manager().get_up_as_config(),
                                                                      cfg.security.default_security_indication,
                                                                      bearer_ctxt_mng,
                                                                      du_f1ap_handler,
                                                                      ue->get_rrc_ue(),
                                                                      get_cu_cp_rrc_ue_interface(),
                                                                      get_cu_cp_mobility_manager_handler(),
                                                                      ue->get_task_sched(),
                                                                      ue->get_up_resource_manager(),
                                                                      logger);
  }

  return launch_async([this,
                       ue_index = request.ue_index,
                       drbs_before,
                       deferred_request      = cross_ue_victim_release.has_value()
                                                   ? std::optional<ngap_pdu_session_resource_setup_request>(request)
                                                   : std::nullopt,
                       victim_release        = std::move(cross_ue_victim_release),
                       setup_task            = std::move(pdu_setup_task),
                       eps_fallback_redirect = std::move(eps_fallback_redirect),
                       rejections            = std::move(rejections)](
                          coro_context<async_task<ngap_pdu_session_resource_setup_response>>& ctx) mutable {
    ngap_pdu_session_resource_setup_response setup_response;
    CORO_BEGIN(ctx);
    if (victim_release.has_value()) {
      CORO_AWAIT(handle_new_pdu_session_resource_release_command(*victim_release));
      if (cu_cp_ue* current_ue = ue_mng.find_du_ue(ue_index);
          current_ue != nullptr && current_ue->get_cu_up_index() != cu_cp_cu_up_index_t::invalid &&
          deferred_request.has_value()) {
        auto& cu_up_bearer_mng =
            cu_up_db.find_cu_up_processor(current_ue->get_cu_up_index())->get_e1ap_bearer_context_manager();
        auto& du_f1ap_mng = du_db.get_du_processor(current_ue->get_du_index()).get_f1ap_handler();
        setup_task        = launch_async<pdu_session_resource_setup_routine>(*deferred_request,
                                                                      ue_mng.get_ue_config(),
                                                                      current_ue->get_security_manager().get_up_as_config(),
                                                                      cfg.security.default_security_indication,
                                                                      cu_up_bearer_mng,
                                                                      du_f1ap_mng,
                                                                      current_ue->get_rrc_ue(),
                                                                      get_cu_cp_rrc_ue_interface(),
                                                                      get_cu_cp_mobility_manager_handler(),
                                                                      current_ue->get_task_sched(),
                                                                      current_ue->get_up_resource_manager(),
                                                                      logger);
      }
    }
    if (setup_task.has_value()) {
      CORO_AWAIT_VALUE(setup_response, std::move(*setup_task));
    }

    if (eps_fallback_redirect.has_value() and add_eps_fallback_rejections(setup_response, rejections)) {
      if (cu_cp_ue* current_ue = ue_mng.find_du_ue(ue_index); current_ue != nullptr) {
        request_ue_release(*current_ue, ngap_cause_radio_network_t::redirection, *eps_fallback_redirect);
      }
    } else if (cu_cp_ue* current_ue = ue_mng.find_du_ue(ue_index); current_ue != nullptr) {
      const size_t drbs_after = current_ue->get_up_resource_manager().get_nof_drbs();
      if (drbs_before == 0 && drbs_after > 0) {
        mobility_mng.trigger_auto_conditional_handover(ue_index);
      }
    }

    CORO_RETURN(std::move(setup_response));
  });
}

async_task<ngap_pdu_session_resource_modify_response>
cu_cp_impl::handle_new_pdu_session_resource_modify_request(ngap_pdu_session_resource_modify_request& request)
{
  cu_cp_ue* ue = ue_mng.find_du_ue(request.ue_index);
  ocudu_assert(ue != nullptr, "ue={}: Could not find DU UE", request.ue_index);

  // The UE is assigned a CU-UP with its first PDU session. Without one, the AMF requested to modify PDU sessions that
  // don't exist.
  if (ue->get_cu_up_index() == cu_cp_cu_up_index_t::invalid) {
    logger.warning("ue={}: Failing PDUSessionResourceModifyRequest. Cause: UE has no PDU session", request.ue_index);
    ngap_pdu_session_resource_modify_response response;
    response.ue_index = request.ue_index;
    for (const auto& item : request.pdu_session_res_modify_items) {
      ngap_pdu_session_resource_failed_to_modify_item failed_item;
      failed_item.pdu_session_id              = item.pdu_session_id;
      failed_item.unsuccessful_transfer.cause = ngap_cause_radio_network_t::unknown_pdu_session_id;
      response.pdu_session_res_failed_to_modify_list.emplace(failed_item.pdu_session_id, failed_item);
    }
    return launch_no_op_task(std::move(response));
  }

  auto launch_modification_routine = [this, ue](const ngap_pdu_session_resource_modify_request& routine_request) {
    return launch_async<pdu_session_resource_modification_routine>(
        routine_request,
        cu_up_db.find_cu_up_processor(ue->get_cu_up_index())->get_e1ap_bearer_context_manager(),
        du_db.get_du_processor(ue->get_du_index()).get_f1ap_handler(),
        ue->get_rrc_ue(),
        get_cu_cp_rrc_ue_interface(),
        get_cu_cp_mobility_manager_handler(),
        ue->get_task_sched(),
        ue->get_up_resource_manager(),
        logger);
  };

  // Reject the new IMS voice QoS flows if the CU-CP moves the UE to E-UTRA (TS 23.502 section 4.13.6.1).
  std::optional<cu_cp_release_redirect_info> eps_fallback_redirect;
  if (cfg.eps_fallback.has_value() and has_new_ims_voice_qos_flow(request, ue->get_up_resource_manager())) {
    eps_fallback_redirect = get_eps_fallback_redirection(*ue);
  }
  if (!eps_fallback_redirect.has_value()) {
    return launch_modification_routine(request);
  }

  eps_fallback_rejections rejections = remove_new_ims_voice_qos_flows(request, ue->get_up_resource_manager());
  std::optional<async_task<ngap_pdu_session_resource_modify_response>> modify_task;
  if (!request.pdu_session_res_modify_items.empty()) {
    modify_task = launch_modification_routine(request);
  }

  return launch_async([this,
                       ue_index    = request.ue_index,
                       modify_task = std::move(modify_task),
                       redirect    = *eps_fallback_redirect,
                       rejections  = std::move(rejections)](
                          coro_context<async_task<ngap_pdu_session_resource_modify_response>>& ctx) mutable {
    ngap_pdu_session_resource_modify_response modify_response;
    CORO_BEGIN(ctx);
    modify_response.ue_index = ue_index;
    if (modify_task.has_value()) {
      CORO_AWAIT_VALUE(modify_response, std::move(*modify_task));
    }

    if (add_eps_fallback_rejections(modify_response, rejections)) {
      if (cu_cp_ue* current_ue = ue_mng.find_du_ue(ue_index); current_ue != nullptr) {
        request_ue_release(*current_ue, ngap_cause_radio_network_t::redirection, redirect);
      }
    }

    CORO_RETURN(std::move(modify_response));
  });
}

async_task<ngap_pdu_session_resource_release_response>
cu_cp_impl::handle_new_pdu_session_resource_release_command(const ngap_pdu_session_resource_release_command& command)
{
  cu_cp_ue* ue = ue_mng.find_du_ue(command.ue_index);
  if (ue == nullptr) {
    logger.error("ue={}: Dropping PDUSessionResourceReleaseCommand. Could not find DU UE", command.ue_index);
    return launch_no_op_task(ngap_pdu_session_resource_release_response{});
  }
  if (ue->get_cu_up_index() == cu_cp_cu_up_index_t::invalid) {
    logger.error("ue={}: Dropping PDUSessionResourceReleaseCommand. Could not find CU-UP of the UE", command.ue_index);
    return launch_no_op_task(ngap_pdu_session_resource_release_response{});
  }

  return launch_async<pdu_session_resource_release_routine>(
      command,
      cu_up_db.find_cu_up_processor(ue->get_cu_up_index())->get_e1ap_bearer_context_manager(),
      du_db.get_du_processor(ue->get_du_index()).get_f1ap_handler(),
      ue->get_rrc_ue(),
      get_cu_cp_rrc_ue_interface(),
      ue->get_task_sched(),
      ue->get_up_resource_manager(),
      logger);
}

async_task<cu_cp_ue_context_release_complete>
cu_cp_impl::handle_ue_context_release_command(const cu_cp_ue_context_release_command& command)
{
  cu_cp_ue* ue = ue_mng.find_du_ue(command.ue_index);
  ocudu_assert(ue != nullptr, "ue={}: Could not find DU UE", command.ue_index);

  if (ue->get_handover_ue_release_timer().is_running()) {
    logger.debug("ue={}: Stopping handover UE release timer", command.ue_index);
    ue->get_handover_ue_release_timer().stop();
  }

  if (ue->get_ue_context().inter_gnb_handover_execution_requested and
      command.cause == ngap_cause_t{ngap_cause_radio_network_t::successful_ho}) {
    // Notify mobility manager metrics handler about the successful handover execution over NG.
    mobility_mng.get_metrics_handler().aggregate_successful_inter_gnb_handover_execution();
  }

  e1ap_bearer_context_manager* e1ap_bearer_ctxt_mng = nullptr;
  if (ue->get_cu_up_index() != cu_cp_cu_up_index_t::invalid) {
    e1ap_bearer_ctxt_mng = &cu_up_db.find_cu_up_processor(ue->get_cu_up_index())->get_e1ap_bearer_context_manager();
  }

  return launch_async<ue_context_release_routine>(command,
                                                  e1ap_bearer_ctxt_mng,
                                                  du_db.get_du_processor(ue->get_du_index()),
                                                  get_cu_cp_ue_removal_handler(),
                                                  ue_mng,
                                                  logger);
}

async_task<cu_cp_handover_resource_allocation_response>
cu_cp_impl::handle_ngap_handover_request(const ngap_handover_request& request)
{
  cu_cp_ue* ue = ue_mng.find_ue(request.ue_index);
  if (ue == nullptr) {
    logger.warning("ue={}: UE not found for handover request handling", request.ue_index);
    return launch_no_op_task(cu_cp_handover_resource_allocation_response{cu_cp_handover_request_failure{
        .ue_index = request.ue_index, .cause = ngap_cause_radio_network_t::unspecified}});
  }
  ue->set_ue_ambr(request.ue_aggr_max_bit_rate);

  // Convert the NGAP handover request to an intra-CU handover target request.
  cu_cp_inter_cu_handover_request inter_cu_handover_request;
  inter_cu_handover_request.from_ngap_handover_request(request);

  return handle_inter_cu_handover_request(inter_cu_handover_request);
}

void cu_cp_impl::handle_inter_cu_target_handover_execution(
    cu_cp_ue_index_t                                             ue_index,
    const std::optional<xnap_handover_target_execution_context>& xnap_ho_target_execution_ctxt)
{
  cu_cp_ue* ue = ue_mng.find_du_ue(ue_index);
  ocudu_assert(ue != nullptr, "ue={}: Could not find DU UE", ue_index);

  ngap_interface* ngap = ngap_db.find_ngap(ue->get_ue_context().amf_index);
  if (ngap == nullptr) {
    logger.warning("ue={}: NGAP not found for amf_index={}", ue_index, ue->get_ue_context().amf_index);
    return;
  }

  cu_cp_du_index_t du_index = ue_mng.find_du_ue(ue_index)->get_du_index();
  du_processor*    du       = du_db.find_du_processor(du_index);
  if (du == nullptr) {
    logger.warning("ue={}: could not find DU for handover execution. du={}", ue_index, du_index);
    return;
  }
  f1ap_ue_context_manager& f1ap = du->get_f1ap_handler();

  e1ap_bearer_context_manager* e1ap = nullptr;
  cu_cp_cu_up_index_t          cu_up_index =
      ue->get_cu_up_index() != cu_cp_cu_up_index_t::invalid ? ue->get_cu_up_index() : cu_up_db.select_cu_up();
  if (cu_up_index != cu_cp_cu_up_index_t::invalid) {
    if (cu_up_processor* cu_up = cu_up_db.find_cu_up_processor(cu_up_index); cu_up != nullptr) {
      e1ap = &cu_up->get_e1ap_bearer_context_manager();
    }
  }
  if (e1ap == nullptr and not ue->get_ue_context().is_iab_node) {
    logger.warning("ue={}: could not find CU-UP for handover execution. cu_up={}", ue_index, cu_up_index);
    return;
  }

  xnap_interface* xnap = nullptr;
  if (xnap_ho_target_execution_ctxt.has_value()) {
    xnap = xnap_db.find_xnap(xnap_ho_target_execution_ctxt->xnc_index);
    if (xnap == nullptr) {
      logger.warning("ue={}: XNAP not found for PLMN={}", ue_index, ue->get_ue_context().plmn);
      return;
    }
  }

  if (xnap_ho_target_execution_ctxt.has_value() && xnap_ho_target_execution_ctxt->is_conditional_handover) {
    if (e1ap == nullptr) {
      logger.warning("ue={}: CHO execution requires an active CU-UP", ue_index);
      return;
    }
    ue->get_task_sched().schedule_async_task(launch_async<inter_cu_conditional_handover_target_execution_routine>(
        ue, xnap_ho_target_execution_ctxt.value(), *e1ap, *ngap, xnap, f1ap, *this, mobility_mng, logger));
  } else {
    ue->get_task_sched().schedule_async_task(launch_async<inter_cu_handover_execution_target_routine>(
        ue, xnap_ho_target_execution_ctxt, e1ap, *ngap, xnap, f1ap, logger));
  }
}

void cu_cp_impl::handle_transmission_of_handover_required()
{
  // Notify mobility manager metrics handler about the requested handover preparation.
  mobility_mng.get_metrics_handler().aggregate_requested_handover_preparation();
}

async_task<bool> cu_cp_impl::handle_new_rrc_handover_command(cu_cp_rrc_handover_command      command,
                                                             std::optional<xnc_peer_index_t> xnc_index)
{
  static constexpr std::chrono::milliseconds tng_reloc_overall_timeout{1000};

  const cu_cp_ue_index_t ue_index = command.ue_index;

  // Notify mobility manager metrics handler about the successful handover preparation.
  mobility_mng.get_metrics_handler().aggregate_successful_handover_preparation();

  cu_cp_ue* ue = ue_mng.find_du_ue(ue_index);
  if (ue == nullptr) {
    logger.warning("ue={}: UE not found for handover command handling", ue_index);
    return launch_no_op_task(false);
  }
  ngap_interface* ngap = ngap_db.find_ngap(ue->get_ue_context().amf_index);
  if (ngap == nullptr) {
    logger.warning("ue={}: NGAP not found for amf_index={}", ue_index, ue->get_ue_context().amf_index);
    return launch_no_op_task(false);
  }

  xnap_interface* xnap = nullptr;
  if (xnc_index.has_value()) {
    xnap = xnap_db.find_xnap(xnc_index.value());
    if (xnap == nullptr) {
      logger.warning("ue={}: XNC with index {} not found for handover command handling", ue_index, xnc_index.value());
      return launch_no_op_task(false);
    }
    // Set XNC peer index in UE context.
    ue->set_xnc_peer_index(xnc_index.value());
  }

  initialize_handover_ue_release_timer(
      ue_index,
      tng_reloc_overall_timeout,
      cu_cp_ue_context_release_request{ue_index,
                                       ue->get_up_resource_manager().get_pdu_sessions(),
                                       ngap_cause_radio_network_t::tngrelocoverall_expiry});

  return launch_async<inter_cu_handover_source_routine>(std::move(command),
                                                        ue_mng,
                                                        du_db,
                                                        cu_up_db,
                                                        ngap->get_ngap_control_message_handler(),
                                                        xnap,
                                                        mobility_mng,
                                                        logger);
}

async_task<cu_cp_handover_resource_allocation_response>
cu_cp_impl::handle_xnap_handover_request(const xnap_handover_request& request)
{
  cu_cp_ue* ue = ue_mng.find_ue(request.ue_index);
  if (ue == nullptr) {
    logger.warning("ue={}: UE not found for handover request handling", request.ue_index);
    return launch_no_op_task(cu_cp_handover_resource_allocation_response{cu_cp_handover_request_failure{
        .ue_index = request.ue_index, .cause = xnap_cause_radio_network_t::unspecified}});
  }
  // Store UE AMBR in UE context.
  ue->set_ue_ambr(request.ue_context_info_ho_request.ue_ambr);

  // Propagate IAB / mIAB flags onto the target UE context (TS 38.423 section 9.1.1.1).
  if (request.iab_node_indication) {
    ue->get_ue_context().is_iab_node        = true;
    ue->get_ue_context().iab_authorized     = request.iab_authorization_status.value_or(true);
    ue->get_ue_context().is_mobile_iab_node = request.mobile_iab_authorization_status.has_value();
  }

  // Convert the XNAP handover request to an intra-CU handover target request.
  cu_cp_inter_cu_handover_request inter_cu_handover_request;
  inter_cu_handover_request.from_xnap_handover_request(request);
  inter_cu_handover_request.iab_donor_bap_address = cfg.iab.default_bap_address;

  return handle_inter_cu_handover_request(inter_cu_handover_request);
}

void cu_cp_impl::handle_transmission_of_xnap_handover_request()
{
  // Notify mobility manager metrics handler about the requested handover preparation.
  mobility_mng.get_metrics_handler().aggregate_requested_handover_preparation();
}

void cu_cp_impl::handle_handover_cancel_received(cu_cp_ue_index_t ue_index)
{
  cu_cp_ue* ue = ue_mng.find_ue(ue_index);
  if (ue == nullptr) {
    logger.warning("ue={}: UE not found for handover cancel handling", ue_index);
    return;
  }

  if (ue->get_rrc_ue() != nullptr) {
    // Cancel the pending RRC reconfiguration transaction so the target execution routine unblocks
    // immediately. Both immediate-HO and CHO routines handle their own UE release after the
    // transaction is canceled.
    ue->get_rrc_ue()->cancel_handover_reconfiguration_transaction(0);
  } else {
    // If no RRC UE, release directly.
    cu_cp_ue_context_release_request release_request;
    release_request.ue_index = ue_index;
    release_request.cause    = ngap_cause_radio_network_t::ho_cancelled;
    ue->get_task_sched().schedule_async_task(handle_ue_context_release(release_request));
  }
}

void cu_cp_impl::handle_xnap_handover_success_received(cu_cp_ue_index_t           source_ue_index,
                                                       const nr_cell_global_id_t& winner_cgi)
{
  cu_cp_ue* ue = ue_mng.find_du_ue(source_ue_index);
  if (ue == nullptr || !ue->get_cho_context().has_value()) {
    logger.warning("ue={}: HandoverSuccess ignored: source UE or CHO context missing", source_ue_index);
    return;
  }

  // Find the winning candidate to get the xnc_index for SN Status Transfer. Match on the target cell: XNAP UE IDs
  // are only unique per Xn interface, so candidates at different peers routinely share one.
  xnap_interface* winner_xnap = nullptr;
  for (const auto& candidate : ue->get_cho_context()->candidates) {
    if (candidate.target_cgi == winner_cgi && candidate.xnc_index.has_value()) {
      winner_xnap = xnap_db.find_xnap(*candidate.xnc_index);
      if (winner_xnap != nullptr) {
        // Remember the peer the UE handed over to, so that releasing the source UE also releases its XNAP UE context.
        // Only one peer is remembered, so release the context at any peer this UE was previously associated with -
        // otherwise it survives until the process ends.
        const xnc_peer_index_t previous_xnc_index = ue->get_xnc_peer_index();
        if (previous_xnc_index != xnc_peer_index_t::invalid and previous_xnc_index != *candidate.xnc_index) {
          if (xnap_interface* previous_xnap = xnap_db.find_xnap(previous_xnc_index); previous_xnap != nullptr) {
            previous_xnap->handle_ue_context_release_required(source_ue_index);
          }
        }
        ue->set_xnc_peer_index(*candidate.xnc_index);
      }
      break;
    }
  }

  if (winner_xnap == nullptr) {
    logger.warning("ue={}: HandoverSuccess: could not find XNAP interface for winner {}", source_ue_index, winner_cgi);
    return;
  }

  // Only now: the UE has executed CHO and the completion routine takes over. Stopping earlier would disarm the
  // guard timer on the paths above that bail out, leaving the CHO neither completed nor canceled.
  ue->get_cho_context()->cho_execution_timer.stop();

  ue->get_task_sched().schedule_async_task(launch_async<inter_cu_conditional_handover_source_completion_routine>(
      source_ue_index, winner_cgi, ue_mng, cu_up_db, winner_xnap, &xnap_db, *this, logger));
}

std::vector<cu_cp_served_cell_info> cu_cp_impl::handle_served_cells_required()
{
  return du_db.get_served_cells();
}

void cu_cp_impl::handle_xnap_ue_context_release_received(cu_cp_ue_index_t ue_index)
{
  cu_cp_ue* ue = ue_mng.find_ue(ue_index);
  if (ue == nullptr) {
    logger.warning("ue={}: UE not found for XNAP UE context release handling", ue_index);
    return;
  }

  if (ue->get_ue_context().inter_gnb_handover_execution_requested) {
    // Notify mobility manager metrics handler about the successful handover execution over Xn.
    mobility_mng.get_metrics_handler().aggregate_successful_inter_gnb_handover_execution();
  }

  if (ue->get_ue_context().is_mobile_iab_node and cfg.iab.mobile_iab_enabled and
      ue->get_ue_context().miab_f1_term_xnap_id.has_value() and
      ue->get_ue_context().miab_non_f1_term_xnap_id.has_value()) {
    miab_migration_params params{};
    params.old_mt_ue_index                    = ue_index;
    params.old_donor_du_index                 = ue->get_du_index();
    params.xnc_index                          = ue->get_xnc_peer_index();
    params.f1_terminating_donor_ue_xnap_id    = *ue->get_ue_context().miab_f1_term_xnap_id;
    params.non_f1_terminating_donor_ue_xnap_id = *ue->get_ue_context().miab_non_f1_term_xnap_id;
    params.donor_plmn                         = ue->get_ue_context().plmn;
    params.donor_gnb_id                       = cfg.node.gnb_id;
    params.max_nof_cu_ups                     = cfg.admission.max_nof_cu_ups;
    if (iab_topo_mng != nullptr) {
      if (auto bap_opt = iab_topo_mng->find_bap_by_ue_index(ue_index); bap_opt.has_value()) {
        params.miab_bap_address = *bap_opt;
        if (const auto* node = iab_topo_mng->find_node(*bap_opt); node != nullptr) {
          params.miab_du_index = node->du_index;
          params.old_f1c_ips   = node->tnl_ipv4_addrs;
          params.old_f1u_ips   = not node->f1u_tnl_ipv4_addrs.empty() ? node->f1u_tnl_ipv4_addrs : node->tnl_ipv4_addrs;
        }
      }
    }
    params.on_arm_tnl_migration = [this](cu_cp_du_index_t du_idx) {
      controller.du_connection_handler().arm_du_tnl_migration(du_idx);
    };
    params.on_ipsec_provision = [this](const std::vector<uint32_t>& f1c_ips, const std::vector<uint32_t>& f1u_ips) {
      return provision_iab_ipsec_and_notify_cu_up(f1c_ips, f1u_ips);
    };
    params.on_ipsec_remove = [this](const std::vector<uint32_t>& f1c_ips) {
      remove_iab_ipsec_tunnels(f1c_ips);
    };
    common_task_sched.schedule(launch_async<iab_miab_migration_routine>(std::move(params),
                                                                        ue_mng,
                                                                        du_db,
                                                                        cu_up_db,
                                                                        xnap_db,
                                                                        cell_ctrl,
                                                                        iab_topo_mng.get(),
                                                                        [this]() { schedule_iab_route_update(); },
                                                                        logger));
    return;
  }

  cu_cp_ue_context_release_command command;
  command.ue_index             = ue_index;
  command.cause                = ngap_cause_radio_network_t::release_due_to_ngran_generated_reason;
  command.requires_rrc_message = false;

  // Schedule UE release.
  ue->get_task_sched().schedule_async_task(launch_async([this, command](coro_context<async_task<void>>& ctx) {
    CORO_BEGIN(ctx);
    CORO_AWAIT(handle_ue_context_release_command(command));
    CORO_RETURN();
  }));
}

cu_cp_ue_index_t cu_cp_impl::handle_xnap_ue_context_id_lookup(const xnap_ue_context_id& ue_context_id)
{
  if (std::holds_alternative<xnap_ue_context_id_for_rrc_reest>(ue_context_id)) {
    const auto& reest_id = std::get<xnap_ue_context_id_for_rrc_reest>(ue_context_id);
    return ue_mng.get_ue_index(reest_id.fail_cell_pci, reest_id.c_rnti);
  }

  // The RRC Resume UE Context ID identifies the UE by the I-RNTI this node allocated when it suspended the UE, so it
  // resolves through the same lookup as a local resume.
  const auto& resume_id = std::get<xnap_ue_context_id_for_rrc_resume>(ue_context_id);
  return std::visit([this](const auto& i_rnti) { return ue_mng.get_ue_index(i_rnti); }, resume_id.i_rnti);
}

async_task<xnap_retrieve_ue_context_response>
cu_cp_impl::handle_xnap_retrieve_ue_context_request(const xnap_retrieve_ue_context_request& request)
{
  auto reject = [](xnap_cause_t cause) {
    xnap_retrieve_ue_context_response response;
    response.cause = cause;
    return launch_no_op_task(response);
  };

  cu_cp_ue* ue = ue_mng.find_du_ue(request.ue_index);
  if (ue == nullptr) {
    logger.warning("ue={}: UE not found for UE context retrieval", request.ue_index);
    return reject(xnap_cause_radio_network_t::unknown_local_ng_ran_node_ue_xn_ap_id);
  }

  auto* ngap = ngap_db.find_ngap(ue->get_ue_context().amf_index);
  if (ngap == nullptr) {
    logger.warning("ue={}: Couldn't find NGAP for UE context retrieval", request.ue_index);
    return reject(xnap_cause_radio_network_t::non_relocation_of_context);
  }

  std::optional<guami_t> served_guami = get_ue_guami(*ngap, ue->get_ue_index(), ue->get_ue_context().plmn);
  if (!served_guami.has_value()) {
    logger.warning("ue={}: Couldn't find GUAMI for {}", request.ue_index, ue->get_ue_context().plmn);
    return reject(xnap_cause_radio_network_t::unknown_guami_id);
  }

  // The SSB ARFCN of the target cell is only available PER-encoded in the MeasurementTimingConfiguration the peer
  // advertised for it, so it is decoded by the RRC. Without a target cell there is nothing to decode, and the retrieval
  // is rejected for the missing cell further down.
  std::optional<arfcn_t> target_ssb_arfcn;
  if (request.target_cell.has_value()) {
    target_ssb_arfcn = du_db.get_du_processor(ue->get_du_index())
                           .get_rrc_du_handler()
                           .get_rrc_du_cell_manager()
                           .get_ssb_arfcn(request.target_cell->meas_timing_cfg);
  }

  return launch_no_op_task(collect_ue_context_for_retrieval(request,
                                                            *ue,
                                                            served_guami.value(),
                                                            ngap->get_amf_ue_id(request.ue_index),
                                                            ngap->get_ngap_context().amf_addr,
                                                            target_ssb_arfcn,
                                                            logger));
}

cu_cp_ue_index_t cu_cp_impl::add_handover_target_ue(const nr_cell_global_id_t& cgi)
{
  cu_cp_du_index_t du_index = du_db.find_du(cgi);
  if (du_index == cu_cp_du_index_t::invalid) {
    logger.warning("Could not find DU for CGI={}", cgi.nci);
    return cu_cp_ue_index_t::invalid;
  }

  cu_cp_ue_index_t ue_index = ue_mng.add_ue(du_index);
  if (ue_index == cu_cp_ue_index_t::invalid) {
    logger.warning("Could not add new UE context for CGI={}", cgi.nci);
    return cu_cp_ue_index_t::invalid;
  }

  // Check if UE can be served.
  if (ue_mng.ue_admission_limit_reached()) {
    logger.warning("ue={}: Could not add new UE context for CGI={}. UE not servable", ue_index, cgi.nci);
    ue_mng.remove_ue(ue_index);
    return cu_cp_ue_index_t::invalid;
  }

  return ue_index;
}

expected<cu_cp_ue_index_t, xnap_cause_t>
cu_cp_impl::handle_ue_index_allocation_request_for_guami(const nr_cell_global_id_t& cgi, const guami_t& guami)
{
  // An Xn handover keeps the AMF of the UE, and the Path Switch Request goes to this AMF (TS 38.300 section
  // 9.2.3.2.1).
  std::optional<cu_cp_amf_index_t> amf_index = controller.select_amf_for_guami(guami);
  if (not amf_index.has_value()) {
    logger.warning("No AMF found for the GUAMI of the handover target UE (plmn={} amf_region_id={} amf_set_id={} "
                   "amf_pointer={})",
                   guami.plmn,
                   guami.amf_region_id,
                   guami.amf_set_id,
                   guami.amf_pointer);
    return make_unexpected(xnap_cause_radio_network_t::unknown_guami_id);
  }

  cu_cp_ue_index_t ue_index = handle_ue_index_allocation_request_for_amf(cgi, guami.plmn, amf_index.value());
  if (ue_index == cu_cp_ue_index_t::invalid) {
    return make_unexpected(xnap_cause_misc_t::not_enough_user_plane_processing_res);
  }
  return ue_index;
}

cu_cp_ue_index_t cu_cp_impl::handle_ue_index_allocation_request_for_amf(const nr_cell_global_id_t& cgi,
                                                                        const plmn_identity&       plmn,
                                                                        cu_cp_amf_index_t          amf_index)
{
  cu_cp_ue_index_t ue_index = add_handover_target_ue(cgi);
  if (ue_index == cu_cp_ue_index_t::invalid) {
    return cu_cp_ue_index_t::invalid;
  }

  if (!ue_mng.set_plmn(ue_index, plmn) || !bind_ue_to_amf(ue_index, amf_index)) {
    logger.warning("ue={}: Removing the handover target UE. Cause: The UE cannot use plmn={} or amf_index={}",
                   ue_index,
                   plmn,
                   amf_index);
    ue_mng.remove_ue(ue_index);
    return cu_cp_ue_index_t::invalid;
  }

  return ue_index;
}

void cu_cp_impl::handle_dl_ue_associated_nrppa_transport_pdu(cu_cp_ue_index_t ue_index, const byte_buffer& nrppa_pdu)
{
  nrppa_entity->get_nrppa_message_handler().handle_new_nrppa_pdu(nrppa_pdu, ue_index);
}

void cu_cp_impl::handle_dl_non_ue_associated_nrppa_transport_pdu(cu_cp_amf_index_t  amf_index,
                                                                 const byte_buffer& nrppa_pdu)
{
  nrppa_entity->get_nrppa_message_handler().handle_new_nrppa_pdu(nrppa_pdu, amf_index);
}

void cu_cp_impl::handle_location_reporting_control_message(cu_cp_ue_index_t               ue_index,
                                                           const location_report_request& msg)
{
  auto* ue = ue_mng.find_du_ue(ue_index);
  if (ue == nullptr) {
    logger.warning("ue={}: UE not found for location reporting control", ue_index);
    return;
  }

  using event_type = location_report_request::event_type;

  // Reject events with "nulltype" and send Location Reporting Failure Indication.
  if (msg.location_reporting_type == event_type::nulltype) {
    logger.error("ue={}: received NGAP Location Reporting Control message with nulltype event type, rejecting",
                 ue_index);
    auto* ngap = ngap_db.find_ngap(ue->get_ue_context().amf_index);
    if (ngap == nullptr) {
      logger.warning("ue={}: NGAP not found for amf_index={}", ue_index, ue->get_ue_context().amf_index);
      return;
    }
    ngap->handle_location_reporting_failure_indication_transmission(
        {ue_index, cause_protocol_t::abstract_syntax_error_falsely_constructed_msg});
    return;
  }

  // Configure the location manager for all report types beside "direct".
  // Send Location Reporting Failure Indication if configuration failed.
  if (msg.location_reporting_type != event_type::direct) {
    auto failure_cause = ue->get_location_manager().configure_location_reporting(msg);
    if (failure_cause.has_value()) {
      auto* ngap = ngap_db.find_ngap(ue->get_ue_context().amf_index);
      if (ngap == nullptr) {
        logger.warning("ue={}: NGAP not found for amf_index={}", ue_index, ue->get_ue_context().amf_index);
        return;
      }
      ngap->handle_location_reporting_failure_indication_transmission({ue_index, failure_cause.value()});
      return;
    }
  }

  // Send immediate location report if required, 3GPP TS 38.413 8.12.1.2 states that "if reporting upon change of
  // serving cell is requested, the NG-RAN node shall send a report immediately"
  if (msg.location_reporting_type == event_type::direct ||
      msg.location_reporting_type == event_type::change_of_serve_cell ||
      msg.location_reporting_type == event_type::change_of_serving_cell_and_ue_presence_in_the_area_of_interest) {
    // Get cell info and build location report immediately.
    if (ue->get_rrc_ue() == nullptr) {
      logger.warning("ue={}: RRC UE not found for location report", ue_index);
      return;
    }
    const auto& cell_ctx = ue->get_rrc_ue()->get_cell_context();

    cu_cp_user_location_info_nr user_location_info;
    user_location_info.nr_cgi   = {ue->get_ue_context().plmn, cell_ctx.cgi.nci};
    user_location_info.tai      = {ue->get_ue_context().plmn, cell_ctx.tac};
    user_location_info.tac_list = cell_ctx.tac_list;
    ue->get_rrc_ue()->fill_ue_derived_location(user_location_info);
    auto report = ue->get_location_manager().get_direct_location_report(ue_index, user_location_info, msg);

    auto* ngap = ngap_db.find_ngap(ue->get_ue_context().amf_index);
    if (ngap == nullptr) {
      logger.warning("ue={}: NGAP not found for amf_index={}", ue_index, ue->get_ue_context().amf_index);
      return;
    }

    ngap->handle_location_report_transmission(report);
  }
}

void cu_cp_impl::handle_location_update(cu_cp_ue_index_t ue_index)
{
  auto* ue = ue_mng.find_du_ue(ue_index);
  if (ue == nullptr) {
    logger.warning("ue={}: UE not found for cell change location report", ue_index);
    return;
  }

  if (ue->get_rrc_ue() == nullptr) {
    logger.warning("ue={}: RRC UE not found for cell change location report", ue_index);
    return;
  }
  const auto& cell_ctx = ue->get_rrc_ue()->get_cell_context();

  cu_cp_user_location_info_nr user_location_info;
  user_location_info.nr_cgi   = {ue->get_ue_context().plmn, cell_ctx.cgi.nci};
  user_location_info.tai      = {ue->get_ue_context().plmn, cell_ctx.tac};
  user_location_info.tac_list = cell_ctx.tac_list;
  ue->get_rrc_ue()->fill_ue_derived_location(user_location_info);

  auto opt_report = ue->get_location_manager().get_location_report(ue_index, user_location_info);
  if (!opt_report.has_value()) {
    return;
  }

  auto* ngap = ngap_db.find_ngap(ue->get_ue_context().amf_index);
  if (ngap == nullptr) {
    logger.warning("ue={}: NGAP not found for amf_index={}", ue_index, ue->get_ue_context().amf_index);
    return;
  }

  ngap->handle_location_report_transmission(opt_report.value());
}

nrppa_cu_cp_ue_notifier* cu_cp_impl::handle_new_nrppa_ue(cu_cp_ue_index_t ue_index)
{
  auto* ue = ue_mng.find_ue(ue_index);
  if (ue == nullptr) {
    return nullptr;
  }
  return &ue->get_nrppa_cu_cp_ue_notifier();
}

void cu_cp_impl::handle_ul_nrppa_pdu(const byte_buffer&                                nrppa_pdu,
                                     std::variant<cu_cp_ue_index_t, cu_cp_amf_index_t> ue_or_amf_index)
{
  if (std::holds_alternative<cu_cp_ue_index_t>(ue_or_amf_index)) {
    cu_cp_ue_index_t ue_index = std::get<cu_cp_ue_index_t>(ue_or_amf_index);

    if (ue_mng.find_du_ue(ue_index) == nullptr) {
      logger.warning("UE index={} got removed", ue_index);
      return;
    }

    auto* ue = ue_mng.find_du_ue(ue_index);

    auto* ngap = ngap_db.find_ngap(ue->get_ue_context().amf_index);
    if (ngap == nullptr) {
      logger.warning("NGAP not found for amf_index={}", ue->get_ue_context().amf_index);
      return;
    }

    // Forward the NRPPa message to the NGAP.
    ngap->handle_ul_ue_associated_nrppa_transport(ue_index, nrppa_pdu);
  } else {
    cu_cp_amf_index_t amf_index = std::get<cu_cp_amf_index_t>(ue_or_amf_index);

    // Forward the NRPPa message to the NGAP.
    common_task_sched.schedule(launch_async([this, amf_index, nrppa_pdu](coro_context<async_task<void>>& ctx) {
      CORO_BEGIN(ctx);

      if (ngap_db.find_ngap(amf_index) == nullptr) {
        logger.warning("NGAP not found for AMF index={}", amf_index);
        CORO_EARLY_RETURN();
      }

      CORO_AWAIT(ngap_db.find_ngap(amf_index)->handle_ul_non_ue_associated_nrppa_transport(nrppa_pdu));
      CORO_RETURN();
    }));
  }
}

async_task<trp_information_cu_cp_response_t>
cu_cp_impl::handle_trp_information_request(const trp_information_request_t& request)
{
  return launch_async<trp_information_exchange_routine>(request, du_db);
}

void cu_cp_impl::handle_n2_disconnection(cu_cp_amf_index_t amf_index)
{
  std::vector<plmn_identity> plmns = ngap_db.find_ngap(amf_index)->get_ngap_context().get_supported_plmns();

  logger.warning("Handling N2 disconnection of amf_index={}", amf_index);

  common_task_sched.schedule(launch_async<amf_connection_loss_routine>(
      amf_index,
      cfg,
      std::move(plmns),
      du_db,
      cell_ctrl.cells(),
      *this,
      ue_mng,
      controller,
      logger,
      [this](cu_cp_amf_index_t holdover_amf, std::vector<plmn_identity> /*lost_plmns*/) {
        start_amf_holdover_timer(holdover_amf);
      }));
}

void cu_cp_impl::start_amf_holdover_timer(cu_cp_amf_index_t amf_index)
{
  auto& timer = amf_holdover_timers[amf_index];
  if (!timer.is_valid()) {
    timer = timer_factory{timers, cu_cp_executor}.create_timer();
  }
  timer.stop();
  timer.set(cfg.ddil.amf_holdover_timeout, [this, amf_index]() { on_amf_holdover_timeout(amf_index); });
  timer.run();
}

void cu_cp_impl::on_amf_holdover_timeout(cu_cp_amf_index_t amf_index)
{
  if (stopped.load(std::memory_order_relaxed)) {
    return;
  }

  std::optional<std::vector<plmn_identity>> lost_plmns =
      controller.amf_connection_handler().expire_amf_holdover(amf_index);
  if (!lost_plmns.has_value()) {
    return;
  }

  logger.warning("DDIL AMF holdover expired for amf_index={} after {}ms: releasing UEs and deactivating cells",
                 amf_index,
                 cfg.ddil.amf_holdover_timeout.count());

  if (!lost_plmns->empty()) {
    ue_mng.add_blocked_plmns(*lost_plmns);
  }

  std::set<plmn_identity> connected_plmns;
  for (const amf_candidate& candidate : controller.amf_connection_handler().get_amf_candidates()) {
    if (candidate.connected) {
      connected_plmns.insert(candidate.plmns.begin(), candidate.plmns.end());
    }
  }

  std::vector<cell_lifecycle_target> targets = resolve_deactivation_targets(du_db, *lost_plmns, connected_plmns);
  std::vector<cu_cp_ue_index_t>      ues     = collect_ues_for_amf(ue_mng, amf_index);

  bool scheduled = common_task_sched.schedule(launch_async(
      [this, targets = std::move(targets), ues = std::move(ues)](coro_context<async_task<void>>& ctx) mutable {
        CORO_BEGIN(ctx);
        CORO_AWAIT(launch_async<cell_deactivation_routine>(
            cell_deactivation_routine_configuration{
                .ran_node_name   = cfg.node.ran_node_name,
                .targets         = std::move(targets),
                .ues_to_release  = std::move(ues),
                .release_cause   = ngap_cause_t{ngap_cause_transport_t::transport_res_unavailable},
                .bar_cells_first = false},
            cell_deactivation_routine_dependencies{.du_db              = du_db,
                                                   .logical_cells      = cell_ctrl.cells(),
                                                   .ue_release_handler = *this,
                                                   .ue_mng             = ue_mng,
                                                   .logger             = logger}));
        CORO_RETURN();
      }));
  if (!scheduled) {
    logger.warning("Failed to schedule graceful deactivation after AMF holdover expiry for amf_index={}", amf_index);
  }
}

async_task<ngap_write_replace_warning_response>
cu_cp_impl::handle_write_replace_warning_request(const ngap_write_replace_warning_request& request)
{
  return launch_async<cu_cp_write_replace_warning_routine>(
      request, du_db, cfg.pws.max_warning_message_segment_size, logger);
}

std::optional<rrc_meas_cfg>
cu_cp_impl::handle_measurement_config_request(cu_cp_ue_index_t                   ue_index,
                                              nr_cell_identity                   nci,
                                              const std::optional<rrc_meas_cfg>& current_meas_config,
                                              bool                               cond_meas,
                                              span<const pci_t>                  candidate_pcis)
{
  return cell_meas_mng.get_measurement_config(ue_index, nci, current_meas_config, cond_meas, candidate_pcis);
}

void cu_cp_impl::handle_measurement_report(cu_cp_ue_index_t ue_index, const rrc_meas_results& meas_results)
{
  // In NR-DC IAB mode, check if an integrated IAB-MT reported a neighbor cell belonging to a secondary DU or Xn peer.
  if (cfg.iab.enabled and cfg.iab.nrdc_enabled and meas_results.meas_result_neigh_cells.has_value() and
      not meas_results.meas_result_neigh_cells->meas_result_list_nr.empty()) {
    if (cu_cp_ue* ue = ue_mng.find_du_ue(ue_index); ue != nullptr) {
      const auto& uectxt = ue->get_ue_context();
      if (uectxt.is_iab_node and uectxt.iab_stage1_configured and not uectxt.nrdc_scg_active and
          not uectxt.nrdc_scg_in_progress) {
        for (const auto& nr_res : meas_results.meas_result_neigh_cells->meas_result_list_nr) {
          if (not nr_res.pci.has_value()) {
            continue;
          }
          const pci_t neigh_pci = *nr_res.pci;
          if (cu_cp_du_index_t neigh_du = du_db.find_du(neigh_pci);
              neigh_du != cu_cp_du_index_t::invalid and neigh_du != ue->get_du_index()) {
            if (auto cgi = du_db.get_du_processor(neigh_du).get_mobility_handler().get_cgi(neigh_pci);
                cgi.has_value() and trigger_iab_nrdc_scg_addition(ue_index, *cgi)) {
              return;
            }
          }
          if (auto xnc_opt = xnap_db.find_xnap_index_by_served_pci(neigh_pci); xnc_opt.has_value()) {
            expected<std::pair<unsigned, nr_cell_identity>> nbr = cell_meas_mng.find_neighbour_nci(neigh_pci);
            nr_cell_global_id_t                             cgi{uectxt.plmn,
                                    nbr.has_value() ? nbr->second : nr_cell_identity::min()};
            if (trigger_iab_nrdc_scg_addition(ue_index, cgi, *xnc_opt)) {
              return;
            }
          }
        }
      }
    }
  }
  cell_meas_mng.report_measurement(ue_index, meas_results);
}

bool cu_cp_impl::handle_cell_config_update_request(nr_cell_identity nci, const serving_cell_meas_config& serv_cell_cfg)
{
  return cell_meas_mng.update_cell_config(nci, serv_cell_cfg);
}

void cu_cp_impl::update_ntn_neighbour_info(nr_cell_identity                              serving_nci,
                                           std::vector<rrc_ntn_neighbour_cell_info_item> ncells)
{
  // Called from an external execution context (e.g. the NTN configuration manager timer), so dispatch to the CU-CP
  // executor before touching the cell measurement manager.
  if (not cu_cp_executor.execute([this, serving_nci, ncells = std::move(ncells)]() {
        cell_meas_mng.update_ntn_neighbour_info(serving_nci, ncells);
      })) {
    logger.warning("Failed to dispatch NTN neighbour info update for serving cell nci={:#x}", serving_nci);
  }
}

async_task<cu_cp_intra_cu_handover_response>
cu_cp_impl::handle_intra_cu_handover_request(const cu_cp_intra_cu_handover_request& request,
                                             cu_cp_du_index_t&                      source_du_index,
                                             cu_cp_du_index_t&                      target_du_index)
{
  cu_cp_ue* ue = ue_mng.find_du_ue(request.source_ue_index);
  ocudu_assert(ue != nullptr, "ue={}: Could not find DU UE", request.source_ue_index);

  byte_buffer sib1 = du_db.get_du_processor(target_du_index).get_mobility_handler().get_packed_sib1(request.cgi);

  return launch_async<intra_cu_handover_routine>(request,
                                                 std::move(sib1),
                                                 du_db.get_du_processor(source_du_index).get_f1ap_handler(),
                                                 du_db.get_du_processor(target_du_index).get_f1ap_handler(),
                                                 *this,
                                                 ue_mng,
                                                 mobility_mng,
                                                 logger);
}

async_task<cu_cp_intra_cu_cho_response>
cu_cp_impl::handle_intra_cu_cho_request(const cu_cp_intra_cu_cho_request& request)
{
  if (request.source_du_index == cu_cp_du_index_t::invalid) {
    logger.warning("ue={}: Invalid source DU index for intra-CU CHO coordinator", request.source_ue_index);
    return launch_async([](coro_context<async_task<cu_cp_intra_cu_cho_response>>& ctx) {
      CORO_BEGIN(ctx);
      CORO_RETURN(cu_cp_intra_cu_cho_response{});
    });
  }
  return launch_async<conditional_handover_coordinator_routine>(
      request, du_db, *this, ue_mng, mobility_mng, ngap_db, &xnap_db, logger);
}

void cu_cp_impl::handle_intra_cell_handover_required(cu_cp_ue_index_t ue_index)
{
  cu_cp_ue* ue = ue_mng.find_du_ue(ue_index);
  ocudu_assert(ue != nullptr, "ue={}: Could not find DU UE", ue_index);

  if (ue != nullptr) {
    nr_cell_global_id_t cgi = du_db.get_du_processor(ue->get_du_index()).get_context()->find_cell(ue->get_pci())->cgi;
    cu_cp_intra_cu_handover_request intra_cu_handover_request = {ue_index, ue->get_du_index(), cgi, ue->get_pci()};

    byte_buffer sib1 = du_db.get_du_processor(ue->get_du_index())
                           .get_mobility_handler()
                           .get_packed_sib1(intra_cu_handover_request.cgi);
    auto& du_processor = du_db.get_du_processor(ue->get_du_index()).get_f1ap_handler();
    ue->get_task_sched().schedule_async_task(launch_async([this, intra_cu_handover_request, &du_processor, sib1](
                                                              coro_context<async_task<void>>& ctx) mutable {
      CORO_BEGIN(ctx);

      CORO_AWAIT(launch_async<intra_cu_handover_routine>(
          intra_cu_handover_request, std::move(sib1), du_processor, du_processor, *this, ue_mng, mobility_mng, logger));

      CORO_RETURN();
    }));
  }
}

async_task<void> cu_cp_impl::handle_ue_removal_request(cu_cp_ue_index_t ue_index)
{
  if (ue_mng.find_du_ue(ue_index) == nullptr) {
    logger.warning("ue={}: Could not find DU UE", ue_index);
    return launch_async([](coro_context<async_task<void>>& ctx) {
      CORO_BEGIN(ctx);
      CORO_RETURN();
    });
  }
  cu_cp_ue* ue = ue_mng.find_ue(ue_index);

  // If the UE is being removed while still the source of an active CHO, cancel each candidate's RRC transaction so
  // the orphaned candidate target UE contexts self-release before the source UE object is destroyed.
  if (ue->get_cho_context().has_value() && ue->get_cho_context()->role == cu_cp_ue_cho_context::role_t::source &&
      !ue->get_cho_context()->candidates.empty()) {
    logger.debug("ue={}: Cancelling CHO as source UE is being removed", ue_index);
    cancel_cho_candidates(*ue, ue_mng, &xnap_db);
    ue->get_cho_context()->clear();
  }

  cu_cp_du_index_t    du_index    = ue->get_du_index();
  cu_cp_cu_up_index_t cu_up_index = ue->get_cu_up_index();
  xnc_peer_index_t    xnc_index   = ue->get_xnc_peer_index();

  e1ap_bearer_context_removal_handler* e1ap_removal_handler = nullptr;
  if (cu_up_index != cu_cp_cu_up_index_t::invalid) {
    e1ap_removal_handler = &cu_up_db.find_cu_up_processor(cu_up_index)->get_e1ap_bearer_context_removal_handler();
  }

  // Clean up any NR-DC SCG ip_scg XFRM tunnels and SN/intra-DU SCG contexts before UE removal
  // regardless of whether du_proc is currently attached.
  {
    auto& uectxt = ue->get_ue_context();
    if (not uectxt.nrdc_scg_tnl_ips.empty()) {
      remove_iab_ipsec_tunnels(uectxt.nrdc_scg_tnl_ips);
      uectxt.nrdc_scg_tnl_ips.clear();
    }
    if (uectxt.nrdc_sn_xnc_index.has_value() and uectxt.nrdc_mn_xnap_ue_id.has_value()) {
      if (xnap_interface* sn_xnap = xnap_db.find_xnap(*uectxt.nrdc_sn_xnc_index); sn_xnap != nullptr) {
        xnap_snode_release_request rel_req{};
        rel_req.ue_index                 = ue_index;
        rel_req.m_ng_ran_node_ue_xnap_id = *uectxt.nrdc_mn_xnap_ue_id;
        rel_req.s_ng_ran_node_ue_xnap_id = uectxt.nrdc_sn_xnap_ue_id;
        rel_req.cause                    = xnap_cause_radio_network_t::normal_release;
        common_task_sched.schedule(launch_async([sn_xnap, rel_req = std::move(rel_req)](
                                                    coro_context<async_task<void>>& ctx) mutable {
          CORO_BEGIN(ctx);
          CORO_AWAIT(sn_xnap->handle_snode_release_request(rel_req));
          CORO_RETURN();
        }));
      }
      uectxt.nrdc_sn_xnc_index.reset();
    }
    if (uectxt.nrdc_scg_du_ue_index.has_value() and *uectxt.nrdc_scg_du_ue_index != cu_cp_ue_index_t::invalid) {
      cu_cp_ue_context_release_command scg_cmd{};
      scg_cmd.ue_index             = *uectxt.nrdc_scg_du_ue_index;
      scg_cmd.cause                = ngap_cause_radio_network_t::release_due_to_ngran_generated_reason;
      scg_cmd.requires_rrc_message = false;
      uectxt.nrdc_scg_du_ue_index.reset();
      common_task_sched.schedule(launch_async([this, scg_cmd](coro_context<async_task<void>>& ctx) {
        CORO_BEGIN(ctx);
        if (ue_mng.find_du_ue(scg_cmd.ue_index) != nullptr) {
          CORO_AWAIT(handle_ue_context_release_command(scg_cmd));
        }
        CORO_RETURN();
      }));
    }
    uectxt.nrdc_scg_active = false;
  }
  if (iab_topo_mng != nullptr) {
    if (auto bap = iab_topo_mng->find_bap_by_ue_index(ue_index); bap.has_value()) {
      if (const auto* node = iab_topo_mng->find_node(*bap); node != nullptr) {
        if (not node->scg_tnl_ipv4_addrs.empty()) {
          remove_iab_ipsec_tunnels(node->scg_tnl_ipv4_addrs);
        }
        if (not node->du_index.has_value() and not node->tnl_ipv4_addrs.empty()) {
          remove_iab_ipsec_tunnels(node->tnl_ipv4_addrs);
        }
      }
    }
  }

  rrc_ue_handler*                          rrc_ue_removal_handler  = nullptr;
  du_processor_ue_context_removal_handler* du_proc_removal_handler = nullptr;
  pdcp_ue_context_removal_handler*         pdcp_removal_handler    = nullptr;
  f1ap_ue_context_removal_handler*         f1ap_removal_handler    = nullptr;
  if (du_index != cu_cp_du_index_t::invalid) {
    du_processor* du_proc = du_db.find_du_processor(du_index);
    if (du_proc != nullptr) {
      rrc_ue_removal_handler  = &du_proc->get_rrc_du_handler();
      du_proc_removal_handler = &du_proc->get_du_processor_ue_removal_handler();
      pdcp_removal_handler    = &du_proc->get_pdcp_ue_removal_handler();
      f1ap_removal_handler    = &du_proc->get_f1ap_handler();
    } else if (iab_topo_mng != nullptr) {
      if (iab_topo_mng->on_ue_removed(ue_index)) {
        schedule_iab_route_update();
      }
    }
  } else if (iab_topo_mng != nullptr) {
    if (iab_topo_mng->on_ue_removed(ue_index)) {
      schedule_iab_route_update();
    }
  }

  ngap_interface*                  ngap                 = ngap_db.find_ngap(ue->get_ue_context().amf_index);
  ngap_ue_context_removal_handler* ngap_removal_handler = nullptr;
  if (ngap != nullptr) {
    ngap_removal_handler = &ngap->get_ngap_ue_context_removal_handler();
  }

  nrppa_ue_context_removal_handler* nrppa_removal_handler = nullptr;
  nrppa_removal_handler                                   = &nrppa_entity->get_nrppa_ue_context_removal_handler();

  xnap_interface*                  xnap                 = xnap_db.find_xnap(xnc_index);
  xnap_ue_context_removal_handler* xnap_removal_handler = nullptr;
  if (xnap != nullptr) {
    xnap_removal_handler = &xnap->get_xnap_ue_context_removal_handler();
  }

  return launch_async<ue_removal_routine>(ue_index,
                                          rrc_ue_removal_handler,
                                          du_proc_removal_handler,
                                          pdcp_removal_handler,
                                          e1ap_removal_handler,
                                          f1ap_removal_handler,
                                          ngap_removal_handler,
                                          nrppa_removal_handler,
                                          xnap_removal_handler,
                                          ue_mng,
                                          logger);
}

void cu_cp_impl::handle_pending_ue_task_cancellation(cu_cp_ue_index_t ue_index)
{
  ocudu_assert(ue_mng.find_du_ue(ue_index) != nullptr, "ue={}: Could not find DU UE", ue_index);
  const cu_cp_cu_up_index_t cu_up_index = ue_mng.find_du_ue(ue_index)->get_cu_up_index();

  // Clear all enqueued tasks for this UE.
  ue_mng.get_task_sched().clear_pending_tasks(ue_index);

  // Cancel running transactions for the RRC UE.
  rrc_ue_interface* rrc_ue = ue_mng.find_du_ue(ue_index)->get_rrc_ue();
  if (rrc_ue != nullptr) {
    rrc_ue->get_controller().stop();
  }

  // Cancel running E1AP transactions for the UE. A cancelled procedure can remove the UE in-line, so this goes last.
  if (cu_up_index != cu_cp_cu_up_index_t::invalid) {
    cu_up_processor* cu_up = cu_up_db.find_cu_up_processor(cu_up_index);
    if (cu_up != nullptr) {
      cu_up->stop(ue_index);
    }
  }
}

void cu_cp_impl::handle_amf_reconnection(cu_cp_amf_index_t amf_index)
{
  if (ngap_db.find_ngap(amf_index) == nullptr) {
    logger.warning("AMF index={} not found", amf_index);
    return;
  }

  std::vector<plmn_identity> served_plmns = ngap_db.find_ngap(amf_index)->get_ngap_context().get_supported_plmns();

  // Resolve any active DDIL holdover episodes restored by this AMF or backup AMF failover.
  std::vector<cu_cp_amf_index_t> resolved_holdovers =
      controller.amf_connection_handler().resolve_amf_holdover_on_recovery(
          amf_index, served_plmns, cfg.ddil.failover_to_backup_amf);
  for (cu_cp_amf_index_t resolved_amf : resolved_holdovers) {
    if (auto it = amf_holdover_timers.find(resolved_amf); it != amf_holdover_timers.end()) {
      it->second.stop();
      amf_holdover_timers.erase(it);
    }
    logger.info("DDIL AMF holdover resolved for amf_index={} upon recovery of amf_index={}", resolved_amf, amf_index);
  }

  // The AMF serves its PLMNs again, so accept new UEs for them. This runs after every successful reconnection,
  // including an AMF that connects for the first time through the background retry (e.g. an AMF of the pool that was
  // down on startup) while its PLMN is blocked because another AMF serving it was lost.
  ue_mng.remove_blocked_plmns(served_plmns);

  // The common task scheduler takes a void task, so wrap the bool-returning activation routine.
  // Administratively locked cells are filtered by the resolver: an AMF reconnection must not unlock them.
  // Cells with barred intent are re-barred after the reactivation: the DU restores its configured
  // cellBarred on cell restart, which would otherwise discard the runtime CU-commanded bar.
  std::vector<cell_lifecycle_target> activation_targets =
      resolve_activation_targets(du_db, cell_ctrl.cells(), served_plmns);
  std::vector<cell_lifecycle_target> bar_targets;
  for (const cell_lifecycle_target& target : activation_targets) {
    if (const logical_cell* cell = cell_ctrl.cells().find_cell(target.cgi.nci); cell != nullptr && cell->barred) {
      bar_targets.push_back(cell_lifecycle_target{target.du_index, target.cgi, target.pci, {}});
    }
  }

  bool scheduled = common_task_sched.schedule(launch_async(
      [this, targets = std::move(activation_targets), bars = std::move(bar_targets), cells_activated = false](
          coro_context<async_task<void>>& ctx) mutable {
        CORO_BEGIN(ctx);
        CORO_AWAIT_VALUE(cells_activated,
                         launch_async<cell_activation_routine>(
                             cell_activation_routine_configuration{.ran_node_name = cfg.node.ran_node_name,
                                                                   .targets       = std::move(targets)},
                             cell_activation_routine_dependencies{
                                 .du_db = du_db, .logical_cells = cell_ctrl.cells(), .logger = logger}));

        if (cells_activated && !bars.empty()) {
          CORO_AWAIT(launch_async<cell_barring_routine>(
              cell_barring_routine_configuration{
                  .ran_node_name = cfg.node.ran_node_name, .targets = std::move(bars), .barred = true},
              cell_barring_routine_dependencies{.du_db = du_db, .logger = logger}));
        }
        CORO_RETURN();
      }));
  if (!scheduled) {
    logger.warning("Failed to schedule cell reactivation after AMF reconnection. Cause: task queue is full");
  }
}

void cu_cp_impl::initialize_handover_ue_release_timer(
    cu_cp_ue_index_t                        ue_index,
    std::chrono::milliseconds               handover_ue_release_timeout,
    const cu_cp_ue_context_release_request& ue_context_release_request)
{
  if (ue_mng.find_du_ue(ue_index) == nullptr) {
    logger.warning("ue={}: Could not find UE", ue_index);
    return;
  }

  cu_cp_ue* ue = ue_mng.find_ue(ue_index);

  if (ue->get_handover_ue_release_timer().is_running()) {
    logger.warning("ue={}: handover UE release timer already running", ue_index);
    return;
  }

  // Start timer.
  logger.debug("ue={}: Setting handover UE release timer to {}ms", ue_index, handover_ue_release_timeout.count());
  ue->get_handover_ue_release_timer().set(handover_ue_release_timeout, [this, ue, ue_context_release_request]() {
    logger.debug("ue={}: Handover UE release timer expired", ue_context_release_request.ue_index);
    ue->get_task_sched().schedule_async_task(handle_ue_context_release(ue_context_release_request));
  });
  ue->get_handover_ue_release_timer().run();
}

void cu_cp_impl::initialize_rna_update_timer(cu_cp_ue_index_t ue_index)
{
  if (ue_mng.find_du_ue(ue_index) == nullptr) {
    logger.warning("ue={}: Could not find UE", ue_index);
    return;
  }

  cu_cp_ue* ue = ue_mng.find_ue(ue_index);

  if (ue->get_rna_update_timer().is_running()) {
    logger.warning("ue={}: RNA update timer already running", ue_index);
    return;
  }

  // Start RNA update timer (T380). When this timer expires, the UE will be released if it hasn't initiated RRC Resume
  // procedure to send data or send mandatory RNA update.
  // NOTE: A guard time is added to leave time for the resume message to be received.
  std::chrono::seconds rna_guard_time{1};
  logger.debug("ue={}: Setting release timer to {}min (+ {}s guard time)",
               ue_index,
               cfg.ue.t380.count(),
               rna_guard_time.count());
  unique_timer& rna_update_timer = ue->get_rna_update_timer();
  rna_update_timer.set(cfg.ue.t380 + rna_guard_time,
                       [this, ue_idx = ue_index]() { request_release_of_inactive_ue(ue_idx); });
  rna_update_timer.run();
}

void cu_cp_impl::initialize_cho_execution_timer(cu_cp_ue_index_t ue_index, std::chrono::milliseconds timeout)
{
  if (timeout.count() == 0) {
    return;
  }

  cu_cp_ue* ue = ue_mng.find_ue(ue_index);
  if (ue == nullptr || !ue->get_cho_context().has_value()) {
    return;
  }

  if (ue->get_cho_context()->cho_execution_timer.is_running()) {
    logger.warning("ue={}: CHO execution timer already running", ue_index);
    return;
  }

  ue->get_cho_context()->cho_execution_timer = ue->get_task_sched().create_timer();
  ue->get_cho_context()->cho_execution_timer.set(timeout, [this, ue_index]() {
    cu_cp_ue* ue2 = ue_mng.find_du_ue(ue_index);
    if (ue2 == nullptr || !ue2->get_cho_context().has_value()) {
      return;
    }
    ue2->get_task_sched().schedule_async_task(
        launch_async<conditional_handover_cancellation_routine>(ue_index, ue_mng, &xnap_db, logger));
  });
  ue->get_cho_context()->cho_execution_timer.run();
  logger.debug("ue={}: CHO execution timer started ({}ms)", ue_index, timeout.count());
}

// private

bool cu_cp_impl::handle_ue_resume_admission_request(cu_cp_ue_index_t ue_index, resume_cause_t resume_cause)
{
  cu_cp_ue* ue = ue_mng.find_ue(ue_index);
  if (ue == nullptr or ue->get_ue_context().amf_index == cu_cp_amf_index_t::invalid) {
    return true;
  }
  ngap_interface*        ngap          = ngap_db.find_ngap(ue->get_ue_context().amf_index);
  std::vector<s_nssai_t> allowed_nssai = ngap != nullptr ? ngap->get_allowed_nssai(ue_index) : std::vector<s_nssai_t>{};
  return controller.request_ue_resume(ue->get_ue_context().amf_index, resume_cause, allowed_nssai);
}

void cu_cp_impl::handle_rrc_ue_creation(cu_cp_ue_index_t ue_index, rrc_ue_interface& rrc_ue)
{
  // Store the RRC UE in the UE manager.
  auto* ue = ue_mng.find_ue(ue_index);
  ue->set_rrc_ue(rrc_ue);

  // Connect RRC UE to NGAP to RRC UE adapter.
  ue_mng.get_ngap_rrc_ue_adapter(ue_index).connect_rrc_ue(rrc_ue.get_rrc_ngap_message_handler());

  // Connect CU-CP to RRC UE adapter.
  ue_mng.get_rrc_ue_cu_cp_adapter(ue_index).connect_cu_cp(get_cu_cp_rrc_ue_interface(),
                                                          get_cu_cp_ue_removal_handler(),
                                                          controller,
                                                          ue->get_up_resource_manager(),
                                                          get_cu_cp_measurement_handler(),
                                                          get_cu_cp_location_manager_handler());
}

byte_buffer cu_cp_impl::handle_target_cell_sib1_required(cu_cp_du_index_t du_index, nr_cell_global_id_t cgi)
{
  return du_db.get_du_processor(du_index).get_mobility_handler().get_packed_sib1(cgi);
}

async_task<void> cu_cp_impl::handle_transaction_info_loss(const ue_transaction_info_loss_event& ev)
{
  return launch_async<ue_transaction_info_release_routine>(ev, ue_mng, ngap_db, cu_up_db, *this, logger);
}

void cu_cp_impl::handle_served_cells_updated()
{
  xnap_db.update_served_cells();
}

ngap_cu_cp_ue_notifier* cu_cp_impl::handle_new_ngap_ue(cu_cp_ue_index_t ue_index)
{
  auto* ue = ue_mng.find_ue(ue_index);
  if (ue == nullptr) {
    return nullptr;
  }
  return &ue->get_ngap_cu_cp_ue_notifier();
}

cu_cp_ue_index_t cu_cp_impl::handle_ue_association_transfer(ran_ue_id_t ran_ue_id, cu_cp_amf_index_t amf_index)
{
  // The RAN UE NGAP ID is unique within the CU-CP, so at most one other NGAP holds the UE association.
  cu_cp_ue_index_t ue_index = cu_cp_ue_index_t::invalid;
  for (const auto& [other_amf_index, ngap] : ngap_db.get_ngaps()) {
    if (other_amf_index == amf_index) {
      continue;
    }
    ue_index = ngap->remove_ue_association(ran_ue_id);
    if (ue_index != cu_cp_ue_index_t::invalid) {
      logger.info("ue={}: amf_index={} takes over the UE from amf_index={}", ue_index, amf_index, other_amf_index);
      break;
    }
  }
  if (ue_index == cu_cp_ue_index_t::invalid) {
    return cu_cp_ue_index_t::invalid;
  }

  if (not bind_ue_to_amf(ue_index, amf_index)) {
    return cu_cp_ue_index_t::invalid;
  }
  return ue_index;
}

bool cu_cp_impl::handle_reroute_nas_request(const ngap_reroute_nas_request& request, cu_cp_amf_index_t amf_index)
{
  cu_cp_ue* ue = ue_mng.find_ue(request.ue_index);
  if (ue == nullptr) {
    logger.warning("ue={}: Could not find UE to reroute", request.ue_index);
    return false;
  }

  std::optional<cu_cp_amf_index_t> new_amf_index =
      controller.select_amf_for_amf_set(ue->get_ue_context().plmn, request.amf_set_id, amf_index);
  if (not new_amf_index.has_value()) {
    logger.warning("ue={}: Cannot reroute the UE. Cause: No other connected AMF of AMF Set {} supports plmn={}",
                   request.ue_index,
                   request.amf_set_id,
                   ue->get_ue_context().plmn);
    return false;
  }

  if (not bind_ue_to_amf(request.ue_index, new_amf_index.value())) {
    return false;
  }
  if (not ngap_db.find_ngap(new_amf_index.value())->handle_rerouted_initial_ue_message(request)) {
    // The UE stays with the AMF that requested the rerouting.
    bind_ue_to_amf(request.ue_index, amf_index);
    return false;
  }

  logger.info(
      "ue={}: Rerouted the UE from amf_index={} to amf_index={}", request.ue_index, amf_index, new_amf_index.value());
  return true;
}

bool cu_cp_impl::schedule_ue_task(cu_cp_ue_index_t ue_index, async_task<void> task)
{
  if (ue_mng.find_ue_task_scheduler(ue_index) == nullptr) {
    logger.debug("UE task scheduler not found for UE index={}", ue_index);
    return false;
  }

  return ue_mng.find_ue_task_scheduler(ue_index)->schedule_async_task(std::move(task));
}

void cu_cp_impl::request_ue_release(cu_cp_ue&                                  ue,
                                    const ngap_cause_t&                        cause,
                                    std::optional<cu_cp_release_redirect_info> redirect_info)
{
  cu_cp_ue_context_release_request req;
  req.ue_index      = ue.get_ue_index();
  req.cause         = cause;
  req.redirect_info = std::move(redirect_info);

  // Add PDU Session IDs.
  auto& up_resource_manager            = ue.get_up_resource_manager();
  req.pdu_session_res_list_cxt_rel_req = up_resource_manager.get_pdu_sessions();

  if (req.redirect_info.has_value()) {
    logger.info("ue={}: Requesting UE context release with cause={} and redirection to {}",
                req.ue_index,
                req.cause,
                *req.redirect_info);
  } else {
    logger.debug("ue={}: Requesting UE context release with cause={}", req.ue_index, req.cause);
  }

  // Schedule on UE task scheduler.
  ue.get_task_sched().schedule_async_task(launch_async([this, req](coro_context<async_task<void>>& ctx) mutable {
    CORO_BEGIN(ctx);
    // Notify NGAP to request a release from the AMF.
    CORO_AWAIT(handle_ue_context_release(req));
    CORO_RETURN();
  }));
}

std::optional<cu_cp_release_redirect_info> cu_cp_impl::get_eps_fallback_redirection(cu_cp_ue& ue)
{
  if (ue.get_rrc_ue() == nullptr) {
    return std::nullopt;
  }

  std::optional<cu_cp_redirection_voice_fallback> redirection_voice_fallback;
  if (auto* ngap = ngap_db.find_ngap(ue.get_ue_context().amf_index); ngap != nullptr) {
    redirection_voice_fallback = ngap->get_redirection_voice_fallback(ue.get_ue_index());
  }

  const nr_cell_identity                     serving_nci = ue.get_rrc_ue()->get_cell_context().cgi.nci;
  std::optional<cu_cp_release_redirect_info> redirect_info =
      select_eps_fallback_redirection(*cfg.eps_fallback, serving_nci, redirection_voice_fallback, *ue.get_rrc_ue());
  if (!redirect_info.has_value()) {
    if (redirection_voice_fallback == cu_cp_redirection_voice_fallback::not_possible) {
      logger.info("ue={}: Setting up the IMS voice QoS flow without EPS fallback. Cause: The AMF indicated that the "
                  "redirection for voice is not possible",
                  ue.get_ue_index());
    } else {
      logger.info("ue={}: Setting up the IMS voice QoS flow without EPS fallback. Cause: Cell nci={:#x} has no E-UTRA "
                  "neighbor cell in a band that the UE supports",
                  ue.get_ue_index(),
                  serving_nci);
    }
  }
  return redirect_info;
}

void cu_cp_impl::send_ran_paging(cu_cp_ue_index_t ue_index, full_i_rnti_t full_i_rnti)
{
  cu_cp_ue* ue = ue_mng.find_du_ue(ue_index);
  if (ue == nullptr) {
    logger.warning("ue={}: Can't initiate RAN paging. UE not found", ue_index);
    return;
  }

  // Check if RAN paging timer is already running and drop the new paging request if needed.
  if (ue->get_ran_paging_timer().is_running()) {
    logger.debug("ue={}: RAN paging timer already running, dropping new paging request", ue_index);
    return;
  }

  auto* ngap = ngap_db.find_ngap(ue->get_ue_context().amf_index);
  if (ngap == nullptr) {
    logger.warning(
        "ue={}: Can't initiate RAN paging. NGAP not found for amf_index={}", ue_index, ue->get_ue_context().amf_index);
    return;
  }

  // Get Core Network Assist Info for Inactive if present.
  std::optional<cu_cp_core_network_assist_info_for_inactive> cn_assist_info_for_inactive =
      ngap->get_cn_assist_info_for_inactive(ue_index);

  if (!cn_assist_info_for_inactive.has_value()) {
    logger.warning("ue={}: Can't initiate RAN paging. Core Network Assist Info for Inactive not available", ue_index);
    return;
  }

  // Fill paging message.
  cu_cp_paging_message cu_cp_paging_msg;

  cu_cp_paging_msg.ue_id_idx_value = cn_assist_info_for_inactive->ue_id_idx_value;
  cu_cp_paging_msg.paging_drx      = cn_assist_info_for_inactive->ue_specific_drx;
  cu_cp_paging_msg.ue_paging_id    = full_i_rnti;

  if (!cu_cp_paging_msg.paging_drx.has_value()) {
    // Use RAN configured paging DRX if not available from CN assist info.
    cu_cp_paging_msg.paging_drx = cfg.ue.ran_paging_cycle;
  }

  cu_cp_paging_msg.assist_data_for_paging.emplace();
  cu_cp_paging_msg.assist_data_for_paging->assist_data_for_recommended_cells.emplace();

  du_processor& du_proc = du_db.get_du_processor(ue->get_du_index());

  // Add recommended cells for paging.
  // Note: Currently only RAN area cells are supported.
  for (const auto& ran_area_cell : du_proc.get_rrc_du_handler().get_ran_area_cells()) {
    if (!ran_area_cell.plmn_id.has_value()) {
      continue;
    }

    for (const auto& cell_id : ran_area_cell.ran_area_cells) {
      nr_cell_global_id_t nr_cgi(ran_area_cell.plmn_id.value(), cell_id);

      cu_cp_paging_msg.assist_data_for_paging->assist_data_for_recommended_cells->recommended_cells_for_paging
          .recommended_cell_list.push_back(cu_cp_recommended_cell_item{.ngran_cgi = nr_cgi});
    }
  }

  // Send paging message.
  paging_handler.handle_paging_message(cu_cp_paging_msg);

  // Start RAN paging timer. When this timer expires, the UE will be released if it has not been resumed yet.
  unique_timer& ran_paging_timer = ue->get_ran_paging_timer();

  // Calculate RAN paging timeout based on the paging (e)DRX and the number of paging cycles. A guard time of 1 hyper
  // frame is added to ensure that the timer expires after the last paging occasion. If paging eDRX is not available,
  // the timer is set to 1 hyper frame.
  std::chrono::seconds ran_paging_timeout = std::chrono::duration_cast<std::chrono::seconds>(
      hyper_frames{1} + (cu_cp_paging_msg.paging_edrx_info.has_value()
                             ? cu_cp_paging_msg.paging_edrx_info->nr_paging_edrx_cycle * hyper_frames{1}
                             : hyper_frames{0}));
  ran_paging_timer.set(ran_paging_timeout, [this, ue_idx = ue_index]() { request_release_of_inactive_ue(ue_idx); });
  ran_paging_timer.run();
}

void cu_cp_impl::request_release_of_inactive_ue(cu_cp_ue_index_t ue_index)
{
  cu_cp_ue* ue = ue_mng.find_ue(ue_index);
  if (ue == nullptr) {
    logger.debug("ue={}: Could not find UE", ue_index);
    return;
  }

  request_ue_release(*ue, ngap_cause_radio_network_t::ue_in_rrc_inactive_state_not_reachable);
}

async_task<cu_cp_handover_resource_allocation_response>
cu_cp_impl::handle_inter_cu_handover_request(const cu_cp_inter_cu_handover_request& request)
{
  cu_cp_ue* ue = ue_mng.find_du_ue(request.ue_index);
  if (ue == nullptr) {
    logger.warning("ue={}: Could not find DU UE for inter-CU handover request", request.ue_index);
    return launch_no_op_task(cu_cp_handover_resource_allocation_response{
        cu_cp_handover_request_failure{.ue_index = request.ue_index, .cause = xnap_cause_misc_t::unspecified}});
  }

  // Select a CU-UP to serve the UE (optional for IAB-MT if no CU-UP is configured on target Donor-CU).
  ue->set_cu_up_index(cu_up_db.select_cu_up());
  e1ap_bearer_context_manager* e1ap_bearer_ctxt_mng = nullptr;
  if (ue->get_cu_up_index() != cu_cp_cu_up_index_t::invalid) {
    if (auto* cu_up_proc = cu_up_db.find_cu_up_processor(ue->get_cu_up_index()); cu_up_proc != nullptr) {
      e1ap_bearer_ctxt_mng = &cu_up_proc->get_e1ap_bearer_context_manager();
    }
  }
  if (e1ap_bearer_ctxt_mng == nullptr and not request.is_iab_node) {
    logger.warning("ue={}: Could not find a CU-UP to serve the UE", request.ue_index);
    return launch_no_op_task(cu_cp_handover_resource_allocation_response{
        cu_cp_handover_request_failure{.ue_index = request.ue_index, .cause = xnap_cause_misc_t::unspecified}});
  }

  auto* ngap = ngap_db.find_ngap(ue->get_ue_context().amf_index);
  if (ngap == nullptr) {
    logger.warning("ue={}: NGAP not found for amf_index={}", request.ue_index, ue->get_ue_context().amf_index);
    return launch_no_op_task(cu_cp_handover_resource_allocation_response{
        cu_cp_handover_request_failure{.ue_index = request.ue_index, .cause = xnap_cause_misc_t::unspecified}});
  }

  du_processor* target_du = du_db.find_du_processor(ue->get_du_index());
  if (target_du == nullptr) {
    logger.warning("ue={}: Target DU {} not found", request.ue_index, ue->get_du_index());
    return launch_no_op_task(cu_cp_handover_resource_allocation_response{
        cu_cp_handover_request_failure{.ue_index = request.ue_index, .cause = xnap_cause_misc_t::unspecified}});
  }

  async_task<cu_cp_handover_resource_allocation_response> target_routine =
      launch_async<inter_cu_handover_target_routine>(request,
                                                     e1ap_bearer_ctxt_mng,
                                                     *target_du,
                                                     get_cu_cp_ue_removal_handler(),
                                                     ue_mng,
                                                     cell_meas_mng,
                                                     ngap->get_ngap_location_reporting_handler(),
                                                     cfg.security.default_security_indication,
                                                     logger);
  if (request.is_conditional_handover) {
    return target_routine;
  }

  // Notify mobility manager metrics handler about the requested handover resource allocation.
  mobility_mng.get_metrics_handler().aggregate_requested_inter_gnb_handover_resource_allocation();

  return launch_async(
      [this, target_routine = std::move(target_routine), response = cu_cp_handover_resource_allocation_response{}](
          coro_context<async_task<cu_cp_handover_resource_allocation_response>>& ctx) mutable {
        CORO_BEGIN(ctx);
        CORO_AWAIT_VALUE(response, target_routine);
        if (std::holds_alternative<cu_cp_handover_request_ack>(response)) {
          // Notify mobility manager metrics handler about the successful handover resource allocation.
          mobility_mng.get_metrics_handler().aggregate_successful_inter_gnb_handover_resource_allocation();
        }
        CORO_RETURN(response);
      });
}

void cu_cp_impl::on_statistics_report_timer_expired()
{
  // Get number of F1AP UEs.
  unsigned nof_f1ap_ues = du_db.get_nof_f1ap_ues();

  // Get number of RRC UEs.
  unsigned nof_rrc_ues = du_db.get_nof_rrc_ues();

  // Get number of NGAP UEs.
  unsigned nof_ngap_ues = ngap_db.get_nof_ngap_ues();

  // Get number of E1AP UEs.
  unsigned nof_e1ap_ues = cu_up_db.get_nof_e1ap_ues();

  // Get number of CU-CP UEs.
  unsigned nof_cu_cp_ues = ue_mng.get_nof_ues();

  // Log statistics.
  logger.debug("num_f1ap_ues={} num_rrc_ues={} num_ngap_ues={} num_e1ap_ues={} num_cu_cp_ues={}",
               nof_f1ap_ues,
               nof_rrc_ues,
               nof_ngap_ues,
               nof_e1ap_ues,
               nof_cu_cp_ues);

  if (pending_iab_e1_sync && cu_up_db.get_nof_cu_ups() > 0) {
    schedule_iab_e1_up_tnl_update();
  }

  // Restart timer.
  statistics_report_timer.set(cfg.metrics.statistics_report_period, [this]() { on_statistics_report_timer_expired(); });
  statistics_report_timer.run();
}

std::vector<nr_cell_identity> cu_cp_impl::handle_du_cells_reported(cu_cp_du_index_t             du_index,
                                                                   span<const du_reported_cell> cells)
{
  return cell_ctrl.handle_du_cells_reported(du_index, cells);
}

void cu_cp_impl::handle_du_cells_removed(span<const nr_cell_identity> cells)
{
  for (nr_cell_identity nci : cells) {
    cell_ctrl.cells().derealize_cell(nci);
  }
}

void cu_cp_impl::handle_e_cid_measurement_report(const e_cid_measurement_report_t& report)
{
  nrppa_entity->get_nrppa_e_cid_report_handler().handle_e_cid_measurement_report(report);
}

void cu_cp_impl::handle_e_cid_measurement_failure_indication(const e_cid_measurement_failure_indication_t& ind)
{
  nrppa_entity->get_nrppa_e_cid_report_handler().handle_e_cid_measurement_failure_indication(ind);
}

void cu_cp_impl::handle_du_added(cu_cp_du_index_t du_index)
{
  auto& du_impl = static_cast<du_processor_impl&>(du_db.get_du_processor(du_index));
  du_impl.attach_iab_ipsec_provisioner(
      [this](const std::vector<uint32_t>& f1c_ips, const std::vector<uint32_t>& f1u_ips) {
        return provision_iab_ipsec_and_notify_cu_up(f1c_ips, f1u_ips);
      },
      [this](const std::vector<uint32_t>& f1c_ips) { remove_iab_ipsec_tunnels(f1c_ips); });
  if (iab_topo_mng != nullptr) {
    du_impl.attach_iab_topology_manager(
        iab_topo_mng.get(),
        [this]() { schedule_iab_route_update(); },
        [this]() -> f1ap_interface_management_handler* {
          if (iab_topo_mng == nullptr or stopped.load(std::memory_order_acquire)) {
            return nullptr;
          }
          const iab_node_record* donor = iab_topo_mng->find_node(iab_topo_mng->donor_bap_address());
          if (donor == nullptr or not donor->du_index.has_value()) {
            return nullptr;
          }
          du_processor* donor_du = du_db.find_du_processor(*donor->du_index);
          return donor_du != nullptr ? &donor_du->get_f1ap_handler() : nullptr;
        });
  }

  du_impl.attach_tnl_migration_handler(
      [this, placeholder_du_idx = du_index](const du_setup_request& req) -> std::optional<du_setup_result::accepted> {
        const cu_cp_du_index_t preserved_idx = du_db.find_du_by_id(req.gnb_du_id);
        if (preserved_idx == cu_cp_du_index_t::invalid || preserved_idx == placeholder_du_idx ||
            not controller.du_connection_handler().is_du_awaiting_tnl_migration(preserved_idx)) {
          return std::nullopt;
        }
        du_processor*                   preserved_du = du_db.find_du_processor(preserved_idx);
        const du_configuration_context* du_ctxt      = (preserved_du != nullptr) ? preserved_du->get_context() : nullptr;
        if (du_ctxt == nullptr) {
          return std::nullopt;
        }

        du_setup_result::accepted accepted{};
        accepted.gnb_cu_name        = cfg.node.ran_node_name;
        accepted.gnb_cu_rrc_version = cfg.rrc.rrc_version;
        accepted.cells_to_be_activ_list.reserve(du_ctxt->served_cells.size());
        for (const du_cell_configuration& cell : du_ctxt->served_cells) {
          auto& item  = accepted.cells_to_be_activ_list.emplace_back();
          item.nr_cgi = cell.cgi;
          item.nr_pci = cell.pci;
        }

        if (iab_topo_mng != nullptr) {
          std::optional<uint16_t> bap_opt = iab_topo_mng->find_bap_by_du_index(preserved_idx);
          if (bap_opt.has_value()) {
            accepted.bap_address = *bap_opt;
            if (const auto* node = iab_topo_mng->find_node(*bap_opt);
                node != nullptr and not req.tnl_addr_info_to_add.empty()) {
              std::vector<uint32_t> f1c_ips;
              std::vector<uint32_t> f1u_ips;
              for (const auto& info : req.tnl_addr_info_to_add) {
                if (auto ip = iab_topology_manager::tla_to_u32(info.ipsec_tnl_address); ip.has_value()) {
                  if (std::find(f1c_ips.begin(), f1c_ips.end(), *ip) == f1c_ips.end()) {
                    f1c_ips.push_back(*ip);
                  }
                }
                for (const auto& gtp : info.gtp_tnl_addresses) {
                  if (auto ip = iab_topology_manager::tla_to_u32(gtp); ip.has_value()) {
                    if (std::find(f1u_ips.begin(), f1u_ips.end(), *ip) == f1u_ips.end()) {
                      f1u_ips.push_back(*ip);
                    }
                  }
                }
              }
              if (not f1c_ips.empty()) {
                const auto& cur_f1u = not f1u_ips.empty() ? f1u_ips : node->f1u_tnl_ipv4_addrs;
                iab_topo_mng->update_node_tnl_ips(*bap_opt, f1c_ips, cur_f1u);
              }
            }
          } else if (req.bap_address.has_value()) {
            accepted.bap_address = static_cast<uint16_t>(*req.bap_address & 0x3ffU);
          }
        }

        if (not controller.du_connection_handler().rebind_du_connection_for_migration(placeholder_du_idx,
                                                                                     preserved_idx)) {
          return std::nullopt;
        }
        logger.info("du={}: Controlled F1-C TNL migration rebound gnb_du_id={} from placeholder du={}",
                    preserved_idx,
                    fmt::underlying(req.gnb_du_id),
                    placeholder_du_idx);
        return accepted;
      });

  // Give NRPPa a route to the DU's F1AP, so that the positioning procedures can reach it.
  auto it = nrppa_f1ap_ev_notifiers.emplace(du_index, nrppa_f1ap_adapter{}).first;
  it->second.connect_f1ap(du_db.get_du_processor(du_index).get_f1ap_handler());
  nrppa_entity->get_nrppa_du_context_handler().handle_du_addition(du_index, it->second);
}

void cu_cp_impl::handle_du_placeholder_removed(cu_cp_du_index_t placeholder_du_index)
{
  iab_stage1_handlers.erase(placeholder_du_index);
  nrppa_entity->get_nrppa_du_context_handler().handle_du_removal(placeholder_du_index);
  nrppa_f1ap_ev_notifiers.erase(placeholder_du_index);
}

void cu_cp_impl::register_iab_stage1_handler(cu_cp_du_index_t du_index, cu_cp_iab_stage1_handler* handler)
{
  if (handler == nullptr) {
    iab_stage1_handlers.erase(du_index);
  } else {
    iab_stage1_handlers[du_index] = handler;
  }
}

void cu_cp_impl::handle_du_removed(cu_cp_du_index_t du_index)
{
  if (iab_topo_mng != nullptr) {
    if (auto bap = iab_topo_mng->find_bap_by_du_index(du_index); bap.has_value()) {
      if (const auto* node = iab_topo_mng->find_node(*bap); node != nullptr) {
        remove_iab_ipsec_tunnels(node->tnl_ipv4_addrs);
      }
    }
    if (iab_topo_mng->on_du_removed(du_index)) {
      schedule_iab_route_update();
    }
  } else if (not active_iab_f1c_ipsec_ips.empty() and du_db.get_du_processor_indexes().size() <= 1U) {
    auto stale_ips = std::move(active_iab_f1c_ipsec_ips);
    remove_iab_ipsec_tunnels(stale_ips);
  }

  iab_stage1_handlers.erase(du_index);
  nrppa_entity->get_nrppa_du_context_handler().handle_du_removal(du_index);
  nrppa_f1ap_ev_notifiers.erase(du_index);

  cell_ctrl.handle_du_removed(du_index);
}

void cu_cp_impl::on_iab_reestablishment_complete(cu_cp_ue_index_t ue_index)
{
  if (iab_topo_mng == nullptr or stopped.load(std::memory_order_acquire)) {
    return;
  }
  cu_cp_ue* ue = ue_mng.find_du_ue(ue_index);
  if (ue == nullptr or not ue->get_ue_context().is_iab_node) {
    return;
  }
  schedule_iab_route_update();
}

void cu_cp_impl::on_intra_cu_iab_handover_complete(cu_cp_ue_index_t source_ue_index,
                                                   cu_cp_ue_index_t target_ue_index)
{
  if (iab_topo_mng == nullptr or stopped.load(std::memory_order_acquire)) {
    return;
  }
  cu_cp_ue* target_ue = ue_mng.find_du_ue(target_ue_index);
  if (target_ue == nullptr or not target_ue->get_ue_context().is_iab_node) {
    return;
  }
  const cu_cp_du_index_t new_parent_du_idx = target_ue->get_du_index();
  const uint16_t         new_parent_bap =
      iab_topo_mng->find_bap_by_du_index(new_parent_du_idx).value_or(iab_topo_mng->donor_bap_address());
  if (iab_topo_mng->migrate_iab_mt_parent(source_ue_index, target_ue_index, new_parent_du_idx, new_parent_bap, 1)) {
    schedule_iab_route_update();
  }
}

void cu_cp_impl::schedule_iab_route_update()
{
  if (iab_topo_mng == nullptr or stopped.load(std::memory_order_acquire)) {
    return;
  }
  schedule_iab_e1_up_tnl_update();
  if (iab_route_update_in_flight) {
    iab_route_update_pending = true;
    return;
  }

  iab_route_update_in_flight = true;
  if (not cu_cp_executor.defer([this]() {
        if (iab_topo_mng == nullptr or stopped.load(std::memory_order_acquire)) {
          iab_route_update_in_flight = false;
          return;
        }
        const bool scheduled =
            iab_route_task_sched.schedule(launch_async([this](coro_context<async_task<void>>& ctx) {
              CORO_BEGIN(ctx);
              CORO_AWAIT(launch_async<iab_route_update_routine>(*iab_topo_mng, du_db, logger));
              iab_route_update_in_flight = false;
              if (iab_route_update_pending and not stopped.load(std::memory_order_acquire)) {
                iab_route_update_pending = false;
                schedule_iab_route_update();
              }
              CORO_RETURN();
            }));
        if (not scheduled) {
          iab_route_update_in_flight = false;
          logger.warning("Failed to schedule IAB route update routine; task queue is full");
        }
      })) {
    iab_route_update_in_flight = false;
    logger.warning("Failed to defer IAB route update routine");
  }
}

bool cu_cp_impl::provision_iab_ipsec_and_notify_cu_up(const std::vector<uint32_t>& f1c_ips,
                                                      const std::vector<uint32_t>& f1u_ips)
{
  if (not cfg.iab.ipsec_enabled) {
    return true;
  }
  if (stopped.load(std::memory_order_acquire)) {
    return false;
  }

  auto psk_res = security::parse_iab_psk_hex(cfg.iab.ipsec_psk_hex);
  if (not psk_res.has_value()) {
    logger.warning("Cannot provision IAB IPsec: {}", psk_res.error());
    return false;
  }
  const auto& psk_raw = psk_res.value();

  std::vector<uint32_t> provisioned_f1c_ips;
  if (not f1c_ips.empty()) {
    auto local_f1c_res = security::parse_ipv4_be(cfg.iab.ipsec_f1c_bind_addr);
    if (not local_f1c_res.has_value() or not security::is_valid_iab_ipsec_ipv4_be(*local_f1c_res)) {
      logger.warning("F1-C XFRM provisioning failed: invalid or loopback ipsec_f1c_bind_addr='{}'",
                     cfg.iab.ipsec_f1c_bind_addr);
      return false;
    }

    security::iab_ipsec_xfrm_config xfrm_cfg{};
    xfrm_cfg.enabled  = true;
    xfrm_cfg.backend  = (cfg.iab.ipsec_backend == "strongswan") ? security::iab_ipsec_backend::strongswan
                                                                : security::iab_ipsec_backend::xfrm;
    xfrm_cfg.psk_hex  = cfg.iab.ipsec_psk_hex;
    xfrm_cfg.spi_base = cfg.iab.ipsec_spi_base;
    xfrm_cfg.dry_run  = cfg.iab.ipsec_dry_run;
    security::iab_ipsec_xfrm_manager xfrm_mgr(xfrm_cfg);

    for (uint32_t f1c_u32 : f1c_ips) {
      security::iab_ipsec_tunnel_spec spec{};
      spec.local_ipv4_be  = *local_f1c_res;
      spec.remote_ipv4_be = htonl(f1c_u32);
      spec.iab_du_ipv4_be = htonl(f1c_u32);
      spec.is_f1u         = false;
      spec.local_is_donor = true;
      auto prov_res       = xfrm_mgr.provision_tunnel_pair(spec);
      if (not prov_res.has_value()) {
        logger.warning("IAB F1-C IPsec SA/SPD provisioning failed for {}: {}",
                       security::format_ipv4_be(spec.remote_ipv4_be),
                       prov_res.error());
        remove_iab_ipsec_tunnels(provisioned_f1c_ips);
        return false;
      }
      provisioned_f1c_ips.push_back(f1c_u32);
      if (std::find(active_iab_f1c_ipsec_ips.begin(), active_iab_f1c_ipsec_ips.end(), f1c_u32) ==
          active_iab_f1c_ipsec_ips.end()) {
        active_iab_f1c_ipsec_ips.push_back(f1c_u32);
      }
    }
  }

  const std::vector<uint32_t>& eff_f1u = not f1u_ips.empty() ? f1u_ips : f1c_ips;
  if (eff_f1u.empty()) {
    return true;
  }

  if (not security::is_valid_iab_ipsec_ipv4(cfg.iab.ipsec_cu_up_addr)) {
    logger.warning("Cannot dispatch E1AP Proc 28 IABPSKNotification: invalid or loopback ipsec_cu_up_addr='{}'",
                   cfg.iab.ipsec_cu_up_addr);
    remove_iab_ipsec_tunnels(provisioned_f1c_ips);
    return false;
  }

  auto psk_buf_res = byte_buffer::create(span<const uint8_t>(psk_raw.data(), psk_raw.size()));
  if (not psk_buf_res.has_value()) {
    logger.warning("Failed to allocate byte_buffer for IABPSKNotification PSK");
    remove_iab_ipsec_tunnels(provisioned_f1c_ips);
    return false;
  }

  e1ap_iab_psk_notification notif{};
  for (uint32_t du_u32 : eff_f1u) {
    e1ap_iab_donor_cu_up_psk_info_item item{};
    item.iab_donor_cu_up_psk        = psk_buf_res.value().copy();
    item.iab_donor_cu_up_ip_address = transport_layer_address::create_from_string(cfg.iab.ipsec_cu_up_addr);
    item.iab_du_ip_address          = iab_topology_manager::u32_to_tla(du_u32);
    notif.psk_info_list.push_back(std::move(item));
  }

  for (uint32_t cu_up_idx = 0U; cu_up_idx < cfg.admission.max_nof_cu_ups; ++cu_up_idx) {
    if (cu_up_processor* cu_up_proc = cu_up_db.find_cu_up_processor(uint_to_cu_cp_cu_up_index(cu_up_idx));
        cu_up_proc != nullptr) {
      cu_up_proc->get_e1ap_handler().handle_iab_psk_notification(notif);
      logger.info("cu_up={}: Dispatched E1AP Proc 28 IABPSKNotification ({} entries)",
                  cu_up_idx,
                  notif.psk_info_list.size());
    }
  }
  return true;
}

void cu_cp_impl::remove_iab_ipsec_tunnels(const std::vector<uint32_t>& f1c_ips)
{
  if (not cfg.iab.ipsec_enabled or f1c_ips.empty()) {
    return;
  }
  auto psk_res       = security::parse_iab_psk_hex(cfg.iab.ipsec_psk_hex);
  auto local_f1c_res = security::parse_ipv4_be(cfg.iab.ipsec_f1c_bind_addr);
  if (not psk_res.has_value() or not local_f1c_res.has_value() or
      not security::is_valid_iab_ipsec_ipv4_be(*local_f1c_res)) {
    return;
  }

  security::iab_ipsec_xfrm_config xfrm_cfg{};
  xfrm_cfg.enabled  = true;
  xfrm_cfg.backend  = (cfg.iab.ipsec_backend == "strongswan") ? security::iab_ipsec_backend::strongswan
                                                              : security::iab_ipsec_backend::xfrm;
  xfrm_cfg.psk_hex  = cfg.iab.ipsec_psk_hex;
  xfrm_cfg.spi_base = cfg.iab.ipsec_spi_base;
  xfrm_cfg.dry_run  = cfg.iab.ipsec_dry_run;
  security::iab_ipsec_xfrm_manager xfrm_mgr(xfrm_cfg);

  for (uint32_t f1c_u32 : f1c_ips) {
    security::iab_ipsec_tunnel_spec spec{};
    spec.local_ipv4_be  = *local_f1c_res;
    spec.remote_ipv4_be = htonl(f1c_u32);
    spec.iab_du_ipv4_be = htonl(f1c_u32);
    spec.is_f1u         = false;
    spec.local_is_donor = true;
    auto rm_res         = xfrm_mgr.remove_tunnel_pair(spec);
    if (not rm_res.has_value()) {
      logger.warning("IAB F1-C IPsec teardown warning for {}: {}",
                     security::format_ipv4_be(spec.remote_ipv4_be),
                     rm_res.error());
    }
    active_iab_f1c_ipsec_ips.erase(
        std::remove(active_iab_f1c_ipsec_ips.begin(), active_iab_f1c_ipsec_ips.end(), f1c_u32),
        active_iab_f1c_ipsec_ips.end());
  }
}

void cu_cp_impl::schedule_iab_e1_up_tnl_update()
{
  if (iab_topo_mng == nullptr or stopped.load(std::memory_order_acquire)) {
    return;
  }

  if (not cu_cp_executor.defer([this]() {
        if (iab_topo_mng == nullptr or stopped.load(std::memory_order_acquire)) {
          return;
        }
        if (cu_up_db.get_nof_cu_ups() == 0) {
          pending_iab_e1_sync = true;
          return;
        }
        pending_iab_e1_sync = false;

        const iab_topology_snapshot           snap = iab_topo_mng->snapshot();
        e1ap_iab_up_tnl_address_update_request req;
        std::unordered_set<uint16_t>           active_child_baps;

        for (const auto& node : snap.nodes) {
          if (node.role == iab_node_role::donor_du or not node.du_index.has_value()) {
            continue;
          }
          std::vector<uint32_t> cur_ips =
              not node.f1u_tnl_ipv4_addrs.empty() ? node.f1u_tnl_ipv4_addrs : node.tnl_ipv4_addrs;
          for (uint32_t scg_ip : node.scg_tnl_ipv4_addrs) {
            if (std::find(cur_ips.begin(), cur_ips.end(), scg_ip) == cur_ips.end()) {
              cur_ips.push_back(scg_ip);
            }
          }
          if (cur_ips.empty()) {
            continue;
          }
          active_child_baps.insert(node.bap_address);

          auto synced_it = iab_e1_synced_tnl_ips.find(node.bap_address);
          if (synced_it == iab_e1_synced_tnl_ips.end()) {
            for (uint32_t ip_u32 : cur_ips) {
              const transport_layer_address tla = iab_topology_manager::u32_to_tla(ip_u32);
              req.dl_up_tnl_address_to_update_list.push_back(e1ap_up_tnl_address_update_item{tla, tla});
            }
            iab_e1_synced_tnl_ips.emplace(node.bap_address, cur_ips);
          } else if (synced_it->second != cur_ips) {
            const std::vector<uint32_t>& prev_ips = synced_it->second;
            for (size_t i = 0; i < cur_ips.size(); ++i) {
              const uint32_t                old_u32 = (i < prev_ips.size()) ? prev_ips[i] : cur_ips[i];
              const transport_layer_address old_tla = iab_topology_manager::u32_to_tla(old_u32);
              const transport_layer_address new_tla = iab_topology_manager::u32_to_tla(cur_ips[i]);
              req.dl_up_tnl_address_to_update_list.push_back(e1ap_up_tnl_address_update_item{old_tla, new_tla});
            }
            synced_it->second = cur_ips;
          }
        }

        for (auto it = iab_e1_synced_tnl_ips.begin(); it != iab_e1_synced_tnl_ips.end();) {
          if (active_child_baps.find(it->first) == active_child_baps.end()) {
            it = iab_e1_synced_tnl_ips.erase(it);
          } else {
            ++it;
          }
        }

        if (req.dl_up_tnl_address_to_update_list.empty()) {
          return;
        }

        if (not iab_e1_task_sched.schedule(launch_async(
                [this,
                 req        = std::move(req),
                 cu_up_idx  = 0U,
                 cu_up_proc = static_cast<cu_up_processor*>(nullptr),
                 resp       = e1ap_iab_up_tnl_address_update_response{}](coro_context<async_task<void>>& ctx) mutable {
                  CORO_BEGIN(ctx);
                  for (cu_up_idx = 0U; cu_up_idx < cfg.admission.max_nof_cu_ups; ++cu_up_idx) {
                    if (stopped.load(std::memory_order_acquire)) {
                      CORO_EARLY_RETURN();
                    }
                    cu_up_proc = cu_up_db.find_cu_up_processor(uint_to_cu_cp_cu_up_index(cu_up_idx));
                    if (cu_up_proc != nullptr) {
                      CORO_AWAIT_VALUE(resp, cu_up_proc->get_e1ap_handler().handle_iab_up_tnl_address_update(req));
                      if (resp.success) {
                        logger.info("cu_up={}: E1AP IAB-UPTNLAddressUpdate acknowledged ({} UL updates)",
                                    cu_up_idx,
                                    resp.ul_up_tnl_address_to_update_list.size());
                        if (not resp.ul_up_tnl_address_to_update_list.empty() and iab_topo_mng != nullptr) {
                          bool                        ul_info_changed = false;
                          const iab_topology_snapshot ul_snap         = iab_topo_mng->snapshot();
                          for (const auto& node : ul_snap.nodes) {
                            if (not node.du_index.has_value()) {
                              continue;
                            }
                            auto existing = iab_topo_mng->get_du_ul_up_tnl_info(*node.du_index);
                            if (existing.empty()) {
                              continue;
                            }
                            bool node_changed = false;
                            for (auto& item : existing) {
                              for (const auto& ul_upd : resp.ul_up_tnl_address_to_update_list) {
                                if (item.ul_up_tnl_info.tp_address == ul_upd.old_ip_address and
                                    item.ul_up_tnl_info.tp_address != ul_upd.new_ip_address) {
                                  item.ul_up_tnl_info.tp_address = ul_upd.new_ip_address;
                                  node_changed                   = true;
                                }
                              }
                            }
                            if (node_changed) {
                              iab_topo_mng->record_du_ul_up_tnl_info(*node.du_index, existing);
                              ul_info_changed = true;
                            }
                          }
                          if (not ul_info_changed) {
                            if (const auto* donor = iab_topo_mng->find_node(iab_topo_mng->donor_bap_address());
                                donor != nullptr and donor->du_index.has_value() and
                                iab_topo_mng->get_du_ul_up_tnl_info(*donor->du_index).empty()) {
                              std::vector<f1ap_ul_up_tnl_info_to_update_item> donor_items;
                              for (const auto& ul_upd : resp.ul_up_tnl_address_to_update_list) {
                                f1ap_ul_up_tnl_info_to_update_item item{};
                                item.ul_up_tnl_info = {ul_upd.new_ip_address, int_to_gtpu_teid(0)};
                                donor_items.push_back(std::move(item));
                              }
                              iab_topo_mng->record_du_ul_up_tnl_info(*donor->du_index, donor_items);
                            }
                          }
                          if (ul_info_changed) {
                            schedule_iab_route_update();
                          }
                        }
                      } else {
                        logger.warning("cu_up={}: E1AP IAB-UPTNLAddressUpdate rejected", cu_up_idx);
                      }
                    }
                  }
                  CORO_RETURN();
                }))) {
          logger.warning("Failed to schedule E1AP IAB-UPTNLAddressUpdate routine; task queue is full");
        }
      })) {
    logger.warning("Failed to defer E1AP IAB-UPTNLAddressUpdate check");
  }
}

bool cu_cp_impl::trigger_handover(pci_t         source_pci,
                                  rnti_t        rnti,
                                  pci_t         target_pci,
                                  plmn_identity target_plmn,
                                  tac_t         target_tac)
{
  // The mobility manager walks the UE manager and the cell measurement configuration, so the trigger runs on the
  // CU-CP executor like every other command, whether it comes from the console or from a remote command.
  return dispatch_bounded<bool>(cu_cp_executor,
                                logger,
                                "trigger_handover",
                                [this, source_pci, rnti, target_pci, target_plmn, target_tac]() {
                                  return mobility_mng.trigger_handover(
                                      source_pci, rnti, target_pci, target_plmn, target_tac);
                                })
      .value_or(false);
}

bool cu_cp_impl::trigger_conditional_handover(pci_t                                                source_pci,
                                              rnti_t                                               rnti,
                                              span<const pci_t>                                    target_pcis,
                                              std::chrono::milliseconds                            timeout,
                                              std::optional<std::chrono::system_clock::time_point> t1_thres_override)
{
  // Captured by value: see update_mobility_cell. The candidate list is copied for the same reason.
  return dispatch_bounded<bool>(cu_cp_executor,
                                logger,
                                "trigger_conditional_handover",
                                [this,
                                 source_pci,
                                 rnti,
                                 candidates = std::vector<pci_t>(target_pcis.begin(), target_pcis.end()),
                                 timeout,
                                 t1_thres_override]() {
                                  return mobility_mng.trigger_conditional_handover(
                                      source_pci, rnti, candidates, timeout, t1_thres_override);
                                })
      .value_or(false);
}

bool cu_cp_impl::update_mobility_cell(const serving_cell_meas_config& cell_cfg)
{
  // Captured by value: the dispatch wait is bounded, so a task that runs after a timed-out dispatch must not
  // reference the caller's frame.
  return dispatch_bounded<bool>(cu_cp_executor,
                                logger,
                                "update_mobility_cell",
                                [this, cell_cfg]() { return cell_meas_mng.update_cell_config(cell_cfg.nci, cell_cfg); })
      .value_or(false);
}

bool cu_cp_impl::remove_mobility_cell(nr_cell_identity nci)
{
  return dispatch_bounded<bool>(cu_cp_executor,
                                logger,
                                "remove_mobility_cell",
                                [this, nci]() { return cell_meas_mng.remove_cell_config(nci); })
      .value_or(false);
}

bool cu_cp_impl::update_neighbor(nr_cell_identity             serving_nci,
                                 nr_cell_identity             neighbor_nci,
                                 std::vector<report_cfg_id_t> report_cfg_ids)
{
  return dispatch_bounded<bool>(cu_cp_executor,
                                logger,
                                "update_neighbor",
                                [this, serving_nci, neighbor_nci, ids = std::move(report_cfg_ids)]() mutable {
                                  return cell_meas_mng.add_or_update_neighbor(
                                      serving_nci, neighbor_nci, std::move(ids));
                                })
      .value_or(false);
}

bool cu_cp_impl::remove_neighbor(nr_cell_identity serving_nci, nr_cell_identity neighbor_nci)
{
  return dispatch_bounded<bool>(
             cu_cp_executor,
             logger,
             "remove_neighbor",
             [this, serving_nci, neighbor_nci]() { return cell_meas_mng.remove_neighbor(serving_nci, neighbor_nci); })
      .value_or(false);
}

bool cu_cp_impl::update_report_config(report_cfg_id_t report_cfg_id, const rrc_report_cfg_nr& report_cfg)
{
  // Captured by value: see update_mobility_cell.
  return dispatch_bounded<bool>(cu_cp_executor,
                                logger,
                                "update_report_config",
                                [this, report_cfg_id, report_cfg]() {
                                  return cell_meas_mng.add_or_update_report_config(report_cfg_id, report_cfg);
                                })
      .value_or(false);
}

bool cu_cp_impl::remove_report_config(report_cfg_id_t report_cfg_id)
{
  return dispatch_bounded<bool>(cu_cp_executor,
                                logger,
                                "remove_report_config",
                                [this, report_cfg_id]() { return cell_meas_mng.remove_report_config(report_cfg_id); })
      .value_or(false);
}

bool cu_cp_impl::set_periodic_report(nr_cell_identity nci, std::optional<report_cfg_id_t> report_cfg_id)
{
  return dispatch_bounded<bool>(
             cu_cp_executor,
             logger,
             "set_periodic_report",
             [this, nci, report_cfg_id]() { return cell_meas_mng.set_periodic_report_config(nci, report_cfg_id); })
      .value_or(false);
}

std::vector<observed_neighbor_cell_info> cu_cp_impl::get_observed_neighbors(std::chrono::milliseconds max_age)
{
  return dispatch_bounded<std::vector<observed_neighbor_cell_info>>(
             cu_cp_executor,
             logger,
             "get_observed_neighbors",
             [this, max_age]() { return cell_meas_mng.get_observed_neighbors(max_age); })
      .value_or(std::vector<observed_neighbor_cell_info>{});
}

async_task<xnap_iab_resource_coordination_response>
cu_cp_impl::handle_xnap_iab_resource_coordination_request(const xnap_iab_resource_coordination_request& request)
{
  xnap_iab_resource_coordination_response resp{};
  resp.success                            = true;
  resp.f1_terminating_donor_ue_xnap_id     = request.f1_terminating_donor_ue_xnap_id;
  resp.non_f1_terminating_donor_ue_xnap_id = request.non_f1_terminating_donor_ue_xnap_id;

  const auto served = du_db.get_served_cells();
  for (const auto& cell : served) {
    xnap_iab_cell_info info{};
    info.nr_cgi = cell.nr_cgi;
    resp.parent_node_cells.push_back(std::move(info));
  }

  for (const auto& bcell : request.boundary_node_cells) {
    for (const auto& scell : served) {
      if (bcell.nr_cgi == scell.nr_cgi) {
        logger.warning("IABResourceCoordination: NR-CGI collision on {}", bcell.nr_cgi);
      }
    }
  }
  return launch_no_op_task(std::move(resp));
}

async_task<xnap_iab_transport_migration_management_response>
cu_cp_impl::handle_xnap_iab_transport_migration_management_request(
    const xnap_iab_transport_migration_management_request& request)
{
  if (not cfg.iab.mobile_iab_enabled) {
    xnap_iab_transport_migration_management_response rej{};
    rej.success                            = false;
    rej.f1_terminating_donor_ue_xnap_id     = request.f1_terminating_donor_ue_xnap_id;
    rej.non_f1_terminating_donor_ue_xnap_id = request.non_f1_terminating_donor_ue_xnap_id;
    rej.cause                              = xnap_cause_radio_network_t::unspecified;
    return launch_no_op_task(std::move(rej));
  }

  return launch_async(
      [this,
       request,
       f1_tnl_req = f1ap_iab_tnl_address_request{},
       tnl_resp   = f1ap_iab_tnl_address_response{},
       bap_req    = f1ap_bap_mapping_configuration_request{},
       bap_resp   = f1ap_bap_mapping_configuration_response{},
       rrc_req    = rrc_reconfiguration_procedure_request{},
       rrc_ok     = false,
       donor_bap  = static_cast<uint16_t>(cfg.iab.default_bap_address),
       miab_bap   = static_cast<uint16_t>(request.miab_mt_bap_address.value_or(0x002U)),
       du_idx     = cu_cp_du_index_t::invalid,
       target_du  = static_cast<du_processor*>(nullptr),
       rrc_ue     = static_cast<rrc_ue_interface*>(nullptr)](
          coro_context<async_task<xnap_iab_transport_migration_management_response>>& ctx) mutable {
        CORO_BEGIN(ctx);

        if (iab_topo_mng != nullptr) {
          donor_bap = iab_topo_mng->donor_bap_address();
        }
        if (cu_cp_ue* ue = ue_mng.find_du_ue(request.ue_index); ue != nullptr) {
          du_idx = ue->get_du_index();
        }
        if (du_idx == cu_cp_du_index_t::invalid and iab_topo_mng != nullptr) {
          if (const auto* donor = iab_topo_mng->find_node(donor_bap); donor != nullptr and donor->du_index.has_value()) {
            du_idx = *donor->du_index;
          }
        }
        if (du_idx == cu_cp_du_index_t::invalid) {
          const auto dus = du_db.get_du_processor_indexes();
          if (not dus.empty()) {
            du_idx = dus.front();
          }
        }

        if (du_db.find_du_processor(du_idx) == nullptr) {
          xnap_iab_transport_migration_management_response rej{};
          rej.success                            = false;
          rej.f1_terminating_donor_ue_xnap_id     = request.f1_terminating_donor_ue_xnap_id;
          rej.non_f1_terminating_donor_ue_xnap_id = request.non_f1_terminating_donor_ue_xnap_id;
          rej.cause                              = xnap_cause_radio_network_t::unspecified;
          CORO_EARLY_RETURN(rej);
        }

        // Step 1: Run F1AP Proc 34 (IABTNLAddressAllocation) on Donor-DU 2.
        {
          f1ap_iab_tnl_addresses_requested v4{};
          if (request.tnl_address_request.has_value()) {
            if (request.tnl_address_request->num_ipv4_all > 0) {
              v4.all_traffic = request.tnl_address_request->num_ipv4_all;
            }
            if (request.tnl_address_request->num_ipv4_f1_c > 0) {
              v4.f1_c = request.tnl_address_request->num_ipv4_f1_c;
            }
            if (request.tnl_address_request->num_ipv4_f1_u > 0) {
              v4.f1_u = request.tnl_address_request->num_ipv4_f1_u;
            }
            if (request.tnl_address_request->num_ipv4_non_f1 > 0) {
              v4.non_f1 = request.tnl_address_request->num_ipv4_non_f1;
            }
          } else {
            v4.all_traffic = 1;
          }
          f1_tnl_req.ipv4_addresses_requested = v4;
        }
        CORO_AWAIT_VALUE(tnl_resp,
                         du_db.get_du_processor(du_idx).get_f1ap_handler().handle_iab_tnl_address_allocation(f1_tnl_req));

        if (not tnl_resp.success or tnl_resp.allocated_tnl_addresses.empty()) {
          xnap_iab_transport_migration_management_response rej{};
          rej.success                            = false;
          rej.f1_terminating_donor_ue_xnap_id     = request.f1_terminating_donor_ue_xnap_id;
          rej.non_f1_terminating_donor_ue_xnap_id = request.non_f1_terminating_donor_ue_xnap_id;
          rej.cause                              = xnap_cause_radio_network_t::unspecified;
          CORO_EARLY_RETURN(rej);
        }

        // Step 2: Run F1AP Proc 32 (BAPMappingConfiguration) with non_f1_terminating_topology_ind=true on Donor-DU 2.
        target_du = du_db.find_du_processor(du_idx);
        if (target_du != nullptr) {
          bap_req = f1ap_bap_mapping_configuration_request{};
          bap_req.bh_routing_info_added_list.push_back(f1ap_bh_routing_info_added_item{
              .routing_id                     = f1ap_bap_routing_id{miab_bap, 0U},
              .next_hop_bap_address           = miab_bap,
              .non_f1_terminating_topology_ind = true,
          });
          bap_req.bap_layer_bh_rlc_map_to_add.push_back(f1ap_bap_layer_bh_rlc_ch_mapping_item{
              .mapping_info_idx     = 1U,
              .next_hop_bap_address = miab_bap,
              .egress_bh_rlc_ch_id  = 1U,
          });
          uint32_t map_idx = 1;
          for (const auto& tnl : tnl_resp.allocated_tnl_addresses) {
            f1ap_ip_to_layer2_traffic_mapping_item ip_map{};
            ip_map.mapping_info_idx                        = map_idx++;
            ip_map.dest_iab_tnl_address                    = tnl;
            ip_map.bh_info.bap_routing_id                  = f1ap_bap_routing_id{miab_bap, 0U};
            ip_map.bh_info.non_f1_terminating_topology_ind = true;
            ip_map.bh_info.egress_bh_rlc_ch_list.push_back({miab_bap, 1U});
            bap_req.ip_to_l2_traffic_map_to_add.push_back(std::move(ip_map));
          }
        }
        if (target_du != nullptr) {
          CORO_AWAIT_VALUE(bap_resp, target_du->get_f1ap_handler().handle_bap_mapping_configuration(bap_req));
        }

        // Step 3: Send post-HO RRCReconfiguration carrying 10.53.4.y IAB-IP-AddressConfigurationList-r16 to mIAB-MT.
        if (cu_cp_ue* ue = ue_mng.find_du_ue(request.ue_index); ue != nullptr and ue->get_rrc_ue() != nullptr) {
          rrc_ue = ue->get_rrc_ue();
          rrc_req = rrc_reconfiguration_procedure_request{};
          rrc_bap_config bap_cfg{};
          bap_cfg.bap_address               = miab_bap;
          bap_cfg.default_ul_bap_routing_id = rrc_bap_routing_id{donor_bap, 0U};
          bap_cfg.default_ul_bh_rlc_channel = 1;
          bap_cfg.flow_ctrl_feedback_type   = rrc_bap_config::flow_ctrl_feedback_type_t::per_bh_rlc_ch;
          rrc_req.bap_cfg_r16               = bap_cfg;

          rrc_iab_ip_addr_cfg_list ip_list{};
          uint8_t                  idx = 1;
          for (const auto& tnl : tnl_resp.allocated_tnl_addresses) {
            if (idx > 32U) {
              break;
            }
            rrc_iab_ip_addr_cfg item{};
            item.ip_address_idx       = idx++;
            item.donor_du_bap_address = donor_bap;
            if (tnl.usage == f1ap_iab_tnl_address_usage::f1_c) {
              item.usage = rrc_iab_ip_addr_cfg::ip_usage_t::f1_c;
            } else if (tnl.usage == f1ap_iab_tnl_address_usage::f1_u) {
              item.usage = rrc_iab_ip_addr_cfg::ip_usage_t::f1_u;
            } else if (tnl.usage == f1ap_iab_tnl_address_usage::non_f1) {
              item.usage = rrc_iab_ip_addr_cfg::ip_usage_t::non_f1;
            }
            if (tnl.type == f1ap_iab_tnl_address::addr_type::ipv4) {
              item.ipv4_address = tnl.ipv4_addr;
            }
            ip_list.to_add_mod_list.push_back(item);
          }
          rrc_req.iab_ip_addr_cfg_list_r16 = std::move(ip_list);
          rrc_req.meas_cfg                 = rrc_ue->generate_meas_config(std::nullopt);
          // Non-F1-terminating Target Donor-CU 2 does not terminate F1-C/F1-U or trigger local IPsec/E1AP Proc 28.
        } else {
          rrc_ue = nullptr;
        }
        if (rrc_ue != nullptr) {
          CORO_AWAIT_VALUE(rrc_ok, rrc_ue->handle_rrc_reconfiguration_request(rrc_req));
        }

        // Step 4: Build IABTransportMigrationManagementResponse.
        xnap_iab_transport_migration_management_response resp{};
        resp.success                            = true;
        resp.f1_terminating_donor_ue_xnap_id     = request.f1_terminating_donor_ue_xnap_id;
        resp.non_f1_terminating_donor_ue_xnap_id = request.non_f1_terminating_donor_ue_xnap_id;
        for (const auto& tnl : tnl_resp.allocated_tnl_addresses) {
          xnap_iab_tnl_addr_item item{};
          if (tnl.type == f1ap_iab_tnl_address::addr_type::ipv4) {
            item.addr = transport_layer_address::create_from_bytes(tnl.ipv4_addr);
          }
          item.usage = tnl.usage == f1ap_iab_tnl_address_usage::f1_c     ? 0
                       : tnl.usage == f1ap_iab_tnl_address_usage::f1_u   ? 1
                       : tnl.usage == f1ap_iab_tnl_address_usage::non_f1 ? 2
                                                                         : 3;
          item.associated_donor_du_bap_address = donor_bap;
          resp.allocated_tnl_addresses.push_back(std::move(item));
        }
        for (const auto& t : request.traffic_to_be_added) {
          xnap_iab_traffic_added_item added{};
          added.traffic_idx = t.traffic_idx;
          xnap_iab_non_f1_terminating_bh_info bh{};
          bh.bh_info_idx               = 1;
          bh.dl_ingress_bap_routing_id = xnap_iab_bap_routing_id{miab_bap, 0U};
          bh.dl_ingress_bh_rlc_ch_id   = 1;
          bh.dl_priorhop_bap_address   = donor_bap;
          bh.ul_egress_bap_routing_id  = xnap_iab_bap_routing_id{donor_bap, 0U};
          bh.ul_egress_bh_rlc_ch_id    = 1;
          bh.ul_nexthop_bap_address    = donor_bap;
          added.non_f1_term_bh_info_list.push_back(bh);
          resp.traffic_added.push_back(std::move(added));
        }
        CORO_RETURN(resp);
      });
}

async_task<xnap_iab_transport_migration_modification_response>
cu_cp_impl::handle_xnap_iab_transport_migration_modification_request(
    const xnap_iab_transport_migration_modification_request& request)
{
  xnap_iab_transport_migration_modification_response resp{};
  resp.success                            = true;
  resp.f1_terminating_donor_ue_xnap_id     = request.f1_terminating_donor_ue_xnap_id;
  resp.non_f1_terminating_donor_ue_xnap_id = request.non_f1_terminating_donor_ue_xnap_id;
  for (const auto& t : request.traffic_required_to_be_modified) {
    resp.traffic_modified_ids.push_back(t.traffic_idx);
  }
  if (request.mobile_iab_authorization_status.has_value() and not *request.mobile_iab_authorization_status) {
    if (cu_cp_ue* ue = ue_mng.find_du_ue(request.ue_index); ue != nullptr) {
      ue->get_ue_context().iab_authorized = false;
      request_ue_release(*ue, ngap_cause_t{cause_nas_t::mobile_iab_not_authorized});
    }
  }
  return launch_no_op_task(std::move(resp));
}

bool cu_cp_impl::trigger_iab_nrdc_scg_addition(cu_cp_ue_index_t                mt_ue_index,
                                               nr_cell_global_id_t             target_pscell_cgi,
                                               std::optional<xnc_peer_index_t> xnc_index)
{
  if (not cfg.iab.enabled or not cfg.iab.nrdc_enabled) {
    return false;
  }
  cu_cp_ue* ue = ue_mng.find_du_ue(mt_ue_index);
  if (ue == nullptr or ue->get_rrc_ue() == nullptr) {
    return false;
  }
  if (ue->get_ue_context().nrdc_scg_active or ue->get_ue_context().nrdc_scg_in_progress) {
    return false;
  }

  iab_nrdc_scg_params params{};
  params.mt_ue_index           = mt_ue_index;
  params.target_pscell_cgi     = target_pscell_cgi;
  params.iab_cfg               = cfg.iab;
  params.scg_donor_bap_address = cfg.iab.scg_default_bap_address;
  if (iab_topo_mng != nullptr) {
    params.mn_donor_bap_address = iab_topo_mng->donor_bap_address();
    if (auto bap_opt = iab_topo_mng->find_bap_by_ue_index(mt_ue_index); bap_opt.has_value()) {
      params.mt_bap_address = *bap_opt;
    }
  }

  if (xnc_index.has_value()) {
    params.sn_xnc_index = *xnc_index;
  } else if (cu_cp_du_index_t local_du = du_db.find_du(target_pscell_cgi);
             local_du != cu_cp_du_index_t::invalid and local_du != ue->get_du_index()) {
    params.scg_du_index = local_du;
    if (iab_topo_mng != nullptr) {
      if (auto scg_bap = iab_topo_mng->find_bap_by_du_index(local_du); scg_bap.has_value()) {
        params.scg_donor_bap_address = *scg_bap;
      }
    }
  } else {
    auto xnaps = xnap_db.get_xnaps();
    if (not xnaps.empty()) {
      params.sn_xnc_index = xnaps.begin()->first;
    } else {
      return false;
    }
  }

  params.on_provision_scg_tnl = [this](const std::vector<uint32_t>& f1c_ips, const std::vector<uint32_t>& f1u_ips) {
    return provision_iab_ipsec_and_notify_cu_up(f1c_ips, f1u_ips);
  };
  params.on_rollback_scg_tnl = [this](const std::vector<uint32_t>& f1c_ips) {
    remove_iab_ipsec_tunnels(f1c_ips);
  };
  params.on_release_intra_scg_ue = [this](cu_cp_ue_index_t scg_ue_idx) {
    cu_cp_ue_context_release_command cmd{};
    cmd.ue_index             = scg_ue_idx;
    cmd.cause                = ngap_cause_radio_network_t::release_due_to_ngran_generated_reason;
    cmd.requires_rrc_message = false;
    return launch_async([this, cmd](coro_context<async_task<void>>& ctx) {
      CORO_BEGIN(ctx);
      if (ue_mng.find_du_ue(cmd.ue_index) != nullptr) {
        CORO_AWAIT(handle_ue_context_release_command(cmd));
      }
      CORO_RETURN();
    });
  };
  params.on_routes_dirty = [this]() { schedule_iab_route_update(); };

  return ue->get_task_sched().schedule_async_task(launch_async([this, params = std::move(params)](
                                                                   coro_context<async_task<void>>& ctx) mutable {
    CORO_BEGIN(ctx);
    CORO_AWAIT(
        launch_async<iab_nrdc_scg_routine>(std::move(params), ue_mng, du_db, xnap_db, iab_topo_mng.get(), logger));
    CORO_RETURN();
  }));
}

void cu_cp_impl::handle_scg_failure_info(cu_cp_ue_index_t ue_index, const rrc_scg_failure_info& info)
{
  cu_cp_ue* ue = ue_mng.find_du_ue(ue_index);
  if (ue == nullptr) {
    return;
  }
  auto& uectxt = ue->get_ue_context();
  logger.info("ue={}: Handling UL SCGFailureInformation (fail_type='{}') — keeping MCG & IAB-DU F1 active",
              ue_index,
              info.fail_type);

  uectxt.nrdc_scg_active = false;
  if (iab_topo_mng != nullptr) {
    if (auto bap_opt = iab_topo_mng->find_bap_by_ue_index(ue_index); bap_opt.has_value()) {
      if (uectxt.nrdc_scg_parent_bap_addr != 0U) {
        iab_topo_mng->set_bh_link_active(uectxt.nrdc_scg_parent_bap_addr, *bap_opt, false);
      }
      schedule_iab_route_update();
    }
  }

  if (uectxt.nrdc_sn_xnc_index.has_value() and uectxt.nrdc_mn_xnap_ue_id.has_value() and
      uectxt.nrdc_sn_xnap_ue_id.has_value()) {
    if (xnap_interface* sn_xnap = xnap_db.find_xnap(*uectxt.nrdc_sn_xnc_index); sn_xnap != nullptr) {
      xnap_scg_failure_transfer msg{};
      msg.m_ng_ran_node_ue_xnap_id = *uectxt.nrdc_mn_xnap_ue_id;
      msg.s_ng_ran_node_ue_xnap_id = *uectxt.nrdc_sn_xnap_ue_id;
      sn_xnap->handle_scg_failure_transfer_required(msg);
    }
  }
}

void cu_cp_impl::handle_mcg_failure_info(cu_cp_ue_index_t ue_index, const rrc_mcg_failure_info& info)
{
  // SN path: when SN receives UL MCGFailureInformation-r16 over SRB3 for an SN SCG UE context,
  // forward the failure container back to MN via XnAP Proc 15 RRCTransfer (sn_to_mn = true).
  if (auto sn_map_it = sn_ue_idx_to_sn_xnap_id.find(ue_index); sn_map_it != sn_ue_idx_to_sn_xnap_id.end()) {
    if (auto ctx_it = sn_scg_contexts.find(sn_map_it->second); ctx_it != sn_scg_contexts.end()) {
      const auto& state = ctx_it->second;
      if (xnap_interface* mn_xnap = xnap_db.find_xnap(state.mn_xnc_index); mn_xnap != nullptr) {
        xnap_rrc_transfer_msg xfer{};
        xfer.m_ng_ran_node_ue_xnap_id = state.mn_xnap_ue_id;
        xfer.s_ng_ran_node_ue_xnap_id = state.sn_xnap_ue_id;
        xfer.sn_to_mn                 = true;
        xfer.rrc_container            = info.raw_failure_report.copy();
        logger.info("SN ue={}: Forwarding UL SRB3 MCGFailureInformation-r16 to MN via XnAP Proc 15 RRCTransfer "
                    "(mn_ue_id={} sn_ue_id={})",
                    ue_index,
                    state.mn_xnap_ue_id,
                    state.sn_xnap_ue_id);
        mn_xnap->handle_rrc_transfer_required(xfer);
      }
    }
    return;
  }

  cu_cp_ue* ue = ue_mng.find_du_ue(ue_index);
  if (ue == nullptr) {
    return;
  }
  auto& uectxt = ue->get_ue_context();
  logger.info(
      "ue={}: Handling UL MCGFailureInformation-r16 (fail_type='{}') — rerouting to SCG & preserving IAB-DU F1",
      ue_index,
      info.fail_type);

  if (iab_topo_mng != nullptr) {
    if (auto bap_opt = iab_topo_mng->find_bap_by_ue_index(ue_index); bap_opt.has_value()) {
      if (const auto* node = iab_topo_mng->find_node(*bap_opt);
          node != nullptr and node->parent_bap_address.has_value()) {
        iab_topo_mng->set_bh_link_active(*node->parent_bap_address, *bap_opt, false);
      }
      if (uectxt.nrdc_scg_parent_bap_addr != 0U) {
        iab_topo_mng->set_bh_link_active(uectxt.nrdc_scg_parent_bap_addr, *bap_opt, true);
      }
      schedule_iab_route_update();
    }
  }
}

async_task<xnap_snode_addition_response>
cu_cp_impl::handle_xnap_snode_addition_request(const xnap_snode_addition_request& request,
                                               xnc_peer_index_t                   xnc_index)
{
  if (not cfg.iab.enabled) {
    xnap_snode_addition_response rej{};
    rej.success                  = false;
    rej.m_ng_ran_node_ue_xnap_id = request.m_ng_ran_node_ue_xnap_id;
    rej.cause                    = xnap_cause_radio_network_t::unspecified;
    return launch_no_op_task(std::move(rej));
  }

  uint16_t    parsed_mt_bap       = 0x002U;
  uint16_t    parsed_mn_donor_bap = 0x001U;
  byte_buffer parsed_ue_caps;
  if (not request.mn_to_sn_container.empty()) {
    asn1::rrc_nr::rrc_recfg_s asn1_mn{};
    asn1::cbit_ref            bref{request.mn_to_sn_container};
    if (asn1::unpack(asn1_mn, bref) == asn1::OCUDUASN_SUCCESS and
        asn1_mn.crit_exts.type().value == asn1::rrc_nr::rrc_recfg_s::crit_exts_c_::types_opts::rrc_recfg) {
      const auto& ies = asn1_mn.crit_exts.rrc_recfg();
      if (not ies.late_non_crit_ext.empty()) {
        parsed_ue_caps = ies.late_non_crit_ext.copy();
      }
      if (ies.non_crit_ext_present and ies.non_crit_ext.non_crit_ext_present and
          ies.non_crit_ext.non_crit_ext.non_crit_ext_present and
          ies.non_crit_ext.non_crit_ext.non_crit_ext.non_crit_ext_present) {
        const auto& v1610 = ies.non_crit_ext.non_crit_ext.non_crit_ext.non_crit_ext;
        if (v1610.bap_cfg_r16_present and
            v1610.bap_cfg_r16.type().value == asn1::setup_release_opts::setup) {
          if (v1610.bap_cfg_r16.setup().bap_address_r16_present) {
            parsed_mt_bap = static_cast<uint16_t>(v1610.bap_cfg_r16.setup().bap_address_r16.to_number());
          }
          if (v1610.bap_cfg_r16.setup().default_ul_bap_routing_id_r16_present) {
            const uint16_t mn_bap = static_cast<uint16_t>(
                v1610.bap_cfg_r16.setup().default_ul_bap_routing_id_r16.bap_address_r16.to_number());
            if (mn_bap != 0U) {
              parsed_mn_donor_bap = mn_bap;
            }
          }
        }
      }
    }
  }

  return launch_async(
      [this,
       request,
       xnc_index,
       sn_ue_id       = next_sn_xnap_ue_id++,
       du_idx         = cu_cp_du_index_t::invalid,
       sn_ue_idx      = cu_cp_ue_index_t::invalid,
       sp_cell_cgi    = nr_cell_global_id_t{},
       donor_bap      = static_cast<uint16_t>(cfg.iab.scg_default_bap_address),
       mn_donor_bap   = parsed_mn_donor_bap,
       mt_bap         = parsed_mt_bap,
       ue_caps        = std::move(parsed_ue_caps),
       tnl_req        = f1ap_iab_tnl_address_request{},
       tnl_resp       = f1ap_iab_tnl_address_response{},
       bap_req         = f1ap_bap_mapping_configuration_request{},
       bap_transit_req = f1ap_bap_mapping_configuration_request{},
       bap_resp        = f1ap_bap_mapping_configuration_response{},
       ue_setup_req   = f1ap_ue_context_setup_request{},
       ue_setup_resp  = f1ap_ue_context_setup_response{},
       scg_rrc_ctxt   = std::optional<rrc_ue_transfer_context>{},
       target_du      = static_cast<du_processor*>(nullptr)](
          coro_context<async_task<xnap_snode_addition_response>>& ctx) mutable {
        CORO_BEGIN(ctx);

        if (request.pcell_id.has_value()) {
          du_idx = du_db.find_du(*request.pcell_id);
        }
        if (du_idx == cu_cp_du_index_t::invalid) {
          const auto dus = du_db.get_du_processor_indexes();
          if (not dus.empty()) {
            du_idx = dus.front();
          }
        }
        if (iab_topo_mng != nullptr) {
          donor_bap = iab_topo_mng->find_bap_by_du_index(du_idx).value_or(iab_topo_mng->donor_bap_address());
        }

        target_du = du_db.find_du_processor(du_idx);
        if (target_du == nullptr) {
          xnap_snode_addition_response rej{};
          rej.success                  = false;
          rej.m_ng_ran_node_ue_xnap_id = request.m_ng_ran_node_ue_xnap_id;
          rej.cause                    = xnap_cause_radio_network_t::unspecified;
          CORO_EARLY_RETURN(rej);
        }

        // Resolve target SpCell CGI on the selected SN DU.
        if (request.pcell_id.has_value() and target_du->has_cell(*request.pcell_id)) {
          sp_cell_cgi = *request.pcell_id;
        } else if (target_du->get_context() != nullptr and not target_du->get_context()->served_cells.empty()) {
          sp_cell_cgi = target_du->get_context()->served_cells.front().cgi;
        } else if (request.pcell_id.has_value()) {
          sp_cell_cgi = *request.pcell_id;
        }

        // Allocate an SN CU-CP UE context for the SCG leg and initialize K_SN security.
        sn_ue_idx = ue_mng.add_ue(du_idx);
        if (sn_ue_idx == cu_cp_ue_index_t::invalid or ue_mng.ue_admission_limit_reached()) {
          if (sn_ue_idx != cu_cp_ue_index_t::invalid) {
            ue_mng.remove_ue(sn_ue_idx);
          }
          xnap_snode_addition_response rej{};
          rej.success                  = false;
          rej.m_ng_ran_node_ue_xnap_id = request.m_ng_ran_node_ue_xnap_id;
          rej.cause                    = xnap_cause_misc_t::not_enough_user_plane_processing_res;
          CORO_EARLY_RETURN(rej);
        }

        if (cu_cp_ue* sn_ue = ue_mng.find_ue(sn_ue_idx)) {
          security::security_context sec_ctxt{};
          sec_ctxt.k   = request.s_ng_ra_nnode_security_key;
          sec_ctxt.ncc = 0;
          for (uint16_t alg : request.supported_int_algos) {
            if (alg < sec_ctxt.supported_int_algos.size()) {
              sec_ctxt.supported_int_algos[alg] = true;
            }
          }
          for (uint16_t alg : request.supported_enc_algos) {
            if (alg < sec_ctxt.supported_enc_algos.size()) {
              sec_ctxt.supported_enc_algos[alg] = true;
            }
          }
          if (std::none_of(
                  sec_ctxt.supported_int_algos.begin(), sec_ctxt.supported_int_algos.end(), [](bool v) { return v; })) {
            sec_ctxt.supported_int_algos.fill(true);
          }
          if (std::none_of(
                  sec_ctxt.supported_enc_algos.begin(), sec_ctxt.supported_enc_algos.end(), [](bool v) { return v; })) {
            sec_ctxt.supported_enc_algos.fill(true);
          }
          (void)sn_ue->get_security_manager().init_handover_security_context(sec_ctxt);
        }

        tnl_req.ipv4_addresses_requested = f1ap_iab_tnl_addresses_requested{.all_traffic = 1};
        CORO_AWAIT_VALUE(tnl_resp, target_du->get_f1ap_handler().handle_iab_tnl_address_allocation(tnl_req));

        bap_req.bh_routing_info_added_list.push_back(f1ap_bh_routing_info_added_item{
            .routing_id                     = f1ap_bap_routing_id{mt_bap, 1U},
            .next_hop_bap_address           = mt_bap,
            .non_f1_terminating_topology_ind = true,
        });
        bap_req.bap_hdr_rewriting_added_list.push_back(f1ap_bap_hdr_rewriting_added_item{
            .ingress_routing_id              = {mt_bap, 0U},
            .egress_routing_id               = {mt_bap, 1U},
            .non_f1_terminating_topology_ind = true,
        });
        if (mn_donor_bap != 0U and mn_donor_bap != donor_bap) {
          bap_req.bap_hdr_rewriting_added_list.push_back(f1ap_bap_hdr_rewriting_added_item{
              .ingress_routing_id              = {mn_donor_bap, 0U},
              .egress_routing_id               = {donor_bap, 0U},
              .non_f1_terminating_topology_ind = true,
          });
          bap_req.bap_hdr_rewriting_added_list.push_back(f1ap_bap_hdr_rewriting_added_item{
              .ingress_routing_id              = {mn_donor_bap, 1U},
              .egress_routing_id               = {donor_bap, 1U},
              .non_f1_terminating_topology_ind = true,
          });
        }
        {
          uint32_t transit_idx = 1U;
          if (mn_donor_bap != 0U and mn_donor_bap != donor_bap) {
            // Backup DL path (mt_bap, 0) -> inter_du_bap UDP to MN Donor-DU when SCG radio drops.
            bap_req.bh_routing_info_added_list.push_back(f1ap_bh_routing_info_added_item{
                .routing_id                     = f1ap_bap_routing_id{mt_bap, 0U},
                .next_hop_bap_address           = mn_donor_bap,
                .non_f1_terminating_topology_ind = true,
            });
            // UL paths to MN Donor-DU (mn_donor_bap, 0/1) forwarded over inter_du_bap UDP.
            bap_req.bh_routing_info_added_list.push_back(f1ap_bh_routing_info_added_item{
                .routing_id                     = f1ap_bap_routing_id{mn_donor_bap, 0U},
                .next_hop_bap_address           = mn_donor_bap,
                .non_f1_terminating_topology_ind = true,
            });
            bap_req.bh_routing_info_added_list.push_back(f1ap_bh_routing_info_added_item{
                .routing_id                     = f1ap_bap_routing_id{mn_donor_bap, 1U},
                .next_hop_bap_address           = mn_donor_bap,
                .non_f1_terminating_topology_ind = true,
            });
            bap_transit_req.bap_layer_bh_rlc_map_to_add.push_back(f1ap_bap_layer_bh_rlc_ch_mapping_item{
                .mapping_info_idx     = transit_idx++,
                .prior_hop_bap_address = mn_donor_bap,
                .ingress_bh_rlc_ch_id = uint16_t{1U},
                .next_hop_bap_address = mt_bap,
                .egress_bh_rlc_ch_id  = uint16_t{1U},
            });
            bap_transit_req.bap_layer_bh_rlc_map_to_add.push_back(f1ap_bap_layer_bh_rlc_ch_mapping_item{
                .mapping_info_idx     = transit_idx++,
                .prior_hop_bap_address = mt_bap,
                .ingress_bh_rlc_ch_id = uint16_t{1U},
                .next_hop_bap_address = mn_donor_bap,
                .egress_bh_rlc_ch_id  = uint16_t{1U},
            });
            bap_transit_req.bap_layer_bh_rlc_map_to_add.push_back(f1ap_bap_layer_bh_rlc_ch_mapping_item{
                .mapping_info_idx     = transit_idx++,
                .next_hop_bap_address = mn_donor_bap,
                .egress_bh_rlc_ch_id  = uint16_t{1U},
            });
          }
          // Wildcard fallback transit mapping for DL traffic forwarded to mt_bap over SCG BH-RLC ch 1.
          bap_transit_req.bap_layer_bh_rlc_map_to_add.push_back(f1ap_bap_layer_bh_rlc_ch_mapping_item{
              .mapping_info_idx     = transit_idx++,
              .next_hop_bap_address = mt_bap,
              .egress_bh_rlc_ch_id  = uint16_t{1U},
          });
        }
        if (tnl_resp.success) {
          uint32_t map_idx = 1;
          for (const auto& tnl : tnl_resp.allocated_tnl_addresses) {
            f1ap_ip_to_layer2_traffic_mapping_item ip_map{};
            ip_map.mapping_info_idx                        = map_idx++;
            ip_map.dest_iab_tnl_address                    = tnl;
            ip_map.bh_info.bap_routing_id                  = f1ap_bap_routing_id{mt_bap, 1U};
            ip_map.bh_info.non_f1_terminating_topology_ind = true;
            ip_map.bh_info.egress_bh_rlc_ch_list.push_back({mt_bap, 1U});
            bap_req.ip_to_l2_traffic_map_to_add.push_back(std::move(ip_map));
          }
        }
        target_du = du_db.find_du_processor(du_idx);
        if (target_du != nullptr) {
          CORO_AWAIT_VALUE(bap_resp, target_du->get_f1ap_handler().handle_bap_mapping_configuration(bap_req));
        }
        target_du = du_db.find_du_processor(du_idx);
        if (target_du != nullptr and not bap_transit_req.bap_layer_bh_rlc_map_to_add.empty()) {
          CORO_AWAIT_VALUE(bap_resp, target_du->get_f1ap_handler().handle_bap_mapping_configuration(bap_transit_req));
        }

        // Establish SN F1AP UE context on target DU to obtain real SpCellConfig/ReconfigWithSync/BWPs/RACH/SRB3/BH-RLC.
        target_du = du_db.find_du_processor(du_idx);
        if (target_du != nullptr) {
          ue_setup_req                 = f1ap_ue_context_setup_request{};
          ue_setup_req.ue_index        = sn_ue_idx;
          ue_setup_req.sp_cell_id      = sp_cell_cgi;
          ue_setup_req.serv_cell_idx   = 0;
          ue_setup_req.cfg_bap_address = mt_bap;

          {
            f1ap_srb_to_setup srb3{};
            srb3.srb_id = srb_id_t::srb3;
            ue_setup_req.srbs_to_be_setup_list.push_back(srb3);

            f1ap_bh_ch_to_setup bh_ch{};
            bh_ch.bh_rlc_ch_id    = 1;
            bh_ch.mode            = rlc_mode::am;
            bh_ch.bap_ctrl_pdu_ch = true;
            ue_setup_req.bh_chs_to_be_setup_list.push_back(bh_ch);
          }

          if (not ue_caps.empty()) {
            ue_setup_req.cu_to_du_rrc_info.ue_cap_rat_container_list = ue_caps.copy();
          }
          {
            asn1::rrc_nr::ho_prep_info_s ho_prep{};
            auto&                        ho_ies = ho_prep.crit_exts.set_c1().set_ho_prep_info();
            if (not ue_caps.empty()) {
              asn1::cbit_ref cap_bref{ue_caps};
              (void)asn1::unpack_dyn_seq_of(ho_ies.ue_cap_rat_list, cap_bref, 0, 8);
            }
            ue_setup_req.cu_to_du_rrc_info.ie_exts.emplace().ho_prep_info =
                pack_into_pdu(ho_prep, "SN-SCG-HoPrepInfo");
          }

          scg_rrc_ctxt                       = rrc_ue_transfer_context{};
          scg_rrc_ctxt->is_inter_cu_handover = true;
          if (cu_cp_ue* sn_ue = ue_mng.find_ue(sn_ue_idx)) {
            scg_rrc_ctxt->sec_context = sn_ue->get_security_manager().get_security_context();
          }
          scg_rrc_ctxt->srbs = {srb_id_t::srb1, srb_id_t::srb3};

          CORO_AWAIT_VALUE(ue_setup_resp,
                           target_du->get_f1ap_handler().handle_ue_context_setup_request(ue_setup_req, scg_rrc_ctxt));
        }

        if (not ue_setup_resp.success) {
          logger.warning("SN rejecting SNodeAdditionRequest: DU UEContextSetupRequest failed (mn_ue_id={} du={})",
                         request.m_ng_ran_node_ue_xnap_id,
                         du_idx);
          ue_mng.remove_ue(sn_ue_idx);
          xnap_snode_addition_response rej{};
          rej.success                  = false;
          rej.m_ng_ran_node_ue_xnap_id = request.m_ng_ran_node_ue_xnap_id;
          rej.cause                    = xnap_cause_radio_network_t::unspecified;
          CORO_EARLY_RETURN(rej);
        }

        if (cu_cp_ue* sn_ue = ue_mng.find_du_ue(sn_ue_idx);
            sn_ue != nullptr and sn_ue->get_rrc_ue() != nullptr and
            not ue_setup_resp.du_to_cu_rrc_info.cell_group_cfg.empty()) {
          sn_ue->get_rrc_ue()->update_cell_group_config(ue_setup_resp.du_to_cu_rrc_info.cell_group_cfg.copy());
        }

        xnap_snode_addition_response resp{};
        resp.success                               = true;
        resp.m_ng_ran_node_ue_xnap_id              = request.m_ng_ran_node_ue_xnap_id;
        resp.s_ng_ran_node_ue_xnap_id              = sn_ue_id;
        resp.available_fast_mcg_recovery_via_srb3  = request.requested_fast_mcg_recovery_via_srb3;

        sn_scg_ue_state state{};
        state.mn_xnap_ue_id    = request.m_ng_ran_node_ue_xnap_id;
        state.sn_xnap_ue_id    = sn_ue_id;
        state.mn_xnc_index     = xnc_index;
        state.du_index         = du_idx;
        state.du_ue_index      = sn_ue_idx;
        state.mt_bap_address   = mt_bap;
        state.donor_bap_addr   = donor_bap;
        state.mn_donor_bap_addr = mn_donor_bap;

        rrc_reconfiguration_procedure_request scg_req{};
        asn1::rrc_nr::cell_group_cfg_s        cg{};
        if (not ue_setup_resp.du_to_cu_rrc_info.cell_group_cfg.empty()) {
          asn1::cbit_ref cg_bref{ue_setup_resp.du_to_cu_rrc_info.cell_group_cfg};
          (void)asn1::unpack(cg, cg_bref);
        }
        cg.cell_group_id = 1;
        // Strip DU's default MCG SRB1 RLC bearer (LCID 1); SCG carries SRB3 (LCID 3) + BH RLC channels.
        for (auto it = cg.rlc_bearer_to_add_mod_list.begin(); it != cg.rlc_bearer_to_add_mod_list.end();) {
          if (it->lc_ch_id == 1U) {
            it = cg.rlc_bearer_to_add_mod_list.erase(it);
          } else {
            ++it;
          }
        }
        if (not cg.bap_address_r16_present or not cg.bh_rlc_ch_to_add_mod_list_r16.is_present() or
            cg.bh_rlc_ch_to_add_mod_list_r16->size() == 0) {
          std::vector<rrc_bh_rlc_channel_cfg> bh_chs;
          if (not cg.bh_rlc_ch_to_add_mod_list_r16.is_present() or
              cg.bh_rlc_ch_to_add_mod_list_r16->size() == 0) {
            rrc_bh_rlc_channel_cfg bh1{};
            bh1.bh_rlc_channel_id = 1;
            bh1.reestablish_rlc   = false;
            bh_chs.push_back(bh1);
          }
          fill_asn1_cell_group_cfg_iab(
              cg,
              cg.bap_address_r16_present ? std::optional<uint16_t>{} : std::optional<uint16_t>{mt_bap},
              bh_chs,
              {},
              {},
              {});
        }
        cg.f1c_transfer_path_nrdc_r17_present            = true;
        cg.f1c_transfer_path_nrdc_r17.value              = asn1::rrc_nr::cell_group_cfg_s::f1c_transfer_path_nrdc_r17_opts::both;
        scg_req.non_crit_ext.emplace().master_cell_group = pack_into_pdu(cg, "CellGroupConfig-SN-SCG");

        if (request.requested_fast_mcg_recovery_via_srb3) {
          rrc_radio_bearer_config srb3_rbc{};
          srb3_rbc.srb3_to_release_present = false;
          rrc_srb_to_add_mod srb3_item{};
          srb3_item.srb_id = srb_id_t::srb3;
          srb3_rbc.srb_to_add_mod_list.emplace(srb_id_t::srb3, srb3_item);
          if (cu_cp_ue* sn_ue = ue_mng.find_ue(sn_ue_idx)) {
            const auto& algos = sn_ue->get_security_manager().get_security_context().sel_algos;
            if (algos.algos_selected) {
              rrc_security_config sc{};
              sc.security_algorithm_cfg = rrc_security_algorithm_config{algos.cipher_algo, algos.integ_algo};
              sc.key_to_use             = "secondary";
              srb3_rbc.security_cfg     = std::move(sc);
            }
          }
          scg_req.radio_bearer_cfg = std::move(srb3_rbc);
        }

        rrc_bap_config bap_cfg{};
        bap_cfg.bap_address               = mt_bap;
        bap_cfg.default_ul_bap_routing_id = rrc_bap_routing_id{donor_bap, 1U};
        bap_cfg.default_ul_bh_rlc_channel = 1;
        bap_cfg.flow_ctrl_feedback_type   = rrc_bap_config::flow_ctrl_feedback_type_t::per_bh_rlc_ch;
        scg_req.bap_cfg_r16               = bap_cfg;

        rrc_iab_ip_addr_cfg_list ip_list{};
        // Reserve idx 1..2 for MCG (f1_c / f1_u); SCG IPs start at idx 3.
        uint8_t idx = 3;
        for (const auto& tnl : tnl_resp.allocated_tnl_addresses) {
          if (tnl.type == f1ap_iab_tnl_address::addr_type::ipv4) {
            state.allocated_ips.push_back(iab_topology_manager::ipv4_bytes_to_u32(tnl.ipv4_addr));
            if (idx <= 32U) {
              rrc_iab_ip_addr_cfg item{};
              item.ip_address_idx       = idx++;
              item.usage                = rrc_iab_ip_addr_cfg::ip_usage_t::f1_c;
              item.donor_du_bap_address = donor_bap;
              item.ipv4_address         = tnl.ipv4_addr;
              ip_list.to_add_mod_list.push_back(item);
            }
          }
        }
        if (not ip_list.to_add_mod_list.empty()) {
          scg_req.iab_ip_addr_cfg_list_r16 = std::move(ip_list);
        }
        asn1::rrc_nr::rrc_recfg_s asn1_recfg{};
        fill_asn1_rrc_reconfiguration_msg(asn1_recfg, 0U, scg_req);
        resp.sn_to_mn_container = pack_into_pdu(asn1_recfg, "SN-to-MN-NR-SCG-RRCReconfiguration");

        for (const auto& psi : request.pdu_sessions_to_be_added) {
          resp.admitted_pdu_session_ids.push_back(psi.pdu_session_id);
        }

        sn_scg_contexts.emplace(sn_ue_id, std::move(state));
        sn_ue_idx_to_sn_xnap_id.emplace(sn_ue_idx, sn_ue_id);
        logger.info("SN admitted SNodeAdditionRequest (mn_ue_id={} sn_ue_id={} sn_ue_idx={} mt_bap=0x{:03x} "
                    "donor_bap=0x{:03x})",
                    request.m_ng_ran_node_ue_xnap_id,
                    sn_ue_id,
                    sn_ue_idx,
                    mt_bap,
                    donor_bap);
        CORO_RETURN(resp);
      });
}

void cu_cp_impl::handle_xnap_snode_reconfig_complete_received(const xnap_snode_reconfig_complete& msg)
{
  auto it = sn_scg_contexts.find(msg.s_ng_ran_node_ue_xnap_id);
  if (it != sn_scg_contexts.end()) {
    it->second.reconfig_complete = msg.cfg_successfully_applied;
    logger.info("SN received SNodeReconfigurationComplete (mn_ue_id={} sn_ue_id={} applied={} resp_bytes={})",
                msg.m_ng_ran_node_ue_xnap_id,
                msg.s_ng_ran_node_ue_xnap_id,
                msg.cfg_successfully_applied,
                msg.mn_to_sn_container.length());

    if (msg.cfg_successfully_applied and it->second.du_ue_index != cu_cp_ue_index_t::invalid) {
      du_processor* target_du = du_db.find_du_processor(it->second.du_index);
      cu_cp_ue*     sn_ue     = ue_mng.find_ue(it->second.du_ue_index);
      if (target_du != nullptr and sn_ue != nullptr) {
        f1ap_ue_context_modification_request mod_req{};
        mod_req.ue_index               = it->second.du_ue_index;
        mod_req.rrc_recfg_complete_ind = f1ap_rrc_recfg_complete_ind::true_value;
        sn_ue->get_task_sched().schedule_async_task(launch_async(
            [target_du, mod_req = std::move(mod_req)](coro_context<async_task<void>>& ctx) mutable {
              CORO_BEGIN(ctx);
              CORO_AWAIT(target_du->get_f1ap_handler().handle_ue_context_modification_request(mod_req));
              CORO_RETURN();
            }));
      }
    }
  }
}

async_task<void> cu_cp_impl::cleanup_sn_scg_state_async(sn_scg_ue_state state)
{
  return launch_async([this,
                       state          = std::move(state),
                       target_du      = static_cast<du_processor*>(nullptr),
                       cmd            = cu_cp_ue_context_release_command{},
                       bap_rem        = f1ap_bap_mapping_configuration_request{},
                       bap_rem_resp   = f1ap_bap_mapping_configuration_response{},
                       tnl_rem_req    = f1ap_iab_tnl_address_request{},
                       tnl_rem_resp   = f1ap_iab_tnl_address_response{}](coro_context<async_task<void>>& ctx) mutable {
    CORO_BEGIN(ctx);

    if (state.du_ue_index != cu_cp_ue_index_t::invalid and ue_mng.find_du_ue(state.du_ue_index) != nullptr) {
      cmd.ue_index             = state.du_ue_index;
      cmd.cause                = ngap_cause_radio_network_t::release_due_to_ngran_generated_reason;
      cmd.requires_rrc_message = false;
      CORO_AWAIT(handle_ue_context_release_command(cmd));
    }

    target_du = du_db.find_du_processor(state.du_index);
    if (target_du != nullptr) {
      bap_rem.bh_routing_info_removed_list.push_back(f1ap_bap_routing_id{state.mt_bap_address, 1U});
      bap_rem.bap_hdr_rewriting_removed_list.push_back(f1ap_bap_routing_id{state.mt_bap_address, 0U});
      if (state.mn_donor_bap_addr != 0U and state.mn_donor_bap_addr != state.donor_bap_addr) {
        bap_rem.bh_routing_info_removed_list.push_back(f1ap_bap_routing_id{state.mt_bap_address, 0U});
        bap_rem.bh_routing_info_removed_list.push_back(f1ap_bap_routing_id{state.mn_donor_bap_addr, 0U});
        bap_rem.bh_routing_info_removed_list.push_back(f1ap_bap_routing_id{state.mn_donor_bap_addr, 1U});
        bap_rem.bap_hdr_rewriting_removed_list.push_back(f1ap_bap_routing_id{state.mn_donor_bap_addr, 0U});
        bap_rem.bap_hdr_rewriting_removed_list.push_back(f1ap_bap_routing_id{state.mn_donor_bap_addr, 1U});
      }
      CORO_AWAIT_VALUE(bap_rem_resp, target_du->get_f1ap_handler().handle_bap_mapping_configuration(bap_rem));

      target_du = du_db.find_du_processor(state.du_index);
      if (target_du != nullptr and not state.allocated_ips.empty()) {
        for (uint32_t ip_u32 : state.allocated_ips) {
          f1ap_iab_tnl_address addr{};
          addr.type      = f1ap_iab_tnl_address::addr_type::ipv4;
          addr.ipv4_addr = iab_topology_manager::u32_to_ipv4_bytes(ip_u32);
          tnl_rem_req.tnl_addresses_to_remove.push_back(addr);
        }
        CORO_AWAIT_VALUE(tnl_rem_resp, target_du->get_f1ap_handler().handle_iab_tnl_address_allocation(tnl_rem_req));
      }
    }

    CORO_RETURN();
  });
}

void cu_cp_impl::cleanup_sn_scg_du_resources(const sn_scg_ue_state& state)
{
  common_task_sched.schedule(cleanup_sn_scg_state_async(state));
}

async_task<xnap_snode_modification_response>
cu_cp_impl::handle_xnap_snode_modification_request(const xnap_snode_modification_request& request)
{
  xnap_snode_modification_response resp{};
  auto                             it = sn_scg_contexts.find(request.s_ng_ran_node_ue_xnap_id);
  resp.m_ng_ran_node_ue_xnap_id       = request.m_ng_ran_node_ue_xnap_id;
  resp.s_ng_ran_node_ue_xnap_id       = request.s_ng_ran_node_ue_xnap_id;
  if (it == sn_scg_contexts.end()) {
    resp.success = false;
    resp.cause   = xnap_cause_radio_network_t::unknown_old_ng_ran_node_ue_xn_ap_id;
    return launch_no_op_task(std::move(resp));
  }

  auto& state = it->second;
  if (request.s_ng_ra_nnode_security_key.has_value() and state.du_ue_index != cu_cp_ue_index_t::invalid) {
    if (cu_cp_ue* sn_ue = ue_mng.find_ue(state.du_ue_index)) {
      security::security_context sec_ctxt = sn_ue->get_security_manager().get_security_context();
      sec_ctxt.k                          = *request.s_ng_ra_nnode_security_key;
      (void)sn_ue->get_security_manager().init_handover_security_context(sec_ctxt);
    }
  }
  if (request.iab_authorization_status.has_value() and not *request.iab_authorization_status) {
    sn_scg_ue_state dead_state = std::move(state);
    if (dead_state.du_ue_index != cu_cp_ue_index_t::invalid) {
      sn_ue_idx_to_sn_xnap_id.erase(dead_state.du_ue_index);
    }
    sn_scg_contexts.erase(it);
    resp.success = true;
    return launch_async([this, dead_state = std::move(dead_state), resp = std::move(resp)](
                            coro_context<async_task<xnap_snode_modification_response>>& ctx) mutable {
      CORO_BEGIN(ctx);
      CORO_AWAIT(cleanup_sn_scg_state_async(std::move(dead_state)));
      CORO_RETURN(std::move(resp));
    });
  }

  resp.success = true;
  return launch_no_op_task(std::move(resp));
}

async_task<xnap_snode_release_response>
cu_cp_impl::handle_xnap_snode_release_request(const xnap_snode_release_request& request)
{
  xnap_snode_release_response resp{};
  resp.m_ng_ran_node_ue_xnap_id = request.m_ng_ran_node_ue_xnap_id;
  resp.s_ng_ran_node_ue_xnap_id = request.s_ng_ran_node_ue_xnap_id;
  const uint64_t sn_id          = request.s_ng_ran_node_ue_xnap_id.value_or(0U);
  auto           it             = sn_scg_contexts.find(sn_id);
  if (it == sn_scg_contexts.end()) {
    resp.success = false;
    resp.cause   = xnap_cause_radio_network_t::unknown_old_ng_ran_node_ue_xn_ap_id;
    return launch_no_op_task(std::move(resp));
  }
  sn_scg_ue_state state = std::move(it->second);
  if (state.du_ue_index != cu_cp_ue_index_t::invalid) {
    sn_ue_idx_to_sn_xnap_id.erase(state.du_ue_index);
  }
  sn_scg_contexts.erase(it);
  resp.success = true;
  logger.info("SN releasing S-Node SCG context + ip_scg + BAP routes (mn_ue_id={} sn_ue_id={} sn_ue_idx={})",
              request.m_ng_ran_node_ue_xnap_id,
              sn_id,
              state.du_ue_index);

  return launch_async([this, state = std::move(state), resp = std::move(resp)](
                          coro_context<async_task<xnap_snode_release_response>>& ctx) mutable {
    CORO_BEGIN(ctx);
    CORO_AWAIT(cleanup_sn_scg_state_async(std::move(state)));
    CORO_RETURN(std::move(resp));
  });
}

void cu_cp_impl::handle_xnap_rrc_transfer_received(const xnap_rrc_transfer_msg& msg)
{
  logger.info("Received XnAP Proc 15 RRCTransfer (mn_ue_id={} sn_ue_id={} sn_to_mn={} len={})",
              msg.m_ng_ran_node_ue_xnap_id,
              msg.s_ng_ran_node_ue_xnap_id,
              msg.sn_to_mn,
              msg.rrc_container.length());
  if (msg.sn_to_mn and not msg.rrc_container.empty()) {
    const cu_cp_ue_index_t ue_idx = uint_to_ue_index(msg.m_ng_ran_node_ue_xnap_id);
    if (ue_mng.find_du_ue(ue_idx) != nullptr) {
      rrc_mcg_failure_info info{};
      info.fail_type          = "bh-rlf-r16";
      info.raw_failure_report = msg.rrc_container.copy();
      handle_mcg_failure_info(ue_idx, info);
    }
  }
}

void cu_cp_impl::handle_xnap_scg_failure_info_report_received(const xnap_scg_failure_info_report& msg)
{
  const cu_cp_ue_index_t ue_idx = uint_to_ue_index(msg.m_ng_ran_node_ue_xnap_id);
  if (ue_mng.find_du_ue(ue_idx) != nullptr) {
    rrc_scg_failure_info info{};
    info.fail_type          = "scg-failure-report";
    info.raw_failure_report = msg.scg_fail_report_container.copy();
    handle_scg_failure_info(ue_idx, info);
  }
}

void cu_cp_impl::handle_xnap_scg_failure_transfer_received(const xnap_scg_failure_transfer& msg)
{
  logger.info("SN received XnAP Proc 42 ScgFailureTransfer (mn_ue_id={} sn_ue_id={})",
              msg.m_ng_ran_node_ue_xnap_id,
              msg.s_ng_ran_node_ue_xnap_id);
  auto it = sn_scg_contexts.find(msg.s_ng_ran_node_ue_xnap_id);
  if (it != sn_scg_contexts.end()) {
    sn_scg_ue_state state = std::move(it->second);
    if (state.du_ue_index != cu_cp_ue_index_t::invalid) {
      sn_ue_idx_to_sn_xnap_id.erase(state.du_ue_index);
    }
    sn_scg_contexts.erase(it);
    cleanup_sn_scg_du_resources(state);
  }
}
