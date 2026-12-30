// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "amf_connection_loss_routine.h"
#include "cell_deactivation_routine.h"
#include "cell_lifecycle_target.h"
#include "ocudu/adt/format.h"
#include "ocudu/ran/cause/ngap_cause.h"
#include "ocudu/support/async/coroutine.h"

using namespace ocudu;
using namespace ocucp;

amf_connection_loss_routine::amf_connection_loss_routine(const cu_cp_amf_index_t           amf_index_,
                                                         const cu_cp_configuration&        cu_cp_cfg_,
                                                         std::vector<plmn_identity>        plmns_,
                                                         du_processor_repository&          du_db_,
                                                         logical_cell_manager&             logical_cells_,
                                                         cu_cp_ue_context_release_handler& ue_release_handler_,
                                                         ue_manager&                       ue_mng_,
                                                         cu_cp_controller&                 controller_,
                                                         ocudulog::basic_logger&           logger_,
                                                         holdover_started_callback         on_holdover_started_) :
  amf_index(amf_index_),
  cu_cp_cfg(cu_cp_cfg_),
  plmns(std::move(plmns_)),
  du_db(du_db_),
  logical_cells(logical_cells_),
  ue_release_handler(ue_release_handler_),
  ue_mng(ue_mng_),
  controller(controller_),
  logger(logger_),
  on_holdover_started(std::move(on_holdover_started_))
{
}

void amf_connection_loss_routine::operator()(coro_context<async_task<void>>& ctx)
{
  CORO_BEGIN(ctx);

  logger.info("\"{}\" started...", name());

  // Notify AMF connection manager about the disconnection.
  controller.amf_connection_handler().handle_amf_connection_loss(amf_index);

  // Another connected AMF can still serve some of the PLMNs. Only the other PLMNs are lost.
  for (const plmn_identity& plmn : plmns) {
    if (not controller.amf_connection_handler().is_amf_connected(plmn)) {
      lost_plmns.push_back(plmn);
    }
  }
  logger.info("\"{}\": Lost PLMNs: {}", name(), fmt::format("{}", fmt::join(lost_plmns, " ")));

  // DDIL Autonomous Edge Holdover (DEF-DDIL-001): preserve active UE contexts, DRBs, and cells while attempting
  // asynchronous AMF recovery or backup AMF failover.
  if (cu_cp_cfg.ddil.amf_holdover_enabled && cu_cp_cfg.ddil.preserve_active_sessions_on_amf_loss) {
    uint64_t preserved_sessions = 0;
    uint64_t preserved_ues      = 0;
    for (cu_cp_ue* ue : ue_mng.find_ues(amf_index)) {
      if (ue != nullptr) {
        preserved_ues++;
        const size_t nof_sessions = ue->get_up_resource_manager().get_nof_pdu_sessions();
        preserved_sessions += (nof_sessions > 0) ? nof_sessions : 1U;
      }
    }

    if (cu_cp_cfg.ddil.bar_new_registrations_during_holdover && !lost_plmns.empty()) {
      ue_mng.add_blocked_plmns(lost_plmns);
    }

    controller.amf_connection_handler().enter_amf_holdover(amf_index, preserved_sessions, lost_plmns);

    logger.warning("\"{}\": Entering DDIL AMF holdover for amf_index={} (timeout={}ms, preserved_ues={}, "
                   "preserved_sessions={}, bar_new_reg={}, backup_failover={})",
                   name(),
                   amf_index,
                   cu_cp_cfg.ddil.amf_holdover_timeout.count(),
                   preserved_ues,
                   preserved_sessions,
                   cu_cp_cfg.ddil.bar_new_registrations_during_holdover,
                   cu_cp_cfg.ddil.failover_to_backup_amf);

    if (on_holdover_started) {
      on_holdover_started(amf_index, lost_plmns);
    }

    if (cu_cp_cfg.ddil.failover_to_backup_amf) {
      controller.amf_connection_handler().trigger_backup_amf_failover(
          amf_index, plmns, cu_cp_cfg.ngap.amf_reconnection_retry_time);
    }

    controller.amf_connection_handler().reconnect_to_amf(amf_index, cu_cp_cfg.ngap.amf_reconnection_retry_time);

    logger.info("\"{}\" finished in DDIL holdover mode", name());
    CORO_EARLY_RETURN();
  }

  // Stop accepting new UEs for the lost PLMNs.
  ue_mng.add_blocked_plmns(lost_plmns);

  // The PLMNs that a connected AMF still serves. A PLMN whose AMF never connected is not blocked, but it does not
  // keep a cell active either.
  for (const amf_candidate& candidate : controller.amf_connection_handler().get_amf_candidates()) {
    if (candidate.connected) {
      connected_plmns.insert(candidate.plmns.begin(), candidate.plmns.end());
    }
  }

  // Release the UEs of the disconnected AMF with a transport cause, then deactivate at once the cells of the lost
  // PLMNs that have no PLMN of a connected AMF left. A cell that still serves a PLMN of another connected AMF (MOCN)
  // stays active. The loss of the AMF is a fault, so the cells skip the barring that an operator stop uses.
  CORO_AWAIT_VALUE(cell_deactivation_result deactivation_result,
                   launch_async<cell_deactivation_routine>(
                       cell_deactivation_routine_configuration{
                           .ran_node_name   = cu_cp_cfg.node.ran_node_name,
                           .targets         = resolve_deactivation_targets(du_db, lost_plmns, connected_plmns),
                           .ues_to_release  = collect_ues_for_amf(ue_mng, amf_index),
                           .release_cause   = ngap_cause_t{ngap_cause_transport_t::transport_res_unavailable},
                           .bar_cells_first = false},
                       cell_deactivation_routine_dependencies{.du_db              = du_db,
                                                              .logical_cells      = logical_cells,
                                                              .ue_release_handler = ue_release_handler,
                                                              .ue_mng             = ue_mng,
                                                              .logger             = logger}));

  if (!deactivation_result.success) {
    logger.warning("\"{}\" cell deactivation finished with errors", name());
  }

  // Try to reconnect to AMF.
  controller.amf_connection_handler().reconnect_to_amf(amf_index, cu_cp_cfg.ngap.amf_reconnection_retry_time);

  logger.info("\"{}\" finished successfully", name());

  CORO_RETURN();
}
