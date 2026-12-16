// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "reestablishment_context_modification_routine.h"
#include "../iab/iab_topology_manager.h"
#include "pdu_session_routine_helpers.h"
#include "ocudu/adt/format.h"
#include "ocudu/e1ap/cu_cp/e1ap_cu_cp_bearer_context_update.h"
#include "ocudu/f1ap/ue_context_management_configs.h"

using namespace ocudu;
using namespace ocucp;
using namespace asn1::rrc_nr;

reestablishment_context_modification_routine::reestablishment_context_modification_routine(
    cu_cp_ue_index_t                      ue_index_,
    const ocudu::security::sec_as_config& security_cfg_,
    e1ap_bearer_context_manager*          e1ap_bearer_ctxt_mng_,
    f1ap_ue_context_manager&              f1ap_ue_ctxt_mng_,
    rrc_ue_interface*                     rrc_ue_,
    cu_cp_rrc_ue_interface&               cu_cp_notifier_,
    ue_task_scheduler&                    ue_task_sched_,
    up_resource_manager&                  up_resource_mng_,
    cu_cp_location_manager_handler&       loc_mng_handler_,
    ocudulog::basic_logger&               logger_,
    iab_topology_manager*                 iab_topo_mng_,
    bool                                  is_iab_node_) :
  ue_index(ue_index_),
  security_cfg(security_cfg_),
  e1ap_bearer_ctxt_mng(e1ap_bearer_ctxt_mng_),
  f1ap_ue_ctxt_mng(f1ap_ue_ctxt_mng_),
  rrc_ue(rrc_ue_),
  cu_cp_notifier(cu_cp_notifier_),
  ue_task_sched(ue_task_sched_),
  up_resource_mng(up_resource_mng_),
  loc_mng_handler(loc_mng_handler_),
  logger(logger_),
  iab_topo_mng(iab_topo_mng_),
  is_iab_node(is_iab_node_)
{
}

void reestablishment_context_modification_routine::operator()(coro_context<async_task<bool>>& ctx)
{
  CORO_BEGIN(ctx);

  logger.debug("ue={}: \"{}\" started...", ue_index, name());

  if (iab_topo_mng != nullptr) {
    iab_bap_address = iab_topo_mng->find_bap_by_ue_index(ue_index);
  }

  if (not up_resource_mng.get_pdu_sessions().empty()) {
    if (e1ap_bearer_ctxt_mng == nullptr) {
      logger.warning("ue={}: \"{}\" missing E1AP bearer context manager for PDU sessions", ue_index, name());
      CORO_EARLY_RETURN(false);
    }
    // Prepare first BearerContextModificationRequest.
    generate_bearer_context_modification_request_for_new_ul_tnl();

    // Call E1AP procedure and wait for BearerContextModificationResponse.
    CORO_AWAIT_VALUE(
        bearer_context_modification_response,
        e1ap_bearer_ctxt_mng->handle_bearer_context_modification_request(bearer_context_modification_request));

    // Handle BearerContextModificationResponse and fill subsequent UE context modification.
    if (!generate_ue_context_modification_request(
            ue_context_mod_request, bearer_context_modification_response.pdu_session_resource_modified_list)) {
      logger.warning("ue={}: \"{}\" failed to modify bearer at CU-UP", ue_index, name());
      CORO_EARLY_RETURN(false);
    }

    bearer_context_modification_request = {};
  }

  {
    // Prepare UE Context Modification Request and call F1 notifier.
    ue_context_mod_request.ue_index = ue_index;
    // Add the ongoing location measurements of the UE. The UE releases its measurement gaps at the reestablishment
    // (TS 38.331 section 5.3.7.5), so the DU configures them again.
    if (std::optional<byte_buffer> location_meas_info = rrc_ue->get_packed_location_meas_info()) {
      ue_context_mod_request.cu_to_du_rrc_info.emplace().ie_exts.emplace().location_meas_info =
          std::move(location_meas_info);
    }
    if (byte_buffer packed_meas_cfg = rrc_ue->get_packed_meas_config(); !packed_meas_cfg.empty()) {
      if (not ue_context_mod_request.cu_to_du_rrc_info.has_value()) {
        ue_context_mod_request.cu_to_du_rrc_info.emplace();
      }
      ue_context_mod_request.cu_to_du_rrc_info->meas_cfg = std::move(packed_meas_cfg);
    }
    ue_context_mod_request.serving_cell_mo = rrc_ue->get_serving_cell_mo();

    if ((is_iab_node or iab_bap_address.has_value()) and iab_bap_address.has_value()) {
      ue_context_mod_request.cfg_bap_address = *iab_bap_address;
      f1ap_bh_ch_to_setup bh_ch;
      bh_ch.bh_rlc_ch_id = 1;
      bh_ch.mode         = rlc_mode::am;
      bh_ch.bap_layer_bh_rlc_map_to_add.push_back(
          {.mapping_info_idx = 0, .next_hop_bap_address = *iab_bap_address, .egress_bh_rlc_ch_id = 1});
      ue_context_mod_request.bh_chs_to_be_setup_mod_list.push_back(std::move(bh_ch));
    }

    CORO_AWAIT_VALUE(ue_context_modification_response,
                     f1ap_ue_ctxt_mng.handle_ue_context_modification_request(ue_context_mod_request));

    if (not ue_context_modification_response.success or
        not ue_context_modification_response.bh_chs_failed_to_be_setup_mod_list.empty()) {
      logger.warning("ue={}: \"{}\" failed to modify UE context/BH-RLC at DU", ue_index, name());
      CORO_EARLY_RETURN(false);
    }

    if (not up_resource_mng.get_pdu_sessions().empty()) {
      // Handle UE Context Modification Response.
      if (!generate_bearer_context_modification(bearer_context_modification_request,
                                                bearer_context_modification_response,
                                                ue_context_modification_response,
                                                up_resource_mng,
                                                true)) {
        logger.warning("ue={}: \"{}\" failed to modify UE context at DU", ue_index, name());
        CORO_EARLY_RETURN(false);
      }
    }

    // Store updated cell group config.
    rrc_ue->update_cell_group_config(ue_context_modification_response.du_to_cu_rrc_info.cell_group_cfg.copy());
  }

  // Inform CU-UP about the new TEID for UL F1u traffic.
  if (not up_resource_mng.get_pdu_sessions().empty()) {
    // Add remaining fields to BearerContextModificationRequest.
    bearer_context_modification_request.ue_index = ue_index;

    // Call E1AP procedure and wait for BearerContextModificationResponse.
    CORO_AWAIT_VALUE(
        bearer_context_modification_response,
        e1ap_bearer_ctxt_mng->handle_bearer_context_modification_request(bearer_context_modification_request));

    // Handle BearerContextModificationResponse.
    if (!generate_ue_context_modification_request(
            ue_context_mod_request, bearer_context_modification_response.pdu_session_resource_modified_list)) {
      logger.warning("ue={}: \"{}\" failed to modify bearer at CU-UP", ue_index, name());
      CORO_EARLY_RETURN(false);
    }
  }

  {
    // Prepare RRC Reconfiguration and call RRC UE notifier.
    {
      // Add SRB2 again if the UE had PDU sessions or SRB2 set up (0-DRB IAB-MTs may only have SRB1).
      std::vector<f1ap_srb_to_setup> srbs_to_setup_list;
      const auto                     existing_srbs = rrc_ue->get_srbs();
      if (not up_resource_mng.get_pdu_sessions().empty() or
          std::find(existing_srbs.begin(), existing_srbs.end(), srb_id_t::srb2) != existing_srbs.end()) {
        f1ap_srb_to_setup srb_to_setup = {};
        srb_to_setup.srb_id            = srb_id_t::srb2;
        srbs_to_setup_list.push_back(srb_to_setup);
      }

      // Convert pdu session context.
      std::map<pdu_session_id_t, up_pdu_session_context_update> pdu_sessions_to_setup_list;
      for (const auto& pdu_session_id : up_resource_mng.get_pdu_sessions()) {
        const auto&                   session_ctxt = up_resource_mng.get_pdu_session_context(pdu_session_id);
        up_pdu_session_context_update context_update{
            session_ctxt.id, session_ctxt.type, session_ctxt.ul_ngu_up_tnl_info};
        context_update.drb_to_add = session_ctxt.drbs;

        pdu_sessions_to_setup_list.emplace(pdu_session_id, context_update);
      }

      if (!fill_rrc_reconfig_args(rrc_reconfig_args,
                                  srbs_to_setup_list,
                                  pdu_sessions_to_setup_list,
                                  {} /* No DRB to be removed */,
                                  ue_context_modification_response.du_to_cu_rrc_info,
                                  {},
                                  rrc_ue->generate_meas_config(std::nullopt),
                                  true /* Reestablish SRBs */,
                                  true /* Reestablish DRBs */,
                                  std::nullopt /* don't update keys */,
                                  {},
                                  std::nullopt,
                                  logger)) {
        logger.warning("ue={}: \"{}\" Failed to fill RrcReconfiguration", ue_index, name());
        CORO_EARLY_RETURN(false);
      }

      if ((is_iab_node or iab_bap_address.has_value()) and iab_bap_address.has_value() and iab_topo_mng != nullptr) {
        rrc_bap_config bap_cfg;
        bap_cfg.bap_address               = *iab_bap_address;
        bap_cfg.default_ul_bap_routing_id = rrc_bap_routing_id{iab_topo_mng->donor_bap_address(), 0};
        bap_cfg.default_ul_bh_rlc_channel = 1;
        bap_cfg.flow_ctrl_feedback_type   = rrc_bap_config::flow_ctrl_feedback_type_t::per_bh_rlc_ch;
        rrc_reconfig_args.bap_cfg_r16     = bap_cfg;
      }
    }

    CORO_AWAIT_VALUE(rrc_reconfig_result, rrc_ue->handle_rrc_reconfiguration_request(rrc_reconfig_args));

    // Handle RRC Reconfiguration result.
    if (not rrc_reconfig_result) {
      logger.warning("ue={}: \"{}\" RRC reconfiguration failed", ue_index, name());
      // Notify NGAP to request UE context release from AMF.
      ue_task_sched.schedule_async_task(cu_cp_notifier.handle_ue_context_release(
          {ue_index, {}, ngap_cause_radio_network_t::release_due_to_ngran_generated_reason}));
      CORO_EARLY_RETURN(false);
    }
  }

  // Mark unused DRB IDs as clean after successful re-establishment.
  up_resource_mng.refresh_drb_id_after_key_change();

  // Send a location report if needed.
  loc_mng_handler.handle_location_update(ue_index);

  if (is_iab_node or iab_bap_address.has_value()) {
    cu_cp_notifier.on_iab_reestablishment_complete(ue_index);
  }

  logger.debug("ue={}: \"{}\" finished successfully...", ue_index, name());

  // We are done.
  CORO_RETURN(true);
}

bool reestablishment_context_modification_routine::generate_bearer_context_modification_request_for_new_ul_tnl()
{
  bearer_context_modification_request.ue_index                 = ue_index;
  bearer_context_modification_request.new_ul_tnl_info_required = true;

  // Request new UL TNL info for all DRBs.
  std::vector<pdu_session_id_t>          pdu_session_ids              = up_resource_mng.get_pdu_sessions();
  e1ap_ng_ran_bearer_context_mod_request ngran_bearer_context_mod_req = {};
  for (const pdu_session_id_t& psi : pdu_session_ids) {
    e1ap_pdu_session_res_to_modify_item pdu_sess_mod_item;
    pdu_sess_mod_item.pdu_session_id = psi;

    const std::map<drb_id_t, up_drb_context>& drbs = up_resource_mng.get_pdu_session_context(psi).drbs;
    for (const std::pair<const drb_id_t, up_drb_context>& drb : drbs) {
      logger.debug("{}, {}: Requesting new UL TNL for DRB", psi, drb.first);
      e1ap_drb_to_modify_item_ng_ran drb_to_mod = {};
      drb_to_mod.drb_id                         = drb.first;
      pdu_sess_mod_item.drb_to_modify_list_ng_ran.emplace(drb_to_mod.drb_id, drb_to_mod);
    }

    ngran_bearer_context_mod_req.pdu_session_res_to_modify_list.emplace(psi, pdu_sess_mod_item);
  }

  bearer_context_modification_request.ng_ran_bearer_context_mod_request = ngran_bearer_context_mod_req;
  return true;
}

bool reestablishment_context_modification_routine::generate_ue_context_modification_request(
    f1ap_ue_context_modification_request& ue_context_mod_req,
    const slotted_id_vector<pdu_session_id_t, e1ap_pdu_session_resource_modified_item>&
        e1ap_pdu_session_resource_modify_list)
{
  for (const auto& e1ap_item : e1ap_pdu_session_resource_modify_list) {
    ngap_pdu_session_resource_modify_response_item item;
    item.pdu_session_id = e1ap_item.pdu_session_id;

    for (const auto& e1ap_drb_item : e1ap_item.drb_modified_list_ng_ran) {
      // Catch implementation limitations.
      if (!e1ap_drb_item.flow_failed_list.empty()) {
        logger.warning("Non-empty QoS flow failed list not supported");
        return false;
      }

      // Verify only a single UL transport info item is present.
      if (e1ap_drb_item.ul_up_transport_params.size() != 1) {
        logger.warning("Multiple UL UP transport items not supported");
        return false;
      }

      item.transfer.qos_flow_add_or_modify_response_list.emplace();

      // Re-establish old flows.
      const up_drb_context& drb_up_context = up_resource_mng.get_drb_context(e1ap_drb_item.drb_id);

      for (const auto& flow : drb_up_context.qos_flows) {
        qos_flow_add_or_mod_response_item qos_flow;
        qos_flow.qos_flow_id = flow.first;
        item.transfer.qos_flow_add_or_modify_response_list.value().emplace(qos_flow.qos_flow_id, qos_flow);
      }

      // Fill UE context modification for DU.
      {
        f1ap_drb_to_modify drb_modified_item;
        drb_modified_item.drb_id = e1ap_drb_item.drb_id;

        // Add up tnl info.
        for (const auto& ul_up_transport_param : e1ap_drb_item.ul_up_transport_params) {
          drb_modified_item.uluptnl_info_list.push_back(ul_up_transport_param.up_tnl_info);
        }

        ue_context_mod_req.drbs_to_be_modified_list.push_back(drb_modified_item);
      }
    }

    // Fail on any DRB that fails to be setup.
    if (!e1ap_item.drb_failed_list_ng_ran.empty()) {
      logger.warning("Non-empty DRB failed list not supported");
      return false;
    }
  }

  return true;
}

bool reestablishment_context_modification_routine::generate_bearer_context_modification(
    e1ap_bearer_context_modification_request&        bearer_ctxt_mod_req,
    const e1ap_bearer_context_modification_response& bearer_ctxt_mod_resp,
    const f1ap_ue_context_modification_response&     ue_context_modification_resp,
    up_resource_manager&                             up_resource_manager,
    bool                                             reestablish_pdcp)
{
  // Fail procedure if (single) DRB couldn't be setup.
  if (!ue_context_modification_resp.drbs_failed_to_be_setup_list.empty()) {
    logger.warning("Couldn't setup {} DRBs at DU", ue_context_modification_resp.drbs_failed_to_be_setup_list.size());
    return false;
  }

  // Fail procedure if (single) DRB couldn't be modified.
  if (!ue_context_modification_resp.drbs_failed_to_be_modified_list.empty()) {
    logger.warning("Couldn't modify {} DRBs at DU",
                   ue_context_modification_resp.drbs_failed_to_be_modified_list.size());
    return false;
  }

  // Fill security info.
  bearer_ctxt_mod_req.security_info.emplace();
  bearer_ctxt_mod_req.security_info->security_algorithm.ciphering_algo                 = security_cfg.cipher_algo;
  bearer_ctxt_mod_req.security_info->security_algorithm.integrity_protection_algorithm = security_cfg.integ_algo;
  auto k_enc_buffer = byte_buffer::create(security_cfg.k_enc);
  if (not k_enc_buffer.has_value()) {
    logger.warning("Unable to allocate byte_buffer");
    return false;
  }
  bearer_ctxt_mod_req.security_info->up_security_key.encryption_key = std::move(k_enc_buffer.value());
  if (security_cfg.k_int.has_value()) {
    auto k_int_buffer = byte_buffer::create(security_cfg.k_int.value());
    if (not k_int_buffer.has_value()) {
      logger.warning("Unable to allocate byte_buffer");
      return false;
    }
    bearer_ctxt_mod_req.security_info->up_security_key.integrity_protection_key = std::move(k_int_buffer.value());
  }

  // Fill NG-RAN specific info.
  e1ap_ng_ran_bearer_context_mod_request& e1ap_bearer_context_mod =
      bearer_ctxt_mod_req.ng_ran_bearer_context_mod_request.emplace();

  /// Iterate over all PDU sessions to be updated and match the containing DRBs.
  for (const auto& pdu_session : bearer_ctxt_mod_resp.pdu_session_resource_modified_list) {
    // The modifications are only for this PDU session.
    e1ap_pdu_session_res_to_modify_item e1ap_mod_item;
    e1ap_mod_item.pdu_session_id = pdu_session.pdu_session_id;

    for (const auto& drb_item : ue_context_modification_resp.drbs_modified_list) {
      // Only include the DRB if it belongs to the this session.
      if (pdu_session.drb_modified_list_ng_ran.contains(drb_item.drb_id)) {
        // DRB belongs to this PDU session.
        e1ap_drb_to_modify_item_ng_ran e1ap_drb_item;
        e1ap_drb_item.drb_id = drb_item.drb_id;

        for (const auto& dl_up_tnl_info : drb_item.dluptnl_info_list) {
          e1ap_up_params_item e1ap_dl_up_param;
          e1ap_dl_up_param.up_tnl_info   = dl_up_tnl_info;
          e1ap_dl_up_param.cell_group_id = 0; // TODO: Remove hardcoded value

          e1ap_drb_item.dl_up_params.push_back(e1ap_dl_up_param);
        }

        if (reestablish_pdcp) {
          const up_drb_context& drb_ctxt = up_resource_manager.get_drb_context(drb_item.drb_id);
          e1ap_drb_item.pdcp_cfg.emplace();
          fill_e1ap_drb_pdcp_config(e1ap_drb_item.pdcp_cfg.value(), drb_ctxt.pdcp_cfg);
          e1ap_drb_item.pdcp_cfg->pdcp_reest = true;
        }
        e1ap_mod_item.drb_to_modify_list_ng_ran.emplace(drb_item.drb_id, e1ap_drb_item);
      }
    }
    e1ap_bearer_context_mod.pdu_session_res_to_modify_list.emplace(e1ap_mod_item.pdu_session_id, e1ap_mod_item);
  }

  return true;
}
