// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "f1ap_cu_iab_procedures.h"
#include "asn1_helpers.h"
#include "ocudu/asn1/f1ap/common.h"
#include "ocudu/asn1/f1ap/f1ap_pdu_contents.h"
#include "ocudu/f1ap/f1ap_message.h"

using namespace ocudu;
using namespace ocudu::ocucp;
using namespace asn1::f1ap;

f1ap_cu_iab_tnl_address_allocation_procedure::f1ap_cu_iab_tnl_address_allocation_procedure(
    const f1ap_configuration&           f1ap_cfg_,
    const f1ap_iab_tnl_address_request& req_,
    f1ap_message_notifier&              tx_notif_,
    f1ap_event_manager&                 ev_mng_,
    ocudulog::basic_logger&             logger_) :
  f1ap_cfg(f1ap_cfg_), request(req_), tx_notifier(tx_notif_), ev_mng(ev_mng_), logger(logger_)
{
}

void f1ap_cu_iab_tnl_address_allocation_procedure::operator()(
    coro_context<async_task<f1ap_iab_tnl_address_response>>& ctx)
{
  CORO_BEGIN(ctx);

  transaction = ev_mng.transactions.create_transaction(f1ap_cfg.proc_timeout);
  if (transaction.aborted()) {
    CORO_EARLY_RETURN(f1ap_iab_tnl_address_response{});
  }

  {
    f1ap_message msg;
    msg.pdu.set_init_msg().load_info_obj(ASN1_F1AP_ID_IAB_TNL_ADDRESS_ALLOC);
    auto& req           = msg.pdu.init_msg().value.iab_tnl_address_request();
    req->transaction_id = transaction.id();
    fill_asn1_iab_tnl_address_request(*req, request);
    tx_notifier.on_new_message(msg);
  }

  CORO_AWAIT(transaction);

  if (transaction.aborted()) {
    logger.warning("\"{}\": timed out or aborted", name());
    CORO_EARLY_RETURN(f1ap_iab_tnl_address_response{});
  }

  const auto& resp = transaction.response();
  if (resp.has_value() and
      resp.value().value.type().value == f1ap_elem_procs_o::successful_outcome_c::types_opts::iab_tnl_address_resp) {
    CORO_EARLY_RETURN(asn1_to_iab_tnl_address_response(*resp.value().value.iab_tnl_address_resp()));
  }

  f1ap_iab_tnl_address_response fail{};
  if (not resp.has_value() and
      resp.error().value.type().value == f1ap_elem_procs_o::unsuccessful_outcome_c::types_opts::iab_tnl_address_fail) {
    fail.cause = asn1_to_cause(resp.error().value.iab_tnl_address_fail()->cause);
  }
  CORO_RETURN(fail);
}

f1ap_cu_bap_mapping_configuration_procedure::f1ap_cu_bap_mapping_configuration_procedure(
    const f1ap_configuration&                     f1ap_cfg_,
    const f1ap_bap_mapping_configuration_request& req_,
    f1ap_message_notifier&                        tx_notif_,
    f1ap_event_manager&                           ev_mng_,
    ocudulog::basic_logger&                       logger_) :
  f1ap_cfg(f1ap_cfg_), request(req_), tx_notifier(tx_notif_), ev_mng(ev_mng_), logger(logger_)
{
}

void f1ap_cu_bap_mapping_configuration_procedure::operator()(
    coro_context<async_task<f1ap_bap_mapping_configuration_response>>& ctx)
{
  CORO_BEGIN(ctx);

  transaction = ev_mng.transactions.create_transaction(f1ap_cfg.proc_timeout);
  if (transaction.aborted()) {
    CORO_EARLY_RETURN(f1ap_bap_mapping_configuration_response{});
  }

  {
    f1ap_message msg;
    msg.pdu.set_init_msg().load_info_obj(ASN1_F1AP_ID_BAP_MAP_CFG);
    auto& req           = msg.pdu.init_msg().value.bap_map_cfg();
    req->transaction_id = transaction.id();
    fill_asn1_bap_map_cfg_request(*req, request);
    tx_notifier.on_new_message(msg);
  }

  CORO_AWAIT(transaction);

  if (transaction.aborted()) {
    logger.warning("\"{}\": timed out or aborted", name());
    CORO_EARLY_RETURN(f1ap_bap_mapping_configuration_response{});
  }

  const auto& resp = transaction.response();
  if (resp.has_value() and
      resp.value().value.type().value == f1ap_elem_procs_o::successful_outcome_c::types_opts::bap_map_cfg_ack) {
    CORO_EARLY_RETURN(f1ap_bap_mapping_configuration_response{true, std::nullopt});
  }

  f1ap_bap_mapping_configuration_response fail{};
  if (not resp.has_value() and
      resp.error().value.type().value == f1ap_elem_procs_o::unsuccessful_outcome_c::types_opts::bap_map_cfg_fail) {
    fail.cause = asn1_to_cause(resp.error().value.bap_map_cfg_fail()->cause);
  }
  CORO_RETURN(fail);
}

f1ap_cu_iab_up_configuration_update_procedure::f1ap_cu_iab_up_configuration_update_procedure(
    const f1ap_configuration&                         f1ap_cfg_,
    const f1ap_iab_up_configuration_update_request& req_,
    f1ap_message_notifier&                            tx_notif_,
    f1ap_event_manager&                               ev_mng_,
    ocudulog::basic_logger&                           logger_) :
  f1ap_cfg(f1ap_cfg_), request(req_), tx_notifier(tx_notif_), ev_mng(ev_mng_), logger(logger_)
{
}

void f1ap_cu_iab_up_configuration_update_procedure::operator()(
    coro_context<async_task<f1ap_iab_up_configuration_update_response>>& ctx)
{
  CORO_BEGIN(ctx);

  transaction = ev_mng.transactions.create_transaction(f1ap_cfg.proc_timeout);
  if (transaction.aborted()) {
    CORO_EARLY_RETURN(f1ap_iab_up_configuration_update_response{});
  }

  {
    f1ap_message msg;
    msg.pdu.set_init_msg().load_info_obj(ASN1_F1AP_ID_IAB_UP_CFG_UPD);
    auto& req           = msg.pdu.init_msg().value.iab_up_cfg_upd_request();
    req->transaction_id = transaction.id();
    fill_asn1_iab_up_cfg_upd_request(*req, request);
    tx_notifier.on_new_message(msg);
  }

  CORO_AWAIT(transaction);

  if (transaction.aborted()) {
    logger.warning("\"{}\": timed out or aborted", name());
    CORO_EARLY_RETURN(f1ap_iab_up_configuration_update_response{});
  }

  const auto& resp = transaction.response();
  if (resp.has_value() and
      resp.value().value.type().value == f1ap_elem_procs_o::successful_outcome_c::types_opts::iab_up_cfg_upd_resp) {
    CORO_EARLY_RETURN(asn1_to_iab_up_cfg_upd_response(*resp.value().value.iab_up_cfg_upd_resp()));
  }

  f1ap_iab_up_configuration_update_response fail{};
  if (not resp.has_value() and
      resp.error().value.type().value == f1ap_elem_procs_o::unsuccessful_outcome_c::types_opts::iab_up_cfg_upd_fail) {
    fail.cause = asn1_to_cause(resp.error().value.iab_up_cfg_upd_fail()->cause);
  }
  CORO_RETURN(fail);
}

f1ap_cu_gnb_du_resource_configuration_procedure::f1ap_cu_gnb_du_resource_configuration_procedure(
    const f1ap_configuration&                 f1ap_cfg_,
    const f1ap_gnb_du_resource_config_request& req_,
    f1ap_message_notifier&                    tx_notif_,
    f1ap_event_manager&                       ev_mng_,
    ocudulog::basic_logger&                   logger_) :
  f1ap_cfg(f1ap_cfg_), request(req_), tx_notifier(tx_notif_), ev_mng(ev_mng_), logger(logger_)
{
}

void f1ap_cu_gnb_du_resource_configuration_procedure::operator()(
    coro_context<async_task<f1ap_gnb_du_resource_config_response>>& ctx)
{
  CORO_BEGIN(ctx);

  transaction = ev_mng.transactions.create_transaction(f1ap_cfg.proc_timeout);
  if (transaction.aborted()) {
    CORO_EARLY_RETURN(f1ap_gnb_du_resource_config_response{});
  }

  {
    f1ap_message msg;
    msg.pdu.set_init_msg().load_info_obj(ASN1_F1AP_ID_GNB_DU_RES_CFG);
    auto& req           = msg.pdu.init_msg().value.gnb_du_res_cfg();
    req->transaction_id = transaction.id();
    fill_asn1_gnb_du_res_cfg(*req, request);
    tx_notifier.on_new_message(msg);
  }

  CORO_AWAIT(transaction);

  if (transaction.aborted()) {
    logger.warning("\"{}\": timed out or aborted", name());
    CORO_EARLY_RETURN(f1ap_gnb_du_resource_config_response{});
  }

  const auto& resp = transaction.response();
  if (resp.has_value() and
      resp.value().value.type().value == f1ap_elem_procs_o::successful_outcome_c::types_opts::gnb_du_res_cfg_ack) {
    CORO_EARLY_RETURN(f1ap_gnb_du_resource_config_response{true, std::nullopt});
  }

  f1ap_gnb_du_resource_config_response fail{};
  if (not resp.has_value() and
      resp.error().value.type().value == f1ap_elem_procs_o::unsuccessful_outcome_c::types_opts::gnb_du_res_cfg_fail) {
    fail.cause = asn1_to_cause(resp.error().value.gnb_du_res_cfg_fail()->cause);
  }
  CORO_RETURN(fail);
}
