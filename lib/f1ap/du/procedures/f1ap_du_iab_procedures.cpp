// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "f1ap_du_iab_procedures.h"
#include "../../asn1_helpers.h"
#include "ocudu/asn1/f1ap/common.h"
#include "ocudu/asn1/f1ap/f1ap_pdu_contents.h"
#include "ocudu/f1ap/f1ap_message.h"

using namespace ocudu;
using namespace ocudu::odu;
using namespace asn1::f1ap;

f1ap_du_iab_tnl_address_allocation_responder::f1ap_du_iab_tnl_address_allocation_responder(
    const asn1::f1ap::iab_tnl_address_request_s& msg_,
    f1ap_du_configurator&                         du_mng_,
    f1ap_message_notifier&                        cu_notif_) :
  msg(msg_), du_mng(du_mng_), cu_notifier(cu_notif_)
{
}

void f1ap_du_iab_tnl_address_allocation_responder::operator()(coro_context<async_task<void>>& ctx)
{
  CORO_BEGIN(ctx);

  CORO_AWAIT_VALUE(du_resp, du_mng.request_iab_tnl_address_allocation(asn1_to_iab_tnl_address_request(*msg)));

  {
    f1ap_message resp_msg;
    if (du_resp.success) {
      resp_msg.pdu.set_successful_outcome().load_info_obj(ASN1_F1AP_ID_IAB_TNL_ADDRESS_ALLOC);
      auto& resp           = resp_msg.pdu.successful_outcome().value.iab_tnl_address_resp();
      resp->transaction_id = msg->transaction_id;
      fill_asn1_iab_tnl_address_response(*resp, du_resp);
    } else {
      resp_msg.pdu.set_unsuccessful_outcome().load_info_obj(ASN1_F1AP_ID_IAB_TNL_ADDRESS_ALLOC);
      auto& fail           = resp_msg.pdu.unsuccessful_outcome().value.iab_tnl_address_fail();
      fail->transaction_id = msg->transaction_id;
      fail->cause = du_resp.cause.has_value() ? cause_to_asn1(*du_resp.cause) : cause_to_asn1(f1ap_cause_transport_t::unspecified);
    }
    cu_notifier.on_new_message(resp_msg);
  }

  CORO_RETURN();
}

f1ap_du_iab_tnl_address_allocation_procedure::f1ap_du_iab_tnl_address_allocation_procedure(
    const f1ap_iab_tnl_address_request& req_,
    f1ap_message_notifier&              cu_notif_,
    f1ap_event_manager&                 ev_mng_) :
  request(req_), cu_notifier(cu_notif_), ev_mng(ev_mng_)
{
}

void f1ap_du_iab_tnl_address_allocation_procedure::operator()(
    coro_context<async_task<f1ap_iab_tnl_address_response>>& ctx)
{
  CORO_BEGIN(ctx);

  transaction = ev_mng.transactions.create_transaction(std::chrono::milliseconds{3000});
  if (transaction.aborted()) {
    CORO_EARLY_RETURN(f1ap_iab_tnl_address_response{});
  }

  {
    f1ap_message msg;
    msg.pdu.set_init_msg().load_info_obj(ASN1_F1AP_ID_IAB_TNL_ADDRESS_ALLOC);
    auto& req           = msg.pdu.init_msg().value.iab_tnl_address_request();
    req->transaction_id = transaction.id();
    fill_asn1_iab_tnl_address_request(*req, request);
    cu_notifier.on_new_message(msg);
  }

  CORO_AWAIT(transaction);

  if (transaction.aborted()) {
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

f1ap_du_bap_mapping_configuration_responder::f1ap_du_bap_mapping_configuration_responder(
    const asn1::f1ap::bap_map_cfg_s& msg_,
    f1ap_du_configurator&            du_mng_,
    f1ap_message_notifier&           cu_notif_) :
  msg(msg_), du_mng(du_mng_), cu_notifier(cu_notif_)
{
}

void f1ap_du_bap_mapping_configuration_responder::operator()(coro_context<async_task<void>>& ctx)
{
  CORO_BEGIN(ctx);

  CORO_AWAIT_VALUE(du_resp, du_mng.request_bap_mapping_configuration(asn1_to_bap_map_cfg_request(*msg)));

  {
    f1ap_message resp_msg;
    if (du_resp.success) {
      resp_msg.pdu.set_successful_outcome().load_info_obj(ASN1_F1AP_ID_BAP_MAP_CFG);
      auto& ack           = resp_msg.pdu.successful_outcome().value.bap_map_cfg_ack();
      ack->transaction_id = msg->transaction_id;
    } else {
      resp_msg.pdu.set_unsuccessful_outcome().load_info_obj(ASN1_F1AP_ID_BAP_MAP_CFG);
      auto& fail           = resp_msg.pdu.unsuccessful_outcome().value.bap_map_cfg_fail();
      fail->transaction_id = msg->transaction_id;
      fail->cause = du_resp.cause.has_value() ? cause_to_asn1(*du_resp.cause) : cause_to_asn1(cause_misc_t::unspecified);
    }
    cu_notifier.on_new_message(resp_msg);
  }

  CORO_RETURN();
}

f1ap_du_iab_up_configuration_update_responder::f1ap_du_iab_up_configuration_update_responder(
    const asn1::f1ap::iab_up_cfg_upd_request_s& msg_,
    f1ap_du_configurator&                       du_mng_,
    f1ap_message_notifier&                      cu_notif_) :
  msg(msg_), du_mng(du_mng_), cu_notifier(cu_notif_)
{
}

void f1ap_du_iab_up_configuration_update_responder::operator()(coro_context<async_task<void>>& ctx)
{
  CORO_BEGIN(ctx);

  CORO_AWAIT_VALUE(du_resp, du_mng.request_iab_up_configuration_update(asn1_to_iab_up_cfg_upd_request(*msg)));

  {
    f1ap_message resp_msg;
    if (du_resp.success) {
      resp_msg.pdu.set_successful_outcome().load_info_obj(ASN1_F1AP_ID_IAB_UP_CFG_UPD);
      auto& resp           = resp_msg.pdu.successful_outcome().value.iab_up_cfg_upd_resp();
      resp->transaction_id = msg->transaction_id;
      fill_asn1_iab_up_cfg_upd_response(*resp, du_resp);
    } else {
      resp_msg.pdu.set_unsuccessful_outcome().load_info_obj(ASN1_F1AP_ID_IAB_UP_CFG_UPD);
      auto& fail           = resp_msg.pdu.unsuccessful_outcome().value.iab_up_cfg_upd_fail();
      fail->transaction_id = msg->transaction_id;
      fail->cause = du_resp.cause.has_value() ? cause_to_asn1(*du_resp.cause) : cause_to_asn1(f1ap_cause_transport_t::unspecified);
    }
    cu_notifier.on_new_message(resp_msg);
  }

  CORO_RETURN();
}

f1ap_du_iab_up_configuration_update_procedure::f1ap_du_iab_up_configuration_update_procedure(
    const f1ap_iab_up_configuration_update_request& req_,
    f1ap_message_notifier&                          cu_notif_,
    f1ap_event_manager&                             ev_mng_) :
  request(req_), cu_notifier(cu_notif_), ev_mng(ev_mng_)
{
}

void f1ap_du_iab_up_configuration_update_procedure::operator()(
    coro_context<async_task<f1ap_iab_up_configuration_update_response>>& ctx)
{
  CORO_BEGIN(ctx);

  transaction = ev_mng.transactions.create_transaction(std::chrono::milliseconds{3000});
  if (transaction.aborted()) {
    CORO_EARLY_RETURN(f1ap_iab_up_configuration_update_response{});
  }

  {
    f1ap_message msg;
    msg.pdu.set_init_msg().load_info_obj(ASN1_F1AP_ID_IAB_UP_CFG_UPD);
    auto& req           = msg.pdu.init_msg().value.iab_up_cfg_upd_request();
    req->transaction_id = transaction.id();
    fill_asn1_iab_up_cfg_upd_request(*req, request);
    cu_notifier.on_new_message(msg);
  }

  CORO_AWAIT(transaction);

  if (transaction.aborted()) {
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

f1ap_du_gnb_du_resource_configuration_responder::f1ap_du_gnb_du_resource_configuration_responder(
    const asn1::f1ap::gnb_du_res_cfg_s& msg_,
    f1ap_du_configurator&               du_mng_,
    f1ap_message_notifier&              cu_notif_) :
  msg(msg_), du_mng(du_mng_), cu_notifier(cu_notif_)
{
}

void f1ap_du_gnb_du_resource_configuration_responder::operator()(coro_context<async_task<void>>& ctx)
{
  CORO_BEGIN(ctx);

  CORO_AWAIT_VALUE(du_resp, du_mng.request_gnb_du_resource_configuration(asn1_to_gnb_du_res_cfg(*msg)));

  {
    f1ap_message resp_msg;
    if (du_resp.success) {
      resp_msg.pdu.set_successful_outcome().load_info_obj(ASN1_F1AP_ID_GNB_DU_RES_CFG);
      auto& ack           = resp_msg.pdu.successful_outcome().value.gnb_du_res_cfg_ack();
      ack->transaction_id = msg->transaction_id;
    } else {
      resp_msg.pdu.set_unsuccessful_outcome().load_info_obj(ASN1_F1AP_ID_GNB_DU_RES_CFG);
      auto& fail           = resp_msg.pdu.unsuccessful_outcome().value.gnb_du_res_cfg_fail();
      fail->transaction_id = msg->transaction_id;
      fail->cause =
          du_resp.cause.has_value() ? cause_to_asn1(*du_resp.cause) : cause_to_asn1(f1ap_cause_transport_t::unspecified);
    }
    cu_notifier.on_new_message(resp_msg);
  }

  CORO_RETURN();
}
