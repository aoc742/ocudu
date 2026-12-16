// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "e1ap_cu_cp_iab_procedures.h"
#include "common/e1ap_asn1_converters.h"
#include "common/e1ap_asn1_helpers.h"
#include "ocudu/asn1/e1ap/common.h"
#include "ocudu/asn1/e1ap/e1ap_pdu_contents.h"
#include "ocudu/e1ap/common/e1ap_message.h"

using namespace ocudu;
using namespace ocucp;

e1ap_cu_cp_iab_up_tnl_address_update_procedure::e1ap_cu_cp_iab_up_tnl_address_update_procedure(
    const e1ap_configuration&                     e1ap_cfg_,
    const e1ap_iab_up_tnl_address_update_request& request_,
    e1ap_message_notifier&                        pdu_notifier_,
    e1ap_transaction_manager&                     ev_mng_,
    ocudulog::basic_logger&                       logger_) :
  e1ap_cfg(e1ap_cfg_), request(request_), pdu_notifier(pdu_notifier_), ev_mng(ev_mng_), logger(logger_)
{
}

void e1ap_cu_cp_iab_up_tnl_address_update_procedure::operator()(
    coro_context<async_task<e1ap_iab_up_tnl_address_update_response>>& ctx)
{
  CORO_BEGIN(ctx);

  transaction = ev_mng.transactions.create_transaction(e1ap_cfg.proc_timeout);
  if (transaction.aborted()) {
    CORO_EARLY_RETURN(e1ap_iab_up_tnl_address_update_response{});
  }

  {
    e1ap_message msg;
    msg.pdu.set_init_msg().load_info_obj(ASN1_E1AP_ID_I_AB_UP_TNL_ADDRESS_UPD);
    auto& req           = msg.pdu.init_msg().value.iab_up_tnl_address_upd();
    req->transaction_id = transaction.id();
    fill_asn1_iab_up_tnl_address_update_request(*req, request);
    pdu_notifier.on_new_message(msg);
  }

  CORO_AWAIT(transaction);

  if (transaction.aborted()) {
    logger.warning("\"{}\": timed out or aborted", name());
    CORO_EARLY_RETURN(e1ap_iab_up_tnl_address_update_response{});
  }

  const auto& resp = transaction.response();
  if (resp.has_value() and
      resp.value().value.type().value ==
          asn1::e1ap::e1ap_elem_procs_o::successful_outcome_c::types_opts::iab_up_tnl_address_upd_ack) {
    CORO_EARLY_RETURN(asn1_to_e1ap_iab_up_tnl_address_update_ack(*resp.value().value.iab_up_tnl_address_upd_ack()));
  }

  e1ap_iab_up_tnl_address_update_response fail{};
  if (not resp.has_value() and
      resp.error().value.type().value ==
          asn1::e1ap::e1ap_elem_procs_o::unsuccessful_outcome_c::types_opts::iab_up_tnl_address_upd_fail) {
    fail.cause = asn1_to_cause(resp.error().value.iab_up_tnl_address_upd_fail()->cause);
  }
  CORO_RETURN(fail);
}
