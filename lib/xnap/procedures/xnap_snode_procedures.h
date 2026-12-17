// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "../xnap_tx_pdu_notifier_with_log.h"
#include "ocudu/asn1/xnap/xnap_pdu_contents.h"
#include "ocudu/ocudulog/logger.h"
#include "ocudu/support/async/async_task.h"
#include "ocudu/support/async/protocol_transaction_manager.h"
#include "ocudu/xnap/xnap.h"
#include "ocudu/xnap/xnap_configuration.h"
#include "ocudu/xnap/xnap_message.h"
#include "ocudu/xnap/xnap_snode.h"

namespace ocudu::ocucp {

using xnap_snode_add_event_source = protocol_transaction_event_source<asn1::xnap::sn_ode_addition_request_ack_s,
                                                                      asn1::xnap::sn_ode_addition_request_reject_s>;

using xnap_snode_mod_event_source = protocol_transaction_event_source<asn1::xnap::sn_ode_mod_request_ack_s,
                                                                      asn1::xnap::sn_ode_mod_request_reject_s>;

using xnap_snode_rel_event_source = protocol_transaction_event_source<asn1::xnap::sn_ode_release_request_ack_s,
                                                                      asn1::xnap::sn_ode_release_reject_s>;

/// ASN.1 <-> common struct helpers for XnAP S-Node & RRCTransfer procedures (Procs 7, 8, 9, 11, 15, 40, 42).
void snode_addition_request_to_asn1(asn1::xnap::sn_ode_addition_request_ies_container& asn1_req,
                                    const xnap_snode_addition_request&               req);
void asn1_to_snode_addition_request(xnap_snode_addition_request&                          req,
                                    const asn1::xnap::sn_ode_addition_request_ies_container& asn1_req);

void snode_addition_response_to_asn1(xnap_message&                       msg,
                                     const xnap_snode_addition_request&  req,
                                     const xnap_snode_addition_response& resp);
void asn1_to_snode_addition_response(xnap_snode_addition_response&                          resp,
                                     const asn1::xnap::sn_ode_addition_request_ack_ies_container& asn1_ack);

void snode_reconfig_complete_to_asn1(asn1::xnap::sn_ode_recfg_complete_ies_container& asn1_msg,
                                     const xnap_snode_reconfig_complete&              msg);
void asn1_to_snode_reconfig_complete(xnap_snode_reconfig_complete&                          msg,
                                     const asn1::xnap::sn_ode_recfg_complete_ies_container& asn1_msg);

void snode_modification_request_to_asn1(asn1::xnap::sn_ode_mod_request_ies_container& asn1_req,
                                        const xnap_snode_modification_request&       req);
void asn1_to_snode_modification_request(xnap_snode_modification_request&                  req,
                                        const asn1::xnap::sn_ode_mod_request_ies_container& asn1_req);

void snode_modification_response_to_asn1(xnap_message&                           msg,
                                         const xnap_snode_modification_request&  req,
                                         const xnap_snode_modification_response& resp);
void asn1_to_snode_modification_response(xnap_snode_modification_response&                      resp,
                                         const asn1::xnap::sn_ode_mod_request_ack_ies_container& asn1_ack);

void snode_release_request_to_asn1(asn1::xnap::sn_ode_release_request_ies_container& asn1_req,
                                   const xnap_snode_release_request&               req);
void asn1_to_snode_release_request(xnap_snode_release_request&                          req,
                                   const asn1::xnap::sn_ode_release_request_ies_container& asn1_req);

void snode_release_response_to_asn1(xnap_message&                      msg,
                                    const xnap_snode_release_request&  req,
                                    const xnap_snode_release_response& resp);
void asn1_to_snode_release_response(xnap_snode_release_response&                          resp,
                                    const asn1::xnap::sn_ode_release_request_ack_ies_container& asn1_ack);

void rrc_transfer_to_asn1(asn1::xnap::rrc_transfer_ies_container& asn1_msg, const xnap_rrc_transfer_msg& msg);
void asn1_to_rrc_transfer(xnap_rrc_transfer_msg& msg, const asn1::xnap::rrc_transfer_ies_container& asn1_msg);

void scg_failure_info_report_to_asn1(asn1::xnap::scg_fail_info_report_ies_container& asn1_msg,
                                     const xnap_scg_failure_info_report&              msg);
void asn1_to_scg_failure_info_report(xnap_scg_failure_info_report&                          msg,
                                     const asn1::xnap::scg_fail_info_report_ies_container& asn1_msg);

void scg_failure_transfer_to_asn1(asn1::xnap::scg_fail_transfer_ies_container& asn1_msg,
                                  const xnap_scg_failure_transfer&              msg);
void asn1_to_scg_failure_transfer(xnap_scg_failure_transfer&                          msg,
                                  const asn1::xnap::scg_fail_transfer_ies_container& asn1_msg);

/// Initiator coroutine for XnAP Proc 7 (SNodeAddition).
class xnap_snode_addition_procedure
{
public:
  xnap_snode_addition_procedure(const xnap_configuration&          xnap_cfg_,
                                const xnap_snode_addition_request& request_,
                                xnap_tx_pdu_notifier_with_logging& tx_notifier_,
                                xnap_snode_add_event_source&       outcome_,
                                ocudulog::basic_logger&            logger_);

  void operator()(coro_context<async_task<xnap_snode_addition_response>>& ctx);

  static const char* name() { return "SNodeAddition"; }

private:
  const xnap_configuration&          xnap_cfg;
  xnap_snode_addition_request        request;
  xnap_tx_pdu_notifier_with_logging& tx_notifier;
  xnap_snode_add_event_source&       outcome;
  ocudulog::basic_logger&            logger;

  protocol_transaction_outcome_observer<asn1::xnap::sn_ode_addition_request_ack_s,
                                        asn1::xnap::sn_ode_addition_request_reject_s>
      transaction_sink;
};

/// Initiator coroutine for XnAP Proc 9 (SNodeModification).
class xnap_snode_modification_procedure
{
public:
  xnap_snode_modification_procedure(const xnap_configuration&              xnap_cfg_,
                                    const xnap_snode_modification_request& request_,
                                    xnap_tx_pdu_notifier_with_logging&     tx_notifier_,
                                    xnap_snode_mod_event_source&           outcome_,
                                    ocudulog::basic_logger&                logger_);

  void operator()(coro_context<async_task<xnap_snode_modification_response>>& ctx);

  static const char* name() { return "SNodeModification"; }

private:
  const xnap_configuration&          xnap_cfg;
  xnap_snode_modification_request    request;
  xnap_tx_pdu_notifier_with_logging& tx_notifier;
  xnap_snode_mod_event_source&       outcome;
  ocudulog::basic_logger&            logger;

  protocol_transaction_outcome_observer<asn1::xnap::sn_ode_mod_request_ack_s,
                                        asn1::xnap::sn_ode_mod_request_reject_s>
      transaction_sink;
};

/// Initiator coroutine for XnAP Proc 11 (SNodeRelease).
class xnap_snode_release_procedure
{
public:
  xnap_snode_release_procedure(const xnap_configuration&         xnap_cfg_,
                               const xnap_snode_release_request& request_,
                               xnap_tx_pdu_notifier_with_logging& tx_notifier_,
                               xnap_snode_rel_event_source&      outcome_,
                               ocudulog::basic_logger&           logger_);

  void operator()(coro_context<async_task<xnap_snode_release_response>>& ctx);

  static const char* name() { return "SNodeRelease"; }

private:
  const xnap_configuration&          xnap_cfg;
  xnap_snode_release_request         request;
  xnap_tx_pdu_notifier_with_logging& tx_notifier;
  xnap_snode_rel_event_source&       outcome;
  ocudulog::basic_logger&            logger;

  protocol_transaction_outcome_observer<asn1::xnap::sn_ode_release_request_ack_s,
                                        asn1::xnap::sn_ode_release_reject_s>
      transaction_sink;
};

} // namespace ocudu::ocucp
