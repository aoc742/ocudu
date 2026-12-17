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
#include "ocudu/xnap/xnap_iab_migration.h"
#include "ocudu/xnap/xnap_message.h"

namespace ocudu::ocucp {

using xnap_iab_migration_mgmt_event_source =
    protocol_transaction_event_source<asn1::xnap::iab_transport_migration_management_resp_s,
                                      asn1::xnap::iab_transport_migration_management_reject_s>;

using xnap_iab_migration_mod_event_source =
    protocol_transaction_event_source<asn1::xnap::iab_transport_migration_mod_resp_s, int>;

using xnap_iab_res_coord_event_source = protocol_transaction_event_source<asn1::xnap::iab_res_coordination_resp_s, int>;

/// ASN.1 <-> common struct helpers for XnAP Procs 44, 45, 46.
void iab_migration_mgmt_request_to_asn1(asn1::xnap::iab_transport_migration_management_request_ies_container& asn1_req,
                                        const xnap_iab_transport_migration_management_request&               req);
void asn1_to_iab_migration_mgmt_request(
    xnap_iab_transport_migration_management_request&                          req,
    const asn1::xnap::iab_transport_migration_management_request_ies_container& asn1_req);

void iab_migration_mgmt_response_to_asn1(xnap_message&                                          msg,
                                         const xnap_iab_transport_migration_management_request& req,
                                         const xnap_iab_transport_migration_management_response& resp);
void asn1_to_iab_migration_mgmt_response(xnap_iab_transport_migration_management_response&               resp,
                                         const asn1::xnap::iab_transport_migration_management_resp_ies_container& asn1_resp);

void iab_migration_mod_request_to_asn1(asn1::xnap::iab_transport_migration_mod_request_ies_container& asn1_req,
                                       const xnap_iab_transport_migration_modification_request&       req);
void asn1_to_iab_migration_mod_request(xnap_iab_transport_migration_modification_request&               req,
                                       const asn1::xnap::iab_transport_migration_mod_request_ies_container& asn1_req);

void iab_migration_mod_response_to_asn1(asn1::xnap::iab_transport_migration_mod_resp_ies_container& asn1_resp,
                                        const xnap_iab_transport_migration_modification_response&   resp);
void asn1_to_iab_migration_mod_response(xnap_iab_transport_migration_modification_response&               resp,
                                        const asn1::xnap::iab_transport_migration_mod_resp_ies_container& asn1_resp);

void iab_res_coord_request_to_asn1(asn1::xnap::iab_res_coordination_request_ies_container& asn1_req,
                                   const xnap_iab_resource_coordination_request&            req);
void asn1_to_iab_res_coord_request(xnap_iab_resource_coordination_request&                    req,
                                   const asn1::xnap::iab_res_coordination_request_ies_container& asn1_req);

void iab_res_coord_response_to_asn1(asn1::xnap::iab_res_coordination_resp_ies_container& asn1_resp,
                                    const xnap_iab_resource_coordination_response&        resp);
void asn1_to_iab_res_coord_response(xnap_iab_resource_coordination_response&                    resp,
                                    const asn1::xnap::iab_res_coordination_resp_ies_container& asn1_resp);

/// Initiator coroutine for XnAP Proc 44 (IABTransportMigrationManagement).
class xnap_iab_transport_migration_management_procedure
{
public:
  xnap_iab_transport_migration_management_procedure(const xnap_configuration&                              xnap_cfg_,
                                                    const xnap_iab_transport_migration_management_request& request_,
                                                    xnap_tx_pdu_notifier_with_logging&                     tx_notifier_,
                                                    xnap_iab_migration_mgmt_event_source&                  outcome_,
                                                    ocudulog::basic_logger&                                logger_);

  void operator()(coro_context<async_task<xnap_iab_transport_migration_management_response>>& ctx);

  static const char* name() { return "IABTransportMigrationManagement"; }

private:
  const xnap_configuration&                              xnap_cfg;
  xnap_iab_transport_migration_management_request        request;
  xnap_tx_pdu_notifier_with_logging&                     tx_notifier;
  xnap_iab_migration_mgmt_event_source&                  outcome;
  ocudulog::basic_logger&                                logger;

  protocol_transaction_outcome_observer<asn1::xnap::iab_transport_migration_management_resp_s,
                                        asn1::xnap::iab_transport_migration_management_reject_s>
      transaction_sink;
};

/// Initiator coroutine for XnAP Proc 45 (IABTransportMigrationModification).
class xnap_iab_transport_migration_modification_procedure
{
public:
  xnap_iab_transport_migration_modification_procedure(const xnap_configuration&                                xnap_cfg_,
                                                      const xnap_iab_transport_migration_modification_request& request_,
                                                      xnap_tx_pdu_notifier_with_logging& tx_notifier_,
                                                      xnap_iab_migration_mod_event_source& outcome_,
                                                      ocudulog::basic_logger&              logger_);

  void operator()(coro_context<async_task<xnap_iab_transport_migration_modification_response>>& ctx);

  static const char* name() { return "IABTransportMigrationModification"; }

private:
  const xnap_configuration&                                xnap_cfg;
  xnap_iab_transport_migration_modification_request        request;
  xnap_tx_pdu_notifier_with_logging&                       tx_notifier;
  xnap_iab_migration_mod_event_source&                     outcome;
  ocudulog::basic_logger&                                  logger;

  protocol_transaction_outcome_observer<asn1::xnap::iab_transport_migration_mod_resp_s, int> transaction_sink;
};

/// Initiator coroutine for XnAP Proc 46 (IABResourceCoordination).
class xnap_iab_resource_coordination_procedure
{
public:
  xnap_iab_resource_coordination_procedure(const xnap_configuration&                     xnap_cfg_,
                                           const xnap_iab_resource_coordination_request& request_,
                                           xnap_tx_pdu_notifier_with_logging&            tx_notifier_,
                                           xnap_iab_res_coord_event_source&              outcome_,
                                           ocudulog::basic_logger&                       logger_);

  void operator()(coro_context<async_task<xnap_iab_resource_coordination_response>>& ctx);

  static const char* name() { return "IABResourceCoordination"; }

private:
  const xnap_configuration&                     xnap_cfg;
  xnap_iab_resource_coordination_request        request;
  xnap_tx_pdu_notifier_with_logging&            tx_notifier;
  xnap_iab_res_coord_event_source&              outcome;
  ocudulog::basic_logger&                       logger;

  protocol_transaction_outcome_observer<asn1::xnap::iab_res_coordination_resp_s, int> transaction_sink;
};

} // namespace ocudu::ocucp
