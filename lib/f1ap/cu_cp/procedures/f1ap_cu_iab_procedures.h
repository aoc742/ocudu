// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "cu_cp/procedures/f1ap_cu_event_manager.h"
#include "ocudu/f1ap/common/f1ap_iab_types.h"
#include "ocudu/f1ap/cu_cp/f1ap_configuration.h"
#include "ocudu/f1ap/f1ap_message_notifier.h"
#include "ocudu/support/async/async_task.h"

namespace ocudu::ocucp {

/// CU-initiated F1AP IAB TNL Address Allocation procedure (proc 34, TS 38.473 section 8.14.1).
class f1ap_cu_iab_tnl_address_allocation_procedure
{
public:
  f1ap_cu_iab_tnl_address_allocation_procedure(const f1ap_configuration&          f1ap_cfg_,
                                               const f1ap_iab_tnl_address_request& req_,
                                               f1ap_message_notifier&              tx_notif_,
                                               f1ap_event_manager&                 ev_mng_,
                                               ocudulog::basic_logger&             logger_);

  void operator()(coro_context<async_task<f1ap_iab_tnl_address_response>>& ctx);

  static const char* name() { return "IAB TNL Address Allocation Procedure"; }

private:
  const f1ap_configuration&          f1ap_cfg;
  const f1ap_iab_tnl_address_request request;
  f1ap_message_notifier&             tx_notifier;
  f1ap_event_manager&                ev_mng;
  ocudulog::basic_logger&            logger;
  f1ap_transaction                   transaction;
};

/// CU-initiated F1AP BAP Mapping Configuration procedure (proc 32, TS 38.473 section 8.14.2).
class f1ap_cu_bap_mapping_configuration_procedure
{
public:
  f1ap_cu_bap_mapping_configuration_procedure(const f1ap_configuration&                    f1ap_cfg_,
                                              const f1ap_bap_mapping_configuration_request& req_,
                                              f1ap_message_notifier&                        tx_notif_,
                                              f1ap_event_manager&                           ev_mng_,
                                              ocudulog::basic_logger&                       logger_);

  void operator()(coro_context<async_task<f1ap_bap_mapping_configuration_response>>& ctx);

  static const char* name() { return "BAP Mapping Configuration Procedure"; }

private:
  const f1ap_configuration&                    f1ap_cfg;
  const f1ap_bap_mapping_configuration_request request;
  f1ap_message_notifier&                       tx_notifier;
  f1ap_event_manager&                          ev_mng;
  ocudulog::basic_logger&                      logger;
  f1ap_transaction                             transaction;
};

/// CU-initiated F1AP IAB UP Configuration Update procedure (proc 35, TS 38.473 section 8.14.3).
class f1ap_cu_iab_up_configuration_update_procedure
{
public:
  f1ap_cu_iab_up_configuration_update_procedure(const f1ap_configuration&                        f1ap_cfg_,
                                                const f1ap_iab_up_configuration_update_request& req_,
                                                f1ap_message_notifier&                            tx_notif_,
                                                f1ap_event_manager&                               ev_mng_,
                                                ocudulog::basic_logger&                           logger_);

  void operator()(coro_context<async_task<f1ap_iab_up_configuration_update_response>>& ctx);

  static const char* name() { return "IAB UP Configuration Update Procedure"; }

private:
  const f1ap_configuration&                        f1ap_cfg;
  const f1ap_iab_up_configuration_update_request request;
  f1ap_message_notifier&                           tx_notifier;
  f1ap_event_manager&                              ev_mng;
  ocudulog::basic_logger&                          logger;
  f1ap_transaction                                 transaction;
};

/// CU-initiated F1AP GNB-DU Resource Configuration procedure (proc 33, TS 38.473).
class f1ap_cu_gnb_du_resource_configuration_procedure
{
public:
  f1ap_cu_gnb_du_resource_configuration_procedure(const f1ap_configuration&                 f1ap_cfg_,
                                                  const f1ap_gnb_du_resource_config_request& req_,
                                                  f1ap_message_notifier&                    tx_notif_,
                                                  f1ap_event_manager&                       ev_mng_,
                                                  ocudulog::basic_logger&                   logger_);

  void operator()(coro_context<async_task<f1ap_gnb_du_resource_config_response>>& ctx);

  static const char* name() { return "GNB-DU Resource Configuration Procedure"; }

private:
  const f1ap_configuration&                 f1ap_cfg;
  const f1ap_gnb_du_resource_config_request request;
  f1ap_message_notifier&                    tx_notifier;
  f1ap_event_manager&                       ev_mng;
  ocudulog::basic_logger&                   logger;
  f1ap_transaction                          transaction;
};

} // namespace ocudu::ocucp
