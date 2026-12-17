// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "f1ap_du_event_manager.h"
#include "ocudu/asn1/f1ap/f1ap_pdu_contents.h"
#include "ocudu/f1ap/common/f1ap_iab_types.h"
#include "ocudu/f1ap/du/f1ap_du.h"
#include "ocudu/f1ap/f1ap_message_notifier.h"
#include "ocudu/support/async/async_task.h"

namespace ocudu::odu {

/// DU responder for CU-initiated IABTNLAddressAllocation (proc 34, TS 38.473).
class f1ap_du_iab_tnl_address_allocation_responder
{
public:
  f1ap_du_iab_tnl_address_allocation_responder(const asn1::f1ap::iab_tnl_address_request_s& msg_,
                                               f1ap_du_configurator&                         du_mng_,
                                               f1ap_message_notifier&                        cu_notif_);

  void operator()(coro_context<async_task<void>>& ctx);

private:
  asn1::f1ap::iab_tnl_address_request_s msg;
  f1ap_du_configurator&                 du_mng;
  f1ap_message_notifier&                cu_notifier;
  f1ap_iab_tnl_address_response         du_resp;
};

/// DU initiator for IABTNLAddressAllocation (proc 34, TS 38.473).
class f1ap_du_iab_tnl_address_allocation_procedure
{
public:
  f1ap_du_iab_tnl_address_allocation_procedure(const f1ap_iab_tnl_address_request& req_,
                                               f1ap_message_notifier&              cu_notif_,
                                               f1ap_event_manager&                 ev_mng_);

  void operator()(coro_context<async_task<f1ap_iab_tnl_address_response>>& ctx);

private:
  f1ap_iab_tnl_address_request request;
  f1ap_message_notifier&       cu_notifier;
  f1ap_event_manager&          ev_mng;
  f1ap_transaction             transaction;
};

/// DU responder for CU-initiated BAPMappingConfiguration (proc 32, TS 38.473).
class f1ap_du_bap_mapping_configuration_responder
{
public:
  f1ap_du_bap_mapping_configuration_responder(const asn1::f1ap::bap_map_cfg_s& msg_,
                                              f1ap_du_configurator&            du_mng_,
                                              f1ap_message_notifier&           cu_notif_);

  void operator()(coro_context<async_task<void>>& ctx);

private:
  asn1::f1ap::bap_map_cfg_s              msg;
  f1ap_du_configurator&                  du_mng;
  f1ap_message_notifier&                 cu_notifier;
  f1ap_bap_mapping_configuration_response du_resp;
};

/// DU responder for CU-initiated IABUPConfigurationUpdate (proc 35, TS 38.473).
class f1ap_du_iab_up_configuration_update_responder
{
public:
  f1ap_du_iab_up_configuration_update_responder(const asn1::f1ap::iab_up_cfg_upd_request_s& msg_,
                                                f1ap_du_configurator&                       du_mng_,
                                                f1ap_message_notifier&                      cu_notif_);

  void operator()(coro_context<async_task<void>>& ctx);

private:
  asn1::f1ap::iab_up_cfg_upd_request_s      msg;
  f1ap_du_configurator&                     du_mng;
  f1ap_message_notifier&                    cu_notifier;
  f1ap_iab_up_configuration_update_response du_resp;
};

/// DU initiator for IABUPConfigurationUpdate (proc 35, TS 38.473).
class f1ap_du_iab_up_configuration_update_procedure
{
public:
  f1ap_du_iab_up_configuration_update_procedure(const f1ap_iab_up_configuration_update_request& req_,
                                                f1ap_message_notifier&                          cu_notif_,
                                                f1ap_event_manager&                             ev_mng_);

  void operator()(coro_context<async_task<f1ap_iab_up_configuration_update_response>>& ctx);

private:
  f1ap_iab_up_configuration_update_request request;
  f1ap_message_notifier&                   cu_notifier;
  f1ap_event_manager&                      ev_mng;
  f1ap_transaction                         transaction;
};

/// DU responder for CU-initiated GNBDUResourceConfiguration (proc 33, TS 38.473).
class f1ap_du_gnb_du_resource_configuration_responder
{
public:
  f1ap_du_gnb_du_resource_configuration_responder(const asn1::f1ap::gnb_du_res_cfg_s& msg_,
                                                  f1ap_du_configurator&               du_mng_,
                                                  f1ap_message_notifier&              cu_notif_);

  void operator()(coro_context<async_task<void>>& ctx);

private:
  asn1::f1ap::gnb_du_res_cfg_s         msg;
  f1ap_du_configurator&                du_mng;
  f1ap_message_notifier&               cu_notifier;
  f1ap_gnb_du_resource_config_response du_resp;
};

} // namespace ocudu::odu
