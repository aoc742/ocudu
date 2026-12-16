// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "cu_cp/procedures/e1ap_transaction_manager.h"
#include "ocudu/e1ap/common/e1ap_common.h"
#include "ocudu/e1ap/common/e1ap_iab_types.h"
#include "ocudu/e1ap/cu_cp/e1ap_configuration.h"
#include "ocudu/ocudulog/logger.h"
#include "ocudu/support/async/async_task.h"

namespace ocudu::ocucp {

/// Handle the CU-CP initiated IAB-UPTNLAddressUpdate procedure (proc 24, TS 37.483).
class e1ap_cu_cp_iab_up_tnl_address_update_procedure
{
public:
  e1ap_cu_cp_iab_up_tnl_address_update_procedure(const e1ap_configuration&                     e1ap_cfg_,
                                                   const e1ap_iab_up_tnl_address_update_request& request_,
                                                   e1ap_message_notifier&                        pdu_notifier_,
                                                   e1ap_transaction_manager&                     ev_mng_,
                                                   ocudulog::basic_logger&                       logger_);

  void operator()(coro_context<async_task<e1ap_iab_up_tnl_address_update_response>>& ctx);

  static const char* name() { return "IAB-UPTNLAddressUpdate Procedure"; }

private:
  const e1ap_configuration                     e1ap_cfg;
  const e1ap_iab_up_tnl_address_update_request request;
  e1ap_message_notifier&                       pdu_notifier;
  e1ap_transaction_manager&                    ev_mng;
  ocudulog::basic_logger&                      logger;

  e1ap_transaction transaction;
};

} // namespace ocudu::ocucp
