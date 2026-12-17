// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/cu_up/cu_up_manager.h"
#include "ocudu/e1ap/cu_up/e1ap_cu_up.h"
#include "ocudu/support/async/async_no_op_task.h"

namespace ocudu::ocuup {

/// Adapter between E1AP and CU-UP manager
class e1ap_cu_up_manager_adapter : public e1ap_cu_up_manager_notifier
{
public:
  e1ap_cu_up_manager_adapter() : logger(ocudulog::fetch_basic_logger("CU-UP-E1")) {}

  void connect_cu_up_manager(cu_up_manager_e1ap_interface& cu_up_handler_) { cu_up_handler = &cu_up_handler_; }

  void disconnect() { cu_up_handler = nullptr; }

  // See interface for documentation.
  e1ap_bearer_context_setup_response
  on_bearer_context_setup_request_received(const e1ap_bearer_context_setup_request& msg) override
  {
    if (cu_up_handler == nullptr) {
      logger.warning("Could not handle context setup command, no CU-UP handler present");
      // Return failure to set up bearer context.
      return {};
    }
    return cu_up_handler->handle_bearer_context_setup_request(msg);
  }

  async_task<e1ap_bearer_context_modification_response>
  on_bearer_context_modification_request_received(const e1ap_bearer_context_modification_request& msg) override
  {
    if (cu_up_handler == nullptr) {
      logger.warning("Could not handle context modification command, no CU-UP handler present. ue={}", msg.ue_index);
      // Return failure to modify bearer context.
      return {};
    }
    return cu_up_handler->handle_bearer_context_modification_request(msg);
  }

  async_task<void> on_bearer_context_release_command_received(const e1ap_bearer_context_release_command& msg) override
  {
    if (cu_up_handler == nullptr) {
      logger.warning("Could not handle context release command, no CU-UP handler present. ue={}", msg.ue_index);
      return launch_async([](coro_context<async_task<void>>& ctx) {
        CORO_BEGIN(ctx);
        CORO_RETURN();
      });
    }
    return cu_up_handler->handle_bearer_context_release_command(msg);
  }

  async_task<void> on_e1_reset_received(const e1ap_reset& msg) override
  {
    if (cu_up_handler == nullptr) {
      logger.warning("Could not handle E1 reset, no CU-UP handler present");
      return launch_async([](coro_context<async_task<void>>& ctx) {
        CORO_BEGIN(ctx);
        CORO_RETURN();
      });
    }
    return cu_up_handler->handle_e1_reset(msg);
  }

  [[nodiscard]] bool on_schedule_cu_up_async_task(async_task<void> task) override
  {
    if (cu_up_handler == nullptr) {
      logger.error("Could not schedule CU-UP task, no CU-UP handler present");
      return false;
    }
    return cu_up_handler->schedule_cu_up_async_task(std::move(task));
  }

  [[nodiscard]] bool on_schedule_ue_async_task(cu_up_ue_index_t ue_index, async_task<void> task) override
  {
    if (cu_up_handler == nullptr) {
      logger.error("Could not schedule UE task, no CU-UP handler present. ue={}", ue_index);
      return false;
    }
    return cu_up_handler->schedule_ue_async_task(ue_index, std::move(task));
  }

  async_task<e1ap_iab_up_tnl_address_update_response>
  on_iab_up_tnl_address_update_received(const e1ap_iab_up_tnl_address_update_request& msg) override
  {
    if (cu_up_handler == nullptr) {
      logger.warning("Could not handle IAB-UPTNLAddressUpdate, no CU-UP handler present");
      e1ap_iab_up_tnl_address_update_response resp;
      resp.success = false;
      resp.cause   = cause_misc_t::unspecified;
      return launch_no_op_task(resp);
    }
    return cu_up_handler->handle_iab_up_tnl_address_update(msg);
  }

  void on_iab_psk_notification_received(const e1ap_iab_psk_notification& msg) override
  {
    if (cu_up_handler == nullptr) {
      logger.warning("Could not handle IABPSKNotification, no CU-UP handler present");
      return;
    }
    cu_up_handler->handle_iab_psk_notification(msg);
  }

  void on_connection_loss(cu_up_e1_index_t e1_index) override
  {
    if (cu_up_handler == nullptr) {
      logger.error("Connection loss detected, but no CU-UP handler present.");
      return;
    }
    cu_up_handler->handle_e1ap_connection_drop(e1_index, std::nullopt, std::nullopt);
  }

private:
  cu_up_manager_e1ap_interface* cu_up_handler = nullptr;
  ocudulog::basic_logger&       logger;
};

} // namespace ocudu::ocuup
