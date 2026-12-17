// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "cu_configuration_procedure.h"
#include "../../iab/du_iab_manager.h"
#include "../du_cell_manager.h"
#include "../du_ue/du_ue_manager.h"
#include "../metrics/du_metrics_aggregator_impl.h"
#include "du_cell_stop_procedure.h"
#include "du_ue_reset_procedure.h"
#include "ocudu/adt/format.h"
#include "ocudu/mac/mac_cell_manager.h"
#include "ocudu/support/async/async_no_op_task.h"
#include "ocudu/support/async/async_timer.h"

using namespace ocudu;
using namespace odu;

cu_configuration_procedure::cu_configuration_procedure(const gnbcu_config_update_request&  request_,
                                                       du_cell_manager&                    cell_mng_,
                                                       du_ue_manager&                      ue_mng_,
                                                       const du_manager_params&            du_params_,
                                                       du_manager_metrics_aggregator_impl& metrics_,
                                                       du_iab_manager*                     iab_mng_) :
  request(request_), cell_mng(cell_mng_), ue_mng(ue_mng_), du_params(du_params_), metrics(metrics_), iab_mng(iab_mng_)
{
}

void cu_configuration_procedure::operator()(coro_context<async_task<gnbcu_config_update_response>>& ctx)
{
  CORO_BEGIN(ctx);

  if (request.bap_address.has_value()) {
    ue_mng.set_bap_address(*request.bap_address);
  }

  // Bar/unbar cells (TS 38.473 Cells to be Barred List). Applied before any deactivation, so that a bar and a
  // deactivation carried in the same message bar the cell first.
  for (list_index = 0; list_index != request.cells_to_bar.size(); ++list_index) {
    CORO_AWAIT(bar_cell(request.cells_to_bar[list_index]));
  }

  // Deactivate cells.
  for (list_index = 0; list_index != request.cells_to_deactivate.size(); ++list_index) {
    CORO_AWAIT(stop_cell(request.cells_to_deactivate[list_index]));
  }

  // Activate cells.
  for (list_index = 0; list_index != request.cells_to_activate.size(); ++list_index) {
    if (request.cells_to_activate[list_index].iab_stc_info.has_value() and iab_mng != nullptr) {
      iab_mng->handle_iab_stc_info(*request.cells_to_activate[list_index].iab_stc_info);
    }
    // A cell that is already active keeps running. The CU-CP lists an active cell to make more of its PLMNs
    // available again (e.g. after an AMF of a MOCN cell reconnects), and the DU broadcasts all the PLMNs of an
    // active cell anyway.
    if (is_cell_active(request.cells_to_activate[list_index].cgi)) {
      continue;
    }
    if (request.cells_to_activate[list_index].pci.has_value()) {
      CORO_AWAIT(reconfigure_pci_prach_if_needed(request.cells_to_activate[list_index].cgi,
                                                 *request.cells_to_activate[list_index].pci));
    }
    CORO_AWAIT_VALUE(bool success, start_cell(request.cells_to_activate[list_index].cgi));
    if (not success) {
      // Failed to start cell.
      resp.cells_failed_to_activate.push_back(request.cells_to_activate[list_index].cgi);
    }

    // Add cell to metrics.
    metrics.handle_cell_start(cell_mng.get_cell_index(request.cells_to_activate[list_index].cgi));
  }

  CORO_RETURN(resp);
}

bool cu_configuration_procedure::is_cell_active(const nr_cell_global_id_t& cgi) const
{
  const du_cell_index_t cell_index = cell_mng.get_cell_index(cgi);
  return cell_index != INVALID_DU_CELL_INDEX and cell_mng.has_cell(cell_index) and cell_mng.is_cell_active(cell_index);
}

async_task<void> cu_configuration_procedure::reconfigure_pci_prach_if_needed(const nr_cell_global_id_t& cgi,
                                                                             pci_t                      new_pci)
{
  du_cell_index_t           cell_idx = cell_mng.get_cell_index(cgi);
  mac_cell_reconfig_request mac_req;
  bool                      needs_mac_reconfig = false;
  if (cell_idx != INVALID_DU_CELL_INDEX and cell_mng.get_cell_cfg(cell_idx).ran.pci != new_pci) {
    const auto&             cfg = cell_mng.get_cell_cfg(cell_idx);
    std::optional<uint16_t> new_prach_rsi;
    if (cfg.ran.ul_cfg_common.init_ul_bwp.rach_cfg_common.has_value()) {
      const auto&    rach    = *cfg.ran.ul_cfg_common.init_ul_bwp.rach_cfg_common;
      const bool     is_long = rach.is_prach_root_seq_index_l839;
      const unsigned mod     = is_long ? 838U : 138U;
      uint16_t       rsi     = static_cast<uint16_t>((static_cast<unsigned>(new_pci) * 13U) % mod);
      if (rsi == rach.prach_root_seq_index) {
        rsi = static_cast<uint16_t>((rsi + 1U) % mod);
      }
      new_prach_rsi = rsi;
    }
    if (cell_mng.reconfigure_pci_prach_while_stopped(cell_idx, new_pci, new_prach_rsi, std::nullopt)) {
      mac_req.new_sys_info = cell_mng.get_sys_info(cell_idx);
      needs_mac_reconfig   = true;
    }
  }
  return launch_async([this, cell_idx, mac_req = std::move(mac_req), needs_mac_reconfig](
                          coro_context<async_task<void>>& ctx) {
    CORO_BEGIN(ctx);
    if (needs_mac_reconfig) {
      CORO_AWAIT(du_params.mac.mgr.get_cell_manager().get_cell_controller(cell_idx).reconfigure(mac_req));
    }
    CORO_RETURN();
  });
}

async_task<bool> cu_configuration_procedure::start_cell(const nr_cell_global_id_t& cgi)
{
  const du_cell_index_t cell_index = cell_mng.get_cell_index(cgi);
  if (cell_index == INVALID_DU_CELL_INDEX) {
    return launch_no_op_task(false);
  }
  return cell_mng.start(cell_index);
}

async_task<void> cu_configuration_procedure::stop_cell(const nr_cell_global_id_t& cgi)
{
  const du_cell_index_t cell_index = cell_mng.get_cell_index(cgi);

  return launch_async<du_cell_stop_procedure>(
      ue_mng, cell_mng, du_params, cell_index, du_cell_stop_procedure::ue_removal_mode::trigger_f1_ue_release_request);
}

async_task<void> cu_configuration_procedure::bar_cell(const f1ap_cell_to_bar& cell)
{
  const du_cell_index_t cell_index = cell_mng.get_cell_index(cell.cgi);
  if (cell_index == INVALID_DU_CELL_INDEX) {
    return launch_no_op_task();
  }
  return launch_async([this, cell_index, cell](coro_context<async_task<void>>& ctx) {
    CORO_BEGIN(ctx);
    CORO_AWAIT(cell_mng.set_cell_barred(cell_index, cell.barred));
    if (cell.iab_barred.has_value() or cell.mobile_iab_barred.has_value()) {
      CORO_AWAIT(cell_mng.update_iab_barring(cell_index, cell.iab_barred, cell.mobile_iab_barred));
    }
    CORO_RETURN();
  });
}
