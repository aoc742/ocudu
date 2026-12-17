// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "../../cu_up_processor/cu_up_processor_repository.h"
#include "../../du_processor/du_processor_repository.h"
#include "../../iab/iab_topology_manager.h"
#include "../../logical_cell_controller.h"
#include "../../ue_manager/ue_manager_impl.h"
#include "../../xnap_repository.h"
#include "ocudu/ocudulog/logger.h"
#include "ocudu/ran/cu_cp_types.h"
#include "ocudu/ran/gnb_id.h"
#include "ocudu/support/async/async_task.h"
#include "ocudu/support/io/transport_layer_address.h"
#include "ocudu/xnap/xnap_iab_migration.h"
#include <cstdint>
#include <functional>
#include <optional>
#include <vector>

namespace ocudu::ocucp {

struct miab_migration_params {
  cu_cp_ue_index_t                old_mt_ue_index                     = cu_cp_ue_index_t::invalid;
  cu_cp_du_index_t                old_donor_du_index                  = cu_cp_du_index_t::invalid;
  std::optional<cu_cp_du_index_t> miab_du_index;
  uint16_t                        miab_bap_address                    = 0;
  xnc_peer_index_t                xnc_index                           = xnc_peer_index_t::invalid;
  uint64_t                        f1_terminating_donor_ue_xnap_id     = 0;
  uint64_t                        non_f1_terminating_donor_ue_xnap_id = 0;
  std::vector<uint32_t>           old_f1c_ips;
  std::vector<uint32_t>           old_f1u_ips;
  plmn_identity                   donor_plmn                          = plmn_identity::test_value();
  gnb_id_t                        donor_gnb_id                        = {};
  std::optional<transport_layer_address> donor_f1c_addr;
  uint32_t                        max_nof_cu_ups                      = 8;
  std::function<void(cu_cp_du_index_t)> on_arm_tnl_migration;
  std::function<bool(const std::vector<uint32_t>&, const std::vector<uint32_t>&)> on_ipsec_provision;
  std::function<void(const std::vector<uint32_t>&)>                               on_ipsec_remove;
};

/// Orchestrates TS 38.401 §8.16 inter-donor mIAB migration on F1-terminating Donor-CU 1
/// after PathSwitchRequest / UEContextRelease completes for the mIAB-MT radio leg.
class iab_miab_migration_routine
{
public:
  iab_miab_migration_routine(miab_migration_params        params_,
                             ue_manager&                  ue_mng_,
                             du_processor_repository&     du_db_,
                             cu_up_processor_repository&  cu_up_db_,
                             xnap_repository&             xnap_db_,
                             logical_cell_controller&     cell_ctrl_,
                             iab_topology_manager*        iab_topo_mng_,
                             std::function<void()>        on_routes_dirty_,
                             ocudulog::basic_logger&      logger_);

  void operator()(coro_context<async_task<void>>& ctx);

  static const char* name() { return "IAB mIAB Migration Routine"; }

private:
  miab_migration_params       params;
  ue_manager&                 ue_mng;
  du_processor_repository&    du_db;
  cu_up_processor_repository& cu_up_db;
  xnap_repository&            xnap_db;
  logical_cell_controller&    cell_ctrl;
  iab_topology_manager*       iab_topo_mng = nullptr;
  std::function<void()>       on_routes_dirty;
  ocudulog::basic_logger&     logger;

  // Step locals kept across CORO_AWAIT boundaries.
  cu_cp_ue*                                           mt_ue      = nullptr;
  du_processor*                                       old_du     = nullptr;
  cu_up_processor*                                    cu_up_proc = nullptr;
  xnap_interface*                                     xnap       = nullptr;
  e1ap_bearer_context_release_command                 e1_rel;
  f1ap_ue_context_release_command                     f1_rel;
  std::vector<nr_cell_global_id_t>                    boundary_cgis;
  std::vector<pci_t>                                  boundary_pcis;
  xnap_iab_resource_coordination_request              res_coord_req;
  xnap_iab_resource_coordination_response             res_coord_resp;
  bool                                                has_collision = false;
  std::vector<std::pair<nr_cell_global_id_t, pci_t>>  colliding_cells;
  size_t                                              collision_idx = 0;
  cu_cp_cell_command_response                         cell_cmd_resp;
  xnap_iab_transport_migration_management_request     mgmt_req;
  xnap_iab_transport_migration_management_response    mgmt_resp;
  std::vector<uint32_t>                               new_f1c_ips;
  std::vector<uint32_t>                               new_f1u_ips;
  e1ap_iab_up_tnl_address_update_request              e1_req;
  e1ap_iab_up_tnl_address_update_response             e1_resp;
  uint32_t                                            cu_up_idx = 0;
  xnap_iab_transport_migration_modification_request   mod_req;
  xnap_iab_transport_migration_modification_response  mod_resp;
  cu_cp_ue_index_t                                    old_f1_rel_ue_idx = cu_cp_ue_index_t::invalid;
};

} // namespace ocudu::ocucp
