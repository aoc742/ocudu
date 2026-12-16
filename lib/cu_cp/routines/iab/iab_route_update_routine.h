// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "../../du_processor/du_processor_repository.h"
#include "../../iab/iab_route_calculator.h"
#include "../../iab/iab_topology_manager.h"
#include "ocudu/support/async/async_task.h"
#include <vector>

namespace ocudu::ocucp {

/// Synthesizes loop-free IAB routing diffs across all integrated nodes and pushes F1AP Proc 32
/// (BAPMappingConfiguration) and Proc 35 (IABUPConfigurationUpdate) to bap_mapping_capable DUs.
/// Splits ASN.1 TrafficMappingInfo CHOICE payloads, re-resolves du_db.find_du_processor(du_idx) before
/// each CORO_AWAIT, and commits per-DU snapshots only upon resp.success == true (TS 38.473 §8.14.2 / §8.14.3).
class iab_route_update_routine
{
public:
  iab_route_update_routine(iab_topology_manager&    topo_mng_,
                           du_processor_repository& du_db_,
                           ocudulog::basic_logger&  logger_);

  void operator()(coro_context<async_task<void>>& ctx);

  static const char* name() { return "IAB Route Update Routine"; }

private:
  struct pending_du_dispatch {
    cu_cp_du_index_t                                    du_index = cu_cp_du_index_t::invalid;
    uint16_t                                            bap_address = 0;
    std::vector<f1ap_bap_mapping_configuration_request> pdus;
    iab_node_routing_plan                               updated_plan;
    bool                                                remove_plan = false;
    std::optional<f1ap_bh_info>                         ul_bh_info;
  };

  iab_topology_manager&    topo_mng;
  du_processor_repository& du_db;
  ocudulog::basic_logger&  logger;

  std::vector<pending_du_dispatch>        pending_dispatches;
  size_t                                  du_idx_pos = 0;
  size_t                                  pdu_pos    = 0;
  bool                                    du_ok      = true;
  du_processor*                           target_du  = nullptr;
  f1ap_bap_mapping_configuration_response bap_resp;
  f1ap_iab_up_configuration_update_request  up_req;
  f1ap_iab_up_configuration_update_response up_resp;
};

} // namespace ocudu::ocucp
