// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "iab_topology_manager.h"
#include <cstdint>
#include <map>
#include <utility>
#include <vector>

namespace ocudu::ocucp {

/// Maximum number of backup + primary paths synthesized per (src, dst) pair.
constexpr uint16_t IAB_MAX_PATHS_PER_PAIR = 8U;

/// A single loop-free path from hops.front() (src) to hops.back() (dst).
struct iab_computed_path {
  uint16_t              path_id      = 0;
  std::vector<uint16_t> hops; // BAP addresses [src, ..., dst]
  uint32_t              total_metric = 0;
};

/// Result of multi-hop IAB route synthesis across all integrated nodes.
struct iab_route_calculation_result {
  std::map<std::pair<uint16_t, uint16_t>, std::vector<iab_computed_path>> paths_by_pair;
  std::map<uint16_t, iab_node_routing_plan>                               node_plans;
};

/// Incremental delta between a newly calculated per-DU routing plan and the last committed DU plan.
struct iab_du_route_diff {
  uint16_t                               bap_address         = 0;
  std::optional<cu_cp_du_index_t>        du_index;
  bool                                   bap_mapping_capable = false;
  f1ap_bap_mapping_configuration_request bap_map_req;
  iab_node_routing_plan                  updated_committed_plan;

  bool empty() const
  {
    return bap_map_req.bh_routing_info_added_list.empty() and bap_map_req.bh_routing_info_removed_list.empty() and
           bap_map_req.ip_to_l2_traffic_map_to_add.empty() and bap_map_req.ip_to_l2_traffic_map_to_rem.empty() and
           bap_map_req.bap_layer_bh_rlc_map_to_add.empty() and bap_map_req.bap_layer_bh_rlc_map_to_rem.empty() and
           bap_map_req.bap_hdr_rewriting_added_list.empty() and bap_map_req.bap_hdr_rewriting_removed_list.empty();
  }
};

/// Synthesizes loop-free primary (path_id = 0) and link/node-disjoint backup paths (path_id = 1..K-1)
/// using Dijkstra + Yen's K-shortest paths over the CU-CP IAB topology (3GPP TS 38.401 / TS 38.340 / TS 38.473).
class iab_route_calculator
{
public:
  static iab_route_calculation_result calculate(const iab_topology_snapshot& snapshot,
                                                uint16_t                     max_paths_per_pair = 4U);

  static iab_du_route_diff compute_route_diff(const iab_node_routing_plan* new_plan,
                                                const iab_node_routing_plan* committed_plan);

  /// Splits a BAPMappingConfigurationRequest into separate PDUs whenever both ip_to_l2_traffic_map_* and
  /// bap_layer_bh_rlc_map_* are populated, because ASN.1 TrafficMappingInfo is a CHOICE (TS 38.473 §9.3.1.99).
  static std::vector<f1ap_bap_mapping_configuration_request>
  split_bap_mapping_requests(const f1ap_bap_mapping_configuration_request& req);
};

} // namespace ocudu::ocucp
