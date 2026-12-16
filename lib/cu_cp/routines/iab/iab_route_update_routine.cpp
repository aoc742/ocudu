// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "iab_route_update_routine.h"
#include <set>

using namespace ocudu;
using namespace ocucp;

namespace {

bool bh_info_matches(const f1ap_bh_info& a, const f1ap_bh_info& b)
{
  if (a.bap_routing_id.has_value() != b.bap_routing_id.has_value()) {
    return false;
  }
  if (a.bap_routing_id.has_value() and
      (a.bap_routing_id->bap_address != b.bap_routing_id->bap_address or
       a.bap_routing_id->bap_path_id != b.bap_routing_id->bap_path_id)) {
    return false;
  }
  if (a.egress_bh_rlc_ch_list.size() != b.egress_bh_rlc_ch_list.size()) {
    return false;
  }
  for (size_t i = 0; i != a.egress_bh_rlc_ch_list.size(); ++i) {
    if (a.egress_bh_rlc_ch_list[i].next_hop_bap_address != b.egress_bh_rlc_ch_list[i].next_hop_bap_address or
        a.egress_bh_rlc_ch_list[i].bh_rlc_ch_id != b.egress_bh_rlc_ch_list[i].bh_rlc_ch_id) {
      return false;
    }
  }
  return true;
}

} // namespace

iab_route_update_routine::iab_route_update_routine(iab_topology_manager&    topo_mng_,
                                                   du_processor_repository& du_db_,
                                                   ocudulog::basic_logger&  logger_) :
  topo_mng(topo_mng_), du_db(du_db_), logger(logger_)
{
}

void iab_route_update_routine::operator()(coro_context<async_task<void>>& ctx)
{
  CORO_BEGIN(ctx);

  {
    const iab_topology_snapshot        snap        = topo_mng.snapshot();
    const iab_route_calculation_result calc_result = iab_route_calculator::calculate(snap);

    std::set<uint16_t> all_baps;
    for (const auto& [bap, plan] : calc_result.node_plans) {
      (void)plan;
      all_baps.insert(bap);
    }
    for (const auto& [bap, plan] : topo_mng.committed_plans()) {
      (void)plan;
      all_baps.insert(bap);
    }

    for (uint16_t bap : all_baps) {
      const auto                   new_it         = calc_result.node_plans.find(bap);
      const iab_node_routing_plan* new_plan       = (new_it != calc_result.node_plans.end()) ? &new_it->second : nullptr;
      const iab_node_routing_plan* committed_plan = topo_mng.find_committed_plan(bap);

      iab_du_route_diff diff = iab_route_calculator::compute_route_diff(new_plan, committed_plan);
      if (not diff.du_index.has_value() or *diff.du_index == cu_cp_du_index_t::invalid) {
        continue;
      }
      if (not diff.bap_mapping_capable) {
        continue;
      }
      if (diff.empty()) {
        continue;
      }

      std::vector<f1ap_bap_mapping_configuration_request> pdus =
          iab_route_calculator::split_bap_mapping_requests(diff.bap_map_req);
      if (pdus.empty()) {
        continue;
      }

      pending_du_dispatch dispatch;
      dispatch.du_index     = *diff.du_index;
      dispatch.bap_address  = diff.bap_address;
      dispatch.pdus         = std::move(pdus);
      dispatch.updated_plan = std::move(diff.updated_committed_plan);
      dispatch.remove_plan  = (new_plan == nullptr);
      if (new_plan != nullptr and not new_plan->ul_bh_non_up_traffic_map.empty()) {
        dispatch.ul_bh_info = new_plan->ul_bh_non_up_traffic_map.front().bh_info;
      }
      pending_dispatches.push_back(std::move(dispatch));
    }
  }

  for (du_idx_pos = 0U; du_idx_pos < pending_dispatches.size(); ++du_idx_pos) {
    du_ok = true;
    for (pdu_pos = 0U; pdu_pos < pending_dispatches[du_idx_pos].pdus.size(); ++pdu_pos) {
      target_du = du_db.find_du_processor(pending_dispatches[du_idx_pos].du_index);
      if (target_du == nullptr) {
        logger.debug("du={}: Skipping F1AP Proc 32 dispatch (DU disappeared before CORO_AWAIT)",
                     pending_dispatches[du_idx_pos].du_index);
        du_ok = false;
        break;
      }

      CORO_AWAIT_VALUE(bap_resp,
                       target_du->get_f1ap_handler().handle_bap_mapping_configuration(
                           pending_dispatches[du_idx_pos].pdus[pdu_pos]));
      if (not bap_resp.success) {
        logger.warning("du={}: F1AP BAPMappingConfiguration (proc 32) failed for bap=0x{:03x} (pdu {}/{})",
                       pending_dispatches[du_idx_pos].du_index,
                       pending_dispatches[du_idx_pos].bap_address,
                       pdu_pos + 1U,
                       pending_dispatches[du_idx_pos].pdus.size());
        du_ok = false;
        break;
      }

      if (pdu_pos + 1U < pending_dispatches[du_idx_pos].pdus.size()) {
        // Commit the ACKed prefix PDU (bh_routing_info + ip_to_l2_traffic_map) while preserving the
        // previously committed bap_layer_bh_rlc_map until the follow-up BH-RLC mapping PDU is ACKed.
        const iab_node_routing_plan* prev_plan =
            topo_mng.find_committed_plan(pending_dispatches[du_idx_pos].bap_address);
        iab_node_routing_plan partial_plan;
        if (pending_dispatches[du_idx_pos].remove_plan) {
          if (prev_plan != nullptr) {
            partial_plan = *prev_plan;
          }
          partial_plan.bap_address         = pending_dispatches[du_idx_pos].bap_address;
          partial_plan.du_index            = pending_dispatches[du_idx_pos].du_index;
          partial_plan.bap_mapping_capable = true;
          partial_plan.bh_routing_info.clear();
          partial_plan.ip_to_l2_traffic_map.clear();
        } else {
          partial_plan = pending_dispatches[du_idx_pos].updated_plan;
          if (prev_plan != nullptr) {
            partial_plan.bap_layer_bh_rlc_map = prev_plan->bap_layer_bh_rlc_map;
          } else {
            partial_plan.bap_layer_bh_rlc_map.clear();
          }
        }
        topo_mng.commit_du_routing_plan(pending_dispatches[du_idx_pos].bap_address, std::move(partial_plan));
      } else if (pending_dispatches[du_idx_pos].remove_plan) {
        topo_mng.clear_committed_du_routing_plan(pending_dispatches[du_idx_pos].bap_address);
      } else {
        topo_mng.commit_du_routing_plan(pending_dispatches[du_idx_pos].bap_address,
                                        std::move(pending_dispatches[du_idx_pos].updated_plan));
      }
    }

    if (du_ok) {
      // If child DU has recorded UL UP TNL mappings and its UL BH path changed, dispatch F1AP Proc 35.
      if (pending_dispatches[du_idx_pos].ul_bh_info.has_value()) {
        up_req = f1ap_iab_up_configuration_update_request{};
        {
          auto existing_up = topo_mng.get_du_ul_up_tnl_info(pending_dispatches[du_idx_pos].du_index);
          for (auto& item : existing_up) {
            if (not bh_info_matches(item.bh_info, *pending_dispatches[du_idx_pos].ul_bh_info)) {
              item.bh_info = *pending_dispatches[du_idx_pos].ul_bh_info;
              up_req.ul_up_tnl_info_to_update_list.push_back(item);
            }
          }
        }
        if (not up_req.ul_up_tnl_info_to_update_list.empty()) {
          target_du = du_db.find_du_processor(pending_dispatches[du_idx_pos].du_index);
          if (target_du != nullptr) {
            CORO_AWAIT_VALUE(up_resp, target_du->get_f1ap_handler().handle_iab_up_configuration_update(up_req));
            if (up_resp.success) {
              topo_mng.record_du_ul_up_tnl_info(pending_dispatches[du_idx_pos].du_index,
                                                up_req.ul_up_tnl_info_to_update_list);
            }
          }
        }
      }
    }
  }

  CORO_RETURN();
}
