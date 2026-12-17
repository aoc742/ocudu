// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "iab_miab_migration_routine.h"
#include "ocudu/ran/cause/e1ap_cause_converters.h"
#include "ocudu/ran/cause/f1ap_cause_converters.h"
#include <algorithm>
#include <set>

using namespace ocudu;
using namespace ocudu::ocucp;

iab_miab_migration_routine::iab_miab_migration_routine(miab_migration_params       params_,
                                                       ue_manager&                 ue_mng_,
                                                       du_processor_repository&    du_db_,
                                                       cu_up_processor_repository& cu_up_db_,
                                                       xnap_repository&            xnap_db_,
                                                       logical_cell_controller&    cell_ctrl_,
                                                       iab_topology_manager*       iab_topo_mng_,
                                                       std::function<void()>       on_routes_dirty_,
                                                       ocudulog::basic_logger&     logger_) :
  params(std::move(params_)),
  ue_mng(ue_mng_),
  du_db(du_db_),
  cu_up_db(cu_up_db_),
  xnap_db(xnap_db_),
  cell_ctrl(cell_ctrl_),
  iab_topo_mng(iab_topo_mng_),
  on_routes_dirty(std::move(on_routes_dirty_)),
  logger(logger_)
{
}

void iab_miab_migration_routine::operator()(coro_context<async_task<void>>& ctx)
{
  CORO_BEGIN(ctx);

  logger.info("ue={}: Starting {} (bap=0x{:03x}, f1_xnap_id={}, non_f1_xnap_id={})",
              params.old_mt_ue_index,
              name(),
              params.miab_bap_address,
              params.f1_terminating_donor_ue_xnap_id,
              params.non_f1_terminating_donor_ue_xnap_id);

  // Step 1: Detach old Donor-DU 1 BH leg in topology first (preserving anchored mIAB-DU node across UE context removal),
  // then release old Donor-DU 1 radio/BH leg for mIAB-MT.
  if (iab_topo_mng != nullptr and params.miab_bap_address != 0) {
    iab_topo_mng->detach_miab_mt_for_inter_donor(params.miab_bap_address);
  }
  mt_ue = ue_mng.find_du_ue(params.old_mt_ue_index);
  if (mt_ue != nullptr) {
    cu_up_proc = nullptr;
    if (mt_ue->get_cu_up_index() != cu_cp_cu_up_index_t::invalid and
        not mt_ue->get_up_resource_manager().get_pdu_sessions().empty()) {
      cu_up_proc = cu_up_db.find_cu_up_processor(mt_ue->get_cu_up_index());
    }
    if (cu_up_proc != nullptr) {
      e1_rel.ue_index = params.old_mt_ue_index;
      e1_rel.cause    = e1ap_cause_radio_network_t::normal_release;
      CORO_AWAIT(cu_up_proc->get_e1ap_bearer_context_manager().handle_bearer_context_release_command(e1_rel));
    }
    old_du = du_db.find_du_processor(params.old_donor_du_index);
    if (old_du != nullptr) {
      f1_rel.ue_index = params.old_mt_ue_index;
      f1_rel.cause    = f1ap_cause_radio_network_t::normal_release;
      CORO_AWAIT_VALUE(old_f1_rel_ue_idx, old_du->get_f1ap_handler().handle_ue_context_release_command(f1_rel));
      (void)old_f1_rel_ue_idx;
      old_du->get_pdcp_ue_removal_handler().remove_ue_context(params.old_mt_ue_index);
      old_du->get_du_processor_ue_removal_handler().remove_ue_context(params.old_mt_ue_index);
      old_du->get_f1ap_handler().remove_ue_context(params.old_mt_ue_index);
    }
    ue_mng.remove_ue(params.old_mt_ue_index);
  }

  // Step 2a: XnAP Proc 46 IABResourceCoordination + PCI/PRACH collision detection/resolution.
  xnap = xnap_db.find_xnap(params.xnc_index);
  if (xnap == nullptr) {
    logger.warning("{} aborted: Xn-C peer {} unavailable", name(), params.xnc_index);
    CORO_EARLY_RETURN();
  }

  res_coord_req.ue_index                          = params.old_mt_ue_index;
  res_coord_req.f1_terminating_donor_ue_xnap_id     = params.f1_terminating_donor_ue_xnap_id;
  res_coord_req.non_f1_terminating_donor_ue_xnap_id = params.non_f1_terminating_donor_ue_xnap_id;

  if (params.miab_du_index.has_value()) {
    if (const auto* miab_du = du_db.find_du_processor(*params.miab_du_index);
        miab_du != nullptr and miab_du->get_context() != nullptr) {
      for (const auto& cell : miab_du->get_context()->served_cells) {
        xnap_iab_cell_info info{};
        info.nr_cgi = cell.cgi;
        res_coord_req.boundary_node_cells.push_back(info);
        boundary_cgis.push_back(cell.cgi);
        boundary_pcis.push_back(cell.pci);
      }
    }
  }

  CORO_AWAIT_VALUE(res_coord_resp, xnap->handle_iab_resource_coordination(res_coord_req));
  logger.info("IABResourceCoordination completed (success={}, parent_cells={})",
              res_coord_resp.success,
              res_coord_resp.parent_node_cells.size());

  // Deterministic PCI/PRACH collision check against target Donor-DU 2 served cells.
  if (xnap_interface* peer_xnap = xnap_db.find_xnap(params.xnc_index); peer_xnap != nullptr) {
    const auto         peer_cells = peer_xnap->get_peer_served_cells();
    std::set<uint16_t> occupied_pcis;
    for (const auto& pc : peer_cells) {
      occupied_pcis.insert(pc.nr_pci);
    }
    for (const pci_t bpci : boundary_pcis) {
      occupied_pcis.insert(bpci);
    }
    for (size_t i = 0; i < boundary_cgis.size(); ++i) {
      const bool pci_coll = std::any_of(peer_cells.begin(), peer_cells.end(), [&](const auto& pc) {
        return pc.nr_pci == boundary_pcis[i];
      });
      const bool cgi_or_prach_coll =
          std::any_of(res_coord_resp.parent_node_cells.begin(),
                      res_coord_resp.parent_node_cells.end(),
                      [&](const auto& pcell) { return pcell.nr_cgi == boundary_cgis[i]; });
      if (pci_coll or cgi_or_prach_coll) {
        has_collision      = true;
        uint16_t cand_pci  = static_cast<uint16_t>((boundary_pcis[i] + 1U) % 1008U);
        for (unsigned probe = 0; probe < 1008U; ++probe) {
          if (occupied_pcis.count(cand_pci) == 0U) {
            break;
          }
          cand_pci = static_cast<uint16_t>((cand_pci + 1U) % 1008U);
        }
        occupied_pcis.insert(cand_pci);
        const pci_t resolved_pci = static_cast<pci_t>(cand_pci);
        colliding_cells.emplace_back(boundary_cgis[i], resolved_pci);
        logger.warning("PCI/PRACH collision detected for mIAB cell {} (pci={}); reconfiguring to non-colliding pci={}",
                       boundary_cgis[i],
                       boundary_pcis[i],
                       resolved_pci);
      }
    }
  }

  for (collision_idx = 0; collision_idx < colliding_cells.size(); ++collision_idx) {
    CORO_AWAIT_VALUE(cell_cmd_resp, cell_ctrl.deactivate_cell(colliding_cells[collision_idx].first));
    CORO_AWAIT_VALUE(
        cell_cmd_resp,
        cell_ctrl.activate_cell_with_pci(colliding_cells[collision_idx].first, colliding_cells[collision_idx].second));
  }

  // Step 2b: XnAP Proc 44 IABTransportMigrationManagement -> request 10.53.4.y and program Donor-DU 2.
  xnap = xnap_db.find_xnap(params.xnc_index);
  if (xnap == nullptr) {
    CORO_EARLY_RETURN();
  }
  if (params.on_arm_tnl_migration) {
    std::optional<cu_cp_du_index_t> arm_du_idx = params.miab_du_index;
    if (not arm_du_idx.has_value() and iab_topo_mng != nullptr and params.miab_bap_address != 0) {
      if (const auto* node = iab_topo_mng->find_node(params.miab_bap_address); node != nullptr) {
        arm_du_idx = node->du_index;
      }
    }
    if (arm_du_idx.has_value()) {
      params.on_arm_tnl_migration(*arm_du_idx);
    }
  }
  mgmt_req.ue_index                          = params.old_mt_ue_index;
  mgmt_req.f1_terminating_donor_ue_xnap_id     = params.f1_terminating_donor_ue_xnap_id;
  mgmt_req.non_f1_terminating_donor_ue_xnap_id = params.non_f1_terminating_donor_ue_xnap_id;
  if (params.miab_bap_address != 0) {
    mgmt_req.miab_mt_bap_address = params.miab_bap_address;
  }
  mgmt_req.tnl_address_request = xnap_iab_tnl_addr_req{.num_ipv4_all = 1};

  if (not params.old_f1c_ips.empty()) {
    xnap_iab_traffic_item f1c_item{};
    f1c_item.traffic_idx         = 1;
    f1c_item.profile.non_up_type = 0; // ueassociatedf1ap / F1-C
    f1c_item.f1_term_bh_info_list.push_back(
        {.bh_info_idx = 1, .dl_tnl_address = iab_topology_manager::u32_to_tla(params.old_f1c_ips.front())});
    mgmt_req.traffic_to_be_added.push_back(std::move(f1c_item));
  }
  if (not params.old_f1u_ips.empty()) {
    xnap_iab_traffic_item f1u_item{};
    f1u_item.traffic_idx = 2;
    non_dyn_5qi_descriptor nondyn;
    nondyn.five_qi = five_qi_t{9};
    qos_flow_level_qos_parameters qos{};
    qos.qos_desc                          = nondyn;
    qos.alloc_retention_prio.prio_level_arp = 8;
    f1u_item.profile.up_qos               = qos;
    f1u_item.f1_term_bh_info_list.push_back(
        {.bh_info_idx = 1, .dl_tnl_address = iab_topology_manager::u32_to_tla(params.old_f1u_ips.front())});
    mgmt_req.traffic_to_be_added.push_back(std::move(f1u_item));
  }

  CORO_AWAIT_VALUE(mgmt_resp, xnap->handle_iab_transport_migration_management(mgmt_req));
  logger.info("IABTransportMigrationManagement completed (success={}, allocated_tnls={})",
              mgmt_resp.success,
              mgmt_resp.allocated_tnl_addresses.size());
  if (not mgmt_resp.success) {
    CORO_EARLY_RETURN();
  }

  for (const auto& tnl : mgmt_resp.allocated_tnl_addresses) {
    if (auto u32 = iab_topology_manager::tla_to_u32(tnl.addr); u32.has_value()) {
      if (tnl.usage == 1) {
        new_f1u_ips.push_back(*u32);
      } else {
        new_f1c_ips.push_back(*u32);
      }
    }
  }
  if (new_f1u_ips.empty()) {
    new_f1u_ips = new_f1c_ips;
  }

  // Step 3a: Update topology TNL IPs and run E1AP Proc 24 (IAB-UPTNLAddressUpdate) on cu-up-1.
  if (iab_topo_mng != nullptr and params.miab_bap_address != 0 and not new_f1c_ips.empty()) {
    iab_topo_mng->update_node_tnl_ips(params.miab_bap_address, new_f1c_ips, new_f1u_ips);
  }
  if (params.on_ipsec_provision and (not new_f1c_ips.empty() or not new_f1u_ips.empty())) {
    if (not params.on_ipsec_provision(new_f1c_ips, new_f1u_ips)) {
      logger.warning("ue={}: Aborting {} — new TNL IAB IPsec provisioning failed", params.old_mt_ue_index, name());
      CORO_EARLY_RETURN();
    }
  }

  if (not new_f1u_ips.empty()) {
    {
      const auto& old_list = not params.old_f1u_ips.empty() ? params.old_f1u_ips : params.old_f1c_ips;
      for (size_t i = 0; i < new_f1u_ips.size(); ++i) {
        const uint32_t old_u32 = (i < old_list.size()) ? old_list[i] : new_f1u_ips[i];
        e1_req.dl_up_tnl_address_to_update_list.push_back(e1ap_up_tnl_address_update_item{
            iab_topology_manager::u32_to_tla(old_u32), iab_topology_manager::u32_to_tla(new_f1u_ips[i])});
      }
    }
    for (cu_up_idx = 0; cu_up_idx < params.max_nof_cu_ups; ++cu_up_idx) {
      cu_up_proc = cu_up_db.find_cu_up_processor(uint_to_cu_cp_cu_up_index(cu_up_idx));
      if (cu_up_proc != nullptr) {
        CORO_AWAIT_VALUE(e1_resp, cu_up_proc->get_e1ap_handler().handle_iab_up_tnl_address_update(e1_req));
        logger.info("cu_up={}: E1AP Proc 24 IAB-UPTNLAddressUpdate after mIAB migration (success={})",
                    cu_up_idx,
                    e1_resp.success);
      }
    }
  }

  // Step 3b: F1AP Proc 90 MIABF1SetupTriggering on anchored mIAB-DU.
  {
    std::optional<cu_cp_du_index_t> du_idx = params.miab_du_index;
    if (not du_idx.has_value() and iab_topo_mng != nullptr and params.miab_bap_address != 0) {
      if (const auto* node = iab_topo_mng->find_node(params.miab_bap_address); node != nullptr) {
        du_idx = node->du_index;
      }
    }
    if (du_idx.has_value()) {
      if (auto* miab_du = du_db.find_du_processor(*du_idx); miab_du != nullptr) {
        f1ap_miab_f1_setup_triggering trig{};
        trig.target_plmn           = params.donor_plmn;
        trig.target_gnb_id         = params.donor_gnb_id;
        trig.target_gnb_ip_address = params.donor_f1c_addr;
        miab_du->get_f1ap_handler().handle_miab_f1_setup_triggering(trig);
        logger.info("du={}: Sent MIABF1SetupTriggering (Proc 90) to anchored mIAB-DU", *du_idx);
      }
    }
  }

  // Step 3c: XnAP Proc 45 IABTransportMigrationModification (release old Donor-DU 1 TNL & sync auth).
  xnap = xnap_db.find_xnap(params.xnc_index);
  if (xnap != nullptr) {
    mod_req.ue_index                            = params.old_mt_ue_index;
    mod_req.f1_terminating_donor_ue_xnap_id     = params.f1_terminating_donor_ue_xnap_id;
    mod_req.non_f1_terminating_donor_ue_xnap_id = params.non_f1_terminating_donor_ue_xnap_id;
    mod_req.tnl_addresses_to_be_added           = mgmt_resp.allocated_tnl_addresses;
    for (uint32_t old_ip : params.old_f1c_ips) {
      mod_req.tnl_addresses_to_be_released.push_back(iab_topology_manager::u32_to_tla(old_ip));
    }
    mod_req.mobile_iab_authorization_status = true;
    CORO_AWAIT_VALUE(mod_resp, xnap->handle_iab_transport_migration_modification(mod_req));
    logger.info("IABTransportMigrationModification completed (success={})", mod_resp.success);
    if (not mod_resp.success) {
      if (params.on_ipsec_remove and not new_f1c_ips.empty()) {
        params.on_ipsec_remove(new_f1c_ips);
      }
      CORO_EARLY_RETURN();
    }
  }

  // Tear down stale old Donor-DU 1 F1-C XFRM tunnels after migration completes.
  if (params.on_ipsec_remove and not params.old_f1c_ips.empty()) {
    params.on_ipsec_remove(params.old_f1c_ips);
  }

  if (on_routes_dirty) {
    on_routes_dirty();
  }

  CORO_RETURN();
}
