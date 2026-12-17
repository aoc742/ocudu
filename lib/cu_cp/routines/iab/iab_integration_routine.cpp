// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "iab_integration_routine.h"
#include "../../../rrc/ue/rrc_asn1_helpers.h"
#include "ocudu/adt/format.h"
#include <arpa/inet.h>

using namespace ocudu;
using namespace ocucp;

namespace {

std::array<uint8_t, 4> make_local_fallback_ipv4(const std::string& prefix, cu_cp_ue_index_t ue_index)
{
  const uint8_t     host_octet = static_cast<uint8_t>(10U + (static_cast<unsigned>(to_underlying(ue_index)) % 240U));
  const std::string ip_str     = prefix + std::to_string(host_octet);
  std::array<uint8_t, 4> out{10, 53, 3, host_octet};
  struct ::in_addr       addr{};
  if (::inet_pton(AF_INET, ip_str.c_str(), &addr) == 1) {
    const uint32_t net = ntohl(addr.s_addr);
    out[0]             = static_cast<uint8_t>((net >> 24U) & 0xffU);
    out[1]             = static_cast<uint8_t>((net >> 16U) & 0xffU);
    out[2]             = static_cast<uint8_t>((net >> 8U) & 0xffU);
    out[3]             = static_cast<uint8_t>(net & 0xffU);
  }
  return out;
}

std::optional<rrc_iab_ip_addr_cfg::ip_usage_t> to_rrc_ip_usage(std::optional<f1ap_iab_tnl_address_usage> usage)
{
  if (not usage.has_value()) {
    return std::nullopt;
  }
  switch (*usage) {
    case f1ap_iab_tnl_address_usage::f1_c:
      return rrc_iab_ip_addr_cfg::ip_usage_t::f1_c;
    case f1ap_iab_tnl_address_usage::f1_u:
      return rrc_iab_ip_addr_cfg::ip_usage_t::f1_u;
    case f1ap_iab_tnl_address_usage::non_f1:
      return rrc_iab_ip_addr_cfg::ip_usage_t::non_f1;
  }
  return std::nullopt;
}

} // namespace

iab_integration_routine::iab_integration_routine(cu_cp_ue_index_t                   ue_index_,
                                                 cu_cp_du_index_t                   parent_du_index_,
                                                 bool                               is_mobile_iab_,
                                                 std::optional<rrc_iab_other_info>  other_info_,
                                                 uint16_t                           bap_address_,
                                                 uint16_t                           parent_bap_address_,
                                                 uint16_t                           donor_bap_address_,
                                                 std::string                        f1_ip_pool_prefix_,
                                                 f1ap_interface_management_handler& f1ap_if_mng_,
                                                 f1ap_ue_context_manager&           f1ap_ue_ctxt_mng_,
                                                 ue_manager&                        ue_mng_,
                                                 iab_topology_manager*              topo_mng_,
                                                 std::function<void()>              on_integration_complete_,
                                                 ocudulog::basic_logger&            logger_,
                                                 cu_cp_iab_config                   iab_cfg_,
                                                 std::function<bool(const std::vector<uint32_t>&, const std::vector<uint32_t>&)>
                                                                                    on_ipsec_provision_,
                                                 std::function<void(const std::vector<uint32_t>&)>
                                                                                    on_ipsec_remove_) :
  ue_index(ue_index_),
  parent_du_index(parent_du_index_),
  is_mobile_iab(is_mobile_iab_),
  other_info(std::move(other_info_)),
  bap_address(bap_address_ & 0x3ffU),
  parent_bap_address(parent_bap_address_ & 0x3ffU),
  donor_bap_address(donor_bap_address_ & 0x3ffU),
  f1_ip_pool_prefix(std::move(f1_ip_pool_prefix_)),
  f1ap_if_mng(f1ap_if_mng_),
  f1ap_ue_ctxt_mng(f1ap_ue_ctxt_mng_),
  ue_mng(ue_mng_),
  topo_mng(topo_mng_),
  on_integration_complete(std::move(on_integration_complete_)),
  logger(logger_),
  iab_cfg(std::move(iab_cfg_)),
  on_ipsec_provision(std::move(on_ipsec_provision_)),
  on_ipsec_remove(std::move(on_ipsec_remove_))
{
}

f1ap_iab_tnl_address_request iab_integration_routine::build_tnl_request() const
{
  f1ap_iab_tnl_address_request req;
  if (other_info.has_value() and other_info->is_ip_request) {
    if (other_info->ipv4_num_req_all_traffic.has_value() or other_info->ipv4_num_req_f1_c.has_value() or
        other_info->ipv4_num_req_f1_u.has_value() or other_info->ipv4_num_req_non_f1.has_value()) {
      f1ap_iab_tnl_addresses_requested ipv4_req;
      if (other_info->ipv4_num_req_all_traffic.has_value()) {
        ipv4_req.all_traffic = *other_info->ipv4_num_req_all_traffic;
      }
      if (other_info->ipv4_num_req_f1_c.has_value()) {
        ipv4_req.f1_c = *other_info->ipv4_num_req_f1_c;
      }
      if (other_info->ipv4_num_req_f1_u.has_value()) {
        ipv4_req.f1_u = *other_info->ipv4_num_req_f1_u;
      }
      if (other_info->ipv4_num_req_non_f1.has_value()) {
        ipv4_req.non_f1 = *other_info->ipv4_num_req_non_f1;
      }
      req.ipv4_addresses_requested = ipv4_req;
    }
    if (other_info->ipv6_num_req_all_traffic.has_value() or other_info->ipv6_num_req_f1_c.has_value() or
        other_info->ipv6_num_req_f1_u.has_value() or other_info->ipv6_num_req_non_f1.has_value()) {
      f1ap_iab_tnl_addresses_requested ipv6_req;
      if (other_info->ipv6_num_req_all_traffic.has_value()) {
        ipv6_req.all_traffic = *other_info->ipv6_num_req_all_traffic;
      }
      if (other_info->ipv6_num_req_f1_c.has_value()) {
        ipv6_req.f1_c = *other_info->ipv6_num_req_f1_c;
      }
      if (other_info->ipv6_num_req_f1_u.has_value()) {
        ipv6_req.f1_u = *other_info->ipv6_num_req_f1_u;
      }
      if (other_info->ipv6_num_req_non_f1.has_value()) {
        ipv6_req.non_f1 = *other_info->ipv6_num_req_non_f1;
      }
      req.ipv6_addresses_requested = ipv6_req;
    }
  }
  if (not req.ipv4_addresses_requested.has_value() and not req.ipv6_addresses_requested.has_value()) {
    req.ipv4_addresses_requested = f1ap_iab_tnl_addresses_requested{.all_traffic = 1};
  }
  return req;
}

f1ap_ue_context_modification_request iab_integration_routine::build_ue_ctxt_mod_request()
{
  f1ap_ue_context_modification_request req;
  req.ue_index        = ue_index;
  req.cfg_bap_address = bap_address;

  if (cu_cp_ue* ue = ue_mng.find_du_ue(ue_index); ue != nullptr && ue->get_rrc_ue() != nullptr) {
    if (byte_buffer packed_meas_cfg = ue->get_rrc_ue()->get_packed_meas_config(); !packed_meas_cfg.empty()) {
      req.cu_to_du_rrc_info.emplace().meas_cfg = std::move(packed_meas_cfg);
    }
    req.serving_cell_mo = ue->get_rrc_ue()->get_serving_cell_mo();
  }

  f1ap_bh_ch_to_setup bh_ch;
  bh_ch.bh_rlc_ch_id = 1;
  bh_ch.mode         = rlc_mode::am;
  bh_ch.bap_layer_bh_rlc_map_to_add.push_back(
      {.mapping_info_idx = 0, .next_hop_bap_address = bap_address, .egress_bh_rlc_ch_id = 1});
  req.bh_chs_to_be_setup_mod_list.push_back(std::move(bh_ch));
  return req;
}

std::optional<rrc_reconfiguration_procedure_request> iab_integration_routine::build_rrc_reconfig_request()
{
  assigned_f1c_ips.clear();
  assigned_f1u_ips.clear();

  rrc_reconfiguration_procedure_request req;
  if (not ue_ctxt_mod_resp.du_to_cu_rrc_info.cell_group_cfg.empty()) {
    req.non_crit_ext.emplace().master_cell_group = ue_ctxt_mod_resp.du_to_cu_rrc_info.cell_group_cfg.copy();
  }

  // Standardize primary path_id = 0 in defaultUL-BAP-RoutingID-r16 (TS 38.331 §6.3.2 / TS 38.340 §5.2).
  rrc_bap_config bap_cfg;
  bap_cfg.bap_address               = bap_address;
  bap_cfg.default_ul_bap_routing_id = rrc_bap_routing_id{donor_bap_address, 0U};
  bap_cfg.default_ul_bh_rlc_channel = 1;
  bap_cfg.flow_ctrl_feedback_type   = rrc_bap_config::flow_ctrl_feedback_type_t::per_bh_rlc_ch;
  req.bap_cfg_r16                   = bap_cfg;

  rrc_iab_ip_addr_cfg_list ip_list;
  if (tnl_resp.success and not tnl_resp.allocated_tnl_addresses.empty()) {
    uint8_t idx = 1;
    for (const f1ap_iab_tnl_address& tnl : tnl_resp.allocated_tnl_addresses) {
      if (idx > 32U) {
        break;
      }
      rrc_iab_ip_addr_cfg item;
      item.ip_address_idx       = idx++;
      item.usage                = to_rrc_ip_usage(tnl.usage);
      item.donor_du_bap_address = donor_bap_address;
      if (tnl.type == f1ap_iab_tnl_address::addr_type::ipv4) {
        item.ipv4_address     = tnl.ipv4_addr;
        const uint32_t ip_u32 = iab_topology_manager::ipv4_bytes_to_u32(tnl.ipv4_addr);
        if (not tnl.usage.has_value()) {
          assigned_f1c_ips.push_back(ip_u32);
          assigned_f1u_ips.push_back(ip_u32);
        } else if (tnl.usage == f1ap_iab_tnl_address_usage::f1_u) {
          assigned_f1u_ips.push_back(ip_u32);
        } else if (tnl.usage == f1ap_iab_tnl_address_usage::f1_c) {
          assigned_f1c_ips.push_back(ip_u32);
        }
      } else if (tnl.type == f1ap_iab_tnl_address::addr_type::ipv6) {
        item.ipv6_address = tnl.ipv6_addr;
      } else if (tnl.type == f1ap_iab_tnl_address::addr_type::ipv6_prefix) {
        item.ipv6_prefix = tnl.ipv6_prefix;
      }
      ip_list.to_add_mod_list.push_back(item);
    }
  } else {
    rrc_iab_ip_addr_cfg fallback;
    fallback.ip_address_idx = 1;
    if (topo_mng != nullptr) {
      const std::optional<uint32_t> ip_u32 = topo_mng->allocate_fallback_ipv4(ue_index);
      if (not ip_u32.has_value()) {
        logger.error("ue={}: Failed to allocate fallback IPv4 TNL address (pool exhausted)", ue_index);
        return std::nullopt;
      }
      fallback.ipv4_address = iab_topology_manager::u32_to_ipv4_bytes(*ip_u32);
      assigned_f1c_ips.push_back(*ip_u32);
    } else {
      fallback.ipv4_address = make_local_fallback_ipv4(f1_ip_pool_prefix, ue_index);
      assigned_f1c_ips.push_back(iab_topology_manager::ipv4_bytes_to_u32(*fallback.ipv4_address));
    }
    fallback.usage                = rrc_iab_ip_addr_cfg::ip_usage_t::f1_c;
    fallback.donor_du_bap_address = donor_bap_address;
    ip_list.to_add_mod_list.push_back(fallback);
  }
  req.iab_ip_addr_cfg_list_r16 = std::move(ip_list);
  if (iab_cfg.tdd_hsna_enabled) {
    asn1::rrc_nr::cell_group_cfg_s cell_group_cfg;
    bool                           unpacked = true;
    if (req.non_crit_ext.has_value() and not req.non_crit_ext->master_cell_group.empty()) {
      asn1::cbit_ref bref(req.non_crit_ext->master_cell_group);
      unpacked = (asn1::unpack(cell_group_cfg, bref) == asn1::OCUDUASN_SUCCESS);
    }
    if (unpacked) {
      rrc_availability_ind_r16 avail_ind;
      avail_ind.ai_rnti_r16             = iab_cfg.ai_rnti;
      avail_ind.dci_payload_size_ai_r16 = iab_cfg.dci_2_5_payload_size_bits;
      rrc_availability_combinations_per_cell_r16 pc;
      pc.per_cell_idx           = 0;
      pc.iab_du_cell_id         = bap_address;
      pc.position_in_dci_ai_r16 = 0;
      // TS 38.213 §14 Table 14-1: resourceAvailability is a 3-bit IA mask (0x01=DL, 0x02=UL, 0x04=Flex):
      // cid=0 -> {0} (NA), cid=1 -> {7} (DL+UL+Flex IA), cid=2 -> {1} (DL IA), cid=3 -> {2} (UL IA).
      pc.combinations.push_back({0U, {0U}});
      pc.combinations.push_back({1U, {7U}});
      pc.combinations.push_back({2U, {1U}});
      pc.combinations.push_back({3U, {2U}});
      avail_ind.to_add_mod_list.push_back(std::move(pc));

      std::vector<rrc_search_space_ext_r16_dci_2_5> ss_list;
      const uint16_t dci_period = static_cast<uint16_t>(std::max<uint32_t>(1U, iab_cfg.hsna_period_slots));
      const uint16_t dci_offset = (dci_period > 2U) ? 2U : 0U;
      ss_list.push_back({.search_space_id         = 3,
                         .coreset_id_r16          = 0,
                         .nrof_candidates_al4     = 2,
                         .monitoring_period_slots = dci_period,
                         .monitoring_slot_offset  = dci_offset});

      cell_group_cfg.sp_cell_cfg_present                 = true;
      cell_group_cfg.sp_cell_cfg.sp_cell_cfg_ded_present = true;
      fill_asn1_serving_cell_iab_tdd(
          cell_group_cfg.sp_cell_cfg.sp_cell_cfg_ded, std::nullopt, avail_ind, std::nullopt, ss_list);

      std::vector<rrc_iab_resource_cfg_r17> res_cfgs;
      if (not iab_cfg.hsna_soft_slots.empty()) {
        rrc_iab_resource_cfg_r17 rc;
        rc.iab_resource_cfg_id              = 1;
        switch (iab_cfg.hsna_period_slots) {
          case 10U:
            rc.periodicity_slot_list = rrc_iab_resource_cfg_r17::periodicity_t::ms5;
            break;
          case 40U:
            rc.periodicity_slot_list = rrc_iab_resource_cfg_r17::periodicity_t::ms20;
            break;
          case 80U:
            rc.periodicity_slot_list = rrc_iab_resource_cfg_r17::periodicity_t::ms40;
            break;
          case 20U:
          default:
            rc.periodicity_slot_list = rrc_iab_resource_cfg_r17::periodicity_t::ms10;
            break;
        }
        rc.slot_list_subcarrier_spacing_idx = 1; // 30 kHz
        for (uint32_t s : iab_cfg.hsna_soft_slots) {
          rc.slot_list.push_back(static_cast<uint16_t>(s));
        }
        res_cfgs.push_back(std::move(rc));
      }
      fill_asn1_cell_group_cfg_iab(cell_group_cfg, bap_address, {}, {}, res_cfgs, {});
      req.non_crit_ext.emplace().master_cell_group = pack_into_pdu(cell_group_cfg, "CellGroupConfig-IAB-TDD");
    }
  }
  if (cu_cp_ue* ue = ue_mng.find_du_ue(ue_index); ue != nullptr && ue->get_rrc_ue() != nullptr) {
    req.meas_cfg = ue->get_rrc_ue()->generate_meas_config(std::nullopt);
  }
  return req;
}

void iab_integration_routine::operator()(coro_context<async_task<bool>>& ctx)
{
  CORO_BEGIN(ctx);

  {
    cu_cp_ue* ue = ue_mng.find_du_ue(ue_index);
    if (ue == nullptr or ue->get_rrc_ue() == nullptr) {
      logger.warning("ue={}: Cannot start \"{}\" — UE/RRC context missing", ue_index, name());
      CORO_EARLY_RETURN(false);
    }
  }

  // Step 1: Request IAB TNL address allocation via F1AP proc 34.
  tnl_req = build_tnl_request();
  CORO_AWAIT_VALUE(tnl_resp, f1ap_if_mng.handle_iab_tnl_address_allocation(tnl_req));

  // Step 2: Configure BH-RLC channel 1 (AM) and BAP address on parent DU via F1AP UEContextModificationRequest.
  mod_req = build_ue_ctxt_mod_request();
  CORO_AWAIT_VALUE(ue_ctxt_mod_resp, f1ap_ue_ctxt_mng.handle_ue_context_modification_request(mod_req));
  if (not ue_ctxt_mod_resp.success) {
    logger.warning("ue={}: \"{}\" F1AP UEContextModificationRequest for BH-RLC failed", ue_index, name());
    CORO_EARLY_RETURN(false);
  }

  // Step 3: Send RRCReconfiguration carrying bap-Config-r16, iab-IP-AddressConfigurationList-r16, and DU CellGroupConfig.
  {
    cu_cp_ue* ue = ue_mng.find_du_ue(ue_index);
    if (ue == nullptr or ue->get_rrc_ue() == nullptr) {
      logger.warning("ue={}: UE/RRC context vanished during \"{}\"", ue_index, name());
      CORO_EARLY_RETURN(false);
    }
    target_rrc_ue = ue->get_rrc_ue();
  }
  {
    std::optional<rrc_reconfiguration_procedure_request> maybe_rrc = build_rrc_reconfig_request();
    if (not maybe_rrc.has_value()) {
      logger.warning("ue={}: \"{}\" Aborting integration — IAB TNL IPv4 pool exhausted", ue_index, name());
      CORO_EARLY_RETURN(false);
    }
    rrc_req = std::move(*maybe_rrc);
  }
  if (on_ipsec_provision && not on_ipsec_provision(assigned_f1c_ips, assigned_f1u_ips)) {
    logger.warning("ue={}: \"{}\" Aborting integration — IAB IPsec provisioning failed", ue_index, name());
    CORO_EARLY_RETURN(false);
  }
  logger.info("ue={}: Sending IAB RRCReconfiguration (mobile_iab={} bap_addr=0x{:03x} parent_bap=0x{:03x} donor_bap=0x{:03x})",
              ue_index,
              is_mobile_iab,
              bap_address,
              parent_bap_address,
              donor_bap_address);
  CORO_AWAIT_VALUE(rrc_ok, target_rrc_ue->handle_rrc_reconfiguration_request(rrc_req));

  if (rrc_ok) {
    if (topo_mng != nullptr) {
      topo_mng->register_iab_mt(ue_index,
                                parent_du_index,
                                bap_address,
                                parent_bap_address,
                                is_mobile_iab,
                                assigned_f1c_ips,
                                assigned_f1u_ips,
                                /*default_bh_rlc_ch=*/1U);
    }
    // Schedule non-blocking route update post-completion so InitialContextSetupResponse is never delayed.
    if (on_integration_complete) {
      on_integration_complete();
    }
  } else if (on_ipsec_remove && not assigned_f1c_ips.empty()) {
    on_ipsec_remove(assigned_f1c_ips);
  }

  CORO_RETURN(rrc_ok);
}
