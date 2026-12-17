// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "xnap_iab_transport_migration_procedure.h"
#include "../xnap_asn1_converters.h"
#include "ocudu/asn1/xnap/common.h"
#include "ocudu/asn1/xnap/xnap.h"
#include "ocudu/asn1/xnap/xnap_ies.h"
#include "ocudu/ran/up_transport_layer_info.h"
#include <algorithm>

using namespace ocudu;
using namespace ocudu::ocucp;
using namespace asn1::xnap;

namespace {

void tla_to_iab_tnl_address(iab_tnl_address_c& out, const transport_layer_address& tla)
{
  auto bytes = tla.to_bytes();
  if (bytes.size() == 4) {
    auto& bs = out.set_ip_v4_address();
    std::reverse_copy(bytes.begin(), bytes.end(), bs.data());
  } else if (bytes.size() == 16) {
    auto& bs = out.set_ip_v6_address();
    std::reverse_copy(bytes.begin(), bytes.end(), bs.data());
  } else {
    auto& bs = out.set_ip_v4_address();
    bs.from_number(0);
  }
}

transport_layer_address iab_tnl_address_to_tla(const iab_tnl_address_c& in)
{
  switch (in.type().value) {
    case iab_tnl_address_c::types_opts::ip_v4_address:
      return tla_from_asn1_bitstring(in.ip_v4_address());
    case iab_tnl_address_c::types_opts::ip_v6_address:
      return tla_from_asn1_bitstring(in.ip_v6_address());
    case iab_tnl_address_c::types_opts::ip_v6_prefix:
      return tla_from_asn1_bitstring(in.ip_v6_prefix());
    default:
      return {};
  }
}

iab_tnl_address_usage_e tnl_usage_to_asn1(uint8_t usage)
{
  switch (usage) {
    case 0:
      return iab_tnl_address_usage_opts::f1_c;
    case 1:
      return iab_tnl_address_usage_opts::f1_u;
    case 2:
      return iab_tnl_address_usage_opts::non_f1;
    default:
      return iab_tnl_address_usage_opts::all;
  }
}

uint8_t asn1_to_tnl_usage(const iab_tnl_address_usage_e& usage)
{
  switch (usage.value) {
    case iab_tnl_address_usage_opts::f1_c:
      return 0;
    case iab_tnl_address_usage_opts::f1_u:
      return 1;
    case iab_tnl_address_usage_opts::non_f1:
      return 2;
    default:
      return 3;
  }
}

bap_routing_id_s bap_routing_id_to_asn1(const xnap_iab_bap_routing_id& id)
{
  bap_routing_id_s out;
  out.bap_address.from_number(id.bap_address);
  out.bap_path_id.from_number(id.bap_path_id);
  return out;
}

xnap_iab_bap_routing_id asn1_to_bap_routing_id(const bap_routing_id_s& in)
{
  xnap_iab_bap_routing_id out;
  out.bap_address = static_cast<uint16_t>(in.bap_address.to_number());
  out.bap_path_id = static_cast<uint16_t>(in.bap_path_id.to_number());
  return out;
}

void traffic_profile_to_asn1(traffic_profile_c& out, const xnap_iab_traffic_profile& in)
{
  if (in.up_qos.has_value()) {
    out.set_up_traffic() = qos_flow_level_qos_parameters_to_asn1(*in.up_qos);
    return;
  }
  auto& non_up = out.set_non_up_traffic().set_non_up_traffic_type();
  switch (in.non_up_type.value_or(0)) {
    case 0:
      non_up.value = non_up_traffic_type_opts::ueassociatedf1ap;
      break;
    case 1:
      non_up.value = non_up_traffic_type_opts::nonueassociatedf1ap;
      break;
    default:
      non_up.value = non_up_traffic_type_opts::nonf1;
      break;
  }
}

xnap_iab_traffic_profile asn1_to_traffic_profile(const traffic_profile_c& in)
{
  xnap_iab_traffic_profile out;
  if (in.type() == traffic_profile_c::types_opts::up_traffic) {
    out.up_qos = asn1_to_qos_flow_level_qos_parameters(in.up_traffic());
  } else if (in.type() == traffic_profile_c::types_opts::non_up_traffic and
             in.non_up_traffic().type() == non_up_traffic_c::types_opts::non_up_traffic_type) {
    switch (in.non_up_traffic().non_up_traffic_type().value) {
      case non_up_traffic_type_opts::ueassociatedf1ap:
        out.non_up_type = 0;
        break;
      case non_up_traffic_type_opts::nonueassociatedf1ap:
        out.non_up_type = 1;
        break;
      default:
        out.non_up_type = 2;
        break;
    }
  }
  return out;
}

f1_terminating_bh_info_item_s f1_bh_info_to_asn1(const xnap_iab_f1_terminating_bh_info& in)
{
  f1_terminating_bh_info_item_s out;
  out.bh_info_idx = in.bh_info_idx;
  tla_to_iab_tnl_address(out.dl_tnl_address, in.dl_tnl_address);
  if (in.dl_egress_bap_routing_id.has_value()) {
    out.dl_f1_terminating_bh_info_present                  = true;
    out.dl_f1_terminating_bh_info.egress_bap_routing_id    = bap_routing_id_to_asn1(*in.dl_egress_bap_routing_id);
    out.dl_f1_terminating_bh_info.egress_bh_rlc_ch_id.from_number(in.dl_egress_bh_rlc_ch_id);
  }
  if (in.ul_ingress_bap_routing_id.has_value()) {
    out.ul_f1_terminating_bh_info_present                  = true;
    out.ul_f1_terminating_bh_info.ingress_bap_routing_id   = bap_routing_id_to_asn1(*in.ul_ingress_bap_routing_id);
    out.ul_f1_terminating_bh_info.ingress_bh_rlc_ch_id.from_number(in.ul_ingress_bh_rlc_ch_id);
  }
  return out;
}

xnap_iab_f1_terminating_bh_info asn1_to_f1_bh_info(const f1_terminating_bh_info_item_s& in)
{
  xnap_iab_f1_terminating_bh_info out;
  out.bh_info_idx    = in.bh_info_idx;
  out.dl_tnl_address = iab_tnl_address_to_tla(in.dl_tnl_address);
  if (in.dl_f1_terminating_bh_info_present) {
    out.dl_egress_bap_routing_id = asn1_to_bap_routing_id(in.dl_f1_terminating_bh_info.egress_bap_routing_id);
    out.dl_egress_bh_rlc_ch_id   = static_cast<uint16_t>(in.dl_f1_terminating_bh_info.egress_bh_rlc_ch_id.to_number());
  }
  if (in.ul_f1_terminating_bh_info_present) {
    out.ul_ingress_bap_routing_id = asn1_to_bap_routing_id(in.ul_f1_terminating_bh_info.ingress_bap_routing_id);
    out.ul_ingress_bh_rlc_ch_id   = static_cast<uint16_t>(in.ul_f1_terminating_bh_info.ingress_bh_rlc_ch_id.to_number());
  }
  return out;
}

non_f1_terminating_topology_bh_info_s
non_f1_topo_to_asn1(const std::vector<xnap_iab_non_f1_terminating_bh_info>& list,
                    const std::vector<xnap_iab_bap_ctrl_rlc_ch>&            ctrl_list)
{
  non_f1_terminating_topology_bh_info_s out;
  for (const auto& bh : list) {
    if (out.non_f1_terminating_bh_info_list.size() >= 1024U) {
      break;
    }
    non_f1_terminating_bh_info_item_s item;
    item.bh_info_idx = bh.bh_info_idx;
    if (bh.dl_ingress_bap_routing_id.has_value()) {
      item.dl_non_f1_terminating_bh_info_present               = true;
      item.dl_non_f1_terminating_bh_info.ingress_bap_routing_id = bap_routing_id_to_asn1(*bh.dl_ingress_bap_routing_id);
      item.dl_non_f1_terminating_bh_info.ingress_bh_rlc_ch_id.from_number(bh.dl_ingress_bh_rlc_ch_id);
      item.dl_non_f1_terminating_bh_info.priorhop_bap_address.from_number(bh.dl_priorhop_bap_address);
    }
    if (bh.ul_egress_bap_routing_id.has_value()) {
      item.ul_non_f1_terminating_bh_info_present               = true;
      item.ul_non_f1_terminating_bh_info.egress_bap_routing_id = bap_routing_id_to_asn1(*bh.ul_egress_bap_routing_id);
      item.ul_non_f1_terminating_bh_info.egress_bh_rlc_ch_id.from_number(bh.ul_egress_bh_rlc_ch_id);
      item.ul_non_f1_terminating_bh_info.nexthop_bap_address.from_number(bh.ul_nexthop_bap_address);
    }
    out.non_f1_terminating_bh_info_list.push_back(item);
  }
  if (out.non_f1_terminating_bh_info_list.size() == 0U) {
    non_f1_terminating_bh_info_item_s fallback;
    fallback.bh_info_idx = 1;
    out.non_f1_terminating_bh_info_list.push_back(fallback);
  }
  for (const auto& ctrl : ctrl_list) {
    if (out.bap_ctrl_pdu_rlc_ch_list.size() >= 2U) {
      break;
    }
    bap_ctrl_pdu_rlc_ch_item_s c;
    c.bh_rlc_ch_id.from_number(ctrl.bh_rlc_ch_id);
    c.nexthop_bap_address.from_number(ctrl.nexthop_bap_address);
    out.bap_ctrl_pdu_rlc_ch_list.push_back(c);
  }
  return out;
}

void asn1_to_non_f1_topo(std::vector<xnap_iab_non_f1_terminating_bh_info>& list,
                         std::vector<xnap_iab_bap_ctrl_rlc_ch>&            ctrl_list,
                         const non_f1_terminating_topology_bh_info_s&      in)
{
  for (const auto& item : in.non_f1_terminating_bh_info_list) {
    xnap_iab_non_f1_terminating_bh_info bh;
    bh.bh_info_idx = item.bh_info_idx;
    if (item.dl_non_f1_terminating_bh_info_present) {
      bh.dl_ingress_bap_routing_id =
          asn1_to_bap_routing_id(item.dl_non_f1_terminating_bh_info.ingress_bap_routing_id);
      bh.dl_ingress_bh_rlc_ch_id =
          static_cast<uint16_t>(item.dl_non_f1_terminating_bh_info.ingress_bh_rlc_ch_id.to_number());
      bh.dl_priorhop_bap_address =
          static_cast<uint16_t>(item.dl_non_f1_terminating_bh_info.priorhop_bap_address.to_number());
    }
    if (item.ul_non_f1_terminating_bh_info_present) {
      bh.ul_egress_bap_routing_id =
          asn1_to_bap_routing_id(item.ul_non_f1_terminating_bh_info.egress_bap_routing_id);
      bh.ul_egress_bh_rlc_ch_id =
          static_cast<uint16_t>(item.ul_non_f1_terminating_bh_info.egress_bh_rlc_ch_id.to_number());
      bh.ul_nexthop_bap_address =
          static_cast<uint16_t>(item.ul_non_f1_terminating_bh_info.nexthop_bap_address.to_number());
    }
    list.push_back(bh);
  }
  for (const auto& ctrl : in.bap_ctrl_pdu_rlc_ch_list) {
    xnap_iab_bap_ctrl_rlc_ch c;
    c.bh_rlc_ch_id        = static_cast<uint16_t>(ctrl.bh_rlc_ch_id.to_number());
    c.nexthop_bap_address = static_cast<uint16_t>(ctrl.nexthop_bap_address.to_number());
    ctrl_list.push_back(c);
  }
}

void tnl_addr_list_to_asn1(iab_tnl_address_resp_s& out, const std::vector<xnap_iab_tnl_addr_item>& list)
{
  for (const auto& item : list) {
    iab_allocated_tnl_address_item_s a;
    tla_to_iab_tnl_address(a.iab_tnl_address, item.addr);
    a.iab_tnl_address_usage_present = true;
    a.iab_tnl_address_usage         = tnl_usage_to_asn1(item.usage);
    if (item.associated_donor_du_bap_address.has_value()) {
      a.associated_donor_du_address_present = true;
      a.associated_donor_du_address.from_number(*item.associated_donor_du_bap_address);
    }
    out.iab_allocated_tnl_address_list.push_back(a);
  }
}

void asn1_to_tnl_addr_list(std::vector<xnap_iab_tnl_addr_item>& list, const iab_tnl_address_resp_s& in)
{
  for (const auto& a : in.iab_allocated_tnl_address_list) {
    xnap_iab_tnl_addr_item item;
    item.addr = iab_tnl_address_to_tla(a.iab_tnl_address);
    if (a.iab_tnl_address_usage_present) {
      item.usage = asn1_to_tnl_usage(a.iab_tnl_address_usage);
    }
    if (a.associated_donor_du_address_present) {
      item.associated_donor_du_bap_address = static_cast<uint16_t>(a.associated_donor_du_address.to_number());
    }
    list.push_back(item);
  }
}

f1ap_hsna_resource_type asn1_hsna_to_common(h_sn_a_dl_opts::options v)
{
  switch (v) {
    case h_sn_a_dl_opts::hard:
      return f1ap_hsna_resource_type::hard;
    case h_sn_a_dl_opts::soft:
      return f1ap_hsna_resource_type::soft;
    default:
      return f1ap_hsna_resource_type::not_available;
  }
}

f1ap_hsna_resource_type asn1_hsna_ul_to_common(h_sn_a_ul_opts::options v)
{
  switch (v) {
    case h_sn_a_ul_opts::hard:
      return f1ap_hsna_resource_type::hard;
    case h_sn_a_ul_opts::soft:
      return f1ap_hsna_resource_type::soft;
    default:
      return f1ap_hsna_resource_type::not_available;
  }
}

f1ap_hsna_resource_type asn1_hsna_flex_to_common(h_sn_a_flex_opts::options v)
{
  switch (v) {
    case h_sn_a_flex_opts::hard:
      return f1ap_hsna_resource_type::hard;
    case h_sn_a_flex_opts::soft:
      return f1ap_hsna_resource_type::soft;
    default:
      return f1ap_hsna_resource_type::not_available;
  }
}

h_sn_a_dl_e common_hsna_dl_to_asn1(f1ap_hsna_resource_type t)
{
  h_sn_a_dl_e e;
  e.value = t == f1ap_hsna_resource_type::hard   ? h_sn_a_dl_opts::hard
            : t == f1ap_hsna_resource_type::soft ? h_sn_a_dl_opts::soft
                                                 : h_sn_a_dl_opts::notavailable;
  return e;
}

h_sn_a_ul_e common_hsna_ul_to_asn1(f1ap_hsna_resource_type t)
{
  h_sn_a_ul_e e;
  e.value = t == f1ap_hsna_resource_type::hard   ? h_sn_a_ul_opts::hard
            : t == f1ap_hsna_resource_type::soft ? h_sn_a_ul_opts::soft
                                                 : h_sn_a_ul_opts::notavailable;
  return e;
}

h_sn_a_flex_e common_hsna_flex_to_asn1(f1ap_hsna_resource_type t)
{
  h_sn_a_flex_e e;
  e.value = t == f1ap_hsna_resource_type::hard   ? h_sn_a_flex_opts::hard
            : t == f1ap_hsna_resource_type::soft ? h_sn_a_flex_opts::soft
                                                 : h_sn_a_flex_opts::notavailable;
  return e;
}

iab_cell_info_s xnap_iab_cell_info_to_asn1(const xnap_iab_cell_info& cell)
{
  iab_cell_info_s out;
  out.nr_cgi = cgi_to_asn1(cell.nr_cgi);
  if (cell.hsna_cfg.has_value()) {
    out.iab_du_cell_res_cfg_mode_info_present = true;
    auto& tdd                                 = out.iab_du_cell_res_cfg_mode_info.set_tdd();
    auto& cfg                                 = tdd.gnb_du_cell_res_cfg_tdd;
    cfg.subcarrier_spacing.value              = cell.hsna_cfg->subcarrier_spacing_khz == 15
                                                    ? subcarrier_spacing_opts::khz15
                                                    : subcarrier_spacing_opts::khz30;
    cfg.hsn_a_tx_periodicity.value            = static_cast<h_sn_a_tx_periodicity_opts::options>(
        static_cast<unsigned>(cell.hsna_cfg->hsna_tx_periodicity));
    for (const auto& s : cell.hsna_cfg->hsna_slot_cfg_list) {
      hs_nas_lot_cfg_item_s item;
      if (s.dl.has_value()) {
        item.hsn_a_dl_present = true;
        item.hsn_a_dl         = common_hsna_dl_to_asn1(*s.dl);
      }
      if (s.ul.has_value()) {
        item.hsn_a_ul_present = true;
        item.hsn_a_ul         = common_hsna_ul_to_asn1(*s.ul);
      }
      if (s.flexible.has_value()) {
        item.hsn_a_flex_present = true;
        item.hsn_a_flex         = common_hsna_flex_to_asn1(*s.flexible);
      }
      cfg.hnsa_slot_cfg_list.push_back(item);
    }
  }
  if (cell.stc_info.has_value()) {
    out.iab_stc_info_present = true;
    for (const auto& stc : cell.stc_info->items) {
      iab_stc_info_item_s item;
      item.ssb_freq_info = stc.ssb_freq_info;
      item.ssb_subcarrier_spacing.value =
          stc.ssb_subcarrier_spacing_khz == 15 ? ssb_subcarrier_spacing_opts::khz15 : ssb_subcarrier_spacing_opts::khz30;
      item.ssb_tx_periodicity.value = stc.ssb_tx_periodicity_sf == 10   ? ssb_tx_periodicity_opts::sf10
                                      : stc.ssb_tx_periodicity_sf == 40 ? ssb_tx_periodicity_opts::sf40
                                      : stc.ssb_tx_periodicity_sf == 80 ? ssb_tx_periodicity_opts::sf80
                                                                        : ssb_tx_periodicity_opts::sf20;
      item.ssb_tx_timing_offset     = stc.ssb_tx_timing_offset;
      if (stc.ssb_tx_bitmap_len == 4) {
        item.ssb_tx_bitmap.set_short_bitmap().from_number(stc.ssb_tx_bitmap);
      } else if (stc.ssb_tx_bitmap_len == 64) {
        item.ssb_tx_bitmap.set_long_bitmap().from_number(stc.ssb_tx_bitmap);
      } else {
        item.ssb_tx_bitmap.set_medium_bitmap().from_number(stc.ssb_tx_bitmap);
      }
      out.iab_stc_info.iab_stc_info_list.push_back(item);
    }
  }
  return out;
}

xnap_iab_cell_info asn1_to_xnap_iab_cell_info(const iab_cell_info_s& in)
{
  xnap_iab_cell_info out;
  if (auto cgi = asn1_to_cgi(in.nr_cgi)) {
    out.nr_cgi = *cgi;
  }
  if (in.iab_du_cell_res_cfg_mode_info_present and
      in.iab_du_cell_res_cfg_mode_info.type() == iab_du_cell_res_cfg_mode_info_c::types_opts::tdd) {
    const auto&                  cfg = in.iab_du_cell_res_cfg_mode_info.tdd().gnb_du_cell_res_cfg_tdd;
    f1ap_iab_du_cell_resource_cfg hsna;
    hsna.nr_cgi                 = out.nr_cgi;
    hsna.subcarrier_spacing_khz = cfg.subcarrier_spacing.value == subcarrier_spacing_opts::khz15 ? 15 : 30;
    hsna.hsna_tx_periodicity    = static_cast<f1ap_hsna_tx_periodicity>(static_cast<unsigned>(cfg.hsn_a_tx_periodicity.value));
    for (const auto& s : cfg.hnsa_slot_cfg_list) {
      f1ap_hsna_slot_cfg slot;
      if (s.hsn_a_dl_present) {
        slot.dl = asn1_hsna_to_common(s.hsn_a_dl.value);
      }
      if (s.hsn_a_ul_present) {
        slot.ul = asn1_hsna_ul_to_common(s.hsn_a_ul.value);
      }
      if (s.hsn_a_flex_present) {
        slot.flexible = asn1_hsna_flex_to_common(s.hsn_a_flex.value);
      }
      hsna.hsna_slot_cfg_list.push_back(slot);
    }
    out.hsna_cfg = std::move(hsna);
  }
  if (in.iab_stc_info_present) {
    f1ap_iab_stc_info stc_list;
    for (const auto& item : in.iab_stc_info.iab_stc_info_list) {
      f1ap_iab_stc_info_item stc;
      stc.ssb_freq_info = item.ssb_freq_info;
      stc.ssb_subcarrier_spacing_khz =
          item.ssb_subcarrier_spacing.value == ssb_subcarrier_spacing_opts::khz15 ? 15 : 30;
      stc.ssb_tx_periodicity_sf = item.ssb_tx_periodicity.to_number();
      stc.ssb_tx_timing_offset  = item.ssb_tx_timing_offset;
      if (item.ssb_tx_bitmap.type() == ssb_tx_bitmap_c::types_opts::short_bitmap) {
        stc.ssb_tx_bitmap     = item.ssb_tx_bitmap.short_bitmap().to_number();
        stc.ssb_tx_bitmap_len = 4;
      } else if (item.ssb_tx_bitmap.type() == ssb_tx_bitmap_c::types_opts::medium_bitmap) {
        stc.ssb_tx_bitmap     = item.ssb_tx_bitmap.medium_bitmap().to_number();
        stc.ssb_tx_bitmap_len = 8;
      } else if (item.ssb_tx_bitmap.type() == ssb_tx_bitmap_c::types_opts::long_bitmap) {
        stc.ssb_tx_bitmap     = item.ssb_tx_bitmap.long_bitmap().to_number();
        stc.ssb_tx_bitmap_len = 64;
      }
      stc_list.items.push_back(stc);
    }
    out.stc_info = std::move(stc_list);
  }
  return out;
}

} // namespace

void ocudu::ocucp::iab_migration_mgmt_request_to_asn1(iab_transport_migration_management_request_ies_container& asn1_req,
                                                      const xnap_iab_transport_migration_management_request& req)
{
  asn1_req.f1_terminating_iab_donor_ue_xnap_id     = req.f1_terminating_donor_ue_xnap_id;
  asn1_req.non_f1_terminating_iab_donor_ue_xnap_id = req.non_f1_terminating_donor_ue_xnap_id;

  if (not req.traffic_to_be_added.empty()) {
    asn1_req.traffic_to_be_added_list_present = true;
    for (const auto& t : req.traffic_to_be_added) {
      traffic_to_be_added_item_s item;
      item.traffic_idx = t.traffic_idx;
      traffic_profile_to_asn1(item.traffic_profile, t.profile);
      if (not t.f1_term_bh_info_list.empty()) {
        item.f1_terminating_topology_bh_info_present = true;
        for (const auto& bh : t.f1_term_bh_info_list) {
          item.f1_terminating_topology_bh_info.f1_terminating_bh_info_list.push_back(f1_bh_info_to_asn1(bh));
        }
      }
      asn1_req.traffic_to_be_added_list.push_back(item);
    }
  }

  if (not req.traffic_to_be_modified.empty()) {
    asn1_req.traffic_to_be_modified_list_present = true;
    for (const auto& t : req.traffic_to_be_modified) {
      traffic_to_be_modified_item_s item;
      item.traffic_idx             = t.traffic_idx;
      item.traffic_profile_present = true;
      traffic_profile_to_asn1(item.traffic_profile, t.profile);
      if (not t.f1_term_bh_info_list.empty()) {
        item.f1_terminating_topology_bh_info_present = true;
        for (const auto& bh : t.f1_term_bh_info_list) {
          item.f1_terminating_topology_bh_info.f1_terminating_bh_info_list.push_back(f1_bh_info_to_asn1(bh));
        }
      }
      asn1_req.traffic_to_be_modified_list.push_back(item);
    }
  }

  if (req.release_all_traffic) {
    asn1_req.traffic_to_be_release_info_present                     = true;
    asn1_req.traffic_to_be_release_info.release_type.set_full_release().value = all_traffic_ind_opts::true_value;
  }

  if (req.tnl_address_request.has_value()) {
    asn1_req.iab_tnl_address_request_present = true;
    auto&       treq                         = asn1_req.iab_tnl_address_request;
    const auto& r                            = *req.tnl_address_request;
    if (r.num_ipv4_all > 0) {
      treq.iab_ip_v4_addresses_requested_present                                          = true;
      treq.iab_ip_v4_addresses_requested.tnl_addresses_or_prefixes_requested_all_traffic_present = true;
      treq.iab_ip_v4_addresses_requested.tnl_addresses_or_prefixes_requested_all_traffic         = r.num_ipv4_all;
    }
    if (r.num_ipv4_f1_c > 0) {
      treq.iab_ip_v4_addresses_requested_present                                   = true;
      treq.iab_ip_v4_addresses_requested.tnl_addresses_or_prefixes_requested_f1_c_present = true;
      treq.iab_ip_v4_addresses_requested.tnl_addresses_or_prefixes_requested_f1_c         = r.num_ipv4_f1_c;
    }
    if (r.num_ipv4_f1_u > 0) {
      treq.iab_ip_v4_addresses_requested_present                                   = true;
      treq.iab_ip_v4_addresses_requested.tnl_addresses_or_prefixes_requested_f1_u_present = true;
      treq.iab_ip_v4_addresses_requested.tnl_addresses_or_prefixes_requested_f1_u         = r.num_ipv4_f1_u;
    }
    if (r.num_ipv4_non_f1 > 0) {
      treq.iab_ip_v4_addresses_requested_present                                     = true;
      treq.iab_ip_v4_addresses_requested.tnl_addresses_or_prefixes_requested_no_nf1_present = true;
      treq.iab_ip_v4_addresses_requested.tnl_addresses_or_prefixes_requested_no_nf1         = r.num_ipv4_non_f1;
    }
    treq.iab_ip_v6_request_type_present = false;
    if (not r.addrs_to_remove.empty()) {
      treq.iab_tnl_address_to_rem_list_present = true;
      for (const auto& rem : r.addrs_to_remove) {
        iab_tnl_address_to_rem_item_s rem_item;
        tla_to_iab_tnl_address(rem_item.iab_tnl_address, rem);
        treq.iab_tnl_address_to_rem_list.push_back(rem_item);
      }
    }
  }

  if (req.miab_mt_bap_address.has_value()) {
    asn1_req.miab_mt_bap_address_present = true;
    asn1_req.miab_mt_bap_address.from_number(*req.miab_mt_bap_address);
  }
}

void ocudu::ocucp::asn1_to_iab_migration_mgmt_request(
    xnap_iab_transport_migration_management_request&               req,
    const iab_transport_migration_management_request_ies_container& asn1_req)
{
  req.f1_terminating_donor_ue_xnap_id     = asn1_req.f1_terminating_iab_donor_ue_xnap_id;
  req.non_f1_terminating_donor_ue_xnap_id = asn1_req.non_f1_terminating_iab_donor_ue_xnap_id;

  if (asn1_req.traffic_to_be_added_list_present) {
    for (const auto& t : asn1_req.traffic_to_be_added_list) {
      xnap_iab_traffic_item item;
      item.traffic_idx = t.traffic_idx;
      item.profile     = asn1_to_traffic_profile(t.traffic_profile);
      if (t.f1_terminating_topology_bh_info_present) {
        for (const auto& bh : t.f1_terminating_topology_bh_info.f1_terminating_bh_info_list) {
          item.f1_term_bh_info_list.push_back(asn1_to_f1_bh_info(bh));
        }
      }
      req.traffic_to_be_added.push_back(std::move(item));
    }
  }

  if (asn1_req.traffic_to_be_modified_list_present) {
    for (const auto& t : asn1_req.traffic_to_be_modified_list) {
      xnap_iab_traffic_item item;
      item.traffic_idx = t.traffic_idx;
      if (t.traffic_profile_present) {
        item.profile = asn1_to_traffic_profile(t.traffic_profile);
      }
      if (t.f1_terminating_topology_bh_info_present) {
        for (const auto& bh : t.f1_terminating_topology_bh_info.f1_terminating_bh_info_list) {
          item.f1_term_bh_info_list.push_back(asn1_to_f1_bh_info(bh));
        }
      }
      req.traffic_to_be_modified.push_back(std::move(item));
    }
  }

  if (asn1_req.traffic_to_be_release_info_present and
      asn1_req.traffic_to_be_release_info.release_type.type() == traffic_release_type_c::types_opts::full_release) {
    req.release_all_traffic = true;
  }

  if (asn1_req.iab_tnl_address_request_present) {
    xnap_iab_tnl_addr_req treq;
    if (asn1_req.iab_tnl_address_request.iab_ip_v4_addresses_requested_present) {
      const auto& v4 = asn1_req.iab_tnl_address_request.iab_ip_v4_addresses_requested;
      if (v4.tnl_addresses_or_prefixes_requested_all_traffic_present) {
        treq.num_ipv4_all = v4.tnl_addresses_or_prefixes_requested_all_traffic;
      }
      if (v4.tnl_addresses_or_prefixes_requested_f1_c_present) {
        treq.num_ipv4_f1_c = v4.tnl_addresses_or_prefixes_requested_f1_c;
      }
      if (v4.tnl_addresses_or_prefixes_requested_f1_u_present) {
        treq.num_ipv4_f1_u = v4.tnl_addresses_or_prefixes_requested_f1_u;
      }
      if (v4.tnl_addresses_or_prefixes_requested_no_nf1_present) {
        treq.num_ipv4_non_f1 = v4.tnl_addresses_or_prefixes_requested_no_nf1;
      }
    }
    if (asn1_req.iab_tnl_address_request.iab_tnl_address_to_rem_list_present) {
      for (const auto& rem : asn1_req.iab_tnl_address_request.iab_tnl_address_to_rem_list) {
        treq.addrs_to_remove.push_back(iab_tnl_address_to_tla(rem.iab_tnl_address));
      }
    }
    req.tnl_address_request = std::move(treq);
  }

  if (asn1_req.miab_mt_bap_address_present) {
    req.miab_mt_bap_address = static_cast<uint16_t>(asn1_req.miab_mt_bap_address.to_number());
  }
}

void ocudu::ocucp::iab_migration_mgmt_response_to_asn1(xnap_message&                                          msg,
                                                       const xnap_iab_transport_migration_management_request& req,
                                                       const xnap_iab_transport_migration_management_response& resp)
{
  if (resp.success) {
    msg.pdu.set_successful_outcome();
    msg.pdu.successful_outcome().load_info_obj(ASN1_XNAP_ID_I_AB_TRANSPORT_MIGRATION_MANAGEMENT);
    auto& out = msg.pdu.successful_outcome().value.iab_transport_migration_management_resp();
    out->f1_terminating_iab_donor_ue_xnap_id =
        resp.f1_terminating_donor_ue_xnap_id != 0 ? resp.f1_terminating_donor_ue_xnap_id
                                                 : req.f1_terminating_donor_ue_xnap_id;
    out->non_f1_terminating_iab_donor_ue_xnap_id =
        resp.non_f1_terminating_donor_ue_xnap_id != 0 ? resp.non_f1_terminating_donor_ue_xnap_id
                                                     : req.non_f1_terminating_donor_ue_xnap_id;
    if (not resp.traffic_added.empty()) {
      out->traffic_added_list_present = true;
      for (const auto& t : resp.traffic_added) {
        traffic_added_item_s item;
        item.traffic_idx = t.traffic_idx;
        item.non_f1_terminating_topology_bh_info =
            non_f1_topo_to_asn1(t.non_f1_term_bh_info_list, t.bap_ctrl_rlc_chs);
        out->traffic_added_list.push_back(item);
      }
    }
    if (not resp.traffic_modified.empty()) {
      out->traffic_modified_list_present = true;
      for (const auto& t : resp.traffic_modified) {
        traffic_modified_item_s item;
        item.traffic_idx = t.traffic_idx;
        item.non_f1_terminating_topology_bh_info =
            non_f1_topo_to_asn1(t.non_f1_term_bh_info_list, t.bap_ctrl_rlc_chs);
        out->traffic_modified_list.push_back(item);
      }
    }
    if (not resp.allocated_tnl_addresses.empty()) {
      out->iab_tnl_address_resp_present = true;
      tnl_addr_list_to_asn1(out->iab_tnl_address_resp, resp.allocated_tnl_addresses);
    }
  } else {
    msg.pdu.set_unsuccessful_outcome();
    msg.pdu.unsuccessful_outcome().load_info_obj(ASN1_XNAP_ID_I_AB_TRANSPORT_MIGRATION_MANAGEMENT);
    auto& rej = msg.pdu.unsuccessful_outcome().value.iab_transport_migration_management_reject();
    rej->f1_terminating_iab_donor_ue_xnap_id =
        resp.f1_terminating_donor_ue_xnap_id != 0 ? resp.f1_terminating_donor_ue_xnap_id
                                                 : req.f1_terminating_donor_ue_xnap_id;
    rej->non_f1_terminating_iab_donor_ue_xnap_id =
        resp.non_f1_terminating_donor_ue_xnap_id != 0 ? resp.non_f1_terminating_donor_ue_xnap_id
                                                     : req.non_f1_terminating_donor_ue_xnap_id;
    rej->cause = cause_to_asn1(resp.cause.value_or(xnap_cause_radio_network_t::unspecified));
  }
}

void ocudu::ocucp::asn1_to_iab_migration_mgmt_response(
    xnap_iab_transport_migration_management_response&               resp,
    const iab_transport_migration_management_resp_ies_container&    asn1_resp)
{
  resp.success                            = true;
  resp.f1_terminating_donor_ue_xnap_id     = asn1_resp.f1_terminating_iab_donor_ue_xnap_id;
  resp.non_f1_terminating_donor_ue_xnap_id = asn1_resp.non_f1_terminating_iab_donor_ue_xnap_id;

  if (asn1_resp.traffic_added_list_present) {
    for (const auto& t : asn1_resp.traffic_added_list) {
      xnap_iab_traffic_added_item item;
      item.traffic_idx = t.traffic_idx;
      asn1_to_non_f1_topo(item.non_f1_term_bh_info_list, item.bap_ctrl_rlc_chs, t.non_f1_terminating_topology_bh_info);
      resp.traffic_added.push_back(std::move(item));
    }
  }
  if (asn1_resp.traffic_modified_list_present) {
    for (const auto& t : asn1_resp.traffic_modified_list) {
      xnap_iab_traffic_added_item item;
      item.traffic_idx = t.traffic_idx;
      asn1_to_non_f1_topo(item.non_f1_term_bh_info_list, item.bap_ctrl_rlc_chs, t.non_f1_terminating_topology_bh_info);
      resp.traffic_modified.push_back(std::move(item));
    }
  }
  if (asn1_resp.iab_tnl_address_resp_present) {
    asn1_to_tnl_addr_list(resp.allocated_tnl_addresses, asn1_resp.iab_tnl_address_resp);
  }
}

void ocudu::ocucp::iab_migration_mod_request_to_asn1(iab_transport_migration_mod_request_ies_container& asn1_req,
                                                     const xnap_iab_transport_migration_modification_request& req)
{
  asn1_req.f1_terminating_iab_donor_ue_xnap_id     = req.f1_terminating_donor_ue_xnap_id;
  asn1_req.non_f1_terminating_iab_donor_ue_xnap_id = req.non_f1_terminating_donor_ue_xnap_id;

  if (not req.traffic_required_to_be_modified.empty()) {
    asn1_req.traffic_required_to_be_modified_list_present = true;
    for (const auto& t : req.traffic_required_to_be_modified) {
      traffic_required_to_be_modified_item_s item;
      item.traffic_idx = t.traffic_idx;
      item.non_f1_terminating_topology_bh_info = non_f1_topo_to_asn1(t.non_f1_term_bh_info_list, t.bap_ctrl_rlc_chs);
      asn1_req.traffic_required_to_be_modified_list.push_back(item);
    }
  }
  if (req.release_all_traffic) {
    asn1_req.traffic_to_be_release_info_present                     = true;
    asn1_req.traffic_to_be_release_info.release_type.set_full_release().value = all_traffic_ind_opts::true_value;
  }
  if (not req.tnl_addresses_to_be_added.empty()) {
    asn1_req.iab_tnl_address_to_be_added_present = true;
    tnl_addr_list_to_asn1(asn1_req.iab_tnl_address_to_be_added, req.tnl_addresses_to_be_added);
  }
  if (not req.tnl_addresses_to_be_released.empty()) {
    asn1_req.iab_tnl_address_to_be_released_list_present = true;
    for (const auto& a : req.tnl_addresses_to_be_released) {
      iab_tnl_address_to_be_released_item_s item;
      tla_to_iab_tnl_address(item.iab_tnl_address, a);
      asn1_req.iab_tnl_address_to_be_released_list.push_back(item);
    }
  }
  if (req.iab_authorization_status.has_value()) {
    asn1_req.iab_authorization_status_present = true;
    asn1_req.iab_authorization_status.value   = *req.iab_authorization_status
                                                    ? iab_authorization_status_opts::authorized
                                                    : iab_authorization_status_opts::not_authorized;
  }
  if (req.mobile_iab_authorization_status.has_value()) {
    asn1_req.mobile_iab_authorization_status_present = true;
    asn1_req.mobile_iab_authorization_status.value   = *req.mobile_iab_authorization_status
                                                           ? mobile_iab_authorization_status_opts::authorized
                                                           : mobile_iab_authorization_status_opts::not_authorized;
  }
}

void ocudu::ocucp::asn1_to_iab_migration_mod_request(xnap_iab_transport_migration_modification_request& req,
                                                     const iab_transport_migration_mod_request_ies_container& asn1_req)
{
  req.f1_terminating_donor_ue_xnap_id     = asn1_req.f1_terminating_iab_donor_ue_xnap_id;
  req.non_f1_terminating_donor_ue_xnap_id = asn1_req.non_f1_terminating_iab_donor_ue_xnap_id;

  if (asn1_req.traffic_required_to_be_modified_list_present) {
    for (const auto& t : asn1_req.traffic_required_to_be_modified_list) {
      xnap_iab_traffic_added_item item;
      item.traffic_idx = t.traffic_idx;
      asn1_to_non_f1_topo(item.non_f1_term_bh_info_list, item.bap_ctrl_rlc_chs, t.non_f1_terminating_topology_bh_info);
      req.traffic_required_to_be_modified.push_back(std::move(item));
    }
  }
  if (asn1_req.traffic_to_be_release_info_present and
      asn1_req.traffic_to_be_release_info.release_type.type() == traffic_release_type_c::types_opts::full_release) {
    req.release_all_traffic = true;
  }
  if (asn1_req.iab_tnl_address_to_be_added_present) {
    asn1_to_tnl_addr_list(req.tnl_addresses_to_be_added, asn1_req.iab_tnl_address_to_be_added);
  }
  if (asn1_req.iab_tnl_address_to_be_released_list_present) {
    for (const auto& a : asn1_req.iab_tnl_address_to_be_released_list) {
      req.tnl_addresses_to_be_released.push_back(iab_tnl_address_to_tla(a.iab_tnl_address));
    }
  }
  if (asn1_req.iab_authorization_status_present) {
    req.iab_authorization_status =
        (asn1_req.iab_authorization_status.value == iab_authorization_status_opts::authorized);
  }
  if (asn1_req.mobile_iab_authorization_status_present) {
    req.mobile_iab_authorization_status =
        (asn1_req.mobile_iab_authorization_status.value == mobile_iab_authorization_status_opts::authorized);
  }
}

void ocudu::ocucp::iab_migration_mod_response_to_asn1(iab_transport_migration_mod_resp_ies_container&   asn1_resp,
                                                      const xnap_iab_transport_migration_modification_response& resp)
{
  asn1_resp.f1_terminating_iab_donor_ue_xnap_id     = resp.f1_terminating_donor_ue_xnap_id;
  asn1_resp.non_f1_terminating_iab_donor_ue_xnap_id = resp.non_f1_terminating_donor_ue_xnap_id;
  if (not resp.traffic_modified_ids.empty()) {
    asn1_resp.traffic_required_modified_list_present = true;
    for (uint16_t idx : resp.traffic_modified_ids) {
      traffic_required_modified_item_s item;
      item.traffic_idx = idx;
      asn1_resp.traffic_required_modified_list.push_back(item);
    }
  }
  if (not resp.traffic_released_ids.empty()) {
    asn1_resp.traffic_released_list_present = true;
    for (uint16_t idx : resp.traffic_released_ids) {
      traffic_released_item_s item;
      item.traffic_idx = idx;
      asn1_resp.traffic_released_list.push_back(item);
    }
  }
}

void ocudu::ocucp::asn1_to_iab_migration_mod_response(xnap_iab_transport_migration_modification_response& resp,
                                                      const iab_transport_migration_mod_resp_ies_container& asn1_resp)
{
  resp.success                            = true;
  resp.f1_terminating_donor_ue_xnap_id     = asn1_resp.f1_terminating_iab_donor_ue_xnap_id;
  resp.non_f1_terminating_donor_ue_xnap_id = asn1_resp.non_f1_terminating_iab_donor_ue_xnap_id;
  if (asn1_resp.traffic_required_modified_list_present) {
    for (const auto& t : asn1_resp.traffic_required_modified_list) {
      resp.traffic_modified_ids.push_back(t.traffic_idx);
    }
  }
  if (asn1_resp.traffic_released_list_present) {
    for (const auto& t : asn1_resp.traffic_released_list) {
      resp.traffic_released_ids.push_back(t.traffic_idx);
    }
  }
}

void ocudu::ocucp::iab_res_coord_request_to_asn1(iab_res_coordination_request_ies_container&  asn1_req,
                                                 const xnap_iab_resource_coordination_request& req)
{
  asn1_req.f1_terminating_iab_donor_ue_xnap_id     = req.f1_terminating_donor_ue_xnap_id;
  asn1_req.non_f1_terminating_iab_donor_ue_xnap_id = req.non_f1_terminating_donor_ue_xnap_id;
  if (not req.boundary_node_cells.empty()) {
    asn1_req.boundary_node_cells_list_present = true;
    for (const auto& c : req.boundary_node_cells) {
      boundary_node_cells_list_item_s item{};
      item.boundary_node_cell_info = xnap_iab_cell_info_to_asn1(c);
      asn1_req.boundary_node_cells_list.push_back(std::move(item));
    }
  }
  if (not req.parent_node_cells.empty()) {
    asn1_req.parent_node_cells_list_present = true;
    for (const auto& c : req.parent_node_cells) {
      parent_node_cells_list_item_s item{};
      item.parent_node_cell_info = xnap_iab_cell_info_to_asn1(c);
      asn1_req.parent_node_cells_list.push_back(std::move(item));
    }
  }
}

void ocudu::ocucp::asn1_to_iab_res_coord_request(xnap_iab_resource_coordination_request&             req,
                                                 const iab_res_coordination_request_ies_container& asn1_req)
{
  req.f1_terminating_donor_ue_xnap_id     = asn1_req.f1_terminating_iab_donor_ue_xnap_id;
  req.non_f1_terminating_donor_ue_xnap_id = asn1_req.non_f1_terminating_iab_donor_ue_xnap_id;
  if (asn1_req.boundary_node_cells_list_present) {
    for (const auto& c : asn1_req.boundary_node_cells_list) {
      req.boundary_node_cells.push_back(asn1_to_xnap_iab_cell_info(c.boundary_node_cell_info));
    }
  }
  if (asn1_req.parent_node_cells_list_present) {
    for (const auto& c : asn1_req.parent_node_cells_list) {
      req.parent_node_cells.push_back(asn1_to_xnap_iab_cell_info(c.parent_node_cell_info));
    }
  }
}

void ocudu::ocucp::iab_res_coord_response_to_asn1(iab_res_coordination_resp_ies_container&   asn1_resp,
                                                  const xnap_iab_resource_coordination_response& resp)
{
  asn1_resp.f1_terminating_iab_donor_ue_xnap_id     = resp.f1_terminating_donor_ue_xnap_id;
  asn1_resp.non_f1_terminating_iab_donor_ue_xnap_id = resp.non_f1_terminating_donor_ue_xnap_id;
  if (not resp.boundary_node_cells.empty()) {
    asn1_resp.boundary_node_cells_list_present = true;
    for (const auto& c : resp.boundary_node_cells) {
      boundary_node_cells_list_item_s item{};
      item.boundary_node_cell_info = xnap_iab_cell_info_to_asn1(c);
      asn1_resp.boundary_node_cells_list.push_back(std::move(item));
    }
  }
  if (not resp.parent_node_cells.empty()) {
    asn1_resp.parent_node_cells_list_present = true;
    for (const auto& c : resp.parent_node_cells) {
      parent_node_cells_list_item_s item{};
      item.parent_node_cell_info = xnap_iab_cell_info_to_asn1(c);
      asn1_resp.parent_node_cells_list.push_back(std::move(item));
    }
  }
}

void ocudu::ocucp::asn1_to_iab_res_coord_response(xnap_iab_resource_coordination_response&             resp,
                                                  const iab_res_coordination_resp_ies_container& asn1_resp)
{
  resp.success                            = true;
  resp.f1_terminating_donor_ue_xnap_id     = asn1_resp.f1_terminating_iab_donor_ue_xnap_id;
  resp.non_f1_terminating_donor_ue_xnap_id = asn1_resp.non_f1_terminating_iab_donor_ue_xnap_id;
  if (asn1_resp.boundary_node_cells_list_present) {
    for (const auto& c : asn1_resp.boundary_node_cells_list) {
      resp.boundary_node_cells.push_back(asn1_to_xnap_iab_cell_info(c.boundary_node_cell_info));
    }
  }
  if (asn1_resp.parent_node_cells_list_present) {
    for (const auto& c : asn1_resp.parent_node_cells_list) {
      resp.parent_node_cells.push_back(asn1_to_xnap_iab_cell_info(c.parent_node_cell_info));
    }
  }
}

xnap_iab_transport_migration_management_procedure::xnap_iab_transport_migration_management_procedure(
    const xnap_configuration&                              xnap_cfg_,
    const xnap_iab_transport_migration_management_request& request_,
    xnap_tx_pdu_notifier_with_logging&                     tx_notifier_,
    xnap_iab_migration_mgmt_event_source&                  outcome_,
    ocudulog::basic_logger&                                logger_) :
  xnap_cfg(xnap_cfg_), request(request_), tx_notifier(tx_notifier_), outcome(outcome_), logger(logger_)
{
}

void xnap_iab_transport_migration_management_procedure::operator()(
    coro_context<async_task<xnap_iab_transport_migration_management_response>>& ctx)
{
  CORO_BEGIN(ctx);

  logger.info("\"{}\" started...", name());
  transaction_sink.subscribe_to(outcome, xnap_cfg.procedure_timeout);

  {
    xnap_message msg = {};
    msg.pdu.set_init_msg();
    msg.pdu.init_msg().load_info_obj(ASN1_XNAP_ID_I_AB_TRANSPORT_MIGRATION_MANAGEMENT);
    iab_migration_mgmt_request_to_asn1(*msg.pdu.init_msg().value.iab_transport_migration_management_request(), request);
    if (not tx_notifier.on_new_message(msg)) {
      logger.warning("\"{}\" failed: Cannot send XnAP PDU", name());
      CORO_EARLY_RETURN(xnap_iab_transport_migration_management_response{});
    }
  }

  CORO_AWAIT(transaction_sink);

  if (transaction_sink.cancelled() or transaction_sink.timeout_expired()) {
    logger.warning("\"{}\" failed: {}", name(), transaction_sink.cancelled() ? "cancelled" : "timeout");
    CORO_EARLY_RETURN(xnap_iab_transport_migration_management_response{});
  }

  if (transaction_sink.failed()) {
    xnap_iab_transport_migration_management_response rej;
    rej.success = false;
    rej.cause   = asn1_to_cause(transaction_sink.failure()->cause);
    CORO_EARLY_RETURN(rej);
  }

  {
    xnap_iab_transport_migration_management_response resp;
    asn1_to_iab_migration_mgmt_response(resp, *transaction_sink.response());
    CORO_RETURN(resp);
  }
}

xnap_iab_transport_migration_modification_procedure::xnap_iab_transport_migration_modification_procedure(
    const xnap_configuration&                                xnap_cfg_,
    const xnap_iab_transport_migration_modification_request& request_,
    xnap_tx_pdu_notifier_with_logging&                       tx_notifier_,
    xnap_iab_migration_mod_event_source&                     outcome_,
    ocudulog::basic_logger&                                  logger_) :
  xnap_cfg(xnap_cfg_), request(request_), tx_notifier(tx_notifier_), outcome(outcome_), logger(logger_)
{
}

void xnap_iab_transport_migration_modification_procedure::operator()(
    coro_context<async_task<xnap_iab_transport_migration_modification_response>>& ctx)
{
  CORO_BEGIN(ctx);

  logger.info("\"{}\" started...", name());
  transaction_sink.subscribe_to(outcome, xnap_cfg.procedure_timeout);

  {
    xnap_message msg = {};
    msg.pdu.set_init_msg();
    msg.pdu.init_msg().load_info_obj(ASN1_XNAP_ID_I_AB_TRANSPORT_MIGRATION_MOD);
    iab_migration_mod_request_to_asn1(*msg.pdu.init_msg().value.iab_transport_migration_mod_request(), request);
    if (not tx_notifier.on_new_message(msg)) {
      logger.warning("\"{}\" failed: Cannot send XnAP PDU", name());
      CORO_EARLY_RETURN(xnap_iab_transport_migration_modification_response{});
    }
  }

  CORO_AWAIT(transaction_sink);

  if (transaction_sink.cancelled() or transaction_sink.timeout_expired() or transaction_sink.failed()) {
    logger.warning("\"{}\" did not receive response", name());
    CORO_EARLY_RETURN(xnap_iab_transport_migration_modification_response{});
  }

  {
    xnap_iab_transport_migration_modification_response resp;
    asn1_to_iab_migration_mod_response(resp, *transaction_sink.response());
    CORO_RETURN(resp);
  }
}

xnap_iab_resource_coordination_procedure::xnap_iab_resource_coordination_procedure(
    const xnap_configuration&                     xnap_cfg_,
    const xnap_iab_resource_coordination_request& request_,
    xnap_tx_pdu_notifier_with_logging&            tx_notifier_,
    xnap_iab_res_coord_event_source&              outcome_,
    ocudulog::basic_logger&                       logger_) :
  xnap_cfg(xnap_cfg_), request(request_), tx_notifier(tx_notifier_), outcome(outcome_), logger(logger_)
{
}

void xnap_iab_resource_coordination_procedure::operator()(
    coro_context<async_task<xnap_iab_resource_coordination_response>>& ctx)
{
  CORO_BEGIN(ctx);

  logger.info("\"{}\" started...", name());
  transaction_sink.subscribe_to(outcome, xnap_cfg.procedure_timeout);

  {
    xnap_message msg = {};
    msg.pdu.set_init_msg();
    msg.pdu.init_msg().load_info_obj(ASN1_XNAP_ID_I_AB_RES_COORDINATION);
    iab_res_coord_request_to_asn1(*msg.pdu.init_msg().value.iab_res_coordination_request(), request);
    if (not tx_notifier.on_new_message(msg)) {
      logger.warning("\"{}\" failed: Cannot send XnAP PDU", name());
      CORO_EARLY_RETURN(xnap_iab_resource_coordination_response{});
    }
  }

  CORO_AWAIT(transaction_sink);

  if (transaction_sink.cancelled() or transaction_sink.timeout_expired() or transaction_sink.failed()) {
    logger.warning("\"{}\" did not receive response", name());
    CORO_EARLY_RETURN(xnap_iab_resource_coordination_response{});
  }

  {
    xnap_iab_resource_coordination_response resp;
    asn1_to_iab_res_coord_response(resp, *transaction_sink.response());
    CORO_RETURN(resp);
  }
}
