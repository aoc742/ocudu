// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "e1ap_asn1_converters.h"
#include "ocudu/asn1/e1ap/e1ap_pdu_contents.h"
#include "ocudu/e1ap/common/e1_setup_messages.h"
#include "ocudu/e1ap/common/e1ap_iab_types.h"
#include "ocudu/ran/bcd_helper.h"
#include "ocudu/ran/qos/qos_prio_level.h"
#include "ocudu/ran/up_transport_layer_info.h"

namespace ocudu {

inline void fill_e1ap_cu_up_e1_setup_request(cu_up_e1_setup_request&                         req,
                                             const asn1::e1ap::gnb_cu_up_e1_setup_request_s& asn1_req)
{
  req.gnb_cu_up_id = asn1_req->gnb_cu_up_id;

  if (asn1_req->gnb_cu_up_name_present) {
    req.gnb_cu_up_name = asn1_req->gnb_cu_up_name.to_string();
  }

  req.cn_support = static_cast<cu_up_cn_support_t>(asn1_req->cn_support.value);

  for (const auto& asn1_plmn_item : asn1_req->supported_plmns) {
    supported_plmns_item_t plmn;
    plmn.plmn_id = asn1_plmn_item.plmn_id.to_string();

    for (const auto& asn1_slice_support_item : asn1_plmn_item.slice_support_list) {
      slice_support_item_t slice_support;
      slice_support.s_nssai.sst = slice_service_type{(uint8_t)asn1_slice_support_item.snssai.sst.to_number()};

      if (asn1_slice_support_item.snssai.sd_present) {
        slice_support.s_nssai.sd = slice_differentiator::create(asn1_slice_support_item.snssai.sd.to_number()).value();
      }

      plmn.slice_support_list.push_back(slice_support);
    }

    for (const auto& asn1_nr_cgi_support_item : asn1_plmn_item.nr_cgi_support_list) {
      nr_cgi_support_item_t nr_cgi_support;
      nr_cgi_support.nr_cgi = e1ap_asn1_to_cgi(asn1_nr_cgi_support_item.nr_cgi);

      plmn.nr_cgi_support_list.push_back(nr_cgi_support);
    }

    if (asn1_plmn_item.qos_params_support_list_present) {
      // We only support ng ran qos support list
      for (const auto& asn1_qos_support_item : asn1_plmn_item.qos_params_support_list.ng_ran_qos_support_list) {
        ng_ran_qos_support_item_t qos_support_item;

        qos_support_item.non_dyn_5qi_desc.five_qi =
            uint_to_five_qi(asn1_qos_support_item.non_dyn_5qi_descriptor.five_qi);

        if (asn1_qos_support_item.non_dyn_5qi_descriptor.qos_prio_level_present) {
          qos_support_item.non_dyn_5qi_desc.qos_prio_level =
              qos_prio_level_t{static_cast<uint8_t>(asn1_qos_support_item.non_dyn_5qi_descriptor.qos_prio_level)};
        }
        if (asn1_qos_support_item.non_dyn_5qi_descriptor.averaging_win_present) {
          qos_support_item.non_dyn_5qi_desc.averaging_win = asn1_qos_support_item.non_dyn_5qi_descriptor.averaging_win;
        }
        if (asn1_qos_support_item.non_dyn_5qi_descriptor.max_data_burst_volume_present) {
          qos_support_item.non_dyn_5qi_desc.max_data_burst_volume =
              asn1_qos_support_item.non_dyn_5qi_descriptor.max_data_burst_volume;
        }

        plmn.ng_ran_qos_support_list.push_back(qos_support_item);
      }
    }

    req.supported_plmns.push_back(plmn);
  }

  if (asn1_req->gnb_cu_up_capacity_present) {
    req.gnb_cu_up_capacity = asn1_req->gnb_cu_up_capacity;
  }
}

/// Converts \c e1ap_iab_up_tnl_address_update_request to ASN.1 IAB-UPTNLAddressUpdate.
inline void fill_asn1_iab_up_tnl_address_update_request(asn1::e1ap::iab_up_tnl_address_upd_ies_container& out,
                                                        const e1ap_iab_up_tnl_address_update_request&     in)
{
  out.dl_up_tnl_address_to_upd_list_present = not in.dl_up_tnl_address_to_update_list.empty();
  out.dl_up_tnl_address_to_upd_list.resize(in.dl_up_tnl_address_to_update_list.size());
  for (size_t i = 0; i != in.dl_up_tnl_address_to_update_list.size(); ++i) {
    tla_to_asn1_bitstring(out.dl_up_tnl_address_to_upd_list[i].old_tnl_adress,
                          in.dl_up_tnl_address_to_update_list[i].old_ip_address);
    tla_to_asn1_bitstring(out.dl_up_tnl_address_to_upd_list[i].new_tnl_adress,
                          in.dl_up_tnl_address_to_update_list[i].new_ip_address);
  }
}

/// Converts ASN.1 IAB-UPTNLAddressUpdate to \c e1ap_iab_up_tnl_address_update_request.
inline e1ap_iab_up_tnl_address_update_request
asn1_to_e1ap_iab_up_tnl_address_update_request(const asn1::e1ap::iab_up_tnl_address_upd_ies_container& in)
{
  e1ap_iab_up_tnl_address_update_request out;
  if (in.dl_up_tnl_address_to_upd_list_present) {
    for (const auto& item : in.dl_up_tnl_address_to_upd_list) {
      out.dl_up_tnl_address_to_update_list.push_back(
          {.old_ip_address = tla_from_asn1_bitstring(item.old_tnl_adress),
           .new_ip_address = tla_from_asn1_bitstring(item.new_tnl_adress)});
    }
  }
  return out;
}

/// Converts \c e1ap_iab_up_tnl_address_update_response to ASN.1 IAB-UPTNLAddressUpdateAcknowledge.
inline void
fill_asn1_iab_up_tnl_address_update_ack(asn1::e1ap::iab_up_tnl_address_upd_ack_ies_container& out,
                                        const e1ap_iab_up_tnl_address_update_response&        in)
{
  out.ul_up_tnl_address_to_upd_list_present = not in.ul_up_tnl_address_to_update_list.empty();
  out.ul_up_tnl_address_to_upd_list.resize(in.ul_up_tnl_address_to_update_list.size());
  for (size_t i = 0; i != in.ul_up_tnl_address_to_update_list.size(); ++i) {
    tla_to_asn1_bitstring(out.ul_up_tnl_address_to_upd_list[i].old_tnl_adress,
                          in.ul_up_tnl_address_to_update_list[i].old_ip_address);
    tla_to_asn1_bitstring(out.ul_up_tnl_address_to_upd_list[i].new_tnl_adress,
                          in.ul_up_tnl_address_to_update_list[i].new_ip_address);
  }
}

/// Converts ASN.1 IAB-UPTNLAddressUpdateAcknowledge to \c e1ap_iab_up_tnl_address_update_response.
inline e1ap_iab_up_tnl_address_update_response
asn1_to_e1ap_iab_up_tnl_address_update_ack(const asn1::e1ap::iab_up_tnl_address_upd_ack_ies_container& in)
{
  e1ap_iab_up_tnl_address_update_response out;
  out.success = true;
  if (in.ul_up_tnl_address_to_upd_list_present) {
    for (const auto& item : in.ul_up_tnl_address_to_upd_list) {
      out.ul_up_tnl_address_to_update_list.push_back(
          {.old_ip_address = tla_from_asn1_bitstring(item.old_tnl_adress),
           .new_ip_address = tla_from_asn1_bitstring(item.new_tnl_adress)});
    }
  }
  return out;
}

/// Converts \c e1ap_iab_psk_notification to ASN.1 IABPSKNotification.
inline void fill_asn1_iab_psk_notification(asn1::e1ap::iabpsk_notif_ies_container& out,
                                           const e1ap_iab_psk_notification&      in)
{
  out.iab_donor_cu_up_psk_info.resize(in.psk_info_list.size());
  for (size_t i = 0; i != in.psk_info_list.size(); ++i) {
    out.iab_donor_cu_up_psk_info[i].iab_donor_cu_up_psk = in.psk_info_list[i].iab_donor_cu_up_psk.copy();
    tla_to_asn1_bitstring(out.iab_donor_cu_up_psk_info[i].iab_donor_cu_up_ip_address,
                          in.psk_info_list[i].iab_donor_cu_up_ip_address);
    tla_to_asn1_bitstring(out.iab_donor_cu_up_psk_info[i].iab_du_ip_address,
                          in.psk_info_list[i].iab_du_ip_address);
  }
}

/// Converts ASN.1 IABPSKNotification to \c e1ap_iab_psk_notification.
inline e1ap_iab_psk_notification
asn1_to_e1ap_iab_psk_notification(const asn1::e1ap::iabpsk_notif_ies_container& in)
{
  e1ap_iab_psk_notification out;
  out.psk_info_list.reserve(in.iab_donor_cu_up_psk_info.size());
  for (const auto& item : in.iab_donor_cu_up_psk_info) {
    out.psk_info_list.push_back({.iab_donor_cu_up_psk        = item.iab_donor_cu_up_psk.copy(),
                                 .iab_donor_cu_up_ip_address = tla_from_asn1_bitstring(item.iab_donor_cu_up_ip_address),
                                 .iab_du_ip_address          = tla_from_asn1_bitstring(item.iab_du_ip_address)});
  }
  return out;
}

} // namespace ocudu
