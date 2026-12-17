// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "xnap_snode_procedures.h"
#include "../xnap_asn1_converters.h"
#include "ocudu/asn1/xnap/common.h"
#include "ocudu/asn1/xnap/xnap.h"
#include "ocudu/asn1/xnap/xnap_ies.h"
#include "ocudu/security/security_asn1_utils.h"
#include <algorithm>

using namespace ocudu;
using namespace ocudu::ocucp;
using namespace asn1::xnap;

namespace {

global_ng_ran_cell_id_s cgi_to_global_cell_id(const nr_cell_global_id_t& cgi)
{
  global_ng_ran_cell_id_s out{};
  out.plmn_id = cgi.plmn_id.to_bytes();
  out.ng_ran_cell_id.set_nr().from_number(cgi.nci.value());
  return out;
}

std::optional<nr_cell_global_id_t> global_cell_id_to_cgi(const global_ng_ran_cell_id_s& in)
{
  if (in.ng_ran_cell_id.type() != ng_ran_cell_id_c::types_opts::nr) {
    return std::nullopt;
  }
  auto nci  = nr_cell_identity::create(in.ng_ran_cell_id.nr().to_number());
  auto plmn = plmn_identity::from_bytes(in.plmn_id.to_bytes());
  if (not nci.has_value() or not plmn.has_value()) {
    return std::nullopt;
  }
  return nr_cell_global_id_t{plmn.value(), nci.value()};
}

mr_dc_res_coordination_info_s res_coord_to_asn1(const xnap_mr_dc_res_coordination_info& in)
{
  mr_dc_res_coordination_info_s out{};
  auto&                         nr_info = out.ng_ran_node_res_coordination_info.set_nr_res_coordination_info();
  nr_info.nr_cell                         = cgi_to_asn1(in.nr_cell);
  const size_t ul_bits                    = std::clamp<size_t>(in.ul_coordination_bits.size() * 8U, 6U, 4400U);
  nr_info.ul_coordination_info.resize(static_cast<uint32_t>(ul_bits));
  if (not in.ul_coordination_bits.empty()) {
    const size_t copy_bytes = std::min<size_t>(in.ul_coordination_bits.size(), nr_info.ul_coordination_info.nof_octets());
    std::copy_n(in.ul_coordination_bits.begin(), copy_bytes, nr_info.ul_coordination_info.data());
  }
  if (not in.dl_coordination_bits.empty()) {
    nr_info.dl_coordination_info_present = true;
    const size_t dl_bits                 = std::clamp<size_t>(in.dl_coordination_bits.size() * 8U, 6U, 4400U);
    nr_info.dl_coordination_info.resize(static_cast<uint32_t>(dl_bits));
    const size_t copy_bytes = std::min<size_t>(in.dl_coordination_bits.size(), nr_info.dl_coordination_info.nof_octets());
    std::copy_n(in.dl_coordination_bits.begin(), copy_bytes, nr_info.dl_coordination_info.data());
  }
  return out;
}

std::optional<xnap_mr_dc_res_coordination_info> asn1_to_res_coord(const mr_dc_res_coordination_info_s& in)
{
  if (in.ng_ran_node_res_coordination_info.type() !=
      ng_ran_node_res_coordination_info_c::types_opts::nr_res_coordination_info) {
    return std::nullopt;
  }
  const auto& nr_info = in.ng_ran_node_res_coordination_info.nr_res_coordination_info();
  auto        cgi     = asn1_to_cgi(nr_info.nr_cell);
  if (not cgi.has_value()) {
    return std::nullopt;
  }
  xnap_mr_dc_res_coordination_info out{};
  out.nr_cell = *cgi;
  out.ul_coordination_bits.assign(nr_info.ul_coordination_info.data(),
                                   nr_info.ul_coordination_info.data() + nr_info.ul_coordination_info.nof_octets());
  if (nr_info.dl_coordination_info_present) {
    out.dl_coordination_bits.assign(nr_info.dl_coordination_info.data(),
                                     nr_info.dl_coordination_info.data() + nr_info.dl_coordination_info.nof_octets());
  }
  return out;
}

asn1::fixed_bitstring<16, true, true> algo_list_to_asn1_bits(const std::vector<uint16_t>& algos)
{
  security::supported_algorithms sup{};
  if (algos.empty()) {
    sup[0] = true;
    sup[1] = true;
  } else {
    for (uint16_t a : algos) {
      if (a < sup.size()) {
        sup[a] = true;
      }
    }
  }
  return security::supported_algorithms_to_asn1(sup);
}

std::vector<uint16_t> asn1_bits_to_algo_list(const asn1::fixed_bitstring<16, true, true>& bits)
{
  security::supported_algorithms sup{};
  security::asn1_to_supported_algorithms(sup, bits);
  std::vector<uint16_t> out;
  for (uint16_t i = 0; i < sup.size(); ++i) {
    if (sup[i]) {
      out.push_back(i);
    }
  }
  return out;
}

} // namespace

void ocudu::ocucp::snode_addition_request_to_asn1(sn_ode_addition_request_ies_container& asn1_req,
                                                  const xnap_snode_addition_request&   req)
{
  asn1_req.m_ng_ran_node_ue_xnap_id = req.m_ng_ran_node_ue_xnap_id;
  if (req.s_ng_ran_node_ue_xnap_id.has_value()) {
    asn1_req.s_ng_ran_node_ue_xnap_id_present = true;
    asn1_req.s_ng_ran_node_ue_xnap_id         = *req.s_ng_ran_node_ue_xnap_id;
  }
  asn1_req.ue_security_cap.nr_integrity_protection_algorithms = algo_list_to_asn1_bits(req.supported_int_algos);
  asn1_req.ue_security_cap.nr_encyption_algorithms            = algo_list_to_asn1_bits(req.supported_enc_algos);
  asn1_req.s_ng_ra_nnode_security_key                         = security::key_to_asn1(req.s_ng_ra_nnode_security_key);
  asn1_req.s_ng_ran_node_ue_ambr.dl_ue_ambr                   = req.s_ng_ran_node_ue_ambr.dl;
  asn1_req.s_ng_ran_node_ue_ambr.ul_ue_ambr                   = req.s_ng_ran_node_ue_ambr.ul;

  if (req.sel_plmn.has_value()) {
    asn1_req.sel_plmn_present = true;
    asn1_req.sel_plmn         = req.sel_plmn->to_bytes();
  }

  if (req.pdu_sessions_to_be_added.empty()) {
    // TS 38.423 SNodeAdditionRequest mandates SIZE (1..256) on PDUSessionToBeAddedAddReq.
    pdu_session_to_be_added_add_req_item_s item{};
    item.pdu_session_id = 1;
    item.s_nssai.sst.from_number(1);
    asn1_req.pdu_session_to_be_added_add_req.push_back(std::move(item));
  } else {
    for (const auto& ps : req.pdu_sessions_to_be_added) {
      pdu_session_to_be_added_add_req_item_s item{};
      item.pdu_session_id = ps.pdu_session_id;
      item.s_nssai        = s_nssai_to_asn1(ps.s_nssai);
      asn1_req.pdu_session_to_be_added_add_req.push_back(std::move(item));
    }
  }

  if (not req.mn_to_sn_container.empty()) {
    asn1_req.mn_to_sn_container = req.mn_to_sn_container.copy();
  }

  if (req.pcell_id.has_value()) {
    asn1_req.pcell_id_present = true;
    asn1_req.pcell_id         = cgi_to_global_cell_id(*req.pcell_id);
  }
  if (req.mr_dc_res_coordination_info.has_value()) {
    asn1_req.mr_dc_res_coordination_info_present = true;
    asn1_req.mr_dc_res_coordination_info         = res_coord_to_asn1(*req.mr_dc_res_coordination_info);
  }
  if (req.requested_fast_mcg_recovery_via_srb3) {
    asn1_req.requested_fast_mcg_recovery_via_srb3_present = true;
    asn1_req.requested_fast_mcg_recovery_via_srb3.value   = requested_fast_mcg_recovery_via_srb3_opts::true_value;
  }
  if (req.iab_node_ind) {
    asn1_req.iab_node_ind_present = true;
    asn1_req.iab_node_ind.value   = iab_node_ind_opts::true_value;
  }
  if (req.no_pdu_session_ind) {
    asn1_req.no_pdu_session_ind_present = true;
    asn1_req.no_pdu_session_ind.value   = no_pdu_session_ind_opts::true_value;
  }
  if (req.f1_terminating_iab_donor_ind) {
    asn1_req.f1_terminating_iab_donor_ind_present = true;
    asn1_req.f1_terminating_iab_donor_ind.value   = f1_terminating_iab_donor_ind_opts::true_value;
  }
  if (req.iab_authorization_status.has_value()) {
    asn1_req.iab_authorization_status_present = true;
    asn1_req.iab_authorization_status.value   = *req.iab_authorization_status
                                                    ? iab_authorization_status_opts::authorized
                                                    : iab_authorization_status_opts::not_authorized;
  }
}

void ocudu::ocucp::asn1_to_snode_addition_request(xnap_snode_addition_request&               req,
                                                  const sn_ode_addition_request_ies_container& asn1_req)
{
  req.m_ng_ran_node_ue_xnap_id = asn1_req.m_ng_ran_node_ue_xnap_id;
  if (asn1_req.s_ng_ran_node_ue_xnap_id_present) {
    req.s_ng_ran_node_ue_xnap_id = asn1_req.s_ng_ran_node_ue_xnap_id;
  }
  req.supported_int_algos = asn1_bits_to_algo_list(asn1_req.ue_security_cap.nr_integrity_protection_algorithms);
  req.supported_enc_algos = asn1_bits_to_algo_list(asn1_req.ue_security_cap.nr_encyption_algorithms);
  security::asn1_to_key(req.s_ng_ra_nnode_security_key, asn1_req.s_ng_ra_nnode_security_key);
  req.s_ng_ran_node_ue_ambr.dl = asn1_req.s_ng_ran_node_ue_ambr.dl_ue_ambr;
  req.s_ng_ran_node_ue_ambr.ul = asn1_req.s_ng_ran_node_ue_ambr.ul_ue_ambr;

  if (asn1_req.sel_plmn_present) {
    if (auto plmn = plmn_identity::from_bytes(asn1_req.sel_plmn.to_bytes()); plmn.has_value()) {
      req.sel_plmn = *plmn;
    }
  }
  for (const auto& ps : asn1_req.pdu_session_to_be_added_add_req) {
    xnap_snode_pdu_session_item item{};
    item.pdu_session_id = ps.pdu_session_id;
    item.s_nssai        = asn1_to_s_nssai(ps.s_nssai);
    req.pdu_sessions_to_be_added.push_back(item);
  }
  if (not asn1_req.mn_to_sn_container.empty()) {
    req.mn_to_sn_container = asn1_req.mn_to_sn_container.copy();
  }
  if (asn1_req.pcell_id_present) {
    req.pcell_id = global_cell_id_to_cgi(asn1_req.pcell_id);
  }
  if (asn1_req.mr_dc_res_coordination_info_present) {
    req.mr_dc_res_coordination_info = asn1_to_res_coord(asn1_req.mr_dc_res_coordination_info);
  }
  req.requested_fast_mcg_recovery_via_srb3 =
      asn1_req.requested_fast_mcg_recovery_via_srb3_present and
      asn1_req.requested_fast_mcg_recovery_via_srb3.value == requested_fast_mcg_recovery_via_srb3_opts::true_value;
  req.iab_node_ind = asn1_req.iab_node_ind_present and asn1_req.iab_node_ind.value == iab_node_ind_opts::true_value;
  req.no_pdu_session_ind =
      asn1_req.no_pdu_session_ind_present and asn1_req.no_pdu_session_ind.value == no_pdu_session_ind_opts::true_value;
  req.f1_terminating_iab_donor_ind =
      asn1_req.f1_terminating_iab_donor_ind_present and
      asn1_req.f1_terminating_iab_donor_ind.value == f1_terminating_iab_donor_ind_opts::true_value;
  if (asn1_req.iab_authorization_status_present) {
    req.iab_authorization_status =
        (asn1_req.iab_authorization_status.value == iab_authorization_status_opts::authorized);
  }
}

void ocudu::ocucp::snode_addition_response_to_asn1(xnap_message&                       msg,
                                                   const xnap_snode_addition_request&  req,
                                                   const xnap_snode_addition_response& resp)
{
  if (resp.success) {
    msg.pdu.set_successful_outcome();
    msg.pdu.successful_outcome().load_info_obj(ASN1_XNAP_ID_S_NGRAN_NODE_ADDITION_PREP);
    auto& ack                     = msg.pdu.successful_outcome().value.sn_ode_addition_request_ack();
    ack->m_ng_ran_node_ue_xnap_id = resp.m_ng_ran_node_ue_xnap_id != 0 ? resp.m_ng_ran_node_ue_xnap_id
                                                                      : req.m_ng_ran_node_ue_xnap_id;
    ack->s_ng_ran_node_ue_xnap_id = resp.s_ng_ran_node_ue_xnap_id;
    if (resp.admitted_pdu_session_ids.empty()) {
      pdu_session_admitted_added_add_req_ack_item_s item{};
      item.pdu_session_id = req.pdu_sessions_to_be_added.empty() ? uint16_t{1}
                                                                 : req.pdu_sessions_to_be_added.front().pdu_session_id;
      ack->pdu_session_admitted_added_add_req_ack.push_back(std::move(item));
    } else {
      for (uint16_t ps_id : resp.admitted_pdu_session_ids) {
        pdu_session_admitted_added_add_req_ack_item_s item{};
        item.pdu_session_id = ps_id;
        ack->pdu_session_admitted_added_add_req_ack.push_back(std::move(item));
      }
    }
    if (not resp.sn_to_mn_container.empty()) {
      ack->sn_to_mn_container = resp.sn_to_mn_container.copy();
    }
    if (resp.mr_dc_res_coordination_info.has_value()) {
      ack->mr_dc_res_coordination_info_present = true;
      ack->mr_dc_res_coordination_info         = res_coord_to_asn1(*resp.mr_dc_res_coordination_info);
    }
    if (resp.available_fast_mcg_recovery_via_srb3) {
      ack->available_fast_mcg_recovery_via_srb3_present = true;
      ack->available_fast_mcg_recovery_via_srb3.value   = available_fast_mcg_recovery_via_srb3_opts::true_value;
    }
  } else {
    msg.pdu.set_unsuccessful_outcome();
    msg.pdu.unsuccessful_outcome().load_info_obj(ASN1_XNAP_ID_S_NGRAN_NODE_ADDITION_PREP);
    auto& rej                     = msg.pdu.unsuccessful_outcome().value.sn_ode_addition_request_reject();
    rej->m_ng_ran_node_ue_xnap_id = resp.m_ng_ran_node_ue_xnap_id != 0 ? resp.m_ng_ran_node_ue_xnap_id
                                                                      : req.m_ng_ran_node_ue_xnap_id;
    rej->s_ng_ran_node_ue_xnap_id = resp.s_ng_ran_node_ue_xnap_id;
    rej->cause                    = cause_to_asn1(resp.cause.value_or(xnap_cause_radio_network_t::unspecified));
  }
}

void ocudu::ocucp::asn1_to_snode_addition_response(xnap_snode_addition_response&                  resp,
                                                   const sn_ode_addition_request_ack_ies_container& asn1_ack)
{
  resp.success                  = true;
  resp.m_ng_ran_node_ue_xnap_id = asn1_ack.m_ng_ran_node_ue_xnap_id;
  resp.s_ng_ran_node_ue_xnap_id = asn1_ack.s_ng_ran_node_ue_xnap_id;
  for (const auto& ps : asn1_ack.pdu_session_admitted_added_add_req_ack) {
    resp.admitted_pdu_session_ids.push_back(ps.pdu_session_id);
  }
  if (not asn1_ack.sn_to_mn_container.empty()) {
    resp.sn_to_mn_container = asn1_ack.sn_to_mn_container.copy();
  }
  if (asn1_ack.mr_dc_res_coordination_info_present) {
    resp.mr_dc_res_coordination_info = asn1_to_res_coord(asn1_ack.mr_dc_res_coordination_info);
  }
  resp.available_fast_mcg_recovery_via_srb3 =
      asn1_ack.available_fast_mcg_recovery_via_srb3_present and
      asn1_ack.available_fast_mcg_recovery_via_srb3.value == available_fast_mcg_recovery_via_srb3_opts::true_value;
}

void ocudu::ocucp::snode_reconfig_complete_to_asn1(sn_ode_recfg_complete_ies_container& asn1_msg,
                                                   const xnap_snode_reconfig_complete&  msg)
{
  asn1_msg.m_ng_ran_node_ue_xnap_id = msg.m_ng_ran_node_ue_xnap_id;
  asn1_msg.s_ng_ran_node_ue_xnap_id = msg.s_ng_ran_node_ue_xnap_id;
  if (msg.cfg_successfully_applied) {
    auto& applied = asn1_msg.resp_info_reconf_compl.resp_type_reconf_complete.set_cfg_successfully_applied();
    if (not msg.mn_to_sn_container.empty()) {
      applied.m_ng_ran_node_to_s_ng_ran_node_container = msg.mn_to_sn_container.copy();
    }
  } else {
    auto& rej = asn1_msg.resp_info_reconf_compl.resp_type_reconf_complete.set_cfg_rejected_by_m_ng_ran_node();
    rej.cause = cause_to_asn1(msg.cause.value_or(xnap_cause_radio_network_t::unspecified));
  }
}

void ocudu::ocucp::asn1_to_snode_reconfig_complete(xnap_snode_reconfig_complete&              msg,
                                                   const sn_ode_recfg_complete_ies_container& asn1_msg)
{
  msg.m_ng_ran_node_ue_xnap_id = asn1_msg.m_ng_ran_node_ue_xnap_id;
  msg.s_ng_ran_node_ue_xnap_id = asn1_msg.s_ng_ran_node_ue_xnap_id;
  if (asn1_msg.resp_info_reconf_compl.resp_type_reconf_complete.type() ==
      resp_type_reconf_complete_c::types_opts::cfg_successfully_applied) {
    msg.cfg_successfully_applied = true;
    const auto& applied          = asn1_msg.resp_info_reconf_compl.resp_type_reconf_complete.cfg_successfully_applied();
    if (not applied.m_ng_ran_node_to_s_ng_ran_node_container.empty()) {
      msg.mn_to_sn_container = applied.m_ng_ran_node_to_s_ng_ran_node_container.copy();
    }
  } else {
    msg.cfg_successfully_applied = false;
    if (asn1_msg.resp_info_reconf_compl.resp_type_reconf_complete.type() ==
        resp_type_reconf_complete_c::types_opts::cfg_rejected_by_m_ng_ran_node) {
      msg.cause = asn1_to_cause(asn1_msg.resp_info_reconf_compl.resp_type_reconf_complete.cfg_rejected_by_m_ng_ran_node().cause);
    }
  }
}

void ocudu::ocucp::snode_modification_request_to_asn1(sn_ode_mod_request_ies_container&      asn1_req,
                                                      const xnap_snode_modification_request& req)
{
  asn1_req.m_ng_ran_node_ue_xnap_id = req.m_ng_ran_node_ue_xnap_id;
  asn1_req.s_ng_ran_node_ue_xnap_id = req.s_ng_ran_node_ue_xnap_id;
  asn1_req.cause                    = cause_to_asn1(req.cause.value_or(xnap_cause_radio_network_t::unspecified));
  if (not req.mn_to_sn_container.empty()) {
    asn1_req.mn_to_sn_container_present = true;
    asn1_req.mn_to_sn_container         = req.mn_to_sn_container.copy();
  }
  if (req.s_ng_ra_nnode_security_key.has_value()) {
    asn1_req.ue_context_info_sn_mod_request_present                            = true;
    asn1_req.ue_context_info_sn_mod_request.s_ng_ra_nnode_security_key_present = true;
    asn1_req.ue_context_info_sn_mod_request.s_ng_ra_nnode_security_key =
        security::key_to_asn1(*req.s_ng_ra_nnode_security_key);
  }
  if (req.iab_authorization_status.has_value()) {
    asn1_req.iab_authorization_status_present = true;
    asn1_req.iab_authorization_status.value   = *req.iab_authorization_status
                                                    ? iab_authorization_status_opts::authorized
                                                    : iab_authorization_status_opts::not_authorized;
  }
  if (req.requested_fast_mcg_recovery_via_srb3) {
    asn1_req.requested_fast_mcg_recovery_via_srb3_present = true;
    asn1_req.requested_fast_mcg_recovery_via_srb3.value   = requested_fast_mcg_recovery_via_srb3_opts::true_value;
  }
  if (req.requested_fast_mcg_recovery_via_srb3_release) {
    asn1_req.requested_fast_mcg_recovery_via_srb3_release_present = true;
    asn1_req.requested_fast_mcg_recovery_via_srb3_release.value =
        requested_fast_mcg_recovery_via_srb3_release_opts::true_value;
  }
  if (req.mr_dc_res_coordination_info.has_value()) {
    asn1_req.mr_dc_res_coordination_info_present = true;
    asn1_req.mr_dc_res_coordination_info         = res_coord_to_asn1(*req.mr_dc_res_coordination_info);
  }
}

void ocudu::ocucp::asn1_to_snode_modification_request(xnap_snode_modification_request&        req,
                                                      const sn_ode_mod_request_ies_container& asn1_req)
{
  req.m_ng_ran_node_ue_xnap_id = asn1_req.m_ng_ran_node_ue_xnap_id;
  req.s_ng_ran_node_ue_xnap_id = asn1_req.s_ng_ran_node_ue_xnap_id;
  req.cause                    = asn1_to_cause(asn1_req.cause);
  if (asn1_req.mn_to_sn_container_present) {
    req.mn_to_sn_container = asn1_req.mn_to_sn_container.copy();
  }
  if (asn1_req.ue_context_info_sn_mod_request_present and
      asn1_req.ue_context_info_sn_mod_request.s_ng_ra_nnode_security_key_present) {
    security::sec_key key{};
    security::asn1_to_key(key, asn1_req.ue_context_info_sn_mod_request.s_ng_ra_nnode_security_key);
    req.s_ng_ra_nnode_security_key = key;
  }
  if (asn1_req.iab_authorization_status_present) {
    req.iab_authorization_status =
        (asn1_req.iab_authorization_status.value == iab_authorization_status_opts::authorized);
  }
  req.requested_fast_mcg_recovery_via_srb3 =
      asn1_req.requested_fast_mcg_recovery_via_srb3_present and
      asn1_req.requested_fast_mcg_recovery_via_srb3.value == requested_fast_mcg_recovery_via_srb3_opts::true_value;
  req.requested_fast_mcg_recovery_via_srb3_release =
      asn1_req.requested_fast_mcg_recovery_via_srb3_release_present and
      asn1_req.requested_fast_mcg_recovery_via_srb3_release.value ==
          requested_fast_mcg_recovery_via_srb3_release_opts::true_value;
  if (asn1_req.mr_dc_res_coordination_info_present) {
    req.mr_dc_res_coordination_info = asn1_to_res_coord(asn1_req.mr_dc_res_coordination_info);
  }
}

void ocudu::ocucp::snode_modification_response_to_asn1(xnap_message&                           msg,
                                                       const xnap_snode_modification_request&  req,
                                                       const xnap_snode_modification_response& resp)
{
  if (resp.success) {
    msg.pdu.set_successful_outcome();
    msg.pdu.successful_outcome().load_info_obj(ASN1_XNAP_ID_M_NGRAN_NODEINITIATED_S_NGRAN_NODE_MOD_PREP);
    auto& ack                     = msg.pdu.successful_outcome().value.sn_ode_mod_request_ack();
    ack->m_ng_ran_node_ue_xnap_id = resp.m_ng_ran_node_ue_xnap_id != 0 ? resp.m_ng_ran_node_ue_xnap_id
                                                                      : req.m_ng_ran_node_ue_xnap_id;
    ack->s_ng_ran_node_ue_xnap_id = resp.s_ng_ran_node_ue_xnap_id != 0 ? resp.s_ng_ran_node_ue_xnap_id
                                                                      : req.s_ng_ran_node_ue_xnap_id;
    if (not resp.sn_to_mn_container.empty()) {
      ack->sn_to_mn_container_present = true;
      ack->sn_to_mn_container         = resp.sn_to_mn_container.copy();
    }
    if (resp.mr_dc_res_coordination_info.has_value()) {
      ack->mr_dc_res_coordination_info_present = true;
      ack->mr_dc_res_coordination_info         = res_coord_to_asn1(*resp.mr_dc_res_coordination_info);
    }
  } else {
    msg.pdu.set_unsuccessful_outcome();
    msg.pdu.unsuccessful_outcome().load_info_obj(ASN1_XNAP_ID_M_NGRAN_NODEINITIATED_S_NGRAN_NODE_MOD_PREP);
    auto& rej                     = msg.pdu.unsuccessful_outcome().value.sn_ode_mod_request_reject();
    rej->m_ng_ran_node_ue_xnap_id = resp.m_ng_ran_node_ue_xnap_id != 0 ? resp.m_ng_ran_node_ue_xnap_id
                                                                      : req.m_ng_ran_node_ue_xnap_id;
    rej->s_ng_ran_node_ue_xnap_id = resp.s_ng_ran_node_ue_xnap_id != 0 ? resp.s_ng_ran_node_ue_xnap_id
                                                                      : req.s_ng_ran_node_ue_xnap_id;
    rej->cause                    = cause_to_asn1(resp.cause.value_or(xnap_cause_radio_network_t::unspecified));
  }
}

void ocudu::ocucp::asn1_to_snode_modification_response(xnap_snode_modification_response&         resp,
                                                       const sn_ode_mod_request_ack_ies_container& asn1_ack)
{
  resp.success                  = true;
  resp.m_ng_ran_node_ue_xnap_id = asn1_ack.m_ng_ran_node_ue_xnap_id;
  resp.s_ng_ran_node_ue_xnap_id = asn1_ack.s_ng_ran_node_ue_xnap_id;
  if (asn1_ack.sn_to_mn_container_present) {
    resp.sn_to_mn_container = asn1_ack.sn_to_mn_container.copy();
  }
  if (asn1_ack.mr_dc_res_coordination_info_present) {
    resp.mr_dc_res_coordination_info = asn1_to_res_coord(asn1_ack.mr_dc_res_coordination_info);
  }
}

void ocudu::ocucp::snode_release_request_to_asn1(sn_ode_release_request_ies_container& asn1_req,
                                                 const xnap_snode_release_request&   req)
{
  asn1_req.m_ng_ran_node_ue_xnap_id = req.m_ng_ran_node_ue_xnap_id;
  if (req.s_ng_ran_node_ue_xnap_id.has_value()) {
    asn1_req.s_ng_ran_node_ue_xnap_id_present = true;
    asn1_req.s_ng_ran_node_ue_xnap_id         = *req.s_ng_ran_node_ue_xnap_id;
  }
  asn1_req.cause = cause_to_asn1(req.cause);
  if (not req.mn_to_sn_container.empty()) {
    asn1_req.mn_to_sn_container_present = true;
    asn1_req.mn_to_sn_container         = req.mn_to_sn_container.copy();
  }
  if (req.ue_context_kept) {
    asn1_req.ue_context_kept_ind_present = true;
    asn1_req.ue_context_kept_ind.value   = ue_context_kept_ind_opts::true_value;
  }
}

void ocudu::ocucp::asn1_to_snode_release_request(xnap_snode_release_request&               req,
                                                 const sn_ode_release_request_ies_container& asn1_req)
{
  req.m_ng_ran_node_ue_xnap_id = asn1_req.m_ng_ran_node_ue_xnap_id;
  if (asn1_req.s_ng_ran_node_ue_xnap_id_present) {
    req.s_ng_ran_node_ue_xnap_id = asn1_req.s_ng_ran_node_ue_xnap_id;
  }
  req.cause = asn1_to_cause(asn1_req.cause);
  if (asn1_req.mn_to_sn_container_present) {
    req.mn_to_sn_container = asn1_req.mn_to_sn_container.copy();
  }
  req.ue_context_kept =
      asn1_req.ue_context_kept_ind_present and asn1_req.ue_context_kept_ind.value == ue_context_kept_ind_opts::true_value;
}

void ocudu::ocucp::snode_release_response_to_asn1(xnap_message&                      msg,
                                                  const xnap_snode_release_request&  req,
                                                  const xnap_snode_release_response& resp)
{
  if (resp.success) {
    msg.pdu.set_successful_outcome();
    msg.pdu.successful_outcome().load_info_obj(ASN1_XNAP_ID_M_NGRAN_NODEINITIATED_S_NGRAN_NODE_RELEASE);
    auto& ack                     = msg.pdu.successful_outcome().value.sn_ode_release_request_ack();
    ack->m_ng_ran_node_ue_xnap_id = resp.m_ng_ran_node_ue_xnap_id != 0 ? resp.m_ng_ran_node_ue_xnap_id
                                                                      : req.m_ng_ran_node_ue_xnap_id;
    const auto sn_id = resp.s_ng_ran_node_ue_xnap_id.has_value() ? resp.s_ng_ran_node_ue_xnap_id : req.s_ng_ran_node_ue_xnap_id;
    if (sn_id.has_value()) {
      ack->s_ng_ran_node_ue_xnap_id_present = true;
      ack->s_ng_ran_node_ue_xnap_id         = *sn_id;
    }
  } else {
    msg.pdu.set_unsuccessful_outcome();
    msg.pdu.unsuccessful_outcome().load_info_obj(ASN1_XNAP_ID_M_NGRAN_NODEINITIATED_S_NGRAN_NODE_RELEASE);
    auto& rej                     = msg.pdu.unsuccessful_outcome().value.sn_ode_release_reject();
    rej->m_ng_ran_node_ue_xnap_id = resp.m_ng_ran_node_ue_xnap_id != 0 ? resp.m_ng_ran_node_ue_xnap_id
                                                                      : req.m_ng_ran_node_ue_xnap_id;
    const auto sn_id = resp.s_ng_ran_node_ue_xnap_id.has_value() ? resp.s_ng_ran_node_ue_xnap_id : req.s_ng_ran_node_ue_xnap_id;
    if (sn_id.has_value()) {
      rej->s_ng_ran_node_ue_xnap_id_present = true;
      rej->s_ng_ran_node_ue_xnap_id         = *sn_id;
    }
    rej->cause = cause_to_asn1(resp.cause.value_or(xnap_cause_radio_network_t::unspecified));
  }
}

void ocudu::ocucp::asn1_to_snode_release_response(xnap_snode_release_response&                 resp,
                                                  const sn_ode_release_request_ack_ies_container& asn1_ack)
{
  resp.success                  = true;
  resp.m_ng_ran_node_ue_xnap_id = asn1_ack.m_ng_ran_node_ue_xnap_id;
  if (asn1_ack.s_ng_ran_node_ue_xnap_id_present) {
    resp.s_ng_ran_node_ue_xnap_id = asn1_ack.s_ng_ran_node_ue_xnap_id;
  }
}

void ocudu::ocucp::rrc_transfer_to_asn1(rrc_transfer_ies_container& asn1_msg, const xnap_rrc_transfer_msg& msg)
{
  asn1_msg.m_ng_ran_node_ue_xnap_id = msg.m_ng_ran_node_ue_xnap_id;
  asn1_msg.s_ng_ran_node_ue_xnap_id = msg.s_ng_ran_node_ue_xnap_id;
  if (msg.sn_to_mn) {
    asn1_msg.fast_mcg_recovery_rrc_transfer_sn_to_mn_present               = true;
    asn1_msg.fast_mcg_recovery_rrc_transfer_sn_to_mn.rrc_container         = msg.rrc_container.copy();
  } else {
    asn1_msg.fast_mcg_recovery_rrc_transfer_mn_to_sn_present               = true;
    asn1_msg.fast_mcg_recovery_rrc_transfer_mn_to_sn.rrc_container         = msg.rrc_container.copy();
  }
}

void ocudu::ocucp::asn1_to_rrc_transfer(xnap_rrc_transfer_msg& msg, const rrc_transfer_ies_container& asn1_msg)
{
  msg.m_ng_ran_node_ue_xnap_id = asn1_msg.m_ng_ran_node_ue_xnap_id;
  msg.s_ng_ran_node_ue_xnap_id = asn1_msg.s_ng_ran_node_ue_xnap_id;
  if (asn1_msg.fast_mcg_recovery_rrc_transfer_sn_to_mn_present) {
    msg.sn_to_mn      = true;
    msg.rrc_container = asn1_msg.fast_mcg_recovery_rrc_transfer_sn_to_mn.rrc_container.copy();
  } else if (asn1_msg.fast_mcg_recovery_rrc_transfer_mn_to_sn_present) {
    msg.sn_to_mn      = false;
    msg.rrc_container = asn1_msg.fast_mcg_recovery_rrc_transfer_mn_to_sn.rrc_container.copy();
  } else if (asn1_msg.ue_report_rrc_transfer_present) {
    msg.sn_to_mn      = true;
    msg.rrc_container = asn1_msg.ue_report_rrc_transfer.rrc_container.copy();
  } else if (asn1_msg.split_srb_rrc_transfer_present) {
    msg.rrc_container = asn1_msg.split_srb_rrc_transfer.rrc_container.copy();
  }
}

void ocudu::ocucp::scg_failure_info_report_to_asn1(scg_fail_info_report_ies_container& asn1_msg,
                                                   const xnap_scg_failure_info_report& msg)
{
  asn1_msg.m_ng_ran_node_ue_xnap_id = msg.m_ng_ran_node_ue_xnap_id;
  asn1_msg.s_ng_ran_node_ue_xnap_id = msg.s_ng_ran_node_ue_xnap_id;
  if (msg.source_pscell_cgi.has_value()) {
    asn1_msg.source_pscell_cgi_present = true;
    asn1_msg.source_pscell_cgi         = cgi_to_global_cell_id(*msg.source_pscell_cgi);
  }
  if (msg.failed_pscell_cgi.has_value()) {
    asn1_msg.failed_pscell_cgi_present = true;
    asn1_msg.failed_pscell_cgi         = cgi_to_global_cell_id(*msg.failed_pscell_cgi);
  }
  asn1_msg.scg_fail_report_container = msg.scg_fail_report_container.copy();
}

void ocudu::ocucp::asn1_to_scg_failure_info_report(xnap_scg_failure_info_report&              msg,
                                                   const scg_fail_info_report_ies_container& asn1_msg)
{
  msg.m_ng_ran_node_ue_xnap_id = asn1_msg.m_ng_ran_node_ue_xnap_id;
  msg.s_ng_ran_node_ue_xnap_id = asn1_msg.s_ng_ran_node_ue_xnap_id;
  if (asn1_msg.source_pscell_cgi_present) {
    msg.source_pscell_cgi = global_cell_id_to_cgi(asn1_msg.source_pscell_cgi);
  }
  if (asn1_msg.failed_pscell_cgi_present) {
    msg.failed_pscell_cgi = global_cell_id_to_cgi(asn1_msg.failed_pscell_cgi);
  }
  msg.scg_fail_report_container = asn1_msg.scg_fail_report_container.copy();
}

void ocudu::ocucp::scg_failure_transfer_to_asn1(scg_fail_transfer_ies_container& asn1_msg,
                                                const xnap_scg_failure_transfer& msg)
{
  asn1_msg.m_ng_ran_node_ue_xnap_id = msg.m_ng_ran_node_ue_xnap_id;
  asn1_msg.s_ng_ran_node_ue_xnap_id = msg.s_ng_ran_node_ue_xnap_id;
}

void ocudu::ocucp::asn1_to_scg_failure_transfer(xnap_scg_failure_transfer&              msg,
                                                const scg_fail_transfer_ies_container& asn1_msg)
{
  msg.m_ng_ran_node_ue_xnap_id = asn1_msg.m_ng_ran_node_ue_xnap_id;
  msg.s_ng_ran_node_ue_xnap_id = asn1_msg.s_ng_ran_node_ue_xnap_id;
}

xnap_snode_addition_procedure::xnap_snode_addition_procedure(const xnap_configuration&          xnap_cfg_,
                                                             const xnap_snode_addition_request& request_,
                                                             xnap_tx_pdu_notifier_with_logging& tx_notifier_,
                                                             xnap_snode_add_event_source&       outcome_,
                                                             ocudulog::basic_logger&            logger_) :
  xnap_cfg(xnap_cfg_), request(request_), tx_notifier(tx_notifier_), outcome(outcome_), logger(logger_)
{
}

void xnap_snode_addition_procedure::operator()(coro_context<async_task<xnap_snode_addition_response>>& ctx)
{
  CORO_BEGIN(ctx);

  logger.info("\"{}\" started...", name());
  transaction_sink.subscribe_to(outcome, xnap_cfg.procedure_timeout);

  {
    xnap_message msg = {};
    msg.pdu.set_init_msg();
    msg.pdu.init_msg().load_info_obj(ASN1_XNAP_ID_S_NGRAN_NODE_ADDITION_PREP);
    snode_addition_request_to_asn1(*msg.pdu.init_msg().value.sn_ode_addition_request(), request);
    if (not tx_notifier.on_new_message(msg)) {
      logger.warning("\"{}\" failed: Cannot send XnAP PDU", name());
      CORO_EARLY_RETURN(xnap_snode_addition_response{});
    }
  }

  CORO_AWAIT(transaction_sink);

  if (transaction_sink.cancelled() or transaction_sink.timeout_expired()) {
    logger.warning("\"{}\" failed: {}", name(), transaction_sink.cancelled() ? "cancelled" : "timeout");
    CORO_EARLY_RETURN(xnap_snode_addition_response{});
  }

  if (transaction_sink.failed()) {
    xnap_snode_addition_response rej{};
    rej.success                  = false;
    rej.m_ng_ran_node_ue_xnap_id = transaction_sink.failure()->m_ng_ran_node_ue_xnap_id;
    rej.s_ng_ran_node_ue_xnap_id = transaction_sink.failure()->s_ng_ran_node_ue_xnap_id;
    rej.cause                    = asn1_to_cause(transaction_sink.failure()->cause);
    CORO_EARLY_RETURN(rej);
  }

  {
    xnap_snode_addition_response resp{};
    asn1_to_snode_addition_response(resp, *transaction_sink.response());
    CORO_RETURN(resp);
  }
}

xnap_snode_modification_procedure::xnap_snode_modification_procedure(const xnap_configuration&              xnap_cfg_,
                                                                     const xnap_snode_modification_request& request_,
                                                                     xnap_tx_pdu_notifier_with_logging&     tx_notifier_,
                                                                     xnap_snode_mod_event_source&           outcome_,
                                                                     ocudulog::basic_logger&                logger_) :
  xnap_cfg(xnap_cfg_), request(request_), tx_notifier(tx_notifier_), outcome(outcome_), logger(logger_)
{
}

void xnap_snode_modification_procedure::operator()(coro_context<async_task<xnap_snode_modification_response>>& ctx)
{
  CORO_BEGIN(ctx);

  logger.info("\"{}\" started...", name());
  transaction_sink.subscribe_to(outcome, xnap_cfg.procedure_timeout);

  {
    xnap_message msg = {};
    msg.pdu.set_init_msg();
    msg.pdu.init_msg().load_info_obj(ASN1_XNAP_ID_M_NGRAN_NODEINITIATED_S_NGRAN_NODE_MOD_PREP);
    snode_modification_request_to_asn1(*msg.pdu.init_msg().value.sn_ode_mod_request(), request);
    if (not tx_notifier.on_new_message(msg)) {
      logger.warning("\"{}\" failed: Cannot send XnAP PDU", name());
      CORO_EARLY_RETURN(xnap_snode_modification_response{});
    }
  }

  CORO_AWAIT(transaction_sink);

  if (transaction_sink.cancelled() or transaction_sink.timeout_expired()) {
    logger.warning("\"{}\" failed: {}", name(), transaction_sink.cancelled() ? "cancelled" : "timeout");
    CORO_EARLY_RETURN(xnap_snode_modification_response{});
  }

  if (transaction_sink.failed()) {
    xnap_snode_modification_response rej{};
    rej.success                  = false;
    rej.m_ng_ran_node_ue_xnap_id = transaction_sink.failure()->m_ng_ran_node_ue_xnap_id;
    rej.s_ng_ran_node_ue_xnap_id = transaction_sink.failure()->s_ng_ran_node_ue_xnap_id;
    rej.cause                    = asn1_to_cause(transaction_sink.failure()->cause);
    CORO_EARLY_RETURN(rej);
  }

  {
    xnap_snode_modification_response resp{};
    asn1_to_snode_modification_response(resp, *transaction_sink.response());
    CORO_RETURN(resp);
  }
}

xnap_snode_release_procedure::xnap_snode_release_procedure(const xnap_configuration&         xnap_cfg_,
                                                           const xnap_snode_release_request& request_,
                                                           xnap_tx_pdu_notifier_with_logging& tx_notifier_,
                                                           xnap_snode_rel_event_source&      outcome_,
                                                           ocudulog::basic_logger&           logger_) :
  xnap_cfg(xnap_cfg_), request(request_), tx_notifier(tx_notifier_), outcome(outcome_), logger(logger_)
{
}

void xnap_snode_release_procedure::operator()(coro_context<async_task<xnap_snode_release_response>>& ctx)
{
  CORO_BEGIN(ctx);

  logger.info("\"{}\" started...", name());
  transaction_sink.subscribe_to(outcome, xnap_cfg.procedure_timeout);

  {
    xnap_message msg = {};
    msg.pdu.set_init_msg();
    msg.pdu.init_msg().load_info_obj(ASN1_XNAP_ID_M_NGRAN_NODEINITIATED_S_NGRAN_NODE_RELEASE);
    snode_release_request_to_asn1(*msg.pdu.init_msg().value.sn_ode_release_request(), request);
    if (not tx_notifier.on_new_message(msg)) {
      logger.warning("\"{}\" failed: Cannot send XnAP PDU", name());
      CORO_EARLY_RETURN(xnap_snode_release_response{});
    }
  }

  CORO_AWAIT(transaction_sink);

  if (transaction_sink.cancelled() or transaction_sink.timeout_expired()) {
    logger.warning("\"{}\" failed: {}", name(), transaction_sink.cancelled() ? "cancelled" : "timeout");
    CORO_EARLY_RETURN(xnap_snode_release_response{});
  }

  if (transaction_sink.failed()) {
    xnap_snode_release_response rej{};
    rej.success                  = false;
    rej.m_ng_ran_node_ue_xnap_id = transaction_sink.failure()->m_ng_ran_node_ue_xnap_id;
    if (transaction_sink.failure()->s_ng_ran_node_ue_xnap_id_present) {
      rej.s_ng_ran_node_ue_xnap_id = transaction_sink.failure()->s_ng_ran_node_ue_xnap_id;
    }
    rej.cause = asn1_to_cause(transaction_sink.failure()->cause);
    CORO_EARLY_RETURN(rej);
  }

  {
    xnap_snode_release_response resp{};
    asn1_to_snode_release_response(resp, *transaction_sink.response());
    CORO_RETURN(resp);
  }
}
