// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "iab_nrdc_scg_routine.h"
#include "../../../rrc/ue/rrc_asn1_helpers.h"
#include "ocudu/adt/format.h"
#include "ocudu/asn1/rrc_nr/cell_group_config.h"
#include "ocudu/asn1/rrc_nr/dl_dcch_msg_ies.h"
#include "ocudu/asn1/rrc_nr/radio_bearer_cfg.h"
#include "ocudu/asn1/rrc_nr/rrc_nr.h"
#include <algorithm>
#include <arpa/inet.h>

using namespace ocudu;
using namespace ocudu::ocucp;

namespace {

uint32_t make_scg_fallback_ipv4(const std::string& prefix, uint16_t bap_addr, cu_cp_ue_index_t ue_idx)
{
  const uint8_t     host_octet = static_cast<uint8_t>(10U + ((bap_addr + static_cast<unsigned>(to_underlying(ue_idx))) % 240U));
  const std::string ip_str     = prefix + std::to_string(host_octet);
  struct ::in_addr  in{};
  if (::inet_pton(AF_INET, ip_str.c_str(), &in) == 1) {
    return ntohl(in.s_addr);
  }
  return (10U << 24U) | (53U << 16U) | (4U << 8U) | static_cast<uint32_t>(host_octet);
}

void schedule_du_recfg_complete_ind(du_processor* du_ptr, cu_cp_ue* ue_ptr, cu_cp_ue_index_t ue_idx)
{
  f1ap_ue_context_modification_request mod_req{};
  mod_req.ue_index               = ue_idx;
  mod_req.rrc_recfg_complete_ind = f1ap_rrc_recfg_complete_ind::true_value;
  ue_ptr->get_task_sched().schedule_async_task(launch_async(
      [du_ptr, mod_req = std::move(mod_req)](coro_context<async_task<void>>& sub_ctx) mutable {
        CORO_BEGIN(sub_ctx);
        CORO_AWAIT(du_ptr->get_f1ap_handler().handle_ue_context_modification_request(mod_req));
        CORO_RETURN();
      }));
}

} // namespace

iab_nrdc_scg_routine::iab_nrdc_scg_routine(iab_nrdc_scg_params      params_,
                                           ue_manager&              ue_mng_,
                                           du_processor_repository& du_db_,
                                           xnap_repository&         xnap_db_,
                                           iab_topology_manager*    topo_mng_,
                                           ocudulog::basic_logger&  logger_) :
  params(std::move(params_)),
  ue_mng(ue_mng_),
  du_db(du_db_),
  xnap_db(xnap_db_),
  topo_mng(topo_mng_),
  logger(logger_)
{
}

security::sec_key iab_nrdc_scg_routine::derive_s_kgnb(const security::sec_key& k_gnb, uint32_t sk_cnt) const
{
  // TS 33.501 Sec. A.16: S-KgNB (K_SN) derivation from KgNB + sk-Counter (16-bit big endian, 5-byte S).
  security::sec_key out{};
  security::generate_k_sn(out, k_gnb, static_cast<uint16_t>(sk_cnt & 0xffffU));
  return out;
}

byte_buffer iab_nrdc_scg_routine::build_srb3_radio_bearer_cfg2() const
{
  asn1::rrc_nr::radio_bearer_cfg_s rbc{};
  asn1::rrc_nr::srb_to_add_mod_s   srb3{};
  srb3.srb_id = 3;
  rbc.srb_to_add_mod_list.push_back(srb3);
  rbc.security_cfg_present     = true;
  rbc.security_cfg.key_to_use_present = true;
  rbc.security_cfg.key_to_use.value   = asn1::rrc_nr::security_cfg_s::key_to_use_opts::secondary;
  return pack_into_pdu(rbc, "RadioBearerConfig2-SRB3");
}

byte_buffer iab_nrdc_scg_routine::build_scg_rrc_reconfig_container(const byte_buffer& du_cell_group_cfg,
                                                                   uint32_t           ip_scg_u32) const
{
  rrc_reconfiguration_procedure_request scg_req{};
  asn1::rrc_nr::cell_group_cfg_s        cg{};
  bool                                  unpacked_du_cg = false;
  if (not du_cell_group_cfg.empty()) {
    asn1::cbit_ref bref{du_cell_group_cfg};
    unpacked_du_cg = (asn1::unpack(cg, bref) == asn1::OCUDUASN_SUCCESS);
  }

  cg.cell_group_id = 1;

  // SCG carries SRB3 (LCID 3) and BH RLC channels; strip default MCG SRB1 (LCID 1) if emitted by DU UE creation.
  for (auto it = cg.rlc_bearer_to_add_mod_list.begin(); it != cg.rlc_bearer_to_add_mod_list.end();) {
    if (it->lc_ch_id == 1U) {
      it = cg.rlc_bearer_to_add_mod_list.erase(it);
    } else {
      ++it;
    }
  }

  if (not cg.bap_address_r16_present or not cg.bh_rlc_ch_to_add_mod_list_r16.is_present() or
      cg.bh_rlc_ch_to_add_mod_list_r16->size() == 0) {
    std::vector<rrc_bh_rlc_channel_cfg> bh_chs;
    if (not cg.bh_rlc_ch_to_add_mod_list_r16.is_present() or cg.bh_rlc_ch_to_add_mod_list_r16->size() == 0) {
      rrc_bh_rlc_channel_cfg bh1{};
      bh1.bh_rlc_channel_id = 1;
      bh1.reestablish_rlc   = false;
      bh_chs.push_back(bh1);
    }
    fill_asn1_cell_group_cfg_iab(
        cg,
        cg.bap_address_r16_present ? std::optional<uint16_t>{} : std::optional<uint16_t>{params.mt_bap_address},
        bh_chs,
        {},
        {},
        {});
  }
  cg.f1c_transfer_path_nrdc_r17_present = true;
  cg.f1c_transfer_path_nrdc_r17.value   = asn1::rrc_nr::cell_group_cfg_s::f1c_transfer_path_nrdc_r17_opts::both;
  if (not du_cell_group_cfg.empty() and not unpacked_du_cg) {
    scg_req.non_crit_ext.emplace().master_cell_group = du_cell_group_cfg.copy();
  } else {
    scg_req.non_crit_ext.emplace().master_cell_group = pack_into_pdu(cg, "CellGroupConfig-SCG");
  }

  rrc_bap_config bap_cfg{};
  bap_cfg.bap_address               = params.mt_bap_address;
  bap_cfg.default_ul_bap_routing_id = rrc_bap_routing_id{params.scg_donor_bap_address, 1U};
  bap_cfg.default_ul_bh_rlc_channel = 1;
  bap_cfg.flow_ctrl_feedback_type   = rrc_bap_config::flow_ctrl_feedback_type_t::per_bh_rlc_ch;
  scg_req.bap_cfg_r16               = bap_cfg;

  if (ip_scg_u32 != 0U) {
    rrc_iab_ip_addr_cfg_list ip_list{};
    rrc_iab_ip_addr_cfg      item{};
    item.ip_address_idx       = 3; // Reserve idx 1..2 for MCG (f1_c / f1_u); SCG IPs start at idx 3.
    item.usage                = rrc_iab_ip_addr_cfg::ip_usage_t::f1_c;
    item.donor_du_bap_address = params.scg_donor_bap_address;
    item.ipv4_address         = iab_topology_manager::u32_to_ipv4_bytes(ip_scg_u32);
    ip_list.to_add_mod_list.push_back(item);
    scg_req.iab_ip_addr_cfg_list_r16 = std::move(ip_list);
  }

  asn1::rrc_nr::rrc_recfg_s asn1_reconf{};
  fill_asn1_rrc_reconfiguration_msg(asn1_reconf, 0U, scg_req);
  return pack_into_pdu(asn1_reconf, "NR-SCG-RRCReconfiguration");
}

void iab_nrdc_scg_routine::operator()(coro_context<async_task<bool>>& ctx)
{
  CORO_BEGIN(ctx);

  {
    cu_cp_ue* ue = ue_mng.find_du_ue(params.mt_ue_index);
    if (ue == nullptr or ue->get_rrc_ue() == nullptr) {
      logger.warning("ue={}: Aborting {} — MT UE/RRC context missing", params.mt_ue_index, name());
      CORO_EARLY_RETURN(false);
    }
    auto& uectxt = ue->get_ue_context();
    if (uectxt.nrdc_scg_in_progress) {
      logger.debug("ue={}: {} already in progress", params.mt_ue_index, name());
      CORO_EARLY_RETURN(false);
    }
    uectxt.nrdc_scg_in_progress = true;
    uectxt.nrdc_sk_counter      = (uectxt.nrdc_sk_counter + 1U) & 0xffffU;
    sk_counter                  = uectxt.nrdc_sk_counter;
    mn_xnap_ue_id               = static_cast<uint64_t>(to_underlying(params.mt_ue_index));
    mt_rrc_ue                   = ue->get_rrc_ue();

    if (params.sn_xnc_index.has_value()) {
      const auto&       sec    = ue->get_security_manager().get_security_context();
      const security::sec_key s_kgnb = derive_s_kgnb(sec.k, sk_counter);
      snode_add_req.ue_index                           = params.mt_ue_index;
      snode_add_req.m_ng_ran_node_ue_xnap_id           = mn_xnap_ue_id;
      snode_add_req.pcell_id                           = params.target_pscell_cgi;
      snode_add_req.s_ng_ra_nnode_security_key         = s_kgnb;
      for (uint16_t alg = 0; alg < sec.supported_int_algos.size(); ++alg) {
        if (sec.supported_int_algos[alg]) {
          snode_add_req.supported_int_algos.push_back(alg);
        }
      }
      for (uint16_t alg = 0; alg < sec.supported_enc_algos.size(); ++alg) {
        if (sec.supported_enc_algos[alg]) {
          snode_add_req.supported_enc_algos.push_back(alg);
        }
      }
      snode_add_req.iab_node_ind                       = true;
      snode_add_req.f1_terminating_iab_donor_ind       = true;
      snode_add_req.requested_fast_mcg_recovery_via_srb3 = true;

      // Pack MT BAP address, MN Donor BAP address, & UE capability RAT container list inside mn_to_sn_container.
      rrc_reconfiguration_procedure_request mn_info{};
      rrc_bap_config                        bap_info{};
      bap_info.bap_address               = params.mt_bap_address;
      bap_info.default_ul_bap_routing_id = rrc_bap_routing_id{params.mn_donor_bap_address, 0U};
      mn_info.bap_cfg_r16                = bap_info;
      asn1::rrc_nr::rrc_recfg_s asn1_mn{};
      fill_asn1_rrc_reconfiguration_msg(asn1_mn, 0U, mn_info);
      byte_buffer packed_caps = mt_rrc_ue->get_rrc_ue_control_message_handler().get_packed_ue_capability_rat_container_list();
      if (not packed_caps.empty() and
          asn1_mn.crit_exts.type().value == asn1::rrc_nr::rrc_recfg_s::crit_exts_c_::types_opts::rrc_recfg) {
        asn1_mn.crit_exts.rrc_recfg().late_non_crit_ext = std::move(packed_caps);
      }
      snode_add_req.mn_to_sn_container = pack_into_pdu(asn1_mn, "MN-to-SN-IAB-Info");

      xnap_snode_pdu_session_item psi{};
      psi.pdu_session_id = 1;
      snode_add_req.pdu_sessions_to_be_added.push_back(psi);
    }
  }

  if (params.sn_xnc_index.has_value()) {
    // Mode B: Inter-Donor MN/SN NR-DC via XnAP Proc 7 SNodeAdditionRequest.
    sn_xnap = xnap_db.find_xnap(*params.sn_xnc_index);
    if (sn_xnap == nullptr) {
      logger.warning("ue={}: {} failed — Xn-C peer {} not connected", params.mt_ue_index, name(), *params.sn_xnc_index);
      if (cu_cp_ue* ue = ue_mng.find_du_ue(params.mt_ue_index)) {
        ue->get_ue_context().nrdc_scg_in_progress = false;
      }
      CORO_EARLY_RETURN(false);
    }

    CORO_AWAIT_VALUE(snode_add_resp, sn_xnap->handle_snode_addition_request(snode_add_req));
    if (not snode_add_resp.success) {
      logger.warning("ue={}: {} rejected by SN", params.mt_ue_index, name());
      if (cu_cp_ue* ue = ue_mng.find_du_ue(params.mt_ue_index)) {
        ue->get_ue_context().nrdc_scg_in_progress = false;
      }
      CORO_EARLY_RETURN(false);
    }

    // Extract ip_scg (and optional SCG Donor-DU BAP address) from SN's NR-SCG RRCReconfiguration container.
    if (not snode_add_resp.sn_to_mn_container.empty()) {
      asn1::rrc_nr::rrc_recfg_s asn1_sn{};
      asn1::cbit_ref            bref{snode_add_resp.sn_to_mn_container};
      if (asn1::unpack(asn1_sn, bref) == asn1::OCUDUASN_SUCCESS and
          asn1_sn.crit_exts.type().value == asn1::rrc_nr::rrc_recfg_s::crit_exts_c_::types_opts::rrc_recfg) {
        const auto& ies = asn1_sn.crit_exts.rrc_recfg();
        if (ies.non_crit_ext_present and ies.non_crit_ext.non_crit_ext_present and
            ies.non_crit_ext.non_crit_ext.non_crit_ext_present and
            ies.non_crit_ext.non_crit_ext.non_crit_ext.non_crit_ext_present) {
          const auto& v1610 = ies.non_crit_ext.non_crit_ext.non_crit_ext.non_crit_ext;
          if (v1610.bap_cfg_r16_present and
              v1610.bap_cfg_r16.type().value == asn1::setup_release_opts::setup and
              v1610.bap_cfg_r16.setup().default_ul_bap_routing_id_r16_present) {
            params.scg_donor_bap_address = static_cast<uint16_t>(
                v1610.bap_cfg_r16.setup().default_ul_bap_routing_id_r16.bap_address_r16.to_number());
          }
          if (v1610.iab_ip_address_cfg_list_r16_present) {
            for (const auto& item : v1610.iab_ip_address_cfg_list_r16.iab_ip_address_to_add_mod_list_r16) {
              if (item.iab_ip_address_r16_present and
                  item.iab_ip_address_r16.type().value ==
                      decltype(item.iab_ip_address_r16)::types_opts::ip_v4_address_r16) {
                const uint32_t ip_u32 = static_cast<uint32_t>(item.iab_ip_address_r16.ip_v4_address_r16().to_number());
                if (ip_u32 != 0U and std::find(scg_tnl_ips.begin(), scg_tnl_ips.end(), ip_u32) == scg_tnl_ips.end()) {
                  scg_tnl_ips.push_back(ip_u32);
                }
              }
            }
          }
        }
      }
    }
    if (scg_tnl_ips.empty()) {
      scg_tnl_ips.push_back(
          make_scg_fallback_ipv4(params.iab_cfg.scg_tnl_ip_prefix, params.mt_bap_address, params.mt_ue_index));
    }
    if (not snode_add_resp.sn_to_mn_container.empty()) {
      sn_scg_container = snode_add_resp.sn_to_mn_container.copy();
    } else {
      sn_scg_container = build_scg_rrc_reconfig_container(byte_buffer{}, scg_tnl_ips.front());
    }
  } else if (params.scg_du_index.has_value()) {
    // Mode A: Intra-Donor Dual-DU NR-DC via local SCG Donor-DU 2.
    scg_du_ptr = du_db.find_du_processor(*params.scg_du_index);
    if (scg_du_ptr == nullptr) {
      logger.warning("ue={}: {} failed — SCG du={} missing", params.mt_ue_index, name(), *params.scg_du_index);
      if (cu_cp_ue* ue = ue_mng.find_du_ue(params.mt_ue_index)) {
        ue->get_ue_context().nrdc_scg_in_progress = false;
      }
      CORO_EARLY_RETURN(false);
    }
    tnl_req.ipv4_addresses_requested = f1ap_iab_tnl_addresses_requested{.all_traffic = 1};
    CORO_AWAIT_VALUE(tnl_resp, scg_du_ptr->get_f1ap_handler().handle_iab_tnl_address_allocation(tnl_req));

    if (tnl_resp.success and not tnl_resp.allocated_tnl_addresses.empty()) {
      for (const auto& tnl : tnl_resp.allocated_tnl_addresses) {
        if (tnl.type == f1ap_iab_tnl_address::addr_type::ipv4) {
          scg_tnl_ips.push_back(iab_topology_manager::ipv4_bytes_to_u32(tnl.ipv4_addr));
        }
      }
    }
    if (scg_tnl_ips.empty()) {
      scg_tnl_ips.push_back(
          make_scg_fallback_ipv4(params.iab_cfg.scg_tnl_ip_prefix, params.mt_bap_address, params.mt_ue_index));
    }

    // Create SCG F1AP UE context on Donor-DU 2 if possible to obtain DU-to-CU CellGroupConfig.
    intra_scg_ue_index = ue_mng.add_ue(*params.scg_du_index);
    scg_du_ptr         = (intra_scg_ue_index != cu_cp_ue_index_t::invalid) ? du_db.find_du_processor(*params.scg_du_index)
                                                                           : nullptr;
    if (scg_du_ptr != nullptr) {
      du_ue_setup_req                 = f1ap_ue_context_setup_request{};
      du_ue_setup_req.ue_index        = intra_scg_ue_index;
      du_ue_setup_req.sp_cell_id      = params.target_pscell_cgi;
      du_ue_setup_req.serv_cell_idx   = 0;
      du_ue_setup_req.cfg_bap_address = params.mt_bap_address;
      {
        f1ap_srb_to_setup srb3{};
        srb3.srb_id = srb_id_t::srb3;
        du_ue_setup_req.srbs_to_be_setup_list.push_back(srb3);
        f1ap_bh_ch_to_setup bh_ch{};
        bh_ch.bh_rlc_ch_id    = 1;
        bh_ch.mode            = rlc_mode::am;
        bh_ch.bap_ctrl_pdu_ch = true;
        du_ue_setup_req.bh_chs_to_be_setup_list.push_back(bh_ch);
      }

      scg_rrc_ctxt                      = rrc_ue_transfer_context{};
      scg_rrc_ctxt.is_inter_cu_handover = true;
      if (cu_cp_ue* mt_ue = ue_mng.find_du_ue(params.mt_ue_index)) {
        security::security_context scg_sec = mt_ue->get_security_manager().get_security_context();
        scg_sec.k = derive_s_kgnb(scg_sec.k, sk_counter);
        scg_sec.generate_as_keys();
        if (cu_cp_ue* scg_ue = ue_mng.find_ue(intra_scg_ue_index)) {
          (void)scg_ue->get_security_manager().init_handover_security_context(scg_sec);
        }
        scg_rrc_ctxt.sec_context = scg_sec;
        if (mt_ue->get_rrc_ue() != nullptr) {
          byte_buffer caps = mt_ue->get_rrc_ue()->get_rrc_ue_control_message_handler().get_packed_ue_capability_rat_container_list();
          if (not caps.empty()) {
            du_ue_setup_req.cu_to_du_rrc_info.ue_cap_rat_container_list = caps.copy();
          }
        }
      }
      scg_rrc_ctxt.srbs = {srb_id_t::srb1, srb_id_t::srb3};

      // Provide HandoverPreparationInformation (without MCG AS-Config) so DU emits full SpCellConfig + ReconfigWithSync.
      {
        asn1::rrc_nr::ho_prep_info_s ho_prep{};
        auto&                        ho_ies = ho_prep.crit_exts.set_c1().set_ho_prep_info();
        if (not du_ue_setup_req.cu_to_du_rrc_info.ue_cap_rat_container_list.empty()) {
          asn1::cbit_ref cap_bref{du_ue_setup_req.cu_to_du_rrc_info.ue_cap_rat_container_list};
          (void)asn1::unpack_dyn_seq_of(ho_ies.ue_cap_rat_list, cap_bref, 0, 8);
        }
        du_ue_setup_req.cu_to_du_rrc_info.ie_exts.emplace().ho_prep_info = pack_into_pdu(ho_prep, "SCG-HoPrepInfo");
      }

      CORO_AWAIT_VALUE(du_ue_setup_resp,
                       scg_du_ptr->get_f1ap_handler().handle_ue_context_setup_request(du_ue_setup_req, scg_rrc_ctxt));
    }
    sn_scg_container =
        build_scg_rrc_reconfig_container(du_ue_setup_resp.du_to_cu_rrc_info.cell_group_cfg, scg_tnl_ips.front());
  } else {
    logger.warning("ue={}: {} called with neither sn_xnc_index nor scg_du_index", params.mt_ue_index, name());
    if (cu_cp_ue* ue = ue_mng.find_du_ue(params.mt_ue_index)) {
      ue->get_ue_context().nrdc_scg_in_progress = false;
    }
    CORO_EARLY_RETURN(false);
  }

  // Provision ip_scg XFRM SAs/SPDs & notify CU-UP via E1AP Proc 28 + Proc 24 when ipsec_enabled is true.
  if (params.on_provision_scg_tnl and not scg_tnl_ips.empty()) {
    if (not params.on_provision_scg_tnl(scg_tnl_ips, scg_tnl_ips)) {
      logger.warning("ue={}: {} aborted — ip_scg XFRM/E1 provisioning failed", params.mt_ue_index, name());
      if (cu_cp_ue* ue = ue_mng.find_du_ue(params.mt_ue_index)) {
        ue->get_ue_context().nrdc_scg_in_progress = false;
      }
      CORO_EARLY_RETURN(false);
    }
  }

  // Build MN RRCReconfiguration with mrdc-SecondaryCellGroupConfig (nr-SCG) + radioBearerConfig2 (SRB3) + sk-Counter.
  {
    cu_cp_ue* ue = ue_mng.find_du_ue(params.mt_ue_index);
    if (ue == nullptr or ue->get_rrc_ue() == nullptr) {
      CORO_EARLY_RETURN(false);
    }
    mt_rrc_ue = ue->get_rrc_ue();

    mn_rrc_req = rrc_reconfiguration_procedure_request{};
    auto& v1530 = mn_rrc_req.non_crit_ext.emplace();
    auto& v1560 = v1530.v1560_ies.emplace();
    rrc_mrdc_secondary_cell_group_cfg mrdc{};
    mrdc.action = rrc_mrdc_secondary_cell_group_cfg::action_t::setup;
    mrdc.nr_scg = sn_scg_container.copy();
    v1560.mrdc_secondary_cell_group_cfg = std::move(mrdc);
    v1560.radio_bearer_cfg2             = build_srb3_radio_bearer_cfg2();
    v1560.sk_counter                    = sk_counter;
  }

  logger.info("ue={}: Sending MN RRCReconfiguration with NR-DC SCG (bap=0x{:03x}, scg_parent=0x{:03x}, sk_counter={})",
              params.mt_ue_index,
              params.mt_bap_address,
              params.scg_donor_bap_address,
              sk_counter);
  CORO_AWAIT_VALUE(rrc_ok, mt_rrc_ue->handle_rrc_reconfiguration_request(mn_rrc_req));

  // If MN RRCReconfiguration failed or timed out, roll back ip_scg XFRM tunnels & release SN/Mode-A SCG state.
  if (not rrc_ok) {
    logger.warning("ue={}: {} MN RRCReconfiguration failed — rolling back ip_scg & SCG resources",
                   params.mt_ue_index,
                   name());
    if (params.on_rollback_scg_tnl and not scg_tnl_ips.empty()) {
      params.on_rollback_scg_tnl(scg_tnl_ips);
    }
    if (params.sn_xnc_index.has_value()) {
      sn_xnap = xnap_db.find_xnap(*params.sn_xnc_index);
      if (sn_xnap != nullptr) {
        snode_rel_req                         = xnap_snode_release_request{};
        snode_rel_req.ue_index                = params.mt_ue_index;
        snode_rel_req.m_ng_ran_node_ue_xnap_id = mn_xnap_ue_id;
        snode_rel_req.s_ng_ran_node_ue_xnap_id = snode_add_resp.s_ng_ran_node_ue_xnap_id;
        snode_rel_req.cause                   = xnap_cause_radio_network_t::unspecified;
        CORO_AWAIT_VALUE(snode_rel_resp, sn_xnap->handle_snode_release_request(snode_rel_req));
      }
    } else if (intra_scg_ue_index != cu_cp_ue_index_t::invalid and params.on_release_intra_scg_ue) {
      CORO_AWAIT(params.on_release_intra_scg_ue(intra_scg_ue_index));
      intra_scg_ue_index = cu_cp_ue_index_t::invalid;
    }
  }

  // Send XnAP Proc 8 SNodeReconfigurationComplete to SN if inter-donor.
  if (rrc_ok and params.sn_xnc_index.has_value()) {
    sn_xnap = xnap_db.find_xnap(*params.sn_xnc_index);
    if (sn_xnap != nullptr) {
      xnap_snode_reconfig_complete comp{};
      comp.m_ng_ran_node_ue_xnap_id = mn_xnap_ue_id;
      comp.s_ng_ran_node_ue_xnap_id = snode_add_resp.s_ng_ran_node_ue_xnap_id;
      comp.cfg_successfully_applied = true;
      if (cu_cp_ue* ue = ue_mng.find_du_ue(params.mt_ue_index); ue != nullptr and ue->get_rrc_ue() != nullptr) {
        comp.mn_to_sn_container = ue->get_rrc_ue()->get_rrc_ue_control_message_handler().get_last_scg_response();
      }
      sn_xnap->handle_snode_reconfig_complete_required(comp);
    }
  }

  if (cu_cp_ue* ue = ue_mng.find_du_ue(params.mt_ue_index); ue != nullptr) {
    auto& uectxt                = ue->get_ue_context();
    uectxt.nrdc_scg_in_progress = false;
    if (rrc_ok) {
      uectxt.nrdc_scg_active         = true;
      uectxt.nrdc_sn_xnc_index       = params.sn_xnc_index;
      uectxt.nrdc_mn_xnap_ue_id      = mn_xnap_ue_id;
      if (params.sn_xnc_index.has_value()) {
        uectxt.nrdc_sn_xnap_ue_id = snode_add_resp.s_ng_ran_node_ue_xnap_id;
      }
      uectxt.nrdc_scg_du_index       = params.scg_du_index;
      if (intra_scg_ue_index != cu_cp_ue_index_t::invalid) {
        uectxt.nrdc_scg_du_ue_index = intra_scg_ue_index;
      }
      uectxt.nrdc_scg_parent_bap_addr = params.scg_donor_bap_address;
      uectxt.nrdc_scg_tnl_ips         = scg_tnl_ips;

      if (topo_mng != nullptr) {
        topo_mng->register_iab_scg_link(params.mt_bap_address,
                                        params.scg_donor_bap_address,
                                        params.scg_du_index.value_or(cu_cp_du_index_t::invalid),
                                        scg_tnl_ips,
                                        /*default_bh_rlc_ch=*/1U,
                                        /*link_metric=*/2U);
      }
      if (params.on_routes_dirty) {
        params.on_routes_dirty();
      }

      if (not params.sn_xnc_index.has_value() and scg_du_ptr != nullptr and
          intra_scg_ue_index != cu_cp_ue_index_t::invalid) {
        if (cu_cp_ue* scg_ue = ue_mng.find_ue(intra_scg_ue_index)) {
          schedule_du_recfg_complete_ind(scg_du_ptr, scg_ue, intra_scg_ue_index);
        }
      }
    }
  }

  CORO_RETURN(rrc_ok);
}
