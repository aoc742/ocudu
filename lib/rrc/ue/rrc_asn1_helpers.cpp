// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "rrc_asn1_helpers.h"
#include "rrc_asn1_converters.h"
#include "rrc_measurement_types_asn1_converters.h"

using namespace ocudu;
using namespace ocucp;

bool ocudu::ocucp::fill_asn1_rrc_setup_msg(asn1::rrc_nr::rrc_setup_s& rrc_setup,
                                           const byte_buffer&         mcg,
                                           uint8_t                    rrc_transaction_id)
{
  using namespace asn1::rrc_nr;
  rrc_setup_ies_s& setup_ies   = rrc_setup.crit_exts.set_rrc_setup();
  rrc_setup.rrc_transaction_id = rrc_transaction_id;

  // Add SRB1
  // Note: See TS 38.331 section 5.3.5.6.3 - SRB addition/modification
  auto& radio_bearer_cfg = setup_ies.radio_bearer_cfg;
  radio_bearer_cfg.srb_to_add_mod_list.push_back(srb_to_add_mod_s{});
  radio_bearer_cfg.srb_to_add_mod_list.back().srb_id = 1; // SRB1

  // Copy cell config from DU_to_CU_RRC_Container to master cell group
  auto& master_cell_group = setup_ies.master_cell_group;
  if (!master_cell_group.resize(mcg.length())) {
    return false;
  }

  std::copy(mcg.begin(), mcg.end(), master_cell_group.begin());
  return true;
}

expected<uint8_t> ocudu::ocucp::get_transaction_id(const asn1::rrc_nr::rrc_setup_complete_s& msg)
{
  return msg.rrc_transaction_id;
}

expected<uint8_t> ocudu::ocucp::get_transaction_id(const asn1::rrc_nr::ul_dcch_msg_s& msg)
{
  using namespace asn1::rrc_nr;
  switch (msg.msg.c1().type().value) {
    case ul_dcch_msg_type_c::c1_c_::types_opts::rrc_setup_complete:
      return msg.msg.c1().rrc_setup_complete().rrc_transaction_id;
      // TODO: Remaining cases.
    default:
      break;
  }
  return make_unexpected(default_error_t{});
}

bool ocudu::ocucp::is_ul_dcch_c1_msg(const asn1::rrc_nr::ul_dcch_msg_s&                           msg,
                                     asn1::rrc_nr::ul_dcch_msg_type_c::c1_c_::types_opts::options type)
{
  using namespace asn1::rrc_nr;
  return msg.msg.type().value == ul_dcch_msg_type_c::types_opts::c1 and msg.msg.c1().type().value == type;
}

void ocudu::ocucp::fill_asn1_rrc_smc_msg(asn1::rrc_nr::security_mode_cmd_s&   rrc_smc,
                                         const security::integrity_algorithm& int_algo,
                                         const security::ciphering_algorithm& ciph_algo,
                                         uint8_t                              rrc_transaction_id)
{
  using namespace asn1::rrc_nr;
  security_mode_cmd_ies_s& smc_ies = rrc_smc.crit_exts.set_security_mode_cmd();
  rrc_smc.rrc_transaction_id       = rrc_transaction_id;

  // Set security algorithms
  security_cfg_smc_s&       security_cfg_smc       = smc_ies.security_cfg_smc;
  security_algorithm_cfg_s& security_algorithm_cfg = security_cfg_smc.security_algorithm_cfg;

  security_algorithm_cfg.integrity_prot_algorithm_present = true;
  switch (int_algo) {
    case security::integrity_algorithm::nia0:
      security_algorithm_cfg.integrity_prot_algorithm = integrity_prot_algorithm_e::nia0;
      break;
    case security::integrity_algorithm::nia1:
      security_algorithm_cfg.integrity_prot_algorithm = integrity_prot_algorithm_e::nia1;
      break;
    case security::integrity_algorithm::nia2:
      security_algorithm_cfg.integrity_prot_algorithm = integrity_prot_algorithm_e::nia2;
      break;
    case security::integrity_algorithm::nia3:
      security_algorithm_cfg.integrity_prot_algorithm = integrity_prot_algorithm_e::nia3;
      break;
  }
  switch (ciph_algo) {
    case security::ciphering_algorithm::nea0:
      security_algorithm_cfg.ciphering_algorithm = ciphering_algorithm_e::nea0;
      break;
    case security::ciphering_algorithm::nea1:
      security_algorithm_cfg.ciphering_algorithm = ciphering_algorithm_e::nea1;
      break;
    case security::ciphering_algorithm::nea2:
      security_algorithm_cfg.ciphering_algorithm = ciphering_algorithm_e::nea2;
      break;
    case security::ciphering_algorithm::nea3:
      security_algorithm_cfg.ciphering_algorithm = ciphering_algorithm_e::nea3;
      break;
  }
}

void ocudu::ocucp::fill_asn1_rrc_reconfiguration_msg(asn1::rrc_nr::rrc_recfg_s&                   asn1_rrc_reconf,
                                                     uint8_t                                      rrc_transaction_id,
                                                     const rrc_reconfiguration_procedure_request& rrc_reconf)
{
  using namespace asn1::rrc_nr;

  asn1_rrc_reconf.rrc_transaction_id = rrc_transaction_id;

  rrc_recfg_ies_s& asn1_reconfig_ies = asn1_rrc_reconf.crit_exts.set_rrc_recfg();

  // Fill radio bearer config.
  if (rrc_reconf.radio_bearer_cfg.has_value()) {
    asn1_reconfig_ies.radio_bearer_cfg_present = true;
    auto& asn1_radio_bearer_cfg                = asn1_reconfig_ies.radio_bearer_cfg;

    const auto& cu_cp_radio_bearer_cfg = rrc_reconf.radio_bearer_cfg.value();

    // Fill SRB to add mod list.
    for (const auto& srb_to_add : cu_cp_radio_bearer_cfg.srb_to_add_mod_list) {
      ocudu_assert(srb_to_add.srb_id != srb_id_t::nulltype, "Invalid SRB ID");

      asn1::rrc_nr::srb_to_add_mod_s asn1_srb_to_add;
      asn1_srb_to_add.srb_id = srb_id_to_uint(srb_to_add.srb_id);

      asn1_srb_to_add.reestablish_pdcp_present = srb_to_add.reestablish_pdcp_present;

      asn1_srb_to_add.discard_on_pdcp_present = srb_to_add.discard_on_pdcp_present;

      // Fill PDCP config.
      if (srb_to_add.pdcp_cfg.has_value()) {
        asn1_srb_to_add.pdcp_cfg_present = true;
        asn1_srb_to_add.pdcp_cfg         = pdcp_config_to_rrc_nr_asn1(srb_to_add.pdcp_cfg.value());
      }

      asn1_radio_bearer_cfg.srb_to_add_mod_list.push_back(asn1_srb_to_add);
    }

    // Fill DRB to add mod list.
    for (const auto& drb_to_add : cu_cp_radio_bearer_cfg.drb_to_add_mod_list) {
      ocudu_assert(drb_to_add.drb_id != drb_id_t::invalid, "Invalid DRB ID");

      asn1::rrc_nr::drb_to_add_mod_s asn1_drb_to_add;
      asn1_drb_to_add.drb_id = to_underlying(drb_to_add.drb_id);

      asn1_drb_to_add.reestablish_pdcp_present = drb_to_add.reestablish_pdcp_present;

      // Fill PDCP config.
      if (drb_to_add.pdcp_cfg.has_value()) {
        asn1_drb_to_add.pdcp_cfg_present = true;
        asn1_drb_to_add.pdcp_cfg         = pdcp_config_to_rrc_nr_asn1(drb_to_add.pdcp_cfg.value());
      }

      // Fill CN association and SDAP config.
      if (drb_to_add.cn_assoc.has_value()) {
        asn1_drb_to_add.cn_assoc_present = true;
        if (drb_to_add.cn_assoc.value().sdap_cfg.has_value()) {
          asn1_drb_to_add.cn_assoc.set_sdap_cfg();
          asn1_drb_to_add.cn_assoc.sdap_cfg() = sdap_config_to_rrc_asn1(drb_to_add.cn_assoc.value().sdap_cfg.value());
        } else {
          asn1_drb_to_add.cn_assoc.set_eps_bearer_id();
          asn1_drb_to_add.cn_assoc.eps_bearer_id() = drb_to_add.cn_assoc.value().eps_bearer_id.value();
        }
      }

      asn1_radio_bearer_cfg.drb_to_add_mod_list.push_back(asn1_drb_to_add);
    }

    // Fill DRB to release list.
    for (const auto& drb_to_release : cu_cp_radio_bearer_cfg.drb_to_release_list) {
      ocudu_assert(drb_to_release != drb_id_t::invalid, "Invalid DRB ID");
      asn1_radio_bearer_cfg.drb_to_release_list.push_back(to_underlying(drb_to_release));
    }

    // Fill security config.
    if (cu_cp_radio_bearer_cfg.security_cfg.has_value()) {
      asn1_radio_bearer_cfg.security_cfg_present = true;

      const auto& security_cfg = cu_cp_radio_bearer_cfg.security_cfg.value();

      // Fill security algorithm config.
      if (security_cfg.security_algorithm_cfg.has_value()) {
        asn1_radio_bearer_cfg.security_cfg.security_algorithm_cfg_present = true;

        // Fill ciphering algorithm config.
        asn1_radio_bearer_cfg.security_cfg.security_algorithm_cfg.ciphering_algorithm =
            ciphering_algorithm_to_rrc_asn1(security_cfg.security_algorithm_cfg.value().ciphering_algorithm);

        // Fill integrity prot algorithm config.
        if (security_cfg.security_algorithm_cfg.value().integrity_prot_algorithm.has_value()) {
          asn1_radio_bearer_cfg.security_cfg.security_algorithm_cfg.integrity_prot_algorithm_present = true;
          asn1_radio_bearer_cfg.security_cfg.security_algorithm_cfg.integrity_prot_algorithm =
              integrity_prot_algorithm_to_rrc_asn1(
                  security_cfg.security_algorithm_cfg.value().integrity_prot_algorithm.value());
        }
      }
      // Fill key to use.
      if (security_cfg.key_to_use.has_value()) {
        asn1_radio_bearer_cfg.security_cfg.key_to_use_present = true;
        asn1::string_to_enum(asn1_radio_bearer_cfg.security_cfg.key_to_use, security_cfg.key_to_use.value());
      }
    }

    // Fill SRB3 to release present.
    asn1_radio_bearer_cfg.srb3_to_release_present = cu_cp_radio_bearer_cfg.srb3_to_release_present;
  }

  // Fill secondary cell group.
  asn1_reconfig_ies.secondary_cell_group = rrc_reconf.secondary_cell_group.copy();

  // Fill measurement config.
  if (rrc_reconf.meas_cfg.has_value()) {
    asn1_reconfig_ies.meas_cfg_present = true;
    asn1_reconfig_ies.meas_cfg         = meas_config_to_rrc_asn1(rrc_reconf.meas_cfg.value());
  }

  // Fill measurement gap config, with or without the other measurement config fields.
  if (!rrc_reconf.meas_gap_cfg.empty()) {
    asn1_reconfig_ies.meas_cfg_present              = true;
    asn1_reconfig_ies.meas_cfg.meas_gap_cfg_present = true;

    // Unpack measurement gap config PDU.
    asn1::cbit_ref bref(rrc_reconf.meas_gap_cfg);
    if (asn1::unpack(asn1_reconfig_ies.meas_cfg.meas_gap_cfg, bref) != asn1::OCUDUASN_SUCCESS) {
      report_fatal_error("Couldn't unpack MeasGapConfig RRC container");
    }
  }

  // non crit ext
  if (rrc_reconf.non_crit_ext.has_value()) {
    asn1_reconfig_ies.non_crit_ext_present  = true;
    const rrc_recfg_v1530_ies& non_crit_ext = rrc_reconf.non_crit_ext.value();

    // full cfg
    asn1_reconfig_ies.non_crit_ext.full_cfg_present = non_crit_ext.full_cfg_present;

    // master cell group config
    if (!non_crit_ext.master_cell_group.empty()) {
      asn1_reconfig_ies.non_crit_ext.master_cell_group = non_crit_ext.master_cell_group.copy();
    }

    // ded nas msg list
    for (const auto& nas_pdu : non_crit_ext.ded_nas_msg_list) {
      asn1_reconfig_ies.non_crit_ext.ded_nas_msg_list.push_back(nas_pdu.copy());
    }

    // master key upd
    if (non_crit_ext.master_key_upd.has_value()) {
      asn1_reconfig_ies.non_crit_ext.master_key_upd_present = true;
      asn1_reconfig_ies.non_crit_ext.master_key_upd.key_set_change_ind =
          non_crit_ext.master_key_upd.value().key_set_change_ind;
      asn1_reconfig_ies.non_crit_ext.master_key_upd.next_hop_chaining_count =
          non_crit_ext.master_key_upd.value().next_hop_chaining_count;
      asn1_reconfig_ies.non_crit_ext.master_key_upd.nas_container =
          non_crit_ext.master_key_upd.value().nas_container.copy();
    }

    // ded sib1 delivery
    if (!non_crit_ext.ded_sib1_delivery.empty()) {
      asn1_reconfig_ies.non_crit_ext.ded_sib1_delivery = non_crit_ext.ded_sib1_delivery.copy();
    }

    // ded sys info delivery
    if (!non_crit_ext.ded_sys_info_delivery.empty()) {
      asn1_reconfig_ies.non_crit_ext.ded_sys_info_delivery = non_crit_ext.ded_sys_info_delivery.copy();
    }

    // other cfg
    if (non_crit_ext.other_cfg.has_value()) {
      asn1_reconfig_ies.non_crit_ext.other_cfg_present = true;
      if (non_crit_ext.other_cfg.value().delay_budget_report_cfg.has_value()) {
        asn1_reconfig_ies.non_crit_ext.other_cfg.delay_budget_report_cfg_present = true;
        const auto& delay_budget_report_cfg = non_crit_ext.other_cfg.value().delay_budget_report_cfg.value();

        if (delay_budget_report_cfg.type == "setup") {
          asn1_reconfig_ies.non_crit_ext.other_cfg.delay_budget_report_cfg.set_setup();
          asn1::string_to_enum(asn1_reconfig_ies.non_crit_ext.other_cfg.delay_budget_report_cfg.setup()
                                   .delay_budget_report_prohibit_timer,
                               delay_budget_report_cfg.delay_budget_report_prohibit_timer);
        } else if (delay_budget_report_cfg.type == "release") {
          asn1_reconfig_ies.non_crit_ext.other_cfg.delay_budget_report_cfg.set_release();
        } else {
          asn1_reconfig_ies.non_crit_ext.other_cfg.delay_budget_report_cfg.set(
              asn1::rrc_nr::other_cfg_s::delay_budget_report_cfg_c_::types_opts::nulltype);
        }
      }
    }

    // v1560 (MR-DC SCG / SRB3 / sk-Counter)
    if (non_crit_ext.v1560_ies.has_value()) {
      asn1_reconfig_ies.non_crit_ext.non_crit_ext_present              = true;
      asn1_reconfig_ies.non_crit_ext.non_crit_ext.non_crit_ext_present = true;
      auto& v1560 = asn1_reconfig_ies.non_crit_ext.non_crit_ext.non_crit_ext;
      const auto& in_v1560 = *non_crit_ext.v1560_ies;

      if (in_v1560.mrdc_secondary_cell_group_cfg.has_value()) {
        v1560.mrdc_secondary_cell_group_cfg_present = true;
        const auto& mrdc_in                         = *in_v1560.mrdc_secondary_cell_group_cfg;
        if (mrdc_in.action == rrc_mrdc_secondary_cell_group_cfg::action_t::release) {
          v1560.mrdc_secondary_cell_group_cfg.set_release();
        } else {
          auto& setup = v1560.mrdc_secondary_cell_group_cfg.set_setup();
          setup.mrdc_release_and_add_present = mrdc_in.release_and_add;
          setup.mrdc_secondary_cell_group.set_nr_scg() = mrdc_in.nr_scg.copy();
        }
      }

      if (!in_v1560.radio_bearer_cfg2.empty()) {
        v1560.radio_bearer_cfg2 = in_v1560.radio_bearer_cfg2.copy();
      }

      if (in_v1560.sk_counter.has_value()) {
        v1560.sk_counter_present = true;
        v1560.sk_counter         = *in_v1560.sk_counter;
      }
    }
  }

  // CHO cancellation: condRecfgToRemList-r16.
  if (rrc_reconf.cho_cancellation_ids.has_value() && !rrc_reconf.cho_cancellation_ids->empty()) {
    asn1_reconfig_ies.non_crit_ext_present                                        = true;
    asn1_reconfig_ies.non_crit_ext.non_crit_ext_present                           = true;
    asn1_reconfig_ies.non_crit_ext.non_crit_ext.non_crit_ext_present              = true;
    asn1_reconfig_ies.non_crit_ext.non_crit_ext.non_crit_ext.non_crit_ext_present = true;
    auto& v1610                         = asn1_reconfig_ies.non_crit_ext.non_crit_ext.non_crit_ext.non_crit_ext;
    v1610.conditional_recfg_r16_present = true;
    auto& cond_recfg                    = v1610.conditional_recfg_r16;
    for (cond_recfg_id_t id : *rrc_reconf.cho_cancellation_ids) {
      cond_recfg.cond_recfg_to_rem_list_r16.push_back(id.value());
    }
  }

  // IAB Rel-16 BAP-Config-r16 and IAB-IP-AddressConfigurationList-r16 in RRCReconfiguration-v1610-IEs.
  if (rrc_reconf.bap_cfg_r16.has_value() || rrc_reconf.iab_ip_addr_cfg_list_r16.has_value()) {
    asn1_reconfig_ies.non_crit_ext_present                                        = true;
    asn1_reconfig_ies.non_crit_ext.non_crit_ext_present                           = true;
    asn1_reconfig_ies.non_crit_ext.non_crit_ext.non_crit_ext_present              = true;
    asn1_reconfig_ies.non_crit_ext.non_crit_ext.non_crit_ext.non_crit_ext_present = true;
    auto& v1610 = asn1_reconfig_ies.non_crit_ext.non_crit_ext.non_crit_ext.non_crit_ext;

    if (rrc_reconf.bap_cfg_r16.has_value()) {
      const auto& bap           = *rrc_reconf.bap_cfg_r16;
      v1610.bap_cfg_r16_present = true;
      auto& asn1_bap            = v1610.bap_cfg_r16.set_setup();
      if (bap.bap_address.has_value()) {
        asn1_bap.bap_address_r16_present = true;
        asn1_bap.bap_address_r16.from_number(*bap.bap_address & 0x3ffU);
      }
      if (bap.default_ul_bap_routing_id.has_value()) {
        asn1_bap.default_ul_bap_routing_id_r16_present = true;
        asn1_bap.default_ul_bap_routing_id_r16.bap_address_r16.from_number(
            bap.default_ul_bap_routing_id->bap_address & 0x3ffU);
        asn1_bap.default_ul_bap_routing_id_r16.bap_path_id_r16.from_number(
            bap.default_ul_bap_routing_id->bap_path_id & 0x3ffU);
      }
      if (bap.default_ul_bh_rlc_channel.has_value()) {
        asn1_bap.default_ul_bh_rlc_ch_r16_present = true;
        asn1_bap.default_ul_bh_rlc_ch_r16.from_number(*bap.default_ul_bh_rlc_channel);
      }
      if (bap.flow_ctrl_feedback_type.has_value()) {
        asn1_bap.flow_ctrl_feedback_type_r16_present = true;
        using feedback_opts = asn1::rrc_nr::bap_cfg_r16_s::flow_ctrl_feedback_type_r16_opts;
        switch (*bap.flow_ctrl_feedback_type) {
          case rrc_bap_config::flow_ctrl_feedback_type_t::per_bh_rlc_ch:
            asn1_bap.flow_ctrl_feedback_type_r16 = feedback_opts::per_bh_rlc_ch;
            break;
          case rrc_bap_config::flow_ctrl_feedback_type_t::per_routing_id:
            asn1_bap.flow_ctrl_feedback_type_r16 = feedback_opts::per_routing_id;
            break;
          case rrc_bap_config::flow_ctrl_feedback_type_t::both:
            asn1_bap.flow_ctrl_feedback_type_r16 = feedback_opts::both;
            break;
        }
      }
    }

    if (rrc_reconf.iab_ip_addr_cfg_list_r16.has_value()) {
      const auto& ip_list                     = *rrc_reconf.iab_ip_addr_cfg_list_r16;
      v1610.iab_ip_address_cfg_list_r16_present = true;
      auto& asn1_list                           = v1610.iab_ip_address_cfg_list_r16;
      for (const auto& entry : ip_list.to_add_mod_list) {
        asn1::rrc_nr::iab_ip_address_cfg_r16_s asn1_entry;
        asn1_entry.iab_ip_address_idx_r16 = entry.ip_address_idx;
        if (entry.ipv4_address.has_value()) {
          asn1_entry.iab_ip_address_r16_present = true;
          const auto& a                         = *entry.ipv4_address;
          const uint32_t v = (static_cast<uint32_t>(a[0]) << 24) | (static_cast<uint32_t>(a[1]) << 16) |
                             (static_cast<uint32_t>(a[2]) << 8) | static_cast<uint32_t>(a[3]);
          asn1_entry.iab_ip_address_r16.set_ip_v4_address_r16().from_number(v);
        } else if (entry.ipv6_address.has_value()) {
          asn1_entry.iab_ip_address_r16_present = true;
          auto& bs                              = asn1_entry.iab_ip_address_r16.set_ip_v6_address_r16();
          bs.resize(128);
          for (size_t byte_i = 0; byte_i < 16; ++byte_i) {
            for (size_t bit_i = 0; bit_i < 8; ++bit_i) {
              const bool bit = ((*entry.ipv6_address)[byte_i] >> (7 - bit_i)) & 0x1U;
              bs.set(127U - static_cast<uint32_t>(byte_i * 8 + bit_i), bit);
            }
          }
        } else if (entry.ipv6_prefix.has_value()) {
          asn1_entry.iab_ip_address_r16_present = true;
          uint64_t       v                      = 0;
          for (uint8_t b : *entry.ipv6_prefix) {
            v = (v << 8) | b;
          }
          asn1_entry.iab_ip_address_r16.set_ip_v6_prefix_r16().from_number(v);
        }
        if (entry.usage.has_value()) {
          asn1_entry.iab_ip_usage_r16_present = true;
          using usage_opts                    = asn1::rrc_nr::iab_ip_usage_r16_opts;
          switch (*entry.usage) {
            case rrc_iab_ip_addr_cfg::ip_usage_t::f1_c:
              asn1_entry.iab_ip_usage_r16 = usage_opts::f1_c;
              break;
            case rrc_iab_ip_addr_cfg::ip_usage_t::f1_u:
              asn1_entry.iab_ip_usage_r16 = usage_opts::f1_u;
              break;
            case rrc_iab_ip_addr_cfg::ip_usage_t::non_f1:
              asn1_entry.iab_ip_usage_r16 = usage_opts::non_f1;
              break;
            case rrc_iab_ip_addr_cfg::ip_usage_t::spare:
              asn1_entry.iab_ip_usage_r16 = usage_opts::spare;
              break;
          }
        }
        if (entry.donor_du_bap_address.has_value()) {
          asn1_entry.iab_donor_du_bap_address_r16_present = true;
          asn1_entry.iab_donor_du_bap_address_r16.from_number(*entry.donor_du_bap_address & 0x3ffU);
        }
        asn1_list.iab_ip_address_to_add_mod_list_r16.push_back(asn1_entry);
      }
      for (uint8_t rel_idx : ip_list.to_release_list) {
        asn1_list.iab_ip_address_to_release_list_r16.push_back(rel_idx);
      }
    }
  }
}

void ocudu::ocucp::fill_asn1_rrc_resume_msg(asn1::rrc_nr::rrc_resume_s&        asn1_rrc_resume,
                                            uint8_t                            rrc_transaction_id,
                                            const rrc_resume_request_response& rrc_resume)
{
  using namespace asn1::rrc_nr;

  asn1_rrc_resume.rrc_transaction_id = rrc_transaction_id;

  rrc_resume_ies_s& asn1_resume_ies = asn1_rrc_resume.crit_exts.set_rrc_resume();

  // Fill full configuration.
  asn1_resume_ies.full_cfg_present = rrc_resume.full_cfg;

  // Fill radio bearer config.
  if (rrc_resume.radio_bearer_cfg.has_value()) {
    asn1_resume_ies.radio_bearer_cfg_present = true;
    radio_bearer_config_to_asn1(rrc_resume.radio_bearer_cfg.value(), asn1_resume_ies.radio_bearer_cfg);
  }

  // Fill measurement config.
  if (rrc_resume.meas_cfg.has_value()) {
    asn1_resume_ies.meas_cfg_present = true;
    asn1_resume_ies.meas_cfg         = meas_config_to_rrc_asn1(rrc_resume.meas_cfg.value());

    // Fill measurement gap config.
    if (!rrc_resume.meas_gap_cfg.empty()) {
      asn1_resume_ies.meas_cfg.meas_gap_cfg_present = true;

      // Unpack measurement gap config PDU.
      asn1::rrc_nr::meas_gap_cfg_s asn1_meas_gap_cfg;
      asn1::cbit_ref               bref(rrc_resume.meas_gap_cfg);

      if (asn1::unpack(asn1_resume_ies.meas_cfg.meas_gap_cfg, bref) != asn1::OCUDUASN_SUCCESS) {
        report_fatal_error("Couldn't unpack MeasGapConfig RRC container");
      }
    }
  }

  // Fill master cell group config.
  if (!rrc_resume.master_cell_group.empty()) {
    asn1_resume_ies.master_cell_group = rrc_resume.master_cell_group.copy();
  }
}

void ocudu::ocucp::fill_asn1_cell_group_cfg_iab(asn1::rrc_nr::cell_group_cfg_s&      cell_group_cfg,
                                                std::optional<uint16_t>              bap_address,
                                                span<const rrc_bh_rlc_channel_cfg>   bh_rlc_channels_to_add_mod,
                                                span<const uint16_t>                 bh_rlc_channels_to_release,
                                                span<const rrc_iab_resource_cfg_r17> iab_res_to_add_mod,
                                                span<const uint32_t>                 iab_res_to_release)
{
  using namespace asn1::rrc_nr;

  if (bap_address.has_value()) {
    cell_group_cfg.bap_address_r16_present = true;
    cell_group_cfg.bap_address_r16.from_number(*bap_address & 0x3ffU);
  }

  if (!bh_rlc_channels_to_add_mod.empty()) {
    cell_group_cfg.bh_rlc_ch_to_add_mod_list_r16.set_present();
    for (const auto& ch : bh_rlc_channels_to_add_mod) {
      bh_rlc_ch_cfg_r16_s asn1_ch;
      asn1_ch.bh_rlc_ch_id_r16.from_number(ch.bh_rlc_channel_id);
      if (ch.bh_logical_channel_id.has_value()) {
        asn1_ch.bh_lc_ch_id_r16_present = true;
        if (*ch.bh_logical_channel_id >= 320U) {
          asn1_ch.bh_lc_ch_id_r16.set_bh_lc_ch_id_ext_r16() = *ch.bh_logical_channel_id;
        } else {
          asn1_ch.bh_lc_ch_id_r16.set_bh_lc_ch_id_r16() = static_cast<uint8_t>(*ch.bh_logical_channel_id);
        }
      }
      asn1_ch.reestablish_rlc_r16_present = ch.reestablish_rlc;
      if (ch.priority.has_value() || ch.logical_ch_group.has_value()) {
        asn1_ch.mac_lc_ch_cfg_r16_present                      = true;
        asn1_ch.mac_lc_ch_cfg_r16.ul_specific_params_present   = true;
        auto& ul_params                                        = asn1_ch.mac_lc_ch_cfg_r16.ul_specific_params;
        ul_params.prio                                         = ch.priority.value_or(1);
        ul_params.prioritised_bit_rate =
            lc_ch_cfg_s::ul_specific_params_s_::prioritised_bit_rate_opts::infinity;
        ul_params.bucket_size_dur = lc_ch_cfg_s::ul_specific_params_s_::bucket_size_dur_opts::ms50;
        if (ch.logical_ch_group.has_value()) {
          ul_params.lc_ch_group_present = true;
          ul_params.lc_ch_group         = *ch.logical_ch_group;
        }
      }
      cell_group_cfg.bh_rlc_ch_to_add_mod_list_r16->push_back(asn1_ch);
    }
  }

  if (!bh_rlc_channels_to_release.empty()) {
    cell_group_cfg.bh_rlc_ch_to_release_list_r16.set_present();
    for (uint16_t rel_id : bh_rlc_channels_to_release) {
      asn1::fixed_bitstring<16> bs;
      bs.from_number(rel_id);
      cell_group_cfg.bh_rlc_ch_to_release_list_r16->push_back(bs);
    }
  }

  if (!iab_res_to_add_mod.empty()) {
    cell_group_cfg.iab_res_cfg_to_add_mod_list_r17.set_present();
    for (const auto& res : iab_res_to_add_mod) {
      iab_res_cfg_r17_s asn1_res;
      asn1_res.iab_res_cfg_id_r17 = res.iab_resource_cfg_id;
      for (uint16_t slot : res.slot_list) {
        asn1_res.slot_list_r17.push_back(slot);
      }
      if (res.periodicity_slot_list.has_value()) {
        asn1_res.periodicity_slot_list_r17_present = true;
        asn1_res.periodicity_slot_list_r17         = static_cast<iab_res_cfg_r17_s::periodicity_slot_list_r17_opts::options>(
            static_cast<uint8_t>(*res.periodicity_slot_list));
      }
      if (res.slot_list_subcarrier_spacing_idx.has_value()) {
        asn1_res.slot_list_subcarrier_spacing_r17_present = true;
        asn1_res.slot_list_subcarrier_spacing_r17 =
            static_cast<subcarrier_spacing_opts::options>(*res.slot_list_subcarrier_spacing_idx);
      }
      cell_group_cfg.iab_res_cfg_to_add_mod_list_r17->push_back(asn1_res);
    }
  }

  if (!iab_res_to_release.empty()) {
    cell_group_cfg.iab_res_cfg_to_release_list_r17.set_present();
    for (uint32_t rel_id : iab_res_to_release) {
      cell_group_cfg.iab_res_cfg_to_release_list_r17->push_back(rel_id);
    }
  }
}

void ocudu::ocucp::fill_asn1_serving_cell_iab_tdd(
    asn1::rrc_nr::serving_cell_cfg_s&                      serving_cell_cfg,
    const std::optional<rrc_tdd_ul_dl_cfg_ded_iab_mt_r16>& tdd_ded_iab_mt,
    const std::optional<rrc_availability_ind_r16>&         availability_ind,
    const std::optional<rrc_slot_format_indicator>&        sfi,
    span<const rrc_search_space_ext_r16_dci_2_5>           css_dci_2_5_list)
{
  using namespace asn1::rrc_nr;

  if (tdd_ded_iab_mt.has_value()) {
    serving_cell_cfg.tdd_ul_dl_cfg_ded_iab_mt_r16.set_present();
    auto& asn1_tdd = *serving_cell_cfg.tdd_ul_dl_cfg_ded_iab_mt_r16;
    for (const auto& slot : tdd_ded_iab_mt->slot_specific_cfgs_to_add_mod) {
      tdd_ul_dl_slot_cfg_iab_mt_r16_s asn1_slot;
      asn1_slot.slot_idx_r16 = slot.slot_index_r16;
      switch (slot.kind) {
        case rrc_tdd_ul_dl_slot_cfg_iab_mt_r16::symbols_kind::all_dl:
          asn1_slot.symbols_iab_mt_r16.set_all_dl_r16();
          break;
        case rrc_tdd_ul_dl_slot_cfg_iab_mt_r16::symbols_kind::all_ul:
          asn1_slot.symbols_iab_mt_r16.set_all_ul_r16();
          break;
        case rrc_tdd_ul_dl_slot_cfg_iab_mt_r16::symbols_kind::explicit_r16: {
          auto& ex = asn1_slot.symbols_iab_mt_r16.set_explicit_r16();
          if (slot.nrof_dl_symbols_r16.has_value()) {
            ex.nrof_dl_symbols_r16_present = true;
            ex.nrof_dl_symbols_r16         = *slot.nrof_dl_symbols_r16;
          }
          if (slot.nrof_ul_symbols_r16.has_value()) {
            ex.nrof_ul_symbols_r16_present = true;
            ex.nrof_ul_symbols_r16         = *slot.nrof_ul_symbols_r16;
          }
        } break;
        case rrc_tdd_ul_dl_slot_cfg_iab_mt_r16::symbols_kind::explicit_iab_mt_r16: {
          auto& ex = asn1_slot.symbols_iab_mt_r16.set_explicit_iab_mt_r16();
          if (slot.nrof_dl_symbols_r16.has_value()) {
            ex.nrof_dl_symbols_r16_present = true;
            ex.nrof_dl_symbols_r16         = *slot.nrof_dl_symbols_r16;
          }
          if (slot.nrof_ul_symbols_r16.has_value()) {
            ex.nrof_ul_symbols_r16_present = true;
            ex.nrof_ul_symbols_r16         = *slot.nrof_ul_symbols_r16;
          }
        } break;
      }
      asn1_tdd.slot_specific_cfgs_to_add_mod_list_iab_mt_r16.push_back(asn1_slot);
    }
    for (uint16_t rel_slot : tdd_ded_iab_mt->slot_specific_cfgs_to_release) {
      asn1_tdd.slot_specific_cfgs_to_release_list_iab_mt_r16.push_back(rel_slot);
    }
  }

  if (availability_ind.has_value() or sfi.has_value()) {
    serving_cell_cfg.pdcch_serving_cell_cfg_present = true;
    auto& pdcch_sc =
        serving_cell_cfg.pdcch_serving_cell_cfg.type() == asn1::setup_release_c<pdcch_serving_cell_cfg_s>::types_opts::setup
            ? serving_cell_cfg.pdcch_serving_cell_cfg.setup()
            : serving_cell_cfg.pdcch_serving_cell_cfg.set_setup();
    if (sfi.has_value()) {
      pdcch_sc.slot_format_ind_present = true;
      auto& asn1_sfi                   = pdcch_sc.slot_format_ind.set_setup();
      asn1_sfi.sfi_rnti                = sfi->sfi_rnti;
      asn1_sfi.dci_payload_size        = sfi->dci_payload_size;
    }
    if (availability_ind.has_value()) {
      pdcch_sc.availability_ind_r16.set_present();
      auto& asn1_ai                   = pdcch_sc.availability_ind_r16->set_setup();
      asn1_ai.ai_rnti_r16             = availability_ind->ai_rnti_r16;
      asn1_ai.dci_payload_size_ai_r16 = availability_ind->dci_payload_size_ai_r16;
      for (const auto& per_cell : availability_ind->to_add_mod_list) {
        availability_combinations_per_cell_r16_s asn1_pc;
        asn1_pc.availability_combinations_per_cell_idx_r16 = per_cell.per_cell_idx;
        asn1_pc.iab_du_cell_id_r16.from_number(per_cell.iab_du_cell_id);
        if (per_cell.position_in_dci_ai_r16.has_value()) {
          asn1_pc.position_in_dci_ai_r16_present = true;
          asn1_pc.position_in_dci_ai_r16         = *per_cell.position_in_dci_ai_r16;
        }
        for (const auto& comb : per_cell.combinations) {
          availability_combination_r16_s asn1_c;
          asn1_c.availability_combination_id_r16 = comb.combination_id;
          for (uint8_t r : comb.resource_availability) {
            asn1_c.res_availability_r16.push_back(r);
          }
          asn1_pc.availability_combinations_r16.push_back(std::move(asn1_c));
        }
        asn1_ai.available_comb_to_add_mod_list_r16.push_back(std::move(asn1_pc));
      }
      for (uint16_t rel_id : availability_ind->to_release_list) {
        asn1_ai.available_comb_to_release_list_r16.push_back(rel_id);
      }
    }
  }

  if (not css_dci_2_5_list.empty()) {
    serving_cell_cfg.init_dl_bwp_present          = true;
    serving_cell_cfg.init_dl_bwp.pdcch_cfg_present = true;
    auto& pdcch_cfg =
        serving_cell_cfg.init_dl_bwp.pdcch_cfg.type() == asn1::setup_release_c<pdcch_cfg_s>::types_opts::setup
            ? serving_cell_cfg.init_dl_bwp.pdcch_cfg.setup()
            : serving_cell_cfg.init_dl_bwp.pdcch_cfg.set_setup();
    pdcch_cfg.search_spaces_to_add_mod_list_ext_r16.set_present();
    for (const auto& ss : css_dci_2_5_list) {
      std::optional<size_t> ss_idx;
      for (size_t i = 0; i < pdcch_cfg.search_spaces_to_add_mod_list.size(); ++i) {
        if (pdcch_cfg.search_spaces_to_add_mod_list[i].search_space_id == ss.search_space_id) {
          ss_idx = i;
          break;
        }
      }
      if (not ss_idx.has_value()) {
        search_space_s base_ss;
        base_ss.search_space_id    = ss.search_space_id;
        base_ss.coreset_id_present = true;
        base_ss.coreset_id         = ss.coreset_id_r16.value_or(0U);
        base_ss.monitoring_slot_periodicity_and_offset_present = true;
        const uint16_t mon_offset =
            ss.monitoring_period_slots > 0U ? static_cast<uint16_t>(ss.monitoring_slot_offset % ss.monitoring_period_slots) : 0U;
        switch (ss.monitoring_period_slots) {
          case 2U:
            base_ss.monitoring_slot_periodicity_and_offset.set_sl2() = mon_offset;
            break;
          case 4U:
            base_ss.monitoring_slot_periodicity_and_offset.set_sl4() = mon_offset;
            break;
          case 5U:
            base_ss.monitoring_slot_periodicity_and_offset.set_sl5() = mon_offset;
            break;
          case 8U:
            base_ss.monitoring_slot_periodicity_and_offset.set_sl8() = mon_offset;
            break;
          case 10U:
            base_ss.monitoring_slot_periodicity_and_offset.set_sl10() = mon_offset;
            break;
          case 16U:
            base_ss.monitoring_slot_periodicity_and_offset.set_sl16() = mon_offset;
            break;
          case 20U:
            base_ss.monitoring_slot_periodicity_and_offset.set_sl20() = mon_offset;
            break;
          case 40U:
            base_ss.monitoring_slot_periodicity_and_offset.set_sl40() = mon_offset;
            break;
          case 80U:
            base_ss.monitoring_slot_periodicity_and_offset.set_sl80() = mon_offset;
            break;
          case 160U:
            base_ss.monitoring_slot_periodicity_and_offset.set_sl160() = mon_offset;
            break;
          default:
            base_ss.monitoring_slot_periodicity_and_offset.set_sl1();
            break;
        }
        base_ss.monitoring_symbols_within_slot_present = true;
        // 14-bit fixed_bitstring is MSB-first: bit 13 (0x2000U) encodes symbol 0 ("8000" in hex/PER).
        base_ss.monitoring_symbols_within_slot.from_number(0x2000U);
        pdcch_cfg.search_spaces_to_add_mod_list.push_back(base_ss);
        ss_idx = pdcch_cfg.search_spaces_to_add_mod_list.size() - 1U;
      }

      search_space_ext_r16_s asn1_ss_ext;
      if (ss.coreset_id_r16.has_value()) {
        asn1_ss_ext.coreset_id_r16_present = true;
        asn1_ss_ext.coreset_id_r16         = *ss.coreset_id_r16;
      }
      asn1_ss_ext.search_space_type_r16_present                               = true;
      asn1_ss_ext.search_space_type_r16.common_r16.dci_format2_5_r16_present = true;
      auto& cand   = asn1_ss_ext.search_space_type_r16.common_r16.dci_format2_5_r16.nrof_candidates_iab_r16;
      auto  set_al = [](auto& field, bool& present, uint8_t n) {
        if (n == 0U) {
          return;
        }
        present      = true;
        using opts_t = typename std::decay_t<decltype(field)>::options;
        field.value  = (n >= 2U) ? opts_t::n2 : opts_t::n1;
      };
      set_al(cand.aggregation_level1_r16, cand.aggregation_level1_r16_present, ss.nrof_candidates_al1);
      set_al(cand.aggregation_level2_r16, cand.aggregation_level2_r16_present, ss.nrof_candidates_al2);
      set_al(cand.aggregation_level4_r16, cand.aggregation_level4_r16_present, ss.nrof_candidates_al4);
      set_al(cand.aggregation_level8_r16, cand.aggregation_level8_r16_present, ss.nrof_candidates_al8);
      set_al(cand.aggregation_level16_r16, cand.aggregation_level16_r16_present, ss.nrof_candidates_al16);
      // TS 38.331 PDCCH-Config: searchSpacesToAddModListExt-r16 entries map 1:1 by array index to searchSpacesToAddModList.
      if (pdcch_cfg.search_spaces_to_add_mod_list_ext_r16->size() < pdcch_cfg.search_spaces_to_add_mod_list.size()) {
        pdcch_cfg.search_spaces_to_add_mod_list_ext_r16->resize(pdcch_cfg.search_spaces_to_add_mod_list.size());
      }
      (*pdcch_cfg.search_spaces_to_add_mod_list_ext_r16)[*ss_idx] = std::move(asn1_ss_ext);
    }
  }
}
