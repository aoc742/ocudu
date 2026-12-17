// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/adt/byte_buffer.h"
#include "ocudu/pdcp/pdcp_config.h"
#include "ocudu/ran/cu_types.h"
#include "ocudu/ran/meas_types.h"
#include "ocudu/ran/ranac.h"
#include "ocudu/ran/rb_id.h"
#include "ocudu/ran/tac.h"
#include "ocudu/security/security.h"
#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace ocudu::ocucp {

/// Arguments for the RRC Reconfiguration procedure.

struct rrc_srb_to_add_mod {
  bool                       reestablish_pdcp_present = false;
  bool                       discard_on_pdcp_present  = false;
  srb_id_t                   srb_id                   = srb_id_t::nulltype;
  std::optional<pdcp_config> pdcp_cfg;
};

struct rrc_cn_assoc {
  std::optional<uint8_t>       eps_bearer_id;
  std::optional<sdap_config_t> sdap_cfg;
};

struct rrc_drb_to_add_mod {
  bool                        reestablish_pdcp_present = false;
  bool                        recover_pdcp_present     = false;
  std::optional<rrc_cn_assoc> cn_assoc;
  drb_id_t                    drb_id = drb_id_t::invalid;
  std::optional<pdcp_config>  pdcp_cfg;
};

struct rrc_security_algorithm_config {
  security::ciphering_algorithm                ciphering_algorithm;
  std::optional<security::integrity_algorithm> integrity_prot_algorithm;
};

struct rrc_security_config {
  std::optional<rrc_security_algorithm_config> security_algorithm_cfg;
  std::optional<std::string>                   key_to_use;
};

struct rrc_radio_bearer_config {
  /// \brief Returns true if at least one of the optional vectors/fields contains an element.
  bool contains_values() const
  {
    return (srb_to_add_mod_list.empty() || drb_to_add_mod_list.empty() || drb_to_release_list.empty() ||
            !security_cfg.has_value());
  }
  slotted_id_vector<srb_id_t, rrc_srb_to_add_mod> srb_to_add_mod_list;
  slotted_id_vector<drb_id_t, rrc_drb_to_add_mod> drb_to_add_mod_list;
  std::vector<drb_id_t>                           drb_to_release_list;
  std::optional<rrc_security_config>              security_cfg;
  bool                                            srb3_to_release_present = false;
};

struct rrc_master_key_upd {
  bool        key_set_change_ind = false;
  uint8_t     next_hop_chaining_count;
  byte_buffer nas_container;
};

struct rrc_delay_budget_report_cfg {
  std::string type;
  std::string delay_budget_report_prohibit_timer;
};

struct rrc_other_cfg {
  std::optional<rrc_delay_budget_report_cfg> delay_budget_report_cfg;
};

/// 3GPP TS 38.331 section 6.3.2: BAP-RoutingID-r16.
struct rrc_bap_routing_id {
  uint16_t bap_address = 0; // 10-bit
  uint16_t bap_path_id = 0; // 10-bit
};

/// 3GPP TS 38.331 section 6.3.2: BAP-Config-r16.
struct rrc_bap_config {
  enum class flow_ctrl_feedback_type_t { per_bh_rlc_ch, per_routing_id, both };

  std::optional<uint16_t>                  bap_address; // 10-bit
  std::optional<rrc_bap_routing_id>        default_ul_bap_routing_id;
  std::optional<uint16_t>                  default_ul_bh_rlc_channel; // 16-bit
  std::optional<flow_ctrl_feedback_type_t> flow_ctrl_feedback_type;
};

/// 3GPP TS 38.331 section 6.3.2: IAB-IP-AddressConfiguration-r16.
struct rrc_iab_ip_addr_cfg {
  enum class ip_usage_t { f1_c, f1_u, non_f1, spare };

  uint8_t                               ip_address_idx = 1; // 1..32
  std::optional<std::array<uint8_t, 4>>  ipv4_address;
  std::optional<std::array<uint8_t, 16>> ipv6_address;
  std::optional<std::array<uint8_t, 8>>  ipv6_prefix;
  std::optional<ip_usage_t>              usage;
  std::optional<uint16_t>                donor_du_bap_address; // 10-bit
};

/// 3GPP TS 38.331 section 6.3.2: IAB-IP-AddressConfigurationList-r16.
struct rrc_iab_ip_addr_cfg_list {
  std::vector<rrc_iab_ip_addr_cfg> to_add_mod_list;
  std::vector<uint8_t>             to_release_list;
};

/// 3GPP TS 38.331 section 6.3.2: BH-RLC-ChannelConfig-r16 (for CellGroupConfig IAB helper).
struct rrc_bh_rlc_channel_cfg {
  uint16_t                bh_rlc_channel_id = 0; // 16-bit
  std::optional<uint32_t> bh_logical_channel_id; // <= 32 standard or >= 320 extended LCID
  bool                    reestablish_rlc = false;
  std::optional<uint8_t>  priority;         // Optional MAC logicalChannelConfig priority (1..16)
  std::optional<uint8_t>  logical_ch_group; // Optional MAC logicalChannelGroup (0..7)
};

/// 3GPP TS 38.331 section 6.3.2: IAB-ResourceConfig-r17 (for CellGroupConfig IAB helper).
struct rrc_iab_resource_cfg_r17 {
  enum class periodicity_t { ms0p5, ms0p625, ms1, ms1p25, ms2, ms2p5, ms5, ms10, ms20, ms40, ms80, ms160 };

  uint32_t                      iab_resource_cfg_id = 0; // 0..65535
  std::vector<uint16_t>         slot_list;               // 0..5119
  std::optional<periodicity_t>  periodicity_slot_list;
  std::optional<uint8_t>        slot_list_subcarrier_spacing_idx; // 0..3 matching ASN.1 subcarrier_spacing_opts
};

/// 3GPP TS 38.331 section 6.3.2: TDD-UL-DL-SlotConfig-IAB-MT-r16.
struct rrc_tdd_ul_dl_slot_cfg_iab_mt_r16 {
  enum class symbols_kind { all_dl, all_ul, explicit_r16, explicit_iab_mt_r16 };

  uint16_t               slot_index_r16 = 0;
  symbols_kind           kind           = symbols_kind::all_dl;
  std::optional<uint8_t> nrof_dl_symbols_r16;
  std::optional<uint8_t> nrof_ul_symbols_r16;
};

/// 3GPP TS 38.331 section 6.3.2: TDD-UL-DL-ConfigDedicated-IAB-MT-r16.
struct rrc_tdd_ul_dl_cfg_ded_iab_mt_r16 {
  std::vector<rrc_tdd_ul_dl_slot_cfg_iab_mt_r16> slot_specific_cfgs_to_add_mod;
  std::vector<uint16_t>                          slot_specific_cfgs_to_release;
};

/// 3GPP TS 38.331 section 6.3.2: AvailabilityCombination-r16.
struct rrc_availability_combination_r16 {
  uint16_t             combination_id = 0;
  std::vector<uint8_t> resource_availability;
};

/// 3GPP TS 38.331 section 6.3.2: AvailabilityCombinationsPerCell-r16.
struct rrc_availability_combinations_per_cell_r16 {
  uint16_t                                     per_cell_idx   = 0;
  uint64_t                                     iab_du_cell_id = 0; // 36-bit
  std::optional<uint8_t>                       position_in_dci_ai_r16;
  std::vector<rrc_availability_combination_r16> combinations;
};

/// 3GPP TS 38.331 section 6.3.2: AvailabilityIndicator-r16.
struct rrc_availability_ind_r16 {
  uint32_t                                          ai_rnti_r16             = 0xfff0;
  uint8_t                                           dci_payload_size_ai_r16 = 16;
  std::vector<rrc_availability_combinations_per_cell_r16> to_add_mod_list;
  std::vector<uint16_t>                             to_release_list;
};

/// 3GPP TS 38.331 section 6.3.2: SlotFormatIndicator.
struct rrc_slot_format_indicator {
  uint32_t sfi_rnti         = 0;
  uint8_t  dci_payload_size = 1;
};

/// 3GPP TS 38.331 section 6.3.2: SearchSpaceExt-r16 DCI Format 2_5 common search space.
struct rrc_search_space_ext_r16_dci_2_5 {
  uint8_t                search_space_id     = 0;
  std::optional<uint8_t> coreset_id_r16;
  uint8_t                nrof_candidates_al1 = 0; // 0=omit, 1=n1, 2=n2
  uint8_t                nrof_candidates_al2 = 0;
  uint8_t                nrof_candidates_al4 = 1;
  uint8_t                nrof_candidates_al8 = 0;
  uint8_t                nrof_candidates_al16 = 0;
  uint16_t               monitoring_period_slots = 1;
  uint16_t               monitoring_slot_offset  = 0;
};

/// 3GPP TS 38.331 section 6.2.2: IABOtherInformation-r16 decoded payload.
struct rrc_iab_other_info {
  bool is_ip_request = false;

  // Request fields
  std::optional<uint8_t> ipv4_num_req_all_traffic;
  std::optional<uint8_t> ipv4_num_req_f1_c;
  std::optional<uint8_t> ipv4_num_req_f1_u;
  std::optional<uint8_t> ipv4_num_req_non_f1;

  std::optional<uint8_t> ipv6_num_req_all_traffic;
  std::optional<uint8_t> ipv6_num_req_f1_c;
  std::optional<uint8_t> ipv6_num_req_f1_u;
  std::optional<uint8_t> ipv6_num_req_non_f1;

  std::optional<bool> ipv6_prefix_req_all_traffic;
  std::optional<bool> ipv6_prefix_req_f1_c;
  std::optional<bool> ipv6_prefix_req_f1_u;
  std::optional<bool> ipv6_prefix_req_non_f1;

  // Report fields
  std::optional<std::array<uint8_t, 4>>  reported_ipv4_address;
  std::optional<std::array<uint8_t, 16>> reported_ipv6_address;
  std::optional<std::array<uint8_t, 8>>  reported_ipv6_prefix;
};

struct rrc_mrdc_secondary_cell_group_cfg {
  enum class action_t { setup, release };
  action_t    action          = action_t::setup;
  bool        release_and_add = false;
  byte_buffer nr_scg; // Packed NR RRCReconfiguration for SCG
};

struct rrc_recfg_v1560_ies {
  std::optional<rrc_mrdc_secondary_cell_group_cfg> mrdc_secondary_cell_group_cfg;
  byte_buffer                                      radio_bearer_cfg2;
  std::optional<uint32_t>                          sk_counter;
};

struct rrc_scg_failure_info {
  std::string fail_type;
  byte_buffer meas_result_scg;
  byte_buffer raw_failure_report;
};

struct rrc_mcg_failure_info {
  std::string fail_type;
  byte_buffer meas_result_freq_list_mcg;
  byte_buffer raw_failure_report;
};

struct rrc_recfg_v1530_ies {
  bool                              full_cfg_present = false;
  byte_buffer                       master_cell_group;
  std::vector<byte_buffer>          ded_nas_msg_list;
  std::optional<rrc_master_key_upd> master_key_upd;
  byte_buffer                       ded_sib1_delivery;
  byte_buffer                       ded_sys_info_delivery;
  std::optional<rrc_other_cfg>      other_cfg;
  std::optional<rrc_recfg_v1560_ies> v1560_ies;
};

using cond_recfg_id_t = ocudu::bounded_integer<uint8_t, 1, 8>;

struct cu_cp_ue_cho_candidate {
  cond_recfg_id_t     cond_recfg_id;
  pci_t               target_pci;
  nr_cell_global_id_t target_cgi;         // Target cell CGI (includes NCI) for measId lookup
  byte_buffer         prepared_rrc_recfg; // Plain ASN.1-encoded RRC Reconfiguration for target cell
};

struct rrc_reconfiguration_procedure_request {
  std::optional<rrc_radio_bearer_config> radio_bearer_cfg;
  byte_buffer                            secondary_cell_group;
  std::optional<rrc_meas_cfg>            meas_cfg;
  // Optional measurement gap config to include in Reconfiguration.
  byte_buffer                        meas_gap_cfg;
  std::optional<rrc_recfg_v1530_ies> non_crit_ext;

  /// When true the message is packed as plain ASN.1 (no DL-DCCH wrapper, no PDCP protection)
  /// for embedding in condRRCReconfiguration-r16. Default false (regular handover path).
  bool is_cho_preparation = false;
  /// CHO-execution fields.
  std::optional<std::vector<cu_cp_ue_cho_candidate>> cho_candidates;
  std::optional<cho_meas_id_map_t>                   cho_nci_to_meas_ids; // Maps NCI to measIds for CHO candidates
  /// Conditional reconfig IDs to remove (CHO cancellation). Adds condRecfgToRemList-r16 when set.
  std::optional<std::vector<cond_recfg_id_t>> cho_cancellation_ids;
  /// IAB BAP-Config-r16 (TS 38.331 section 6.3.2) for RRCReconfiguration v1610.
  std::optional<rrc_bap_config> bap_cfg_r16;
  /// IAB-IP-AddressConfigurationList-r16 (TS 38.331 section 6.3.2) for RRCReconfiguration v1610.
  std::optional<rrc_iab_ip_addr_cfg_list> iab_ip_addr_cfg_list_r16;
};

struct rrc_ue_capability_transfer_request {
  // Empty for now but should include ratType and capabilityRequestFilter, etc.
};

struct rrc_ran_area_cfg_t {
  tac_t                tac;
  std::vector<ranac_t> ran_area_code_list;
};

struct rrc_plmn_ran_area_cfg_t {
  std::optional<plmn_identity>    plmn_id;
  std::vector<rrc_ran_area_cfg_t> ran_area;
};

struct rrc_plmn_ran_area_cell_t {
  std::optional<plmn_identity>  plmn_id;
  std::vector<nr_cell_identity> ran_area_cells;
};

using rrc_ran_notification_area_info_t =
    std::variant<std::vector<rrc_plmn_ran_area_cell_t>, std::vector<rrc_plmn_ran_area_cfg_t>>;

} // namespace ocudu::ocucp
