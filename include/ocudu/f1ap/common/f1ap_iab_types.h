// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/ran/cause/f1ap_cause.h"
#include "ocudu/ran/gnb_id.h"
#include "ocudu/ran/nr_cgi.h"
#include "ocudu/ran/plmn_identity.h"
#include "ocudu/ran/qos/qos_parameters.h"
#include "ocudu/ran/rlc_mode.h"
#include "ocudu/ran/up_transport_layer_info.h"
#include "ocudu/support/io/transport_layer_address.h"
#include <array>
#include <cstdint>
#include <optional>
#include <variant>
#include <vector>

namespace ocudu {

/// Usage of an allocated IAB TNL address (TS 38.473 section 9.3.1.93).
enum class f1ap_iab_tnl_address_usage { f1_c, f1_u, non_f1 };

/// Allocated or removed IAB TNL address item (TS 38.473 section 9.3.1.92).
struct f1ap_iab_tnl_address {
  enum class addr_type { ipv4, ipv6, ipv6_prefix };

  addr_type                                 type = addr_type::ipv4;
  std::array<uint8_t, 4>                    ipv4_addr{};
  std::array<uint8_t, 16>                   ipv6_addr{};
  std::array<uint8_t, 8>                    ipv6_prefix{};
  std::optional<f1ap_iab_tnl_address_usage> usage;
};

/// Number of IAB TNL addresses requested per traffic type (TS 38.473 section 9.3.1.91).
struct f1ap_iab_tnl_addresses_requested {
  std::optional<uint16_t> all_traffic;
  std::optional<uint16_t> f1_c;
  std::optional<uint16_t> f1_u;
  std::optional<uint16_t> non_f1;
};

/// F1AP IAB TNL Address Request (proc 34, TS 38.473 section 9.2.10.1).
struct f1ap_iab_tnl_address_request {
  std::optional<f1ap_iab_tnl_addresses_requested> ipv4_addresses_requested;
  std::optional<f1ap_iab_tnl_addresses_requested> ipv6_addresses_requested;
  std::optional<f1ap_iab_tnl_addresses_requested> ipv6_prefixes_requested;
  std::vector<f1ap_iab_tnl_address>               tnl_addresses_to_remove;
  std::vector<f1ap_iab_tnl_address>               tnl_addresses_exception;
};

/// F1AP IAB TNL Address Response / Failure (proc 34, TS 38.473 section 9.2.10.2 / 9.2.10.3).
struct f1ap_iab_tnl_address_response {
  bool                              success = false;
  std::vector<f1ap_iab_tnl_address> allocated_tnl_addresses;
  std::optional<f1ap_cause_t>       cause;
};

/// 20-bit BAP Routing ID (10-bit BAP address + 10-bit BAP path ID, TS 38.473 section 9.3.1.96).
struct f1ap_bap_routing_id {
  uint16_t bap_address = 0;
  uint16_t bap_path_id = 0;
};

/// Egress BH RLC channel item inside BHInfo (TS 38.473 section 9.3.1.98).
struct f1ap_egress_bh_rlc_ch_item {
  uint16_t next_hop_bap_address = 0;
  uint16_t bh_rlc_ch_id         = 0;
};

/// BH Info (TS 38.473 section 9.3.1.97).
struct f1ap_bh_info {
  std::optional<f1ap_bap_routing_id>     bap_routing_id;
  std::vector<f1ap_egress_bh_rlc_ch_item> egress_bh_rlc_ch_list;
  bool                                   non_f1_terminating_topology_ind = false;
};

/// BH Routing Information Added List item (TS 38.473 section 9.2.11.1).
struct f1ap_bh_routing_info_added_item {
  f1ap_bap_routing_id routing_id;
  uint16_t            next_hop_bap_address            = 0;
  bool                non_f1_terminating_topology_ind = false;
};

/// BAP Layer BH RLC Channel Mapping Information item (TS 38.473 section 9.3.1.101).
struct f1ap_bap_layer_bh_rlc_ch_mapping_item {
  uint32_t                mapping_info_idx = 0;
  std::optional<uint16_t> prior_hop_bap_address;
  std::optional<uint16_t> ingress_bh_rlc_ch_id;
  std::optional<uint16_t> next_hop_bap_address;
  std::optional<uint16_t> egress_bh_rlc_ch_id;
};

/// IP-to-Layer-2 Traffic Mapping Information item (TS 38.473 section 9.3.1.100).
struct f1ap_ip_to_layer2_traffic_mapping_item {
  uint32_t              mapping_info_idx = 0;
  f1ap_iab_tnl_address  dest_iab_tnl_address;
  std::vector<uint8_t>  dscp_list;
  std::optional<uint32_t> ipv6_flow_label;
  f1ap_bh_info          bh_info;
};

/// Non-UP traffic type for UL-BH-Non-UP-Traffic-Mapping (TS 38.473 section 9.3.1.104).
enum class f1ap_non_up_traffic_type { ue_associated, non_ue_associated, non_f1, bap_ctrl_pdu };

/// UL BH Non-UP Traffic Mapping item (TS 38.473 section 9.3.1.103).
struct f1ap_ul_bh_non_up_traffic_map_item {
  f1ap_non_up_traffic_type non_up_traffic_type = f1ap_non_up_traffic_type::non_ue_associated;
  f1ap_bh_info             bh_info;
};

/// Transport-UP-Layer-Address-Info item (TS 38.473 section 9.3.1.106).
struct f1ap_transport_up_layer_address_info {
  transport_layer_address              ipsec_tnl_address;
  std::vector<transport_layer_address> gtp_tnl_addresses;
};

/// Rel-17 BAP-Header-Rewriting-Added-List item (TS 38.473 section 9.3.1.132).
struct f1ap_bap_hdr_rewriting_added_item {
  f1ap_bap_routing_id ingress_routing_id;
  f1ap_bap_routing_id egress_routing_id;
  bool                non_f1_terminating_topology_ind = false;
};

/// F1AP BAP Mapping Configuration Request (proc 32, TS 38.473 section 9.2.11.1).
struct f1ap_bap_mapping_configuration_request {
  std::vector<f1ap_bh_routing_info_added_item>           bh_routing_info_added_list;
  std::vector<f1ap_bap_routing_id>                       bh_routing_info_removed_list;
  std::vector<f1ap_ip_to_layer2_traffic_mapping_item>    ip_to_l2_traffic_map_to_add;
  std::vector<uint32_t>                                  ip_to_l2_traffic_map_to_rem;
  std::vector<f1ap_bap_layer_bh_rlc_ch_mapping_item>     bap_layer_bh_rlc_map_to_add;
  std::vector<uint32_t>                                  bap_layer_bh_rlc_map_to_rem;
  std::vector<f1ap_bap_hdr_rewriting_added_item>         bap_hdr_rewriting_added_list;
  std::vector<f1ap_bap_routing_id>                       bap_hdr_rewriting_removed_list;
  std::optional<uint32_t>                                buffer_size_thresh;
  bool                                                   rerouting_enable_ind = false;
};

/// F1AP BAP Mapping Configuration Response (proc 32, TS 38.473 section 9.2.11.2 / 9.2.11.3).
struct f1ap_bap_mapping_configuration_response {
  bool                        success = false;
  std::optional<f1ap_cause_t> cause;
};

/// UL UP TNL Info to Update item (TS 38.473 section 9.2.12.1).
struct f1ap_ul_up_tnl_info_to_update_item {
  up_transport_layer_info                ul_up_tnl_info;
  std::optional<up_transport_layer_info> new_ul_up_tnl_info;
  f1ap_bh_info                           bh_info;
};

/// UP TNL Address Update pair (old -> new, TS 38.473 section 9.2.12.1 / 9.2.12.2).
struct f1ap_up_tnl_address_update_item {
  transport_layer_address old_ip_address;
  transport_layer_address new_ip_address;
};

/// F1AP IAB UP Configuration Update Request (proc 35, TS 38.473 section 9.2.12.1).
struct f1ap_iab_up_configuration_update_request {
  std::vector<f1ap_ul_up_tnl_info_to_update_item> ul_up_tnl_info_to_update_list;
  std::vector<f1ap_up_tnl_address_update_item>    ul_up_tnl_address_to_update_list;
};

/// F1AP IAB UP Configuration Update Response (proc 35, TS 38.473 section 9.2.12.2 / 9.2.12.3).
struct f1ap_iab_up_configuration_update_response {
  bool                                         success = false;
  std::vector<f1ap_up_tnl_address_update_item> dl_up_tnl_address_to_update_list;
  std::optional<f1ap_cause_t>                  cause;
};

/// F1AP mIAB F1 Setup Triggering (proc 90, Class 2, TS 38.473 Rel-18).
struct f1ap_miab_f1_setup_triggering {
  plmn_identity                          target_plmn   = plmn_identity::test_value();
  gnb_id_t                               target_gnb_id = {};
  std::optional<transport_layer_address> target_gnb_ip_address;
  std::optional<transport_layer_address> target_se_gw_ip_address;
};

/// Activated Cells Mapping item inside MIABF1SetupOutcomeNotification (TS 38.473 Rel-18).
struct f1ap_activated_cells_map_item {
  nr_cell_global_id_t nr_cgi_for_target_du;
  nr_cell_global_id_t nr_cgi_for_source_du;
};

/// F1AP mIAB F1 Setup Outcome Notification (proc 91, Class 2, TS 38.473 Rel-18).
struct f1ap_miab_f1_setup_outcome_notification {
  bool                                       success = true;
  std::vector<f1ap_activated_cells_map_item> activated_cells_map_list;
  std::optional<plmn_identity>               target_f1_terminating_donor_plmn;
  std::optional<gnb_id_t>                    target_f1_terminating_donor_gnb_id;
};

/// BH RLC Channel parameters for UE Context Setup/Modification (TS 38.473 section 9.3.1.95).
struct f1ap_bh_ch_to_setup {
  uint16_t                                           bh_rlc_ch_id = 0;
  rlc_mode                                           mode         = rlc_mode::am;
  std::optional<qos_flow_level_qos_parameters>       bh_rlc_ch_qos;
  std::optional<uint8_t>                             cp_traffic_type;
  bool                                               bap_ctrl_pdu_ch = false;
  std::vector<f1ap_bap_layer_bh_rlc_ch_mapping_item> bap_layer_bh_rlc_map_to_add;
};

/// BH RLC Channel modification parameters (TS 38.473).
struct f1ap_bh_ch_to_modify {
  uint16_t                                           bh_rlc_ch_id = 0;
  std::optional<rlc_mode>                            mode;
  std::optional<qos_flow_level_qos_parameters>       bh_rlc_ch_qos;
  std::optional<uint8_t>                             cp_traffic_type;
  std::optional<bool>                                bap_ctrl_pdu_ch;
  std::vector<f1ap_bap_layer_bh_rlc_ch_mapping_item> bap_layer_bh_rlc_map_to_add;
};

/// BH RLC Channel setup/modified confirmation item.
struct f1ap_bh_ch_setupmod {
  uint16_t bh_rlc_ch_id = 0;
};

/// BH RLC Channel failed item.
struct f1ap_bh_ch_failed_to_setupmod {
  uint16_t                    bh_rlc_ch_id = 0;
  std::optional<f1ap_cause_t> cause;
};

/// H/S/NA resource type for IAB DU TDD cells (TS 38.473 section 9.3.1.96..98).
enum class f1ap_hsna_resource_type { hard, soft, not_available };

/// Per-slot H/S/NA resource configuration item (TS 38.473 section 9.3.1.95).
struct f1ap_hsna_slot_cfg {
  std::optional<f1ap_hsna_resource_type> dl;
  std::optional<f1ap_hsna_resource_type> ul;
  std::optional<f1ap_hsna_resource_type> flexible;
};

/// HSNA transmission periodicity (TS 38.473 HSNATransmissionPeriodicity).
enum class f1ap_hsna_tx_periodicity { ms0p5, ms0p625, ms1, ms1p25, ms2, ms2p5, ms5, ms10, ms20, ms40, ms80, ms160 };

/// IAB-DU cell resource configuration for GNBDUResourceConfiguration (TS 38.473 section 9.2.10.1 / 9.3.1.94).
struct f1ap_iab_du_cell_resource_cfg {
  nr_cell_global_id_t              nr_cgi;
  uint16_t                         subcarrier_spacing_khz = 30;
  f1ap_hsna_tx_periodicity         hsna_tx_periodicity    = f1ap_hsna_tx_periodicity::ms10;
  std::vector<f1ap_hsna_slot_cfg>  hsna_slot_cfg_list;
};

/// F1AP GNB-DU Resource Configuration Request (proc 33, TS 38.473 section 9.2.10.1).
struct f1ap_gnb_du_resource_config_request {
  std::vector<f1ap_iab_du_cell_resource_cfg> cells_to_be_updated_list;
};

/// F1AP GNB-DU Resource Configuration Response (proc 33, TS 38.473 section 9.2.10.2 / 9.2.10.3).
struct f1ap_gnb_du_resource_config_response {
  bool                        success = false;
  std::optional<f1ap_cause_t> cause;
};

/// IAB STC (SSB Transmission Configuration) item (TS 38.473 section 9.3.1.106).
struct f1ap_iab_stc_info_item {
  uint32_t ssb_freq_info              = 0;
  uint16_t ssb_subcarrier_spacing_khz = 30;
  uint16_t ssb_tx_periodicity_sf      = 20;
  uint16_t ssb_tx_timing_offset       = 0;
  uint64_t ssb_tx_bitmap              = 0;
  uint8_t  ssb_tx_bitmap_len          = 8; // 4 (short), 8 (medium), or 64 (long).
};

/// IAB STC Info (TS 38.473 section 9.3.1.105).
struct f1ap_iab_stc_info {
  std::vector<f1ap_iab_stc_info_item> items;
};

} // namespace ocudu
