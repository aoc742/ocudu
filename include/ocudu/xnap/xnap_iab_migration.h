// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/f1ap/common/f1ap_iab_types.h"
#include "ocudu/ran/cause/xnap_cause.h"
#include "ocudu/ran/cu_cp_types.h"
#include "ocudu/ran/nr_cgi.h"
#include "ocudu/ran/qos/qos_parameters.h"
#include "ocudu/support/io/transport_layer_address.h"
#include <array>
#include <cstdint>
#include <optional>
#include <vector>

namespace ocudu::ocucp {

/// BAP routing ID for XnAP IAB transport migration (TS 38.423 section 9.2.x).
struct xnap_iab_bap_routing_id {
  uint16_t bap_address = 0; // 10-bit
  uint16_t bap_path_id = 0; // 10-bit
};

/// Traffic profile in XnAP IABTransportMigrationManagementRequest (UP vs Non-UP).
struct xnap_iab_traffic_profile {
  std::optional<qos_flow_level_qos_parameters> up_qos;
  /// Non-UP traffic type: 0 = ueassociatedf1ap, 1 = nonueassociatedf1ap, 2 = nonf1.
  std::optional<uint8_t> non_up_type;
};

/// F1-terminating topology BH info item (TS 38.423).
struct xnap_iab_f1_terminating_bh_info {
  uint16_t                                bh_info_idx = 1;
  transport_layer_address                 dl_tnl_address;
  std::optional<xnap_iab_bap_routing_id>  dl_egress_bap_routing_id;
  uint16_t                                dl_egress_bh_rlc_ch_id = 1;
  std::optional<xnap_iab_bap_routing_id>  ul_ingress_bap_routing_id;
  uint16_t                                ul_ingress_bh_rlc_ch_id = 1;
};

/// Non-F1-terminating topology BH info item (TS 38.423).
struct xnap_iab_non_f1_terminating_bh_info {
  uint16_t                                bh_info_idx = 1;
  std::optional<xnap_iab_bap_routing_id>  dl_ingress_bap_routing_id;
  uint16_t                                dl_ingress_bh_rlc_ch_id  = 1;
  uint16_t                                dl_priorhop_bap_address  = 0;
  std::optional<xnap_iab_bap_routing_id>  ul_egress_bap_routing_id;
  uint16_t                                ul_egress_bh_rlc_ch_id   = 1;
  uint16_t                                ul_nexthop_bap_address   = 0;
};

/// Traffic item in IABTransportMigrationManagementRequest.
struct xnap_iab_traffic_item {
  uint16_t                                     traffic_idx = 1;
  xnap_iab_traffic_profile                     profile;
  std::vector<xnap_iab_f1_terminating_bh_info> f1_term_bh_info_list;
};

/// BAP control PDU RLC channel item in NonF1TerminatingTopologyBHInformation.
struct xnap_iab_bap_ctrl_rlc_ch {
  uint16_t bh_rlc_ch_id        = 1;
  uint16_t nexthop_bap_address = 0;
};

/// Traffic added/modified/required-to-be-modified item carrying non-F1-terminating BH info.
struct xnap_iab_traffic_added_item {
  uint16_t                                         traffic_idx = 1;
  std::vector<xnap_iab_non_f1_terminating_bh_info> non_f1_term_bh_info_list;
  std::vector<xnap_iab_bap_ctrl_rlc_ch>            bap_ctrl_rlc_chs;
};

/// TNL address request payload carried in IABTransportMigrationManagementRequest.
struct xnap_iab_tnl_addr_req {
  uint16_t                             num_ipv4_all    = 0;
  uint16_t                             num_ipv4_f1_c   = 0;
  uint16_t                             num_ipv4_f1_u   = 0;
  uint16_t                             num_ipv4_non_f1 = 0;
  std::vector<transport_layer_address> addrs_to_remove;
};

/// TNL address item in IABTransportMigrationManagementResponse / ModificationRequest.
struct xnap_iab_tnl_addr_item {
  transport_layer_address addr;
  /// 0 = f1_c, 1 = f1_u, 2 = non_f1, 3 = all.
  uint8_t                 usage = 0;
  std::optional<uint16_t> associated_donor_du_bap_address;
};

/// XnAP Proc 44: IABTransportMigrationManagementRequest (TS 38.423 section 9.1.x).
struct xnap_iab_transport_migration_management_request {
  cu_cp_ue_index_t                   ue_index = cu_cp_ue_index_t::invalid;
  uint64_t                           f1_terminating_donor_ue_xnap_id     = 0;
  uint64_t                           non_f1_terminating_donor_ue_xnap_id = 0;
  std::optional<uint16_t>            miab_mt_bap_address;
  std::vector<xnap_iab_traffic_item> traffic_to_be_added;
  std::vector<xnap_iab_traffic_item> traffic_to_be_modified;
  bool                               release_all_traffic = false;
  std::optional<xnap_iab_tnl_addr_req> tnl_address_request;
};

/// XnAP Proc 44 response: IABTransportMigrationManagementResponse / Reject.
struct xnap_iab_transport_migration_management_response {
  bool                                    success = false;
  uint64_t                                f1_terminating_donor_ue_xnap_id     = 0;
  uint64_t                                non_f1_terminating_donor_ue_xnap_id = 0;
  std::vector<xnap_iab_traffic_added_item> traffic_added;
  std::vector<xnap_iab_traffic_added_item> traffic_modified;
  std::vector<xnap_iab_tnl_addr_item>      allocated_tnl_addresses;
  std::optional<xnap_cause_t>              cause;
};

/// XnAP Proc 45: IABTransportMigrationModificationRequest (TS 38.423 section 9.1.x).
struct xnap_iab_transport_migration_modification_request {
  cu_cp_ue_index_t                         ue_index = cu_cp_ue_index_t::invalid;
  uint64_t                                 f1_terminating_donor_ue_xnap_id     = 0;
  uint64_t                                 non_f1_terminating_donor_ue_xnap_id = 0;
  std::vector<xnap_iab_traffic_added_item> traffic_required_to_be_modified;
  bool                                     release_all_traffic = false;
  std::vector<xnap_iab_tnl_addr_item>      tnl_addresses_to_be_added;
  std::vector<transport_layer_address>     tnl_addresses_to_be_released;
  std::optional<bool>                      iab_authorization_status;
  std::optional<bool>                      mobile_iab_authorization_status;
};

/// XnAP Proc 45 response: IABTransportMigrationModificationResponse.
struct xnap_iab_transport_migration_modification_response {
  bool                  success = false;
  uint64_t              f1_terminating_donor_ue_xnap_id     = 0;
  uint64_t              non_f1_terminating_donor_ue_xnap_id = 0;
  std::vector<uint16_t> traffic_modified_ids;
  std::vector<uint16_t> traffic_released_ids;
};

/// IAB cell info carried in XnAP Proc 46 IABResourceCoordinationRequest/Response.
struct xnap_iab_cell_info {
  nr_cell_global_id_t                         nr_cgi;
  std::optional<f1ap_iab_du_cell_resource_cfg> hsna_cfg;
  std::optional<f1ap_iab_stc_info>            stc_info;
};

/// XnAP Proc 46: IABResourceCoordinationRequest (TS 38.423 section 9.1.x).
struct xnap_iab_resource_coordination_request {
  cu_cp_ue_index_t               ue_index = cu_cp_ue_index_t::invalid;
  uint64_t                       f1_terminating_donor_ue_xnap_id     = 0;
  uint64_t                       non_f1_terminating_donor_ue_xnap_id = 0;
  std::vector<xnap_iab_cell_info> boundary_node_cells;
  std::vector<xnap_iab_cell_info> parent_node_cells;
};

/// XnAP Proc 46 response: IABResourceCoordinationResponse.
struct xnap_iab_resource_coordination_response {
  bool                           success = false;
  uint64_t                       f1_terminating_donor_ue_xnap_id     = 0;
  uint64_t                       non_f1_terminating_donor_ue_xnap_id = 0;
  std::vector<xnap_iab_cell_info> boundary_node_cells;
  std::vector<xnap_iab_cell_info> parent_node_cells;
};

} // namespace ocudu::ocucp
