// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/adt/span.h"
#include "ocudu/f1ap/common/f1ap_iab_types.h"
#include "ocudu/ocudulog/ocudulog.h"
#include "ocudu/ran/cu_cp_types.h"
#include "ocudu/ran/gnb_du_id.h"
#include <array>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace ocudu::ocucp {

/// Role of an IAB / mIAB node in the CU-CP topology graph (TS 38.401 §6.1, TS 38.300 §4.7).
enum class iab_node_role : uint8_t { donor_du = 0, iab_node, mobile_iab_node };

/// Dynamic topology record for a Donor-DU or child IAB / mIAB node.
struct iab_node_record {
  uint16_t                        bap_address = 0; // 10-bit [1..1023]
  iab_node_role                   role        = iab_node_role::iab_node;
  std::optional<cu_cp_du_index_t> du_index;        // Set when DU connects via F1 Setup
  gnb_du_id_t                     gnb_du_id   = gnb_du_id_t::invalid;
  std::optional<cu_cp_ue_index_t> mt_ue_index;     // Set for child IAB-MT/mIAB-MT
  std::optional<uint16_t>         parent_bap_address;
  std::optional<cu_cp_du_index_t> parent_du_index;
  std::optional<uint16_t>         scg_parent_bap_address;
  std::optional<cu_cp_du_index_t> scg_parent_du_index;
  std::vector<uint32_t>           tnl_ipv4_addrs;     // Host uint32_t order
  std::vector<uint32_t>           f1u_tnl_ipv4_addrs; // Host uint32_t order
  std::vector<uint32_t>           scg_tnl_ipv4_addrs; // Secondary SCG TNL IPv4 (10.53.4.y)
  bool                            bap_mapping_capable = false; // True when DU advertised bap_address in F1SetupRequest
  bool                            is_integrated       = false;
};

/// Active or inactive wireless backhaul link between a parent DU and a child IAB-MT (TS 38.401 §6.1).
struct iab_bh_link {
  uint16_t              parent_bap_addr   = 0;
  uint16_t              child_bap_addr    = 0;
  cu_cp_du_index_t      parent_du_index   = cu_cp_du_index_t::invalid;
  cu_cp_ue_index_t      child_mt_ue_index = cu_cp_ue_index_t::invalid;
  uint16_t              default_bh_rlc_ch = 1;
  std::vector<uint16_t> active_bh_rlc_chs;
  uint32_t              metric      = 1; // hop cost >= 1
  bool                  active      = true;
  bool                  is_scg_link = false;
};

/// Result of binding an incoming child IAB-DU F1SetupRequest to an integrated child IAB-MT.
struct iab_child_du_binding_result {
  bool                                              matched            = false;
  uint16_t                                          bap_address        = 0;
  uint16_t                                          donor_bap_address  = 0;
  std::optional<uint16_t>                           parent_bap_address;
  uint16_t                                          default_bh_rlc_ch  = 1;
  std::vector<f1ap_transport_up_layer_address_info> donor_tnl_addr_info;
  std::vector<f1ap_ul_bh_non_up_traffic_map_item>   ul_bh_non_up_traffic_map;
};

/// Per-node routing state committed to a DU via F1AP Proc 32 (BAPMappingConfiguration).
struct iab_node_routing_plan {
  uint16_t                                            bap_address         = 0;
  std::optional<cu_cp_du_index_t>                     du_index;
  bool                                                bap_mapping_capable = false;
  std::vector<f1ap_bh_routing_info_added_item>        bh_routing_info;
  std::vector<f1ap_ip_to_layer2_traffic_mapping_item> ip_to_l2_traffic_map;
  std::vector<f1ap_bap_layer_bh_rlc_ch_mapping_item>  bap_layer_bh_rlc_map;
  std::vector<f1ap_ul_bh_non_up_traffic_map_item>     ul_bh_non_up_traffic_map;
  std::vector<f1ap_bap_hdr_rewriting_added_item>      bap_hdr_rewriting_list;
};

/// Immutable topology snapshot passed to iab_route_calculator.
struct iab_topology_snapshot {
  uint16_t                     donor_bap_address = 0x001;
  std::vector<iab_node_record> nodes;
  std::vector<iab_bh_link>     active_links;
  bool                         nrdc_enabled = false;
  std::vector<uint8_t>         scg_dscp_list;
};

/// Manages the CU-CP-wide multi-hop IAB/mIAB topology graph, global 10-bit BAP address pool,
/// global IPv4 TNL pool, and committed per-DU BAP routing snapshots (3GPP TS 38.401 / TS 38.473).
class iab_topology_manager
{
public:
  iab_topology_manager(uint16_t                default_bap_address_ = 0x001,
                       std::string             f1_ip_pool_prefix_   = "10.53.3.",
                       ocudulog::basic_logger& logger_              = ocudulog::fetch_basic_logger("CU-CP"));

  uint16_t           donor_bap_address() const { return donor_bap_addr; }
  const std::string& ip_pool_prefix() const { return f1_ip_pool_prefix; }
  bool               has_donor_du() const;

  /// Allocates a globally unique 10-bit BAP address in [0x002..0x3ff], reserving donor_bap_address.
  /// Idempotent for the same ue_idx. Freed addresses are recycled after detach/removal.
  std::optional<uint16_t> allocate_bap_address(std::optional<cu_cp_ue_index_t> ue_idx = std::nullopt);

  /// Allocates a fallback IPv4 address (host uint32_t order) from f1_ip_pool_prefix, skipping .1 (Donor TUN)
  /// and active collisions. Preserves .10 + ue_index compatibility when unallocated, or std::nullopt on exhaustion.
  std::optional<uint32_t> allocate_fallback_ipv4(cu_cp_ue_index_t ue_idx);

  /// Handles DU-initiated F1AP proc 34 (IABTNLAddressAllocation) from the global pool (skipping .1).
  f1ap_iab_tnl_address_response allocate_tnl_addresses_for_du(const f1ap_iab_tnl_address_request& req);

  /// Registers or updates the Donor-DU root node. Returns true if topology changed.
  bool register_donor_du(cu_cp_du_index_t     du_idx,
                         gnb_du_id_t          du_id,
                         uint16_t             bap_addr,
                         span<const uint32_t> tnl_ips,
                         bool                 bap_mapping_capable);

  /// Registers or updates an integrated child IAB-MT / mIAB-MT and its parent->child BH link.
  /// Sets node.is_integrated = true immediately upon Stage-1 completion. Returns true if topology changed.
  bool register_iab_mt(cu_cp_ue_index_t     ue_idx,
                       cu_cp_du_index_t     parent_du_idx,
                       uint16_t             bap_addr,
                       uint16_t             parent_bap_addr,
                       bool                 is_mobile_iab,
                       span<const uint32_t> f1c_ips,
                       span<const uint32_t> f1u_ips,
                       uint16_t             default_bh_rlc_ch = 1,
                       uint32_t             link_metric       = 1);

  /// Atomically migrates an integrated IAB-MT / mIAB-MT to a new serving UE context and parent DU/BAP,
  /// preserving its BAP address, DU identity, TNL IPs, and downstream subtree links.
  bool migrate_iab_mt_parent(cu_cp_ue_index_t old_ue_index,
                             cu_cp_ue_index_t new_ue_index,
                             cu_cp_du_index_t new_parent_du_index,
                             uint16_t         new_parent_bap_addr,
                             uint16_t         default_bh_ch_id = 1);

  /// Detaches the old serving MT UE leg of a mobile IAB node during inter-donor Xn handover while preserving
  /// its child IAB-DU state and TNL IP anchoring at this F1-terminating Donor-CU (TS 38.401 §8.16).
  bool detach_miab_mt_for_inter_donor(uint16_t bap_addr);

  /// Updates the active F1-C / F1-U IPv4 TNL addresses of an integrated IAB node (e.g., 10.53.3.x -> 10.53.4.y).
  bool update_node_tnl_ips(uint16_t             bap_addr,
                           span<const uint32_t> f1c_ips,
                           span<const uint32_t> f1u_ips);

  /// Adds or updates an additional BH link (e.g. dual-parent / diamond topology). Returns true if topology changed.
  bool add_or_update_bh_link(const iab_bh_link& link);

  /// Configures NR-DC dual-parent steering policy (DSCP list -> SCG path_id = 1).
  void configure_nrdc(bool enabled, std::vector<uint8_t> dscp_list);

  /// Registers or updates a simultaneous NR-DC SCG parent link for an integrated child IAB node.
  bool register_iab_scg_link(uint16_t             child_bap_addr,
                             uint16_t             scg_parent_bap_addr,
                             cu_cp_du_index_t     scg_parent_du_idx,
                             span<const uint32_t> scg_tnl_ips,
                             uint16_t             default_bh_rlc_ch = 1,
                             uint32_t             link_metric       = 2);

  /// Clears or deactivates the NR-DC SCG parent link for a child IAB node.
  bool clear_iab_scg_link(uint16_t child_bap_addr);

  /// Marks an existing BH link active or inactive (e.g. BH RLF / link-down rerouting). Returns true if changed.
  bool set_bh_link_active(uint16_t parent_bap_addr, uint16_t child_bap_addr, bool active);

  /// Matches a child IAB-DU F1SetupRequest (by bap_address or TNL IPv4) to an integrated child IAB-MT.
  iab_child_du_binding_result bind_child_iab_du(cu_cp_du_index_t        du_idx,
                                                gnb_du_id_t             du_id,
                                                std::optional<uint16_t> req_bap_addr,
                                                span<const uint32_t>    req_tnl_ips);

  /// Records DU-reported UL UP TNL info updates (proc 35). Returns true if any mapping changed.
  bool record_du_ul_up_tnl_info(cu_cp_du_index_t du_idx, span<const f1ap_ul_up_tnl_info_to_update_item> items);

  /// Records Rel-18 mIAB F1 setup outcome notification (proc 91).
  void on_miab_f1_setup_outcome(cu_cp_du_index_t du_idx, const f1ap_miab_f1_setup_outcome_notification& notif);

  /// Removes/deactivates DU state and affected BH links. Returns true if routes became dirty.
  bool on_du_removed(cu_cp_du_index_t du_idx);

  /// Removes/deactivates UE MT state and affected BH links, recycling its BAP/IPs. Returns true if routes dirty.
  bool on_ue_removed(cu_cp_ue_index_t ue_idx);

  /// Lookup helpers.
  std::optional<uint16_t>        find_bap_by_du_index(cu_cp_du_index_t du_idx) const;
  std::optional<uint16_t>        find_bap_by_ue_index(cu_cp_ue_index_t ue_idx) const;
  const iab_node_record*         find_node(uint16_t bap_addr) const;
  std::vector<iab_bh_link>       get_links() const;
  iab_topology_snapshot          snapshot() const;

  /// Committed per-node routing snapshot accessors (updated only after F1AP Proc 32 ACK).
  const std::map<uint16_t, iab_node_routing_plan>& committed_plans() const { return committed_du_plans; }
  const iab_node_routing_plan*                     find_committed_plan(uint16_t bap_addr) const;
  void commit_du_routing_plan(uint16_t bap_addr, iab_node_routing_plan plan);
  void clear_committed_du_routing_plan(uint16_t bap_addr);

  /// Pending UL UP TNL info items per DU for F1AP Proc 35 updates.
  std::vector<f1ap_ul_up_tnl_info_to_update_item> get_du_ul_up_tnl_info(cu_cp_du_index_t du_idx) const;

  /// Converts between host uint32_t IPv4 and big-endian 4-byte array / transport_layer_address.
  static std::array<uint8_t, 4>  u32_to_ipv4_bytes(uint32_t ip_u32);
  static uint32_t                ipv4_bytes_to_u32(span<const uint8_t> bytes);
  static transport_layer_address u32_to_tla(uint32_t ip_u32);
  static std::optional<uint32_t> tla_to_u32(const transport_layer_address& tla);

private:
  std::array<uint8_t, 3> parse_ipv4_prefix() const;
  uint32_t               make_ipv4_u32(uint8_t host_octet) const;
  bool                   is_bap_in_use(uint16_t bap_addr) const;
  void                   release_node_ips(const iab_node_record& node);

  uint16_t                donor_bap_addr = 0x001;
  std::string             f1_ip_pool_prefix;
  ocudulog::basic_logger& logger;
  bool                    nrdc_enabled_cfg = false;
  std::vector<uint8_t>    scg_dscp_cfg{46, 34, 26};

  uint16_t                                       next_bap_cursor = 2;
  std::map<uint16_t, iab_node_record>            nodes;
  std::vector<iab_bh_link>                       links;
  std::unordered_map<cu_cp_ue_index_t, uint16_t> reserved_ue_bap_addrs;

  /// Global active IPv4 allocations (host uint32_t order). .1 in prefix is reserved for Donor-DU.
  std::unordered_set<uint32_t> allocated_ipv4_u32s;
  uint8_t                      next_tnl_ipv4_octet = 100;
  std::unordered_set<uint8_t>  allocated_ipv6_tags;
  uint8_t                      next_tnl_ipv6_tag = 100;
  std::unordered_set<uint8_t>  allocated_ipv6_prefix_tags;
  uint8_t                      next_tnl_ipv6_prefix_tag = 1;

  std::map<uint16_t, iab_node_routing_plan>                             committed_du_plans;
  std::map<cu_cp_du_index_t, std::vector<f1ap_ul_up_tnl_info_to_update_item>> du_ul_up_tnl_updates;
};

} // namespace ocudu::ocucp
