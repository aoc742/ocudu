// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "du_bap_tun_bridge.h"
#include "du_iab_ipc_client.h"
#include "ocudu/adt/span.h"
#include "ocudu/bap/bap_entity.h"
#include "ocudu/du/du_high/du_high_configuration.h"
#include "ocudu/f1ap/common/f1ap_iab_types.h"
#include "ocudu/ocudulog/logger.h"
#include <atomic>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <tuple>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace ocudu {
namespace odu {

class du_ue_manager;

/// Coordinates DU-side IAB BAP entity lifecycle, Donor-DU TUN bridge, and F1AP Procs 32 / 34 / 35.
class du_iab_manager
{
public:
  du_iab_manager(const du_iab_config&    cfg_,
                 du_ue_manager&          ue_mng_,
                 ocudulog::basic_logger& logger_,
                 std::string             pool_prefix_override = {},
                 bool                    auto_create_tun      = true);
  ~du_iab_manager();

  du_iab_manager(const du_iab_manager&)            = delete;
  du_iab_manager& operator=(const du_iab_manager&) = delete;

  /// Installs (or replaces) the TUN I/O backend and starts the bridge (used by Donor-DU or unit tests).
  bool install_tun_io(std::unique_ptr<du_bap_tun_io> io);

  /// Installs (or clears) the colocated IAB-MT <-> IAB-DU IPC client and hooks RX/BH-RLF callbacks.
  bool install_ipc_client(du_iab_ipc_client* client);

  /// Applies UL-BH-Non-UP-Traffic-Mapping entries received in F1SetupResponse.
  void apply_ul_bh_non_up_traffic_map(span<const f1ap_ul_bh_non_up_traffic_map_item> mappings);

  /// Stops and detaches the TUN bridge and IPC callbacks from the BAP entity before UE/BAP teardown.
  void stop();

  /// F1AP Proc 34: IAB TNL Address Allocation.
  f1ap_iab_tnl_address_response handle_tnl_address_allocation(const f1ap_iab_tnl_address_request& request);

  /// F1AP Proc 32: BAP Mapping Configuration.
  f1ap_bap_mapping_configuration_response
  handle_bap_mapping_configuration(const f1ap_bap_mapping_configuration_request& request);

  /// F1AP Proc 35: IAB UP Configuration Update.
  f1ap_iab_up_configuration_update_response
  handle_iab_up_configuration_update(const f1ap_iab_up_configuration_update_request& request);

  du_bap_tun_bridge* get_tun_bridge() const noexcept { return tun_bridge.get(); }

  std::vector<f1ap_ul_up_tnl_info_to_update_item> get_recorded_ul_up_tnl_info() const;
  std::vector<f1ap_up_tnl_address_update_item>    get_recorded_ul_up_tnl_addr_updates() const;

private:
  void remove_ip_mapping_by_idx_locked(bap_entity& bap, uint32_t mapping_info_idx);

  du_iab_config           cfg;
  du_ue_manager&          ue_mng;
  ocudulog::basic_logger& logger;
  std::string             ipv4_pool_prefix;

  mutable std::mutex mutex;

  // F1AP Proc 34 TNL address pools.
  std::unordered_set<uint8_t> reserved_ipv4_octets;
  std::unordered_set<uint8_t> allocated_ipv4_octets;
  uint8_t                     next_ipv4_host_octet = 10;
  std::unordered_set<uint8_t> allocated_ipv6_tags;
  uint8_t                     next_ipv6_tag = 10;
  std::unordered_set<uint8_t> allocated_ipv6_prefix_tags;
  uint8_t                     next_ipv6_prefix_tag = 1;

  // F1AP Proc 32 reverse lookup & rollback state keyed by mapping_info_idx / routing ID.
  struct route_key {
    uint16_t bap_address = 0;
    uint16_t path_id     = 0;

    friend constexpr bool operator<(const route_key& lhs, const route_key& rhs) noexcept
    {
      return std::tie(lhs.bap_address, lhs.path_id) < std::tie(rhs.bap_address, rhs.path_id);
    }
  };
  struct transit_map_record {
    bap_transit_map_key_t key;
    bh_rlc_channel_id_t   egress_ch{0};
  };
  std::map<route_key, uint16_t>                         routes_by_id;
  std::unordered_map<uint32_t, bap_traffic_map_entry_t> ip_entries_by_idx;
  std::unordered_map<uint32_t, transit_map_record>      transit_entries_by_idx;

  // F1AP Proc 35 recorded UP TNL updates.
  std::vector<f1ap_ul_up_tnl_info_to_update_item> recorded_ul_up_tnl_info;
  std::vector<f1ap_up_tnl_address_update_item>    recorded_ul_up_tnl_addr_updates;

  std::unique_ptr<du_bap_tun_bridge> tun_bridge;
  du_iab_ipc_client*                 ipc_client = nullptr;
  std::shared_ptr<std::atomic<bool>> ipc_alive;
};

} // namespace odu
} // namespace ocudu
