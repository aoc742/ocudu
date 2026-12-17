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
#include "ocudu/scheduler/scheduler_iab_handler.h"
#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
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

  /// Installs (or clears) the colocated IAB-MT <-> IAB-DU IPC client and hooks RX/BH-RLF/H-S-NA/TimingSync callbacks.
  bool install_ipc_client(du_iab_ipc_client* client);

  using hsna_update_handler_t   = std::function<void(const sched_cell_iab_hsna_update&)>;
  using timing_sync_handler_t   = std::function<void(const iab_ipc_timing_sync_t&)>;

  /// Registers a callback invoked when IAB TDD H/S/NA or DCI 2_5 AI_idx configuration changes.
  void set_hsna_update_handler(hsna_update_handler_t handler);

  using tnl_ip_migration_handler_t = std::function<void(const std::string& new_f1c_ip, const std::string& new_f1u_ip)>;

  /// Registers a callback invoked when Msg 3 timing sync (T_delta, Guard Symbols, AI_idx) arrives from MT.
  void set_timing_sync_handler(timing_sync_handler_t handler);

  /// Registers the Radio Unit timing-sync actuator used to discipline lower_phy SFN0 fine offset.
  void set_ru_timing_sync_handler(iab_ru_timing_sync_handler* handler);

  /// Applies a TIMING_SYNC payload, clamping to ±1 subframe, slew-rate limiting, and updating RU SFN0 offset.
  void apply_timing_sync(const iab_ipc_timing_sync_t& sync);

  int64_t get_current_sfn0_offset_samples() const noexcept
  {
    return current_sfn0_offset_samples.load(std::memory_order_relaxed);
  }

  /// Registers a callback invoked when mIAB MT_UPDATE delivers a migrated F1-C / F1-U TNL IPv4 address.
  void set_tnl_ip_migration_handler(tnl_ip_migration_handler_t handler);

  /// Applies an H/S/NA update (from F1AP Proc 33 or direct config) and pushes it to the scheduler handler.
  void apply_hsna_config_update(sched_cell_iab_hsna_update update);

  /// Applies an IPC TDD H/S/NA / DCI 2_5 update from colocated IAB-MT, preserving authoritative F1AP Hard/NA slots.
  void apply_ipc_hsna_config(const iab_ipc_tdd_hsna_cfg_t& hsna_cfg);

  /// Applies an IPC MT_UPDATE (BAP default UL + F1-C/F1-U TNL IPv4 addresses) from colocated IAB-MT.
  void apply_mt_update(const iab_ipc_mt_ready_t& upd);

  std::optional<sched_cell_iab_hsna_update> get_latest_hsna_config() const;
  std::optional<iab_ipc_timing_sync_t>      get_latest_timing_sync() const;

  /// Records IAB-STC-Info received from CU via GNB-CU Configuration Update.
  void handle_iab_stc_info(const f1ap_iab_stc_info& stc);
  std::optional<f1ap_iab_stc_info> get_latest_stc_info() const;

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
  void                        remove_ip_mapping_by_idx_locked(bap_entity& bap, uint32_t mapping_info_idx);
  sched_cell_iab_hsna_update  build_effective_hsna_locked() const;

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

  std::unique_ptr<du_bap_tun_bridge>      tun_bridge;
  du_iab_ipc_client*                      ipc_client = nullptr;
  std::shared_ptr<std::atomic<bool>>      ipc_alive;
  hsna_update_handler_t                   hsna_update_handler;
  timing_sync_handler_t                   timing_sync_handler;
  iab_ru_timing_sync_handler*             ru_timing_sync_handler = nullptr;
  std::atomic<int64_t>                    current_sfn0_offset_samples{0};
  tnl_ip_migration_handler_t              tnl_ip_migration_handler;
  std::optional<sched_cell_iab_hsna_update> f1ap_hsna_cfg;
  std::optional<iab_ipc_tdd_hsna_cfg_t>     latest_ipc_hsna_cfg;
  std::optional<sched_cell_iab_hsna_update> latest_hsna_cfg;
  std::optional<iab_ipc_timing_sync_t>      latest_timing_sync;
  std::string                             active_f1c_ip;
  std::string                             active_f1u_ip;
  std::optional<f1ap_iab_stc_info>          latest_stc_info;
};

} // namespace odu
} // namespace ocudu
