// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "../du_cell_manager.h"
#include "du_ue.h"
#include "du_ue_controller_impl.h"
#include "du_ue_manager_repository.h"
#include "ocudu/adt/slotted_array.h"
#include "ocudu/du/du_high/du_manager/du_manager.h"
#include "ocudu/adt/span.h"
#include "ocudu/du/du_high/du_manager/du_manager_params.h"
#include "ocudu/f1ap/common/f1ap_iab_types.h"
#include "ocudu/support/async/fifo_async_task_scheduler.h"
#include "ocudu/support/timers.h"
#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <unordered_map>
#include <vector>

namespace ocudu {
namespace odu {

class du_bap_tun_bridge;
class du_procedure_metrics_collector;

/// \brief This entity orchestrates the addition/reconfiguration/removal of UE contexts in the DU.
class du_ue_manager final : public du_ue_manager_repository
{
public:
  explicit du_ue_manager(du_manager_params&              cfg_,
                         const du_manager_mem_resources& mem_resources_,
                         du_ran_resource_manager&        cell_res_alloc,
                         const du_cell_manager&          cell_mng,
                         du_procedure_metrics_collector& metrics);
  ~du_ue_manager() override;

  du_ue_index_t find_unused_du_ue_index();

  /// \brief Handle the creation of a new UE context when a UL-CCCH is received.
  void handle_ue_create_request(const ul_ccch_indication_message& msg);

  /// \brief Handle the creation of a new UE context by F1AP request.
  async_task<f1ap_ue_context_creation_response> handle_ue_create_request(const f1ap_ue_context_creation_request& req);

  /// \brief Handle the update of an existing UE context by F1AP request.
  async_task<f1ap_ue_context_update_response> handle_ue_config_request(const f1ap_ue_context_update_request& req);

  /// \brief Handle the removal of an existing UE context by F1AP request.
  async_task<void> handle_ue_delete_request(const f1ap_ue_delete_request& req);

  /// \brief Handle the DRB deactivation of an existing UE context by F1AP request.
  async_task<void> handle_ue_drb_deactivation_request(du_ue_index_t ue_index);

  void handle_reestablishment_request(du_ue_index_t new_ue_index, du_ue_index_t old_ue_index);

  void handle_ue_config_applied(du_ue_index_t ue_index);

  /// \brief Handle the configuration of an existing UE context by RIC request.
  async_task<du_mac_sched_control_config_response> handle_ue_config_request(const du_mac_sched_control_config& req);

  /// \brief Force the interruption of all UE activity.
  async_task<void> stop();

  /// \brief Find a UE context by UE index.
  const du_ue* find_ue(du_ue_index_t ue_index) const override;
  du_ue*       find_ue(du_ue_index_t ue_index) override;

  /// \brief Number of DU UEs currently active.
  size_t nof_ues() const { return ue_db.size(); }

  const auto& get_du_ues() const { return ue_db; }

  /// \brief Schedule an asynchronous task to be executed in the UE control loop.
  void schedule_async_task(du_ue_index_t ue_index, async_task<void> task) override
  {
    ue_ctrl_loop[ue_index].schedule(std::move(task));
  }

  gtpu_teid_pool& get_f1u_teid_pool() override { return f1u_teid_pool; }

  bap_entity* get_bap_entity() override;

  /// Updates the DU's local 10-bit BAP address (assigned via F1 Setup / gNB-CU Config Update).
  void     set_bap_address(uint16_t bap_address);
  uint16_t get_bap_address() const { return local_bap_address.load(std::memory_order_acquire); }

  /// Registers or clears the Donor-DU TUN bridge (for UL SDU delivery and coordinated shutdown).
  void register_bap_tun_bridge(du_bap_tun_bridge* bridge);

  /// Stops the Donor-DU TUN bridge and BAP TX dispatcher before UE/BAP teardown (idempotent).
  void stop_bap_tun_bridge();

  /// Returns configured IPC client and DU manager executor for IAB IPC wiring.
  du_iab_ipc_client* get_iab_ipc_client() const { return cfg.iab_ipc_client; }
  task_executor&     get_du_mng_exec() const { return cfg.services.du_mng_exec; }

  /// Registers/clears the active IPC client and optional test UL transit sink.
  using ul_ipc_transit_sink_t = std::function<bool(uint16_t            prior_hop,
                                                   uint16_t            next_hop,
                                                   uint16_t            ingress_ch,
                                                   uint16_t            egress_ch,
                                                   uint16_t            flags,
                                                   span<const uint8_t> pdu)>;
  void register_iab_ipc_client(du_iab_ipc_client* client);
  void handle_child_ul_bsr_trigger(uint8_t lcg_id, uint32_t buffer_bytes, bool is_extended_lcg);
  void register_ul_ipc_transit_sink(ul_ipc_transit_sink_t sink);

  /// Zero-alloc lock-free inter-Donor-DU BAP-over-UDP transit interface registered by du_iab_manager.
  class inter_du_bap_transit_handler
  {
  public:
    virtual ~inter_du_bap_transit_handler() = default;
    virtual bool send_inter_du_bap_pdu(bap_address_t       next_hop,
                                       bh_rlc_channel_id_t egress_ch,
                                       const byte_buffer&  pdu) noexcept = 0;
  };
  void register_inter_du_bap_transit(inter_du_bap_transit_handler* handler) noexcept
  {
    inter_du_handler.store(handler, std::memory_order_release);
  }

  /// Registers/clears and dispatches F1SetupResponse UL-BH-Non-UP-Traffic-Mapping items.
  using ul_bh_non_up_map_handler_t = std::function<void(span<const f1ap_ul_bh_non_up_traffic_map_item>)>;
  void register_ul_bh_non_up_traffic_map_handler(ul_bh_non_up_map_handler_t handler);
  void apply_ul_bh_non_up_traffic_map(span<const f1ap_ul_bh_non_up_traffic_map_item> mappings);

  /// Binds or unbinds a child/peer BAP address + BH RLC channel ID to a DU UE index for TX dispatch.
  void bind_bh_peer(bap_address_t peer_addr, bh_rlc_channel_id_t ch_id, du_ue_index_t ue_index);
  void unbind_bh_peer(bap_address_t peer_addr, bh_rlc_channel_id_t ch_id);

  void bind_bh_tx_target(du_ue_index_t        ue_index,
                         bap_address_t        peer_addr,
                         bh_rlc_channel_id_t  ch_id,
                         bap_tx_pdu_notifier* tx_notif) override;
  void unbind_bh_tx_target(du_ue_index_t ue_index, bh_rlc_channel_id_t ch_id) override;
  void unbind_ue_bh_peers(du_ue_index_t ue_index) override;

private:
  struct bh_tx_target_slot {
    std::mutex           tx_mutex;
    bool                 active   = true;
    bap_tx_pdu_notifier* tx_notif = nullptr;
  };

  struct bh_tx_dispatch_target {
    du_ue_index_t                      ue_idx = INVALID_DU_UE_INDEX;
    bh_rlc_channel_id_t                ch_id{0};
    std::shared_ptr<bh_tx_target_slot> slot;
  };

  struct bh_peer_binding {
    bap_address_t                      peer_addr = INVALID_BAP_ADDRESS;
    bh_rlc_channel_id_t                ch_id{0};
    du_ue_index_t                      ue_index        = INVALID_DU_UE_INDEX;
    bool                               bap_ctrl_pdu_ch = false;
    std::shared_ptr<bh_tx_target_slot> slot;
  };

  void                                 start_bap_fc_timer();
  void                                 on_bap_fc_timer_tick();
  void                                 sync_ue_bh_peers(du_ue_index_t ue_index);
  void                                 publish_bh_tx_snapshot_locked();
  std::optional<bh_tx_dispatch_target> resolve_bh_tx_target(bap_address_t       next_hop,
                                                            bh_rlc_channel_id_t egress_ch) const noexcept;
  bool                                 forward_ul_ipc_transit(bap_address_t       next_hop,
                                                                bh_rlc_channel_id_t egress_ch,
                                                                const byte_buffer&  pdu) const;

  static constexpr size_t max_bh_tx_snapshot_entries = 64;
  struct bh_tx_table_snapshot {
    std::array<bh_peer_binding, max_bh_tx_snapshot_entries> entries{};
    size_t                                                  count = 0;
  };

  expected<du_ue*, std::string> add_ue(const du_ue_context& ue_ctx, ue_ran_resource_configurator ue_ran_res) override;
  void                          update_crnti(du_ue_index_t ue_index, rnti_t crnti) override;
  du_ue*                        find_rnti(rnti_t rnti) override;
  du_ue*                        find_f1ap_ue_id(gnb_du_ue_f1ap_id_t f1ap_ue_id) override;
  void                          remove_ue(du_ue_index_t ue_index) override;

  du_manager_params&              cfg;
  const du_manager_mem_resources& mem_resources;
  du_ran_resource_manager&        cell_res_alloc;
  const du_cell_manager&          cell_mng;
  du_procedure_metrics_collector& metrics;
  ocudulog::basic_logger&         logger;

  // Pool of available TEIDs for F1-U.
  gtpu_teid_pool& f1u_teid_pool;

  // Single BAP entity and notifiers declared before ue_db so ~du_ue_manager() destroys all UE BH-RLC bearers
  // and adapters before destroying bap_ent and bap_notifiers.
  struct du_bap_notifiers;
  std::atomic<uint16_t>             local_bap_address{1};
  du_bap_tun_bridge*                tun_bridge        = nullptr;
  std::atomic<du_iab_ipc_client*>   ipc_client{nullptr};
  std::atomic<inter_du_bap_transit_handler*> inter_du_handler{nullptr};
  mutable std::mutex                ipc_hook_mutex;
  ul_ipc_transit_sink_t             ul_ipc_transit_sink;
  ul_bh_non_up_map_handler_t        ul_bh_non_up_map_handler;
  mutable std::mutex                      peer_map_mutex;
  std::vector<bh_peer_binding>            bh_peer_bindings;
  mutable std::array<bh_tx_table_snapshot, 2> bh_tx_snapshots{};
  mutable std::atomic<uint32_t>           bh_tx_active_snap{0};
  mutable std::array<std::atomic<uint32_t>, 2> bh_tx_snap_readers{};
  std::unique_ptr<du_bap_notifiers>       bap_notifiers;
  std::unique_ptr<bap_entity>       bap_ent;
  std::atomic<bool>                 bap_fc_timer_active{false};
  unique_timer                      bap_fc_timer;

  // Mapping of ue_index and rnti to UEs.
  slotted_id_table<du_ue_index_t, du_ue_controller_impl, MAX_NOF_DU_UES> ue_db;
  std::unordered_map<rnti_t, du_ue_index_t>                              rnti_to_ue_index;

  // task event loops indexed by ue_index
  slotted_array<fifo_async_task_scheduler, MAX_NOF_DU_UES> ue_ctrl_loop;

  // Whether new UEs should be created.
  bool stop_accepting_ues = false;
};

} // namespace odu
} // namespace ocudu
