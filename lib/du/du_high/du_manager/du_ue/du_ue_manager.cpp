// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "du_ue_manager.h"
#include "../../iab/du_bap_tun_bridge.h"
#include "../../iab/du_iab_ipc_client.h"
#include "../procedures/du_ue_reset_procedure.h"
#include "../procedures/du_ue_ric_configuration_procedure.h"
#include "../procedures/ue_configuration_procedure.h"
#include "../procedures/ue_creation_procedure.h"
#include "../procedures/ue_deletion_procedure.h"
#include "ocudu/adt/format.h"
#include "ocudu/mac/mac_pdu_handler.h"
#include "ocudu/support/async/async_no_op_task.h"
#include "ocudu/support/async/coroutine.h"
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstring>

using namespace ocudu;
using namespace odu;

struct du_ue_manager::du_bap_notifiers {
  explicit du_bap_notifiers(du_ue_manager& ue_mng_) : tx(ue_mng_) {}

  class rx_handler final : public bap_rx_sdu_notifier
  {
  public:
    void connect(bap_rx_sdu_notifier* n) { downstream.store(n, std::memory_order_release); }
    void disconnect() { downstream.store(nullptr, std::memory_order_release); }

    void on_new_sdu(byte_buffer sdu) override
    {
      if (auto* n = downstream.load(std::memory_order_acquire); n != nullptr) {
        n->on_new_sdu(std::move(sdu));
      }
    }

  private:
    std::atomic<bap_rx_sdu_notifier*> downstream{nullptr};
  } rx;

  class bap_tx_dispatcher final : public bap_tx_pdu_notifier
  {
  public:
    explicit bap_tx_dispatcher(du_ue_manager& ue_mng_) :
      ue_mng(ue_mng_), alive(std::make_shared<std::atomic<bool>>(true))
    {
    }

    void stop() { alive->store(false, std::memory_order_release); }

    void on_new_pdu(bap_address_t next_hop, bh_rlc_channel_id_t egress_ch, byte_buffer pdu) override
    {
      if (!alive->load(std::memory_order_acquire)) {
        return;
      }
      std::optional<du_ue_manager::bh_tx_dispatch_target> target =
          ue_mng.resolve_bh_tx_target(next_hop, egress_ch);
      if (!target.has_value()) {
        if (auto* transit = ue_mng.inter_du_handler.load(std::memory_order_acquire);
            transit != nullptr && transit->send_inter_du_bap_pdu(next_hop, egress_ch, pdu)) {
          return;
        }
        (void)ue_mng.forward_ul_ipc_transit(next_hop, egress_ch, pdu);
        return;
      }
      if (!is_du_ue_index_valid(target->ue_idx) || target->slot == nullptr) {
        return;
      }
      const du_ue_index_t       ue_idx    = target->ue_idx;
      const bh_rlc_channel_id_t actual_ch = target->ch_id;
      if (!ue_mng.cfg.services.ue_execs.ctrl_executor(ue_idx).execute(
              [token = alive, slot = std::move(target->slot), next_hop, actual_ch, pdu = std::move(pdu)]() mutable {
                if (!token->load(std::memory_order_acquire)) {
                  return;
                }
                std::lock_guard<std::mutex> lk(slot->tx_mutex);
                if (slot->active && slot->tx_notif != nullptr) {
                  slot->tx_notif->on_new_pdu(next_hop, actual_ch, std::move(pdu));
                }
              })) {
        ue_mng.logger.warning(
            "ue={}: Dropped BAP TX PDU for bh_ch={}. Cause: UE ctrl executor full.", ue_idx, actual_ch.value());
      }
    }

  private:
    du_ue_manager&                ue_mng;
    std::shared_ptr<std::atomic<bool>> alive;
  } tx;
};

du_ue_manager::du_ue_manager(du_manager_params&              cfg_,
                             const du_manager_mem_resources& mem_resources_,
                             du_ran_resource_manager&        cell_res_alloc_,
                             const du_cell_manager&          cell_mng_,
                             du_procedure_metrics_collector& metrics_) :
  cfg(cfg_),
  mem_resources(mem_resources_),
  cell_res_alloc(cell_res_alloc_),
  cell_mng(cell_mng_),
  metrics(metrics_),
  logger(ocudulog::fetch_basic_logger("DU-MNG")),
  f1u_teid_pool(cfg.f1u.f1u_teid_allocator),
  ipc_client(cfg.iab_ipc_client),
  bap_fc_timer(cfg.services.timers.create_unique_timer(cfg.services.du_mng_exec))
{
  // Initialize a control loop for all UE indexes.
  const size_t max_number_of_pending_procedures = 16U;
  for (size_t i = 0; i != MAX_NOF_DU_UES; ++i) {
    ue_ctrl_loop.emplace(i, max_number_of_pending_procedures);
  }

  if (cfg.ran.iab.role != du_iab_role::access_du) {
    local_bap_address = static_cast<uint16_t>(cfg.ran.iab.bap_address & 0x3ffU);
    (void)get_bap_entity();
  }
}

du_ue_index_t du_ue_manager::find_unused_du_ue_index()
{
  // Search unallocated UE index with no pending events.
  for (size_t i = 0; i < ue_ctrl_loop.size(); ++i) {
    du_ue_index_t ue_index = to_du_ue_index(i);
    if (not ue_db.contains(ue_index) and ue_ctrl_loop[ue_index].empty()) {
      return ue_index;
    }
  }
  return INVALID_DU_UE_INDEX;
}

void du_ue_manager::handle_ue_create_request(const ul_ccch_indication_message& msg)
{
  du_ue_index_t ue_idx_candidate = find_unused_du_ue_index();
  if (ue_idx_candidate == INVALID_DU_UE_INDEX) {
    logger.warning("No available UE index for UE creation");
    return;
  }
  if (stop_accepting_ues) {
    logger.info("rnti={}: UL-CCCH indication dropped. Caused: The DU is being shut down.", msg.tc_rnti);
    return;
  }
  if (not cell_mng.is_cell_active(msg.cell_index)) {
    // Note: The MAC would reject the UE creation, as the cell is being stopped.
    logger.info(
        "cell={} rnti={}: UL-CCCH indication dropped. Caused: The cell is not active.", msg.cell_index, msg.tc_rnti);
    return;
  }

  // Enqueue UE creation procedure
  ue_ctrl_loop[ue_idx_candidate].schedule<ue_creation_procedure>(du_ue_creation_request{ue_idx_candidate,
                                                                                        msg.cell_index,
                                                                                        msg.tc_rnti,
                                                                                        msg.subpdu.copy(),
                                                                                        msg.msg3_mac_ces,
                                                                                        msg.slot_rx,
                                                                                        msg.is_redcap},
                                                                 *this,
                                                                 cfg,
                                                                 mem_resources,
                                                                 cell_res_alloc,
                                                                 metrics);
}

async_task<f1ap_ue_context_creation_response>
du_ue_manager::handle_ue_create_request(const f1ap_ue_context_creation_request& req)
{
  ocudu_assert(req.ue_index != INVALID_DU_UE_INDEX, "Invalid DU UE index");
  ocudu_assert(not ue_db.contains(req.ue_index), "Creating a ue={} but it already exists", req.ue_index);
  if (stop_accepting_ues) {
    logger.info("ue={}: UE creation request ignored. Caused: The DU is being shut down.", req.ue_index);
    return launch_no_op_task(f1ap_ue_context_creation_response{false, rnti_t::INVALID_RNTI});
  }

  // Initiate UE creation procedure and respond back to F1AP with allocated C-RNTI.
  return launch_async([this, req](coro_context<async_task<f1ap_ue_context_creation_response>>& ctx) {
    CORO_BEGIN(ctx);

    CORO_AWAIT(launch_async<ue_creation_procedure>(
        du_ue_creation_request{req.ue_index, req.pcell_index, rnti_t::INVALID_RNTI, {}},
        *this,
        cfg,
        mem_resources,
        cell_res_alloc,
        metrics));

    bool result = ue_db.contains(req.ue_index);
    CORO_RETURN(f1ap_ue_context_creation_response{result, result ? find_ue(req.ue_index)->rnti : rnti_t::INVALID_RNTI});
  });
}

async_task<f1ap_ue_context_update_response>
du_ue_manager::handle_ue_config_request(const f1ap_ue_context_update_request& req)
{
  if (req.bh_chs_to_setup.empty() && req.bh_chs_to_mod.empty() && req.bh_chs_to_rem.empty() &&
      !req.cfg_bap_address.has_value()) {
    return launch_async<ue_configuration_procedure>(req, *this, cell_mng, cfg, mem_resources);
  }
  return launch_async([this, req, resp = f1ap_ue_context_update_response{}](
                          coro_context<async_task<f1ap_ue_context_update_response>>& ctx) mutable {
    CORO_BEGIN(ctx);
    CORO_AWAIT_VALUE(resp, launch_async<ue_configuration_procedure>(req, *this, cell_mng, cfg, mem_resources));
    sync_ue_bh_peers(req.ue_index);
    CORO_RETURN(resp);
  });
}

async_task<void> du_ue_manager::handle_ue_delete_request(const f1ap_ue_delete_request& req)
{
  // Enqueue UE deletion procedure
  return launch_async<ue_deletion_procedure>(req.ue_index, *this, cfg, req.ran_resource_release_timeout);
}

async_task<void> du_ue_manager::handle_ue_drb_deactivation_request(du_ue_index_t ue_index)
{
  if (not ue_db.contains(ue_index)) {
    logger.warning("ue={}: UE DRB deactivation request for inexistent UE index", ue_index);
    return launch_no_op_task();
  }
  return ue_db[ue_index].handle_activity_stop_request(false);
}

void du_ue_manager::handle_reestablishment_request(du_ue_index_t new_ue_index, du_ue_index_t old_ue_index)
{
  ocudu_assert(ue_db.contains(new_ue_index), "Invalid UE index={}", new_ue_index);
  auto* old_ue_it = find_ue(old_ue_index);
  ocudu_assert(old_ue_it != nullptr, "Invalid UE index={}", old_ue_index);
  auto& new_ue = ue_db[new_ue_index];

  // Retrieve the old UE context for the RRC connection reestablishment procedure, as defined in TS 38.473, 8.4.2.2 and
  // TS 38.401.
  new_ue.reestablished_cfg_pending = std::make_unique<du_ue_resource_config>(old_ue_it->resources.value());
  if (old_ue_it->resources.get_ue_capabilities().has_value()) {
    new_ue.reestablished_ue_caps_summary =
        std::make_unique<ue_capability_summary>(*old_ue_it->resources.get_ue_capabilities());
  }

  // Delete the old UE context.
  schedule_async_task(old_ue_index, handle_ue_delete_request(f1ap_ue_delete_request{old_ue_index}));
}

void du_ue_manager::handle_ue_config_applied(du_ue_index_t ue_index)
{
  ocudu_assert(ue_db.contains(ue_index), "Invalid UE index={}", ue_index);

  // Notify UE resource configurator of config completion.
  ue_db[ue_index].resources.handle_ue_config_applied();

  // Forward configuration to MAC.
  cfg.mac.mgr.get_ue_configurator().handle_ue_config_applied(ue_index);
}

async_task<du_mac_sched_control_config_response>
du_ue_manager::handle_ue_config_request(const du_mac_sched_control_config& req)
{
  return launch_async<du_ue_ric_configuration_procedure>(req, *this, cfg);
}

async_task<void> du_ue_manager::stop()
{
  stop_bap_tun_bridge();

  // Note: We cannot rely on the clean removal of UEs, as at the time the stop() is called, the lower layers may have
  // already stopped, and no lower-layer indications are arriving.
  if (stop_accepting_ues) {
    return launch_no_op_task();
  }
  stop_accepting_ues = true;

  auto ue_it = ue_db.begin();
  return launch_async([this, ue_it, proc_logger = du_procedure_logger{logger, "DU UE Manager stop"}](
                          coro_context<async_task<void>>& ctx) mutable {
    CORO_BEGIN(ctx);

    proc_logger.log_proc_started();

    // Disconnect notifiers of all UEs bearers from within the ue_executors context.
    for (ue_it = ue_db.begin(); ue_it != ue_db.end(); ++ue_it) {
      CORO_AWAIT(ue_it->handle_activity_stop_request(true));
    }

    proc_logger.log_progress("All UEs are disconnected");

    // Cancel all pending procedures.
    for (ue_it = ue_db.begin(); ue_it != ue_db.end(); ++ue_it) {
      eager_async_task<void> ctrl_loop = ue_ctrl_loop[ue_it->ue_index].request_stop();

      // destroy ctrl_loop by letting it go out of scope.
    }

    proc_logger.log_progress("All UE procedures are interrupted");

    proc_logger.log_proc_completed();

    CORO_RETURN();
  });
}

du_ue* du_ue_manager::find_ue(du_ue_index_t ue_index)
{
  ocudu_assert(is_du_ue_index_valid(ue_index), "Invalid ue index={}", ue_index);
  return ue_db.contains(ue_index) ? &ue_db[ue_index] : nullptr;
}
const du_ue* du_ue_manager::find_ue(du_ue_index_t ue_index) const
{
  ocudu_assert(is_du_ue_index_valid(ue_index), "Invalid ue index={}", ue_index);
  return ue_db.contains(ue_index) ? &ue_db[ue_index] : nullptr;
}

du_ue* du_ue_manager::find_rnti(rnti_t rnti)
{
  auto it = rnti_to_ue_index.find(rnti);
  ocudu_assert(ue_db.contains(it->second), "Detected invalid container state for rnti={}", rnti);
  return it != rnti_to_ue_index.end() ? &ue_db[it->second] : nullptr;
}

du_ue* du_ue_manager::find_f1ap_ue_id(gnb_du_ue_f1ap_id_t f1ap_ue_id)
{
  for (auto& ue : ue_db) {
    if (ue.f1ap_ue_id == f1ap_ue_id) {
      return &ue;
    }
  }
  return nullptr;
}

expected<du_ue*, std::string> du_ue_manager::add_ue(const du_ue_context&         ue_ctx,
                                                    ue_ran_resource_configurator ue_ran_res)
{
  if (not is_du_ue_index_valid(ue_ctx.ue_index) or
      (not is_crnti(ue_ctx.rnti) and ue_ctx.rnti != rnti_t::INVALID_RNTI)) {
    // UE identifiers are invalid.
    return make_unexpected(std::string("Invalid UE identifiers"));
  }

  if (ue_db.contains(ue_ctx.ue_index) or (is_crnti(ue_ctx.rnti) and rnti_to_ue_index.count(ue_ctx.rnti) > 0)) {
    // UE already existed with same ue_index or C-RNTI.
    return make_unexpected(std::string("UE already existed with same ue_index or C-RNTI"));
  }

  // Create UE context object
  du_ue_index_t ue_index = ue_ctx.ue_index;
  ue_db.emplace(ue_index, ue_ctx, *this, cfg, std::move(ue_ran_res));
  auto& u = ue_db[ue_index];

  // Update RNTI -> UE index map
  if (u.rnti != rnti_t::INVALID_RNTI) {
    rnti_to_ue_index.insert(std::make_pair(u.rnti, ue_index));
  }

  return &u;
}

void du_ue_manager::remove_ue(du_ue_index_t ue_index)
{
  ocudu_assert(is_du_ue_index_valid(ue_index), "Invalid ue index={}", ue_index);
  ocudu_assert(ue_db.contains(ue_index), "ue={}: Remove UE called for inexistent UE", ue_index);
  logger.debug("ue={}: Removing UE context", ue_index);

  // Unbind any BH-RLC peer mappings before destroying UE context.
  unbind_ue_bh_peers(ue_index);

  // Erase synchronously so ue_db/find_ue reflect the removal immediately.
  rnti_to_ue_index.erase(ue_db[ue_index].rnti);
  ue_db.erase(ue_index);

  // Drop anything else still queued against this now-removed UE.
  ue_ctrl_loop[ue_index].clear_pending_tasks();
  logger.debug("ue={}: Freed UE context", ue_index);
}

void du_ue_manager::update_crnti(du_ue_index_t ue_index, rnti_t crnti)
{
  ocudu_assert(is_du_ue_index_valid(ue_index), "Invalid ue index={}", ue_index);
  ocudu_assert(is_crnti(crnti), "Invalid c-rnti={}", crnti);
  ocudu_assert(ue_db.contains(ue_index), "Update C-RNTI called for inexistent ueId={}", ue_index);
  du_ue& u = ue_db[ue_index];

  if (u.rnti == crnti) {
    // No change.
    return;
  }

  // Update RNTI -> UE index map
  rnti_to_ue_index.erase(u.rnti);
  rnti_to_ue_index.insert(std::make_pair(crnti, ue_index));

  // Update UE context with new C-RNTI.
  u.rnti = crnti;
}

void du_ue_manager::set_bap_address(uint16_t bap_address)
{
  const uint16_t masked = static_cast<uint16_t>(bap_address & 0x3ffU);
  local_bap_address.store(masked, std::memory_order_release);
  if (bap_ent != nullptr) {
    bap_entity_config_t cfg_upd = bap_ent->config();
    cfg_upd.local_bap_address   = bap_address_t{masked};
    bap_ent->configure(cfg_upd);
  }
}

bap_entity* du_ue_manager::get_bap_entity()
{
  if (bap_ent == nullptr) {
    bap_notifiers = std::make_unique<du_bap_notifiers>(*this);
    if (tun_bridge != nullptr) {
      bap_notifiers->rx.connect(tun_bridge);
    }
    bap_entity_config_t bap_cfg{};
    bap_cfg.local_bap_address = bap_address_t{local_bap_address.load(std::memory_order_acquire)};
    bap_cfg.role = (cfg.ran.iab.role == du_iab_role::donor_du) ? bap_node_role_t::donor_du : bap_node_role_t::iab_du;
    bap_cfg.fc_feedback_type      = bap_fc_feedback_type_t::both;
    bap_cfg.fc_feedback_period_ms = 20;
    bap_ent                       = std::make_unique<bap_entity>(bap_cfg, bap_notifiers->rx, bap_notifiers->tx);
    start_bap_fc_timer();
  }
  return bap_ent.get();
}

void du_ue_manager::start_bap_fc_timer()
{
  if (bap_ent == nullptr || !bap_fc_timer.is_valid()) {
    return;
  }
  const uint32_t period_ms = bap_ent->config().fc_feedback_period_ms;
  if (period_ms == 0 || bap_ent->config().fc_feedback_type == bap_fc_feedback_type_t::none) {
    return;
  }
  bap_fc_timer_active.store(true, std::memory_order_release);
  bap_fc_timer.set(std::chrono::milliseconds{period_ms}, [this]() { on_bap_fc_timer_tick(); });
  bap_fc_timer.run();
}

void du_ue_manager::on_bap_fc_timer_tick()
{
  if (!bap_fc_timer_active.load(std::memory_order_acquire) || bap_ent == nullptr) {
    return;
  }
  const uint64_t now_ms = static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count());
  bap_ent->on_timer_tick_ms(now_ms);
  const bap_entity_config_t bap_cfg = bap_ent->config();
  if (bap_fc_timer_active.load(std::memory_order_acquire) && bap_cfg.fc_feedback_period_ms > 0 &&
      bap_cfg.fc_feedback_type != bap_fc_feedback_type_t::none) {
    bap_fc_timer.set(std::chrono::milliseconds{bap_cfg.fc_feedback_period_ms}, [this]() { on_bap_fc_timer_tick(); });
    bap_fc_timer.run();
  }
}

void du_ue_manager::register_bap_tun_bridge(du_bap_tun_bridge* bridge)
{
  tun_bridge = bridge;
  if (bap_notifiers != nullptr) {
    bap_notifiers->rx.connect(bridge);
  }
}

void du_ue_manager::stop_bap_tun_bridge()
{
  bap_fc_timer_active.store(false, std::memory_order_release);
  if (bap_fc_timer.is_valid()) {
    bap_fc_timer.stop();
  }
  if (bap_notifiers != nullptr) {
    bap_notifiers->rx.disconnect();
    bap_notifiers->tx.stop();
  }
  ipc_client.store(nullptr, std::memory_order_release);
  inter_du_handler.store(nullptr, std::memory_order_release);
  {
    std::lock_guard<std::mutex> lock(ipc_hook_mutex);
    ul_ipc_transit_sink      = {};
    ul_bh_non_up_map_handler = {};
  }
  if (tun_bridge != nullptr) {
    tun_bridge->stop();
  }
}

void du_ue_manager::register_iab_ipc_client(du_iab_ipc_client* client)
{
  ipc_client.store(client, std::memory_order_release);
}

void du_ue_manager::handle_child_ul_bsr_trigger(uint8_t lcg_id, uint32_t buffer_bytes, bool is_extended_lcg)
{
  if (!cfg.ran.iab.pre_bsr_enabled || buffer_bytes == 0) {
    return;
  }
  if (cfg.ran.iab.role != du_iab_role::iab_du && cfg.ran.iab.role != du_iab_role::miab_du) {
    return;
  }
  du_iab_ipc_client* client = ipc_client.load(std::memory_order_acquire);
  if (client == nullptr) {
    return;
  }
  iab_ipc_pre_bsr_trigger_t trig{};
  trig.lcg_id        = lcg_id;
  trig.pending_bytes = buffer_bytes;
  trig.reserved      = is_extended_lcg ? 1U : 0U;
  if (client->send_pre_bsr_trigger(trig)) {
    logger.debug("IAB Pre-emptive BSR trigger sent to MT (lcg={}, bytes={}, ext={})",
                 static_cast<unsigned>(lcg_id),
                 buffer_bytes,
                 is_extended_lcg);
  }
}

void du_ue_manager::register_ul_ipc_transit_sink(ul_ipc_transit_sink_t sink)
{
  std::lock_guard<std::mutex> lock(ipc_hook_mutex);
  ul_ipc_transit_sink = std::move(sink);
}

void du_ue_manager::register_ul_bh_non_up_traffic_map_handler(ul_bh_non_up_map_handler_t handler)
{
  std::lock_guard<std::mutex> lock(ipc_hook_mutex);
  ul_bh_non_up_map_handler = std::move(handler);
}

void du_ue_manager::apply_ul_bh_non_up_traffic_map(span<const f1ap_ul_bh_non_up_traffic_map_item> mappings)
{
  ul_bh_non_up_map_handler_t handler;
  {
    std::lock_guard<std::mutex> lock(ipc_hook_mutex);
    handler = ul_bh_non_up_map_handler;
  }
  if (handler) {
    handler(mappings);
  }
}

bool du_ue_manager::forward_ul_ipc_transit(bap_address_t       next_hop,
                                           bh_rlc_channel_id_t egress_ch,
                                           const byte_buffer&  pdu) const
{
  if (cfg.ran.iab.role != du_iab_role::iab_du && cfg.ran.iab.role != du_iab_role::miab_du) {
    return false;
  }
  if (pdu.empty() || pdu.length() > IAB_IPC_MAX_PDU_BYTES) {
    return false;
  }

  du_iab_ipc_client*    client = ipc_client.load(std::memory_order_acquire);
  ul_ipc_transit_sink_t sink;
  if (client == nullptr) {
    std::lock_guard<std::mutex> lock(ipc_hook_mutex);
    sink = ul_ipc_transit_sink;
    if (!sink) {
      return false;
    }
  }

  std::array<uint8_t, IAB_IPC_MAX_PDU_BYTES> linear_pdu{};
  size_t                                     offset = 0;
  for (span<const uint8_t> seg : pdu.segments()) {
    if (offset + seg.size() > linear_pdu.size()) {
      return false;
    }
    std::memcpy(linear_pdu.data() + offset, seg.data(), seg.size());
    offset += seg.size();
  }

  const uint16_t local_bap = local_bap_address.load(std::memory_order_acquire);
  if (client != nullptr) {
    return client->push_du_to_mt(local_bap,
                                 next_hop.value(),
                                 0,
                                 egress_ch.value(),
                                 IAB_SHM_FLAG_PRE_ROUTED,
                                 span<const uint8_t>(linear_pdu.data(), offset));
  }
  return sink(local_bap,
              next_hop.value(),
              0,
              egress_ch.value(),
              IAB_SHM_FLAG_PRE_ROUTED,
              span<const uint8_t>(linear_pdu.data(), offset));
}

void du_ue_manager::bind_bh_peer(bap_address_t peer_addr, bh_rlc_channel_id_t ch_id, du_ue_index_t ue_index)
{
  bap_tx_pdu_notifier* tx_notif = nullptr;
  if (is_du_ue_index_valid(ue_index)) {
    if (du_ue* ue = find_ue(ue_index)) {
      if (du_ue_bh_rlc_ch* ch = ue->bearers.find_bh_rlc_ch(ch_id); ch != nullptr && !ch->stopped) {
        tx_notif = &ch->connector.bap_tx_pdu_notif;
      }
    }
  }
  bind_bh_tx_target(ue_index, peer_addr, ch_id, tx_notif);
}

void du_ue_manager::bind_bh_tx_target(du_ue_index_t        ue_index,
                                      bap_address_t        peer_addr,
                                      bh_rlc_channel_id_t  ch_id,
                                      bap_tx_pdu_notifier* tx_notif)
{
  auto new_slot      = std::make_shared<bh_tx_target_slot>();
  new_slot->active   = true;
  new_slot->tx_notif = tx_notif;

  std::vector<std::shared_ptr<bh_tx_target_slot>> deactivated_slots;
  std::vector<bap_address_t>                      removed_peers;
  {
    std::lock_guard<std::mutex> lock(peer_map_mutex);
    for (auto it = bh_peer_bindings.begin(); it != bh_peer_bindings.end();) {
      if ((it->ue_index == ue_index && it->ch_id == ch_id) || (it->peer_addr == peer_addr && it->ch_id == ch_id)) {
        if (is_valid_bap_address(it->peer_addr) && it->peer_addr != peer_addr) {
          removed_peers.push_back(it->peer_addr);
        }
        if (it->slot != nullptr) {
          deactivated_slots.push_back(it->slot);
        }
        it = bh_peer_bindings.erase(it);
      } else {
        ++it;
      }
    }
    bh_peer_bindings.push_back(bh_peer_binding{peer_addr, ch_id, ue_index, false, std::move(new_slot)});

    for (auto it = removed_peers.begin(); it != removed_peers.end();) {
      const bool still_bound = std::any_of(bh_peer_bindings.begin(),
                                           bh_peer_bindings.end(),
                                           [&](const bh_peer_binding& b) { return b.peer_addr == *it; });
      if (still_bound) {
        it = removed_peers.erase(it);
      } else {
        ++it;
      }
    }
    publish_bh_tx_snapshot_locked();
  }

  for (const auto& old_slot : deactivated_slots) {
    std::lock_guard<std::mutex> tx_lk(old_slot->tx_mutex);
    old_slot->active   = false;
    old_slot->tx_notif = nullptr;
  }

  if (bap_ent != nullptr) {
    for (bap_address_t rem_peer : removed_peers) {
      (void)bap_ent->remove_child_peer(rem_peer);
      (void)bap_ent->remove_fc_peer(rem_peer);
    }
    if (is_valid_bap_address(peer_addr)) {
      (void)bap_ent->add_child_peer(peer_addr);
      (void)bap_ent->add_fc_peer(peer_addr);
    }
  }
}

void du_ue_manager::unbind_bh_peer(bap_address_t peer_addr, bh_rlc_channel_id_t ch_id)
{
  bool                                            peer_still_bound = false;
  std::vector<std::shared_ptr<bh_tx_target_slot>> deactivated_slots;
  {
    std::lock_guard<std::mutex> lock(peer_map_mutex);
    for (auto it = bh_peer_bindings.begin(); it != bh_peer_bindings.end();) {
      if (it->peer_addr == peer_addr && it->ch_id == ch_id) {
        if (it->slot != nullptr) {
          deactivated_slots.push_back(it->slot);
        }
        it = bh_peer_bindings.erase(it);
      } else {
        ++it;
      }
    }
    peer_still_bound = std::any_of(bh_peer_bindings.begin(), bh_peer_bindings.end(), [&](const bh_peer_binding& b) {
      return b.peer_addr == peer_addr;
    });
    publish_bh_tx_snapshot_locked();
  }
  for (const auto& slot : deactivated_slots) {
    std::lock_guard<std::mutex> tx_lk(slot->tx_mutex);
    slot->active   = false;
    slot->tx_notif = nullptr;
  }
  if (!peer_still_bound && bap_ent != nullptr && is_valid_bap_address(peer_addr)) {
    (void)bap_ent->remove_child_peer(peer_addr);
    (void)bap_ent->remove_fc_peer(peer_addr);
  }
}

void du_ue_manager::unbind_bh_tx_target(du_ue_index_t ue_index, bh_rlc_channel_id_t ch_id)
{
  std::vector<std::shared_ptr<bh_tx_target_slot>> deactivated_slots;
  std::vector<bap_address_t>                      removed_peers;
  {
    std::lock_guard<std::mutex> lock(peer_map_mutex);
    for (auto it = bh_peer_bindings.begin(); it != bh_peer_bindings.end();) {
      if (it->ue_index == ue_index && it->ch_id == ch_id) {
        if (is_valid_bap_address(it->peer_addr)) {
          removed_peers.push_back(it->peer_addr);
        }
        if (it->slot != nullptr) {
          deactivated_slots.push_back(it->slot);
        }
        it = bh_peer_bindings.erase(it);
      } else {
        ++it;
      }
    }
    for (auto it = removed_peers.begin(); it != removed_peers.end();) {
      const bool still_bound = std::any_of(bh_peer_bindings.begin(),
                                           bh_peer_bindings.end(),
                                           [&](const bh_peer_binding& b) { return b.peer_addr == *it; });
      if (still_bound) {
        it = removed_peers.erase(it);
      } else {
        ++it;
      }
    }
    publish_bh_tx_snapshot_locked();
  }
  for (const auto& slot : deactivated_slots) {
    std::lock_guard<std::mutex> tx_lk(slot->tx_mutex);
    slot->active   = false;
    slot->tx_notif = nullptr;
  }
  if (bap_ent != nullptr) {
    for (bap_address_t rem_peer : removed_peers) {
      (void)bap_ent->remove_child_peer(rem_peer);
      (void)bap_ent->remove_fc_peer(rem_peer);
    }
  }
}

void du_ue_manager::sync_ue_bh_peers(du_ue_index_t ue_index)
{
  du_ue* ue = find_ue(ue_index);
  if (ue == nullptr) {
    unbind_ue_bh_peers(ue_index);
    return;
  }

  std::vector<std::shared_ptr<bh_tx_target_slot>> deactivated_slots;
  std::vector<bap_address_t>                      removed_peers;
  {
    std::lock_guard<std::mutex>  lock(peer_map_mutex);
    std::vector<bh_peer_binding> existing_for_ue;
    for (auto it = bh_peer_bindings.begin(); it != bh_peer_bindings.end();) {
      if (it->ue_index == ue_index) {
        if (is_valid_bap_address(it->peer_addr)) {
          removed_peers.push_back(it->peer_addr);
        }
        existing_for_ue.push_back(std::move(*it));
        it = bh_peer_bindings.erase(it);
      } else {
        ++it;
      }
    }

    for (const auto& [ch_id, ch_ptr] : ue->bearers.bh_rlc_chs()) {
      (void)ch_id;
      if (ch_ptr != nullptr && !ch_ptr->stopped) {
        bap_tx_pdu_notifier*               tx_notif = &ch_ptr->connector.bap_tx_pdu_notif;
        std::shared_ptr<bh_tx_target_slot> slot;
        for (auto& prev : existing_for_ue) {
          if (prev.peer_addr == ch_ptr->peer_bap_addr && prev.ch_id == ch_ptr->bh_ch_id && prev.slot != nullptr &&
              prev.slot->tx_notif == tx_notif) {
            slot = std::move(prev.slot);
            break;
          }
        }
        if (slot == nullptr) {
          slot           = std::make_shared<bh_tx_target_slot>();
          slot->active   = true;
          slot->tx_notif = tx_notif;
        }
        bool is_ctrl_ch = false;
        if (auto cfg_it = ue->bh_rlc_configs.find(ch_ptr->bh_ch_id.value()); cfg_it != ue->bh_rlc_configs.end()) {
          is_ctrl_ch = cfg_it->second.bap_ctrl_pdu_ch;
        }
        bh_peer_bindings.push_back(
            bh_peer_binding{ch_ptr->peer_bap_addr, ch_ptr->bh_ch_id, ue_index, is_ctrl_ch, std::move(slot)});
      }
    }

    for (auto& prev : existing_for_ue) {
      if (prev.slot != nullptr) {
        deactivated_slots.push_back(std::move(prev.slot));
      }
    }

    for (auto it = removed_peers.begin(); it != removed_peers.end();) {
      const bool still_bound = std::any_of(
          bh_peer_bindings.begin(), bh_peer_bindings.end(), [&](const bh_peer_binding& b) { return b.peer_addr == *it; });
      if (still_bound) {
        it = removed_peers.erase(it);
      } else {
        ++it;
      }
    }
    publish_bh_tx_snapshot_locked();
  }

  for (const auto& slot : deactivated_slots) {
    std::lock_guard<std::mutex> tx_lk(slot->tx_mutex);
    slot->active   = false;
    slot->tx_notif = nullptr;
  }

  if (bap_ent != nullptr) {
    for (bap_address_t rem_peer : removed_peers) {
      (void)bap_ent->remove_child_peer(rem_peer);
      (void)bap_ent->remove_fc_peer(rem_peer);
    }
    for (const auto& [ch_id, ch_ptr] : ue->bearers.bh_rlc_chs()) {
      (void)ch_id;
      if (ch_ptr != nullptr && !ch_ptr->stopped && is_valid_bap_address(ch_ptr->peer_bap_addr)) {
        (void)bap_ent->add_child_peer(ch_ptr->peer_bap_addr);
        (void)bap_ent->add_fc_peer(ch_ptr->peer_bap_addr);
        (void)bap_ent->set_local_bh_rlc_avail_buf_kb(ch_ptr->bh_ch_id, 1024U);
      }
    }
  }
}

void du_ue_manager::unbind_ue_bh_peers(du_ue_index_t ue_index)
{
  std::vector<std::shared_ptr<bh_tx_target_slot>> deactivated_slots;
  std::vector<bap_address_t>                      removed_peers;
  {
    std::lock_guard<std::mutex> lock(peer_map_mutex);
    for (auto it = bh_peer_bindings.begin(); it != bh_peer_bindings.end();) {
      if (it->ue_index == ue_index) {
        if (is_valid_bap_address(it->peer_addr)) {
          removed_peers.push_back(it->peer_addr);
        }
        if (it->slot != nullptr) {
          deactivated_slots.push_back(it->slot);
        }
        it = bh_peer_bindings.erase(it);
      } else {
        ++it;
      }
    }
    for (auto it = removed_peers.begin(); it != removed_peers.end();) {
      const bool still_bound = std::any_of(
          bh_peer_bindings.begin(), bh_peer_bindings.end(), [&](const bh_peer_binding& b) { return b.peer_addr == *it; });
      if (still_bound) {
        it = removed_peers.erase(it);
      } else {
        ++it;
      }
    }
    publish_bh_tx_snapshot_locked();
  }

  for (const auto& slot : deactivated_slots) {
    std::lock_guard<std::mutex> tx_lk(slot->tx_mutex);
    slot->active   = false;
    slot->tx_notif = nullptr;
  }

  if (bap_ent != nullptr) {
    for (bap_address_t rem_peer : removed_peers) {
      (void)bap_ent->remove_child_peer(rem_peer);
      (void)bap_ent->remove_fc_peer(rem_peer);
    }
  }
}

void du_ue_manager::publish_bh_tx_snapshot_locked()
{
  const uint32_t cur  = bh_tx_active_snap.load(std::memory_order_relaxed) & 1U;
  const uint32_t next = 1U - cur;
  while (bh_tx_snap_readers[next].load(std::memory_order_acquire) != 0U) {
    std::this_thread::yield();
  }
  auto&        next_snap = bh_tx_snapshots[next];
  const size_t n         = std::min(bh_peer_bindings.size(), max_bh_tx_snapshot_entries);
  for (size_t i = 0; i != n; ++i) {
    next_snap.entries[i] = bh_peer_bindings[i];
  }
  for (size_t i = n; i < next_snap.count; ++i) {
    next_snap.entries[i].slot.reset();
  }
  next_snap.count = n;

  bh_tx_active_snap.store(next, std::memory_order_seq_cst);
  while (bh_tx_snap_readers[cur].load(std::memory_order_acquire) != 0U) {
    std::this_thread::yield();
  }
  auto& old_snap = bh_tx_snapshots[cur];
  for (size_t i = 0; i < old_snap.count; ++i) {
    old_snap.entries[i].slot.reset();
  }
  old_snap.count = 0;
}

std::optional<du_ue_manager::bh_tx_dispatch_target>
du_ue_manager::resolve_bh_tx_target(bap_address_t next_hop, bh_rlc_channel_id_t egress_ch) const noexcept
{
  uint32_t idx = 0U;
  for (;;) {
    idx = bh_tx_active_snap.load(std::memory_order_acquire) & 1U;
    bh_tx_snap_readers[idx].fetch_add(1U, std::memory_order_seq_cst);
    if ((bh_tx_active_snap.load(std::memory_order_seq_cst) & 1U) == idx) {
      break;
    }
    bh_tx_snap_readers[idx].fetch_sub(1U, std::memory_order_release);
  }
  struct reader_guard {
    std::atomic<uint32_t>& counter;
    ~reader_guard() { counter.fetch_sub(1U, std::memory_order_release); }
  } guard{bh_tx_snap_readers[idx]};

  const auto&  snap = bh_tx_snapshots[idx];
  const size_t n    = snap.count;
  // BAP Control PDUs use egress_ch == 0 (bap_ctrl_pdu_ch = 0). Resolve to an active DL BH-RLC binding
  // for next_hop (preferring explicit bap_ctrl_pdu_ch = true, else first active binding for next_hop).
  if (egress_ch == bh_rlc_channel_id_t{0}) {
    if (is_valid_bap_address(next_hop)) {
      for (size_t i = 0; i != n; ++i) {
        const auto& b = snap.entries[i];
        if (b.peer_addr == next_hop && b.ch_id == egress_ch) {
          return bh_tx_dispatch_target{b.ue_index, b.ch_id, b.slot};
        }
      }
      for (size_t i = 0; i != n; ++i) {
        const auto& b = snap.entries[i];
        if (b.peer_addr == next_hop && b.bap_ctrl_pdu_ch) {
          return bh_tx_dispatch_target{b.ue_index, b.ch_id, b.slot};
        }
      }
      for (size_t i = 0; i != n; ++i) {
        const auto& b = snap.entries[i];
        if (b.peer_addr == next_hop) {
          return bh_tx_dispatch_target{b.ue_index, b.ch_id, b.slot};
        }
      }
      return std::nullopt;
    }
    for (size_t i = 0; i != n; ++i) {
      const auto& b = snap.entries[i];
      if (b.ch_id == egress_ch && b.peer_addr == INVALID_BAP_ADDRESS) {
        return bh_tx_dispatch_target{b.ue_index, b.ch_id, b.slot};
      }
    }
    return std::nullopt;
  }

  // 1. Exact (next_hop, egress_ch) match.
  for (size_t i = 0; i != n; ++i) {
    const auto& b = snap.entries[i];
    if (b.peer_addr == next_hop && b.ch_id == egress_ch) {
      return bh_tx_dispatch_target{b.ue_index, b.ch_id, b.slot};
    }
  }
  // 2. Wildcard peer or invalid next_hop fallback.
  for (size_t i = 0; i != n; ++i) {
    const auto& b = snap.entries[i];
    if (b.ch_id == egress_ch && (next_hop == INVALID_BAP_ADDRESS || b.peer_addr == INVALID_BAP_ADDRESS)) {
      return bh_tx_dispatch_target{b.ue_index, b.ch_id, b.slot};
    }
  }
  return std::nullopt;
}

du_ue_manager::~du_ue_manager()
{
  stop_bap_tun_bridge();
}
