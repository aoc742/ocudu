// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "cell_scheduler.h"

using namespace ocudu;

namespace {

antijam_config make_initial_antijam_config(const scheduler_expert_config& sched_cfg)
{
  antijam_config cfg;
  if (not sched_cfg.antijam_enabled) {
    cfg.mode = antijam_mode::disabled;
  }
  return cfg;
}

} // namespace

cell_scheduler::cell_scheduler(const scheduler_expert_config&                  sched_cfg,
                               const sched_cell_configuration_request_message& msg,
                               const cell_configuration&                       cell_cfg_,
                               ue_scheduler&                                   ue_sched_,
                               emcon_controller*                               emcon_ctrl_) :
  cell_cfg(cell_cfg_),
  res_grid(cell_cfg),
  event_logger(cell_cfg.cell_index, cell_cfg.params.pci),
  metrics(cell_cfg, msg.metrics),
  result_logger(sched_cfg.log_broadcast_messages, cell_cfg.params.pci),
  cell_tracer(schedtrace::create_cell_tracer(cell_cfg)),
  logger(ocudulog::fetch_basic_logger("SCHED")),
  ssb_sch(cell_cfg, emcon_ctrl_),
  pdcch_sch(cell_cfg),
  si_sch(cell_cfg, pdcch_sch, msg),
  csi_sch(cell_cfg),
  prs_sch(cell_cfg),
  pucch_alloc(cell_cfg, sched_cfg.ue.max_pucchs_per_slot, sched_cfg.ue.max_ul_grants_per_slot),
  uci_alloc(cell_cfg, pucch_alloc),
  ra_ue_repo(cell_cfg, logger),
  ue_cell_db(cell_cfg, &metrics),
  ra_sch(cell_cfg, pdcch_sch, pucch_alloc, uci_alloc, ra_ue_repo, ue_cell_db, event_logger, metrics),
  prach_sch(cell_cfg),
  // The SRS allocator is only used if srs_prohibit_time is set.
  srs_alloc(cell_cfg, sched_cfg.ue.srs_prohibit_time),
  srs_sch(cell_cfg, ue_cell_db),
  uci_sch(cell_cfg, uci_alloc, ue_cell_db),
  uci_sel(uci_timeout_fwd,
          uci_indication_selector::DEFAULT_ACK_TIMEOUT_SLOTS,
          MAX_PUCCH_PDUS_PER_SLOT,
          cell_cfg.max_nof_ue_contexts,
          sched_cfg.ue.pucch_sinr_threshold_dB),
  pg_sch(cell_cfg, pdcch_sch),
  // Note: Created before the event manager, which dispatches to the handler that it owns.
  ue_sched(ue_sched_.add_cell(ue_cell_scheduler_creation_request{msg.cell_index,
                                                                 &pdcch_sch,
                                                                 &pucch_alloc,
                                                                 &uci_alloc,
                                                                 &srs_alloc,
                                                                 &srs_sch,
                                                                 &uci_sch,
                                                                 &res_grid,
                                                                 &metrics,
                                                                 &event_logger,
                                                                 &ra_ue_repo,
                                                                 &ue_cell_db})),
  ev_mng(cell_cfg,
         res_grid,
         ue_cell_db,
         si_sch,
         pg_sch,
         ra_sch,
         srs_sch,
         ue_sched->get_event_handler(),
         ra_ue_repo,
         uci_sel,
         metrics,
         event_logger,
         *cell_tracer,
         logger),
  antijam_ctrl(cell_cfg, make_initial_antijam_config(sched_cfg)),
  emcon_ctrl(emcon_ctrl_)
{
  // The event manager consumes the UCI timeouts detected by the UCI indication handler.
  uci_timeout_fwd.connect(ev_mng);
  if (emcon_ctrl != nullptr) {
    si_sch.set_emcon_controller(emcon_ctrl);
  }
}

void cell_scheduler::handle_pws_si_update_request(const pws_si_scheduling_update_request& msg)
{
  ev_mng.handle_pws_si_update_request(msg);
}

void cell_scheduler::handle_si_update_request(const si_scheduling_update_request& msg)
{
  ev_mng.handle_si_update_request(msg);
}

void cell_scheduler::handle_slice_reconfiguration_request(const du_cell_slice_reconfig_request& slice_reconf_req)
{
  ev_mng.handle_slice_reconfiguration_request(slice_reconf_req);
}

void cell_scheduler::handle_iab_hsna_config_update(const sched_cell_iab_hsna_update& update)
{
  logger.info("cell={}: Applied IAB TDD H/S/NA config (enabled={}, period_slots={}, nof_slots={}, dci_2_5={}, "
              "ai_rnti={}, ai_idx={})",
              cell_cfg.cell_index,
              update.enabled,
              update.period_slots,
              update.slots.size(),
              update.dci_2_5_cfg.enabled,
              update.dci_2_5_cfg.ai_rnti,
              update.dci_2_5_cfg.active_ai_index);
}

void cell_scheduler::handle_antijam_notch_command(const antijam_notch_command& cmd)
{
  antijam_ctrl.handle_notch_command(cmd);
}

antijam_status cell_scheduler::get_antijam_status() const
{
  return antijam_ctrl.get_status();
}

expected<escape_channel_entry, std::string>
cell_scheduler::trigger_antijam_escape(const antijam_escape_command& cmd)
{
  return antijam_ctrl.trigger_escape(cmd);
}

expected<sync_hop_status, std::string> cell_scheduler::schedule_sync_hop(const sync_hop_request& req)
{
  return antijam_ctrl.schedule_sync_hop(req);
}

sync_hop_status cell_scheduler::get_sync_hop_status() const
{
  return antijam_ctrl.get_sync_hop_status();
}

expected<sync_hop_status, std::string> cell_scheduler::abort_sync_hop(std::string_view reason)
{
  return antijam_ctrl.abort_sync_hop(reason);
}

void cell_scheduler::handle_ul_prb_interference_report(slot_point sl_rx, span<const float> prb_power_dbm)
{
  antijam_ctrl.enqueue_ul_prb_power(sl_rx, prb_power_dbm);
}

void cell_scheduler::configure_antijam(const antijam_config& cfg)
{
  antijam_ctrl.reconfigure(cfg);
}

void cell_scheduler::set_antijam_retune_callback(escape_channel_controller::retune_callback_t cb)
{
  antijam_ctrl.set_retune_callback(std::move(cb));
}

void cell_scheduler::handle_crc_indication(const ul_crc_indication& crc_ind)
{
  // Feed PUSCH CRC outcomes into the anti-jam monitor via lock-free queue.
  antijam_ctrl.enqueue_crc_indication(crc_ind);

  // The cell event manager selects the CRCs of the RA procedure and those of the UEs of this cell.
  ev_mng.handle_crc_indication(crc_ind);
}

sched_slot_result_reader cell_scheduler::run_slot(slot_point_extended sl_tx_ext)
{
  // Mark the start of the slot.
  slot_point sl_tx         = sl_tx_ext.without_hyper_sfn();
  auto       slot_start_tp = std::chrono::steady_clock::now();

  // If there are skipped slots, handle them. Otherwise, the cell grid and cached results are not correctly cleared.
  if (OCUDU_LIKELY(res_grid.slot_tx().valid())) {
    while (OCUDU_UNLIKELY(res_grid.slot_tx() + 1 != sl_tx)) {
      const slot_point skipped_slot = res_grid.slot_tx() + 1;
      logger.info("cell={}: Detected skipped slot={}.", cell_cfg.cell_index, skipped_slot);

      // Account for the skipped slot in the metrics.
      metrics.handle_skipped_slot(sl_tx_ext - static_cast<uint32_t>(sl_tx - skipped_slot));

      reset_resource_grid(skipped_slot);
    }
  } else {
    if (OCUDU_UNLIKELY(not active)) {
      // Implicitly activate cell on slot_indication.
      start();
    }
  }

  // > Start with clearing old allocations from the grid.
  reset_resource_grid(sl_tx);

  // > Process the events pending for this cell.
  ev_mng.run_slot(sl_tx);

  // > Propagate any updated stealth UL power control parameters to active and newly attached UEs.
  if (emcon_ctrl != nullptr) {
    const uint64_t stealth_ver = emcon_ctrl->get_stealth_config_version();
    if (OCUDU_UNLIKELY(stealth_ver != applied_stealth_version)) {
      ue_cell_db.apply_stealth_power_control(emcon_ctrl->get_ul_sinr_backoff_db(), emcon_ctrl->get_ul_power_cap_db());
      applied_stealth_version = stealth_ver;
    }
  }

  // > Apply anti-jam PRB notching, EW link adaptation, and escape-channel tracking before scheduling grants.
  antijam_ctrl.run_slot(sl_tx, res_grid, ue_cell_db);

  if (OCUDU_UNLIKELY(emcon_ctrl != nullptr && emcon_ctrl->is_rx_only_silent())) {
    if (!was_emcon_silent) {
      // Flush pre-scheduled DL lookahead slots so zero DL grants leak after entering EMCON silence.
      for (unsigned i = 0; i <= res_grid.max_dl_slot_alloc_delay; ++i) {
        res_grid[i].clear();
        res_grid[i].result_builder().set_success(true);
      }
      was_emcon_silent = true;
    }
    emcon_ctrl->record_suppressed_slot();
    // Run SSB and SI schedulers in suppression mode to account for suppressed broadcast occasions.
    ssb_sch.run_slot(res_grid, sl_tx);
    si_sch.run_slot(res_grid, sl_tx_ext.hyper_sfn());
    // Keep passive UL PRACH receive occasions active while preserving UE contexts during holdover.
    prach_sch.run_slot(res_grid);
  } else {
    was_emcon_silent = false;

    // > SSB scheduling.
    ssb_sch.run_slot(res_grid, sl_tx);

    // > Schedule CSI-RS.
    csi_sch.run_slot(res_grid[0]);

    // > Schedule DL-PRS.
    prs_sch.run_slot(res_grid);

    // > Schedule SIB1 and SI-message signalling.
    si_sch.run_slot(res_grid, sl_tx_ext.hyper_sfn());

    // > Schedule PRACH PDUs.
    prach_sch.run_slot(res_grid);

    // > Schedule RARs and Msg3.
    ra_sch.run_slot(res_grid);

    // > Schedule Paging.
    pg_sch.run_slot(res_grid, sl_tx_ext.hyper_sfn());

    // > Schedule the periodic UCI (SR and CSI) before any UL grant.
    uci_sch.run_slot(res_grid);

    // > Schedule the periodic SRS before any UE grant.
    srs_sch.run_slot(res_grid);

    // > Schedule IAB DCI Format 2_5 (AI-RNTI) availability indication on CSS.
    schedule_iab_dci_2_5(sl_tx);

    // > Schedule UE DL and UL data.
    ue_sched->run_slot(sl_tx);
  }

  // > Update the UCI indication handler with the UCI grants of the finished slot.
  const auto slot_result = res_grid[0].result_reader();
  uci_sel.handle_result(sl_tx, slot_result);

  // > Mark stop of the slot processing
  auto slot_stop_tp = std::chrono::steady_clock::now();
  auto slot_dur     = std::chrono::duration_cast<std::chrono::microseconds>(slot_stop_tp - slot_start_tp);

  // > Log processed events.
  event_logger.log();

  // > Log the scheduler results.
  result_logger.on_scheduler_result(slot_result, slot_dur);
  cell_tracer->on_scheduler_result(sl_tx, slot_result, slot_dur);

  // > Push the scheduler results to the metrics handler.
  metrics.push_result(sl_tx_ext, slot_result, slot_dur);

  return slot_result;
}

void cell_scheduler::handle_error_indication(slot_point sl_tx, scheduler_slot_handler::error_outcome event)
{
  ev_mng.handle_error_indication(sl_tx, event);
}

void cell_scheduler::reset_resource_grid(slot_point sl_tx)
{
  // Reset cell resource grid.
  res_grid.slot_indication(sl_tx);

  // Reset PDCCH slot context.
  pdcch_sch.slot_indication(sl_tx);

  // Reset PUCCH slot context.
  pucch_alloc.slot_indication(sl_tx);

  // Reset UCI slot context.
  uci_alloc.slot_indication(sl_tx);

  // Reset SRS slot context.
  srs_alloc.slot_indication(sl_tx);
}

void cell_scheduler::start()
{
  if (active) {
    return;
  }
  active = true;
  logger.info("cell={}: Cell scheduling was activated.", cell_cfg.cell_index);

  ev_mng.start();
  ue_sched->start();
}

void cell_scheduler::stop()
{
  // From this point onwards, no slot indications are expected until the cell is reenabled.

  if (not active) {
    // Do nothing.
    return;
  }
  active = false;
  logger.info("cell={}: Cell scheduling was deactivated.", cell_cfg.cell_index);

  // Halt any pending events associated with this cell.
  ev_mng.stop();

  // Stop sub-schedulers.
  ssb_sch.stop();
  prs_sch.stop();
  si_sch.stop();
  prach_sch.stop();
  ra_sch.stop();
  pg_sch.stop();
  ue_sched->stop();
  srs_sch.stop();
  uci_sch.stop();

  // Reset resource grid and sub-allocators.
  antijam_ctrl.stop();
  res_grid.stop();
  pdcch_sch.stop();
  pucch_alloc.stop();
  uci_alloc.stop();

  // Report last metrics.
  metrics.handle_cell_deactivation();
}

void cell_scheduler::schedule_iab_dci_2_5(slot_point sl_tx)
{
  const auto& hsna_cfg = cell_cfg.get_iab_hsna_config();
  const auto& dci_cfg  = hsna_cfg.dci_2_5_cfg;
  if (not dci_cfg.enabled) {
    return;
  }
  if (not cell_cfg.is_dl_enabled(sl_tx)) {
    return;
  }
  const uint32_t period = std::max<uint32_t>(1U, dci_cfg.period_slots);
  const uint32_t offset = dci_cfg.slot_offset % period;
  if ((sl_tx.count() % period) != offset) {
    return;
  }

  // Pick configured CSS (or fallback to an active CSS with candidates).
  const auto& common_spaces = cell_cfg.params.dl_cfg_common.init_dl_bwp.pdcch_common.search_spaces;
  const search_space_configuration* selected_ss = nullptr;
  for (const auto& ss : common_spaces) {
    if (ss.is_common_search_space() and ss.get_id() == dci_cfg.ss_id) {
      selected_ss = &ss;
      break;
    }
  }
  if (selected_ss == nullptr) {
    for (const auto& ss : common_spaces) {
      if (ss.is_common_search_space()) {
        selected_ss = &ss;
        break;
      }
    }
  }
  if (selected_ss == nullptr) {
    return;
  }

  aggregation_level aggr_lvl = dci_cfg.aggr_lvl;
  const auto&       nof_cands = selected_ss->get_nof_candidates();
  if (nof_cands[to_aggregation_level_index(aggr_lvl)] == 0) {
    bool found = false;
    for (unsigned lidx = 0; lidx != NOF_AGGREGATION_LEVELS; ++lidx) {
      if (nof_cands[lidx] > 0) {
        aggr_lvl = aggregation_index_to_level(lidx);
        found    = true;
        break;
      }
    }
    if (not found) {
      return;
    }
  }

  pdcch_dl_information* pdcch = pdcch_sch.alloc_dl_pdcch_common(
      res_grid[0], dci_cfg.ai_rnti, selected_ss->get_id(), aggr_lvl, std::nullopt);
  if (pdcch == nullptr) {
    return;
  }

  pdcch->ctx.context.dci_format      = "2_5";
  dci_2_5_ai_rnti_configuration& dci25 = pdcch->dci.set_ai_rnti_f2_5();
  dci25.payload_size_bits            = dci_cfg.payload_size_bits;
  dci25.ai_field_width_bits          = dci_cfg.field_width_bits;
  dci25.ai_indices.push_back(dci_cfg.active_ai_index);

  logger.info("cell={} slot={}: Scheduled DCI 2_5 (AI-RNTI={}, AI_idx={}, size={} bits)",
              cell_cfg.cell_index,
              sl_tx,
              dci_cfg.ai_rnti,
              dci_cfg.active_ai_index,
              dci_cfg.payload_size_bits);
}
