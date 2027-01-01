// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "antijam_controller.h"
#include "ocudu/ran/ssb/ssb_mapping.h"
#include <algorithm>
#include <type_traits>

using namespace ocudu;

static_assert(std::is_trivially_copyable_v<antijam_status>,
              "antijam_status must be trivially copyable for lock-free seqlock publication");

static ul_interference_monitor_config bind_monitor_prbs(ul_interference_monitor_config mcfg, unsigned cell_ul_prbs)
{
  if (mcfg.nof_prbs > cell_ul_prbs or mcfg.nof_prbs == MAX_NOF_PRBS) {
    mcfg.nof_prbs = std::max(cell_ul_prbs, 1U);
  }
  return mcfg;
}

static bool bitmaps_overlap(const crb_bitmap& lhs, const crb_bitmap& rhs)
{
  crb_bitmap tmp = lhs;
  tmp &= rhs;
  return tmp.any();
}

static crb_bitmap subtract_bitmap(const crb_bitmap& lhs, const crb_bitmap& rhs)
{
  crb_bitmap inv = rhs;
  inv.flip();
  crb_bitmap out = lhs;
  out &= inv;
  return out;
}

antijam_controller::antijam_controller(const cell_configuration& cell_cfg_, const antijam_config& cfg_) :
  cell_cfg(cell_cfg_),
  logger(ocudulog::fetch_basic_logger("SCHED")),
  cfg(cfg_),
  protected_common_mask(compute_protected_common_mask(cell_cfg_)),
  monitor(bind_monitor_prbs(cfg_.monitor, cell_cfg_.nof_ul_prbs), cell_cfg_.cell_index),
  escape_ctrl(cfg_.escape, cell_cfg_.cell_index),
  sync_hop_ctrl(sync_hop_config{.initial_dl_arfcn = cell_cfg_.params.dl_carrier.arfcn_f_ref,
                                .initial_ul_arfcn = cell_cfg_.params.ul_carrier.arfcn_f_ref},
                cell_cfg_.cell_index),
  active_mode(cfg_.mode),
  manual_ul_mask(cell_cfg_.nof_ul_prbs),
  manual_dl_mask(cell_cfg_.nof_dl_prbs),
  applied_ul_mask(cell_cfg_.nof_ul_prbs),
  applied_dl_mask(cell_cfg_.nof_dl_prbs),
  applied_ul_icic_mask(cell_cfg_.nof_ul_prbs),
  applied_dl_icic_mask(cell_cfg_.nof_dl_prbs),
  queued_power_reports(32),
  queued_crc_inds(32)
{
  cfg.monitor = monitor.config();
  notch_mailbox.mode = active_mode;
  notch_mailbox.ul_mask.resize(cell_cfg.nof_ul_prbs);
  notch_mailbox.dl_mask.resize(cell_cfg.nof_dl_prbs);
  icic_mailbox.dl_mask.resize(cell_cfg.nof_dl_prbs);
  icic_mailbox.ul_mask.resize(cell_cfg.nof_ul_prbs);
  publish_status(applied_ul_mask, applied_dl_mask, false, 0U, false, 0U, std::nullopt);
}

void antijam_controller::reconfigure(const antijam_config& cfg_)
{
  cfg             = cfg_;
  cfg.monitor     = bind_monitor_prbs(cfg_.monitor, cell_cfg.nof_ul_prbs);
  active_mode     = cfg.mode;
  masks_initialized      = false;
  icic_masks_initialized = false;
  monitor.reconfigure(cfg.monitor);
  {
    std::lock_guard<std::mutex> lock(escape_mutex);
    escape_ctrl.reconfigure(cfg.escape);
  }

  crb_bitmap eff_ul(cell_cfg.nof_ul_prbs);
  crb_bitmap eff_dl(cell_cfg.nof_dl_prbs);
  bool       common_jammed = false;
  compute_effective_masks(eff_ul, eff_dl, common_jammed);
  publish_status(eff_ul, eff_dl, common_jammed, 0U, false, 0U, std::nullopt);
}

void antijam_controller::set_retune_callback(escape_channel_controller::retune_callback_t cb)
{
  std::lock_guard<std::mutex> lock(escape_mutex);
  escape_ctrl.set_retune_callback(std::move(cb));
}

void antijam_controller::bind_ru_center_frequency_controller(ru_center_frequency_controller* ctrl, unsigned sector_id)
{
  {
    std::lock_guard<std::mutex> lock(escape_mutex);
    escape_ctrl.bind_ru_center_frequency_controller(ctrl, sector_id);
  }
  sync_hop_ctrl.bind_ru_center_frequency_controller(ctrl, sector_id);
}

void antijam_controller::handle_notch_command(const antijam_notch_command& cmd)
{
  const crb_bitmap clamped_ul = clamp_mask(cmd.ul_notch_mask, cell_cfg.nof_ul_prbs);
  const crb_bitmap clamped_dl = clamp_mask(cmd.dl_notch_mask, cell_cfg.nof_dl_prbs);

  // Publish command into lock-free mailbox for slot-thread pickup.
  const uint64_t seq = notch_mailbox_seq.load(std::memory_order_relaxed);
  notch_mailbox_seq.store(seq + 1ULL, std::memory_order_relaxed);
  std::atomic_thread_fence(std::memory_order_release);

  notch_mailbox.mode    = cmd.mode;
  notch_mailbox.ul_mask = clamped_ul;
  notch_mailbox.dl_mask = clamped_dl;

  notch_mailbox_seq.store(seq + 2ULL, std::memory_order_release);
  pending_notch_version.fetch_add(1ULL, std::memory_order_release);

  // Reflect operator mode/mask immediately in the status snapshot for responsive OAM queries.
  crb_bitmap eff_ul(cell_cfg.nof_ul_prbs);
  crb_bitmap eff_dl(cell_cfg.nof_dl_prbs);
  bool       common_jammed = false;
  if (cmd.mode == antijam_mode::manual) {
    eff_ul        = clamped_ul;
    common_jammed = bitmaps_overlap(clamped_dl, protected_common_mask);
    eff_dl        = cfg.protect_common_resources ? subtract_bitmap(clamped_dl, protected_common_mask) : clamped_dl;
  } else if (cmd.mode == antijam_mode::auto_detect) {
    const auto mon_snap = monitor.get_snapshot();
    eff_ul              = clamp_mask(mon_snap.jammed_mask, cell_cfg.nof_ul_prbs);
    if (cfg.mirror_ul_notch_to_dl) {
      const crb_bitmap raw_dl = clamp_mask(mon_snap.jammed_mask, cell_cfg.nof_dl_prbs);
      common_jammed           = bitmaps_overlap(raw_dl, protected_common_mask);
      eff_dl                  = cfg.protect_common_resources ? subtract_bitmap(raw_dl, protected_common_mask) : raw_dl;
    }
  }

  antijam_status cur = get_status();
  cur.mode                   = cmd.mode;
  cur.active_ul_notch_mask   = eff_ul;
  cur.active_dl_notch_mask   = eff_dl;
  cur.common_resource_jammed = common_jammed;
  const uint64_t sseq        = status_seq.load(std::memory_order_relaxed);
  status_seq.store(sseq + 1ULL, std::memory_order_relaxed);
  std::atomic_thread_fence(std::memory_order_release);
  published_status = cur;
  status_seq.store(sseq + 2ULL, std::memory_order_release);

  logger.info("cell={}: Queued anti-jam notch command (mode={}, ul_notched={}, dl_notched={}, common_jammed={})",
              cell_cfg.cell_index,
              to_string(cmd.mode),
              eff_ul.count(),
              eff_dl.count(),
              common_jammed);
}

expected<icic_prb_status, std::string> antijam_controller::handle_icic_mask_command(const icic_prb_mask_command& cmd)
{
  std::lock_guard<std::mutex> lock(icic_cmd_mutex);

  crb_bitmap next_dl = icic_mailbox.dl_mask;
  crb_bitmap next_ul = icic_mailbox.ul_mask;
  if (next_dl.size() != cell_cfg.nof_dl_prbs) {
    next_dl.resize(cell_cfg.nof_dl_prbs);
  }
  if (next_ul.size() != cell_cfg.nof_ul_prbs) {
    next_ul.resize(cell_cfg.nof_ul_prbs);
  }

  if (cmd.clear) {
    next_dl.reset();
    next_ul.reset();
  } else {
    if (cmd.dl_masked_prbs.has_value()) {
      next_dl = clamp_mask(*cmd.dl_masked_prbs, cell_cfg.nof_dl_prbs);
    }
    if (cmd.ul_masked_prbs.has_value()) {
      next_ul = clamp_mask(*cmd.ul_masked_prbs, cell_cfg.nof_ul_prbs);
    }
  }

  if (cell_cfg.nof_dl_prbs > 0U and next_dl.count() >= cell_cfg.nof_dl_prbs) {
    return make_unexpected<std::string>(
        fmt::format("ICIC DL mask cannot mask all {} cell PRBs (at least 1 PRB must remain usable)",
                    cell_cfg.nof_dl_prbs));
  }
  if (cell_cfg.nof_ul_prbs > 0U and next_ul.count() >= cell_cfg.nof_ul_prbs) {
    return make_unexpected<std::string>(
        fmt::format("ICIC UL mask cannot mask all {} cell PRBs (at least 1 PRB must remain usable)",
                    cell_cfg.nof_ul_prbs));
  }

  const uint64_t seq = icic_mailbox_seq.load(std::memory_order_relaxed);
  icic_mailbox_seq.store(seq + 1ULL, std::memory_order_relaxed);
  std::atomic_thread_fence(std::memory_order_release);

  icic_mailbox.dl_mask = next_dl;
  icic_mailbox.ul_mask = next_ul;

  icic_mailbox_seq.store(seq + 2ULL, std::memory_order_release);
  pending_icic_version.fetch_add(1ULL, std::memory_order_release);

  logger.info("cell={}: Queued data-plane ICIC PRB mask (dl_masked={}/{}, ul_masked={}/{}, clear={})",
              cell_cfg.cell_index,
              next_dl.count(),
              cell_cfg.nof_dl_prbs,
              next_ul.count(),
              cell_cfg.nof_ul_prbs,
              cmd.clear);

  icic_prb_status st;
  st.cell_index          = cell_cfg.cell_index;
  st.nof_dl_prbs         = static_cast<uint16_t>(cell_cfg.nof_dl_prbs);
  st.nof_ul_prbs         = static_cast<uint16_t>(cell_cfg.nof_ul_prbs);
  st.active_dl_icic_mask = next_dl;
  st.active_ul_icic_mask = next_ul;
  st.antijam             = get_status();
  return st;
}

icic_prb_status antijam_controller::get_icic_status() const
{
  pending_icic_state copied;
  for (;;) {
    const uint64_t seq_before = icic_mailbox_seq.load(std::memory_order_acquire);
    if ((seq_before & 1ULL) != 0ULL) {
      continue;
    }
    copied = icic_mailbox;
    std::atomic_thread_fence(std::memory_order_acquire);
    if (seq_before == icic_mailbox_seq.load(std::memory_order_relaxed)) {
      break;
    }
  }
  icic_prb_status st;
  st.cell_index          = cell_cfg.cell_index;
  st.nof_dl_prbs         = static_cast<uint16_t>(cell_cfg.nof_dl_prbs);
  st.nof_ul_prbs         = static_cast<uint16_t>(cell_cfg.nof_ul_prbs);
  st.active_dl_icic_mask = copied.dl_mask;
  st.active_ul_icic_mask = copied.ul_mask;
  st.antijam             = get_status();
  return st;
}

void antijam_controller::enqueue_ul_prb_power(slot_point sl_rx, span<const float> prb_power_dbm)
{
  queued_prb_power_report report;
  report.sl_rx    = sl_rx;
  report.nof_prbs = static_cast<uint16_t>(std::min<size_t>(prb_power_dbm.size(), MAX_NOF_PRBS));
  std::copy_n(prb_power_dbm.begin(), report.nof_prbs, report.power_dbm.begin());
  (void)queued_power_reports.try_push(report);
}

void antijam_controller::enqueue_crc_indication(const ul_crc_indication& crc_ind)
{
  (void)queued_crc_inds.try_push(crc_ind);
}

void antijam_controller::on_ul_prb_power(slot_point sl_rx, span<const float> prb_power_dbm)
{
  monitor.observe_prb_power(sl_rx, prb_power_dbm);
}

void antijam_controller::on_pusch_crc(slot_point           sl_rx,
                                      crb_interval         grant_crbs,
                                      bool                 tb_crc_success,
                                      std::optional<float> ul_sinr_db,
                                      std::optional<float> ul_rsrp_dbfs)
{
  monitor.observe_pusch_crc(sl_rx, grant_crbs, tb_crc_success, ul_sinr_db, ul_rsrp_dbfs);
}

void antijam_controller::run_slot(slot_point               sl_tx,
                                  cell_resource_allocator& res_grid,
                                  ue_cell_repository&      ue_cell_db)
{
  // Drain lock-free observation queues on the slot thread before updating notch masks.
  drain_queued_observations(res_grid);

  // Consume any operator notch command queued from the control plane without blocking.
  const uint64_t latest_ver = pending_notch_version.load(std::memory_order_acquire);
  if (latest_ver != applied_notch_version) {
    pending_notch_state copied;
    for (;;) {
      const uint64_t seq_before = notch_mailbox_seq.load(std::memory_order_acquire);
      if ((seq_before & 1ULL) != 0ULL) {
        continue;
      }
      copied = notch_mailbox;
      std::atomic_thread_fence(std::memory_order_acquire);
      if (seq_before == notch_mailbox_seq.load(std::memory_order_relaxed)) {
        break;
      }
    }
    active_mode           = copied.mode;
    manual_ul_mask        = copied.ul_mask;
    manual_dl_mask        = copied.dl_mask;
    applied_notch_version = latest_ver;
  }

  crb_bitmap eff_ul(cell_cfg.nof_ul_prbs);
  crb_bitmap eff_dl(cell_cfg.nof_dl_prbs);
  bool       common_jammed = false;
  compute_effective_masks(eff_ul, eff_dl, common_jammed);

  if (common_jammed and not common_jam_warned) {
    logger.warning("cell={} slot={}: Jamming or notch request overlaps protected SSB/CORESET#0 CRBs (protect={})",
                   cell_cfg.cell_index,
                   sl_tx,
                   cfg.protect_common_resources);
    common_jam_warned = true;
  } else if (not common_jammed) {
    common_jam_warned = false;
  }

  // Apply UL/DL PRB notch masks across the resource allocator ring only when masks change.
  if (not masks_initialized or eff_ul != applied_ul_mask) {
    res_grid.set_ul_prb_notch_mask(eff_ul);
    applied_ul_mask = eff_ul;
  }
  if (not masks_initialized or eff_dl != applied_dl_mask) {
    res_grid.set_dl_prb_notch_mask(eff_dl);
    applied_dl_mask = eff_dl;
  }
  masks_initialized = true;

  // Consume any data-plane ICIC PRB mask queued from the control plane without blocking the RT thread.
  const uint64_t latest_icic_ver = pending_icic_version.load(std::memory_order_acquire);
  if (not icic_masks_initialized or latest_icic_ver != applied_icic_version) {
    pending_icic_state copied_icic;
    for (;;) {
      const uint64_t seq_before = icic_mailbox_seq.load(std::memory_order_acquire);
      if ((seq_before & 1ULL) != 0ULL) {
        continue;
      }
      copied_icic = icic_mailbox;
      std::atomic_thread_fence(std::memory_order_acquire);
      if (seq_before == icic_mailbox_seq.load(std::memory_order_relaxed)) {
        break;
      }
    }
    if (not icic_masks_initialized or copied_icic.dl_mask != applied_dl_icic_mask) {
      res_grid.set_dl_icic_prb_mask(copied_icic.dl_mask);
      applied_dl_icic_mask = copied_icic.dl_mask;
    }
    if (not icic_masks_initialized or copied_icic.ul_mask != applied_ul_icic_mask) {
      res_grid.set_ul_icic_prb_mask(copied_icic.ul_mask);
      applied_ul_icic_mask = copied_icic.ul_mask;
    }
    applied_icic_version   = latest_icic_ver;
    icic_masks_initialized = true;
  }

  // Propagate EW-adaptive link adaptation overrides to all UEs in the cell when state or membership changes.
  const jammer_state cur_state   = monitor.state();
  const size_t       ue_cnt      = ue_cell_db.size();
  const bool         should_la   = cfg.link_adaptation.enabled and active_mode != antijam_mode::disabled and
                                   cur_state != jammer_state::clean;
  if (should_la != la_active or cur_state != last_la_state or active_mode != last_la_mode or
      ue_cnt != last_la_ue_count) {
    const uint8_t mcs_cap = (cur_state == jammer_state::wideband_jamming) ? cfg.link_adaptation.wideband_mcs_cap
                                                                          : cfg.link_adaptation.narrowband_mcs_cap;
    ue_cell_db.for_each_ue([&](ue_cell& ue_cc) {
      ue_cc.link_adaptation_controller().set_antijam_mode(should_la,
                                                          mcs_cap,
                                                          cfg.link_adaptation.bler_target_override,
                                                          cfg.link_adaptation.nack_step_multiplier,
                                                          cfg.link_adaptation.boost_repetitions);
    });
    la_active        = should_la;
    last_la_state    = cur_state;
    last_la_mode     = active_mode;
    last_la_ue_count = ue_cnt;
  }

  // Advance escape-channel persistence and cooldown tracking without blocking the RT thread.
  unsigned                            wb_slots        = 0U;
  bool                                esc_cooldown    = false;
  uint64_t                            esc_retunes     = 0U;
  std::optional<escape_channel_entry> active_esc_chan;
  if (escape_mutex.try_lock()) {
    std::lock_guard<std::mutex> lock(escape_mutex, std::adopt_lock);
    const jammer_state          esc_state = (active_mode == antijam_mode::disabled) ? jammer_state::clean : cur_state;
    escape_ctrl.on_slot(sl_tx, esc_state);
    wb_slots        = escape_ctrl.wideband_persist_slots();
    esc_cooldown    = escape_ctrl.is_in_cooldown();
    esc_retunes     = escape_ctrl.total_retunes();
    active_esc_chan = escape_ctrl.active_channel();
  }

  // Advance synchronized SFN-boundary bubble frequency hop countdown and atomic retune.
  sync_hop_ctrl.on_slot(sl_tx);

  publish_status(eff_ul, eff_dl, common_jammed, wb_slots, esc_cooldown, esc_retunes, active_esc_chan);
}

expected<escape_channel_entry, std::string> antijam_controller::trigger_escape(const antijam_escape_command& cmd)
{
  std::lock_guard<std::mutex> lock(escape_mutex);
  auto res = escape_ctrl.trigger_escape(cmd.target_dl_arfcn, escape_channel_controller::clock_t::now(), cmd.force);
  if (res.has_value()) {
    antijam_status cur            = get_status();
    cur.wideband_persist_slots    = escape_ctrl.wideband_persist_slots();
    cur.escape_in_cooldown        = escape_ctrl.is_in_cooldown();
    cur.total_escape_retunes      = escape_ctrl.total_retunes();
    cur.has_active_escape_channel = true;
    cur.active_escape_channel     = res.value();
    const uint64_t sseq           = status_seq.load(std::memory_order_relaxed);
    status_seq.store(sseq + 1ULL, std::memory_order_relaxed);
    std::atomic_thread_fence(std::memory_order_release);
    published_status = cur;
    status_seq.store(sseq + 2ULL, std::memory_order_release);
  }
  return res;
}

expected<sync_hop_status, std::string> antijam_controller::schedule_sync_hop(const sync_hop_request& req)
{
  return sync_hop_ctrl.schedule_hop(req);
}

sync_hop_status antijam_controller::get_sync_hop_status() const
{
  return sync_hop_ctrl.get_status();
}

expected<sync_hop_status, std::string> antijam_controller::abort_sync_hop(std::string_view reason)
{
  return sync_hop_ctrl.abort_hop(reason);
}

void antijam_controller::set_sync_hop_announce_callback(synchronized_freq_hop_coordinator::announce_callback_t cb)
{
  sync_hop_ctrl.set_on_hop_announced_callback(std::move(cb));
}

void antijam_controller::set_sync_hop_retune_callback(synchronized_freq_hop_coordinator::retune_callback_t cb)
{
  sync_hop_ctrl.set_retune_callback(std::move(cb));
}

antijam_status antijam_controller::get_status() const
{
  antijam_status copy;
  for (;;) {
    const uint64_t seq_before = status_seq.load(std::memory_order_acquire);
    if ((seq_before & 1ULL) != 0ULL) {
      continue;
    }
    copy = published_status;
    std::atomic_thread_fence(std::memory_order_acquire);
    if (seq_before == status_seq.load(std::memory_order_relaxed)) {
      return copy;
    }
  }
}

void antijam_controller::stop()
{
  queued_prb_power_report rep;
  while (queued_power_reports.try_pop(rep)) {
  }
  ul_crc_indication crc;
  while (queued_crc_inds.try_pop(crc)) {
  }
  monitor.reset();
  sync_hop_ctrl.stop();
  masks_initialized      = false;
  icic_masks_initialized = false;
  la_active         = false;
  last_la_state     = jammer_state::clean;
  last_la_ue_count  = 0U;
  common_jam_warned = false;
}

void antijam_controller::drain_queued_observations(const cell_resource_allocator& res_grid)
{
  queued_prb_power_report report;
  while (queued_power_reports.try_pop(report)) {
    if (report.nof_prbs > 0U) {
      monitor.observe_prb_power(report.sl_rx, span<const float>{report.power_dbm.data(), report.nof_prbs});
    }
  }

  ul_crc_indication crc_ind;
  while (queued_crc_inds.try_pop(crc_ind)) {
    const cell_slot_resource_allocator* hist = res_grid.get_history(crc_ind.sl_rx);
    if (hist == nullptr) {
      continue;
    }
    const auto puschs = hist->result_reader().ul().puschs();
    for (const ul_crc_pdu_indication& crc_pdu : crc_ind.crcs) {
      for (const ul_sched_info& ul_grant : puschs) {
        if (ul_grant.pusch_cfg.rnti != crc_pdu.rnti or ul_grant.pusch_cfg.harq_id != crc_pdu.harq_id or
            ul_grant.pusch_cfg.bwp_cfg == nullptr) {
          continue;
        }
        const unsigned bwp_start = ul_grant.pusch_cfg.bwp_cfg->crbs.start();
        if (ul_grant.pusch_cfg.rbs.is_type1()) {
          const vrb_interval vrbs = ul_grant.pusch_cfg.rbs.type1();
          if (not vrbs.empty()) {
            const crb_interval crbs{bwp_start + vrbs.start(), bwp_start + vrbs.stop()};
            monitor.observe_pusch_crc(
                crc_ind.sl_rx, crbs, crc_pdu.tb_crc_success, crc_pdu.ul_sinr_dB, crc_pdu.ul_rsrp_dBFS);
          }
        } else {
          const vrb_bitmap& bm = ul_grant.pusch_cfg.rbs.type0();
          bm.for_each(0, bm.size(), [&](size_t vrb) {
            const crb_interval crbs{bwp_start + static_cast<unsigned>(vrb), bwp_start + static_cast<unsigned>(vrb) + 1U};
            monitor.observe_pusch_crc(
                crc_ind.sl_rx, crbs, crc_pdu.tb_crc_success, crc_pdu.ul_sinr_dB, crc_pdu.ul_rsrp_dBFS);
          });
        }
        break;
      }
    }
  }
}

crb_bitmap antijam_controller::compute_protected_common_mask(const cell_configuration& cfg_) const
{
  crb_bitmap mask(cfg_.nof_dl_prbs);

  const crb_interval ssb_crbs = get_ssb_crbs(cfg_.params.ssb_cfg.scs,
                                             cfg_.params.dl_cfg_common.init_dl_bwp.generic_params.scs,
                                             cfg_.params.ssb_cfg.offset_to_point_A,
                                             cfg_.params.ssb_cfg.k_ssb);
  const unsigned ssb_start = std::min<unsigned>(ssb_crbs.start(), cfg_.nof_dl_prbs);
  const unsigned ssb_stop  = std::min<unsigned>(ssb_crbs.stop(), cfg_.nof_dl_prbs);
  if (ssb_start < ssb_stop) {
    mask.fill(ssb_start, ssb_stop);
  }

  const auto& cs0 = cfg_.params.dl_cfg_common.init_dl_bwp.pdcch_common.coreset0;
  if (cs0.has_value()) {
    const crb_interval cs0_crbs = cs0->coreset0_crbs();
    const unsigned     cs_start = std::min<unsigned>(cs0_crbs.start(), cfg_.nof_dl_prbs);
    const unsigned     cs_stop  = std::min<unsigned>(cs0_crbs.stop(), cfg_.nof_dl_prbs);
    if (cs_start < cs_stop) {
      mask.fill(cs_start, cs_stop);
    }
  }

  return mask;
}

crb_bitmap antijam_controller::clamp_mask(const crb_bitmap& in, unsigned max_prbs) const
{
  crb_bitmap out(max_prbs);
  const size_t limit = std::min<size_t>(in.size(), max_prbs);
  in.for_each(0, limit, [&out](size_t prb) { out.set(prb); });
  return out;
}

void antijam_controller::compute_effective_masks(crb_bitmap& eff_ul, crb_bitmap& eff_dl, bool& common_jammed) const
{
  eff_ul.resize(cell_cfg.nof_ul_prbs);
  eff_ul.reset();
  eff_dl.resize(cell_cfg.nof_dl_prbs);
  eff_dl.reset();
  common_jammed = false;

  if (active_mode == antijam_mode::disabled) {
    return;
  }

  crb_bitmap raw_dl(cell_cfg.nof_dl_prbs);
  if (active_mode == antijam_mode::manual) {
    eff_ul = manual_ul_mask;
    raw_dl = manual_dl_mask;
  } else {
    eff_ul = clamp_mask(monitor.jammed_prb_mask(), cell_cfg.nof_ul_prbs);
    if (cfg.mirror_ul_notch_to_dl) {
      raw_dl = clamp_mask(monitor.jammed_prb_mask(), cell_cfg.nof_dl_prbs);
    }
  }

  common_jammed = bitmaps_overlap(raw_dl, protected_common_mask);
  eff_dl        = cfg.protect_common_resources ? subtract_bitmap(raw_dl, protected_common_mask) : raw_dl;
}

void antijam_controller::publish_status(const crb_bitmap&                          eff_ul,
                                        const crb_bitmap&                          eff_dl,
                                        bool                                       common_jammed,
                                        unsigned                                   wb_persist_slots,
                                        bool                                       escape_cooldown,
                                        uint64_t                                   escape_retunes,
                                        const std::optional<escape_channel_entry>& active_esc)
{
  const uint64_t seq = status_seq.load(std::memory_order_relaxed);
  status_seq.store(seq + 1ULL, std::memory_order_relaxed);
  std::atomic_thread_fence(std::memory_order_release);

  published_status.state                     = monitor.state();
  published_status.mode                      = active_mode;
  published_status.active_ul_notch_mask      = eff_ul;
  published_status.active_dl_notch_mask      = eff_dl;
  published_status.protected_common_mask     = protected_common_mask;
  published_status.common_resource_jammed    = common_jammed;
  published_status.mean_baseline_noise_dbm   = monitor.mean_baseline_noise_dbm();
  published_status.jammed_prb_ratio          = monitor.jammed_prb_ratio();
  published_status.total_jam_events          = monitor.total_jam_events();
  published_status.total_escape_retunes      = escape_retunes;
  published_status.wideband_persist_slots    = wb_persist_slots;
  published_status.escape_in_cooldown        = escape_cooldown;
  published_status.has_active_escape_channel = active_esc.has_value();
  if (active_esc.has_value()) {
    published_status.active_escape_channel = *active_esc;
  }

  status_seq.store(seq + 2ULL, std::memory_order_release);
}
