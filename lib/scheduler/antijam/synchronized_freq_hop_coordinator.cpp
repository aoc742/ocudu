// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "synchronized_freq_hop_coordinator.h"
#include "ocudu/ran/band_helper.h"
#include <algorithm>
#include <limits>

using namespace ocudu;

namespace {

constexpr uint16_t MAX_SAFE_SFN_LEAD_FRAMES = static_cast<uint16_t>((NOF_SFNS / 2U) - 1U);

double resolve_center_freq_hz(arfcn_t dl_arfcn, double explicit_freq_hz)
{
  if (explicit_freq_hz > 0.0) {
    return explicit_freq_hz;
  }
  if (dl_arfcn.value() > 0U) {
    return band_helper::nr_arfcn_to_freq(dl_arfcn);
  }
  return 0.0;
}

} // namespace

synchronized_freq_hop_coordinator::synchronized_freq_hop_coordinator(const sync_hop_config& cfg,
                                                                     du_cell_index_t        cell_index) :
  cell_index_(cell_index), logger_(ocudulog::fetch_basic_logger("SCHED"))
{
  reconfigure(cfg);
}

void synchronized_freq_hop_coordinator::reconfigure(const sync_hop_config& cfg)
{
  std::lock_guard<std::mutex> lock(mutex_);
  cfg_                 = cfg;
  cfg_.max_lead_frames = std::min<uint16_t>(cfg_.max_lead_frames, MAX_SAFE_SFN_LEAD_FRAMES);
  cfg_.min_lead_frames = std::min<uint16_t>(cfg_.min_lead_frames, cfg_.max_lead_frames);
  cfg_.min_lead_frames = std::max<uint16_t>(cfg_.min_lead_frames, 1U);

  if (cfg_.initial_dl_arfcn.value() > 0U or cfg_.initial_center_freq_hz > 0.0) {
    active_dl_arfcn_ = cfg_.initial_dl_arfcn;
    active_ul_arfcn_ = cfg_.initial_ul_arfcn.value() > 0U ? cfg_.initial_ul_arfcn : cfg_.initial_dl_arfcn;
    active_center_freq_hz_ = resolve_center_freq_hz(active_dl_arfcn_, cfg_.initial_center_freq_hz);
  }

  slots_since_last_hop_ = cfg_.cooldown_slots;
  last_hop_tp_.reset();
}

void synchronized_freq_hop_coordinator::set_active_carrier(arfcn_t dl_arfcn, arfcn_t ul_arfcn, double center_freq_hz)
{
  std::lock_guard<std::mutex> lock(mutex_);
  active_dl_arfcn_       = dl_arfcn;
  active_ul_arfcn_       = ul_arfcn.value() > 0U ? ul_arfcn : dl_arfcn;
  active_center_freq_hz_ = resolve_center_freq_hz(active_dl_arfcn_, center_freq_hz);
}

void synchronized_freq_hop_coordinator::set_on_hop_announced_callback(announce_callback_t cb)
{
  std::lock_guard<std::mutex> lock(mutex_);
  announce_cb_ = std::move(cb);
}

void synchronized_freq_hop_coordinator::set_retune_callback(retune_callback_t cb)
{
  std::lock_guard<std::mutex> lock(mutex_);
  retune_cb_ = std::move(cb);
}

void synchronized_freq_hop_coordinator::bind_ru_center_frequency_controller(ru_center_frequency_controller* ctrl,
                                                                            unsigned                        sector_id)
{
  std::lock_guard<std::mutex> lock(mutex_);
  if (ctrl == nullptr) {
    retune_cb_ = nullptr;
    return;
  }

  retune_cb_ = [ctrl, sector_id](arfcn_t dl_arfcn, arfcn_t ul_arfcn, double center_freq_hz) -> bool {
    const double tx_freq_hz = resolve_center_freq_hz(dl_arfcn, center_freq_hz);
    const double rx_freq_hz =
        (ul_arfcn.value() != 0U and ul_arfcn != dl_arfcn) ? band_helper::nr_arfcn_to_freq(ul_arfcn) : tx_freq_hz;
    if (tx_freq_hz <= 0.0 or rx_freq_hz <= 0.0) {
      return false;
    }
    return ctrl->set_tx_center_frequency(sector_id, tx_freq_hz) and
           ctrl->set_rx_center_frequency(sector_id, rx_freq_hz);
  };
}

void synchronized_freq_hop_coordinator::set_state_change_callback(state_change_cb_t cb)
{
  std::lock_guard<std::mutex> lock(mutex_);
  state_cb_ = std::move(cb);
}

expected<sync_hop_status, std::string>
synchronized_freq_hop_coordinator::schedule_hop(const sync_hop_request& req, time_point_t now)
{
  sync_hop_announcement announcement;
  announce_callback_t   announce_cb_copy;
  state_change_cb_t     state_cb_copy;
  sync_hop_status       status;

  {
    std::lock_guard<std::mutex> lock(mutex_);

    if (not current_slot_.valid()) {
      return make_unexpected<std::string>("Cell slot clock is not initialized");
    }

    if (state_ == sync_hop_state::announced or state_ == sync_hop_state::executing) {
      return make_unexpected<std::string>("A synchronized frequency hop is already in progress");
    }

    if (not cfg_.expected_auth_tag.empty() and req.auth_tag != cfg_.expected_auth_tag) {
      return make_unexpected<std::string>("Synchronized hop request failed authentication");
    }

    if (cfg_.require_monotonic_sequence_id) {
      if (req.hop_sequence_id == 0U) {
        return make_unexpected<std::string>("hop_sequence_id must be greater than 0");
      }
      if (has_accepted_sequence_id_ and req.hop_sequence_id <= last_accepted_sequence_id_) {
        return make_unexpected(fmt::format("Stale or replayed hop_sequence_id={} (last_accepted={})",
                                           req.hop_sequence_id,
                                           last_accepted_sequence_id_));
      }
    }

    if (req.lead_frames < cfg_.min_lead_frames or req.lead_frames > cfg_.max_lead_frames) {
      return make_unexpected(fmt::format(
          "lead_frames={} out of range [{}, {}]", req.lead_frames, cfg_.min_lead_frames, cfg_.max_lead_frames));
    }

    const uint32_t slots_per_frame = current_slot_.nof_slots_per_frame();
    if (req.execute_slot_offset >= slots_per_frame) {
      return make_unexpected(fmt::format(
          "execute_slot_offset={} out of range [0, {})", req.execute_slot_offset, slots_per_frame));
    }

    const arfcn_t ul_arfcn       = req.target_ul_arfcn.value() > 0U ? req.target_ul_arfcn : req.target_dl_arfcn;
    const double  center_freq_hz = resolve_center_freq_hz(req.target_dl_arfcn, req.target_center_freq_hz);
    if (req.target_dl_arfcn.value() == 0U and center_freq_hz <= 0.0) {
      return make_unexpected<std::string>("Target DL ARFCN or positive center_freq_hz must be provided");
    }

    if (not req.force and is_in_cooldown_locked(now)) {
      return make_unexpected<std::string>("Synchronized hop suppressed by anti-flap cooldown");
    }

    const uint16_t   execute_sfn = static_cast<uint16_t>((current_slot_.sfn() + req.lead_frames) % NOF_SFNS);
    const uint16_t   execute_sl  = req.execute_slot_offset;
    const slot_point exec_pt(current_slot_.numerology(), execute_sfn, execute_sl);
    if (not(exec_pt > current_slot_)) {
      return make_unexpected<std::string>("Computed execution slot is not strictly in the future");
    }

    target_dl_arfcn_           = req.target_dl_arfcn;
    target_ul_arfcn_           = ul_arfcn;
    target_center_freq_hz_     = center_freq_hz;
    execute_slot_pt_           = exec_pt;
    pending_sequence_id_       = req.hop_sequence_id;
    has_accepted_sequence_id_  = true;
    last_accepted_sequence_id_ = req.hop_sequence_id;
    state_                     = sync_hop_state::announced;
    last_error_.clear();

    announcement.cell_index            = cell_index_;
    announcement.hop_sequence_id       = pending_sequence_id_;
    announcement.target_dl_arfcn       = target_dl_arfcn_;
    announcement.target_ul_arfcn       = target_ul_arfcn_;
    announcement.target_center_freq_hz = target_center_freq_hz_;
    announcement.announce_sfn          = static_cast<uint16_t>(current_slot_.sfn());
    announcement.execute_sfn           = execute_sfn;
    announcement.execute_slot          = execute_sl;
    announcement.lead_frames           = req.lead_frames;
    announcement.execute_slot_point    = execute_slot_pt_;

    announce_cb_copy = announce_cb_;
    state_cb_copy    = state_cb_;
    status           = build_status_locked(now);

    logger_.warning("cell={}: Scheduled synchronized freq hop seq={} target_dl_arfcn={} ({:.3f} MHz) "
                    "announce_sfn={} execute_sfn={} execute_slot={} lead_frames={}",
                    cell_index_,
                    pending_sequence_id_,
                    target_dl_arfcn_.value(),
                    target_center_freq_hz_ / 1e6,
                    announcement.announce_sfn,
                    announcement.execute_sfn,
                    announcement.execute_slot,
                    announcement.lead_frames);
  }

  // Invoke callbacks outside the coordinator lock to allow re-entrant telemetry reads.
  if (state_cb_copy != nullptr) {
    state_cb_copy(sync_hop_state::announced);
  }
  if (announce_cb_copy != nullptr) {
    announce_cb_copy(announcement);
  }

  return status;
}

expected<sync_hop_status, std::string> synchronized_freq_hop_coordinator::abort_hop(std::string_view reason)
{
  state_change_cb_t state_cb_copy;
  sync_hop_status   status;

  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (state_ != sync_hop_state::announced) {
      return make_unexpected<std::string>("No pending announced synchronized hop to abort");
    }

    state_ = sync_hop_state::aborted;
    execute_slot_pt_.clear();
    ++total_hops_aborted_;
    last_error_   = std::string(reason);
    state_cb_copy = state_cb_;
    status        = build_status_locked(clock_t::now());

    logger_.warning("cell={}: Aborted synchronized freq hop seq={} reason={}",
                    cell_index_,
                    pending_sequence_id_,
                    last_error_);
  }

  if (state_cb_copy != nullptr) {
    state_cb_copy(sync_hop_state::aborted);
  }
  return status;
}

sync_hop_state synchronized_freq_hop_coordinator::on_slot(slot_point sl, time_point_t now)
{
  bool              should_execute = false;
  bool              missed_target  = false;
  arfcn_t           exec_dl{0};
  arfcn_t           exec_ul{0};
  double            exec_freq_hz = 0.0;
  arfcn_t           prev_dl{0};
  arfcn_t           prev_ul{0};
  double            prev_freq_hz = 0.0;
  uint32_t          exec_seq     = 0;
  retune_callback_t retune_cb_copy;
  state_change_cb_t state_cb_copy;
  sync_hop_state    current_state = sync_hop_state::idle;

  {
    std::lock_guard<std::mutex> lock(mutex_);
    current_slot_ = sl;
    if (slots_since_last_hop_ < std::numeric_limits<unsigned>::max()) {
      ++slots_since_last_hop_;
    }

    if (state_ != sync_hop_state::announced) {
      return state_;
    }

    // Compare using wrap-around-aware slot_point subtraction (valid across SFN 1023 -> 0).
    const slot_difference remaining = execute_slot_pt_ - sl;
    if (remaining > 0) {
      return state_;
    }

    state_cb_copy = state_cb_;
    exec_seq      = pending_sequence_id_;

    if (remaining < 0) {
      // Slot indication skipped past the target SFN/slot boundary; abort to avoid hopping out of sync with UEs.
      state_ = sync_hop_state::aborted;
      execute_slot_pt_.clear();
      ++total_hops_aborted_;
      last_error_   = "Missed target SFN/slot execution boundary";
      missed_target = true;
      current_state = state_;
      logger_.warning("cell={} slot={}: Aborted synchronized freq hop seq={}: {}",
                      cell_index_,
                      sl,
                      exec_seq,
                      last_error_);
    } else {
      state_         = sync_hop_state::executing;
      should_execute = true;
      exec_dl        = target_dl_arfcn_;
      exec_ul        = target_ul_arfcn_;
      exec_freq_hz   = target_center_freq_hz_;
      prev_dl        = active_dl_arfcn_;
      prev_ul        = active_ul_arfcn_;
      prev_freq_hz   = active_center_freq_hz_;
      retune_cb_copy = retune_cb_;
      current_state  = state_;
    }
  }

  if (missed_target) {
    if (state_cb_copy != nullptr) {
      state_cb_copy(sync_hop_state::aborted);
    }
    return current_state;
  }

  if (not should_execute) {
    return current_state;
  }

  if (state_cb_copy != nullptr) {
    state_cb_copy(sync_hop_state::executing);
  }

  // Execute the RU retune atomically on the target SFN/slot boundary outside the lock.
  const bool retune_ok = (retune_cb_copy == nullptr) ? true : retune_cb_copy(exec_dl, exec_ul, exec_freq_hz);

  if (not retune_ok and retune_cb_copy != nullptr and (prev_dl.value() > 0U or prev_freq_hz > 0.0)) {
    // Roll back RU center frequency to the previous serving carrier so the bubble stays alive.
    (void)retune_cb_copy(prev_dl, prev_ul, prev_freq_hz);
  }

  sync_hop_state final_state = sync_hop_state::idle;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    execute_slot_pt_.clear();

    if (retune_ok) {
      active_dl_arfcn_       = exec_dl;
      active_ul_arfcn_       = exec_ul;
      active_center_freq_hz_ = exec_freq_hz;
      state_                 = sync_hop_state::completed;
      slots_since_last_hop_  = 0U;
      last_hop_tp_           = now;
      ++total_hops_completed_;
      last_error_.clear();

      logger_.warning("cell={} slot={}: Executed synchronized freq hop seq={} to dl_arfcn={} ({:.3f} MHz) "
                      "(total_completed={})",
                      cell_index_,
                      sl,
                      exec_seq,
                      active_dl_arfcn_.value(),
                      active_center_freq_hz_ / 1e6,
                      total_hops_completed_);
    } else {
      state_ = sync_hop_state::aborted;
      ++total_hops_aborted_;
      ++total_rollbacks_;
      last_error_ = fmt::format("RU frequency retune failed for dl_arfcn={} ({:.3f} MHz); rolled back to dl_arfcn={}",
                                exec_dl.value(),
                                exec_freq_hz / 1e6,
                                prev_dl.value());

      logger_.warning("cell={} slot={}: Synchronized freq hop seq={} failed; rolled back (total_rollbacks={})",
                      cell_index_,
                      sl,
                      exec_seq,
                      total_rollbacks_);
    }

    final_state   = state_;
    state_cb_copy = state_cb_;
  }

  if (state_cb_copy != nullptr) {
    state_cb_copy(final_state);
  }

  return final_state;
}

bool synchronized_freq_hop_coordinator::is_in_cooldown(time_point_t now) const
{
  std::lock_guard<std::mutex> lock(mutex_);
  return is_in_cooldown_locked(now);
}

sync_hop_status synchronized_freq_hop_coordinator::get_status(time_point_t now) const
{
  std::lock_guard<std::mutex> lock(mutex_);
  return build_status_locked(now);
}

void synchronized_freq_hop_coordinator::stop()
{
  std::lock_guard<std::mutex> lock(mutex_);
  state_ = sync_hop_state::idle;
  execute_slot_pt_.clear();
  current_slot_.clear();
  last_error_.clear();
}

bool synchronized_freq_hop_coordinator::is_in_cooldown_locked(time_point_t now) const
{
  if (not last_hop_tp_.has_value()) {
    return false;
  }
  if (cfg_.cooldown_slots > 0U and slots_since_last_hop_ < cfg_.cooldown_slots) {
    return true;
  }
  if (cfg_.cooldown.count() > 0 and now >= *last_hop_tp_) {
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(now - *last_hop_tp_);
    if (elapsed < cfg_.cooldown) {
      return true;
    }
  }
  return false;
}

sync_hop_status synchronized_freq_hop_coordinator::build_status_locked(time_point_t now) const
{
  sync_hop_status status;
  status.cell_index            = cell_index_;
  status.state                 = state_;
  status.has_slot_clock        = current_slot_.valid();
  status.current_sfn           = current_slot_.valid() ? static_cast<uint16_t>(current_slot_.sfn()) : 0U;
  status.current_slot          = current_slot_.valid() ? static_cast<uint16_t>(current_slot_.slot_index()) : 0U;
  status.hop_sequence_id       = pending_sequence_id_;
  status.active_dl_arfcn       = active_dl_arfcn_;
  status.active_ul_arfcn       = active_ul_arfcn_;
  status.active_center_freq_hz = active_center_freq_hz_;
  status.target_dl_arfcn       = target_dl_arfcn_;
  status.target_ul_arfcn       = target_ul_arfcn_;
  status.target_center_freq_hz = target_center_freq_hz_;
  status.execute_sfn           = execute_slot_pt_.valid() ? static_cast<uint16_t>(execute_slot_pt_.sfn()) : 0U;
  status.execute_slot          = execute_slot_pt_.valid() ? static_cast<uint16_t>(execute_slot_pt_.slot_index()) : 0U;
  if (state_ == sync_hop_state::announced and current_slot_.valid() and execute_slot_pt_.valid()) {
    const slot_difference rem = execute_slot_pt_ - current_slot_;
    status.slots_remaining    = rem > 0 ? static_cast<uint32_t>(rem) : 0U;
  }
  status.in_cooldown          = is_in_cooldown_locked(now);
  status.total_hops_completed = total_hops_completed_;
  status.total_hops_aborted   = total_hops_aborted_;
  status.total_rollbacks      = total_rollbacks_;
  status.last_error           = last_error_;
  return status;
}
