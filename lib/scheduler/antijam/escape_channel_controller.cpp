// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "escape_channel_controller.h"
#include "ocudu/ran/band_helper.h"
#include <algorithm>

using namespace ocudu;

escape_channel_controller::escape_channel_controller(const escape_channel_config& cfg_, du_cell_index_t cell_index_) :
  cell_index(cell_index_), logger(ocudulog::fetch_basic_logger("SCHED"))
{
  reconfigure(cfg_);
}

void escape_channel_controller::reconfigure(const escape_channel_config& cfg_)
{
  cfg                      = cfg_;
  cfg.escape_trigger_slots = std::max(cfg.escape_trigger_slots, 1U);

  std::stable_sort(cfg.channels.begin(),
                   cfg.channels.end(),
                   [](const escape_channel_entry& lhs, const escape_channel_entry& rhs) {
                     return lhs.priority < rhs.priority;
                   });

  tainted.assign(cfg.channels.size(), false);
  active_idx.reset();
  wb_persist_slots   = 0U;
  slots_since_retune = cfg.cooldown_slots;
  last_retune_tp.reset();
}

void escape_channel_controller::set_retune_callback(retune_callback_t cb)
{
  retune_cb = std::move(cb);
}

void escape_channel_controller::bind_ru_center_frequency_controller(ru_center_frequency_controller* ctrl,
                                                                    unsigned                        sector_id)
{
  if (ctrl == nullptr) {
    retune_cb = nullptr;
    return;
  }

  retune_cb = [ctrl, sector_id](const escape_channel_entry& entry) -> bool {
    const double tx_freq_hz =
        entry.center_freq_hz > 0.0 ? entry.center_freq_hz : band_helper::nr_arfcn_to_freq(entry.dl_arfcn);
    const double rx_freq_hz =
        (entry.ul_arfcn.value() != 0U and entry.ul_arfcn != entry.dl_arfcn)
            ? band_helper::nr_arfcn_to_freq(entry.ul_arfcn)
            : tx_freq_hz;
    return ctrl->set_tx_center_frequency(sector_id, tx_freq_hz) and
           ctrl->set_rx_center_frequency(sector_id, rx_freq_hz);
  };
}

std::optional<escape_channel_entry>
escape_channel_controller::on_slot(slot_point sl, jammer_state state, time_point_t now)
{
  (void)sl;
  if (slots_since_retune < std::numeric_limits<unsigned>::max()) {
    ++slots_since_retune;
  }

  if (state == jammer_state::wideband_jamming) {
    ++wb_persist_slots;
  } else {
    wb_persist_slots = 0U;
    return std::nullopt;
  }

  if (not cfg.enabled or cfg.channels.empty()) {
    return std::nullopt;
  }

  if (wb_persist_slots < cfg.escape_trigger_slots) {
    return std::nullopt;
  }

  if (is_in_cooldown(now)) {
    return std::nullopt;
  }

  auto res = trigger_escape(std::nullopt, now, false);
  if (not res.has_value()) {
    logger.warning("cell={}: Auto escape-channel retune failed: {}", cell_index, res.error());
    return std::nullopt;
  }
  return res.value();
}

expected<escape_channel_entry, std::string>
escape_channel_controller::trigger_escape(std::optional<arfcn_t> target_dl_arfcn,
                                          time_point_t           now,
                                          bool                   bypass_cooldown)
{
  if (cfg.channels.empty()) {
    return make_unexpected<std::string>("No pre-cleared escape channels configured");
  }

  if (not bypass_cooldown and is_in_cooldown(now)) {
    return make_unexpected<std::string>("Escape-channel retune suppressed by anti-flap cooldown");
  }

  std::optional<size_t> candidate_idx;
  if (target_dl_arfcn.has_value()) {
    candidate_idx = find_channel_index(*target_dl_arfcn);
    if (not candidate_idx.has_value()) {
      return make_unexpected(
          fmt::format("Target DL ARFCN {} is not in the pre-cleared escape channel list", target_dl_arfcn->value()));
    }
  } else {
    candidate_idx = select_next_clean_index();
    if (not candidate_idx.has_value()) {
      // All alternative channels were previously tainted; recycle tainted flags except the active channel.
      for (size_t i = 0; i != tainted.size(); ++i) {
        if (not active_idx.has_value() or i != *active_idx) {
          tainted[i] = false;
        }
      }
      candidate_idx = select_next_clean_index();
      if (not candidate_idx.has_value()) {
        return make_unexpected<std::string>("No alternative clean escape channel available");
      }
    }
  }

  const escape_channel_entry& selected = cfg.channels[*candidate_idx];
  if (retune_cb != nullptr and not retune_cb(selected)) {
    return make_unexpected(
        fmt::format("RF retune callback rejected escape channel dl_arfcn={} ({:.3f} MHz)",
                    selected.dl_arfcn.value(),
                    selected.center_freq_hz / 1e6));
  }

  if (active_idx.has_value() and *active_idx != *candidate_idx) {
    tainted[*active_idx] = true;
  }
  active_idx           = *candidate_idx;
  tainted[*active_idx] = false;
  wb_persist_slots     = 0U;
  slots_since_retune   = 0U;
  last_retune_tp       = now;
  ++retune_count;

  logger.warning("cell={}: Executed EW escape-channel retune to dl_arfcn={} ul_arfcn={} center_freq={:.3f} MHz "
                 "bw={} MHz priority={} (total_retunes={})",
                 cell_index,
                 selected.dl_arfcn.value(),
                 selected.ul_arfcn.value(),
                 selected.center_freq_hz / 1e6,
                 selected.bandwidth_mhz,
                 selected.priority,
                 retune_count);

  return selected;
}

void escape_channel_controller::reset_tainted_channels()
{
  std::fill(tainted.begin(), tainted.end(), false);
}

bool escape_channel_controller::is_in_cooldown(time_point_t now) const
{
  if (not last_retune_tp.has_value()) {
    return false;
  }
  if (cfg.cooldown_slots > 0U and slots_since_retune < cfg.cooldown_slots) {
    return true;
  }
  if (cfg.cooldown.count() > 0) {
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(now - *last_retune_tp);
    if (elapsed < cfg.cooldown) {
      return true;
    }
  }
  return false;
}

std::optional<escape_channel_entry> escape_channel_controller::active_channel() const
{
  if (not active_idx.has_value() or *active_idx >= cfg.channels.size()) {
    return std::nullopt;
  }
  return cfg.channels[*active_idx];
}

std::optional<size_t> escape_channel_controller::select_next_clean_index() const
{
  for (size_t i = 0; i != cfg.channels.size(); ++i) {
    if (active_idx.has_value() and i == *active_idx) {
      continue;
    }
    if (not tainted[i]) {
      return i;
    }
  }
  return std::nullopt;
}

std::optional<size_t> escape_channel_controller::find_channel_index(arfcn_t dl_arfcn) const
{
  for (size_t i = 0; i != cfg.channels.size(); ++i) {
    if (cfg.channels[i].dl_arfcn == dl_arfcn) {
      return i;
    }
  }
  return std::nullopt;
}
