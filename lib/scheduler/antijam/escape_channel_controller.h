// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/ocudulog/ocudulog.h"
#include "ocudu/ru/ru_controller.h"
#include "ocudu/scheduler/defense_antijam.h"
#include <chrono>
#include <functional>
#include <optional>
#include <vector>

namespace ocudu {

/// Manages pre-cleared escape channels and cooldown-guarded frequency agility under persistent wideband jamming.
class escape_channel_controller
{
public:
  using clock_t           = std::chrono::steady_clock;
  using time_point_t      = clock_t::time_point;
  using retune_callback_t = std::function<bool(const escape_channel_entry&)>;

  explicit escape_channel_controller(const escape_channel_config& cfg_,
                                     du_cell_index_t              cell_index_ = to_du_cell_index(0));

  /// Replaces the escape-channel configuration and sorts channels by ascending priority.
  void reconfigure(const escape_channel_config& cfg_);

  /// Registers a callback invoked when retuning to a selected escape channel.
  void set_retune_callback(retune_callback_t cb);

  /// Binds an RU center frequency controller as the retune backend for the given sector.
  void bind_ru_center_frequency_controller(ru_center_frequency_controller* ctrl, unsigned sector_id = 0U);

  /// Advances wideband-jamming persistence and cooldown timers, triggering auto-escape when thresholds are met.
  std::optional<escape_channel_entry>
  on_slot(slot_point sl, jammer_state state, time_point_t now = clock_t::now());

  /// Selects a target or highest-priority clean escape channel and invokes the registered retune callback.
  expected<escape_channel_entry, std::string>
  trigger_escape(std::optional<arfcn_t> target_dl_arfcn = std::nullopt,
                 time_point_t           now             = clock_t::now(),
                 bool                   bypass_cooldown = false);

  /// Clears tainted marks on all escape channels so previously jammed channels become eligible again.
  void reset_tainted_channels();

  /// Returns true when escape retuning is suppressed by slot or wall-clock cooldown.
  bool is_in_cooldown(time_point_t now = clock_t::now()) const;

  /// Returns consecutive slots currently spent in wideband jamming.
  unsigned wideband_persist_slots() const { return wb_persist_slots; }

  /// Returns the cumulative count of successful escape retunes.
  uint64_t total_retunes() const { return retune_count; }

  /// Returns the currently active escape channel, if one has been selected.
  std::optional<escape_channel_entry> active_channel() const;

  /// Returns the sorted list of configured escape channels.
  const std::vector<escape_channel_entry>& channels() const { return cfg.channels; }

private:
  std::optional<size_t> select_next_clean_index() const;
  std::optional<size_t> find_channel_index(arfcn_t dl_arfcn) const;

  du_cell_index_t         cell_index;
  escape_channel_config   cfg;
  ocudulog::basic_logger& logger;
  retune_callback_t       retune_cb;

  /// Flags marking channels that were vacated due to wideband jamming.
  std::vector<bool> tainted;
  /// Index into cfg.channels of the currently active escape channel.
  std::optional<size_t> active_idx;
  /// Consecutive slots in wideband jamming.
  unsigned wb_persist_slots = 0U;
  /// Slots elapsed since the previous retune.
  unsigned slots_since_retune = 0U;
  /// Wall-clock timestamp of the previous retune.
  std::optional<time_point_t> last_retune_tp;
  /// Cumulative completed escape retunes.
  uint64_t retune_count = 0U;
};

} // namespace ocudu
