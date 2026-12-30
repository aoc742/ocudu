// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/ocudulog/ocudulog.h"
#include "ocudu/ru/ru_controller.h"
#include "ocudu/scheduler/synchronized_freq_hop.h"
#include <chrono>
#include <functional>
#include <mutex>
#include <optional>
#include <string_view>

namespace ocudu {

/// Coordinates SFN-boundary synchronized gNB and UE frequency hops with announcement, atomic retune, and rollback.
class synchronized_freq_hop_coordinator
{
public:
  using clock_t               = std::chrono::steady_clock;
  using time_point_t          = clock_t::time_point;
  using announce_callback_t   = std::function<void(const sync_hop_announcement&)>;
  using retune_callback_t     = std::function<bool(arfcn_t dl_arfcn, arfcn_t ul_arfcn, double center_freq_hz)>;
  using state_change_cb_t     = std::function<void(sync_hop_state)>;

  explicit synchronized_freq_hop_coordinator(const sync_hop_config& cfg_        = {},
                                             du_cell_index_t        cell_index_ = to_du_cell_index(0));

  /// Replaces the coordinator configuration while preserving the current slot clock.
  void reconfigure(const sync_hop_config& cfg_);

  /// Sets the current active serving RF carrier used as rollback target on retune failure.
  void set_active_carrier(arfcn_t dl_arfcn, arfcn_t ul_arfcn, double center_freq_hz = 0.0);

  /// Registers the broadcast/SIB/RRC callback invoked when a hop is scheduled and announced to UEs.
  void set_on_hop_announced_callback(announce_callback_t cb);

  /// Registers a custom RU frequency retune callback executed on the target SFN/slot boundary.
  void set_retune_callback(retune_callback_t cb);

  /// Binds an RU center frequency controller as the retune backend for the given sector.
  void bind_ru_center_frequency_controller(ru_center_frequency_controller* ctrl, unsigned sector_id = 0U);

  /// Registers an optional state-transition observer invoked on every FSM state change.
  void set_state_change_callback(state_change_cb_t cb);

  /// Validates and schedules an authenticated synchronized frequency hop request.
  expected<sync_hop_status, std::string> schedule_hop(const sync_hop_request& req,
                                                      time_point_t            now = clock_t::now());

  /// Aborts a pending announced hop prior to the execution SFN/slot boundary.
  expected<sync_hop_status, std::string> abort_hop(std::string_view reason = "operator_abort");

  /// Advances slot tracking and executes the scheduled RU retune atomically on the target SFN/slot boundary.
  sync_hop_state on_slot(slot_point sl, time_point_t now = clock_t::now());

  /// Returns true when scheduling a new hop is suppressed by slot or wall-clock anti-flap cooldown.
  bool is_in_cooldown(time_point_t now = clock_t::now()) const;

  /// Returns a thread-safe telemetry snapshot of the coordinator state.
  sync_hop_status get_status(time_point_t now = clock_t::now()) const;

  /// Resets transient pending hop state on cell deactivation.
  void stop();

private:
  bool            is_in_cooldown_locked(time_point_t now) const;
  sync_hop_status build_status_locked(time_point_t now) const;

  du_cell_index_t         cell_index_;
  sync_hop_config         cfg_;
  ocudulog::basic_logger& logger_;

  mutable std::mutex mutex_;
  announce_callback_t announce_cb_;
  retune_callback_t   retune_cb_;
  state_change_cb_t   state_cb_;

  sync_hop_state state_ = sync_hop_state::idle;
  slot_point     current_slot_{};
  slot_point     execute_slot_pt_{};

  arfcn_t active_dl_arfcn_{0};
  arfcn_t active_ul_arfcn_{0};
  double  active_center_freq_hz_ = 0.0;

  arfcn_t target_dl_arfcn_{0};
  arfcn_t target_ul_arfcn_{0};
  double  target_center_freq_hz_ = 0.0;

  uint32_t pending_sequence_id_       = 0;
  bool     has_accepted_sequence_id_  = false;
  uint32_t last_accepted_sequence_id_ = 0;

  unsigned                    slots_since_last_hop_ = 0;
  std::optional<time_point_t> last_hop_tp_;
  uint64_t                    total_hops_completed_ = 0;
  uint64_t                    total_hops_aborted_   = 0;
  uint64_t                    total_rollbacks_      = 0;
  std::string                 last_error_;
};

} // namespace ocudu
