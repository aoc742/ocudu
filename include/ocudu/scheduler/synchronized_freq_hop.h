// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/adt/expected.h"
#include "ocudu/ran/arfcn.h"
#include "ocudu/ran/du_types.h"
#include "ocudu/ran/slot_point.h"
#include <chrono>
#include <cstdint>
#include <string>
#include <string_view>

namespace ocudu {

/// State of a coordinated SFN-boundary synchronized frequency hop.
enum class sync_hop_state : uint8_t {
  idle = 0,
  announced,
  executing,
  completed,
  aborted,
};

/// Returns the canonical string name of a synchronized frequency hop state.
inline constexpr std::string_view to_string(sync_hop_state state) noexcept
{
  switch (state) {
    case sync_hop_state::idle:
      return "idle";
    case sync_hop_state::announced:
      return "announced";
    case sync_hop_state::executing:
      return "executing";
    case sync_hop_state::completed:
      return "completed";
    case sync_hop_state::aborted:
      return "aborted";
  }
  return "idle";
}

/// Authenticated request to schedule a coordinated SFN-boundary bubble frequency hop.
struct sync_hop_request {
  /// [Implementation-defined] Default advance lead time in radio frames (64 frames = 640 ms).
  static constexpr uint16_t DEFAULT_LEAD_FRAMES = 64U;

  /// Target downlink NR-ARFCN after the hop.
  arfcn_t target_dl_arfcn{0};
  /// Target uplink NR-ARFCN after the hop (defaults to target_dl_arfcn for TDD when 0).
  arfcn_t target_ul_arfcn{0};
  /// Target carrier center frequency in Hz (derived from target_dl_arfcn when <= 0).
  double target_center_freq_hz = 0.0;
  /// Number of radio frames ahead of current SFN at which gNB and UEs execute the hop.
  uint16_t lead_frames = DEFAULT_LEAD_FRAMES;
  /// Strictly monotonic sequence identifier for replay protection and UE coordination.
  uint32_t hop_sequence_id = 0;
  /// Slot index within the target execution SFN (0 selects the exact radio frame boundary).
  uint16_t execute_slot_offset = 0;
  /// Optional pre-shared authentication tag validated when coordinator authentication is enabled.
  std::string auth_tag;
  /// Bypasses anti-flap cooldown when true.
  bool force = false;
};

/// Advance hop announcement payload broadcast to UEs over SIB/RRC prior to execution.
struct sync_hop_announcement {
  du_cell_index_t cell_index            = to_du_cell_index(0);
  uint32_t        hop_sequence_id       = 0;
  arfcn_t         target_dl_arfcn{0};
  arfcn_t         target_ul_arfcn{0};
  double          target_center_freq_hz = 0.0;
  uint16_t        announce_sfn          = 0;
  uint16_t        execute_sfn           = 0;
  uint16_t        execute_slot          = 0;
  uint16_t        lead_frames           = 0;
  slot_point      execute_slot_point{};
};

/// Configuration parameters for the synchronized frequency hop coordinator.
struct sync_hop_config {
  /// [Implementation-defined] Default minimum advance lead time in radio frames (80 ms).
  static constexpr uint16_t DEFAULT_MIN_LEAD_FRAMES = 8U;
  /// [Implementation-defined] Default maximum advance lead time in radio frames (below half SFN cycle 512).
  static constexpr uint16_t DEFAULT_MAX_LEAD_FRAMES = 500U;
  /// [Implementation-defined] Default wall-clock cooldown between completed synchronized hops.
  static constexpr std::chrono::milliseconds DEFAULT_COOLDOWN{2000};
  /// [Implementation-defined] Default minimum slot interval between completed synchronized hops.
  static constexpr unsigned DEFAULT_COOLDOWN_SLOTS = 200U;

  /// Minimum allowed lead time in radio frames so UEs can decode the hop announcement.
  uint16_t min_lead_frames = DEFAULT_MIN_LEAD_FRAMES;
  /// Maximum allowed lead time in radio frames (clamped below NOF_SFNS / 2 = 512).
  uint16_t max_lead_frames = DEFAULT_MAX_LEAD_FRAMES;
  /// Minimum wall-clock cooldown after a completed hop to prevent oscillation.
  std::chrono::milliseconds cooldown = DEFAULT_COOLDOWN;
  /// Minimum slot count cooldown after a completed hop to prevent oscillation.
  unsigned cooldown_slots = DEFAULT_COOLDOWN_SLOTS;
  /// Enforces strictly increasing hop_sequence_id across accepted hop requests when true.
  bool require_monotonic_sequence_id = true;
  /// Expected authentication tag for incoming hop requests (empty disables tag validation).
  std::string expected_auth_tag;
  /// Initial serving downlink NR-ARFCN for rollback recovery.
  arfcn_t initial_dl_arfcn{0};
  /// Initial serving uplink NR-ARFCN for rollback recovery.
  arfcn_t initial_ul_arfcn{0};
  /// Initial serving carrier center frequency in Hz for rollback recovery.
  double initial_center_freq_hz = 0.0;
};

/// Telemetry snapshot of the synchronized frequency hop coordinator for a cell.
struct sync_hop_status {
  du_cell_index_t cell_index            = to_du_cell_index(0);
  sync_hop_state  state                 = sync_hop_state::idle;
  bool            has_slot_clock        = false;
  uint16_t        current_sfn           = 0;
  uint16_t        current_slot          = 0;
  uint32_t        hop_sequence_id       = 0;
  arfcn_t         active_dl_arfcn{0};
  arfcn_t         active_ul_arfcn{0};
  double          active_center_freq_hz = 0.0;
  arfcn_t         target_dl_arfcn{0};
  arfcn_t         target_ul_arfcn{0};
  double          target_center_freq_hz = 0.0;
  uint16_t        execute_sfn           = 0;
  uint16_t        execute_slot          = 0;
  uint32_t        slots_remaining       = 0;
  bool            in_cooldown           = false;
  uint64_t        total_hops_completed  = 0;
  uint64_t        total_hops_aborted    = 0;
  uint64_t        total_rollbacks       = 0;
  std::string     last_error;
};

/// Runtime control interface for coordinated SFN-boundary synchronized bubble frequency hopping.
class scheduler_sync_hop_handler
{
public:
  virtual ~scheduler_sync_hop_handler() = default;

  /// Schedules a coordinated SFN-boundary frequency hop on the target cell.
  virtual expected<sync_hop_status, std::string> schedule_sync_hop(du_cell_index_t         cell_index,
                                                                   const sync_hop_request& req)
  {
    (void)cell_index;
    (void)req;
    return make_unexpected<std::string>("Synchronized frequency hopping not supported");
  }

  /// Returns the latest synchronized frequency hop telemetry snapshot for the target cell.
  virtual sync_hop_status get_sync_hop_status(du_cell_index_t cell_index) const
  {
    sync_hop_status status;
    status.cell_index = cell_index;
    return status;
  }

  /// Aborts a pending announced synchronized frequency hop before execution.
  virtual expected<sync_hop_status, std::string> abort_sync_hop(du_cell_index_t  cell_index,
                                                                std::string_view reason = "operator_abort")
  {
    (void)cell_index;
    (void)reason;
    return make_unexpected<std::string>("Synchronized frequency hopping not supported");
  }
};

} // namespace ocudu
