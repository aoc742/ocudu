// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include <chrono>
#include <cstdint>
#include <optional>
#include <string_view>

namespace ocudu {

class ru_emcon_controller;
class ru_gain_controller;

/// Emission Control (EMCON) operating posture for tactical RAN deployments.
enum class emcon_mode : uint8_t {
  /// Normal RF transmission and scheduling.
  active = 0,
  /// Reduced-duty-cycle LPI/LPD beacon transmission with minimized SIB1 broadcast.
  tx_minimal_beacon,
  /// Zero-emission RF silence with passive uplink sensing and UE context holdover.
  rx_only_silent,
};

/// Returns the canonical string representation of an EMCON operating mode.
inline constexpr std::string_view to_string(emcon_mode mode)
{
  switch (mode) {
    case emcon_mode::active:
      return "active";
    case emcon_mode::tx_minimal_beacon:
      return "tx_minimal_beacon";
    case emcon_mode::rx_only_silent:
      return "rx_only_silent";
  }
  return "active";
}

/// Parses a canonical string into an EMCON mode, returning std::nullopt on unrecognized input.
inline constexpr std::optional<emcon_mode> parse_emcon_mode(std::string_view str)
{
  if (str == "active") {
    return emcon_mode::active;
  }
  if (str == "tx_minimal_beacon") {
    return emcon_mode::tx_minimal_beacon;
  }
  if (str == "rx_only_silent") {
    return emcon_mode::rx_only_silent;
  }
  return std::nullopt;
}

/// [Implementation-defined] Validation limits for EMCON, LPI/LPD, and stealth TX power control.
struct defense_emcon_limits {
  /// [Implementation-defined] Default UE context holdover window during transient EMCON silence.
  static constexpr std::chrono::milliseconds default_holdover{30000};
  /// [Implementation-defined] Maximum configurable EMCON holdover window (1 hour).
  static constexpr std::chrono::milliseconds max_holdover{3600000};
  /// [Implementation-defined] Maximum downlink RF transmit power backoff in dB.
  static constexpr float max_dl_tx_backoff_db = 60.0f;
  /// [Implementation-defined] Maximum uplink closed-loop SINR target backoff in dB.
  static constexpr float max_ul_sinr_backoff_db = 30.0f;
  /// [Implementation-defined] Minimum allowed uplink closed-loop power cap in dB.
  static constexpr float min_ul_power_cap_db = -30.0f;
  /// [Implementation-defined] Maximum allowed uplink closed-loop power cap in dB.
  static constexpr float max_ul_power_cap_db = 24.0f;
};

/// Returns true if the SSB periodicity is a valid 3GPP TS 38.331 ssb-periodicityServingCell value.
inline constexpr bool is_valid_lpi_ssb_period(std::chrono::milliseconds period)
{
  switch (period.count()) {
    case 5:
    case 10:
    case 20:
    case 40:
    case 80:
    case 160:
      return true;
    default:
      return false;
  }
}

/// Returns true if the SIB1 retransmission periodicity override is a supported LPI cadence.
inline constexpr bool is_valid_lpi_sib1_period(std::chrono::milliseconds period)
{
  switch (period.count()) {
    case 20:
    case 40:
    case 80:
    case 160:
    case 320:
    case 640:
      return true;
    default:
      return false;
  }
}

/// Runtime LPI/LPD broadcast control update parameters.
struct lpi_broadcast_config {
  /// Optional SSB periodicity override; set clear_ssb_period_override to revert to cell default.
  std::optional<std::chrono::milliseconds> ssb_period_override;
  /// Reverts the SSB periodicity override to cell default when true.
  bool clear_ssb_period_override = false;
  /// Optional 64-bit tactical beam mask (bit i enables SSB index i).
  std::optional<uint64_t> ssb_beam_mask;
  /// Optional SIB1 retransmission periodicity override; set clear_sib1_period_override to revert.
  std::optional<std::chrono::milliseconds> sib1_rtx_period_override;
  /// Reverts the SIB1 periodicity override to cell default when true.
  bool clear_sib1_period_override = false;
  /// Optional on-demand SIB1 suppression toggle.
  std::optional<bool> on_demand_sib1_only;
};

/// Runtime stealth transmit power control update parameters.
struct stealth_power_config {
  /// Optional downlink RF TX gain backoff in dB relative to nominal RU TX gain.
  std::optional<float> dl_tx_backoff_db;
  /// Optional uplink closed-loop SINR target backoff in dB for PUSCH and PUCCH.
  std::optional<float> ul_sinr_backoff_db;
  /// Optional uplink closed-loop power adjustment upper cap in dB.
  std::optional<float> ul_power_cap_db;
  /// Clears the uplink closed-loop power adjustment cap when true.
  bool clear_ul_power_cap = false;
};

/// Static startup configuration for DU EMCON, LPI/LPD, and stealth power control.
struct defense_emcon_config {
  /// Initial EMCON operating mode at startup.
  emcon_mode initial_mode = emcon_mode::active;
  /// Holdover duration for preserving UE contexts during transient EMCON silence.
  std::chrono::milliseconds holdover_duration = defense_emcon_limits::default_holdover;
  /// Optional initial LPI SSB periodicity override.
  std::optional<std::chrono::milliseconds> lpi_ssb_period_override;
  /// Initial 64-bit SSB beam mask (all beams enabled by default).
  uint64_t lpi_ssb_beam_mask = ~uint64_t{0};
  /// Optional initial LPI SIB1 retransmission periodicity override.
  std::optional<std::chrono::milliseconds> lpi_sib1_rtx_period_override;
  /// Suppresses periodic SIB1 broadcast unless triggered on demand when true.
  bool on_demand_sib1_only = false;
  /// Initial downlink RF TX gain backoff in dB.
  float dl_tx_backoff_db = 0.0f;
  /// Initial uplink closed-loop SINR target backoff in dB.
  float ul_sinr_backoff_db = 0.0f;
  /// Optional initial uplink closed-loop power adjustment cap in dB.
  std::optional<float> ul_power_cap_db;
};

/// Immutable telemetry snapshot of current EMCON, LPI/LPD, and stealth power state.
struct emcon_status_snapshot {
  emcon_mode                               mode             = emcon_mode::active;
  bool                                     tx_muted         = false;
  uint64_t                                 suppressed_slots = 0;
  uint64_t                                 suppressed_ssbs  = 0;
  uint64_t                                 suppressed_sib1s = 0;
  uint64_t                                 mode_transitions = 0;
  std::chrono::milliseconds                holdover_configured{0};
  std::chrono::milliseconds                holdover_elapsed{0};
  bool                                     holdover_active  = false;
  bool                                     holdover_expired = false;
  std::optional<std::chrono::milliseconds> lpi_ssb_period_override;
  uint64_t                                 lpi_ssb_beam_mask = ~uint64_t{0};
  std::optional<std::chrono::milliseconds> lpi_sib1_rtx_period_override;
  bool                                     on_demand_sib1_only = false;
  float                                    dl_tx_backoff_db    = 0.0f;
  float                                    ul_sinr_backoff_db  = 0.0f;
  std::optional<float>                     ul_power_cap_db;
};

/// Public runtime control interface for DU EMCON, LPI/LPD broadcast, and stealth TX power control.
class defense_emcon_handler
{
public:
  virtual ~defense_emcon_handler() = default;

  /// Transitions EMCON operating posture and optionally updates the silence holdover duration.
  virtual bool set_emcon_mode(emcon_mode                               mode,
                              std::optional<std::chrono::milliseconds> holdover = std::nullopt) = 0;

  /// Returns the currently active EMCON operating mode.
  virtual emcon_mode get_emcon_mode() const = 0;

  /// Returns true while EMCON silence is active within its configured holdover window.
  virtual bool is_holdover_active() const = 0;

  /// Applies runtime LPI/LPD broadcast parameters (SSB cadence, beam mask, SIB1 cadence/gating).
  virtual bool apply_lpi_config(const lpi_broadcast_config& cfg) = 0;

  /// Applies runtime stealth DL TX gain backoff and UL closed-loop power backoff/cap.
  virtual bool apply_stealth_power_config(const stealth_power_config& cfg) = 0;

  /// Captures a consistent telemetry snapshot of EMCON, LPI/LPD, and stealth power state.
  virtual emcon_status_snapshot get_status() const = 0;

  /// Attaches Radio Unit EMCON and TX gain controllers for coordinated RF muting and DL backoff.
  virtual void attach_ru_controllers(ru_emcon_controller* ru_emcon,
                                     ru_gain_controller*  ru_gain,
                                     double               nominal_tx_gain_db = 0.0,
                                     unsigned             nof_tx_ports       = 1)
  {
    (void)ru_emcon;
    (void)ru_gain;
    (void)nominal_tx_gain_db;
    (void)nof_tx_ports;
  }

  /// Detaches Radio Unit controllers prior to Radio Unit shutdown.
  virtual void detach_ru_controllers() {}
};

} // namespace ocudu
