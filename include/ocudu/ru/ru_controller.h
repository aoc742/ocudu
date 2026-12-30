// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/ran/phy_time_unit.h"
#include <chrono>
#include <optional>

namespace ocudu {

/// \brief Radio Unit - operation control interface.
///
/// Allows starting and stopping the Radio Unit.
///
/// \remark The methods \c start() and \c stop() must be called in order and only once; other uses will result in
/// undefined behavior.
class ru_operation_controller
{
public:
  virtual ~ru_operation_controller() = default;

  /// \brief Starts the Radio Unit operation.
  /// \note Caller will be blocked until the controller is fully started.
  virtual void start() = 0;

  /// \brief Stops the Radio Unit operation.
  /// \note Caller will be blocked until the controller is fully stopped.
  virtual void stop() = 0;
};

/// \brief Radio Unit - gain control interface.
///
/// Allows to modify the gain of the transmission and reception ports of the Radio Unit.
class ru_gain_controller
{
public:
  virtual ~ru_gain_controller() = default;

  /// \brief Sets the transmission gain for the specified port.
  /// \param[in] port_id Port identifier.
  /// \param[in] gain_dB Transmission gain in dB.
  /// \return \c true if the operation is successful, \c false otherwise.
  virtual bool set_tx_gain(unsigned port_id, double gain_dB) = 0;

  /// \brief Sets the receive gain for the specified port.
  /// \param[in] port_id Port identifier.
  /// \param[in] gain_dB Receive gain in dB.
  /// \return \c true if the operation is successful, \c false otherwise.
  virtual bool set_rx_gain(unsigned port_id, double gain_dB) = 0;
};

/// \brief Structure used to set CFO via RU CFO controller.
struct cfo_compensation_request {
  using time_point = std::chrono::system_clock::time_point;
  /// Carrier Frequency Offset in Hz.
  float cfo_hz = 0.0;
  /// Carrier Frequency Offset drift in Hz/s relative to the start time. Set it to 0 for no drift.
  float cfo_drift_hz_s = 0.0;
  /// Optional timestamp at which the CFO command is applied. Set to \c std::nullopt for applying it immediately.
  std::optional<time_point> start_timestamp;
};

/// \brief Radio Unit - carrier frequency offset control interface.
///
/// Provides an interface for modifying the carrier frequency offset for downlink and uplink in runtime.
class ru_cfo_controller
{
public:
  /// Default destructor.
  virtual ~ru_cfo_controller() = default;

  /// \brief Sets the downlink carrier frequency offset for the specified sector.
  /// \param[in] sector_id Sector identifier.
  /// \param[in] cfo_request CFO config to be set.
  /// \return \c true if the operation is successful, \c false otherwise.
  virtual bool set_tx_cfo(unsigned sector_id, const cfo_compensation_request& cfo_request) = 0;

  /// \brief Sets the uplink carrier frequency offset for the specified sector.
  /// \param[in] sector_id Sector identifier.
  /// \param[in] cfo_request CFO config to be set.
  /// \return \c true if the operation is successful, \c false otherwise.
  virtual bool set_rx_cfo(unsigned sector_id, const cfo_compensation_request& cfo_request) = 0;
};

/// \brief Radio Unit - carrier center frequency control interface.
///
/// Provides an interface for modifying the carrier center frequency for downlink and uplink in runtime.
class ru_center_frequency_controller
{
public:
  /// Default destructor.
  virtual ~ru_center_frequency_controller() = default;

  /// \brief Sets the downlink carrier center frequency for the specified sector.
  /// \param[in] sector_id Sector identifier.
  /// \param[in] center_freq_Hz Center frequency in Hertz.
  /// \return \c true if the operation is successful, \c false otherwise.
  virtual bool set_tx_center_frequency(unsigned sector_id, double center_freq_Hz) = 0;

  /// \brief Sets the uplink carrier center frequency for the specified sector.
  /// \param[in] sector_id Sector identifier.
  /// \param[in] center_freq_Hz Center frequency in Hertz.
  /// \return \c true if the operation is successful, \c false otherwise.
  virtual bool set_rx_center_frequency(unsigned sector_id, double center_freq_Hz) = 0;
};

/// \brief Radio Unit - transmit time offset control interface.
///
/// Allows setting in runtime a transmit time offset. The transmit signal continuity is not guaranteed for the slot in
/// which the transmission time offset is applied.
class ru_tx_time_offset_controller
{
public:
  /// Default destructor.
  virtual ~ru_tx_time_offset_controller() = default;

  /// \brief Sets the transmit time offset for a specified sector.
  /// \param[in] sector_id      Sector identifier.
  /// \param[in] tx_time_offset Time offset value.
  /// \return \c true if the operation is successful, \c false otherwise.
  virtual bool set_tx_time_offset(unsigned sector_id, phy_time_unit tx_time_offset) = 0;
};

/// \brief Radio Unit - runtime fine SFN0 timing synchronization control interface.
class ru_timing_sync_controller
{
public:
  virtual ~ru_timing_sync_controller() = default;

  /// Sets the fine SFN0 sample offset for a given sector.
  virtual bool set_sfn0_fine_offset(unsigned sector_id, int64_t offset_samples) = 0;

  /// Returns the current fine SFN0 sample offset for a given sector.
  virtual int64_t get_sfn0_fine_offset(unsigned sector_id) const = 0;

  /// Returns the RU baseband sampling rate in Hz.
  virtual double get_sampling_rate_hz() const = 0;
};

/// Radio Unit EMCON downlink transmit-mute control interface.
class ru_emcon_controller
{
public:
  virtual ~ru_emcon_controller() = default;

  /// Enables or disables instant EMCON TX mute across all sectors.
  virtual bool set_emcon_tx_mute(bool mute) = 0;

  /// Returns true if EMCON TX mute is active across all sectors.
  virtual bool is_emcon_tx_muted() const = 0;

  /// Returns the total number of EMCON-muted TX slots across all sectors.
  virtual uint64_t get_emcon_muted_tx_slots() const = 0;
};

/// \brief Radio Unit - control interface.
///
/// Allows starting and stopping the Radio Unit.
///
/// \remark The methods \c start() and \c stop() must be called in order and only once; other uses will result in
/// undefined behavior.
class ru_controller
{
public:
  /// Default destructor.
  virtual ~ru_controller() = default;

  /// Returns the operation controller of this Radio Unit.
  virtual ru_operation_controller& get_operation_controller() = 0;

  /// Returns the gain controller of this Radio Unit or nullptr if the Radio Unit does not support it.
  virtual ru_gain_controller* get_gain_controller() = 0;

  /// Returns the carrier frequency offset controller of this Radio Unit or nullptr if the Radio Unit does not support
  /// it.
  virtual ru_cfo_controller* get_cfo_controller() = 0;

  /// Returns the carrier center frequency controller of this Radio Unit or \c nullptr if the Radio Unit does not
  /// support.
  virtual ru_center_frequency_controller* get_center_frequency_controller() = 0;

  /// Returns the transmit time offset controller of this Radio Unit or nullptr if the Radio unit does not support it.
  virtual ru_tx_time_offset_controller* get_tx_time_offset_controller() = 0;

  /// Returns the timing synchronization controller of this Radio Unit or nullptr if unsupported.
  virtual ru_timing_sync_controller* get_timing_sync_controller() { return nullptr; }

  /// Returns the EMCON controller of this Radio Unit or nullptr if unsupported.
  virtual ru_emcon_controller* get_emcon_controller() { return nullptr; }
};

} // namespace ocudu
