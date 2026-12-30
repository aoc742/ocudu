// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/du/du_high/defense_emcon_config.h"
#include "ocudu/ocudulog/logger.h"
#include <atomic>
#include <chrono>
#include <cstdint>
#include <optional>

namespace ocudu {

/// Lock-free runtime controller coordinating EMCON silence, LPI/LPD broadcast parameters, and stealth power backoff.
class emcon_controller final : public defense_emcon_handler
{
public:
  using clock_t = std::chrono::steady_clock;

  /// Constructs an EMCON controller initialized from static defense configuration.
  explicit emcon_controller(const defense_emcon_config& init_cfg = {});

  // See defense_emcon_handler interface for documentation.
  bool set_emcon_mode(emcon_mode mode, std::optional<std::chrono::milliseconds> holdover = std::nullopt) override;

  // See defense_emcon_handler interface for documentation.
  emcon_mode get_emcon_mode() const override { return mode_.load(std::memory_order_acquire); }

  // See defense_emcon_handler interface for documentation.
  bool is_holdover_active() const override { return is_holdover_active_at(now_ns()); }

  // See defense_emcon_handler interface for documentation.
  bool apply_lpi_config(const lpi_broadcast_config& cfg) override;

  // See defense_emcon_handler interface for documentation.
  bool apply_stealth_power_config(const stealth_power_config& cfg) override;

  // See defense_emcon_handler interface for documentation.
  emcon_status_snapshot get_status() const override { return get_status_at(now_ns()); }

  // See defense_emcon_handler interface for documentation.
  void attach_ru_controllers(ru_emcon_controller* ru_emcon,
                             ru_gain_controller*  ru_gain,
                             double               nominal_tx_gain_db = 0.0,
                             unsigned             nof_tx_ports       = 1) override;

  // See defense_emcon_handler interface for documentation.
  void detach_ru_controllers() override;

  /// Returns true when the current posture is zero-emission rx_only_silent.
  bool is_rx_only_silent() const noexcept { return mode_.load(std::memory_order_acquire) == emcon_mode::rx_only_silent; }

  /// Returns true when the current posture is tx_minimal_beacon.
  bool is_minimal_beacon() const noexcept
  {
    return mode_.load(std::memory_order_acquire) == emcon_mode::tx_minimal_beacon;
  }

  /// Evaluates whether EMCON silence holdover is active at the provided monotonic timestamp in nanoseconds.
  bool is_holdover_active_at(uint64_t timestamp_ns) const noexcept;

  /// Evaluates whether EMCON silence holdover has expired at the provided monotonic timestamp in nanoseconds.
  bool is_holdover_expired_at(uint64_t timestamp_ns) const noexcept;

  /// Returns a telemetry snapshot evaluated at the provided monotonic timestamp in nanoseconds.
  emcon_status_snapshot get_status_at(uint64_t timestamp_ns) const;

  /// Records a slot suppressed due to EMCON RF silence.
  void record_suppressed_slot() noexcept { suppressed_slots_.fetch_add(1U, std::memory_order_relaxed); }

  /// Records one or more SSB occasions suppressed due to EMCON RF silence.
  void record_suppressed_ssb(uint64_t count = 1U) noexcept
  {
    suppressed_ssbs_.fetch_add(count, std::memory_order_relaxed);
  }

  /// Records a SIB1 occasion suppressed due to EMCON RF silence or on-demand LPI gating.
  void record_suppressed_sib1(uint64_t count = 1U) noexcept
  {
    suppressed_sib1s_.fetch_add(count, std::memory_order_relaxed);
  }

  /// Returns the monotonic timestamp in nanoseconds of the most recent EMCON mode transition.
  uint64_t get_last_transition_ns() const noexcept { return last_transition_ns_.load(std::memory_order_acquire); }

  /// Returns the optional LPI SSB periodicity override.
  std::optional<std::chrono::milliseconds> get_lpi_ssb_period_override() const noexcept;

  /// Returns the active 64-bit LPI SSB tactical beam mask.
  uint64_t get_lpi_ssb_beam_mask() const noexcept { return lpi_ssb_beam_mask_.load(std::memory_order_acquire); }

  /// Returns the optional LPI SIB1 retransmission periodicity override.
  std::optional<std::chrono::milliseconds> get_lpi_sib1_rtx_period_override() const noexcept;

  /// Returns true if periodic SIB1 broadcast is gated for on-demand transmission only.
  bool is_on_demand_sib1_only() const noexcept { return on_demand_sib1_only_.load(std::memory_order_acquire); }

  /// Returns the active downlink RF transmit backoff in dB.
  float get_dl_tx_backoff_db() const noexcept { return dl_tx_backoff_db_.load(std::memory_order_acquire); }

  /// Returns the active uplink closed-loop SINR target backoff in dB.
  float get_ul_sinr_backoff_db() const noexcept { return ul_sinr_backoff_db_.load(std::memory_order_acquire); }

  /// Returns the optional uplink closed-loop power adjustment cap in dB.
  std::optional<float> get_ul_power_cap_db() const noexcept;

  /// Returns a monotonically increasing generation counter bumped on every stealth power update.
  uint64_t get_stealth_config_version() const noexcept
  {
    return stealth_config_version_.load(std::memory_order_acquire);
  }

  /// Sets a deterministic monotonic clock value in nanoseconds for unit testing; pass 0 to restore steady_clock.
  void set_test_clock_ns(uint64_t fake_now_ns) noexcept
  {
    test_clock_ns_.store(fake_now_ns, std::memory_order_release);
  }

private:
  uint64_t now_ns() const noexcept;
  void     apply_ru_tx_gain_backoff(float backoff_db);

  ocudulog::basic_logger& logger;

  /// Current EMCON posture.
  std::atomic<emcon_mode> mode_{emcon_mode::active};
  /// Monotonic steady timestamp (ns) of the latest mode transition.
  std::atomic<uint64_t> last_transition_ns_{0};
  /// Monotonic steady timestamp (ns) when rx_only_silent was entered, or 0 when not silent.
  std::atomic<uint64_t> silence_enter_ns_{0};
  /// Configured holdover duration in milliseconds.
  std::atomic<uint64_t> holdover_ms_{static_cast<uint64_t>(defense_emcon_limits::default_holdover.count())};
  /// Cumulative suppressed slot counter during EMCON silence.
  std::atomic<uint64_t> suppressed_slots_{0};
  /// Cumulative suppressed SSB occasion counter.
  std::atomic<uint64_t> suppressed_ssbs_{0};
  /// Cumulative suppressed SIB1 occasion counter.
  std::atomic<uint64_t> suppressed_sib1s_{0};
  /// Cumulative EMCON mode transition counter.
  std::atomic<uint64_t> mode_transitions_{0};

  /// LPI SSB periodicity override in milliseconds (0 disables override).
  std::atomic<uint32_t> lpi_ssb_period_ms_{0};
  /// 64-bit LPI SSB beam enable bitmask.
  std::atomic<uint64_t> lpi_ssb_beam_mask_{~uint64_t{0}};
  /// LPI SIB1 retransmission periodicity override in milliseconds (0 disables override).
  std::atomic<uint32_t> lpi_sib1_rtx_period_ms_{0};
  /// On-demand SIB1 suppression toggle.
  std::atomic<bool> on_demand_sib1_only_{false};

  /// Downlink RF TX gain backoff in dB.
  std::atomic<float> dl_tx_backoff_db_{0.0f};
  /// Uplink closed-loop SINR target backoff in dB.
  std::atomic<float> ul_sinr_backoff_db_{0.0f};
  /// Whether ul_power_cap_db_ is active.
  std::atomic<bool> has_ul_power_cap_db_{false};
  /// Uplink closed-loop power adjustment cap in dB.
  std::atomic<float> ul_power_cap_db_{0.0f};
  /// Version counter incremented on stealth power configuration changes.
  std::atomic<uint64_t> stealth_config_version_{0};

  /// Non-owning pointer to attached RU EMCON controller.
  std::atomic<ru_emcon_controller*> ru_emcon_ctrl_{nullptr};
  /// Non-owning pointer to attached RU gain controller.
  std::atomic<ru_gain_controller*> ru_gain_ctrl_{nullptr};
  /// Nominal RU TX gain baseline in dB used to compute attenuated TX gain.
  std::atomic<double> nominal_tx_gain_db_{0.0};
  /// Number of TX ports controlled during coordinated DL stealth power backoff.
  std::atomic<unsigned> nof_tx_ports_{1};

  /// Optional test clock override in nanoseconds (0 uses steady_clock).
  std::atomic<uint64_t> test_clock_ns_{0};
};

} // namespace ocudu
