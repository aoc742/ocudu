// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/ran/slot_point.h"
#include <atomic>
#include <cstdint>

namespace ocudu {

/// Hardware RF front-end half-duplex mode for IAB TDD MT/DU RF isolation.
enum class rf_duplex_mode : uint8_t {
  tx_active = 0,
  rx_active,
  guard_blanked,
};

/// Atomic RF front-end blanking telemetry counters.
struct rf_frontend_blanking_telemetry {
  uint64_t tx_blanked_symbols = 0;
  uint64_t rx_blanked_symbols = 0;
  uint64_t guard_transitions  = 0;
};

/// Abstract controller for half-duplex RF front-end T/R switch / PA blanking via GPIO/ATR.
class rf_frontend_blanking_controller
{
public:
  virtual ~rf_frontend_blanking_controller() = default;

  /// Switches the RF front-end state within <= 1 OFDM symbol / guard period.
  virtual bool set_duplex_mode(rf_duplex_mode mode) noexcept = 0;

  /// Returns the currently commanded RF front-end state.
  virtual rf_duplex_mode current_mode() const noexcept = 0;

  /// Applies slot/symbol duplex blanking state and updates lock-free telemetry counters.
  virtual bool on_symbol_state(slot_point slot, uint8_t symbol_idx, rf_duplex_mode mode) noexcept
  {
    (void)slot;
    (void)symbol_idx;
    const rf_duplex_mode prev = current_mode();
    const bool           ok   = set_duplex_mode(mode);
    record_symbol_transition(prev, mode);
    return ok;
  }

  uint64_t tx_blanked_symbols() const noexcept { return tx_blanked_symbols_.load(std::memory_order_relaxed); }
  uint64_t rx_blanked_symbols() const noexcept { return rx_blanked_symbols_.load(std::memory_order_relaxed); }
  uint64_t guard_transitions() const noexcept { return guard_transitions_.load(std::memory_order_relaxed); }

  rf_frontend_blanking_telemetry get_telemetry() const noexcept
  {
    return {tx_blanked_symbols(), rx_blanked_symbols(), guard_transitions()};
  }

protected:
  void record_symbol_transition(rf_duplex_mode prev, rf_duplex_mode mode) noexcept
  {
    if (mode != prev) {
      guard_transitions_.fetch_add(1U, std::memory_order_relaxed);
    }
    if (mode == rf_duplex_mode::rx_active) {
      tx_blanked_symbols_.fetch_add(1U, std::memory_order_relaxed);
    } else if (mode == rf_duplex_mode::tx_active) {
      rx_blanked_symbols_.fetch_add(1U, std::memory_order_relaxed);
    } else {
      tx_blanked_symbols_.fetch_add(1U, std::memory_order_relaxed);
      rx_blanked_symbols_.fetch_add(1U, std::memory_order_relaxed);
    }
  }

private:
  std::atomic<uint64_t> tx_blanked_symbols_{0};
  std::atomic<uint64_t> rx_blanked_symbols_{0};
  std::atomic<uint64_t> guard_transitions_{0};
};

/// Null / software-ZMQ fallback implementation when no physical GPIO/ATR RF switch is attached.
class null_rf_frontend_blanking final : public rf_frontend_blanking_controller
{
public:
  bool set_duplex_mode(rf_duplex_mode mode) noexcept override
  {
    state.store(mode, std::memory_order_release);
    return true;
  }

  rf_duplex_mode current_mode() const noexcept override { return state.load(std::memory_order_acquire); }

private:
  std::atomic<rf_duplex_mode> state{rf_duplex_mode::guard_blanked};
};

} // namespace ocudu
