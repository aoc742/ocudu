// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "emcon_controller.h"
#include "ocudu/ocudulog/ocudulog.h"
#include "ocudu/ru/ru_controller.h"
#include <algorithm>
#include <cmath>

using namespace ocudu;

emcon_controller::emcon_controller(const defense_emcon_config& init_cfg) : logger(ocudulog::fetch_basic_logger("SCHED"))
{
  holdover_ms_.store(static_cast<uint64_t>(std::clamp<int64_t>(
                         init_cfg.holdover_duration.count(), 0, defense_emcon_limits::max_holdover.count())),
                     std::memory_order_relaxed);

  if (init_cfg.lpi_ssb_period_override.has_value() && is_valid_lpi_ssb_period(*init_cfg.lpi_ssb_period_override)) {
    lpi_ssb_period_ms_.store(static_cast<uint32_t>(init_cfg.lpi_ssb_period_override->count()),
                             std::memory_order_relaxed);
  }
  lpi_ssb_beam_mask_.store(init_cfg.lpi_ssb_beam_mask, std::memory_order_relaxed);

  if (init_cfg.lpi_sib1_rtx_period_override.has_value() &&
      is_valid_lpi_sib1_period(*init_cfg.lpi_sib1_rtx_period_override)) {
    lpi_sib1_rtx_period_ms_.store(static_cast<uint32_t>(init_cfg.lpi_sib1_rtx_period_override->count()),
                                  std::memory_order_relaxed);
  }
  on_demand_sib1_only_.store(init_cfg.on_demand_sib1_only, std::memory_order_relaxed);

  if (std::isfinite(init_cfg.dl_tx_backoff_db) && init_cfg.dl_tx_backoff_db >= 0.0f) {
    dl_tx_backoff_db_.store(std::min(init_cfg.dl_tx_backoff_db, defense_emcon_limits::max_dl_tx_backoff_db),
                            std::memory_order_relaxed);
  }
  if (std::isfinite(init_cfg.ul_sinr_backoff_db) && init_cfg.ul_sinr_backoff_db >= 0.0f) {
    ul_sinr_backoff_db_.store(std::min(init_cfg.ul_sinr_backoff_db, defense_emcon_limits::max_ul_sinr_backoff_db),
                              std::memory_order_relaxed);
  }
  if (init_cfg.ul_power_cap_db.has_value() && std::isfinite(*init_cfg.ul_power_cap_db)) {
    const float clamped = std::clamp(
        *init_cfg.ul_power_cap_db, defense_emcon_limits::min_ul_power_cap_db, defense_emcon_limits::max_ul_power_cap_db);
    ul_power_cap_db_.store(clamped, std::memory_order_relaxed);
    has_ul_power_cap_db_.store(true, std::memory_order_relaxed);
  }

  mode_.store(init_cfg.initial_mode, std::memory_order_release);
  if (init_cfg.initial_mode == emcon_mode::rx_only_silent) {
    const uint64_t ts = now_ns();
    last_transition_ns_.store(ts, std::memory_order_release);
    silence_enter_ns_.store(ts, std::memory_order_release);
  }
}

uint64_t emcon_controller::now_ns() const noexcept
{
  const uint64_t override_ns = test_clock_ns_.load(std::memory_order_acquire);
  if (override_ns != 0U) {
    return override_ns;
  }
  const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(clock_t::now().time_since_epoch()).count();
  return ns > 0 ? static_cast<uint64_t>(ns) : 1ULL;
}

bool emcon_controller::set_emcon_mode(emcon_mode mode, std::optional<std::chrono::milliseconds> holdover)
{
  if (holdover.has_value()) {
    if (holdover->count() < 0 || holdover->count() > defense_emcon_limits::max_holdover.count()) {
      return false;
    }
    holdover_ms_.store(static_cast<uint64_t>(holdover->count()), std::memory_order_release);
  }

  const uint64_t   ts   = now_ns();
  const emcon_mode prev = mode_.exchange(mode, std::memory_order_acq_rel);

  if (mode == emcon_mode::rx_only_silent) {
    if (prev != emcon_mode::rx_only_silent) {
      silence_enter_ns_.store(ts, std::memory_order_release);
    }
  } else {
    silence_enter_ns_.store(0ULL, std::memory_order_release);
  }

  if (mode != prev) {
    last_transition_ns_.store(ts, std::memory_order_release);
    mode_transitions_.fetch_add(1U, std::memory_order_relaxed);
    logger.info("EMCON posture transition: {} -> {} (holdover_ms={})",
                to_string(prev),
                to_string(mode),
                holdover_ms_.load(std::memory_order_acquire));
  }

  // Propagate RF TX mute state immediately to the Radio Unit when attached.
  if (ru_emcon_controller* ru_emcon = ru_emcon_ctrl_.load(std::memory_order_acquire); ru_emcon != nullptr) {
    ru_emcon->set_emcon_tx_mute(mode == emcon_mode::rx_only_silent);
  }

  return true;
}

bool emcon_controller::apply_lpi_config(const lpi_broadcast_config& cfg)
{
  if (cfg.ssb_period_override.has_value() && !is_valid_lpi_ssb_period(*cfg.ssb_period_override)) {
    return false;
  }
  if (cfg.sib1_rtx_period_override.has_value() && !is_valid_lpi_sib1_period(*cfg.sib1_rtx_period_override)) {
    return false;
  }

  if (cfg.clear_ssb_period_override) {
    lpi_ssb_period_ms_.store(0U, std::memory_order_release);
  } else if (cfg.ssb_period_override.has_value()) {
    lpi_ssb_period_ms_.store(static_cast<uint32_t>(cfg.ssb_period_override->count()), std::memory_order_release);
  }

  if (cfg.ssb_beam_mask.has_value()) {
    lpi_ssb_beam_mask_.store(*cfg.ssb_beam_mask, std::memory_order_release);
  }

  if (cfg.clear_sib1_period_override) {
    lpi_sib1_rtx_period_ms_.store(0U, std::memory_order_release);
  } else if (cfg.sib1_rtx_period_override.has_value()) {
    lpi_sib1_rtx_period_ms_.store(static_cast<uint32_t>(cfg.sib1_rtx_period_override->count()),
                                  std::memory_order_release);
  }

  if (cfg.on_demand_sib1_only.has_value()) {
    on_demand_sib1_only_.store(*cfg.on_demand_sib1_only, std::memory_order_release);
  }

  logger.info("LPI/LPD broadcast config updated: ssb_period_ms={} ssb_beam_mask=0x{:x} sib1_period_ms={} "
              "on_demand_sib1_only={}",
              lpi_ssb_period_ms_.load(std::memory_order_acquire),
              lpi_ssb_beam_mask_.load(std::memory_order_acquire),
              lpi_sib1_rtx_period_ms_.load(std::memory_order_acquire),
              on_demand_sib1_only_.load(std::memory_order_acquire));

  return true;
}

bool emcon_controller::apply_stealth_power_config(const stealth_power_config& cfg)
{
  if (cfg.dl_tx_backoff_db.has_value()) {
    const float v = *cfg.dl_tx_backoff_db;
    if (!std::isfinite(v) || v < 0.0f || v > defense_emcon_limits::max_dl_tx_backoff_db) {
      return false;
    }
  }
  if (cfg.ul_sinr_backoff_db.has_value()) {
    const float v = *cfg.ul_sinr_backoff_db;
    if (!std::isfinite(v) || v < 0.0f || v > defense_emcon_limits::max_ul_sinr_backoff_db) {
      return false;
    }
  }
  if (cfg.ul_power_cap_db.has_value()) {
    const float v = *cfg.ul_power_cap_db;
    if (!std::isfinite(v) || v < defense_emcon_limits::min_ul_power_cap_db ||
        v > defense_emcon_limits::max_ul_power_cap_db) {
      return false;
    }
  }

  if (cfg.dl_tx_backoff_db.has_value()) {
    dl_tx_backoff_db_.store(*cfg.dl_tx_backoff_db, std::memory_order_release);
    apply_ru_tx_gain_backoff(*cfg.dl_tx_backoff_db);
  }
  if (cfg.ul_sinr_backoff_db.has_value()) {
    ul_sinr_backoff_db_.store(*cfg.ul_sinr_backoff_db, std::memory_order_release);
  }
  if (cfg.clear_ul_power_cap) {
    has_ul_power_cap_db_.store(false, std::memory_order_release);
  } else if (cfg.ul_power_cap_db.has_value()) {
    ul_power_cap_db_.store(*cfg.ul_power_cap_db, std::memory_order_release);
    has_ul_power_cap_db_.store(true, std::memory_order_release);
  }

  stealth_config_version_.fetch_add(1U, std::memory_order_acq_rel);

  logger.info("Stealth power config updated: dl_tx_backoff_db={:.2f} ul_sinr_backoff_db={:.2f} ul_power_cap_active={}",
              dl_tx_backoff_db_.load(std::memory_order_acquire),
              ul_sinr_backoff_db_.load(std::memory_order_acquire),
              has_ul_power_cap_db_.load(std::memory_order_acquire));

  return true;
}

void emcon_controller::attach_ru_controllers(ru_emcon_controller* ru_emcon,
                                             ru_gain_controller*  ru_gain,
                                             double               nominal_tx_gain_db,
                                             unsigned             nof_tx_ports)
{
  nominal_tx_gain_db_.store(nominal_tx_gain_db, std::memory_order_release);
  nof_tx_ports_.store(std::max(1U, nof_tx_ports), std::memory_order_release);
  ru_emcon_ctrl_.store(ru_emcon, std::memory_order_release);
  ru_gain_ctrl_.store(ru_gain, std::memory_order_release);

  // Synchronize any pre-existing EMCON silence or DL backoff state to the newly attached RU.
  if (ru_emcon != nullptr) {
    ru_emcon->set_emcon_tx_mute(is_rx_only_silent());
  }
  const float current_backoff = dl_tx_backoff_db_.load(std::memory_order_acquire);
  if (ru_gain != nullptr && current_backoff > 0.0f) {
    apply_ru_tx_gain_backoff(current_backoff);
  }
}

void emcon_controller::detach_ru_controllers()
{
  ru_emcon_ctrl_.store(nullptr, std::memory_order_release);
  ru_gain_ctrl_.store(nullptr, std::memory_order_release);
}

void emcon_controller::apply_ru_tx_gain_backoff(float backoff_db)
{
  ru_gain_controller* gain_ctrl = ru_gain_ctrl_.load(std::memory_order_acquire);
  if (gain_ctrl == nullptr) {
    return;
  }
  const double   nominal_gain = nominal_tx_gain_db_.load(std::memory_order_acquire);
  const double   target_gain  = nominal_gain - static_cast<double>(backoff_db);
  const unsigned ports        = nof_tx_ports_.load(std::memory_order_acquire);
  for (unsigned port_id = 0; port_id != ports; ++port_id) {
    if (!gain_ctrl->set_tx_gain(port_id, target_gain)) {
      logger.warning("Failed to apply stealth TX gain backoff ({:.2f} dB, target={:.2f} dB) on RU port={}",
                     backoff_db,
                     target_gain,
                     port_id);
    }
  }
}

bool emcon_controller::is_holdover_active_at(uint64_t timestamp_ns) const noexcept
{
  if (mode_.load(std::memory_order_acquire) != emcon_mode::rx_only_silent) {
    return false;
  }
  const uint64_t enter_ns   = silence_enter_ns_.load(std::memory_order_acquire);
  const uint64_t hold_ms    = holdover_ms_.load(std::memory_order_acquire);
  if (enter_ns == 0ULL || hold_ms == 0ULL) {
    return false;
  }
  const uint64_t elapsed_ns = (timestamp_ns >= enter_ns) ? (timestamp_ns - enter_ns) : 0ULL;
  return elapsed_ns < hold_ms * 1000000ULL;
}

bool emcon_controller::is_holdover_expired_at(uint64_t timestamp_ns) const noexcept
{
  if (mode_.load(std::memory_order_acquire) != emcon_mode::rx_only_silent) {
    return false;
  }
  const uint64_t enter_ns = silence_enter_ns_.load(std::memory_order_acquire);
  const uint64_t hold_ms  = holdover_ms_.load(std::memory_order_acquire);
  if (enter_ns == 0ULL) {
    return false;
  }
  const uint64_t elapsed_ns = (timestamp_ns >= enter_ns) ? (timestamp_ns - enter_ns) : 0ULL;
  return elapsed_ns >= hold_ms * 1000000ULL;
}

std::optional<std::chrono::milliseconds> emcon_controller::get_lpi_ssb_period_override() const noexcept
{
  const uint32_t period_ms = lpi_ssb_period_ms_.load(std::memory_order_acquire);
  if (period_ms == 0U) {
    return std::nullopt;
  }
  return std::chrono::milliseconds{period_ms};
}

std::optional<std::chrono::milliseconds> emcon_controller::get_lpi_sib1_rtx_period_override() const noexcept
{
  const uint32_t period_ms = lpi_sib1_rtx_period_ms_.load(std::memory_order_acquire);
  if (period_ms == 0U) {
    return std::nullopt;
  }
  return std::chrono::milliseconds{period_ms};
}

std::optional<float> emcon_controller::get_ul_power_cap_db() const noexcept
{
  if (!has_ul_power_cap_db_.load(std::memory_order_acquire)) {
    return std::nullopt;
  }
  return ul_power_cap_db_.load(std::memory_order_acquire);
}

emcon_status_snapshot emcon_controller::get_status_at(uint64_t timestamp_ns) const
{
  emcon_status_snapshot snap;
  snap.mode             = mode_.load(std::memory_order_acquire);
  snap.tx_muted         = (snap.mode == emcon_mode::rx_only_silent);
  snap.suppressed_slots = suppressed_slots_.load(std::memory_order_relaxed);
  snap.suppressed_ssbs  = suppressed_ssbs_.load(std::memory_order_relaxed);
  snap.suppressed_sib1s = suppressed_sib1s_.load(std::memory_order_relaxed);
  snap.mode_transitions = mode_transitions_.load(std::memory_order_relaxed);

  const uint64_t hold_ms   = holdover_ms_.load(std::memory_order_acquire);
  snap.holdover_configured = std::chrono::milliseconds{hold_ms};

  if (snap.mode == emcon_mode::rx_only_silent) {
    const uint64_t enter_ns = silence_enter_ns_.load(std::memory_order_acquire);
    if (enter_ns != 0ULL && timestamp_ns >= enter_ns) {
      snap.holdover_elapsed = std::chrono::milliseconds{(timestamp_ns - enter_ns) / 1000000ULL};
    }
    snap.holdover_active  = is_holdover_active_at(timestamp_ns);
    snap.holdover_expired = is_holdover_expired_at(timestamp_ns);
  }

  snap.lpi_ssb_period_override      = get_lpi_ssb_period_override();
  snap.lpi_ssb_beam_mask            = get_lpi_ssb_beam_mask();
  snap.lpi_sib1_rtx_period_override = get_lpi_sib1_rtx_period_override();
  snap.on_demand_sib1_only          = is_on_demand_sib1_only();
  snap.dl_tx_backoff_db             = get_dl_tx_backoff_db();
  snap.ul_sinr_backoff_db           = get_ul_sinr_backoff_db();
  snap.ul_power_cap_db              = get_ul_power_cap_db();

  return snap;
}
