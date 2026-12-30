// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "ocudu/ran/defense/timing_sync_supervisor.h"
#include <algorithm>
#include <cmath>
#include <cstdlib>

using namespace ocudu;
using namespace ocudu::defense;

namespace {

constexpr int64_t max_projected_budget_ms = 1000000000000LL; // 10^12 ms (~31.7 years) cap to avoid int64 overflow.

int64_t abs_i64(int64_t v) noexcept
{
  return v < 0 ? -v : v;
}

} // namespace

std::string_view ocudu::defense::to_string(timing_sync_source source) noexcept
{
  switch (source) {
    case timing_sync_source::gnss_ptp:
      return "gnss_ptp";
    case timing_sync_source::csac_holdover:
      return "csac_holdover";
    case timing_sync_source::ota_iab_sync:
      return "ota_iab_sync";
    case timing_sync_source::freerun_degraded:
      return "freerun_degraded";
  }
  return "freerun_degraded";
}

std::optional<timing_sync_source> ocudu::defense::parse_timing_sync_source(std::string_view text) noexcept
{
  if (text == "gnss_ptp") {
    return timing_sync_source::gnss_ptp;
  }
  if (text == "csac_holdover") {
    return timing_sync_source::csac_holdover;
  }
  if (text == "ota_iab_sync") {
    return timing_sync_source::ota_iab_sync;
  }
  if (text == "freerun_degraded") {
    return timing_sync_source::freerun_degraded;
  }
  return std::nullopt;
}

std::string_view ocudu::defense::to_string(timing_sync_state state) noexcept
{
  switch (state) {
    case timing_sync_state::locked:
      return "locked";
    case timing_sync_state::holdover:
      return "holdover";
    case timing_sync_state::ota_assisted:
      return "ota_assisted";
    case timing_sync_state::degraded:
      return "degraded";
    case timing_sync_state::fault_blanked:
      return "fault_blanked";
  }
  return "degraded";
}

std::string_view ocudu::defense::to_string(holdover_oscillator_type osc) noexcept
{
  switch (osc) {
    case holdover_oscillator_type::csac:
      return "csac";
    case holdover_oscillator_type::ocxo:
      return "ocxo";
    case holdover_oscillator_type::tcxo:
      return "tcxo";
  }
  return "csac";
}

std::optional<holdover_oscillator_type> ocudu::defense::parse_holdover_oscillator_type(std::string_view text) noexcept
{
  if (text == "csac") {
    return holdover_oscillator_type::csac;
  }
  if (text == "ocxo") {
    return holdover_oscillator_type::ocxo;
  }
  if (text == "tcxo") {
    return holdover_oscillator_type::tcxo;
  }
  return std::nullopt;
}

std::string_view ocudu::defense::to_string(timing_reject_reason reason) noexcept
{
  switch (reason) {
    case timing_reject_reason::none:
      return "none";
    case timing_reject_reason::source_unlocked:
      return "source_unlocked";
    case timing_reject_reason::source_quarantined:
      return "source_quarantined";
    case timing_reject_reason::phase_step_exceeded:
      return "phase_step_exceeded";
    case timing_reject_reason::freq_slew_exceeded:
      return "freq_slew_exceeded";
    case timing_reject_reason::recovery_pending:
      return "recovery_pending";
    case timing_reject_reason::invalid_timestamp:
      return "invalid_timestamp";
    case timing_reject_reason::rf_blanked:
      return "rf_blanked";
    case timing_reject_reason::source_not_selected:
      return "source_not_selected";
  }
  return "none";
}

timing_sync_supervisor::timing_sync_supervisor(const timing_sync_supervisor_config& cfg_,
                                               ocudulog::basic_logger*              logger_) :
  cfg(cfg_),
  logger(logger_),
  active_source(cfg_.csac_available ? timing_sync_source::csac_holdover : timing_sync_source::freerun_degraded),
  state(cfg_.csac_available ? timing_sync_state::holdover : timing_sync_state::degraded),
  csac_healthy(cfg_.csac_available)
{
  if (cfg.phase_error_budget_ns <= 0.0) {
    cfg.phase_error_budget_ns = default_tdd_phase_error_budget_ns;
  }
  if (cfg.recovery_clean_samples == 0) {
    cfg.recovery_clean_samples = 1;
  }
  cfg.guard_expand_threshold_ratio = std::clamp(cfg.guard_expand_threshold_ratio, 0.05, 1.0);
}

void timing_sync_supervisor::set_policy_callbacks(timing_sync_policy_callbacks callbacks_)
{
  std::lock_guard<std::mutex> lock(mutex);
  callbacks = std::move(callbacks_);
}

double timing_sync_supervisor::get_holdover_oscillator_drift_ppb_locked() const noexcept
{
  switch (cfg.local_oscillator) {
    case holdover_oscillator_type::csac:
      return std::max(0.0, cfg.csac_drift_ppb);
    case holdover_oscillator_type::ocxo:
      return std::max(0.0, cfg.ocxo_drift_ppb);
    case holdover_oscillator_type::tcxo:
      return std::max(0.0, cfg.tcxo_drift_ppb);
  }
  return std::max(0.0, cfg.csac_drift_ppb);
}

double timing_sync_supervisor::get_active_drift_ppb_locked() const noexcept
{
  switch (active_source) {
    case timing_sync_source::gnss_ptp:
      return 0.0;
    case timing_sync_source::ota_iab_sync:
      return 0.0;
    case timing_sync_source::csac_holdover:
      return get_holdover_oscillator_drift_ppb_locked();
    case timing_sync_source::freerun_degraded:
      return std::max(0.0, cfg.tcxo_drift_ppb);
  }
  return std::max(0.0, cfg.tcxo_drift_ppb);
}

bool timing_sync_supervisor::is_in_active_quarantine_locked(time_point now) const noexcept
{
  return quarantine_until.has_value() && now < *quarantine_until;
}

bool timing_sync_supervisor::is_gnss_blocked_locked(time_point now) const noexcept
{
  return is_in_active_quarantine_locked(now) || awaiting_recovery;
}

void timing_sync_supervisor::accumulate_drift_locked(int64_t dt_ns) noexcept
{
  if (dt_ns <= 0) {
    return;
  }

  const double drift_ppb = get_active_drift_ppb_locked();
  if (active_source == timing_sync_source::gnss_ptp) {
    return;
  }

  if (active_source == timing_sync_source::ota_iab_sync) {
    // Track local oscillator drift between periodic OTA timing updates until the next clean OTA sample refreshes it.
    const double local_ppb = csac_healthy ? get_holdover_oscillator_drift_ppb_locked() : std::max(0.0, cfg.tcxo_drift_ppb);
    const double dt_s      = static_cast<double>(dt_ns) * 1e-9;
    estimated_phase_error_ns += local_ppb * dt_s;
    return;
  }

  const double t0_s            = static_cast<double>(holdover_elapsed_ns) * 1e-9;
  holdover_elapsed_ns += dt_ns;
  const double t1_s            = static_cast<double>(holdover_elapsed_ns) * 1e-9;
  const double dt_s            = static_cast<double>(dt_ns) * 1e-9;
  const double aging_ppb_per_s = std::max(0.0, cfg.drift_aging_ppb_per_day) / 86400.0;
  const double delta_phase_ns  = drift_ppb * dt_s + 0.5 * aging_ppb_per_s * (t1_s * t1_s - t0_s * t0_s);
  estimated_phase_error_ns += std::max(0.0, delta_phase_ns);
}

void timing_sync_supervisor::advance_time_locked(time_point now)
{
  if (!last_eval_time.has_value()) {
    last_eval_time = now;
    select_source_locked(now);
    return;
  }

  if (now <= *last_eval_time) {
    return;
  }

  time_point cursor = *last_eval_time;

  // Handle GNSS sample timeout at the exact boundary so holdover drift starts when GNSS loss occurs.
  if (gnss_healthy && last_gnss_sample_time.has_value() && cfg.gnss_sample_timeout.count() > 0) {
    const time_point gnss_deadline = *last_gnss_sample_time + cfg.gnss_sample_timeout;
    if (now > gnss_deadline) {
      if (gnss_deadline > cursor) {
        accumulate_drift_locked(std::chrono::duration_cast<std::chrono::nanoseconds>(gnss_deadline - cursor).count());
        cursor = gnss_deadline;
      }
      gnss_healthy = false;
      if (logger != nullptr) {
        logger->warning("PNT GNSS/PTP sample timeout after {} ms; falling back from gnss_ptp",
                        cfg.gnss_sample_timeout.count());
      }
      select_source_locked(cursor);
    }
  }

  // Handle OTA IAB sample timeout at the exact boundary.
  if (ota_healthy && last_ota_sample_time.has_value() && cfg.ota_sample_timeout.count() > 0) {
    const time_point ota_deadline = *last_ota_sample_time + cfg.ota_sample_timeout;
    if (now > ota_deadline) {
      if (ota_deadline > cursor) {
        accumulate_drift_locked(std::chrono::duration_cast<std::chrono::nanoseconds>(ota_deadline - cursor).count());
        cursor = ota_deadline;
      }
      ota_healthy = false;
      if (logger != nullptr) {
        logger->warning("PNT OTA IAB sync timeout after {} ms; marking ota_iab_sync stale",
                        cfg.ota_sample_timeout.count());
      }
      select_source_locked(cursor);
    }
  }

  if (now > cursor) {
    accumulate_drift_locked(std::chrono::duration_cast<std::chrono::nanoseconds>(now - cursor).count());
  }

  last_eval_time = now;
  select_source_locked(now);
}

void timing_sync_supervisor::select_source_locked(time_point now)
{
  timing_sync_source desired = timing_sync_source::freerun_degraded;

  if (source_override.has_value()) {
    const timing_sync_source forced = *source_override;
    if (forced == timing_sync_source::gnss_ptp) {
      // Never lock onto a quarantined/spoofed GNSS reference even when overridden, until quarantine clears.
      if (!is_gnss_blocked_locked(now) && gnss_healthy) {
        desired = timing_sync_source::gnss_ptp;
      } else if (csac_healthy) {
        desired = timing_sync_source::csac_holdover;
      } else if (ota_healthy) {
        desired = timing_sync_source::ota_iab_sync;
      } else {
        desired = timing_sync_source::freerun_degraded;
      }
    } else {
      desired = forced;
    }
  } else {
    if (gnss_healthy && !is_gnss_blocked_locked(now)) {
      desired = timing_sync_source::gnss_ptp;
    } else if (csac_healthy) {
      desired = timing_sync_source::csac_holdover;
    } else if (ota_healthy) {
      desired = timing_sync_source::ota_iab_sync;
    } else {
      desired = timing_sync_source::freerun_degraded;
    }
  }

  if (desired != active_source) {
    const timing_sync_source prev = active_source;
    active_source                 = desired;

    if (active_source == timing_sync_source::gnss_ptp) {
      holdover_elapsed_ns      = 0;
      estimated_phase_error_ns = 0.0;
    } else if (active_source == timing_sync_source::ota_iab_sync && ota_healthy) {
      holdover_elapsed_ns      = 0;
      estimated_phase_error_ns = std::max(0.0, cfg.ota_residual_uncertainty_ns);
    } else if (prev == timing_sync_source::gnss_ptp) {
      // Entering holdover or freerun from locked GNSS starts a fresh holdover interval.
      holdover_elapsed_ns      = 0;
      estimated_phase_error_ns = 0.0;
    }

    if (logger != nullptr) {
      logger->info("PNT timing source transition: {} -> {} (override={})",
                   to_string(prev),
                   to_string(active_source),
                   source_override.has_value() ? to_string(*source_override) : "auto");
    }
  }
}

void timing_sync_supervisor::evaluate_state_locked(time_point now, pending_notifications& notif)
{
  const timing_sync_state prev_state        = state;
  const bool              prev_guard_expand = guard_expand_recommended;
  const bool              prev_rf_blanked   = rf_blanked;

  const double guard_threshold_ns = cfg.guard_expand_threshold_ratio * cfg.phase_error_budget_ns;
  const bool   budget_exceeded    = estimated_phase_error_ns > cfg.phase_error_budget_ns;
  const bool   guard_crossed      = estimated_phase_error_ns >= guard_threshold_ns;

  timing_sync_state next_state = state;
  bool              next_guard = false;
  bool              next_blank = false;

  if (budget_exceeded && cfg.blank_rf_on_budget_exceeded) {
    next_state = timing_sync_state::fault_blanked;
    next_guard = true;
    next_blank = true;
  } else if (guard_crossed) {
    next_state = timing_sync_state::degraded;
    next_guard = true;
    next_blank = false;
  } else {
    switch (active_source) {
      case timing_sync_source::gnss_ptp:
        next_state = timing_sync_state::locked;
        break;
      case timing_sync_source::csac_holdover:
        next_state = timing_sync_state::holdover;
        break;
      case timing_sync_source::ota_iab_sync:
        next_state = timing_sync_state::ota_assisted;
        break;
      case timing_sync_source::freerun_degraded:
        next_state = timing_sync_state::degraded;
        break;
    }
  }

  state                    = next_state;
  guard_expand_recommended = next_guard;
  rf_blanked               = next_blank;

  const bool guard_rising = !prev_guard_expand && guard_expand_recommended;
  const bool blank_edge   = prev_rf_blanked != rf_blanked;
  const bool state_edge   = prev_state != state;

  if (guard_rising && logger != nullptr) {
    logger->warning("event=PNT_GUARD_EXPAND_RECOMMENDED state={} source={} phase_error_ns={:.2f} budget_ns={:.2f}",
                    to_string(state),
                    to_string(active_source),
                    estimated_phase_error_ns,
                    cfg.phase_error_budget_ns);
  }

  if (blank_edge && logger != nullptr) {
    if (rf_blanked) {
      logger->error("event=PNT_RF_BLANKING_ENGAGED state={} source={} phase_error_ns={:.2f} budget_ns={:.2f}",
                    to_string(state),
                    to_string(active_source),
                    estimated_phase_error_ns,
                    cfg.phase_error_budget_ns);
    } else {
      logger->info("event=PNT_RF_BLANKING_DISENGAGED state={} source={} phase_error_ns={:.2f}",
                   to_string(state),
                   to_string(active_source),
                   estimated_phase_error_ns);
    }
  }

  if (guard_rising || blank_edge || state_edge) {
    notif.status = build_status_locked(now);
    if (guard_rising && callbacks.on_guard_expand_recommended) {
      notif.guard_expand_cb   = callbacks.on_guard_expand_recommended;
      notif.fire_guard_expand = true;
    }
    if (blank_edge && callbacks.on_rf_blanking_change) {
      notif.rf_blank_cb    = callbacks.on_rf_blanking_change;
      notif.fire_rf_blank  = true;
      notif.rf_blank_value = rf_blanked;
    }
    if (state_edge && callbacks.on_state_transition) {
      notif.state_cb          = callbacks.on_state_transition;
      notif.fire_state_change = true;
      notif.prev_state        = prev_state;
      notif.next_state        = state;
    }
  }
}

void timing_sync_supervisor::trigger_spoof_quarantine_locked(time_point       now,
                                                             std::string_view reason,
                                                             int64_t          step_ns,
                                                             double           slew_ppb_per_s)
{
  ++spoofing_events_detected;
  gnss_healthy         = false;
  quarantine_until     = now + cfg.spoof_quarantine_duration;
  awaiting_recovery    = true;
  recovery_clean_count = 0;
  last_recovery_sample.reset();

  select_source_locked(now);

  if (logger != nullptr) {
    logger->error("event=PNT_GNSS_SPOOF_DETECTED reason={} phase_step_ns={} freq_slew_ppb_per_s={:.3f} "
                  "quarantine_ms={} fallback_source={} spoofing_events={}",
                  reason,
                  step_ns,
                  slew_ppb_per_s,
                  cfg.spoof_quarantine_duration.count(),
                  to_string(active_source),
                  spoofing_events_detected);
  }
}

timing_sync_status timing_sync_supervisor::build_status_locked(time_point now) const
{
  timing_sync_status st;
  st.active_source             = active_source;
  st.source_override           = source_override;
  st.state                     = state;
  st.holdover_elapsed          = std::chrono::duration_cast<std::chrono::milliseconds>(
      std::chrono::nanoseconds(holdover_elapsed_ns));
  st.estimated_phase_error_ns  = estimated_phase_error_ns;
  st.phase_error_budget_ns     = cfg.phase_error_budget_ns;
  const double remaining_ns    = std::max(0.0, cfg.phase_error_budget_ns - estimated_phase_error_ns);
  st.budget_remaining_pct      = (cfg.phase_error_budget_ns > 0.0)
                                     ? std::clamp(100.0 * remaining_ns / cfg.phase_error_budget_ns, 0.0, 100.0)
                                     : 0.0;
  st.active_drift_ppb          = get_active_drift_ppb_locked();
  const double proj_drift_ppb  = (st.active_drift_ppb > 0.0)
                                     ? st.active_drift_ppb
                                     : (csac_healthy ? get_holdover_oscillator_drift_ppb_locked()
                                                     : std::max(0.0, cfg.tcxo_drift_ppb));
  if (remaining_ns <= 0.0) {
    st.time_to_budget_exceeded = std::chrono::milliseconds{0};
  } else if (proj_drift_ppb > 0.0) {
    const double ms_double = (remaining_ns / proj_drift_ppb) * 1000.0;
    const int64_t ms_clamped =
        (ms_double >= static_cast<double>(max_projected_budget_ms))
            ? max_projected_budget_ms
            : static_cast<int64_t>(std::llround(ms_double));
    st.time_to_budget_exceeded = std::chrono::milliseconds{std::max<int64_t>(0, ms_clamped)};
  } else {
    st.time_to_budget_exceeded = std::chrono::milliseconds{max_projected_budget_ms};
  }

  st.spoofing_events_detected  = spoofing_events_detected;
  st.ota_anomalies_detected    = ota_anomalies_detected;
  st.gnss_healthy              = gnss_healthy;
  st.csac_healthy              = csac_healthy;
  st.ota_healthy               = ota_healthy;
  st.gnss_quarantined          = is_gnss_blocked_locked(now);
  if (quarantine_until.has_value() && now < *quarantine_until) {
    st.quarantine_remaining = std::chrono::duration_cast<std::chrono::milliseconds>(*quarantine_until - now);
  } else {
    st.quarantine_remaining = std::chrono::milliseconds{0};
  }
  st.recovery_clean_count      = recovery_clean_count;
  st.recovery_required_samples = cfg.recovery_clean_samples;
  st.guard_expand_recommended  = guard_expand_recommended;
  st.rf_blanked                = rf_blanked;
  return st;
}

void timing_sync_supervisor::dispatch_notifications(const pending_notifications& notif)
{
  if (notif.fire_guard_expand && notif.guard_expand_cb) {
    notif.guard_expand_cb(notif.status);
  }
  if (notif.fire_rf_blank && notif.rf_blank_cb) {
    notif.rf_blank_cb(notif.rf_blank_value, notif.status);
  }
  if (notif.fire_state_change && notif.state_cb) {
    notif.state_cb(notif.prev_state, notif.next_state, notif.status);
  }
}

timing_sample_result timing_sync_supervisor::on_gnss_ptp_sample(time_point now, int64_t gnss_ref_time_ns, bool locked)
{
  timing_sample_result  result;
  pending_notifications notif;

  {
    std::lock_guard<std::mutex> lock(mutex);

    if (last_gnss_attempt_time.has_value() && now < *last_gnss_attempt_time) {
      result.reject_reason = timing_reject_reason::invalid_timestamp;
      result.status        = build_status_locked(last_eval_time.value_or(now));
      return result;
    }

    advance_time_locked(now);
    last_gnss_attempt_time = now;

    if (!locked) {
      gnss_healthy         = false;
      recovery_clean_count = 0;
      last_recovery_sample.reset();
      select_source_locked(now);
      evaluate_state_locked(now, notif);
      result.reject_reason = timing_reject_reason::source_unlocked;
      result.status        = build_status_locked(now);
    } else if (is_in_active_quarantine_locked(now)) {
      gnss_healthy         = false;
      recovery_clean_count = 0;
      last_recovery_sample.reset();
      select_source_locked(now);
      evaluate_state_locked(now, notif);
      result.reject_reason = timing_reject_reason::source_quarantined;
      result.status        = build_status_locked(now);
    } else if (awaiting_recovery) {
      // Quarantine expired; validate sample consistency against local CSAC baseline and consecutive recovery samples.
      int64_t step_ns        = 0;
      double  freq_ppb       = 0.0;
      double  slew_ppb_per_s = 0.0;
      bool    spoof_detected = false;
      timing_reject_reason reason = timing_reject_reason::none;

      if (last_clean_gnss.has_value()) {
        const int64_t elapsed_ns =
            std::chrono::duration_cast<std::chrono::nanoseconds>(now - last_clean_gnss->timestamp).count();
        const int64_t predicted_ref_ns = last_clean_gnss->ref_time_ns + elapsed_ns;
        const int64_t baseline_err_ns  = gnss_ref_time_ns - predicted_ref_ns;
        const int64_t allowed_err_ns   = cfg.max_phase_step_ns +
                                         static_cast<int64_t>(std::ceil(std::max(0.0, estimated_phase_error_ns)));
        step_ns = baseline_err_ns;
        if (abs_i64(baseline_err_ns) > allowed_err_ns) {
          spoof_detected = true;
          reason         = timing_reject_reason::phase_step_exceeded;
        }
      }

      if (!spoof_detected && last_recovery_sample.has_value()) {
        const int64_t dt_local_ns =
            std::chrono::duration_cast<std::chrono::nanoseconds>(now - last_recovery_sample->timestamp).count();
        if (dt_local_ns <= 0) {
          result.reject_reason = timing_reject_reason::invalid_timestamp;
          result.status        = build_status_locked(now);
          return result;
        }
        const int64_t dt_gnss_ns   = gnss_ref_time_ns - last_recovery_sample->ref_time_ns;
        const int64_t rec_step_ns  = dt_gnss_ns - dt_local_ns;
        const double  dt_s         = static_cast<double>(dt_local_ns) * 1e-9;
        freq_ppb                   = static_cast<double>(rec_step_ns) / dt_s;
        slew_ppb_per_s             = std::abs(freq_ppb - last_recovery_sample->freq_offset_ppb) / dt_s;
        step_ns                    = rec_step_ns;

        if (abs_i64(rec_step_ns) > cfg.max_phase_step_ns) {
          spoof_detected = true;
          reason         = timing_reject_reason::phase_step_exceeded;
        } else if (slew_ppb_per_s > cfg.max_freq_slew_ppb_per_s) {
          spoof_detected = true;
          reason         = timing_reject_reason::freq_slew_exceeded;
        }
      }

      result.measured_step_ns        = step_ns;
      result.measured_slew_ppb_per_s = slew_ppb_per_s;

      if (spoof_detected) {
        trigger_spoof_quarantine_locked(now,
                                        reason == timing_reject_reason::freq_slew_exceeded
                                            ? "recovery_freq_slew_exceeded"
                                            : "recovery_phase_step_jump",
                                        step_ns,
                                        slew_ppb_per_s);
        evaluate_state_locked(now, notif);
        result.accepted         = false;
        result.apply_to_phy     = false;
        result.spoofing_flagged = true;
        result.reject_reason    = reason;
        result.status           = build_status_locked(now);
      } else {
        ++recovery_clean_count;
        last_recovery_sample = gnss_baseline{now, gnss_ref_time_ns, freq_ppb};

        if (recovery_clean_count >= cfg.recovery_clean_samples) {
          awaiting_recovery = false;
          quarantine_until.reset();
          recovery_clean_count = 0;
          last_recovery_sample.reset();
          last_clean_gnss       = gnss_baseline{now, gnss_ref_time_ns, freq_ppb};
          gnss_healthy          = true;
          last_gnss_sample_time = now;
          holdover_elapsed_ns   = 0;
          estimated_phase_error_ns = 0.0;

          select_source_locked(now);
          evaluate_state_locked(now, notif);

          if (logger != nullptr) {
            logger->info("event=PNT_GNSS_RECOVERY_COMPLETE active_source={} state={}",
                         to_string(active_source),
                         to_string(state));
          }

          result.accepted      = true;
          result.apply_to_phy  = (active_source == timing_sync_source::gnss_ptp) &&
                                 (state != timing_sync_state::fault_blanked);
          result.reject_reason = result.apply_to_phy ? timing_reject_reason::none
                                                     : timing_reject_reason::source_not_selected;
          result.status        = build_status_locked(now);
        } else {
          select_source_locked(now);
          evaluate_state_locked(now, notif);
          result.accepted      = false;
          result.apply_to_phy  = false;
          result.reject_reason = timing_reject_reason::recovery_pending;
          result.status        = build_status_locked(now);
        }
      }
    } else if (!last_clean_gnss.has_value()) {
      // First clean locked sample establishes the local-to-GNSS time delta baseline.
      last_clean_gnss          = gnss_baseline{now, gnss_ref_time_ns, 0.0};
      gnss_healthy             = true;
      last_gnss_sample_time    = now;
      holdover_elapsed_ns      = 0;
      estimated_phase_error_ns = 0.0;

      select_source_locked(now);
      evaluate_state_locked(now, notif);

      result.accepted      = true;
      result.apply_to_phy  = (active_source == timing_sync_source::gnss_ptp) &&
                             (state != timing_sync_state::fault_blanked);
      result.reject_reason = result.apply_to_phy ? timing_reject_reason::none
                                                 : timing_reject_reason::source_not_selected;
      result.status        = build_status_locked(now);
    } else {
      const int64_t dt_local_ns =
          std::chrono::duration_cast<std::chrono::nanoseconds>(now - last_clean_gnss->timestamp).count();
      if (dt_local_ns <= 0) {
        result.reject_reason = timing_reject_reason::invalid_timestamp;
        result.status        = build_status_locked(now);
        return result;
      }

      const int64_t dt_gnss_ns     = gnss_ref_time_ns - last_clean_gnss->ref_time_ns;
      const int64_t phase_step_ns  = dt_gnss_ns - dt_local_ns;
      const double  dt_s           = static_cast<double>(dt_local_ns) * 1e-9;
      const double  freq_ppb       = static_cast<double>(phase_step_ns) / dt_s;
      const double  slew_ppb_per_s = std::abs(freq_ppb - last_clean_gnss->freq_offset_ppb) / dt_s;

      result.measured_step_ns        = phase_step_ns;
      result.measured_slew_ppb_per_s = slew_ppb_per_s;

      // Allow accumulated local holdover uncertainty when re-acquiring after a non-spoof GNSS outage.
      const int64_t step_limit_ns =
          gnss_healthy ? cfg.max_phase_step_ns
                       : (cfg.max_phase_step_ns +
                          static_cast<int64_t>(std::ceil(std::max(0.0, estimated_phase_error_ns))));

      if (abs_i64(phase_step_ns) > step_limit_ns) {
        trigger_spoof_quarantine_locked(now, "phase_step_jump", phase_step_ns, slew_ppb_per_s);
        evaluate_state_locked(now, notif);
        result.accepted         = false;
        result.apply_to_phy     = false;
        result.spoofing_flagged = true;
        result.reject_reason    = timing_reject_reason::phase_step_exceeded;
        result.status           = build_status_locked(now);
      } else if (gnss_healthy && slew_ppb_per_s > cfg.max_freq_slew_ppb_per_s) {
        trigger_spoof_quarantine_locked(now, "freq_slew_exceeded", phase_step_ns, slew_ppb_per_s);
        evaluate_state_locked(now, notif);
        result.accepted         = false;
        result.apply_to_phy     = false;
        result.spoofing_flagged = true;
        result.reject_reason    = timing_reject_reason::freq_slew_exceeded;
        result.status           = build_status_locked(now);
      } else {
        last_clean_gnss          = gnss_baseline{now, gnss_ref_time_ns, freq_ppb};
        gnss_healthy             = true;
        last_gnss_sample_time    = now;
        holdover_elapsed_ns      = 0;
        estimated_phase_error_ns = 0.0;

        select_source_locked(now);
        evaluate_state_locked(now, notif);

        result.accepted      = true;
        result.apply_to_phy  = (active_source == timing_sync_source::gnss_ptp) &&
                               (state != timing_sync_state::fault_blanked);
        result.reject_reason = result.apply_to_phy ? timing_reject_reason::none
                                                   : timing_reject_reason::source_not_selected;
        result.status        = build_status_locked(now);
      }
    }
  }

  dispatch_notifications(notif);
  return result;
}

timing_sample_result timing_sync_supervisor::on_ota_sync_sample(time_point now, int64_t ota_offset_ns, bool valid)
{
  timing_sample_result  result;
  pending_notifications notif;

  {
    std::lock_guard<std::mutex> lock(mutex);

    advance_time_locked(now);

    if (!valid) {
      ota_healthy = false;
      select_source_locked(now);
      evaluate_state_locked(now, notif);
      result.reject_reason = timing_reject_reason::source_unlocked;
      result.status        = build_status_locked(now);
    } else if (abs_i64(ota_offset_ns) > cfg.max_ota_initial_offset_ns) {
      ++ota_anomalies_detected;
      if (logger != nullptr) {
        logger->warning("event=PNT_OTA_ANOMALY reason=offset_out_of_range ota_offset_ns={} limit_ns={}",
                        ota_offset_ns,
                        cfg.max_ota_initial_offset_ns);
      }
      evaluate_state_locked(now, notif);
      result.accepted         = false;
      result.apply_to_phy     = false;
      result.spoofing_flagged = true;
      result.reject_reason    = timing_reject_reason::phase_step_exceeded;
      result.measured_step_ns = ota_offset_ns;
      result.status           = build_status_locked(now);
    } else {
      bool    anomaly        = false;
      int64_t step_ns        = 0;
      double  rate_ppb       = 0.0;
      double  slew_ppb_per_s = 0.0;
      timing_reject_reason reason = timing_reject_reason::none;

      if (last_ota_sample.has_value()) {
        const int64_t dt_ns =
            std::chrono::duration_cast<std::chrono::nanoseconds>(now - last_ota_sample->timestamp).count();
        if (dt_ns < 0) {
          result.reject_reason = timing_reject_reason::invalid_timestamp;
          result.status        = build_status_locked(now);
          return result;
        }
        step_ns = ota_offset_ns - last_ota_sample->offset_ns;
        if (abs_i64(step_ns) > cfg.max_ota_phase_step_ns) {
          anomaly = true;
          reason  = timing_reject_reason::phase_step_exceeded;
        } else if (dt_ns > 0) {
          const double dt_s = static_cast<double>(dt_ns) * 1e-9;
          rate_ppb          = static_cast<double>(step_ns) / dt_s;
          slew_ppb_per_s    = std::abs(rate_ppb - last_ota_sample->rate_ppb) / dt_s;
          if (slew_ppb_per_s > cfg.max_ota_freq_slew_ppb_per_s) {
            anomaly = true;
            reason  = timing_reject_reason::freq_slew_exceeded;
          }
        }
      }

      result.measured_step_ns        = step_ns;
      result.measured_slew_ppb_per_s = slew_ppb_per_s;

      if (anomaly) {
        ++ota_anomalies_detected;
        if (logger != nullptr) {
          logger->warning("event=PNT_OTA_ANOMALY reason={} step_ns={} slew_ppb_per_s={:.3f} ota_anomalies={}",
                          to_string(reason),
                          step_ns,
                          slew_ppb_per_s,
                          ota_anomalies_detected);
        }
        evaluate_state_locked(now, notif);
        result.accepted         = false;
        result.apply_to_phy     = false;
        result.spoofing_flagged = true;
        result.reject_reason    = reason;
        result.status           = build_status_locked(now);
      } else {
        last_ota_sample      = ota_baseline{now, ota_offset_ns, rate_ppb};
        ota_healthy          = true;
        last_ota_sample_time = now;

        select_source_locked(now);
        if (active_source == timing_sync_source::ota_iab_sync) {
          holdover_elapsed_ns      = 0;
          estimated_phase_error_ns = std::max(0.0, cfg.ota_residual_uncertainty_ns);
        }
        evaluate_state_locked(now, notif);

        result.accepted = true;
        if (state == timing_sync_state::fault_blanked) {
          result.apply_to_phy  = false;
          result.reject_reason = timing_reject_reason::rf_blanked;
        } else if (active_source != timing_sync_source::ota_iab_sync) {
          result.apply_to_phy  = false;
          result.reject_reason = timing_reject_reason::source_not_selected;
        } else {
          result.apply_to_phy  = true;
          result.reject_reason = timing_reject_reason::none;
        }
        result.status = build_status_locked(now);
      }
    }
  }

  dispatch_notifications(notif);
  return result;
}

timing_sync_status timing_sync_supervisor::on_csac_health(bool healthy, time_point now)
{
  timing_sync_status    status;
  pending_notifications notif;

  {
    std::lock_guard<std::mutex> lock(mutex);
    advance_time_locked(now);

    if (csac_healthy != healthy) {
      csac_healthy = healthy;
      if (logger != nullptr) {
        logger->warning("PNT CSAC holdover oscillator health changed: healthy={}", csac_healthy);
      }
      select_source_locked(now);
    }
    evaluate_state_locked(now, notif);
    status = build_status_locked(now);
  }

  dispatch_notifications(notif);
  return status;
}

timing_sync_status timing_sync_supervisor::tick(time_point now)
{
  timing_sync_status    status;
  pending_notifications notif;

  {
    std::lock_guard<std::mutex> lock(mutex);
    advance_time_locked(now);
    evaluate_state_locked(now, notif);
    status = build_status_locked(now);
  }

  dispatch_notifications(notif);
  return status;
}

timing_sync_status timing_sync_supervisor::set_source_override(std::optional<timing_sync_source> source,
                                                               bool                              clear_quarantine,
                                                               std::optional<time_point>         now_opt)
{
  timing_sync_status    status;
  pending_notifications notif;

  {
    std::lock_guard<std::mutex> lock(mutex);
    const time_point            now = now_opt.value_or(last_eval_time.value_or(clock::now()));

    if (last_eval_time.has_value() && now > *last_eval_time) {
      advance_time_locked(now);
    } else if (!last_eval_time.has_value()) {
      last_eval_time = now;
    }

    if (clear_quarantine) {
      quarantine_until.reset();
      awaiting_recovery    = false;
      recovery_clean_count = 0;
      last_recovery_sample.reset();
      last_clean_gnss.reset();
      if (logger != nullptr) {
        logger->info("event=PNT_QUARANTINE_CLEARED operator cleared GNSS/PTP spoofing quarantine");
      }
    }

    source_override = source;
    if (logger != nullptr) {
      logger->info("event=PNT_SOURCE_OVERRIDE target={} clear_quarantine={}",
                   source_override.has_value() ? to_string(*source_override) : "auto",
                   clear_quarantine);
    }

    select_source_locked(now);
    evaluate_state_locked(now, notif);
    status = build_status_locked(now);
  }

  dispatch_notifications(notif);
  return status;
}

timing_sync_status timing_sync_supervisor::get_status() const
{
  std::lock_guard<std::mutex> lock(mutex);
  const time_point            now = last_eval_time.value_or(clock::now());
  return build_status_locked(now);
}

timing_sync_status timing_sync_supervisor::get_status(time_point now) const
{
  std::lock_guard<std::mutex> lock(mutex);
  return build_status_locked(now);
}
