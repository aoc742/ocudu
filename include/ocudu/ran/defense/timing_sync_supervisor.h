// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/ocudulog/logger.h"
#include <chrono>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <string_view>

namespace ocudu {
namespace defense {

/// TDD time alignment error budget in nanoseconds as per TS 38.104, Section 6.5.3.
inline constexpr double default_tdd_phase_error_budget_ns = 1500.0;

/// [Implementation-defined] Default CSAC frequency drift rate in ppb (ns/s).
inline constexpr double default_csac_drift_ppb = 0.05;

/// [Implementation-defined] Default OCXO frequency drift rate in ppb (ns/s).
inline constexpr double default_ocxo_drift_ppb = 5.0;

/// [Implementation-defined] Default TCXO frequency drift rate in ppb (ns/s).
inline constexpr double default_tcxo_drift_ppb = 50.0;

/// [Implementation-defined] Default maximum GNSS/PTP phase step jump in nanoseconds before spoofing quarantine.
inline constexpr int64_t default_max_phase_step_ns = 500;

/// [Implementation-defined] Default maximum GNSS/PTP frequency-offset slew rate in ppb/s before spoofing quarantine.
inline constexpr double default_max_freq_slew_ppb_per_s = 50.0;

/// [Implementation-defined] Default GNSS/PTP spoofing quarantine duration.
inline constexpr std::chrono::milliseconds default_spoof_quarantine_duration{60000};

/// [Implementation-defined] Default consecutive clean GNSS/PTP samples required after quarantine expiry to re-lock.
inline constexpr uint32_t default_recovery_clean_samples = 5;

/// [Implementation-defined] Default phase error budget ratio triggering degraded state and TDD guard expansion.
inline constexpr double default_guard_expand_threshold_ratio = 0.70;

/// [Implementation-defined] Default residual phase uncertainty in nanoseconds while locked to OTA IAB sync.
inline constexpr double default_ota_residual_uncertainty_ns = 250.0;

/// Maximum initial OTA IAB offset magnitude in nanoseconds (±1 subframe as per TS 38.213, Section 4.2).
inline constexpr int64_t default_max_ota_initial_offset_ns = 1000000;

/// [Implementation-defined] Default maximum OTA IAB frequency slew rate in ppb/s.
inline constexpr double default_max_ota_freq_slew_ppb_per_s = 1000.0;

/// Timing synchronization sources ordered from highest to lowest priority.
enum class timing_sync_source : uint8_t {
  gnss_ptp = 0,
  csac_holdover,
  ota_iab_sync,
  freerun_degraded
};

/// Operating states of the GNSS-denied PNT timing supervisor.
enum class timing_sync_state : uint8_t {
  locked = 0,
  holdover,
  ota_assisted,
  degraded,
  fault_blanked
};

/// Local holdover oscillator classes.
enum class holdover_oscillator_type : uint8_t {
  csac = 0,
  ocxo,
  tcxo
};

/// Reason codes for rejected or suppressed timing samples.
enum class timing_reject_reason : uint8_t {
  none = 0,
  source_unlocked,
  source_quarantined,
  phase_step_exceeded,
  freq_slew_exceeded,
  recovery_pending,
  invalid_timestamp,
  rf_blanked,
  source_not_selected
};

/// Converts a timing synchronization source to its canonical string name.
std::string_view to_string(timing_sync_source source) noexcept;

/// Parses a timing synchronization source from its canonical string name.
std::optional<timing_sync_source> parse_timing_sync_source(std::string_view text) noexcept;

/// Converts a timing supervisor state to its canonical string name.
std::string_view to_string(timing_sync_state state) noexcept;

/// Converts a holdover oscillator type to its canonical string name.
std::string_view to_string(holdover_oscillator_type osc) noexcept;

/// Parses a holdover oscillator type from its canonical string name.
std::optional<holdover_oscillator_type> parse_holdover_oscillator_type(std::string_view text) noexcept;

/// Converts a sample rejection reason to its canonical string name.
std::string_view to_string(timing_reject_reason reason) noexcept;

/// Configuration parameters for the defense PNT timing synchronization supervisor.
struct timing_sync_supervisor_config {
  /// Local holdover oscillator class active during CSAC/holdover operation.
  holdover_oscillator_type local_oscillator = holdover_oscillator_type::csac;

  /// Indicates whether a CSAC or disciplined holdover oscillator is present and initially healthy.
  bool csac_available = true;

  /// CSAC oscillator drift rate in ppb (ns/s).
  double csac_drift_ppb = default_csac_drift_ppb;

  /// OCXO oscillator drift rate in ppb (ns/s).
  double ocxo_drift_ppb = default_ocxo_drift_ppb;

  /// Local TCXO freerun oscillator drift rate in ppb (ns/s).
  double tcxo_drift_ppb = default_tcxo_drift_ppb;

  /// Linear oscillator aging rate in ppb per day applied during extended holdover.
  double drift_aging_ppb_per_day = 0.0;

  /// Cumulative phase error budget in nanoseconds as per TS 38.104, Section 6.5.3.
  double phase_error_budget_ns = default_tdd_phase_error_budget_ns;

  /// Residual phase uncertainty in nanoseconds while synchronized over OTA IAB.
  double ota_residual_uncertainty_ns = default_ota_residual_uncertainty_ns;

  /// Maximum GNSS/PTP phase step jump in nanoseconds accepted before spoofing quarantine.
  int64_t max_phase_step_ns = default_max_phase_step_ns;

  /// Maximum GNSS/PTP frequency-offset slew rate in ppb/s accepted before spoofing quarantine.
  double max_freq_slew_ppb_per_s = default_max_freq_slew_ppb_per_s;

  /// Maximum OTA IAB single-sample phase step jump in nanoseconds accepted.
  int64_t max_ota_phase_step_ns = default_max_phase_step_ns;

  /// Maximum initial OTA IAB offset magnitude in nanoseconds (±1 subframe as per TS 38.213, Section 4.2).
  int64_t max_ota_initial_offset_ns = default_max_ota_initial_offset_ns;

  /// Maximum OTA IAB frequency slew rate in ppb/s accepted between consecutive samples.
  double max_ota_freq_slew_ppb_per_s = default_max_ota_freq_slew_ppb_per_s;

  /// Quarantine window applied to GNSS/PTP after spoofing detection.
  std::chrono::milliseconds spoof_quarantine_duration = default_spoof_quarantine_duration;

  /// Number of consecutive clean GNSS/PTP samples required after quarantine expiry before re-locking.
  uint32_t recovery_clean_samples = default_recovery_clean_samples;

  /// Maximum time between GNSS/PTP samples before declaring GNSS loss.
  std::chrono::milliseconds gnss_sample_timeout{5000};

  /// Maximum time between OTA IAB timing samples before declaring OTA sync stale.
  std::chrono::milliseconds ota_sample_timeout{5000};

  /// Fraction of phase_error_budget_ns that triggers degraded mode and TDD guard expansion.
  double guard_expand_threshold_ratio = default_guard_expand_threshold_ratio;

  /// Triggers fault_blanked state and RF blanking callback when phase error exceeds budget.
  bool blank_rf_on_budget_exceeded = true;
};

/// Structured telemetry snapshot of the PNT timing supervisor.
struct timing_sync_status {
  /// Currently active timing source.
  timing_sync_source active_source = timing_sync_source::csac_holdover;

  /// Operator-configured source override, or empty for automatic priority selection.
  std::optional<timing_sync_source> source_override;

  /// Current supervisor operating state.
  timing_sync_state state = timing_sync_state::holdover;

  /// Elapsed time in holdover or freerun since last disciplined lock.
  std::chrono::milliseconds holdover_elapsed{0};

  /// Estimated cumulative phase error in nanoseconds.
  double estimated_phase_error_ns = 0.0;

  /// Configured cumulative phase error budget in nanoseconds.
  double phase_error_budget_ns = default_tdd_phase_error_budget_ns;

  /// Remaining percentage of phase error budget in [0.0, 100.0].
  double budget_remaining_pct = 100.0;

  /// Estimated remaining time before cumulative phase error exceeds the configured budget.
  std::chrono::milliseconds time_to_budget_exceeded{0};

  /// Active oscillator drift rate in ppb (ns/s); zero when externally locked.
  double active_drift_ppb = 0.0;

  /// Total GNSS/PTP spoofing or meaconing anomalies detected.
  uint64_t spoofing_events_detected = 0;

  /// Total anomalous OTA IAB timing samples rejected.
  uint64_t ota_anomalies_detected = 0;

  /// Current health of the GNSS/PTP source.
  bool gnss_healthy = false;

  /// Current health of the local CSAC holdover oscillator.
  bool csac_healthy = true;

  /// Current health of the OTA IAB timing reference.
  bool ota_healthy = false;

  /// Indicates whether GNSS/PTP is currently quarantined or awaiting clean-sample recovery.
  bool gnss_quarantined = false;

  /// Remaining quarantine time before clean-sample recovery begins.
  std::chrono::milliseconds quarantine_remaining{0};

  /// Consecutive clean GNSS/PTP samples collected during post-quarantine recovery.
  uint32_t recovery_clean_count = 0;

  /// Required consecutive clean GNSS/PTP samples to exit post-quarantine recovery.
  uint32_t recovery_required_samples = default_recovery_clean_samples;

  /// Indicates whether TDD guard-period expansion is currently recommended.
  bool guard_expand_recommended = false;

  /// Indicates whether RF transmission blanking is currently engaged.
  bool rf_blanked = false;
};

/// Result of processing a GNSS/PTP or OTA IAB timing sample.
struct timing_sample_result {
  /// True when the sample passed anomaly checks and updated source tracking state.
  bool accepted = false;

  /// True when the caller may apply this timing adjustment to lower-PHY SFN0 hardware.
  bool apply_to_phy = false;

  /// True when the sample triggered a spoofing or anomaly alarm.
  bool spoofing_flagged = false;

  /// Reason for rejection or actuation suppression.
  timing_reject_reason reject_reason = timing_reject_reason::none;

  /// Measured phase step delta in nanoseconds.
  int64_t measured_step_ns = 0;

  /// Measured frequency-offset slew rate in ppb/s.
  double measured_slew_ppb_per_s = 0.0;

  /// Updated supervisor telemetry snapshot after processing the sample.
  timing_sync_status status;
};

/// Policy notification callbacks invoked on degraded timing and RF blanking transitions.
struct timing_sync_policy_callbacks {
  /// Invoked when phase error crosses guard_expand_threshold_ratio into degraded mode.
  std::function<void(const timing_sync_status&)> on_guard_expand_recommended;

  /// Invoked when RF blanking engages (true) on budget overrun or disengages (false) on recovery.
  std::function<void(bool blank_rf, const timing_sync_status&)> on_rf_blanking_change;

  /// Invoked on every operating state transition.
  std::function<void(timing_sync_state prev, timing_sync_state next, const timing_sync_status&)> on_state_transition;
};

/// Supervises multi-source timing synchronization, GNSS spoofing detection, holdover drift, and RF blanking.
class timing_sync_supervisor
{
public:
  using clock      = std::chrono::steady_clock;
  using time_point = clock::time_point;

  explicit timing_sync_supervisor(const timing_sync_supervisor_config& cfg_    = {},
                                  ocudulog::basic_logger*              logger_ = nullptr);

  /// Registers policy callbacks invoked outside the internal lock on state and protection transitions.
  void set_policy_callbacks(timing_sync_policy_callbacks callbacks_);

  /// Processes an incoming GNSS/PTP reference sample and runs step-jump and slew-rate anti-spoofing checks.
  timing_sample_result on_gnss_ptp_sample(time_point now, int64_t gnss_ref_time_ns, bool locked = true);

  /// Processes an incoming OTA IAB timing sample and gates actuation against anomaly and priority policy.
  timing_sample_result on_ota_sync_sample(time_point now, int64_t ota_offset_ns, bool valid = true);

  /// Updates the health status of the local CSAC/holdover oscillator.
  timing_sync_status on_csac_health(bool healthy, time_point now = clock::now());

  /// Advances holdover drift modeling, timeout detection, quarantine timers, and protection states.
  timing_sync_status tick(time_point now);

  /// Overrides the active timing source (std::nullopt restores automatic priority) and optionally clears quarantine.
  timing_sync_status set_source_override(std::optional<timing_sync_source> source,
                                         bool                              clear_quarantine = false,
                                         std::optional<time_point>         now              = std::nullopt);

  /// Returns the current telemetry snapshot at the last evaluated supervisor timestamp.
  timing_sync_status get_status() const;

  /// Returns the current telemetry snapshot with quarantine timers evaluated at the specified timestamp.
  timing_sync_status get_status(time_point now) const;

  /// Returns the immutable configuration of this supervisor.
  const timing_sync_supervisor_config& config() const noexcept { return cfg; }

private:
  struct gnss_baseline {
    time_point timestamp;
    int64_t    ref_time_ns     = 0;
    double     freq_offset_ppb = 0.0;
  };

  struct ota_baseline {
    time_point timestamp;
    int64_t    offset_ns = 0;
    double     rate_ppb  = 0.0;
  };

  struct pending_notifications {
    std::function<void(const timing_sync_status&)>                                    guard_expand_cb;
    std::function<void(bool, const timing_sync_status&)>                              rf_blank_cb;
    std::function<void(timing_sync_state, timing_sync_state, const timing_sync_status&)> state_cb;
    bool              fire_guard_expand = false;
    bool              fire_rf_blank     = false;
    bool              rf_blank_value    = false;
    bool              fire_state_change = false;
    timing_sync_state prev_state        = timing_sync_state::holdover;
    timing_sync_state next_state        = timing_sync_state::holdover;
    timing_sync_status status;
  };

  double                    get_holdover_oscillator_drift_ppb_locked() const noexcept;
  double                    get_active_drift_ppb_locked() const noexcept;
  bool                      is_in_active_quarantine_locked(time_point now) const noexcept;
  bool                      is_gnss_blocked_locked(time_point now) const noexcept;
  void                      accumulate_drift_locked(int64_t dt_ns) noexcept;
  void                      advance_time_locked(time_point now);
  void                      select_source_locked(time_point now);
  void                      evaluate_state_locked(time_point now, pending_notifications& notif);
  void                      trigger_spoof_quarantine_locked(time_point       now,
                                                            std::string_view reason,
                                                            int64_t          step_ns,
                                                            double           slew_ppb_per_s);
  timing_sync_status        build_status_locked(time_point now) const;
  static void               dispatch_notifications(const pending_notifications& notif);

  timing_sync_supervisor_config cfg;
  ocudulog::basic_logger*       logger = nullptr;

  mutable std::mutex           mutex;
  timing_sync_policy_callbacks callbacks;

  timing_sync_source                active_source = timing_sync_source::csac_holdover;
  std::optional<timing_sync_source> source_override;
  timing_sync_state                 state = timing_sync_state::holdover;

  std::optional<time_point> last_eval_time;
  std::optional<time_point> last_gnss_sample_time;
  std::optional<time_point> last_gnss_attempt_time;
  std::optional<time_point> last_ota_sample_time;

  std::optional<gnss_baseline> last_clean_gnss;
  std::optional<gnss_baseline> last_recovery_sample;
  std::optional<ota_baseline>  last_ota_sample;

  bool gnss_healthy = false;
  bool csac_healthy = true;
  bool ota_healthy  = false;

  std::optional<time_point> quarantine_until;
  bool                      awaiting_recovery    = false;
  uint32_t                  recovery_clean_count = 0;

  int64_t  holdover_elapsed_ns       = 0;
  double   estimated_phase_error_ns  = 0.0;
  uint64_t spoofing_events_detected  = 0;
  uint64_t ota_anomalies_detected    = 0;
  bool     guard_expand_recommended  = false;
  bool     rf_blanked                = false;
};

} // namespace defense
} // namespace ocudu
