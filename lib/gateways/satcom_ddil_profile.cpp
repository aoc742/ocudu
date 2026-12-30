// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "ocudu/gateways/satcom_ddil_profile.h"
#include "ocudu/adt/format.h"
#include <algorithm>
#include <array>

using namespace ocudu;

namespace {

/// Valid SIB1 T300 enumerated values in milliseconds, as per TS 38.331, Section 6.3.2.
constexpr std::array<int64_t, 8> valid_t300_ms = {100, 200, 300, 400, 600, 1000, 1500, 2000};

/// Valid SIB1 T310 enumerated values in milliseconds, as per TS 38.331, Section 6.3.2.
constexpr std::array<int64_t, 7> valid_t310_ms = {0, 50, 100, 200, 500, 1000, 2000};

/// Valid SIB1 T311 enumerated values in milliseconds, as per TS 38.331, Section 6.3.2.
constexpr std::array<int64_t, 7> valid_t311_ms = {1000, 3000, 5000, 10000, 15000, 20000, 30000};

template <size_t N>
bool is_in_table(int64_t val, const std::array<int64_t, N>& table)
{
  return std::find(table.begin(), table.end(), val) != table.end();
}

} // namespace

const char* ocudu::to_string(ddil_transport_profile profile)
{
  switch (profile) {
    case ddil_transport_profile::terrestrial:
      return "terrestrial";
    case ddil_transport_profile::leo_satcom:
      return "leo_satcom";
    case ddil_transport_profile::meo_satcom:
      return "meo_satcom";
    case ddil_transport_profile::geo_satcom:
      return "geo_satcom";
  }
  return "terrestrial";
}

std::optional<ddil_transport_profile> ocudu::parse_ddil_transport_profile(std::string_view value)
{
  if (value == "terrestrial") {
    return ddil_transport_profile::terrestrial;
  }
  if (value == "leo_satcom") {
    return ddil_transport_profile::leo_satcom;
  }
  if (value == "meo_satcom") {
    return ddil_transport_profile::meo_satcom;
  }
  if (value == "geo_satcom") {
    return ddil_transport_profile::geo_satcom;
  }
  return std::nullopt;
}

ddil_transport_preset ocudu::get_ddil_transport_preset(ddil_transport_profile profile)
{
  ddil_transport_preset preset;
  preset.profile = profile;

  switch (profile) {
    case ddil_transport_profile::terrestrial:
      preset.sctp       = ddil_sctp_profile{.rto_initial       = std::chrono::milliseconds{120},
                                            .rto_min           = std::chrono::milliseconds{120},
                                            .rto_max           = std::chrono::milliseconds{500},
                                            .hb_interval       = std::chrono::milliseconds{30000},
                                            .init_max_attempts = 3,
                                            .max_init_timeo    = std::chrono::milliseconds{500},
                                            .assoc_max_rtx     = 10};
      preset.ran_timers = ddil_ran_timer_profile{.expected_rtt            = std::chrono::milliseconds{10},
                                                 .ngap_procedure_timeout  = std::chrono::milliseconds{5000},
                                                 .f1ap_procedure_timeout  = std::chrono::milliseconds{1000},
                                                 .e1ap_procedure_timeout  = std::chrono::milliseconds{1000},
                                                 .xnap_procedure_timeout  = std::chrono::milliseconds{5000},
                                                 .rrc_t300                = std::chrono::milliseconds{1000},
                                                 .rrc_t310                = std::chrono::milliseconds{1000},
                                                 .rrc_t311                = std::chrono::milliseconds{3000}};
      break;

    case ddil_transport_profile::leo_satcom:
      // Tuned for ~80 ms LEO SATCOM RTT and frequent beam/satellite handovers.
      preset.sctp       = ddil_sctp_profile{.rto_initial       = std::chrono::milliseconds{500},
                                            .rto_min           = std::chrono::milliseconds{300},
                                            .rto_max           = std::chrono::milliseconds{4000},
                                            .hb_interval       = std::chrono::milliseconds{15000},
                                            .init_max_attempts = 5,
                                            .max_init_timeo    = std::chrono::milliseconds{4000},
                                            .assoc_max_rtx     = 12};
      preset.ran_timers = ddil_ran_timer_profile{.expected_rtt            = std::chrono::milliseconds{80},
                                                 .ngap_procedure_timeout  = std::chrono::milliseconds{10000},
                                                 .f1ap_procedure_timeout  = std::chrono::milliseconds{3000},
                                                 .e1ap_procedure_timeout  = std::chrono::milliseconds{3000},
                                                 .xnap_procedure_timeout  = std::chrono::milliseconds{10000},
                                                 .rrc_t300                = std::chrono::milliseconds{1500},
                                                 .rrc_t310                = std::chrono::milliseconds{1000},
                                                 .rrc_t311                = std::chrono::milliseconds{5000}};
      break;

    case ddil_transport_profile::meo_satcom:
      // Tuned for ~200 ms MEO SATCOM RTT and elevated packet loss.
      preset.sctp       = ddil_sctp_profile{.rto_initial       = std::chrono::milliseconds{1000},
                                            .rto_min           = std::chrono::milliseconds{600},
                                            .rto_max           = std::chrono::milliseconds{8000},
                                            .hb_interval       = std::chrono::milliseconds{20000},
                                            .init_max_attempts = 6,
                                            .max_init_timeo    = std::chrono::milliseconds{8000},
                                            .assoc_max_rtx     = 15};
      preset.ran_timers = ddil_ran_timer_profile{.expected_rtt            = std::chrono::milliseconds{200},
                                                 .ngap_procedure_timeout  = std::chrono::milliseconds{15000},
                                                 .f1ap_procedure_timeout  = std::chrono::milliseconds{5000},
                                                 .e1ap_procedure_timeout  = std::chrono::milliseconds{5000},
                                                 .xnap_procedure_timeout  = std::chrono::milliseconds{15000},
                                                 .rrc_t300                = std::chrono::milliseconds{2000},
                                                 .rrc_t310                = std::chrono::milliseconds{2000},
                                                 .rrc_t311                = std::chrono::milliseconds{10000}};
      break;

    case ddil_transport_profile::geo_satcom:
      // Tuned for >= 600 ms GEO SATCOM RTT, deep fading, and contested backhaul links.
      preset.sctp       = ddil_sctp_profile{.rto_initial       = std::chrono::milliseconds{2500},
                                            .rto_min           = std::chrono::milliseconds{1500},
                                            .rto_max           = std::chrono::milliseconds{15000},
                                            .hb_interval       = std::chrono::milliseconds{30000},
                                            .init_max_attempts = 8,
                                            .max_init_timeo    = std::chrono::milliseconds{15000},
                                            .assoc_max_rtx     = 20};
      preset.ran_timers = ddil_ran_timer_profile{.expected_rtt            = std::chrono::milliseconds{600},
                                                 .ngap_procedure_timeout  = std::chrono::milliseconds{30000},
                                                 .f1ap_procedure_timeout  = std::chrono::milliseconds{10000},
                                                 .e1ap_procedure_timeout  = std::chrono::milliseconds{10000},
                                                 .xnap_procedure_timeout  = std::chrono::milliseconds{30000},
                                                 .rrc_t300                = std::chrono::milliseconds{2000},
                                                 .rrc_t310                = std::chrono::milliseconds{2000},
                                                 .rrc_t311                = std::chrono::milliseconds{30000}};
      break;
  }

  return preset;
}

void ocudu::apply_ddil_transport_profile(sctp_network_gateway_config& sctp_cfg,
                                         ddil_transport_profile       profile,
                                         bool                         override_existing)
{
  const ddil_sctp_profile preset = get_ddil_transport_preset(profile).sctp;

  auto assign = [override_existing](auto& dst, const auto& val) {
    if (override_existing || !dst.has_value()) {
      dst = val;
    }
  };

  assign(sctp_cfg.rto_initial, preset.rto_initial);
  assign(sctp_cfg.rto_min, preset.rto_min);
  assign(sctp_cfg.rto_max, preset.rto_max);
  assign(sctp_cfg.hb_interval, preset.hb_interval);
  assign(sctp_cfg.init_max_attempts, preset.init_max_attempts);
  assign(sctp_cfg.max_init_timeo, preset.max_init_timeo);
  assign(sctp_cfg.assoc_max_rxt, preset.assoc_max_rtx);
}

void ocudu::apply_ddil_transport_profile(ddil_ran_timer_profile& timers, ddil_transport_profile profile)
{
  timers = get_ddil_transport_preset(profile).ran_timers;
}

error_type<std::string> ocudu::validate_satcom_ddil_profile(const ddil_sctp_profile&      sctp,
                                                            const ddil_ran_timer_profile& timers,
                                                            ddil_transport_profile        profile)
{
  // RFC 4960 Section 6.3.1: RTO.Min <= RTO.Initial <= RTO.Max and strictly positive.
  if (sctp.rto_min.count() <= 0) {
    return make_unexpected(fmt::format("Invalid SCTP rto_min={}ms: must be positive", sctp.rto_min.count()));
  }
  if (sctp.rto_initial < sctp.rto_min) {
    return make_unexpected(fmt::format("Invalid SCTP rto_initial={}ms < rto_min={}ms",
                                       sctp.rto_initial.count(),
                                       sctp.rto_min.count()));
  }
  if (sctp.rto_max < sctp.rto_initial) {
    return make_unexpected(fmt::format("Invalid SCTP rto_max={}ms < rto_initial={}ms",
                                       sctp.rto_max.count(),
                                       sctp.rto_initial.count()));
  }
  if (sctp.hb_interval.count() <= 0) {
    return make_unexpected(fmt::format("Invalid SCTP hb_interval={}ms: must be positive", sctp.hb_interval.count()));
  }
  if (sctp.init_max_attempts < 1) {
    return make_unexpected(
        fmt::format("Invalid SCTP init_max_attempts={}: must be >= 1", sctp.init_max_attempts));
  }
  if (sctp.max_init_timeo < sctp.rto_initial) {
    return make_unexpected(fmt::format("Invalid SCTP max_init_timeo={}ms < rto_initial={}ms",
                                       sctp.max_init_timeo.count(),
                                       sctp.rto_initial.count()));
  }
  if (sctp.assoc_max_rtx < 1) {
    return make_unexpected(fmt::format("Invalid SCTP assoc_max_rtx={}: must be >= 1", sctp.assoc_max_rtx));
  }

  // Enforce RTT floor for non-terrestrial SATCOM profiles to prevent spurious timeouts and association drops.
  const std::chrono::milliseconds min_rtt = get_ddil_transport_preset(profile).ran_timers.expected_rtt;
  if (profile != ddil_transport_profile::terrestrial) {
    const std::chrono::milliseconds min_rto_initial = min_rtt * 2;
    if (sctp.rto_initial < min_rto_initial) {
      return make_unexpected(
          fmt::format("SCTP rto_initial={}ms is too small for {} profile (requires >= {}ms for {}ms RTT)",
                      sctp.rto_initial.count(),
                      to_string(profile),
                      min_rto_initial.count(),
                      min_rtt.count()));
    }
    if (sctp.rto_min < min_rtt) {
      return make_unexpected(
          fmt::format("SCTP rto_min={}ms is below nominal RTT ({}ms) for {} profile",
                      sctp.rto_min.count(),
                      min_rtt.count(),
                      to_string(profile)));
    }
  }

  // Verify procedure timeouts leave margin for at least one SCTP retransmission cycle on the selected link.
  const std::chrono::milliseconds min_cp_timeout = min_rtt * 4;
  const std::chrono::milliseconds min_f1_e1_timeout = min_rtt * 2;
  if (timers.ngap_procedure_timeout < min_cp_timeout) {
    return make_unexpected(fmt::format("NGAP procedure_timeout={}ms is too small for {} profile (requires >= {}ms)",
                                       timers.ngap_procedure_timeout.count(),
                                       to_string(profile),
                                       min_cp_timeout.count()));
  }
  if (timers.xnap_procedure_timeout < min_cp_timeout) {
    return make_unexpected(fmt::format("XnAP procedure_timeout={}ms is too small for {} profile (requires >= {}ms)",
                                       timers.xnap_procedure_timeout.count(),
                                       to_string(profile),
                                       min_cp_timeout.count()));
  }
  if (timers.f1ap_procedure_timeout < min_f1_e1_timeout) {
    return make_unexpected(fmt::format("F1AP procedure_timeout={}ms is too small for {} profile (requires >= {}ms)",
                                       timers.f1ap_procedure_timeout.count(),
                                       to_string(profile),
                                       min_f1_e1_timeout.count()));
  }
  if (timers.e1ap_procedure_timeout < min_f1_e1_timeout) {
    return make_unexpected(fmt::format("E1AP procedure_timeout={}ms is too small for {} profile (requires >= {}ms)",
                                       timers.e1ap_procedure_timeout.count(),
                                       to_string(profile),
                                       min_f1_e1_timeout.count()));
  }

  // Verify RRC SIB1 timer values match TS 38.331 enumerated sets.
  if (!is_in_table(timers.rrc_t300.count(), valid_t300_ms)) {
    return make_unexpected(fmt::format("Invalid RRC T300={}ms (not in TS 38.331 set)", timers.rrc_t300.count()));
  }
  if (!is_in_table(timers.rrc_t310.count(), valid_t310_ms)) {
    return make_unexpected(fmt::format("Invalid RRC T310={}ms (not in TS 38.331 set)", timers.rrc_t310.count()));
  }
  if (!is_in_table(timers.rrc_t311.count(), valid_t311_ms)) {
    return make_unexpected(fmt::format("Invalid RRC T311={}ms (not in TS 38.331 set)", timers.rrc_t311.count()));
  }

  return {};
}
