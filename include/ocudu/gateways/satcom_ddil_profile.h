// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/adt/expected.h"
#include "ocudu/gateways/sctp_network_gateway.h"
#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace ocudu {

/// [Implementation-defined] Transport link profile for DDIL and SATCOM backhaul/midhaul links.
enum class ddil_transport_profile {
  terrestrial = 0,
  leo_satcom,
  meo_satcom,
  geo_satcom,
};

/// Returns the canonical string name of the given DDIL transport profile.
const char* to_string(ddil_transport_profile profile);

/// Parses a DDIL transport profile string ("terrestrial", "leo_satcom", "meo_satcom", "geo_satcom").
std::optional<ddil_transport_profile> parse_ddil_transport_profile(std::string_view value);

/// SCTP association timer and retransmission preset tuned for a DDIL transport profile, as per RFC 4960.
struct ddil_sctp_profile {
  /// Initial retransmission timeout (RTO.Initial).
  std::chrono::milliseconds rto_initial{120};
  /// Minimum retransmission timeout (RTO.Min).
  std::chrono::milliseconds rto_min{120};
  /// Maximum retransmission timeout (RTO.Max).
  std::chrono::milliseconds rto_max{500};
  /// Path heartbeat interval (HB.interval).
  std::chrono::milliseconds hb_interval{30000};
  /// Maximum INIT chunk retransmission attempts.
  int32_t init_max_attempts = 3;
  /// Maximum INIT timeout.
  std::chrono::milliseconds max_init_timeo{500};
  /// Maximum consecutive association retransmissions before declaring path loss (Association.Max.Retrans).
  int32_t assoc_max_rtx = 10;
};

/// CU-CP, DU, and RRC procedure timeouts tuned for a DDIL transport profile.
struct ddil_ran_timer_profile {
  /// Nominal round-trip time expected on the transport link.
  std::chrono::milliseconds expected_rtt{10};
  /// NGAP procedure response timeout (TS 38.413).
  std::chrono::milliseconds ngap_procedure_timeout{5000};
  /// F1AP procedure response timeout (TS 38.473).
  std::chrono::milliseconds f1ap_procedure_timeout{1000};
  /// E1AP procedure response timeout (TS 38.463).
  std::chrono::milliseconds e1ap_procedure_timeout{1000};
  /// XnAP procedure response timeout (TS 38.423).
  std::chrono::milliseconds xnap_procedure_timeout{5000};
  /// RRC T300 timer broadcast in SIB1, as per TS 38.331, Section 7.1.1.
  std::chrono::milliseconds rrc_t300{1000};
  /// RRC T310 timer broadcast in SIB1, as per TS 38.331, Section 7.1.1.
  std::chrono::milliseconds rrc_t310{1000};
  /// RRC T311 timer broadcast in SIB1, as per TS 38.331, Section 7.1.1.
  std::chrono::milliseconds rrc_t311{3000};
};

/// Complete SATCOM / DDIL transport tuning preset combining SCTP and RAN protocol timers.
struct ddil_transport_preset {
  ddil_transport_profile profile = ddil_transport_profile::terrestrial;
  ddil_sctp_profile      sctp;
  ddil_ran_timer_profile ran_timers;
};

/// Returns the preset SCTP and RAN timer values for the given DDIL transport profile.
ddil_transport_preset get_ddil_transport_preset(ddil_transport_profile profile);

/// Applies the DDIL SCTP profile to an SCTP network gateway configuration.
/// When \p override_existing is false, only unset fields are populated.
void apply_ddil_transport_profile(sctp_network_gateway_config& sctp_cfg,
                                  ddil_transport_profile       profile,
                                  bool                         override_existing = false);

/// Populates a RAN timer profile with the preset for the given DDIL transport profile.
void apply_ddil_transport_profile(ddil_ran_timer_profile& timers, ddil_transport_profile profile);

/// Validates SCTP and RAN procedure timers against RFC 4960, TS 38.331, and the RTT floor of \p profile.
error_type<std::string> validate_satcom_ddil_profile(const ddil_sctp_profile&      sctp,
                                                     const ddil_ran_timer_profile& timers,
                                                     ddil_transport_profile        profile);

} // namespace ocudu
