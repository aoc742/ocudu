// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/gateways/satcom_ddil_profile.h"
#include <chrono>
#include <cstdint>
#include <optional>

namespace ocudu::ocucp {

/// [Implementation-defined] DDIL survivability, AMF holdover/IOPS failover, SATCOM transport, and mission ARP
/// preemption configuration for the CU-CP.
struct defense_ddil_config {
  /// Enables autonomous edge holdover when an AMF N2 TNL association disconnects.
  /// Defaults to false so baseline 3GPP cell deactivation behavior is preserved.
  bool amf_holdover_enabled = false;
  /// Maximum duration to preserve active UE sessions and cells while waiting for AMF recovery or failover.
  std::chrono::milliseconds amf_holdover_timeout{60000};
  /// Keeps active UE contexts and DRBs alive across N2 disconnection when holdover is enabled.
  bool preserve_active_sessions_on_amf_loss = true;
  /// Blocks new UE registrations on lost PLMNs during holdover while keeping existing sessions active.
  bool bar_new_registrations_during_holdover = true;
  /// Triggers immediate reconnection and failover to backup AMFs serving the same PLMNs during holdover.
  bool failover_to_backup_amf = true;
  /// Transport link profile used to tune SCTP and control-plane procedure timers.
  ddil_transport_profile transport_profile = ddil_transport_profile::terrestrial;
  /// Enables ARP preemption admission control for incoming bearers with preemption capability (TS 23.501,
  /// Section 5.7.2.2).
  bool arp_preemption_enabled = false;
  /// Optional cell-level DRB admission cap. When reached, high-priority preempting bearers can evict lower-priority
  /// preemptable bearers across UEs in the cell.
  std::optional<uint32_t> max_total_drbs_per_cell;
};

/// [Implementation-defined] Runtime observability counters for AMF holdover and IOPS failover events.
struct amf_holdover_metrics {
  /// Total number of times any AMF entered holdover state.
  uint64_t holdover_entries = 0;
  /// Cumulative active UE PDU sessions preserved upon entering holdover.
  uint64_t sessions_preserved = 0;
  /// Total holdover episodes resolved by primary or backup AMF recovery before timeout expiry.
  uint64_t successful_recoveries = 0;
  /// Total holdover episodes terminated by holdover timer expiry with graceful release/deactivation.
  uint64_t timeout_releases = 0;
  /// Total holdover episodes resolved by failing over to a backup AMF in the pool.
  uint64_t backup_amf_failovers = 0;
  /// True when at least one AMF is currently in holdover state.
  bool active = false;
};

} // namespace ocudu::ocucp
