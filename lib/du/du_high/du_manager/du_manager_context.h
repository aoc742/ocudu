// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include <string>

namespace ocudu {
namespace odu {

/// General operational state of the DU.
struct du_manager_context {
  /// Whether the DU is in operational mode.
  bool running = false;
  /// Flag used to signal that the DU was commanded to stop.
  /// \note This may serve as a cancellation signal to other long on-going procedures.
  bool stop_command_received = false;
  /// When true, F1-C is undergoing controlled mIAB SCTP migration (suppresses cell stop and Access-UE teardown).
  bool controlled_f1c_migration = false;
  /// When true, DU manager already owns the disconnect -> reconnect coroutine for controlled F1-C migration.
  bool f1c_rebind_in_progress = false;
  /// Latest local F1-C IPv4 address received while an F1-C controlled rebind was already in flight.
  std::string pending_f1c_rebind_ip;
};

} // namespace odu
} // namespace ocudu
