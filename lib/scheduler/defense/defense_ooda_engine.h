// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/du/du_high/defense_ooda_engine.h"

namespace ocudu {

/// Builds a unified OODA telemetry observation snapshot from live DU anti-jam, PNT, and EMCON handlers.
ooda_observation capture_du_ooda_observation(const scheduler_antijam_handler*        antijam_handler,
                                             const defense::timing_sync_supervisor*  pnt_supervisor,
                                             const defense_emcon_handler*            emcon_handler,
                                             du_cell_index_t                         cell_index            = to_du_cell_index(0),
                                             bool                                    friendly_pci_collision = false,
                                             uint32_t                                active_ue_count        = 0U,
                                             std::chrono::steady_clock::time_point   now = std::chrono::steady_clock::now());

} // namespace ocudu
