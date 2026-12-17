// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/adt/static_vector.h"
#include "ocudu/ran/du_types.h"
#include "ocudu/ran/pdcch/aggregation_level.h"
#include "ocudu/ran/pdcch/search_space.h"
#include "ocudu/ran/rnti.h"
#include <cstdint>
#include <vector>

namespace ocudu {

/// IAB H/S/NA resource type per TS 38.473 §9.3.1.85 / TS 38.213 §11.1.1.
enum class iab_hsna_resource_type : uint8_t {
  hard          = 0,
  soft          = 1,
  not_available = 2,
  soft_ia       = 3,
};

/// Per-slot DL/UL/Flexible H/S/NA resource configuration for an IAB-DU cell.
struct iab_hsna_slot_config {
  iab_hsna_resource_type dl   = iab_hsna_resource_type::hard;
  iab_hsna_resource_type ul   = iab_hsna_resource_type::hard;
  iab_hsna_resource_type flex = iab_hsna_resource_type::hard;
};

/// Configuration for DCI Format 2_5 (AI-RNTI) Common Search Space transmission (TS 38.213 §14).
struct iab_dci_2_5_config {
  bool             enabled           = false;
  rnti_t           ai_rnti           = to_rnti(0xFFF0);
  uint8_t          payload_size_bits = 16;
  uint8_t          field_width_bits  = 4;
  uint32_t          period_slots      = 10;
  uint32_t          slot_offset       = 2;  ///< Slot offset within period (2 avoids Band n78 SSB#0 slot 0 and SIB1 slot 1).
  uint8_t           active_ai_index   = 1;  ///< AI_idx: 0=All Soft->NA, 1=All Soft->IA, 2=DL IA/UL NA, 3=UL IA/DL NA.
  search_space_id  ss_id             = to_search_space_id(1);
  aggregation_level aggr_lvl         = aggregation_level::n4;
};

/// Cell-level IAB TDD H/S/NA and DCI 2_5 update sent to MAC scheduler.
struct sched_cell_iab_hsna_update {
  du_cell_index_t                   cell_index                 = INVALID_DU_CELL_INDEX;
  bool                              enabled                    = false;
  bool                              enforce_strict_soft_dci_2_5 = false;
  uint32_t                          period_slots               = 20;
  std::vector<iab_hsna_slot_config> slots;
  iab_dci_2_5_config                dci_2_5_cfg;
};

/// Interface for updating IAB TDD H/S/NA and DCI 2_5 configuration in the MAC scheduler.
class scheduler_iab_handler
{
public:
  virtual ~scheduler_iab_handler() = default;

  /// Apply an updated IAB TDD H/S/NA pattern and DCI 2_5 configuration for a cell.
  virtual void handle_iab_hsna_config_update(const sched_cell_iab_hsna_update& update) = 0;
};

} // namespace ocudu
