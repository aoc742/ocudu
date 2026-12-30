// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "../cell/resource_grid.h"
#include "../config/cell_configuration.h"
#include "ocudu/adt/static_vector.h"
#include "ocudu/ocudulog/logger.h"
#include "ocudu/ran/slot_point.h"
#include <chrono>
#include <cstdint>
#include <optional>

namespace ocudu {

class emcon_controller;
enum class ssb_pattern_case;
struct cell_slot_resource_allocator;

using ssb_information_list = pdu_list_builder<ssb_information>;

class ssb_scheduler
{
public:
  explicit ssb_scheduler(const cell_configuration& cfg_, emcon_controller* emcon_ctrl_ = nullptr);

  /// \brief Schedule grant(s) for SSB.
  ///
  /// The functions schedules the SSB according to a given periodicity, depending on the frequency and SSB case for up
  /// to N slots when run for first time. In subsequent runs schedules SSB on N + 1 slot.
  ///
  /// \param[out] res_allocator  Cell resource grid.
  /// \param[in]  sl_point       Slot point carrying information about current slot.
  ///
  /// \remark This function only works for FR1, or L_max = 4 or 8.
  void run_slot(cell_resource_allocator& res_allocator, slot_point sl_point);

  /// \brief Schedule grant for SSB.
  ///
  /// The functions schedules the SSB per slot according to a given periodicity, depending on the frequency and
  /// SSB case.
  ///
  /// \param[out] slot_allocator Slot allocator object with SSB grants and DL PRBs.
  ///
  /// \remark This function only works for FR1, or L_max = 4 or 8.
  void schedule_ssb(cell_slot_resource_allocator& slot_allocator) const;

  /// Attaches an optional runtime EMCON controller for silence gating and LPI/LPD broadcast overrides.
  void set_emcon_controller(emcon_controller* ctrl) { emcon_ctrl = ctrl; }

  /// Sets an optional runtime LPI SSB periodicity override (TS 38.331 ssb-periodicityServingCell values).
  void set_lpi_ssb_period_override(std::optional<std::chrono::milliseconds> period_ms);

  /// Returns the locally configured LPI SSB periodicity override, if any.
  std::optional<std::chrono::milliseconds> get_lpi_ssb_period_override() const { return lpi_ssb_period_override; }

  /// Sets a 64-bit tactical beam bitmask restricting transmitted SSB indices.
  void set_lpi_ssb_beam_mask(uint64_t beam_mask) { lpi_ssb_beam_mask = beam_mask; }

  /// Returns the locally configured 64-bit LPI SSB beam bitmask.
  uint64_t get_lpi_ssb_beam_mask() const { return lpi_ssb_beam_mask; }

  /// Called when cell is deactivated.
  void stop();

private:
  /// Returns true if the SSB index is enabled by both cell configuration and tactical LPI beam mask.
  bool is_ssb_beam_enabled(uint32_t ssb_idx, uint64_t beam_mask) const;

  /// \brief Perform allocation for case A and C (both paired and unpaired spectrum) - TS 38.213, Section 4.1.
  void ssb_alloc_case_A_C(ssb_information_list ssb_list,
                          arfcn_t              freq_arfcn_cut_off,
                          slot_point           sl_point_mod,
                          uint64_t             beam_mask,
                          uint64_t*            suppressed_counter) const;

  /// \brief Perform SSB allocation for case B (both paired and unpaired spectrum) - TS 38.213, Section 4.1.
  void ssb_alloc_case_B(ssb_information_list ssb_list,
                        slot_point           sl_point_mod,
                        uint64_t             beam_mask,
                        uint64_t*            suppressed_counter) const;

  /// \brief Perform SSB allocation for case D for FR2 120kHz SCS - TS 38.213, Section 4.1.
  void ssb_alloc_case_D(ssb_information_list ssb_list,
                        slot_point           sl_point_mod,
                        uint64_t             beam_mask,
                        uint64_t*            suppressed_counter) const;

  static void fill_ssb_parameters(ssb_information_list  ssb_list,
                                  ssb_offset_to_pointA  offset_to_point_A,
                                  ssb_subcarrier_offset ssb_subc_offset,
                                  subcarrier_spacing    ssb_scs,
                                  subcarrier_spacing    scs_common,
                                  uint8_t               ssb_burst_symb_idx,
                                  uint8_t               ssb_idx);

  /// Flag indicating whether \c run_slot is called for the first time or not.
  bool first_run_slot{true};

  /// Tracks whether the previous slot executed under EMCON RF silence.
  bool was_emcon_silent{false};

  /// Periodicity of SSB in milliseconds (or in nof. subframes).
  uint8_t ssb_period;

  /// Optional local LPI SSB periodicity override in milliseconds.
  std::optional<std::chrono::milliseconds> lpi_ssb_period_override;

  /// Local 64-bit LPI SSB tactical beam enable bitmask.
  uint64_t lpi_ssb_beam_mask = ~uint64_t{0};

  /// SSB pattern case, derived from the cell band and SSB SCS at construction.
  ssb_pattern_case ssb_case;

  /// Optional EMCON controller driving RF silence and LPI/LPD overrides.
  emcon_controller* emcon_ctrl = nullptr;

  const cell_configuration& cell_cfg;
  ocudulog::basic_logger&   logger;
};

} // namespace ocudu
