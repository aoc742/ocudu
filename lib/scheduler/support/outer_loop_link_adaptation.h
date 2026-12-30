// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "math.h"
#include "ocudu/adt/interval.h"
#include "ocudu/ran/sch/sch_mcs.h"
#include "ocudu/support/ocudu_assert.h"
#include <algorithm>

namespace ocudu {

/// \brief Outer-layer Link Adaptation (OLLA) algorithm, which modifies SNR thresholds used in the selection of MCS
/// to achieve a specified target BLER.
///
/// This technique was first proposed by A Sampath, P Sarath Kumar, JM Holtzman, in IEEE Vehicular Technology
/// Conference, vol. 2. On setting reverse link target sir in a cdma system, (1997).
class olla_algorithm
{
public:
  /// \brief Creats an OLLA algorithm instance.
  ///
  /// \param target_bler_ Target BLER to achieve. Values: [0, 0.5).
  /// \param snr_inc_step_db Constant increment for the SNR offset, in decibels (dB).
  /// \param max_snr_offset_db Maximum SNR offset amplitude, in dB.
  olla_algorithm(float target_bler_, float snr_inc_step_db, float max_snr_offset_db) :
    nominal_target_bler(target_bler_),
    target_bler(target_bler_),
    delta_down(snr_inc_step_db),
    nominal_delta_up((1 - target_bler_) * snr_inc_step_db / target_bler_),
    delta_up(nominal_delta_up),
    max_snr_offset(max_snr_offset_db)
  {
    ocudu_assert(target_bler > 0 and target_bler < 0.5, "Invalid target BLER");
    // See Francisco Blanquez-Casado, Gerardo Gomez, Maria del Carmen Aguayo-Torres and Jose Tomas Entrambasaguas,
    // "eOLLA: an enhanced outer loop link adaptation for cellular networks", EURASIP Journal on Wireless
    // Communications and Networking, 2016.
    ocudu_assert(delta_down < 2 * std::exp(1) * target_bler / 1.03,
                 "Convergence guarantees of the OLLA algorithm have not been met");
    ocudu_assert(max_snr_offset_db > 0.0f, "Invalid maximum SNR offset");
  }

  /// Overrides BLER target and NACK step-down aggressiveness during active EW jamming.
  void set_antijam_override(bool enabled, float bler_target_override, float nack_step_multiplier = 1.0F)
  {
    if (not enabled) {
      target_bler = nominal_target_bler;
      delta_up    = nominal_delta_up;
      return;
    }
    const float eff_bler = std::clamp(bler_target_override, 0.001F, 0.49F);
    const float eff_mult = std::max(nack_step_multiplier, 1.0F);
    target_bler          = eff_bler;
    delta_up             = ((1.0F - eff_bler) * delta_down / eff_bler) * eff_mult;
  }

  /// \brief Update SNR offset with ACK/CRC feedback.
  float update(bool ack, sch_mcs_index used_mcs, interval<sch_mcs_index, true> mcs_boundaries)
  {
    // The OLLA algorithm does not account for the saturation points of the MCS. For instance, if we applied the OLLA
    // formula when MCS=28, and average BLER=0, the SNR offset would increase without bounds. As a workaround, we
    // forbid increases in the SNR offset for MCS=maxMCS, and decreases in the SNR offset when MCS=minMCS.
    float eff_delta_down = used_mcs >= mcs_boundaries.stop() ? 0 : delta_down;
    float eff_delta_up   = used_mcs <= mcs_boundaries.start() ? 0 : delta_up;
    current_offset += ack ? eff_delta_down : -eff_delta_up;
    current_offset = std::max(std::min(current_offset, max_snr_offset), -max_snr_offset);
    return current_offset;
  }

  /// \brief Offset to apply to SNR estimate.
  float offset_db() const { return current_offset; }

private:
  /// Nominal target BLER restored when anti-jam mode clears.
  float nominal_target_bler;
  /// Target BLER to achieve. Values: [0, 0.5).
  float target_bler;
  /// Delta down and up variables of the OLLA algorithm.
  float delta_down;
  float nominal_delta_up;
  float delta_up;
  /// Maximum SNR offset amplitude, in dB.
  float max_snr_offset;

  /// Current SNR offset in dB, to apply on top of the estimated SNR.
  float current_offset = 0;
};

} // namespace ocudu
