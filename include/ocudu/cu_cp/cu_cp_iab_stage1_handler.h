// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/ran/cu_cp_types.h"
#include "ocudu/rrc/rrc_types.h"
#include "ocudu/support/async/async_task.h"
#include <optional>

namespace ocudu::ocucp {

/// \brief Hook interface for configuring Stage-1 IAB-MT / mobile-IAB-MT resources (BAP address, BH-RLC-CH, F1 IP)
/// from CU-CP after InitialContextSetup or UL-DCCH IABOtherInformation-r16 reception.
class cu_cp_iab_stage1_handler
{
public:
  virtual ~cu_cp_iab_stage1_handler() = default;

  /// \brief Configures Stage-1 BAP / IP / BH-RLC-Channel parameters for an authorized IAB-MT / mobile-IAB-MT.
  /// \param[in] ue_index The CU-CP UE index of the IAB-MT.
  /// \param[in] is_mobile_iab True when the node registered with MobileIABNodeIndication-r18.
  /// \param[in] other_info Optional decoded IABOtherInformation-r16 payload if already received.
  /// \return True on successful Stage-1 configuration, false otherwise.
  virtual async_task<bool> configure_iab_stage1_node(cu_cp_ue_index_t                  ue_index,
                                                     bool                              is_mobile_iab,
                                                     std::optional<rrc_iab_other_info> other_info) = 0;
};

} // namespace ocudu::ocucp
