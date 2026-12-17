// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/du/du_high/du_high_configuration.h"
#include "ocudu/ocudulog/logger.h"
#include <atomic>

namespace ocudu {

class ru_controller;

/// \brief Bridges DU-high IAB closed-loop OTA timing alignment updates to the RU timing synchronization controller.
///
/// Mirrors ntn_ru_doppler_adapter: the RU is created after the DU-high and destroyed before it, so calls arriving
/// before connect() or after disconnect() are safely ignored.
class iab_ru_timing_sync_adapter : public odu::iab_ru_timing_sync_handler
{
public:
  iab_ru_timing_sync_adapter();

  bool    set_sfn0_fine_offset(unsigned sector_id, int64_t offset_samples) override;
  int64_t get_sfn0_fine_offset(unsigned sector_id) const override;
  double  get_sampling_rate_hz(unsigned sector_id) const override;

  /// Connects this adapter with the given RU controller.
  void connect(ru_controller& controller) { ru_ctrl.store(&controller, std::memory_order_release); }

  /// Disconnects this adapter from the RU controller before RU teardown.
  void disconnect() { ru_ctrl.store(nullptr, std::memory_order_release); }

private:
  ocudulog::basic_logger&     logger;
  std::atomic<ru_controller*> ru_ctrl{nullptr};
};

} // namespace ocudu
