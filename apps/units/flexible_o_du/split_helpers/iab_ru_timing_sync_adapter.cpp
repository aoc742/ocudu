// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "iab_ru_timing_sync_adapter.h"
#include "ocudu/ocudulog/ocudulog.h"
#include "ocudu/ru/ru_controller.h"

using namespace ocudu;

iab_ru_timing_sync_adapter::iab_ru_timing_sync_adapter() : logger(ocudulog::fetch_basic_logger("RU")) {}

bool iab_ru_timing_sync_adapter::set_sfn0_fine_offset(unsigned sector_id, int64_t offset_samples)
{
  ru_controller* controller = ru_ctrl.load(std::memory_order_acquire);
  if (controller == nullptr) {
    return false;
  }

  ru_timing_sync_controller* sync_ctrl = controller->get_timing_sync_controller();
  if (sync_ctrl == nullptr) {
    logger.warning("IAB OTA timing sync controller not available on RU; ignoring fine offset {}", offset_samples);
    return false;
  }

  const bool ok = sync_ctrl->set_sfn0_fine_offset(sector_id, offset_samples);
  logger.info("IAB OTA timing sync: sector={} sfn0_fine_offset_samples={} ok={}", sector_id, offset_samples, ok);
  return ok;
}

int64_t iab_ru_timing_sync_adapter::get_sfn0_fine_offset(unsigned sector_id) const
{
  ru_controller* controller = ru_ctrl.load(std::memory_order_acquire);
  if (controller == nullptr) {
    return 0;
  }
  ru_timing_sync_controller* sync_ctrl = controller->get_timing_sync_controller();
  return sync_ctrl != nullptr ? sync_ctrl->get_sfn0_fine_offset(sector_id) : 0;
}

double iab_ru_timing_sync_adapter::get_sampling_rate_hz(unsigned sector_id) const
{
  (void)sector_id;
  ru_controller* controller = ru_ctrl.load(std::memory_order_acquire);
  if (controller == nullptr) {
    return 0.0;
  }
  ru_timing_sync_controller* sync_ctrl = controller->get_timing_sync_controller();
  return sync_ctrl != nullptr ? sync_ctrl->get_sampling_rate_hz() : 0.0;
}
