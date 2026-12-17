// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "ru_metrics_collector_sdr_impl.h"
#include "ru_radio_metrics_collector.h"
#include "ocudu/phy/lower/lower_phy_controller.h"
#include "ocudu/ru/rf_frontend_blanking.h"
#include "ocudu/ru/ru_metrics.h"

using namespace ocudu;

void ru_metrics_collector_sdr_impl::collect_metrics(ru_metrics& metrics)
{
  auto& ru_metrics = metrics.metrics.emplace<ru_sdr_metrics>();

  // Radio metrics.
  radio.collect_metrics(ru_metrics.radio);

  // Lower PHY metrics.
  ru_metrics.cells.resize(sector_metrics_collectors.size());

  const auto blanking_tel =
      (blanking_ctrl != nullptr) ? blanking_ctrl->get_telemetry() : rf_frontend_blanking_telemetry{};

  unsigned sector_id = 0;
  for (auto& collector : sector_metrics_collectors) {
    ru_sdr_sector_metrics& cell_metric = ru_metrics.cells[sector_id];
    cell_metric.sector_id              = sector_id;
    collector.collect_metrics(cell_metric);
    if (sector_id < sector_controllers.size() && sector_controllers[sector_id] != nullptr) {
      cell_metric.late_tx_deadlines = sector_controllers[sector_id]->get_late_tx_deadlines();
      cell_metric.tx_slot_count     = sector_controllers[sector_id]->get_tx_slot_count();
      cell_metric.ul_late_packets   = sector_controllers[sector_id]->get_ul_late_packets();
    }
    cell_metric.tx_blanked_symbols = blanking_tel.tx_blanked_symbols;
    cell_metric.rx_blanked_symbols = blanking_tel.rx_blanked_symbols;
    cell_metric.guard_transitions  = blanking_tel.guard_transitions;
    ++sector_id;
  }
}
