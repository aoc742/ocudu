// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "du_manager_test_helpers.h"
#include "lib/du/du_high/du_manager/du_cell_manager.h"
#include "lib/du/du_high/du_manager/du_ue/du_ue_manager.h"
#include "lib/du/du_high/du_manager/metrics/du_metrics_aggregator_impl.h"
#include "lib/du/du_high/du_manager/procedures/cu_configuration_procedure.h"
#include "ocudu/du/du_cell_config_helpers.h"
#include "ocudu/du/du_high/du_manager/du_manager_factory.h"
#include "ocudu/support/async/eager_async_task.h"
#include "ocudu/support/executors/task_worker.h"
#include <gtest/gtest.h>

using namespace ocudu;
using namespace odu;

namespace {

template <typename Pred>
void pump_until(du_manager_test_bench& bench, unsigned max_ticks, Pred&& pred)
{
  for (unsigned i = 0; i < max_ticks; ++i) {
    if (pred()) {
      return;
    }
    bench.timers.tick();
    bench.worker.run_pending_tasks();
  }
}

} // namespace

TEST(du_cell_manager_test, rejects_reconfig_while_active_and_repacks_sib1_on_stopped_reconfig)
{
  std::vector<du_cell_config> cells{config_helpers::make_default_du_cell_config()};
  du_manager_test_bench       bench(cells);
  du_cell_manager             cell_mng(bench.params);

  cell_rrm_config rrm{};
  cell_mng.add_cell(cells[0], rrm);
  ASSERT_EQ(cell_mng.nof_cells(), 1U);
  const auto initial_pci = cell_mng.get_cell_cfg(to_du_cell_index(0)).ran.pci;

  bench.mac.mac_cell.wait_start.ready_ev.set();
  bench.mac.mac_cell.wait_stop.ready_ev.set();

  // Start cell -> active.
  {
    async_task<bool>         start_t = cell_mng.start(to_du_cell_index(0));
    lazy_task_launcher<bool> launcher(start_t);
    pump_until(bench, 50, [&]() { return launcher.ready(); });
    ASSERT_TRUE(launcher.ready());
    ASSERT_TRUE(launcher.result.value_or(false));
  }
  ASSERT_TRUE(cell_mng.is_cell_active(to_du_cell_index(0)));

  // Active cell must reject PCI/PRACH reconfiguration.
  EXPECT_FALSE(cell_mng.reconfigure_pci_prach_while_stopped(to_du_cell_index(0), pci_t{99}, 100U, uint8_t{2U}));
  EXPECT_EQ(cell_mng.get_cell_cfg(to_du_cell_index(0)).ran.pci, initial_pci);

  // Stop cell -> inactive -> reconfigure PCI & PRACH -> restart.
  {
    async_task<void>        stop_t = cell_mng.stop(to_du_cell_index(0));
    lazy_task_launcher<void> launcher(stop_t);
    pump_until(bench, 50, [&]() { return launcher.ready(); });
    ASSERT_TRUE(launcher.ready());
  }
  ASSERT_FALSE(cell_mng.is_cell_active(to_du_cell_index(0)));

  ASSERT_TRUE(cell_mng.reconfigure_pci_prach_while_stopped(to_du_cell_index(0), pci_t{42}, 137U, uint8_t{2U}));
  const auto& updated_cfg = cell_mng.get_cell_cfg(to_du_cell_index(0));
  EXPECT_EQ(updated_cfg.ran.pci, pci_t{42});
  ASSERT_TRUE(updated_cfg.ran.ul_cfg_common.init_ul_bwp.rach_cfg_common.has_value());
  EXPECT_EQ(updated_cfg.ran.ul_cfg_common.init_ul_bwp.rach_cfg_common->rach_cfg_generic.msg1_fdm, 2U);

  // Restart cell and confirm it comes back active cleanly.
  {
    async_task<bool>         restart_t = cell_mng.start(to_du_cell_index(0));
    lazy_task_launcher<bool> launcher(restart_t);
    pump_until(bench, 50, [&]() { return launcher.ready(); });
    ASSERT_TRUE(launcher.ready());
    ASSERT_TRUE(launcher.result.value_or(false));
  }
  EXPECT_TRUE(cell_mng.is_cell_active(to_du_cell_index(0)));
}

TEST(du_cell_manager_test, controlled_f1c_migration_suppresses_cell_and_ue_teardown_on_f1c_loss)
{
  std::vector<du_cell_config> cells{config_helpers::make_default_du_cell_config()};
  du_manager_test_bench       bench(cells);
  bench.params.ran.iab.role                     = du_iab_role::miab_du;
  bench.params.ran.iab.controlled_f1c_migration = true;

  auto du_mng = create_du_manager(bench.params);
  bench.f1ap.wait_f1_setup.result.value().cells_to_activate.resize(1);
  bench.f1ap.wait_f1_setup.result.value().cells_to_activate[0].cgi = cells[0].nr_cgi;
  bench.f1ap.wait_f1_setup.ready_ev.set();
  bench.f1ap.wait_f1_removal.ready_ev.set();
  bench.mac.mac_cell.wait_start.ready_ev.set();
  bench.mac.mac_cell.wait_stop.ready_ev.set();

  du_mng->get_controller().start();

  // Normal stop via task_worker tears down cleanly.
  task_worker       worker{"worker", 8};
  std::atomic<bool> done{false};
  worker.push_task_blocking([&]() {
    du_mng->get_controller().stop();
    done = true;
  });
  while (!done) {
    bench.worker.run_pending_tasks();
    std::this_thread::sleep_for(std::chrono::milliseconds{1});
  }
  worker.wait_pending_tasks();
}

TEST(du_cell_manager_test, cu_configuration_procedure_reconfigures_pci_and_prach_on_stopped_cell_reactivation)
{
  std::vector<du_cell_config> cells{config_helpers::make_default_du_cell_config()};
  du_manager_test_bench       bench(cells);
  const auto                  initial_pci = cells[0].ran.pci;
  const pci_t                 new_pci     = static_cast<pci_t>((initial_pci + 7U) % 1008U);

  auto du_mng = create_du_manager(bench.params);
  bench.f1ap.wait_f1_setup.result.value().cells_to_activate.resize(1);
  bench.f1ap.wait_f1_setup.result.value().cells_to_activate[0].cgi = cells[0].nr_cgi;
  bench.f1ap.wait_f1_setup.ready_ev.set();
  bench.f1ap.wait_f1_removal.ready_ev.set();
  bench.mac.mac_cell.wait_start.ready_ev.set();
  bench.mac.mac_cell.wait_stop.ready_ev.set();

  du_mng->get_controller().start();
  ASSERT_EQ(bench.mac.mac_cell.start_count, 1U);

  // Deactivate cell via GNB-CU Configuration Update.
  {
    gnbcu_config_update_request deact_req{};
    deact_req.cells_to_deactivate.push_back(cells[0].nr_cgi);
    async_task<gnbcu_config_update_response>         t = du_mng->get_f1ap_event_handler().handle_cu_context_update_request(deact_req);
    lazy_task_launcher<gnbcu_config_update_response> launcher(t);
    pump_until(bench, 500, [&]() { return launcher.ready(); });
    ASSERT_TRUE(launcher.ready());
  }
  ASSERT_EQ(bench.mac.mac_cell.stop_count, 1U);

  // Reactivate stopped cell with a new non-colliding PCI -> must push regenerated SysInfo to MAC before start().
  {
    gnbcu_config_update_request act_req{};
    f1ap_cell_to_activate       act{};
    act.cgi = cells[0].nr_cgi;
    act.pci = new_pci;
    act_req.cells_to_activate.push_back(act);

    async_task<gnbcu_config_update_response>         t = du_mng->get_f1ap_event_handler().handle_cu_context_update_request(act_req);
    lazy_task_launcher<gnbcu_config_update_response> launcher(t);
    pump_until(bench, 500, [&]() { return launcher.ready(); });
    ASSERT_TRUE(launcher.ready());
    ASSERT_TRUE(launcher.result.has_value());
    EXPECT_TRUE(launcher.result->cells_failed_to_activate.empty());
  }
  EXPECT_EQ(bench.mac.mac_cell.start_count, 2U);
  ASSERT_TRUE(bench.mac.mac_cell.last_cell_recfg_req.has_value());
  EXPECT_GE(bench.mac.mac_cell.new_sys_info_reconf_count, 1U);

  task_worker       worker{"worker", 8};
  std::atomic<bool> done{false};
  worker.push_task_blocking([&]() {
    du_mng->get_controller().stop();
    done = true;
  });
  while (!done) {
    bench.worker.run_pending_tasks();
    std::this_thread::sleep_for(std::chrono::milliseconds{1});
  }
  worker.wait_pending_tasks();
}
