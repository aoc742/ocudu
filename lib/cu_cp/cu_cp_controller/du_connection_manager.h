// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/f1ap/cu_cp/cu_cp_f1c_handler.h"
#include "ocudu/ocudulog/logger.h"
#include "ocudu/ran/cu_cp_types.h"
#include "ocudu/support/async/async_task_scheduler.h"
#include "ocudu/support/executors/task_executor.h"
#include "ocudu/support/timers.h"
#include <chrono>
#include <condition_variable>
#include <map>
#include <set>

namespace ocudu::ocucp {

class du_processor_repository;

/// DU connection manager configuration.
struct du_connection_manager_config {
  unsigned max_nof_dus;
};

/// DU connection manager dependencies.
struct du_connection_manager_dependencies {
  du_processor_repository& dus;
  task_executor&           cu_cp_exec;
  async_task_scheduler&    common_task_sched;
  ocudulog::basic_logger&  logger;
  timer_manager*           timers = nullptr;
};

/// \brief This class is responsible for allocating the resources in the CU-CP required to handle the establishment
/// or drop of F1-C GW connections.
///
/// This class acts as a facade, hiding the details associated with the dispatching of F1-C GW events to the CU-CP
/// through the appropriate task executors.
class du_connection_manager : public cu_cp_f1c_handler
{
public:
  du_connection_manager(const du_connection_manager_config&       cfg,
                        const du_connection_manager_dependencies& dependencies);

  // See interface for documentation.
  std::unique_ptr<f1ap_message_notifier>
  handle_new_du_connection(std::unique_ptr<f1ap_message_notifier> f1ap_tx_pdu_notifier) override;

  /// Stops the connection manager.
  void stop();

  /// Arms controlled F1-C TNL migration preservation for \p du_idx with a bounded fallback grace window.
  void arm_du_tnl_migration(cu_cp_du_index_t          du_idx,
                            std::chrono::milliseconds grace = std::chrono::milliseconds{10000});

  /// Returns whether \p du_idx is currently preserved awaiting controlled TNL migration reconnect.
  bool is_du_awaiting_tnl_migration(cu_cp_du_index_t du_idx) const;

  /// Atomically rebinds an incoming F1Setup connection (\p placeholder_du_idx) onto the preserved DU (\p
  /// preserved_du_idx), detaching the dying association without tearing down logical cells or UEs.
  bool rebind_du_connection_for_migration(cu_cp_du_index_t placeholder_du_idx, cu_cp_du_index_t preserved_du_idx);

private:
  struct pending_tnl_migration {
    unique_timer grace_timer;
    bool         old_connection_closed = false;
  };

  class shared_du_connection_context;
  class f1_gw_to_cu_cp_pdu_adapter;

  // Called by the F1-C GW when it disconnects its PDU notifier endpoint.
  void handle_f1c_gw_connection_closed(cu_cp_du_index_t du_idx);

  void handle_du_tnl_migration_timeout(cu_cp_du_index_t du_idx);

  const unsigned           max_nof_dus;
  du_processor_repository& dus;
  task_executor&           cu_cp_exec;
  async_task_scheduler&    common_task_sched;
  ocudulog::basic_logger&  logger;
  timer_manager*           timers = nullptr;

  std::map<cu_cp_du_index_t, std::shared_ptr<shared_du_connection_context>> du_connections;
  std::map<cu_cp_du_index_t, pending_tnl_migration>                       awaiting_tnl_migrations;
  std::set<cu_cp_du_index_t>                                               pending_du_removals;
  std::atomic<unsigned>                                                     awaiting_migration_count{0};
  std::atomic<unsigned>                                                     du_count{0};

  std::atomic<bool>       stopped{false};
  std::mutex              stop_mutex;
  std::condition_variable stop_cvar;
  bool                    stop_completed = false;
};

} // namespace ocudu::ocucp
