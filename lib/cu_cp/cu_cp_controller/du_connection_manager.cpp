// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "du_connection_manager.h"
#include "../du_processor/du_processor_repository.h"
#include "ocudu/f1ap/f1ap_message.h"

using namespace ocudu;
using namespace ocucp;

/// Context of a DU connection which is shared between the du_connection_manager and the f1ap_message_notifier.
class du_connection_manager::shared_du_connection_context
{
public:
  explicit shared_du_connection_context(du_connection_manager& parent_) : parent(parent_) {}
  shared_du_connection_context(const shared_du_connection_context&)            = delete;
  shared_du_connection_context(shared_du_connection_context&&)                 = delete;
  shared_du_connection_context& operator=(const shared_du_connection_context&) = delete;
  shared_du_connection_context& operator=(shared_du_connection_context&&)      = delete;
  ~shared_du_connection_context() { disconnect(); }

  /// Assign a DU repository index to the context. This is called when the DU repository is actually created.
  void connect_du(cu_cp_du_index_t du_idx_)
  {
    du_idx      = du_idx_;
    msg_handler = &parent.dus.get_du_processor(du_idx).get_f1ap_handler();
  }

  /// Determines whether a DU repository has been created for this connection.
  bool connected() const { return msg_handler != nullptr; }

  /// Deletes the associated DU repository, if it exists.
  void disconnect()
  {
    if (!connected()) {
      // DU was never allocated or was already removed.
      return;
    }

    // Notify DU that the connection is closed.
    parent.handle_f1c_gw_connection_closed(du_idx);

    du_idx      = cu_cp_du_index_t::invalid;
    msg_handler = nullptr;
  }

  /// Detaches this connection context from its DU without triggering remove_du() (used when another TNL
  /// connection takes over the preserved DU during controlled F1-C migration).
  void detach_without_closing()
  {
    du_idx      = cu_cp_du_index_t::invalid;
    msg_handler = nullptr;
  }

  /// Handle F1AP message coming from the DU.
  void handle_message(const f1ap_message& msg)
  {
    if (!connected()) {
      parent.logger.warning("Discarding DU F1AP message. Cause: DU connection has been closed.");
      return;
    }

    // Forward message.
    msg_handler->handle_message(msg);
  }

private:
  du_connection_manager& parent;
  cu_cp_du_index_t       du_idx      = cu_cp_du_index_t::invalid;
  f1ap_message_handler*  msg_handler = nullptr;
};

/// Notifier used to forward Rx F1AP messages from the F1-C GW to CU-CP in a thread safe manner.
class du_connection_manager::f1_gw_to_cu_cp_pdu_adapter final : public f1ap_message_notifier
{
public:
  f1_gw_to_cu_cp_pdu_adapter(du_connection_manager& parent_, std::shared_ptr<shared_du_connection_context> ctxt_) :
    parent(parent_), ctxt(std::move(ctxt_))
  {
    // Increment number of DU connections.
    parent.du_count.fetch_add(1, std::memory_order_release);
  }

  ~f1_gw_to_cu_cp_pdu_adapter() override
  {
    // Decrement the number of active DU connections.
    parent.du_count.fetch_sub(1, std::memory_order_release);

    // Defer destruction of context to CU-CP execution context.
    // Note: We make a copy of the shared_ptr of the context to extend its lifetime to when the defer callback actually
    // gets executed.
    // Note: We don't use move because the defer may fail.
    while (!parent.cu_cp_exec.defer([ctxt_cpy = ctxt]() { ctxt_cpy->disconnect(); })) {
      parent.logger.error("Failed to schedule DU removal task. Retrying...");
      std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
  }

  void on_new_message(const f1ap_message& msg) override
  {
    // Dispatch the F1AP Rx message handling to the CU-CP executor.
    while (!parent.cu_cp_exec.execute([this, msg]() { ctxt->handle_message(msg); })) {
      parent.logger.error("Failed to dispatch F1AP message to CU-CP. Retrying...");
      std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
  }

private:
  du_connection_manager&                        parent;
  std::shared_ptr<shared_du_connection_context> ctxt;
};

du_connection_manager::du_connection_manager(const du_connection_manager_config&       cfg,
                                             const du_connection_manager_dependencies& dependencies) :
  max_nof_dus(cfg.max_nof_dus),
  dus(dependencies.dus),
  cu_cp_exec(dependencies.cu_cp_exec),
  common_task_sched(dependencies.common_task_sched),
  logger(dependencies.logger),
  timers(dependencies.timers)
{
}

std::unique_ptr<f1ap_message_notifier>
du_connection_manager::handle_new_du_connection(std::unique_ptr<f1ap_message_notifier> f1ap_tx_pdu_notifier)
{
  // Note: This function may be called from a different execution context than the CU-CP.

  if (stopped.load(std::memory_order_acquire)) {
    // CU-CP is in the process of being stopped.
    return nullptr;
  }

  // Verify that there is space for new DU connection (allowing overlapping TNL sockets during controlled migration).
  if (du_count.load(std::memory_order_acquire) >= max_nof_dus + awaiting_migration_count.load(std::memory_order_acquire)) {
    logger.warning("Rejecting new DU connection. Cause: Maximum number of DUs connected ({})", max_nof_dus);
    fmt::print("DU connection failed. Cause: Maximum number of DUs connected ({}). To increase the number of allowed "
               "DUs change the \"--max_nof_dus\" in the CU-CP configuration\n",
               max_nof_dus);
    return nullptr;
  }

  // We create a "detached" notifier, that has no associated DU processor yet.
  auto shared_ctxt     = std::make_shared<shared_du_connection_context>(*this);
  auto rx_pdu_notifier = std::make_unique<f1_gw_to_cu_cp_pdu_adapter>(*this, shared_ctxt);

  // We dispatch the task to allocate a DU processor and "attach" it to the notifier.
  while (!cu_cp_exec.execute([this, shared_ctxt, sender_notifier = std::move(f1ap_tx_pdu_notifier)]() mutable {
    // Create a new DU processor.
    cu_cp_du_index_t du_index = dus.add_du(std::move(sender_notifier));
    if (du_index == cu_cp_du_index_t::invalid) {
      logger.warning("Rejecting new DU connection. Cause: Failed to create a new DU");
      return;
    }

    // Register the allocated DU processor index in the DU connection context.
    shared_ctxt->connect_du(du_index);

    if (!du_connections.insert(std::make_pair(du_index, std::move(shared_ctxt))).second) {
      logger.error("Failed to store new DU connection {}", du_index);
      return;
    }

    logger.info("Added TNL connection to DU {}", du_index);
  })) {
    logger.debug("Failed to dispatch CU-CP DU connection task. Retrying...");
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }

  return rx_pdu_notifier;
}

void du_connection_manager::arm_du_tnl_migration(cu_cp_du_index_t du_idx, std::chrono::milliseconds grace)
{
  if (stopped.load(std::memory_order_acquire) || du_connections.find(du_idx) == du_connections.end() ||
      pending_du_removals.find(du_idx) != pending_du_removals.end()) {
    return;
  }

  dus.begin_du_tnl_migration_buffering(du_idx);

  auto& mig = awaiting_tnl_migrations[du_idx];
  awaiting_migration_count.store(static_cast<unsigned>(awaiting_tnl_migrations.size()), std::memory_order_release);
  if (timers != nullptr) {
    mig.grace_timer = timers->create_unique_timer(cu_cp_exec);
    mig.grace_timer.set(grace, [this, du_idx]() { handle_du_tnl_migration_timeout(du_idx); });
    mig.grace_timer.run();
  }
  logger.info("du={}: Armed controlled F1-C TNL migration preservation (grace={}ms)", du_idx, grace.count());
}

bool du_connection_manager::is_du_awaiting_tnl_migration(cu_cp_du_index_t du_idx) const
{
  return awaiting_tnl_migrations.find(du_idx) != awaiting_tnl_migrations.end();
}

bool du_connection_manager::rebind_du_connection_for_migration(cu_cp_du_index_t placeholder_du_idx,
                                                               cu_cp_du_index_t preserved_du_idx)
{
  if (placeholder_du_idx == preserved_du_idx) {
    return false;
  }
  auto mig_it  = awaiting_tnl_migrations.find(preserved_du_idx);
  auto ph_it   = du_connections.find(placeholder_du_idx);
  auto pres_it = du_connections.find(preserved_du_idx);
  if (mig_it == awaiting_tnl_migrations.end() || ph_it == du_connections.end() || pres_it == du_connections.end() ||
      ph_it->second == nullptr) {
    return false;
  }

  mig_it->second.grace_timer.stop();
  awaiting_tnl_migrations.erase(mig_it);
  awaiting_migration_count.store(static_cast<unsigned>(awaiting_tnl_migrations.size()), std::memory_order_release);

  std::shared_ptr<shared_du_connection_context> new_ctxt = std::move(ph_it->second);
  du_connections.erase(ph_it);

  if (pres_it->second != nullptr) {
    pres_it->second->detach_without_closing();
  }
  new_ctxt->connect_du(preserved_du_idx);
  pres_it->second = std::move(new_ctxt);

  logger.info("Rebound preserved du={} connection from placeholder du={} after TNL migration",
              preserved_du_idx,
              placeholder_du_idx);

  if (!cu_cp_exec.defer([this, placeholder_du_idx, preserved_du_idx]() {
        dus.complete_du_tnl_migration_rebind(placeholder_du_idx, preserved_du_idx);
      })) {
    logger.warning("du={}: Failed to defer TNL migration transport swap from placeholder du={}",
                   preserved_du_idx,
                   placeholder_du_idx);
  }
  return true;
}

void du_connection_manager::handle_du_tnl_migration_timeout(cu_cp_du_index_t du_idx)
{
  auto mig_it = awaiting_tnl_migrations.find(du_idx);
  if (mig_it == awaiting_tnl_migrations.end()) {
    return;
  }
  const bool old_closed = mig_it->second.old_connection_closed;
  awaiting_tnl_migrations.erase(mig_it);
  awaiting_migration_count.store(static_cast<unsigned>(awaiting_tnl_migrations.size()), std::memory_order_release);
  dus.stop_du_tnl_migration_buffering(du_idx);

  logger.warning("du={}: Controlled F1-C TNL migration grace timer expired (old_closed={})", du_idx, old_closed);
  if (old_closed) {
    handle_f1c_gw_connection_closed(du_idx);
  }
}

void du_connection_manager::handle_f1c_gw_connection_closed(cu_cp_du_index_t du_idx)
{
  // Note: Called from within CU-CP execution context.

  if (!stopped.load(std::memory_order_acquire)) {
    if (auto mig_it = awaiting_tnl_migrations.find(du_idx); mig_it != awaiting_tnl_migrations.end()) {
      mig_it->second.old_connection_closed = true;
      dus.detach_du_transport_for_migration(du_idx);
      if (auto conn_it = du_connections.find(du_idx); conn_it != du_connections.end()) {
        conn_it->second.reset();
      }
      logger.info("du={}: Old F1-C TNL association closed while awaiting controlled migration; keeping DU & UEs",
                  du_idx);
      return;
    }
  }

  awaiting_tnl_migrations.erase(du_idx);
  awaiting_migration_count.store(static_cast<unsigned>(awaiting_tnl_migrations.size()), std::memory_order_release);
  dus.stop_du_tnl_migration_buffering(du_idx);
  if (!pending_du_removals.insert(du_idx).second) {
    return;
  }

  common_task_sched.schedule(launch_async([this, du_idx](coro_context<async_task<void>>& ctx) {
    CORO_BEGIN(ctx);
    if (du_connections.find(du_idx) == du_connections.end()) {
      // DU was already removed.
      pending_du_removals.erase(du_idx);
      CORO_EARLY_RETURN();
    }

    // Await for clean removal of the DU from the DU repository.
    CORO_AWAIT(dus.remove_du(du_idx));

    // Mark the connection as closed.
    du_connections.erase(du_idx);
    pending_du_removals.erase(du_idx);

    // Flag that all DUs got removed.
    if (stopped && du_connections.empty()) {
      std::unique_lock<std::mutex> lock(stop_mutex);
      stop_completed = true;
      stop_cvar.notify_one();
    }

    CORO_RETURN();
  }));
}

void du_connection_manager::stop()
{
  // Note: Called from outside of the CU-CP execution context.
  stop_completed = false;
  stopped        = true;

  while (!cu_cp_exec.execute([this]() mutable {
    for (auto& [du_idx, mig] : awaiting_tnl_migrations) {
      (void)du_idx;
      mig.grace_timer.stop();
    }
    awaiting_tnl_migrations.clear();
    awaiting_migration_count.store(0, std::memory_order_release);

    if (du_connections.empty()) {
      // No DUs connected. Notify completion.
      std::unique_lock<std::mutex> lock(stop_mutex);
      stop_completed = true;
      stop_cvar.notify_one();
      return;
    }

    // For each created DU connection context, launch the deletion routine.
    std::vector<cu_cp_du_index_t> du_idxs;
    du_idxs.reserve(du_connections.size());
    for (const auto& [du_idx, ctxt] : du_connections) {
      (void)ctxt;
      du_idxs.push_back(du_idx);
    }
    for (cu_cp_du_index_t du_idx : du_idxs) {
      // Disconnect DU notifier (or trigger direct cleanup if old TNL already closed during awaiting migration).
      if (du_connections[du_idx] != nullptr) {
        du_connections[du_idx]->disconnect();
      } else {
        handle_f1c_gw_connection_closed(du_idx);
      }
    }
  })) {
    logger.debug("Failed to dispatch CU-CP DU disconnection task. Retrying...");
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }

  // Wait for DU stop to complete.
  {
    std::unique_lock<std::mutex> lock(stop_mutex);
    stop_cvar.wait(lock, [this] { return stop_completed; });
  }
}
