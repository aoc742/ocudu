// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "amf_connection_manager.h"
#include "../routines/amf_connection_removal_routine.h"
#include "../routines/amf_connection_setup_routine.h"
#include "../routines/amf_reconnection_routine.h"
#include "ocudu/support/synchronization/sync_event.h"

using namespace ocudu;
using namespace ocucp;

amf_connection_manager::amf_connection_manager(const amf_connection_manager_dependencies& dependencies) :
  ngaps(dependencies.ngaps),
  cu_cp_notifier(dependencies.cu_cp_notifier),
  timers(dependencies.timers),
  cu_cp_exec(dependencies.cu_cp_exec),
  common_task_sched(dependencies.common_task_sched),
  logger(dependencies.logger),
  ng_setup_notifier(dependencies.ng_setup_notifier)
{
  // Create an entry for each AMF up front, so that no later update changes the structure of the map.
  for (const auto& [amf_index, ngap] : ngaps.get_ngaps()) {
    amfs_connected.emplace(amf_index, false);
    amfs_reconnecting.emplace(amf_index, false);
    amfs_holdover.emplace(amf_index, amf_holdover_state{});
  }
}

void amf_connection_manager::connect_to_amf(std::promise<void>* completion_signal, std::chrono::milliseconds retry_time)
{
  // Schedules setup routine to be executed in sequence with other CU-CP procedures.
  common_task_sched.schedule(launch_async(
      [this, success = false, p = completion_signal, retry_time](coro_context<async_task<void>>& ctx) mutable {
        CORO_BEGIN(ctx);

        // Launch procedure to initiate AMF connection.
        CORO_AWAIT_VALUE(success, start_amf_connection_setup(ngaps, amfs_connected, ng_setup_notifier));

        if (not success) {
          // Keep trying in the background, so that the CU-CP does not require the AMF to accept it on startup.
          retry_unconnected_amfs(retry_time);
        }

        // Signal through the promise the completion of the connection setup.
        if (p != nullptr) {
          p->set_value();
        }

        CORO_RETURN();
      }));
}

async_task<void> amf_connection_manager::disconnect_amf()
{
  if (ngaps.get_ngaps().empty()) {
    return launch_async([](coro_context<async_task<void>>& ctx) {
      CORO_BEGIN(ctx);
      CORO_RETURN();
    });
  }

  return start_amf_connection_removal(ngaps, amfs_connected);
}

void amf_connection_manager::handle_amf_connection_loss(cu_cp_amf_index_t amf_index)
{
  set_amf_connected(amf_index, false);
}

void amf_connection_manager::reconnect_to_amf(cu_cp_amf_index_t         amf_index,
                                              std::chrono::milliseconds amf_reconnection_retry_time)
{
  if (ngaps.find_ngap(amf_index) == nullptr) {
    logger.debug("AMF index {} for reconnection not found", amf_index);
    return;
  }

  auto reconnecting_it = amfs_reconnecting.find(amf_index);
  if (reconnecting_it != amfs_reconnecting.end()) {
    bool expected = false;
    if (!reconnecting_it->second.compare_exchange_strong(expected, true, std::memory_order_relaxed)) {
      logger.debug("AMF index {} reconnection already in progress", amf_index);
      return;
    }
  }

  ngaps.get_ngap_task_scheduler().handle_amf_async_task(
      amf_index,
      launch_async([this, amf_index, amf_reconnection_retry_time](coro_context<async_task<void>>& ctx) mutable {
        CORO_BEGIN(ctx);

        CORO_AWAIT(start_amf_reconnection(
            *ngaps.find_ngap(amf_index), timer_factory{timers, cu_cp_exec}, amf_reconnection_retry_time));

        if (auto it = amfs_reconnecting.find(amf_index); it != amfs_reconnecting.end()) {
          it->second.store(false, std::memory_order_relaxed);
        }
        set_amf_connected(amf_index, true);
        // Notify CU-CP about the successful reconnection.
        cu_cp_notifier.handle_amf_reconnection(amf_index);

        CORO_RETURN();
      }));
}

void amf_connection_manager::stop()
{
  if (stopped) {
    return;
  }

  // Stop event used to block while AMF disconnection routine is ongoing.
  // We pass the token to the routines by value, to make sure that there is no use after-move within
  // the defer retry loops.
  sync_event stop_control;
  auto       stop_token = stop_control.get_token();

  // Stop and delete AMF connections.
  while (!cu_cp_exec.defer([this, stop_token]() mutable {
    bool err = common_task_sched.schedule(launch_async([this, stop_token](coro_context<async_task<void>>& ctx) mutable {
      CORO_BEGIN(ctx);
      // Disconnect AMF connection.
      CORO_AWAIT(disconnect_amf());

      // AMF disconnection successfully finished.
      // Dispatch main async task loop destruction via defer so that the current coroutine ends
      // successfully.
      // We capture the token, so that the observer is blocked until the callback is run.
      while (!cu_cp_exec.defer([stop_token]() mutable {})) {
        logger.warning("Unable to stop AMF Manager. Retrying...");
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
      }

      CORO_RETURN();
    }));
    if (!err) {
      logger.warning("Failed start AMF disconnection routine");
    }
  })) {
    logger.warning("Failed to dispatch AMF stop task. Retrying...");
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }

  // Wait for AMF stop to complete.
  stop_token.reset();
  stop_control.wait();

  stopped = true;
}

bool amf_connection_manager::is_amf_connected(plmn_identity plmn) const
{
  std::vector<amf_candidate> candidates = get_amf_candidates();
  return std::any_of(candidates.begin(), candidates.end(), [&plmn](const amf_candidate& candidate) {
    return candidate.connected and
           std::find(candidate.plmns.begin(), candidate.plmns.end(), plmn) != candidate.plmns.end();
  });
}

bool amf_connection_manager::is_amf_connected(cu_cp_amf_index_t amf_index) const
{
  const auto& amf_connected = amfs_connected.find(amf_index);
  if (amf_connected == amfs_connected.end()) {
    return false;
  }

  return amf_connected->second.load(std::memory_order_relaxed);
}

size_t amf_connection_manager::nof_connected_amfs() const
{
  return std::count_if(amfs_connected.begin(), amfs_connected.end(), [](const auto& amf_connected) {
    return amf_connected.second.load(std::memory_order_relaxed);
  });
}

void amf_connection_manager::set_amf_connected(cu_cp_amf_index_t amf_index, bool connected)
{
  auto amf_connected = amfs_connected.find(amf_index);
  if (amf_connected == amfs_connected.end()) {
    logger.error("AMF index {} not found", amf_index);
    return;
  }

  amf_connected->second.store(connected, std::memory_order_relaxed);
}

void amf_connection_manager::retry_unconnected_amfs(std::chrono::milliseconds retry_time)
{
  for (const auto& [amf_index, ngap] : ngaps.get_ngaps()) {
    if (not is_amf_connected(amf_index)) {
      reconnect_to_amf(amf_index, retry_time);
    }
  }
}

std::vector<amf_candidate> amf_connection_manager::get_amf_candidates() const
{
  std::vector<amf_candidate> candidates;
  for (const auto& [amf_index, ngap] : ngaps.get_ngaps()) {
    const ngap_context_t& context = ngap->get_ngap_context();

    amf_candidate candidate;
    candidate.amf_index             = amf_index;
    candidate.connected             = is_amf_connected(amf_index);
    candidate.amf_name              = context.amf_name;
    candidate.served_guamis         = context.served_guami_list;
    candidate.unavailable_guamis    = context.unavailable_guami_list;
    candidate.relative_amf_capacity = context.relative_amf_capacity;
    candidate.overload              = context.overload;
    candidate.plmn_support_list     = context.plmn_support_list;

    // A PLMN is served through the AMF if the CU-CP configures it for the AMF and the AMF supports it (TS 38.413
    // section 9.2.6.2, PLMN Support List).
    for (const plmn_identity& plmn : context.get_supported_plmns()) {
      bool supported_by_amf = std::any_of(context.plmn_support_list.begin(),
                                          context.plmn_support_list.end(),
                                          [&plmn](const ngap_plmn_support_item& item) { return item.plmn_id == plmn; });
      if (supported_by_amf and
          std::find(candidate.plmns.begin(), candidate.plmns.end(), plmn) == candidate.plmns.end()) {
        candidate.plmns.push_back(plmn);
      }
    }

    candidates.push_back(std::move(candidate));
  }
  return candidates;
}

void amf_connection_manager::enter_amf_holdover(cu_cp_amf_index_t          amf_index,
                                                uint64_t                   sessions_preserved,
                                                std::vector<plmn_identity> lost_plmns)
{
  auto it = amfs_holdover.find(amf_index);
  if (it == amfs_holdover.end()) {
    logger.error("AMF index {} not found for holdover", amf_index);
    return;
  }

  it->second.in_holdover = true;
  it->second.lost_plmns  = std::move(lost_plmns);
  holdover_metrics.holdover_entries++;
  holdover_metrics.sessions_preserved += sessions_preserved;
  holdover_metrics.active = true;
}

bool amf_connection_manager::is_amf_in_holdover(cu_cp_amf_index_t amf_index) const
{
  auto it = amfs_holdover.find(amf_index);
  return it != amfs_holdover.end() && it->second.in_holdover;
}

std::vector<cu_cp_amf_index_t>
amf_connection_manager::resolve_amf_holdover_on_recovery(cu_cp_amf_index_t                 recovered_amf_index,
                                                         const std::vector<plmn_identity>& served_plmns,
                                                         bool                              failover_to_backup_amf)
{
  std::vector<cu_cp_amf_index_t> resolved;

  auto self_it = amfs_holdover.find(recovered_amf_index);
  if (self_it != amfs_holdover.end() && self_it->second.in_holdover) {
    self_it->second.in_holdover = false;
    self_it->second.lost_plmns.clear();
    holdover_metrics.successful_recoveries++;
    resolved.push_back(recovered_amf_index);
  }

  if (failover_to_backup_amf && !served_plmns.empty()) {
    for (auto& [other_amf_idx, state] : amfs_holdover) {
      if (other_amf_idx == recovered_amf_index || !state.in_holdover) {
        continue;
      }
      bool all_lost_plmns_served =
          std::all_of(state.lost_plmns.begin(), state.lost_plmns.end(), [this](const plmn_identity& plmn) {
            return is_amf_connected(plmn);
          });
      if (all_lost_plmns_served) {
        state.in_holdover = false;
        state.lost_plmns.clear();
        holdover_metrics.successful_recoveries++;
        holdover_metrics.backup_amf_failovers++;
        resolved.push_back(other_amf_idx);
      }
    }
  }

  refresh_holdover_active_flag();
  return resolved;
}

std::optional<std::vector<plmn_identity>> amf_connection_manager::expire_amf_holdover(cu_cp_amf_index_t amf_index)
{
  auto it = amfs_holdover.find(amf_index);
  if (it == amfs_holdover.end() || !it->second.in_holdover) {
    return std::nullopt;
  }

  std::vector<plmn_identity> lost = std::move(it->second.lost_plmns);
  it->second.in_holdover          = false;
  it->second.lost_plmns.clear();
  holdover_metrics.timeout_releases++;
  refresh_holdover_active_flag();
  return lost;
}

void amf_connection_manager::trigger_backup_amf_failover(cu_cp_amf_index_t                 failed_amf_index,
                                                         const std::vector<plmn_identity>& plmns,
                                                         std::chrono::milliseconds         retry_time)
{
  for (const auto& [other_amf_index, ngap] : ngaps.get_ngaps()) {
    if (other_amf_index == failed_amf_index || is_amf_connected(other_amf_index)) {
      continue;
    }
    const auto other_plmns = ngap->get_ngap_context().get_supported_plmns();
    bool       shares_plmn = std::any_of(plmns.begin(), plmns.end(), [&other_plmns](const plmn_identity& plmn) {
      return std::find(other_plmns.begin(), other_plmns.end(), plmn) != other_plmns.end();
    });
    if (shares_plmn) {
      logger.info("DDIL backup AMF failover: triggering reconnection to backup amf_index={}", other_amf_index);
      reconnect_to_amf(other_amf_index, retry_time);
    }
  }
}

amf_holdover_metrics amf_connection_manager::get_holdover_metrics() const
{
  return holdover_metrics;
}

void amf_connection_manager::refresh_holdover_active_flag()
{
  holdover_metrics.active = std::any_of(
      amfs_holdover.begin(), amfs_holdover.end(), [](const auto& entry) { return entry.second.in_holdover; });
}
