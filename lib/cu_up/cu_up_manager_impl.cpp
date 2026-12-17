// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "cu_up_manager_impl.h"
#include "cu_up_manager_helpers.h"
#include "routines/cu_up_bearer_context_modification_routine.h"
#include "routines/cu_up_e1_connection_loss_routine.h"
#include "routines/cu_up_test_mode_routines.h"
#include "ocudu/security/iab_ipsec_xfrm.h"
#include "ocudu/support/async/async_no_op_task.h"
#include "ocudu/support/async/execute_on_blocking.h"
#include <arpa/inet.h>
#include <netinet/in.h>

using namespace ocudu;
using namespace ocuup;

/// Helper functions
static ue_manager_config generate_ue_manager_config(uint32_t                      max_nof_ues,
                                                    const ngu_interface_config&   ngu_config,
                                                    const cu_up_test_mode_config& test_mode_config)
{
  return {max_nof_ues, ngu_config, test_mode_config};
}

static ue_manager_dependencies generate_ue_manager_dependencies(const cu_up_manager_impl_dependencies& dependencies,
                                                                cu_up_manager_pdcp_interface& cu_up_mngr_pdcp_if,
                                                                ocudulog::basic_logger&       logger)
{
  return {
      {dependencies.e1aps},
      dependencies.timers,
      dependencies.f1u_gateway,
      dependencies.ngu_session_mngr,
      cu_up_mngr_pdcp_if,
      dependencies.ngu_demux,
      dependencies.xnu_demux,
      dependencies.ngu_teid_allocator,
      dependencies.xnu_teid_allocator,
      dependencies.xnu_session_mngr,
      dependencies.f1u_teid_allocator,
      dependencies.exec_mapper,
      dependencies.ngu_gtpu_pcap,
      dependencies.xnu_gtpu_pcap,
      logger,
  };
}

cu_up_manager_impl::cu_up_manager_impl(const cu_up_manager_impl_config&       config,
                                       const cu_up_manager_impl_dependencies& dependencies) :
  cu_up_id(config.cu_up_id),
  cu_up_name(config.cu_up_name),
  plmns(config.plmns),
  stop_command(dependencies.stop_command),
  e1aps(dependencies.e1aps),
  qos(config.qos),
  ngu_cfg(config.ngu_cfg),
  test_mode_cfg(config.test_mode_cfg),
  ipsec_enabled(config.ipsec_enabled),
  ipsec_backend(config.ipsec_backend),
  ipsec_spi_base(config.ipsec_spi_base),
  ipsec_f1u_bind_addr(config.ipsec_f1u_bind_addr),
  ipsec_dry_run(config.ipsec_dry_run),
  ngu_demux(dependencies.ngu_demux),
  exec_mapper(dependencies.exec_mapper),
  timers(dependencies.timers),
  e1_setup_notifier(dependencies.e1_setup_notifier),
  cu_up_task_scheduler(dependencies.cu_up_task_scheduler)
{
  /// Create UE manager.
  ue_mng = std::make_unique<ue_manager>(generate_ue_manager_config(config.max_nof_ues, ngu_cfg, test_mode_cfg),
                                        generate_ue_manager_dependencies(dependencies, *this, logger));
}

async_task<void> cu_up_manager_impl::stop()
{
  return ue_mng->stop();
}

bool cu_up_manager_impl::schedule_cu_up_async_task(async_task<void> task)
{
  return cu_up_task_scheduler.schedule(std::move(task));
}

bool cu_up_manager_impl::schedule_ue_async_task(cu_up_ue_index_t ue_index, async_task<void> task)
{
  return ue_mng->schedule_ue_async_task(ue_index, std::move(task));
}

e1ap_bearer_context_setup_response
cu_up_manager_impl::handle_bearer_context_setup_request(const e1ap_bearer_context_setup_request& msg)
{
  e1ap_bearer_context_setup_response response = {};
  response.ue_index                           = INVALID_CU_UP_UE_INDEX;
  response.success                            = false;

  // 1. Create new UE context.
  ue_context_cfg ue_cfg = {};
  fill_sec_as_config(ue_cfg.security_info, msg.security_info);
  ue_cfg.activity_level                   = msg.activity_notif_level;
  ue_cfg.ue_inactivity_timeout            = msg.ue_inactivity_timer;
  ue_cfg.qos                              = qos;
  ue_cfg.ue_dl_aggregate_maximum_bit_rate = msg.ue_dl_aggregate_maximum_bit_rate;
  ue_context* ue_ctxt                     = ue_mng->add_ue(msg.e1_index, ue_cfg);
  if (!ue_ctxt) {
    logger.error("Could not create UE context");
    return response;
  }
  ue_ctxt->get_logger().log_info("UE created");

  // 2. Handle bearer context setup request.
  for (const auto& pdu_session : msg.pdu_session_res_to_setup_list) {
    if (pdu_session_setup_result result =
            ue_ctxt->setup_pdu_session(pdu_session, msg.direct_forwarding_path_available.value_or(false));
        result.success) {
      process_successful_pdu_resource_setup_mod_outcome(response.pdu_session_resource_setup_list, result);
    } else {
      e1ap_pdu_session_resource_failed_item res_failed_item;

      res_failed_item.pdu_session_id = result.pdu_session_id;
      res_failed_item.cause          = result.cause;

      response.pdu_session_resource_failed_list.emplace(result.pdu_session_id, res_failed_item);
    }
  }

  // 3. Create response.
  response.ue_index = ue_ctxt->get_index();
  response.success  = true;
  return response;
}

async_task<e1ap_bearer_context_modification_response>
cu_up_manager_impl::handle_bearer_context_modification_request(const e1ap_bearer_context_modification_request& msg)
{
  ue_context* ue_ctxt = ue_mng->find_ue(msg.ue_index);
  if (ue_ctxt == nullptr) {
    logger.error("Could not find UE context");
    return launch_async([](coro_context<async_task<e1ap_bearer_context_modification_response>>& ctx) {
      CORO_BEGIN(ctx);
      e1ap_bearer_context_modification_response res;
      res.success = false;
      CORO_RETURN(res);
    });
  }
  return execute_and_continue_on_blocking(ue_ctxt->ue_exec_mapper->ctrl_executor(),
                                          exec_mapper.ctrl_executor(),
                                          timers,
                                          launch_async<cu_up_bearer_context_modification_routine>(*ue_ctxt, msg));
}

async_task<void>
cu_up_manager_impl::handle_bearer_context_release_command(const e1ap_bearer_context_release_command& msg)
{
  ue_context* ue_ctxt = ue_mng->find_ue(msg.ue_index);
  if (!ue_ctxt) {
    logger.error("ue={}: Discarding E1 Bearer Context Release Command. UE context not found", msg.ue_index);
    return launch_async([](coro_context<async_task<void>>& ctx) {
      CORO_BEGIN(ctx);
      CORO_RETURN();
    });
  }

  ue_ctxt->get_logger().log_debug("Received E1 Bearer Context Release Command");

  // Skip if UE is already flagged for removal; flag it for removal otherwise.
  if (ue_ctxt->remove_pending()) {
    logger.info("ue={}: Skipped scheduling UE removal, UE removal is already pending.", msg.ue_index);
    return launch_no_op_task();
  }
  ue_ctxt->request_removal();

  return ue_mng->remove_ue(msg.ue_index);
}

void cu_up_manager_impl::handle_e1ap_connection_drop(cu_up_e1_index_t                    e1_index,
                                                     std::optional<e1ap_cause_t>         setup_fail_cause,
                                                     std::optional<std::chrono::seconds> time_to_wait)
{
  if (to_underlying(e1_index) >= e1aps.size()) {
    logger.error("e1={}: Could not handle E1 connection drop from unknown E1", fmt::underlying(e1_index));
    return;
  }
  std::reference_wrapper<e1ap_interface> e1ap = e1aps[to_underlying(e1_index)];
  std::optional<cu_up_setup_result>      setup_failure;
  if (setup_fail_cause.has_value()) {
    setup_failure.emplace(
        cu_up_setup_result{cu_up_setup_result::outcome::e1_setup_failure, *setup_fail_cause, time_to_wait});
  }
  if (not schedule_cu_up_async_task(launch_async<cu_up_e1_connection_loss_routine>(
          cu_up_e1_connection_loss_routine_config{
              .cu_up_id = cu_up_id, .cu_up_name = cu_up_name, .plmns = plmns, .setup_failure = setup_failure},
          cu_up_e1_connection_loss_routine_dependencies{.stop_command      = stop_command,
                                                        .e1ap              = e1ap,
                                                        .ue_mng            = *ue_mng,
                                                        .timers            = timers,
                                                        .ctrl_exec         = exec_mapper.ctrl_executor(),
                                                        .logger            = logger,
                                                        .e1_setup_notifier = e1_setup_notifier}))) {
    logger.warning("e1={}: Could not start E1 connection drop procedure", fmt::underlying(e1_index));
    return;
  }
}

async_task<void> cu_up_manager_impl::handle_e1_reset(const e1ap_reset& msg)
{
  // Full E1 reset, release all bearer contexts of the E1 interface.
  if (msg.type == e1ap_reset::full) {
    return ue_mng->remove_e1_ues(msg.e1_index);
  }

  // Partial E1 reset, release the indicated bearer contexts.
  if (msg.ues.empty()) {
    logger.error("Received partial E1 reset, but no UEs to release");
    return launch_async([](coro_context<async_task<void>>& ctx) {
      CORO_BEGIN(ctx);
      CORO_RETURN();
    });
  }

  return ue_mng->remove_ues(msg.ues);
}

namespace {

bool is_valid_tnl_ip_address(const transport_layer_address& addr)
{
  if (addr.empty()) {
    return false;
  }
  const auto native = addr.native();
  if (native.addr == nullptr) {
    return false;
  }
  if (native.addr->sa_family == AF_INET) {
    if (native.addrlen < static_cast<socklen_t>(sizeof(sockaddr_in))) {
      return false;
    }
    const auto* sin = reinterpret_cast<const sockaddr_in*>(native.addr);
    return sin->sin_addr.s_addr != htonl(INADDR_ANY);
  }
  if (native.addr->sa_family == AF_INET6) {
    if (native.addrlen < static_cast<socklen_t>(sizeof(sockaddr_in6))) {
      return false;
    }
    const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(native.addr);
    return !IN6_IS_ADDR_UNSPECIFIED(&sin6->sin6_addr);
  }
  return false;
}

} // namespace

async_task<e1ap_iab_up_tnl_address_update_response>
cu_up_manager_impl::handle_iab_up_tnl_address_update(const e1ap_iab_up_tnl_address_update_request& msg)
{
  e1ap_iab_up_tnl_address_update_response early_resp;

  bool has_ip_change = false;
  for (const auto& item : msg.dl_up_tnl_address_to_update_list) {
    if (!is_valid_tnl_ip_address(item.old_ip_address) || !is_valid_tnl_ip_address(item.new_ip_address)) {
      logger.warning("Rejecting E1AP IAB-UPTNLAddressUpdate: invalid or unspecified IPv4/IPv6 TNL address");
      early_resp.success = false;
      early_resp.cause   = cause_protocol_t::semantic_error;
      return launch_no_op_task(early_resp);
    }
    if (item.old_ip_address != item.new_ip_address) {
      has_ip_change = true;
    }
  }

  if (!has_ip_change) {
    early_resp.success = true;
    logger.info("Handled E1AP IAB-UPTNLAddressUpdate ({} DL items, has_change=false, 0 UL items)",
                msg.dl_up_tnl_address_to_update_list.size());
    return launch_no_op_task(early_resp);
  }

  return launch_async([this,
                       nof_dl_items   = msg.dl_up_tnl_address_to_update_list.size(),
                       updates        = msg.dl_up_tnl_address_to_update_list,
                       raw_ul_updates = std::vector<e1ap_up_tnl_address_update_item>{},
                       resp           = e1ap_iab_up_tnl_address_update_response{}](
                          coro_context<async_task<e1ap_iab_up_tnl_address_update_response>>& ctx) mutable {
    CORO_BEGIN(ctx);

    CORO_AWAIT_VALUE(raw_ul_updates, ue_mng->update_dl_up_tnl_addresses(std::move(updates)));

    for (const auto& upd : raw_ul_updates) {
      const bool seen =
          std::any_of(resp.ul_up_tnl_address_to_update_list.begin(),
                      resp.ul_up_tnl_address_to_update_list.end(),
                      [&upd](const e1ap_up_tnl_address_update_item& existing) {
                        return existing.old_ip_address == upd.old_ip_address &&
                               existing.new_ip_address == upd.new_ip_address;
                      });
      if (!seen) {
        resp.ul_up_tnl_address_to_update_list.push_back(upd);
      }
    }

    resp.success = true;
    logger.info("Handled E1AP IAB-UPTNLAddressUpdate ({} DL items, has_change=true, {} UL items)",
                nof_dl_items,
                resp.ul_up_tnl_address_to_update_list.size());
    CORO_RETURN(std::move(resp));
  });
}

void cu_up_manager_impl::handle_iab_psk_notification(const e1ap_iab_psk_notification& msg)
{
  if (!ipsec_enabled) {
    return;
  }

  for (const auto& item : msg.psk_info_list) {
    if (item.iab_donor_cu_up_psk.length() != 32) {
      logger.warning("Rejecting E1AP IABPSKNotification entry: PSK length {} != 32 bytes",
                     item.iab_donor_cu_up_psk.length());
      ++ipsec_rejected_count;
      continue;
    }

    static constexpr char hex_chars[] = "0123456789abcdef";
    std::string           psk_hex;
    psk_hex.reserve(64);
    for (uint8_t b : item.iab_donor_cu_up_psk) {
      psk_hex.push_back(hex_chars[(b >> 4) & 0x0Fu]);
      psk_hex.push_back(hex_chars[b & 0x0Fu]);
    }

    const std::string local_ip =
        !ipsec_f1u_bind_addr.empty() ? ipsec_f1u_bind_addr : item.iab_donor_cu_up_ip_address.to_string();
    if (!security::is_valid_iab_ipsec_ipv4(local_ip)) {
      logger.warning("Rejecting E1AP IABPSKNotification entry: invalid or loopback local F1-U IP '{}'", local_ip);
      ++ipsec_rejected_count;
      continue;
    }

    const std::string du_ip = item.iab_du_ip_address.to_string();
    if (!security::is_valid_iab_ipsec_ipv4(du_ip)) {
      logger.warning("Rejecting E1AP IABPSKNotification entry: invalid or loopback IAB-DU IP '{}'", du_ip);
      ++ipsec_rejected_count;
      continue;
    }

    auto local_be = security::parse_ipv4_be(local_ip);
    auto du_be    = security::parse_ipv4_be(du_ip);
    if (!local_be.has_value() || !du_be.has_value()) {
      ++ipsec_rejected_count;
      continue;
    }

    security::iab_ipsec_xfrm_config xcfg{};
    xcfg.enabled  = true;
    xcfg.backend  = (ipsec_backend == "strongswan") ? security::iab_ipsec_backend::strongswan
                                                    : security::iab_ipsec_backend::xfrm;
    xcfg.psk_hex  = std::move(psk_hex);
    xcfg.spi_base = ipsec_spi_base;
    xcfg.dry_run  = ipsec_dry_run;

    security::iab_ipsec_xfrm_manager xfrm_mgr(xcfg);
    security::iab_ipsec_tunnel_spec  spec{};
    spec.local_ipv4_be  = *local_be;
    spec.remote_ipv4_be = *du_be;
    spec.iab_du_ipv4_be = *du_be;
    spec.is_f1u         = true;
    spec.local_is_donor = true;

    auto prov = xfrm_mgr.provision_tunnel_pair(spec);
    if (!prov.has_value()) {
      ++ipsec_rejected_count;
      logger.warning("IAB F1-U IPsec SA/SPD provisioning failed ({} <-> {}): {}", local_ip, du_ip, prov.error());
      continue;
    }

    ++ipsec_provisioned_count;
    last_ipsec_local_ip = local_ip;
    last_ipsec_out_spi  = prov->outbound_spi;
    last_ipsec_in_spi   = prov->inbound_spi;
    logger.info("Provisioned F1-U IPsec tunnel for IAB-DU {}: local={} out_spi=0x{:x} in_spi=0x{:x}",
                du_ip,
                local_ip,
                last_ipsec_out_spi,
                last_ipsec_in_spi);
  }
}

//
// PDCP control events handling.
//

void cu_up_manager_impl::handle_pdcp_protocol_failure(cu_up_ue_index_t ue_index)
{
  ue_context* ue_ctxt = ue_mng->find_ue(ue_index);
  if (!ue_ctxt) {
    logger.error("ue={}: Could not handle PDCP protocol failure. UE context not found", ue_index);
    return;
  }
  cu_up_e1_index_t e1_index = ue_ctxt->get_e1_index();
  if (to_underlying(e1_index) >= e1aps.size()) {
    logger.error(
        "e1={} ue={}: Could not handle PDCP protocol failure from unknown E1", fmt::underlying(e1_index), ue_index);
    return;
  }

  std::reference_wrapper<e1ap_interface> e1ap = e1aps[to_underlying(e1_index)];
  e1ap.get().handle_bearer_context_release_request_required(ue_index);
}

void cu_up_manager_impl::handle_pdcp_integrity_failure(cu_up_ue_index_t ue_index)
{
  ue_context* ue_ctxt = ue_mng->find_ue(ue_index);
  if (!ue_ctxt) {
    logger.error("ue={}: Could not handle PDCP integrity failure. UE context not found", ue_index);
    return;
  }
  cu_up_e1_index_t e1_index = ue_ctxt->get_e1_index();
  if (to_underlying(e1_index) >= e1aps.size()) {
    logger.error(
        "e1={} ue={}: Could not handle PDCP integrity failure from unknown E1", fmt::underlying(e1_index), ue_index);
    return;
  }

  std::reference_wrapper<e1ap_interface> e1ap = e1aps[to_underlying(e1_index)];
  e1ap.get().handle_bearer_context_release_request_required(ue_index);
}

void cu_up_manager_impl::handle_pdcp_max_count_reached(cu_up_ue_index_t ue_index)
{
  ue_context* ue_ctxt = ue_mng->find_ue(ue_index);
  if (!ue_ctxt) {
    logger.error("ue={}: Reached PDCP MAX count, but could not find UE context", ue_index);
    return;
  }

  cu_up_e1_index_t e1_index = ue_ctxt->get_e1_index();
  if (to_underlying(e1_index) >= e1aps.size()) {
    logger.error(
        "e1={} ue={}: Could not handle PDCP MAX count reached from unknown E1", fmt::underlying(e1_index), ue_index);
    return;
  }

  std::reference_wrapper<e1ap_interface> e1ap = e1aps[to_underlying(e1_index)];
  e1ap.get().handle_bearer_context_release_request_required(ue_index);
}

void cu_up_manager_impl::handle_pdcp_resume_required(cu_up_ue_index_t ue_index)
{
  ue_context* ue_ctxt = ue_mng->find_ue(ue_index);
  if (!ue_ctxt) {
    logger.error("ue={}: Resume was requested, but could not find UE context", ue_index);
    return;
  }

  cu_up_e1_index_t e1_index = ue_ctxt->get_e1_index();
  if (to_underlying(e1_index) >= e1aps.size()) {
    logger.error(
        "e1={} ue={}: Could not handle PDCP resume required from unknown E1", fmt::underlying(e1_index), ue_index);
    return;
  }
  std::reference_wrapper<e1ap_interface> e1ap = e1aps[to_underlying(e1_index)];

  if (!ue_ctxt->is_suspended()) {
    logger.warning("ue={}: Resume requested, but bearer context is not suspended", ue_index);
  }

  if (ue_ctxt->resume_pending()) {
    logger.debug("ue={}: Resume already requested. Ignoring more requrests", ue_index);
  }

  e1ap.get().handle_dl_data_notification_required(ue_index);
}

///
/// Test mode helpers.
///
async_task<void> cu_up_manager_impl::enable_test_mode()
{
  return launch_async<cu_up_enable_test_mode_routine>(
      cu_up_enable_test_mode_routine_configuration{.test_mode_cfg = test_mode_cfg},
      cu_up_enable_test_mode_routine_dependencies{.cu_up_mngr = *this, .ue_mngr = *ue_mng, .ngu_demux = ngu_demux});
}

async_task<void> cu_up_manager_impl::disable_test_mode()
{
  return launch_async<cu_up_disable_test_mode_routine>(
      cu_up_disable_test_mode_routine_dependencies{.cu_up_mngr = *this, .ue_mngr = *ue_mng});
}

async_task<void> cu_up_manager_impl::reestablish_test_mode()
{
  return launch_async<cu_up_reestablish_test_mode_routine>(
      cu_up_reestablish_test_mode_routine_configuration{.test_mode_cfg = test_mode_cfg},
      cu_up_reestablish_test_mode_routine_dependencies{.cu_up_mngr = *this, .ue_mngr = *ue_mng});
}

void cu_up_manager_impl::trigger_enable_test_mode()
{
  if (test_mode_cfg.attach_detach_period.count() == 0) {
    return;
  }

  test_mode_ue_timer = timers.create_unique_timer(exec_mapper.ctrl_executor());
  test_mode_ue_timer.set(test_mode_cfg.attach_detach_period, [this]() {
    if (not schedule_cu_up_async_task(enable_test_mode())) {
      logger.error("Could not start test mode enable routine");
    }
  });
  test_mode_ue_timer.run();
}

void cu_up_manager_impl::trigger_disable_test_mode()
{
  if (test_mode_cfg.attach_detach_period.count() == 0) {
    return;
  }

  test_mode_ue_timer = timers.create_unique_timer(exec_mapper.ctrl_executor());
  test_mode_ue_timer.set(test_mode_cfg.attach_detach_period, [this]() {
    if (not schedule_cu_up_async_task(disable_test_mode())) {
      logger.error("Could not start test mode disable routine");
    }
  });
  test_mode_ue_timer.run();
}

void cu_up_manager_impl::trigger_reestablish_test_mode()
{
  if (test_mode_cfg.reestablish_period.count() == 0) {
    return;
  }

  test_mode_ue_timer = timers.create_unique_timer(exec_mapper.ctrl_executor());
  test_mode_ue_timer.set(test_mode_cfg.reestablish_period, [this]() {
    if (not schedule_cu_up_async_task(reestablish_test_mode())) {
      logger.error("Could not start test mode re-establishment routine");
    }
  });
  test_mode_ue_timer.run();
}
