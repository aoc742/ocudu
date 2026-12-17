// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "du_processor_impl.h"
#include "../iab/iab_topology_manager.h"
#include "../routines/iab/iab_integration_routine.h"
#include "../routines/iab/iab_stage1_config_routine.h"
#include "ocudu/f1ap/cu_cp/f1ap_cu_factory.h"
#include "ocudu/ran/cause/f1ap_cause_converters.h"
#include "ocudu/rrc/rrc_du_factory.h"
#include "ocudu/support/async/async_no_op_task.h"
#include "ocudu/support/cpu_architecture_info.h"
#include <arpa/inet.h>

using namespace ocudu;
using namespace ocucp;

class du_processor_impl::f1ap_du_processor_adapter : public f1ap_du_processor_notifier
{
public:
  f1ap_du_processor_adapter(du_processor_impl& parent_, async_task_scheduler& common_task_sched_) :
    parent(parent_), common_task_sched(common_task_sched_)
  {
  }

  // See interface for documentation.
  du_setup_result on_new_du_setup_request(const du_setup_request& msg) override
  {
    return parent.handle_du_setup_request(msg);
  }

  // See interface for documentation.
  du_config_update_result on_new_du_config_update(const du_config_update_request& msg) override
  {
    return parent.handle_du_config_update(msg);
  }

  // See interface for documentation.
  cu_cp_ue_index_t request_new_ue_creation() override { return parent.ue_mng.add_ue(parent.cfg.du_index); }

  // See interface for documentation.
  ue_rrc_context_creation_outcome
  on_ue_rrc_context_creation_request(const ue_rrc_context_creation_request& req) override
  {
    return parent.handle_ue_rrc_context_creation_request(req);
  }

  // See interface for documentation.
  void on_du_initiated_ue_context_release_request(const f1ap_ue_context_release_request& req) override
  {
    parent.handle_du_initiated_ue_context_release_request(req);
  }

  // See interface for documentation.
  void on_access_success(const f1ap_access_success& msg) override { parent.handle_access_success(msg); }

  // See interface for documentation.
  bool schedule_async_task(async_task<void> task) override { return common_task_sched.schedule(std::move(task)); }

  // See interface for documentation.
  async_task<void> on_transaction_info_loss(const ue_transaction_info_loss_event& ev) override
  {
    return parent.cu_cp_notifier.on_transaction_info_loss(ev);
  }

  // See interface for documentation.
  void on_e_cid_measurement_report(const e_cid_measurement_report_t& report) override
  {
    parent.cu_cp_notifier.on_e_cid_measurement_report(report);
  }

  // See interface for documentation.
  void on_e_cid_measurement_failure_indication(const e_cid_measurement_failure_indication_t& ind) override
  {
    parent.cu_cp_notifier.on_e_cid_measurement_failure_indication(ind);
  }

  // See interface for documentation.
  void on_ref_time_info_report(const f1ap_time_ref_info& info) override
  {
    std::optional<std::chrono::system_clock::time_point> time_point =
        parent.rrc->get_ref_time_r16(info.ref_time_r16, info.is_local_clock);
    if (!time_point) {
      parent.logger.warning("du={}: Failed to unpack Reference Time Information Report", parent.cfg.du_index);
      return;
    }

    parent.logger.debug("du={}: Received Reference Time Information Report: sfn={} time={:%T} is_local_clock={}",
                        parent.cfg.du_index,
                        info.ref_slot.sfn(),
                        *time_point,
                        info.is_local_clock);

    cu_cp_ref_time_report_notifier& notifier = parent.ref_time_report_notifier;
    const du_configuration_context* du_ctx   = parent.get_context();
    if (!du_ctx) {
      return;
    }
    std::vector<nr_cell_global_id_t> served_cells;
    served_cells.reserve(du_ctx->served_cells.size());
    for (const du_cell_configuration& cell : du_ctx->served_cells) {
      served_cells.push_back(cell.cgi);
    }
    notifier.on_ref_time_info_report(
        served_cells, cu_cp_ref_time_report{info.ref_slot, *time_point, info.uncertainty, info.is_local_clock});
  }

  f1ap_iab_tnl_address_response on_iab_tnl_address_request(const f1ap_iab_tnl_address_request& req) override
  {
    return parent.handle_iab_tnl_address_request(req);
  }

  f1ap_iab_up_configuration_update_response
  on_iab_up_configuration_update(const f1ap_iab_up_configuration_update_request& req) override
  {
    return parent.handle_iab_up_configuration_update(req);
  }

  void on_miab_f1_setup_outcome_notification(const f1ap_miab_f1_setup_outcome_notification& notif) override
  {
    parent.handle_miab_f1_setup_outcome_notification(notif);
  }

private:
  du_processor_impl&    parent;
  async_task_scheduler& common_task_sched;
};

// du_processor_impl

du_processor_impl::du_processor_impl(const du_processor_config& cfg_, du_processor_dependencies dependencies) :
  cfg(cfg_),
  du_setup_notif(dependencies.du_setup_notif),
  du_cfg_hdlr(std::move(dependencies.du_cfg_hdlr)),
  logger(dependencies.logger),
  cu_cp_notifier(dependencies.cu_cp_notifier),
  f1ap_pdu_notifier(dependencies.f1ap_pdu_notifier),
  ue_mng(dependencies.ue_mng),
  ref_time_report_notifier(dependencies.ref_time_report_notifier),
  f1ap_ev_notifier(std::make_unique<f1ap_du_processor_adapter>(*this, dependencies.common_task_sched)),
  f1ap(create_f1ap(cfg.f1ap,
                   f1ap_pdu_notifier,
                   *f1ap_ev_notifier,
                   dependencies.cu_ue_f1ap_id_alloc,
                   dependencies.timers,
                   dependencies.cu_cp_executor)),
  rrc(create_rrc_du(rrc_cfg_t{.gnb_id                         = cfg.gnb_id,
                              .srb2_cfg                       = cfg.srb2_cfg,
                              .drb_config                     = cfg.drb_config,
                              .int_algo_pref_list             = cfg.int_algo_pref_list,
                              .enc_algo_pref_list             = cfg.enc_algo_pref_list,
                              .force_reestablishment_fallback = cfg.force_reestablishment_fallback,
                              .force_resume_fallback          = cfg.force_resume_fallback,
                              .rrc_procedure_guard_time_ms    = cfg.rrc_procedure_guard_time_ms,
                              .rrc_reject_wait_time           = cfg.rrc_reject_wait_time}))
{
  cu_cp_notifier.register_iab_stage1_handler(cfg.du_index, this);
}

du_processor_impl::~du_processor_impl()
{
  cu_cp_notifier.register_iab_stage1_handler(cfg.du_index, nullptr);
}

du_setup_result du_processor_impl::handle_du_setup_request(const du_setup_request& request)
{
  du_setup_result res;

  if (not du_cfg_hdlr->has_context() and tnl_migration_handler) {
    if (auto rebound = tnl_migration_handler(request); rebound.has_value()) {
      res.result = std::move(*rebound);
      return res;
    }
  }

  // Extract cell info from served cell list. A cell whose RRC containers cannot be read is left out, so that
  // the remaining cells of the DU still come up.
  // TODO: How to handle missing optional freq and timing in meas timing config?
  std::map<nr_cell_global_id_t, rrc_cell_info> cell_info_db = rrc->get_cell_info(request.gnb_du_served_cells_list);
  std::vector<nr_cell_global_id_t>             readable_cells;
  readable_cells.reserve(cell_info_db.size());
  for (const auto& [cgi, cell_info] : cell_info_db) {
    readable_cells.push_back(cgi);
  }

  // Validate and update DU configuration. A cell the CU-CP cannot serve is left out of the DU configuration:
  // the DU keeps it configured, and the CU-CP never activates it. The DU is rejected only if no cell is left.
  auto cfg_res = du_cfg_hdlr->handle_new_du_config(request, readable_cells);
  if (!cfg_res.has_value()) {
    res.result = cfg_res.error();
    return res;
  }
  const du_configuration_context& du_ctxt = du_cfg_hdlr->get_context();

  // Drop the cell info of the cells that the CU-CP does not serve, so that only the served ones reach the RRC
  // DU and the cell measurement manager.
  for (auto it = cell_info_db.begin(); it != cell_info_db.end();) {
    it = du_ctxt.find_cell(it->first) == nullptr ? cell_info_db.erase(it) : std::next(it);
  }

  // Collect the PLMNs served by the DU cells. These are the PLMNs the CU-CP records per cell, and the ones it
  // matches when it activates a deactivated cell later on.
  std::set<plmn_identity> plmn_ids;
  for (const du_cell_configuration& cell : du_ctxt.served_cells) {
    plmn_ids.insert(cell.served_plmns.begin(), cell.served_plmns.end());
  }

  // Ask the CU-CP which of the PLMNs of the DU have a connected AMF. A DU whose PLMNs have none is still
  // accepted: its cells stay deactivated until an AMF that serves one of their PLMNs connects.
  const std::set<plmn_identity> connected_plmns = du_setup_notif.on_connected_plmns_required(plmn_ids);
  if (connected_plmns.empty()) {
    logger.info("du={}: No AMF is connected for the PLMNs served by this DU. Its cells stay deactivated until an AMF "
                "for one of them connects",
                cfg.du_index);
  }

  // Update cell config in cell measurement manager.
  for (const auto& [cgi, cell_info] : cell_info_db) {
    // Fill cell meas config.
    serving_cell_meas_config meas_cfg{.nci               = cgi.nci,
                                      .gnb_id_bit_length = cfg.gnb_id.bit_length,
                                      .plmn              = cgi.plmn_id,
                                      .tac               = std::nullopt,
                                      .pci               = cell_info.nr_pci,
                                      .band              = cell_info.band,
                                      .ssb_mtc           = std::nullopt,
                                      .ssb_arfcn         = std::nullopt,
                                      .ssb_scs           = std::nullopt};
    if (!cell_info.meas_timings.empty() && cell_info.meas_timings.begin()->freq_and_timing.has_value()) {
      // TODO: which meas timing to use when multiple are present?
      const auto& freq_timing = cell_info.meas_timings.begin()->freq_and_timing.value();
      meas_cfg.ssb_mtc        = freq_timing.ssb_meas_timing_cfg;
      meas_cfg.ssb_arfcn      = freq_timing.carrier_freq;
      meas_cfg.ssb_scs        = freq_timing.ssb_subcarrier_spacing;
    }

    if (!cu_cp_notifier.on_cell_config_update_request(cgi.nci, meas_cfg)) {
      res.result =
          du_setup_result::rejected{f1ap_cause_transport_t::unspecified, "Could not update cell measurement config"};
      return res;
    }
  }

  // Store cell info in RRC DU.
  rrc->store_cell_info_db(cell_info_db);

  // Realize the served cells as CU-CP logical cells and let the CU-CP decide, per cell, whether it may be
  // activated (admin-locked cells and cells without a connected AMF stay dormant).
  std::vector<du_reported_cell> reported_cells;
  reported_cells.reserve(du_ctxt.served_cells.size());
  for (const du_cell_configuration& cell : du_ctxt.served_cells) {
    reported_cells.push_back(
        {cell.cgi,
         cell.pci,
         std::any_of(cell.served_plmns.begin(), cell.served_plmns.end(), [&connected_plmns](const plmn_identity& plmn) {
           return connected_plmns.count(plmn) != 0;
         })});
  }
  std::vector<nr_cell_identity> cells_to_activate = cu_cp_notifier.on_du_cells_reported(cfg.du_index, reported_cells);

  // Record the dormant cells as deactivated in the DU configuration records, reusing the same bookkeeping as a
  // command deactivation, so lifecycle lookups treat them exactly like command-deactivated cells (e.g. the
  // unlock command finds them via the any-state lookup, and the AMF connection activates them through the
  // deactivated PLMNs it records). No F1AP message is sent here: the update struct is only the vehicle for the
  // configuration handler's records.
  {
    f1ap_gnb_cu_configuration_update dormant_cells_update;
    for (const du_reported_cell& reported : reported_cells) {
      if (std::find(cells_to_activate.begin(), cells_to_activate.end(), reported.cgi.nci) == cells_to_activate.end()) {
        dormant_cells_update.cells_to_be_deactivated_list.push_back({reported.cgi});
      }
    }
    if (!dormant_cells_update.cells_to_be_deactivated_list.empty()) {
      du_cfg_hdlr->handle_gnb_cu_configuration_update(dormant_cells_update);
    }
  }

  // Notify the CU-CP that the cells served by this DU changed, only now that the DU configuration records
  // reflect the dormant cells: the Xn served-cells snapshot may be taken inline within this notification,
  // and must not include cells the CU-CP keeps deactivated.
  cu_cp_notifier.on_served_cells_updated();

  // Prepare DU response with accepted setup.
  auto& accepted              = res.result.emplace<du_setup_result::accepted>();
  accepted.gnb_cu_name        = cfg.ran_node_name;
  accepted.gnb_cu_rrc_version = cfg.rrc_version;

  // Activate the cells the CU-CP selected. A cell omitted from the Cells to be Activated List stays inactive at
  // the DU (TS 38.401 section 8.5), and is activated later via the gNB-CU Configuration Update procedure
  // (unlock command, or the connection of an AMF that serves one of its PLMNs). A cell the CU-CP does not serve
  // at all is never activated.
  accepted.cells_to_be_activ_list.reserve(reported_cells.size());
  for (const du_reported_cell& reported : reported_cells) {
    if (std::find(cells_to_activate.begin(), cells_to_activate.end(), reported.cgi.nci) == cells_to_activate.end()) {
      continue;
    }
    auto& activ_item  = accepted.cells_to_be_activ_list.emplace_back();
    activ_item.nr_cgi = reported.cgi;
    activ_item.nr_pci = reported.pci;
  }

  // Register Donor-DU or bind child IAB-DU in CU-CP dynamic topology (child-before-Donor disambiguation).
  if (iab_topo_mng != nullptr) {
    std::vector<uint32_t> req_tnl_ips;
    for (const auto& info : request.tnl_addr_info_to_add) {
      if (auto ip = iab_topology_manager::tla_to_u32(info.ipsec_tnl_address); ip.has_value()) {
        req_tnl_ips.push_back(*ip);
      }
      for (const auto& gtp : info.gtp_tnl_addresses) {
        if (auto ip = iab_topology_manager::tla_to_u32(gtp); ip.has_value()) {
          req_tnl_ips.push_back(*ip);
        }
      }
    }

    iab_child_du_binding_result child_bind =
        iab_topo_mng->bind_child_iab_du(cfg.du_index, request.gnb_du_id, request.bap_address, req_tnl_ips);
    if (child_bind.matched) {
      accepted.bap_address              = child_bind.bap_address;
      accepted.tnl_addr_info_to_add     = std::move(child_bind.donor_tnl_addr_info);
      accepted.ul_bh_non_up_traffic_map = std::move(child_bind.ul_bh_non_up_traffic_map);
      if (on_iab_routes_dirty) {
        on_iab_routes_dirty();
      }
      if (cfg.iab.tdd_hsna_enabled) {
        f1ap_gnb_du_resource_config_request hsna_req;
        f1ap_gnb_cu_configuration_update    stc_upd;
        const uint32_t period_slots = std::max<uint32_t>(1U, cfg.iab.hsna_period_slots);
        auto           to_period    = [](uint32_t p) -> f1ap_hsna_tx_periodicity {
          if (p <= 2U) {
            return f1ap_hsna_tx_periodicity::ms1;
          }
          if (p <= 4U) {
            return f1ap_hsna_tx_periodicity::ms2;
          }
          if (p <= 10U) {
            return f1ap_hsna_tx_periodicity::ms5;
          }
          if (p <= 20U) {
            return f1ap_hsna_tx_periodicity::ms10;
          }
          return f1ap_hsna_tx_periodicity::ms20;
        };
        std::vector<f1ap_hsna_slot_cfg> slot_cfgs(period_slots,
                                                  f1ap_hsna_slot_cfg{f1ap_hsna_resource_type::hard,
                                                                     f1ap_hsna_resource_type::hard,
                                                                     f1ap_hsna_resource_type::hard});
        for (uint32_t s : cfg.iab.hsna_soft_slots) {
          if (s < period_slots) {
            slot_cfgs[s] = {f1ap_hsna_resource_type::soft,
                            f1ap_hsna_resource_type::soft,
                            f1ap_hsna_resource_type::soft};
          }
        }
        for (uint32_t s : cfg.iab.hsna_na_slots) {
          if (s < period_slots) {
            slot_cfgs[s] = {f1ap_hsna_resource_type::not_available,
                            f1ap_hsna_resource_type::not_available,
                            f1ap_hsna_resource_type::not_available};
          }
        }
        for (const auto& [cgi, cell_info] : cell_info_db) {
          f1ap_iab_du_cell_resource_cfg c_res;
          c_res.nr_cgi                 = cgi;
          c_res.subcarrier_spacing_khz = 30;
          c_res.hsna_tx_periodicity    = to_period(period_slots);
          c_res.hsna_slot_cfg_list     = slot_cfgs;
          hsna_req.cells_to_be_updated_list.push_back(std::move(c_res));

          f1ap_cell_to_activate act_cell;
          act_cell.cgi = cgi;
          act_cell.pci = cell_info.nr_pci;
          f1ap_iab_stc_info      stc;
          f1ap_iab_stc_info_item stc_item{};
          if (not cell_info.meas_timings.empty() and cell_info.meas_timings.begin()->freq_and_timing.has_value()) {
            const auto& ft                  = cell_info.meas_timings.begin()->freq_and_timing.value();
            stc_item.ssb_freq_info          = ft.carrier_freq;
            stc_item.ssb_subcarrier_spacing_khz = scs_to_khz(ft.ssb_subcarrier_spacing);
          }
          stc_item.ssb_tx_periodicity_sf = 20;
          stc_item.ssb_tx_timing_offset  = 0;
          stc_item.ssb_tx_bitmap         = 1;
          stc_item.ssb_tx_bitmap_len     = 8;
          stc.items.push_back(stc_item);
          act_cell.iab_stc_info = std::move(stc);
          stc_upd.cells_to_be_activated_list.push_back(std::move(act_cell));
        }
        if (not hsna_req.cells_to_be_updated_list.empty()) {
          f1ap_ev_notifier->schedule_async_task(launch_async(
              [this, hsna_req = std::move(hsna_req), stc_upd = std::move(stc_upd)](
                  coro_context<async_task<void>>& ctx) mutable {
                CORO_BEGIN(ctx);
                CORO_AWAIT(f1ap->handle_gnb_du_resource_configuration(hsna_req));
                CORO_AWAIT(f1ap->handle_gnb_cu_configuration_update(stc_upd));
                CORO_RETURN();
              }));
        }
      }
    } else {
      const uint16_t default_donor_bap = iab_topo_mng->donor_bap_address();
      const uint16_t scg_donor_bap     = static_cast<uint16_t>(cfg.iab.scg_default_bap_address & 0x3ffU);
      const bool     is_explicit_donor =
          request.bap_address.has_value() and
          (((*request.bap_address & 0x3ffU) == default_donor_bap) or
           (cfg.iab.nrdc_enabled and scg_donor_bap != 0U and (*request.bap_address & 0x3ffU) == scg_donor_bap));
      const bool is_first_untagged_donor =
          not request.bap_address.has_value() and not iab_topo_mng->has_donor_du();
      if (is_explicit_donor or is_first_untagged_donor) {
        const uint16_t donor_bap   = request.bap_address.value_or(default_donor_bap);
        const bool     bap_capable = request.bap_address.has_value();
        const bool     dirty =
            iab_topo_mng->register_donor_du(cfg.du_index, request.gnb_du_id, donor_bap, req_tnl_ips, bap_capable);
        if (bap_capable) {
          accepted.bap_address = donor_bap;
        }
        if (dirty and on_iab_routes_dirty) {
          on_iab_routes_dirty();
        }
      } else if (request.bap_address.has_value()) {
        logger.warning("du={}: Unmatched IAB F1SetupRequest with bap_address=0x{:03x} (donor=0x{:03x})",
                       cfg.du_index,
                       *request.bap_address,
                       default_donor_bap);
      }
    }
  }

  return res;
}

/// Identities of every cell the DU serves, activated or not.
static std::vector<du_reported_cell> all_cells_of(const du_configuration_context& du_ctxt)
{
  std::vector<du_reported_cell> cells;
  cells.reserve(du_ctxt.served_cells.size() + du_ctxt.deactivated_cells.size());
  for (const du_cell_configuration& cell : du_ctxt.served_cells) {
    cells.push_back({cell.cgi, cell.pci});
  }
  for (const du_cell_configuration& cell : du_ctxt.deactivated_cells) {
    cells.push_back({cell.cgi, cell.pci});
  }
  return cells;
}

void du_processor_impl::release_ue_of_removed_cell(cu_cp_ue& ue)
{
  cu_cp_ue_context_release_request release_request;
  release_request.ue_index = ue.get_ue_index();
  release_request.cause    = ngap_cause_radio_network_t::cell_not_available;

  ue.get_task_sched().schedule_async_task(
      launch_async([this, release_request](coro_context<async_task<void>>& ctx) mutable {
        CORO_BEGIN(ctx);
        CORO_AWAIT(cu_cp_notifier.on_ue_release_required(release_request));
        CORO_RETURN();
      }));
}

du_config_update_result du_processor_impl::handle_du_config_update(const du_config_update_request& request)
{
  du_config_update_result res;

  if (!du_cfg_hdlr->has_context()) {
    res.result = du_config_update_result::rejected{cause_protocol_t::msg_not_compatible_with_receiver_state,
                                                   "The DU is not set up"};
    return res;
  }

  // Extract cell info from the cells the DU adds or changes. A cell whose RRC containers cannot be read is
  // left out, so that the rest of the update still takes effect.
  std::vector<cu_cp_du_served_cells_item> new_cells = request.served_cells_to_add;
  for (const du_cell_to_modify& cell_to_mod : request.served_cells_to_mod) {
    new_cells.push_back(cell_to_mod.cell);
  }
  std::map<nr_cell_global_id_t, rrc_cell_info> cell_info_db = rrc->get_cell_info(new_cells);
  std::vector<nr_cell_global_id_t>             readable_cells;
  readable_cells.reserve(cell_info_db.size());
  for (const auto& [cgi, cell_info] : cell_info_db) {
    readable_cells.push_back(cgi);
  }

  const std::vector<du_reported_cell> cells_before = all_cells_of(du_cfg_hdlr->get_context());

  // Cells the DU has on air before the update. The CU-CP asks the DU to deactivate the ones it stops serving.
  std::vector<nr_cell_global_id_t> active_cells_before;
  for (const du_cell_configuration& cell : du_cfg_hdlr->get_context().served_cells) {
    active_cells_before.push_back(cell.cgi);
  }

  // Apply the update to the DU configuration records.
  auto cfg_res = du_cfg_hdlr->handle_du_config_update(request, readable_cells);
  if (!cfg_res.has_value()) {
    res.result = cfg_res.error();
    return res;
  }
  const du_configuration_context& du_ctxt = du_cfg_hdlr->get_context();

  // Drop the cell info of the cells that the CU-CP does not serve.
  for (auto it = cell_info_db.begin(); it != cell_info_db.end();) {
    it = du_ctxt.find_cell_any_state(it->first) == nullptr ? cell_info_db.erase(it) : std::next(it);
  }

  // Forget the cells the DU stopped serving, and release the UEs they held. The cells are already off the air
  // at the DU, so the UEs are released rather than drained.
  std::vector<nr_cell_identity> removed_cells;
  for (const du_reported_cell& cell : cells_before) {
    if (du_ctxt.find_cell_any_state(cell.cgi) != nullptr) {
      continue;
    }
    removed_cells.push_back(cell.cgi.nci);
    rrc->remove_cell_info(cell.cgi);
    for (cu_cp_ue* ue : ue_mng.find_ues(cfg.du_index, cell.pci.value())) {
      release_ue_of_removed_cell(*ue);
    }
  }
  if (!removed_cells.empty()) {
    cu_cp_notifier.on_du_cells_removed(removed_cells);
  }

  // Ask the CU-CP which of the PLMNs of the DU have a connected AMF.
  std::set<plmn_identity> plmn_ids;
  for (const du_cell_configuration& cell : du_ctxt.served_cells) {
    plmn_ids.insert(cell.served_plmns.begin(), cell.served_plmns.end());
  }
  const std::set<plmn_identity> connected_plmns = du_setup_notif.on_connected_plmns_required(plmn_ids);

  // Update cell config in cell measurement manager.
  for (const auto& [cgi, cell_info] : cell_info_db) {
    serving_cell_meas_config meas_cfg;
    meas_cfg.nci               = cgi.nci;
    meas_cfg.gnb_id_bit_length = cfg.gnb_id.bit_length;
    meas_cfg.plmn              = cgi.plmn_id;
    meas_cfg.pci               = cell_info.nr_pci;
    meas_cfg.band              = cell_info.band;
    if (!cell_info.meas_timings.empty() && cell_info.meas_timings.begin()->freq_and_timing.has_value()) {
      const auto& freq_timing = cell_info.meas_timings.begin()->freq_and_timing.value();
      meas_cfg.ssb_mtc        = freq_timing.ssb_meas_timing_cfg;
      meas_cfg.ssb_arfcn      = freq_timing.carrier_freq;
      meas_cfg.ssb_scs        = freq_timing.ssb_subcarrier_spacing;
    }

    if (!cu_cp_notifier.on_cell_config_update_request(cgi.nci, meas_cfg)) {
      // The update is applied to the DU configuration records at this point, so rejecting it would leave the
      // CU-CP and the DU with different views of the cells. The cell stays without a measurement config.
      logger.warning("du={}: Could not update the measurement config of cell nci={}", cfg.du_index, cgi.nci);
    }
  }

  // Store the cell info of the added and changed cells in the RRC DU.
  rrc->store_cell_info_db(cell_info_db);

  // Realize the cells the DU started serving. A cell the DU keeps holds on to its logical cell.
  std::vector<du_reported_cell> reported_cells;
  for (const du_cell_configuration& cell : du_ctxt.served_cells) {
    if (std::any_of(cells_before.begin(), cells_before.end(), [&cell](const du_reported_cell& before) {
          return before.cgi == cell.cgi;
        })) {
      continue;
    }
    reported_cells.push_back(
        {cell.cgi,
         cell.pci,
         std::any_of(cell.served_plmns.begin(), cell.served_plmns.end(), [&connected_plmns](const plmn_identity& plmn) {
           return connected_plmns.count(plmn) != 0;
         })});
  }
  std::vector<nr_cell_identity> cells_to_activate = cu_cp_notifier.on_du_cells_reported(cfg.du_index, reported_cells);

  // Record the dormant cells as deactivated in the DU configuration records, as the F1 Setup does.
  {
    f1ap_gnb_cu_configuration_update dormant_cells_update;
    for (const du_reported_cell& reported : reported_cells) {
      if (std::find(cells_to_activate.begin(), cells_to_activate.end(), reported.cgi.nci) == cells_to_activate.end()) {
        dormant_cells_update.cells_to_be_deactivated_list.push_back({reported.cgi});
      }
    }
    if (!dormant_cells_update.cells_to_be_deactivated_list.empty()) {
      du_cfg_hdlr->handle_gnb_cu_configuration_update(dormant_cells_update);
    }
  }

  // Notify the CU-CP that the cells served by this DU changed.
  cu_cp_notifier.on_served_cells_updated();

  // Activate the cells the CU-CP selected, as per TS 38.473, Section 8.2.4.2.
  auto& accepted = res.result.emplace<du_config_update_result::accepted>();
  accepted.cells_to_be_activ_list.reserve(reported_cells.size());
  for (const du_reported_cell& reported : reported_cells) {
    if (std::find(cells_to_activate.begin(), cells_to_activate.end(), reported.cgi.nci) == cells_to_activate.end()) {
      continue;
    }
    auto& activ_item  = accepted.cells_to_be_activ_list.emplace_back();
    activ_item.nr_cgi = reported.cgi;
    activ_item.nr_pci = reported.pci;
  }

  // Ask the DU to deactivate the cells it still has on air but the CU-CP stopped serving, as per TS 38.473,
  // Section 8.2.4.2. A cell the DU deleted itself is already gone at the DU, so it needs no deactivation.
  for (const nr_cell_global_id_t& cgi : active_cells_before) {
    if (du_ctxt.find_cell_any_state(cgi) != nullptr) {
      continue;
    }
    if (std::find(request.served_cells_to_rem.begin(), request.served_cells_to_rem.end(), cgi) !=
        request.served_cells_to_rem.end()) {
      continue;
    }
    accepted.cells_to_be_deactiv_list.push_back(cgi);
  }

  return res;
}

bool du_processor_impl::create_rrc_ue(cu_cp_ue&                              ue,
                                      rnti_t                                 c_rnti,
                                      const nr_cell_global_id_t&             cgi,
                                      byte_buffer                            du_to_cu_rrc_container,
                                      std::optional<rrc_ue_transfer_context> rrc_context,
                                      std::optional<rrc_resume_context_t>    remote_resume_context)
{
  const cu_cp_ue_index_t ue_index = ue.get_ue_index();

  // Create RRC UE to F1AP adapter (DL path).
  rrc_ue_f1ap_adapters.emplace(std::piecewise_construct,
                               std::forward_as_tuple(ue_index),
                               std::forward_as_tuple(f1ap->get_f1ap_rrc_message_handler(), ue_index));

  // Create per-UE SRB PDCP context.
  uint32_t nof_cores = cpu_architecture_info::get().get_host_nof_available_cpus();
  srb_pdcp_contexts.emplace(std::piecewise_construct,
                            std::forward_as_tuple(ue_index),
                            std::forward_as_tuple(ue_index,
                                                  ue.get_rrc_ue_cu_cp_ue_notifier().get_timer_factory(),
                                                  ue.get_rrc_ue_cu_cp_ue_notifier().get_executor(),
                                                  nof_cores));

  const du_cell_configuration& cell = *du_cfg_hdlr->get_context().find_cell(cgi);

  // Create new RRC UE entity.
  rrc_ue_creation_message rrc_ue_create_msg{.ue_index              = ue_index,
                                            .c_rnti                = c_rnti,
                                            .cell                  = rrc_cell_context{.cgi                = cgi,
                                                                                      .tac                = cell.tac,
                                                                                      .tac_list           = cell.tac_list,
                                                                                      .pci                = cell.pci,
                                                                                      .ssb_arfcn          = {},
                                                                                      .bands              = cell.bands,
                                                                                      .timers             = {},
                                                                                      .plmn_identity_list = {},
                                                                                      .location_mapping   = cell.location_mapping},
                                            .f1ap_pdu_notifier     = &rrc_ue_f1ap_adapters.at(ue_index),
                                            .ngap_notifier         = &ue.get_rrc_ue_ngap_adapter(),
                                            .rrc_ue_cu_cp_notifier = &ue.get_rrc_ue_context_update_notifier(),
                                            .measurement_notifier  = &ue.get_rrc_ue_measurement_notifier(),
                                            .cu_cp_ue_notifier     = &ue.get_rrc_ue_cu_cp_ue_notifier(),
                                            .pdcp_manager          = &srb_pdcp_contexts.at(ue_index),
                                            .du_to_cu_container    = std::move(du_to_cu_rrc_container),
                                            .rrc_context           = std::move(rrc_context),
                                            .remote_resume_context = std::move(remote_resume_context)};

  auto* rrc_ue = rrc->add_ue(rrc_ue_create_msg);
  if (!rrc_ue) {
    logger.warning("Could not create RRC UE");
    pdcp_removal.remove_ue_context(ue_index);
    remove_ue_context(ue_index);
    return false;
  }

  // Connect PDCP to RRC for the UL SDU delivery path.
  srb_pdcp_contexts.at(ue_index).connect_rrc_ue(rrc_ue->get_ul_pdu_handler(), [rrc_ue](ngap_cause_t cause) {
    rrc_ue->get_controller().on_ue_release_required(cause);
  });

  // Connect F1AP to PDCP (SRB1/SRB2) and F1AP to RRC (SRB0) adapters.
  f1ap_pdcp_dcch_adapters[ue_index] = {};
  f1ap_rrc_ccch_adapters[ue_index]  = {};
  f1ap_rrc_ccch_adapters.at(ue_index).connect_rrc_ue(rrc_ue->get_ul_pdu_handler());
  f1ap_pdcp_dcch_adapters.at(ue_index).connect_pdcp(srb_pdcp_contexts.at(ue_index));

  // Notify CU-CP about the creation of the RRC UE.
  cu_cp_notifier.on_rrc_ue_created(ue_index, *rrc_ue);

  return true;
}

ue_rrc_context_creation_outcome
du_processor_impl::handle_ue_rrc_context_creation_request(const ue_rrc_context_creation_request& req)
{
  ocudu_assert(req.c_rnti != rnti_t::INVALID_RNTI, "ue={} c-rnti={}: Invalid C-RNTI", req.ue_index, req.c_rnti);

  std::optional<ul_ccch_msg_info_t> ccch_info;

  // Lambda to release the UE context in case of any failure during the creation procedure.
  auto release_ue = [this, &ccch_info](cu_cp_ue_index_t ue_index) {
    // Each RRCReject message transmitted from gNB to UE is added to the subcounter for the cause 'NetworkReject'.
    // TS 28.552 section 5.1.1.15.3.
    if (ccch_info.has_value() && std::holds_alternative<establishment_cause_t>(*ccch_info)) {
      rrc->handle_failed_rrc_connection_establishment(establishment_fail_cause_t::network_reject);
    }

    cu_cp_ue_context_release_request release_request;
    release_request.ue_index = ue_index;
    release_request.cause    = ngap_cause_radio_network_t::radio_res_not_available;

    cu_cp_ue* ue = ue_mng.find_ue(ue_index);
    if (!ue) {
      logger.warning("ue={}: UE to release not found", ue_index);
      return;
    }

    // Schedule on UE task scheduler.
    ue->get_task_sched().schedule_async_task(
        launch_async([this, release_request](coro_context<async_task<void>>& ctx) mutable {
          CORO_BEGIN(ctx);
          CORO_AWAIT(cu_cp_notifier.on_ue_release_required(release_request));
          CORO_RETURN();
        }));
  };

  bool is_resume_request = false;

  cu_cp_ue* ue = nullptr;

  // Resume identity whose I-RNTI matched no local UE. Handed to the RRC UE, which asks the peer that allocated it
  // for the context.
  std::optional<rrc_resume_context_t> remote_resume_context;

  // Check if this is a RRC Resume request for an existing UE.
  if (!req.rrc_container.empty()) {
    ccch_info = rrc->parse_ul_ccch_msg(req.rrc_container.copy());
    if (!ccch_info.has_value()) {
      logger.warning("ue={}: Could not parse UL CCCH Message", req.ue_index);
      // Schedule UE context release and return error response.
      release_ue(req.ue_index);
      return make_unexpected(default_error_t{});
    }

    auto*                               resume_context_ptr = std::get_if<rrc_resume_context_t>(&*ccch_info);
    std::optional<rrc_resume_context_t> resume_context =
        resume_context_ptr != nullptr ? std::optional<rrc_resume_context_t>(*resume_context_ptr) : std::nullopt;
    if (resume_context.has_value() && resume_context->rrc_resume_id.has_value()) {
      cu_cp_ue_index_t resume_ue_index;
      if (const auto* full_i_rnti = std::get_if<full_i_rnti_t>(&(*resume_context->rrc_resume_id))) {
        resume_ue_index = ue_mng.get_ue_index(*full_i_rnti);
        logger.debug("ue={}: RRC Resume Request with {}", resume_ue_index, *full_i_rnti);
      } else if (const auto* short_i_rnti = std::get_if<short_i_rnti_t>(&(*resume_context->rrc_resume_id))) {
        resume_ue_index = ue_mng.get_ue_index(*short_i_rnti);
        logger.debug("ue={}: RRC Resume Request with {}", resume_ue_index, *short_i_rnti);
      } else {
        resume_ue_index = cu_cp_ue_index_t::invalid;
      }

      if (resume_ue_index == cu_cp_ue_index_t::invalid) {
        // The I-RNTI matched no local UE, so the node that suspended it holds the context.
        remote_resume_context = resume_context;
      } else {
        const cu_cp_ue* resume_ue = ue_mng.find_du_ue(resume_ue_index);
        if (resume_ue != nullptr and resume_ue->get_du_index() != cfg.du_index) {
          // The RRC context of the UE is in the DU processor of another DU. The new UE falls back to RRC Setup
          // (TS 38.401 section 8.6.2). The CU-CP keeps the suspended UE until its release.
          logger.info("ue={}: RRC Resume through another DU. Falling back to RRC Setup", resume_ue_index);
        } else if (cfg.force_resume_fallback) {
          // RRC Resume fallback forced - do not resume. The DU doesn't have a F1AP UE context, so we also remove it
          // here.
          logger.info("ue={}: RRC Resume fallback forced. Removing F1AP UE context", resume_ue_index);
          f1ap->get_f1ap_ue_context_removal_handler().remove_ue_context(resume_ue_index);
        } else if (resume_context->resume_cause.has_value() and
                   not cu_cp_notifier.on_ue_resume_admission_request(resume_ue_index,
                                                                     resume_context->resume_cause.value())) {
          // The UE gets an RRCReject and stays in RRC_INACTIVE (TS 38.331 section 5.3.15.2), so the CU-CP keeps the
          // context of the UE. The release of the new UE context sends the RRCReject.
          logger.info("ue={}: Rejecting RRC Resume Request. Cause: The AMF of the UE is overloaded", resume_ue_index);
          release_ue(req.ue_index);
          return make_unexpected(default_error_t{});
        } else {
          ue = ue_mng.find_du_ue(resume_ue_index);
          ue_mng.set_active(resume_ue_index);
          is_resume_request = true;

          // Remove the new UE that was created for this request, since the resumed UE takes its place. The F1AP gives
          // the new F1-connection to the resumed UE.
          logger.debug("ue={}: RRC Resume detected, removing newly created UE context", req.ue_index);
          ue_mng.remove_ue(req.ue_index);
        }
      }
    }
  }

  if (!ue) {
    // RRC Resume not requested or failed - update UE context.

    // Check that UE can be served by this CU.
    if (ue_mng.ue_admission_limit_reached()) {
      logger.warning("ue={}: UE admission limit reached", req.ue_index);
      // Schedule UE context release and return error response.
      release_ue(req.ue_index);
      return make_unexpected(default_error_t{});
    }

    // Check that creation message is valid.
    const du_cell_configuration* pcell = du_cfg_hdlr->get_context().find_cell(req.cgi);
    if (!pcell) {
      logger.warning("ue={} c-rnti={}: Could not find cell with nci={}", req.ue_index, req.c_rnti, req.cgi.nci);
      // Schedule UE context release and return error response.
      release_ue(req.ue_index);
      return make_unexpected(default_error_t{});
    }
    const pci_t pci = pcell->pci;

    if (!ue_mng.update_ue_context(
            req.ue_index, du_cfg_hdlr->get_context().id, pci, req.c_rnti, pcell->cell_index, pcell->cgi)) {
      logger.warning("ue={}: Could not update UE context", req.ue_index);
      // Schedule UE context release and return error response.
      release_ue(req.ue_index);
      return make_unexpected(default_error_t{});
    }

    ue = ue_mng.find_ue(req.ue_index);
  }

  if (ue != nullptr and req.is_redcap) {
    ue->get_ue_context().is_redcap = true;
  }

  // If this is not a RRCResume, create an RRC UE. If the DU-to-CU-RRC-Container is empty, the UE will be rejected.
  if (!is_resume_request) {
    if (!ue) {
      logger.warning("ue={}: Could not find UE after updating context", req.ue_index);
      return make_unexpected(default_error_t{});
    }

    if (!create_rrc_ue(
            *ue, req.c_rnti, req.cgi, req.du_to_cu_rrc_container.copy(), req.prev_context, remote_resume_context)) {
      logger.warning("ue={}: Could not create RRC UE object", ue->get_ue_index());
      // Schedule UE context release and return error response.
      release_ue(ue->get_ue_index());
      return make_unexpected(default_error_t{});
    }
  }

  // Signal back that the UE was successfully created.
  logger.info(
      "ue={} c-rnti={}: UE created{}", ue->get_ue_index(), req.c_rnti, is_resume_request ? " (RRC Resume)" : "");

  return ue_rrc_context_creation_response{
      .ue_index           = ue->get_ue_index(),
      .f1ap_srb0_notifier = &f1ap_rrc_ccch_adapters.at(ue->get_ue_index()),
      .f1ap_srb1_notifier = &f1ap_pdcp_dcch_adapters.at(ue->get_ue_index()).get_srb1_notifier(),
      .f1ap_srb2_notifier = &f1ap_pdcp_dcch_adapters.at(ue->get_ue_index()).get_srb2_notifier(),
      .f1ap_srb3_notifier = &f1ap_pdcp_dcch_adapters.at(ue->get_ue_index()).get_srb3_notifier()};
}

void du_processor_impl::handle_du_initiated_ue_context_release_request(const f1ap_ue_context_release_request& request)
{
  ocudu_assert(request.ue_index != cu_cp_ue_index_t::invalid, "Invalid UE index", request.ue_index);

  cu_cp_ue* ue = ue_mng.find_du_ue(request.ue_index);
  if (!ue) {
    logger.warning("ue={}: Dropping DU initiated UE context release request. UE does not exist", request.ue_index);
    return;
  }

  logger.debug("ue={}: Handling DU initiated UE context release request. Cause: {}", request.ue_index, request.cause);

  // The DU requested a UE release, so we cancel all ongoing RRC transactions for the UE (unless an NR-DC IAB-MT
  // still has an active SCG leg, in which case CU-CP preserves the UE and child IAB-DU F1).
  auto* rrc_ue = ue->get_rrc_ue();
  if (!rrc_ue) {
    logger.warning("ue={}: Dropping DU initiated UE context release request. RRC UE does not exist", request.ue_index);
    return;
  }
  if (not (ue->get_ue_context().is_iab_node and ue->get_ue_context().nrdc_scg_active)) {
    rrc_ue->cancel_all_transactions(protocol_transaction_failure::abnormal);
  }

  // Schedule on UE task scheduler.
  ue->get_task_sched().schedule_async_task(
      launch_async([this, request, ue](coro_context<async_task<void>>& ctx) mutable {
        CORO_BEGIN(ctx);

        CORO_AWAIT(cu_cp_notifier.on_ue_release_required(
            {request.ue_index, ue->get_up_resource_manager().get_pdu_sessions(), f1ap_to_ngap_cause(request.cause)}));
        CORO_RETURN();
      }));
}

void du_processor_impl::handle_access_success(const f1ap_access_success& msg)
{
  logger.debug("ue={}: Received Access Success notification from DU for cell plmn={} nci={}",
               msg.ue_index,
               msg.cgi.plmn_id,
               msg.cgi.nci);

  cu_cp_ue* ue = ue_mng.find_du_ue(msg.ue_index);
  if (!ue) {
    logger.warning("ue={}: Dropping Access Success notification. UE does not exist", msg.ue_index);
    return;
  }

  cu_cp_access_success_indication ind{
      .ue_index = msg.ue_index, .source_ue_index = cu_cp_ue_index_t::invalid, .cgi = msg.cgi};

  // Resolve source UE via CHO backlink so the caller can schedule the source routine on the source UE's scheduler.
  if (ue->get_cho_context().has_value() && ue->get_cho_context()->role == cu_cp_ue_cho_context::role_t::target &&
      ue->get_cho_context()->source_ue_index != cu_cp_ue_index_t::invalid) {
    ind.source_ue_index = ue->get_cho_context()->source_ue_index;
  }

  cu_cp_ue* source_ue = ue_mng.find_du_ue(ind.source_ue_index);
  if (!source_ue) {
    // For inter-CU CHO the source UE lives on a remote CU-CP; Access Success is not needed locally since
    // the target execution routine awaits RRCReconfigurationComplete instead.
    if (ind.source_ue_index == cu_cp_ue_index_t::invalid) {
      logger.debug("ue={}: Ignoring Access Success notification. No local source UE (inter-CU CHO target)",
                   msg.ue_index);
      return;
    }
    logger.warning("ue={}: Dropping Access Success notification. Source UE does not exist", msg.ue_index);
    return;
  }

  source_ue->get_task_sched().schedule_async_task(
      launch_async([this, ind](coro_context<async_task<void>>& ctx) mutable {
        CORO_BEGIN(ctx);
        CORO_AWAIT(cu_cp_notifier.on_access_success(ind));
        CORO_RETURN();
      }));
}

bool du_processor_impl::has_cell(pci_t pci)
{
  return du_cfg_hdlr->get_context().find_cell(pci) != nullptr;
}

bool du_processor_impl::has_cell(nr_cell_global_id_t cgi)
{
  return du_cfg_hdlr->get_context().find_cell(cgi) != nullptr;
}

bool du_processor_impl::has_cell_any_state(nr_cell_global_id_t cgi)
{
  return du_cfg_hdlr->get_context().find_cell_any_state(cgi) != nullptr;
}

bool du_processor_impl::has_cell_any_state(pci_t pci)
{
  return du_cfg_hdlr->get_context().find_cell_any_state(pci) != nullptr;
}

async_task<f1ap_gnb_cu_configuration_update_response>
du_processor_impl::handle_configuration_update(const f1ap_gnb_cu_configuration_update& request)
{
  // Update the DU configuration.
  du_cfg_hdlr->handle_gnb_cu_configuration_update(request);

  // Notify the CU-CP that the cells served by this DU changed.
  cu_cp_notifier.on_served_cells_updated();

  return f1ap->handle_gnb_cu_configuration_update(request);
}

std::optional<nr_cell_global_id_t> du_processor_impl::get_cgi(pci_t pci)
{
  if (const du_cell_configuration* cell = du_cfg_hdlr->get_context().find_cell(pci); cell) {
    return cell->cgi;
  }

  return std::nullopt;
}

byte_buffer du_processor_impl::get_packed_sib1(nr_cell_global_id_t cgi)
{
  const auto& cells = du_cfg_hdlr->get_context().served_cells;
  for (const auto& cell : cells) {
    if (cell.cgi == cgi) {
      return cell.sys_info.packed_sib1.copy();
    }
  }
  return byte_buffer{};
}

void du_processor_impl::pdcp_removal_handler_impl::remove_ue_context(cu_cp_ue_index_t ue_index)
{
  parent->srb_pdcp_contexts.erase(ue_index);
}

void du_processor_impl::remove_ue_context(cu_cp_ue_index_t ue_index)
{
  f1ap_pdcp_dcch_adapters.erase(ue_index);
  f1ap_rrc_ccch_adapters.erase(ue_index);
  rrc_ue_f1ap_adapters.erase(ue_index);
  stage1_bap_addresses.erase(ue_index);
  if (iab_topo_mng != nullptr) {
    if (on_iab_ipsec_remove) {
      if (auto bap = iab_topo_mng->find_bap_by_ue_index(ue_index); bap.has_value()) {
        if (const auto* node = iab_topo_mng->find_node(*bap); node != nullptr and not node->du_index.has_value()) {
          on_iab_ipsec_remove(node->tnl_ipv4_addrs);
        }
      }
    }
    if (iab_topo_mng->on_ue_removed(ue_index) and on_iab_routes_dirty) {
      on_iab_routes_dirty();
    }
  }
}

std::optional<uint16_t> du_processor_impl::allocate_stage1_bap_address(cu_cp_ue_index_t ue_index)
{
  if (auto it = stage1_bap_addresses.find(ue_index); it != stage1_bap_addresses.end()) {
    return it->second;
  }

  const uint16_t donor_bap = static_cast<uint16_t>(cfg.default_bap_address & 0x3ffU);
  for (uint16_t attempt = 0; attempt < 1022U; ++attempt) {
    uint16_t candidate = next_stage1_bap_address;
    next_stage1_bap_address = (next_stage1_bap_address >= 0x3ffU) ? 2U : static_cast<uint16_t>(next_stage1_bap_address + 1U);
    if (candidate == donor_bap or candidate < 2U) {
      continue;
    }
    bool in_use = false;
    for (const auto& [existing_ue, addr] : stage1_bap_addresses) {
      if (addr == candidate) {
        in_use = true;
        break;
      }
    }
    if (not in_use) {
      stage1_bap_addresses.emplace(ue_index, candidate);
      return candidate;
    }
  }

  logger.error("du={}: Stage-1 BAP address pool [2..1023] exhausted (active={})",
               cfg.du_index,
               stage1_bap_addresses.size());
  return std::nullopt;
}

f1ap_iab_tnl_address_response du_processor_impl::handle_iab_tnl_address_request(const f1ap_iab_tnl_address_request& req)
{
  if (iab_topo_mng != nullptr) {
    return iab_topo_mng->allocate_tnl_addresses_for_du(req);
  }
  std::array<uint8_t, 4> prefix{10, 53, 3, 0};
  {
    const std::string probe = cfg.f1_ip_pool_prefix + "0";
    struct ::in_addr  in{};
    if (::inet_pton(AF_INET, probe.c_str(), &in) == 1) {
      const uint32_t h = ntohl(in.s_addr);
      prefix[0]        = static_cast<uint8_t>((h >> 24U) & 0xffU);
      prefix[1]        = static_cast<uint8_t>((h >> 16U) & 0xffU);
      prefix[2]        = static_cast<uint8_t>((h >> 8U) & 0xffU);
    }
  }

  for (const auto& rem : req.tnl_addresses_to_remove) {
    if (rem.type == f1ap_iab_tnl_address::addr_type::ipv4 and rem.ipv4_addr[0] == prefix[0] and
        rem.ipv4_addr[1] == prefix[1] and rem.ipv4_addr[2] == prefix[2]) {
      allocated_iab_tnl_octets.erase(rem.ipv4_addr[3]);
    } else if (rem.type == f1ap_iab_tnl_address::addr_type::ipv6) {
      allocated_iab_tnl_ipv6_tags.erase(rem.ipv6_addr[15]);
    } else if (rem.type == f1ap_iab_tnl_address::addr_type::ipv6_prefix) {
      allocated_iab_tnl_ipv6_prefix_tags.erase(rem.ipv6_prefix[7]);
    }
  }

  std::unordered_set<uint8_t> skip_ipv4;
  std::unordered_set<uint8_t> skip_ipv6;
  std::unordered_set<uint8_t> skip_ipv6_prefix;
  for (const auto& exc : req.tnl_addresses_exception) {
    if (exc.type == f1ap_iab_tnl_address::addr_type::ipv4 and exc.ipv4_addr[0] == prefix[0] and
        exc.ipv4_addr[1] == prefix[1] and exc.ipv4_addr[2] == prefix[2]) {
      skip_ipv4.insert(exc.ipv4_addr[3]);
    } else if (exc.type == f1ap_iab_tnl_address::addr_type::ipv6) {
      skip_ipv6.insert(exc.ipv6_addr[15]);
    } else if (exc.type == f1ap_iab_tnl_address::addr_type::ipv6_prefix) {
      skip_ipv6_prefix.insert(exc.ipv6_prefix[7]);
    }
  }

  f1ap_iab_tnl_address_response resp{};
  resp.success = true;
  std::vector<uint8_t> newly_v4;
  std::vector<uint8_t> newly_v6;
  std::vector<uint8_t> newly_v6_prefix;

  auto rollback = [&]() {
    for (uint8_t h : newly_v4) {
      allocated_iab_tnl_octets.erase(h);
    }
    for (uint8_t t : newly_v6) {
      allocated_iab_tnl_ipv6_tags.erase(t);
    }
    for (uint8_t t : newly_v6_prefix) {
      allocated_iab_tnl_ipv6_prefix_tags.erase(t);
    }
    resp.allocated_tnl_addresses.clear();
    resp.success = false;
    resp.cause   = f1ap_cause_transport_t::transport_res_unavailable;
  };

  auto alloc_v4 = [&](uint16_t count, std::optional<f1ap_iab_tnl_address_usage> usage) {
    for (uint16_t i = 0; i != count; ++i) {
      std::optional<uint8_t> chosen;
      for (unsigned attempt = 0; attempt < 240U; ++attempt) {
        if (next_du_iab_tnl_octet < 10U or next_du_iab_tnl_octet >= 250U) {
          next_du_iab_tnl_octet = 10U;
        }
        const uint8_t cand = next_du_iab_tnl_octet++;
        if (allocated_iab_tnl_octets.count(cand) == 0 and skip_ipv4.count(cand) == 0) {
          chosen = cand;
          break;
        }
      }
      if (not chosen.has_value()) {
        return false;
      }
      allocated_iab_tnl_octets.insert(*chosen);
      newly_v4.push_back(*chosen);
      f1ap_iab_tnl_address addr{};
      addr.type      = f1ap_iab_tnl_address::addr_type::ipv4;
      addr.ipv4_addr = {prefix[0], prefix[1], prefix[2], *chosen};
      addr.usage     = usage;
      resp.allocated_tnl_addresses.push_back(addr);
    }
    return true;
  };

  auto alloc_v6 = [&](uint16_t count, std::optional<f1ap_iab_tnl_address_usage> usage) {
    for (uint16_t i = 0; i != count; ++i) {
      std::optional<uint8_t> chosen;
      for (unsigned attempt = 0; attempt < 240U; ++attempt) {
        if (next_du_iab_tnl_ipv6_tag < 10U or next_du_iab_tnl_ipv6_tag >= 250U) {
          next_du_iab_tnl_ipv6_tag = 10U;
        }
        const uint8_t cand = next_du_iab_tnl_ipv6_tag++;
        if (allocated_iab_tnl_ipv6_tags.count(cand) == 0 and skip_ipv6.count(cand) == 0) {
          chosen = cand;
          break;
        }
      }
      if (not chosen.has_value()) {
        return false;
      }
      allocated_iab_tnl_ipv6_tags.insert(*chosen);
      newly_v6.push_back(*chosen);
      f1ap_iab_tnl_address addr{};
      addr.type      = f1ap_iab_tnl_address::addr_type::ipv6;
      addr.ipv6_addr = {0xfd, 0x00, 0x00, 0x53, 0x00, 0x03, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, *chosen};
      addr.usage     = usage;
      resp.allocated_tnl_addresses.push_back(addr);
    }
    return true;
  };

  auto alloc_v6_prefix = [&](uint16_t count, std::optional<f1ap_iab_tnl_address_usage> usage) {
    for (uint16_t i = 0; i != count; ++i) {
      std::optional<uint8_t> chosen;
      for (unsigned attempt = 0; attempt < 240U; ++attempt) {
        if (next_du_iab_tnl_ipv6_prefix_tag == 0U or next_du_iab_tnl_ipv6_prefix_tag >= 250U) {
          next_du_iab_tnl_ipv6_prefix_tag = 1U;
        }
        const uint8_t cand = next_du_iab_tnl_ipv6_prefix_tag++;
        if (allocated_iab_tnl_ipv6_prefix_tags.count(cand) == 0 and skip_ipv6_prefix.count(cand) == 0) {
          chosen = cand;
          break;
        }
      }
      if (not chosen.has_value()) {
        return false;
      }
      allocated_iab_tnl_ipv6_prefix_tags.insert(*chosen);
      newly_v6_prefix.push_back(*chosen);
      f1ap_iab_tnl_address addr{};
      addr.type        = f1ap_iab_tnl_address::addr_type::ipv6_prefix;
      addr.ipv6_prefix = {0xfd, 0x00, 0x00, 0x53, 0x00, 0x03, 0x00, *chosen};
      addr.usage       = usage;
      resp.allocated_tnl_addresses.push_back(addr);
    }
    return true;
  };

  if (req.ipv4_addresses_requested.has_value()) {
    const auto& v4 = *req.ipv4_addresses_requested;
    if ((v4.all_traffic.has_value() and not alloc_v4(*v4.all_traffic, std::nullopt)) or
        (v4.f1_c.has_value() and not alloc_v4(*v4.f1_c, f1ap_iab_tnl_address_usage::f1_c)) or
        (v4.f1_u.has_value() and not alloc_v4(*v4.f1_u, f1ap_iab_tnl_address_usage::f1_u)) or
        (v4.non_f1.has_value() and not alloc_v4(*v4.non_f1, f1ap_iab_tnl_address_usage::non_f1))) {
      rollback();
      return resp;
    }
  }
  if (req.ipv6_addresses_requested.has_value()) {
    const auto& v6 = *req.ipv6_addresses_requested;
    if ((v6.all_traffic.has_value() and not alloc_v6(*v6.all_traffic, std::nullopt)) or
        (v6.f1_c.has_value() and not alloc_v6(*v6.f1_c, f1ap_iab_tnl_address_usage::f1_c)) or
        (v6.f1_u.has_value() and not alloc_v6(*v6.f1_u, f1ap_iab_tnl_address_usage::f1_u)) or
        (v6.non_f1.has_value() and not alloc_v6(*v6.non_f1, f1ap_iab_tnl_address_usage::non_f1))) {
      rollback();
      return resp;
    }
  }
  if (req.ipv6_prefixes_requested.has_value()) {
    const auto& p6 = *req.ipv6_prefixes_requested;
    if ((p6.all_traffic.has_value() and not alloc_v6_prefix(*p6.all_traffic, std::nullopt)) or
        (p6.f1_c.has_value() and not alloc_v6_prefix(*p6.f1_c, f1ap_iab_tnl_address_usage::f1_c)) or
        (p6.f1_u.has_value() and not alloc_v6_prefix(*p6.f1_u, f1ap_iab_tnl_address_usage::f1_u)) or
        (p6.non_f1.has_value() and not alloc_v6_prefix(*p6.non_f1, f1ap_iab_tnl_address_usage::non_f1))) {
      rollback();
      return resp;
    }
  }

  return resp;
}

f1ap_iab_up_configuration_update_response
du_processor_impl::handle_iab_up_configuration_update(const f1ap_iab_up_configuration_update_request& req)
{
  logger.info("du={}: Handling IABUPConfigurationUpdate (ul_up_tnl_info_items={} addr_pairs={})",
              cfg.du_index,
              req.ul_up_tnl_info_to_update_list.size(),
              req.ul_up_tnl_address_to_update_list.size());
  du_ul_up_tnl_updates = req.ul_up_tnl_info_to_update_list;
  if (iab_topo_mng != nullptr and
      iab_topo_mng->record_du_ul_up_tnl_info(cfg.du_index, req.ul_up_tnl_info_to_update_list) and
      on_iab_routes_dirty) {
    on_iab_routes_dirty();
  }
  f1ap_iab_up_configuration_update_response resp{};
  resp.success = true;
  return resp;
}

void du_processor_impl::handle_miab_f1_setup_outcome_notification(
    const f1ap_miab_f1_setup_outcome_notification& notif)
{
  logger.info("du={}: Recorded MIABF1SetupOutcomeNotification (success={} mapped_cells={})",
              cfg.du_index,
              notif.success,
              notif.activated_cells_map_list.size());
  last_miab_f1_setup_outcome = notif;
  if (iab_topo_mng != nullptr) {
    iab_topo_mng->on_miab_f1_setup_outcome(cfg.du_index, notif);
  }
}

async_task<bool> du_processor_impl::configure_iab_stage1_node(cu_cp_ue_index_t                  ue_index,
                                                              bool                              is_mobile_iab,
                                                              std::optional<rrc_iab_other_info> other_info)
{
  if (iab_topo_mng != nullptr) {
    const std::optional<uint16_t> allocated_bap = iab_topo_mng->allocate_bap_address(ue_index);
    if (not allocated_bap.has_value()) {
      return launch_no_op_task(false);
    }
    const uint16_t donor_bap = iab_topo_mng->donor_bap_address();
    const uint16_t parent_bap =
        iab_topo_mng->find_bap_by_du_index(cfg.du_index).value_or(donor_bap);
    // 3GPP TS 38.473 §8.14.1: Proc 34 (IABTNLAddressRequest) terminates at the IAB-donor-DU, while UE-associated
    // BH-RLC configuration (f1ap_ue_ctxt_mng) runs on the serving parent DU.
    f1ap_interface_management_handler* donor_f1ap_if_mng = f1ap.get();
    if (donor_f1ap_lookup) {
      if (f1ap_interface_management_handler* resolved = donor_f1ap_lookup(); resolved != nullptr) {
        donor_f1ap_if_mng = resolved;
      }
    }
    return launch_async<iab_integration_routine>(ue_index,
                                                 cfg.du_index,
                                                 is_mobile_iab,
                                                 std::move(other_info),
                                                 *allocated_bap,
                                                 parent_bap,
                                                 donor_bap,
                                                 cfg.f1_ip_pool_prefix,
                                                 *donor_f1ap_if_mng,
                                                 *f1ap,
                                                 ue_mng,
                                                 iab_topo_mng,
                                                 on_iab_routes_dirty,
                                                 logger,
                                                 cfg.iab,
                                                 on_iab_ipsec_provision,
                                                 on_iab_ipsec_remove);
  }

  const std::optional<uint16_t> allocated_bap = allocate_stage1_bap_address(ue_index);
  if (not allocated_bap.has_value()) {
    return launch_no_op_task(false);
  }
  return launch_async<iab_stage1_config_routine>(ue_index,
                                                 is_mobile_iab,
                                                 std::move(other_info),
                                                 *allocated_bap,
                                                 cfg.default_bap_address,
                                                 cfg.f1_ip_pool_prefix,
                                                 *f1ap,
                                                 *f1ap,
                                                 ue_mng,
                                                 logger,
                                                 cfg.iab,
                                                 on_iab_ipsec_provision,
                                                 on_iab_ipsec_remove);
}

cu_cp_metrics_report::du_info du_processor_impl::handle_du_metrics_report_request() const
{
  cu_cp_metrics_report::du_info report;
  report.id = gnb_du_id_t::invalid;
  if (du_cfg_hdlr->has_context()) {
    report.id         = du_cfg_hdlr->get_context().id;
    const auto& cells = du_cfg_hdlr->get_context().served_cells;
    for (const auto& cell : cells) {
      report.cells.emplace_back();
      report.cells.back().cgi = cell.cgi;
      report.cells.back().pci = cell.pci;
    }
  }
  // Get RRC metrics.
  rrc->get_rrc_du_metrics_collector().collect_metrics(report.rrc_metrics);

  return report;
}
