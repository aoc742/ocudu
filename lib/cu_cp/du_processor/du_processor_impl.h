// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "../adapters/f1ap_adapters.h"
#include "../adapters/pdcp_adapters.h"
#include "../ue_manager/ue_manager_impl.h"
#include "du_processor.h"
#include "du_processor_config.h"
#include "ocudu/cu_cp/cu_cp_iab_stage1_handler.h"
#include <functional>
#include <unordered_set>

namespace ocudu::ocucp {

class iab_topology_manager;

class du_processor_impl : public du_processor,
                          public du_processor_ue_context_removal_handler,
                          public du_metrics_handler,
                          public du_processor_mobility_handler,
                          public cu_cp_iab_stage1_handler
{
public:
  du_processor_impl(const du_processor_config& cfg_, du_processor_dependencies dependencies);
  ~du_processor_impl() override;

  // See interface for documentation.
  f1ap_cu& get_f1ap_handler() override { return *f1ap; }

  // See interface for documentation.
  rrc_du& get_rrc_du_handler() override { return *rrc; }

  /// Returns the number of UEs.
  size_t get_nof_ues() const { return ue_mng.get_nof_du_ues(cfg.du_index); }

  // See interface for documentation.
  std::optional<nr_cell_global_id_t> get_cgi(pci_t pci) override;

  // See interface for documentation.
  byte_buffer get_packed_sib1(nr_cell_global_id_t cgi) override;

  // See interface for documentation.
  bool has_cell(pci_t pci) override;

  // See interface for documentation.
  bool has_cell(nr_cell_global_id_t cgi) override;

  // See interface for documentation.
  bool has_cell_any_state(nr_cell_global_id_t cgi) override;

  // See interface for documentation.
  bool has_cell_any_state(pci_t pci) override;

  // See interface for documentation.
  const du_configuration_context* get_context() const override
  {
    return du_cfg_hdlr->has_context() ? &du_cfg_hdlr->get_context() : nullptr;
  }

  // See interface for documentation.
  async_task<f1ap_gnb_cu_configuration_update_response>
  handle_configuration_update(const f1ap_gnb_cu_configuration_update& request) override;

  // See interface for documentation.
  cu_cp_metrics_report::du_info handle_du_metrics_report_request() const override;

  // See interface for documentation.
  pdcp_ue_context_removal_handler& get_pdcp_ue_removal_handler() override { return pdcp_removal; }

  // See interface for documentation.
  du_processor_ue_context_removal_handler& get_du_processor_ue_removal_handler() override { return *this; }

  // See interface for documentation.
  du_processor_mobility_handler& get_mobility_handler() override { return *this; }

  // See interface for documentation.
  du_metrics_handler& get_metrics_handler() override { return *this; }

  // See interface for documentation.
  async_task<bool> configure_iab_stage1_node(cu_cp_ue_index_t                  ue_index,
                                             bool                              is_mobile_iab,
                                             std::optional<rrc_iab_other_info> other_info) override;

  using donor_f1ap_if_lookup_fn = std::function<f1ap_interface_management_handler*()>;
  using tnl_migration_handler_t = std::function<std::optional<du_setup_result::accepted>(const du_setup_request&)>;
  using ipsec_provision_fn_t    = std::function<bool(const std::vector<uint32_t>&, const std::vector<uint32_t>&)>;
  using ipsec_remove_fn_t       = std::function<void(const std::vector<uint32_t>&)>;

  /// Attaches the CU-CP-wide dynamic IAB topology manager and route-dirty notification callback.
  void attach_iab_topology_manager(iab_topology_manager*   topo_mng_,
                                   std::function<void()>   on_routes_dirty_,
                                   donor_f1ap_if_lookup_fn donor_f1ap_lookup_ = {})
  {
    iab_topo_mng        = topo_mng_;
    on_iab_routes_dirty = std::move(on_routes_dirty_);
    donor_f1ap_lookup   = std::move(donor_f1ap_lookup_);
  }

  /// Attaches the Phase 9 IAB IPsec F1-C XFRM + E1AP Proc 28 provisioning & rollback callbacks.
  void attach_iab_ipsec_provisioner(ipsec_provision_fn_t fn, ipsec_remove_fn_t rem_fn = {})
  {
    on_iab_ipsec_provision = std::move(fn);
    on_iab_ipsec_remove    = std::move(rem_fn);
  }

  /// Attaches the controlled F1-C TNL migration rebind handler invoked on incoming F1SetupRequest.
  void attach_tnl_migration_handler(tnl_migration_handler_t handler)
  {
    tnl_migration_handler = std::move(handler);
  }

private:
  class f1ap_du_processor_adapter;

  /// Proxy implementing pdcp_ue_context_removal_handler; avoids method-name collision with
  /// du_processor_ue_context_removal_handler (both would otherwise expose remove_ue_context()).
  class pdcp_removal_handler_impl : public pdcp_ue_context_removal_handler
  {
  public:
    explicit pdcp_removal_handler_impl(du_processor_impl& parent_) : parent(&parent_) {}

    // See interface for documentation.
    void remove_ue_context(cu_cp_ue_index_t ue_index) override;

  private:
    du_processor_impl* parent = nullptr;
  };

  /// \brief Request to create a new UE RRC context.
  ///
  /// This method should be called when a C-RNTI and PCell are assigned to a UE.
  /// \param req Request to setup a new UE RRC context.
  /// \return Response to whether the request was successful or failed.
  ue_rrc_context_creation_outcome handle_ue_rrc_context_creation_request(const ue_rrc_context_creation_request& req);

  /// \brief Request to create a new UE RRC context.
  ///
  /// This method should be called when a C-RNTI and PCell are assigned to a UE.
  /// \param req Request to setup a new UE RRC context.
  /// \return Response to whether the request was successful or failed.
  du_setup_result handle_du_setup_request(const du_setup_request& req);

  du_config_update_result handle_du_config_update(const du_config_update_request& req);

  /// Releases a UE whose cell the DU stopped serving.
  void release_ue_of_removed_cell(cu_cp_ue& ue);

  /// \brief Handle the reception of a F1AP UE Context Release Request and notify NGAP.
  /// \param[in] request The F1AP UE Context Release Request.
  void handle_du_initiated_ue_context_release_request(const f1ap_ue_context_release_request& request);

  /// \brief Handle the reception of an F1AP Access Success notification from the DU.
  /// \param[in] msg The Access Success message received from the DU.
  void handle_access_success(const f1ap_access_success& msg);

  /// \brief Create RRC UE object for given UE.
  /// \return True on success, falso otherwise.
  bool create_rrc_ue(cu_cp_ue&                              ue,
                     rnti_t                                 c_rnti,
                     const nr_cell_global_id_t&             cgi,
                     byte_buffer                            du_to_cu_rrc_container,
                     std::optional<rrc_ue_transfer_context> rrc_context,
                     std::optional<rrc_resume_context_t>    remote_resume_context = std::nullopt);

  // See interface for documentation.
  void remove_ue_context(cu_cp_ue_index_t ue_index) override;

  std::optional<uint16_t> allocate_stage1_bap_address(cu_cp_ue_index_t ue_index);

  f1ap_iab_tnl_address_response handle_iab_tnl_address_request(const f1ap_iab_tnl_address_request& req);
  f1ap_iab_up_configuration_update_response
       handle_iab_up_configuration_update(const f1ap_iab_up_configuration_update_request& req);
  void handle_miab_f1_setup_outcome_notification(const f1ap_miab_f1_setup_outcome_notification& notif);

  du_processor_config cfg;

  du_connection_notifier&                   du_setup_notif;
  std::unique_ptr<du_configuration_handler> du_cfg_hdlr;
  ocudulog::basic_logger&                   logger;
  du_processor_cu_cp_notifier&              cu_cp_notifier;
  f1ap_message_notifier&                    f1ap_pdu_notifier;
  ue_manager&                               ue_mng;
  cu_cp_ref_time_report_notifier&           ref_time_report_notifier;

  pdcp_removal_handler_impl pdcp_removal{*this};

  /// F1AP to DU processor adapter.
  std::unique_ptr<f1ap_du_processor_notifier> f1ap_ev_notifier;

  /// Per-UE SRB PDCP entities (sit between F1AP and RRC, owned by the DU processor).
  std::unordered_map<cu_cp_ue_index_t, srb_pdcp_ue_context> srb_pdcp_contexts;

  /// F1AP to RRC adapters for SRB0 (CCCH, unprotected path).
  std::unordered_map<cu_cp_ue_index_t, f1ap_rrc_ul_ccch_adapter> f1ap_rrc_ccch_adapters;

  // F1AP to PDCP adapters for SRB1/SRB2 (DCCH, ciphered/integrity-protected path).
  std::unordered_map<cu_cp_ue_index_t, f1ap_pdcp_ul_dcch_adapter_collection> f1ap_pdcp_dcch_adapters;

  /// RRC UE to F1AP adapters (DL path).
  std::unordered_map<cu_cp_ue_index_t, rrc_ue_f1ap_pdu_adapter> rrc_ue_f1ap_adapters;

  /// Dynamically allocated 10-bit Stage-1 BAP addresses keyed by UE index (>= 2, avoiding donor BAP address).
  std::unordered_map<cu_cp_ue_index_t, uint16_t> stage1_bap_addresses;
  uint16_t                                       next_stage1_bap_address = 2;

  /// Active DU-initiated IAB TNL address pool tracking (IPv4 octets, IPv6 host tags, IPv6 /64 prefix tags).
  std::unordered_set<uint8_t> allocated_iab_tnl_octets;
  uint8_t                     next_du_iab_tnl_octet = 100;
  std::unordered_set<uint8_t> allocated_iab_tnl_ipv6_tags;
  uint8_t                     next_du_iab_tnl_ipv6_tag = 100;
  std::unordered_set<uint8_t> allocated_iab_tnl_ipv6_prefix_tags;
  uint8_t                     next_du_iab_tnl_ipv6_prefix_tag = 1;
  std::vector<f1ap_ul_up_tnl_info_to_update_item>        du_ul_up_tnl_updates;
  std::optional<f1ap_miab_f1_setup_outcome_notification> last_miab_f1_setup_outcome;

  iab_topology_manager*   iab_topo_mng = nullptr;
  std::function<void()>   on_iab_routes_dirty;
  donor_f1ap_if_lookup_fn donor_f1ap_lookup;
  tnl_migration_handler_t tnl_migration_handler;
  ipsec_provision_fn_t    on_iab_ipsec_provision;
  ipsec_remove_fn_t       on_iab_ipsec_remove;

  /// Components.
  std::unique_ptr<f1ap_cu> f1ap;
  std::unique_ptr<rrc_du>  rrc;
};

} // namespace ocudu::ocucp
