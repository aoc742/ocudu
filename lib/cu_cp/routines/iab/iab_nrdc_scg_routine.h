// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "../../du_processor/du_processor_repository.h"
#include "../../iab/iab_topology_manager.h"
#include "../../ue_manager/ue_manager_impl.h"
#include "../../xnap_repository.h"
#include "ocudu/cu_cp/cu_cp_configuration.h"
#include "ocudu/rrc/rrc_types.h"
#include "ocudu/security/security.h"
#include "ocudu/support/async/async_task.h"
#include "ocudu/xnap/xnap_snode.h"
#include <functional>
#include <optional>
#include <vector>

namespace ocudu::ocucp {

/// Parameters for MN-initiated Rel-16/17/18 NR-DC dual-parent SCG addition (intra-donor or inter-donor).
struct iab_nrdc_scg_params {
  cu_cp_ue_index_t                mt_ue_index = cu_cp_ue_index_t::invalid;
  nr_cell_global_id_t             target_pscell_cgi;
  pci_t                           target_pscell_pci = INVALID_PCI;
  /// Set for inter-donor MN/SN NR-DC (triggers XnAP Proc 7 SNodeAddition & Proc 8 SNodeReconfigComplete).
  std::optional<xnc_peer_index_t> sn_xnc_index;
  /// Set for intra-donor dual-DU NR-DC (configures secondary DU directly via F1AP).
  std::optional<cu_cp_du_index_t> scg_du_index;
  uint16_t                        scg_donor_bap_address = 0x00a;
  uint16_t                        mn_donor_bap_address  = 0x001;
  uint16_t                        mt_bap_address        = 0x002;
  cu_cp_iab_config                iab_cfg;
  /// Provision ip_scg XFRM tunnels & dispatch E1AP Proc 28/24 when ipsec_enabled is true.
  std::function<bool(const std::vector<uint32_t>& f1c_ips, const std::vector<uint32_t>& f1u_ips)> on_provision_scg_tnl;
  std::function<void(const std::vector<uint32_t>& f1c_ips)>                                     on_rollback_scg_tnl;
  std::function<async_task<void>(cu_cp_ue_index_t scg_ue_idx)>                                    on_release_intra_scg_ue;
  std::function<void()>                                                                           on_routes_dirty;
};

/// Orchestrates Rel-16/17/18 NR-DC SCG addition for an integrated IAB-MT without interrupting the active MCG / F1 link.
/// Supports both:
/// - Mode A: Intra-donor dual-DU SCG addition (single Donor-CU, secondary Donor-DU 2)
/// - Mode B: Inter-donor MN/SN SCG addition (XnAP Proc 7 SNodeAdditionRequest + Proc 8 SNodeReconfigurationComplete)
class iab_nrdc_scg_routine
{
public:
  iab_nrdc_scg_routine(iab_nrdc_scg_params      params_,
                       ue_manager&              ue_mng_,
                       du_processor_repository& du_db_,
                       xnap_repository&         xnap_db_,
                       iab_topology_manager*    topo_mng_,
                       ocudulog::basic_logger&  logger_);

  void operator()(coro_context<async_task<bool>>& ctx);

  static const char* name() { return "IAB NR-DC SCG Addition Routine"; }

private:
  security::sec_key derive_s_kgnb(const security::sec_key& k_gnb, uint32_t sk_counter) const;
  byte_buffer       build_srb3_radio_bearer_cfg2() const;
  byte_buffer       build_scg_rrc_reconfig_container(const byte_buffer& du_cell_group_cfg,
                                                     uint32_t           ip_scg_u32) const;

  iab_nrdc_scg_params      params;
  ue_manager&              ue_mng;
  du_processor_repository& du_db;
  xnap_repository&         xnap_db;
  iab_topology_manager*    topo_mng = nullptr;
  ocudulog::basic_logger&  logger;

  // Coroutine state.
  uint32_t                              sk_counter         = 0;
  uint64_t                              mn_xnap_ue_id      = 0;
  std::vector<uint32_t>                 scg_tnl_ips;
  byte_buffer                           sn_scg_container;
  xnap_snode_addition_request           snode_add_req;
  xnap_snode_addition_response          snode_add_resp;
  xnap_snode_release_request            snode_rel_req;
  xnap_snode_release_response           snode_rel_resp;
  f1ap_iab_tnl_address_request          tnl_req;
  f1ap_iab_tnl_address_response         tnl_resp;
  f1ap_ue_context_setup_request         du_ue_setup_req;
  f1ap_ue_context_setup_response        du_ue_setup_resp;
  rrc_ue_transfer_context               scg_rrc_ctxt;
  cu_cp_ue_index_t                      intra_scg_ue_index = cu_cp_ue_index_t::invalid;
  rrc_reconfiguration_procedure_request mn_rrc_req;
  bool                                  rrc_ok             = false;
  rrc_ue_interface*                     mt_rrc_ue          = nullptr;
  du_processor*                         scg_du_ptr         = nullptr;
  xnap_interface*                       sn_xnap            = nullptr;
};

} // namespace ocudu::ocucp
