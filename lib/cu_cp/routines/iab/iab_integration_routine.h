// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "../../iab/iab_topology_manager.h"
#include "../../ue_manager/ue_manager_impl.h"
#include "ocudu/cu_cp/cu_cp_configuration.h"
#include "ocudu/f1ap/cu_cp/f1ap_cu.h"
#include "ocudu/rrc/rrc_types.h"
#include "ocudu/support/async/async_task.h"
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace ocudu::ocucp {

/// Coordinates Rel-16/18 IAB-MT / mobile-IAB-MT integration over F1AP, RRC, and CU-CP topology:
/// 1. F1AP proc 34 (IABTNLAddressAllocation) with global pool fallback.
/// 2. F1AP UEContextModificationRequest (BH-RLC channel 1 AM + BAP address).
/// 3. RRCReconfiguration carrying bap-Config-r16 (defaultUL-BAP-RoutingID path_id = 0),
///    iab-IP-AddressConfigurationList-r16, and DU masterCellGroup.
/// 4. Registers integrated MT + BH link in iab_topology_manager (is_integrated = true) and
///    triggers non-blocking iab_route_update_routine post-completion.
class iab_integration_routine
{
public:
  iab_integration_routine(cu_cp_ue_index_t                   ue_index_,
                          cu_cp_du_index_t                   parent_du_index_,
                          bool                               is_mobile_iab_,
                          std::optional<rrc_iab_other_info>  other_info_,
                          uint16_t                           bap_address_,
                          uint16_t                           parent_bap_address_,
                          uint16_t                           donor_bap_address_,
                          std::string                        f1_ip_pool_prefix_,
                          f1ap_interface_management_handler& f1ap_if_mng_,
                          f1ap_ue_context_manager&           f1ap_ue_ctxt_mng_,
                          ue_manager&                        ue_mng_,
                          iab_topology_manager*              topo_mng_,
                          std::function<void()>              on_integration_complete_,
                          ocudulog::basic_logger&            logger_,
                          cu_cp_iab_config                   iab_cfg_ = {},
                          std::function<bool(const std::vector<uint32_t>&, const std::vector<uint32_t>&)>
                                                                     on_ipsec_provision_ = {},
                          std::function<void(const std::vector<uint32_t>&)>
                                                                     on_ipsec_remove_    = {});

  void operator()(coro_context<async_task<bool>>& ctx);

  static const char* name() { return "IAB Integration Routine"; }

private:
  f1ap_iab_tnl_address_request                         build_tnl_request() const;
  f1ap_ue_context_modification_request                 build_ue_ctxt_mod_request();
  std::optional<rrc_reconfiguration_procedure_request> build_rrc_reconfig_request();

  cu_cp_ue_index_t                   ue_index;
  cu_cp_du_index_t                   parent_du_index;
  bool                               is_mobile_iab;
  std::optional<rrc_iab_other_info>  other_info;
  uint16_t                           bap_address;
  uint16_t                           parent_bap_address;
  uint16_t                           donor_bap_address;
  std::string                        f1_ip_pool_prefix;
  f1ap_interface_management_handler& f1ap_if_mng;
  f1ap_ue_context_manager&           f1ap_ue_ctxt_mng;
  ue_manager&                        ue_mng;
  iab_topology_manager*              topo_mng = nullptr;
  std::function<void()>              on_integration_complete;
  ocudulog::basic_logger&            logger;
  cu_cp_iab_config                   iab_cfg;
  std::function<bool(const std::vector<uint32_t>&, const std::vector<uint32_t>&)> on_ipsec_provision;
  std::function<void(const std::vector<uint32_t>&)>                               on_ipsec_remove;

  f1ap_iab_tnl_address_request          tnl_req;
  f1ap_iab_tnl_address_response         tnl_resp;
  f1ap_ue_context_modification_request  mod_req;
  f1ap_ue_context_modification_response ue_ctxt_mod_resp;
  rrc_reconfiguration_procedure_request rrc_req;
  rrc_ue_interface*                     target_rrc_ue = nullptr;
  bool                                  rrc_ok        = false;
  std::vector<uint32_t>                 assigned_f1c_ips;
  std::vector<uint32_t>                 assigned_f1u_ips;
};

} // namespace ocudu::ocucp
