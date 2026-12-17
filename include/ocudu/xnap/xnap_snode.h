// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/adt/byte_buffer.h"
#include "ocudu/ran/aggregate_maximum_bit_rate.h"
#include "ocudu/ran/cause/xnap_cause.h"
#include "ocudu/ran/cu_cp_types.h"
#include "ocudu/ran/nr_cgi.h"
#include "ocudu/ran/plmn_identity.h"
#include "ocudu/ran/s_nssai.h"
#include "ocudu/security/security.h"
#include <array>
#include <cstdint>
#include <optional>
#include <vector>

namespace ocudu::ocucp {

/// MR-DC Resource Coordination Info (TS 38.423 section 9.2.3.x).
struct xnap_mr_dc_res_coordination_info {
  nr_cell_global_id_t  nr_cell;
  std::vector<uint8_t> ul_coordination_bits;
  std::vector<uint8_t> dl_coordination_bits;
};

/// PDU session item requested in XnAP S-Node Addition Request (TS 38.423 section 9.1.2.1).
struct xnap_snode_pdu_session_item {
  uint16_t  pdu_session_id = 1;
  s_nssai_t s_nssai;
};

/// XnAP Proc 7: S-Node Addition Request (TS 38.423 section 8.3.1 / 9.1.2.1).
struct xnap_snode_addition_request {
  cu_cp_ue_index_t                                ue_index                = cu_cp_ue_index_t::invalid;
  uint64_t                                        m_ng_ran_node_ue_xnap_id = 0;
  std::optional<uint64_t>                         s_ng_ran_node_ue_xnap_id;
  std::optional<nr_cell_global_id_t>              pcell_id;
  security::sec_key                               s_ng_ra_nnode_security_key{}; // 256-bit K_SN
  std::vector<uint16_t>                           supported_int_algos;
  std::vector<uint16_t>                           supported_enc_algos;
  aggregate_maximum_bit_rate_t                    s_ng_ran_node_ue_ambr{100000000ULL, 100000000ULL};
  std::optional<plmn_identity>                    sel_plmn;
  std::vector<xnap_snode_pdu_session_item>        pdu_sessions_to_be_added;
  byte_buffer                                     mn_to_sn_container;
  bool                                            iab_node_ind                       = false;
  bool                                            f1_terminating_iab_donor_ind       = false;
  std::optional<bool>                             iab_authorization_status;
  bool                                            no_pdu_session_ind                 = false;
  bool                                            requested_fast_mcg_recovery_via_srb3 = false;
  std::optional<xnap_mr_dc_res_coordination_info> mr_dc_res_coordination_info;
};

/// XnAP Proc 7 response: S-Node Addition Request Acknowledge / Reject (TS 38.423 section 9.1.2.2 / 9.1.2.3).
struct xnap_snode_addition_response {
  bool                                            success                  = false;
  uint64_t                                        m_ng_ran_node_ue_xnap_id = 0;
  uint64_t                                        s_ng_ran_node_ue_xnap_id = 0;
  byte_buffer                                     sn_to_mn_container;
  std::vector<uint16_t>                           admitted_pdu_session_ids;
  bool                                            available_fast_mcg_recovery_via_srb3 = false;
  std::optional<xnap_mr_dc_res_coordination_info> mr_dc_res_coordination_info;
  std::optional<xnap_cause_t>                     cause;
};

/// XnAP Proc 8: S-Node Reconfiguration Complete (TS 38.423 section 8.3.2 / 9.1.2.4).
struct xnap_snode_reconfig_complete {
  uint64_t                    m_ng_ran_node_ue_xnap_id = 0;
  uint64_t                    s_ng_ran_node_ue_xnap_id = 0;
  bool                        cfg_successfully_applied = true;
  byte_buffer                 mn_to_sn_container;
  std::optional<xnap_cause_t> cause;
};

/// XnAP Proc 9: S-Node Modification Request (MN-initiated, TS 38.423 section 8.3.3 / 9.1.2.5).
struct xnap_snode_modification_request {
  cu_cp_ue_index_t                                ue_index                 = cu_cp_ue_index_t::invalid;
  uint64_t                                        m_ng_ran_node_ue_xnap_id = 0;
  uint64_t                                        s_ng_ran_node_ue_xnap_id = 0;
  std::optional<xnap_cause_t>                     cause;
  byte_buffer                                     mn_to_sn_container;
  std::optional<security::sec_key>                s_ng_ra_nnode_security_key;
  std::optional<bool>                             iab_authorization_status;
  bool                                            requested_fast_mcg_recovery_via_srb3         = false;
  bool                                            requested_fast_mcg_recovery_via_srb3_release = false;
  std::optional<xnap_mr_dc_res_coordination_info> mr_dc_res_coordination_info;
};

/// XnAP Proc 9 response: S-Node Modification Request Acknowledge / Reject (TS 38.423 section 9.1.2.6 / 9.1.2.7).
struct xnap_snode_modification_response {
  bool                                            success                  = false;
  uint64_t                                        m_ng_ran_node_ue_xnap_id = 0;
  uint64_t                                        s_ng_ran_node_ue_xnap_id = 0;
  byte_buffer                                     sn_to_mn_container;
  std::optional<xnap_mr_dc_res_coordination_info> mr_dc_res_coordination_info;
  std::optional<xnap_cause_t>                     cause;
};

/// XnAP Proc 11: S-Node Release Request (TS 38.423 section 8.3.5 / 9.1.2.11).
struct xnap_snode_release_request {
  cu_cp_ue_index_t            ue_index                 = cu_cp_ue_index_t::invalid;
  uint64_t                    m_ng_ran_node_ue_xnap_id = 0;
  std::optional<uint64_t>     s_ng_ran_node_ue_xnap_id;
  xnap_cause_t                cause = xnap_cause_radio_network_t::normal_release;
  byte_buffer                 mn_to_sn_container;
  bool                        ue_context_kept = false;
};

/// XnAP Proc 11 response: S-Node Release Request Acknowledge / Reject (TS 38.423 section 9.1.2.12 / 9.1.2.13).
struct xnap_snode_release_response {
  bool                        success                  = false;
  uint64_t                    m_ng_ran_node_ue_xnap_id = 0;
  std::optional<uint64_t>     s_ng_ran_node_ue_xnap_id;
  std::optional<xnap_cause_t> cause;
};

/// XnAP Proc 15: RRCTransfer (TS 38.423 section 8.3.x / 9.1.2.x, carrying Fast MCG Recovery).
struct xnap_rrc_transfer_msg {
  uint64_t    m_ng_ran_node_ue_xnap_id = 0;
  uint64_t    s_ng_ran_node_ue_xnap_id = 0;
  bool        sn_to_mn                 = true; // true: fast_mcg_recovery_rrc_transfer_sn_to_mn, false: mn_to_sn
  byte_buffer rrc_container;
};

/// XnAP Proc 40: ScgFailureInformationReport (TS 38.423 section 8.3.x / 9.1.2.x).
struct xnap_scg_failure_info_report {
  uint64_t                           m_ng_ran_node_ue_xnap_id = 0;
  uint64_t                           s_ng_ran_node_ue_xnap_id = 0;
  std::optional<nr_cell_global_id_t> source_pscell_cgi;
  std::optional<nr_cell_global_id_t> failed_pscell_cgi;
  byte_buffer                        scg_fail_report_container;
};

/// XnAP Proc 42: ScgFailureTransfer (TS 38.423 section 8.3.x / 9.1.2.x).
struct xnap_scg_failure_transfer {
  uint64_t m_ng_ran_node_ue_xnap_id = 0;
  uint64_t s_ng_ran_node_ue_xnap_id = 0;
};

} // namespace ocudu::ocucp
