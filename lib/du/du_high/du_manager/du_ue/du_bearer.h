// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "du_ue_adapters.h"
#include "ocudu/adt/slotted_array.h"
#include "ocudu/du/du_high/du_manager/du_manager_mem_resources.h"
#include "ocudu/f1u/du/f1u_config.h"
#include "ocudu/mac/mac_lc_config.h"
#include "ocudu/ran/logical_channel/lcid.h"
#include "ocudu/ran/qos/five_qi_qos_mapping.h"
#include "ocudu/ran/qos/qos_parameters.h"
#include "ocudu/ran/s_nssai.h"
#include "ocudu/ran/up_transport_layer_info.h"
#include "ocudu/rlc/rlc_config.h"
#include "ocudu/rlc/rlc_entity.h"
#include <map>

namespace ocudu {

class gtpu_teid_pool;

namespace odu {

struct du_manager_params;

/// \brief Connector of the MAC, RLC and F1 for a given DU UE SRB bearer.
struct du_srb_connector {
  mac_sdu_rx_adapter              mac_rx_sdu_notifier;
  mac_sdu_tx_adapter              mac_tx_sdu_notifier;
  rlc_rx_rrc_sdu_adapter          rlc_rx_sdu_notif;
  rlc_f1c_tx_data_notifier        rlc_tx_data_notif;
  rlc_tx_mac_buffer_state_updater rlc_tx_buffer_state_notif;
  f1c_rx_sdu_rlc_adapter          f1c_rx_sdu_notif;

  /// \brief Connect bearers of MAC, RLC and F1AP layers.
  void connect(du_ue_index_t                       ue_index,
               srb_id_t                            srb_id,
               f1c_bearer&                         f1_bearer,
               rlc_entity&                         rlc_bearer,
               mac_ue_control_information_handler& mac_ue_info_handler);

  /// \brief Disconnect DRB MAC, RLC and F1-U notifiers.
  void disconnect();
};

/// \brief Connector of the MAC, RLC and F1 for a given DU UE DRB bearer.
struct du_drb_connector {
  mac_sdu_rx_adapter              mac_rx_sdu_notifier;
  mac_sdu_tx_adapter              mac_tx_sdu_notifier;
  rlc_f1u_tx_sdu_adapter          rlc_rx_sdu_notif;
  rlc_f1u_tx_data_notifier        rlc_tx_data_notif;
  rlc_tx_mac_buffer_state_updater rlc_tx_buffer_state_notif;
  f1u_rx_rlc_sdu_adapter          f1u_rx_sdu_notif;
  f1u_gateway_nru_rx_adapter      f1u_gateway_nru_rx_notif;

  /// \brief Connect MAC, RLC and F1AP layers if bearer is a DRB.
  void connect(du_ue_index_t                       ue_index,
               drb_id_t                            drb_id,
               lcid_t                              lcid,
               f1u_tx_pdu_notifier&                f1_gw_bearer,
               f1u_bearer&                         f1_bearer,
               rlc_entity&                         rlc_bearer,
               mac_ue_control_information_handler& mac_ue_info_handler);

  /// \brief Disconnect DRB MAC, RLC and F1-U notifiers.
  void disconnect();
};

/// \brief SRB instance in DU manager. It contains SRB configuration information, RLC entity and adapters between
/// layers.
struct du_ue_srb {
  srb_id_t                    srb_id;
  std::unique_ptr<rlc_entity> rlc_bearer;
  du_srb_connector            connector;

  lcid_t lcid() const { return srb_id_to_lcid(srb_id); }

  /// \brief Stops SRB by disconnecting MAC, RLC and F1-U notifiers and stopping the RLC timers.
  void stop();
};

/// \brief DRB instance in DU manager. It contains DRB configuration information, RLC entity and adapters between
/// layers.
struct du_ue_drb {
  du_ue_index_t ue_id;
  drb_id_t      drb_id;
  lcid_t        lcid;
  s_nssai_t     s_nssai;
  five_qi_t     five_qi; /// multiple 5QIs can exist within a DRB. For now, we take the 5QI of the QoS descriptor.
  std::vector<up_transport_layer_info>   uluptnl_info_list;
  std::vector<up_transport_layer_info>   dluptnl_info_list;
  std::unique_ptr<f1u_du_gateway_bearer> f1u_gw_bearer;
  std::unique_ptr<f1u_bearer>            drb_f1u;
  std::unique_ptr<rlc_entity>            rlc_bearer;
  du_drb_connector                       connector;

  bool stopped = false;

  /// \brief Stops DRB by disconnecting MAC, RLC and F1-U notifiers and stopping the RLC timers.
  void stop();
};

/// Holds information needed to create a DRB in the DU.
struct drb_creation_info {
  du_ue_index_t                        ue_index;
  du_cell_index_t                      pcell_index;
  drb_id_t                             drb_id;
  lcid_t                               lcid;
  s_nssai_t                            s_nssai;
  five_qi_t                            five_qi;
  const rlc_config&                    rlc_cfg;
  const f1u_config&                    f1u_cfg;
  bool                                 is_handover;
  span<const up_transport_layer_info>  uluptnl_info_list;
  gtpu_teid_pool&                      teid_pool;
  const du_manager_params&             du_params;
  const du_manager_mem_resources&      du_mem_resources;
  rlc_tx_upper_layer_control_notifier& rlc_rlf_notifier;
};

/// \brief Creates a DRB instance for the whole DU.
std::unique_ptr<du_ue_drb> create_drb(const drb_creation_info& drb_info);

/// \brief Connector of MAC, BH RLC and BAP for a given DU IAB-MT BH RLC channel.
struct du_bh_rlc_connector {
  mac_sdu_rx_adapter             mac_rx_sdu_notifier;
  mac_sdu_tx_adapter             mac_tx_sdu_notifier;
  bh_rlc_rx_bap_adapter          rlc_rx_sdu_notif;
  bh_rlc_tx_data_notifier        rlc_tx_data_notif;
  bh_rlc_tx_control_adapter      rlc_tx_ctrl_notif;
  bh_rlc_tx_buffer_state_adapter rlc_tx_buffer_state_notif;
  bap_tx_bh_rlc_adapter          bap_tx_pdu_notif;

  /// \brief Connect MAC, BH RLC and BAP layers.
  void connect(du_ue_index_t                       ue_index,
               ext_lcid_t                          elcid,
               bh_rlc_channel_id_t                 bh_ch_id,
               bap_address_t                       peer_bap_addr,
               bap_entity&                         bap,
               rlc_entity&                         rlc_bearer,
               mac_ue_control_information_handler& mac_ue_info_handler,
               uint32_t                            max_rlc_buf_bytes = 1024U * 1024U);

  /// \brief Disconnect MAC, BH RLC and BAP notifiers.
  void disconnect();
};

/// \brief Backhaul RLC Channel instance in DU manager. Wires RLC directly to BAP (no PDCP/SDAP/F1-U).
struct du_ue_bh_rlc_ch {
  du_ue_index_t               ue_id = INVALID_DU_UE_INDEX;
  bh_rlc_channel_id_t         bh_ch_id{0};
  ext_lcid_t                  lcid{INVALID_EXT_LCID};
  bap_address_t               peer_bap_addr = INVALID_BAP_ADDRESS;
  std::unique_ptr<rlc_entity> rlc_bearer;
  du_bh_rlc_connector         connector;
  bool                        stopped = false;

  /// \brief Stops BH RLC channel by disconnecting MAC, RLC and BAP notifiers and stopping RLC timers.
  void stop();
};

/// Holds information needed to create an IAB Backhaul RLC channel in the DU.
struct bh_rlc_creation_info {
  du_ue_index_t                   ue_index;
  du_cell_index_t                 pcell_index;
  bh_rlc_channel_id_t             bh_ch_id;
  ext_lcid_t                      lcid;
  bap_address_t                   peer_bap_addr;
  const rlc_config&               rlc_cfg;
  bap_entity&                     bap;
  const du_manager_params&        du_params;
  const du_manager_mem_resources& du_mem_resources;
  uint32_t                        max_rlc_buf_bytes = 1024U * 1024U;
};

/// \brief Creates an IAB BH RLC channel instance directly wired to BAP.
std::unique_ptr<du_ue_bh_rlc_ch> create_bh_rlc_ch(const bh_rlc_creation_info& info);

} // namespace odu
} // namespace ocudu
