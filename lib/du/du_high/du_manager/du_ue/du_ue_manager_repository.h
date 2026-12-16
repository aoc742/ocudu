// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "du_ue.h"
#include "ocudu/bap/bap_entity.h"
#include "ocudu/gtpu/gtpu_teid_pool.h"

namespace ocudu {
namespace odu {

/// \brief Interface used by DU Manager procedures to add/find/remove UEs from the DU UE Manager.
class du_ue_manager_repository
{
public:
  virtual ~du_ue_manager_repository() = default;

  /// \brief Adds a new UE context in the DU UE manager repository.
  virtual expected<du_ue*, std::string> add_ue(const du_ue_context&         ue_ctx,
                                               ue_ran_resource_configurator ue_ran_res) = 0;

  /// \brief removes an existing ue context from the du ue manager repository.
  virtual void remove_ue(du_ue_index_t ue_index) = 0;

  /// \brief Update the CRNTI of an existing UE context.
  virtual void update_crnti(du_ue_index_t ue_index, rnti_t crnti) = 0;

  /// \brief Find UE context based on DU UE index.
  virtual du_ue*       find_ue(du_ue_index_t ue_index)       = 0;
  virtual const du_ue* find_ue(du_ue_index_t ue_index) const = 0;

  /// \brief Find UE context based on UE RNTI.
  virtual du_ue* find_rnti(rnti_t rnti) = 0;

  /// \brief Find UE context based on GNB-DU-UE-F1AP-ID.
  virtual du_ue* find_f1ap_ue_id(gnb_du_ue_f1ap_id_t f1ap_ue_id) = 0;

  /// \brief Access to the TEID pool that can be used to allocate/deallocate unique TEIDs for F1-U bearers.
  virtual gtpu_teid_pool& get_f1u_teid_pool() = 0;

  /// \brief Access lazy BAP entity used when wiring Stage-1 BH-RLC bearers.
  virtual bap_entity* get_bap_entity() { return nullptr; }

  /// \brief Binds a child/peer BAP address and BH RLC channel TX notifier for thread-safe cross-strand BAP TX dispatch.
  virtual void bind_bh_tx_target(du_ue_index_t        ue_index,
                                 bap_address_t        peer_addr,
                                 bh_rlc_channel_id_t  ch_id,
                                 bap_tx_pdu_notifier* tx_notif)
  {
    (void)ue_index;
    (void)peer_addr;
    (void)ch_id;
    (void)tx_notif;
  }

  /// \brief Unbinds and synchronizes deactivation of a specific BH RLC channel BAP TX target slot.
  virtual void unbind_bh_tx_target(du_ue_index_t ue_index, bh_rlc_channel_id_t ch_id)
  {
    (void)ue_index;
    (void)ch_id;
  }

  /// \brief Unbinds and deactivates all BH RLC channel BAP TX target slots belonging to ue_index.
  virtual void unbind_ue_bh_peers(du_ue_index_t ue_index) { (void)ue_index; }

  /// \brief Schedule task for a given UE.
  virtual void schedule_async_task(du_ue_index_t ue_index, async_task<void> task) = 0;
};

} // namespace odu
} // namespace ocudu
