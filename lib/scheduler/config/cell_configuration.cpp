// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "cell_configuration.h"
#include "time_domain_mapper.h"
#include "ocudu/adt/format.h"
#include "ocudu/ran/band_helper.h"
#include "ocudu/ran/ntn_cell_params.h"
#include "ocudu/ran/resource_block.h"
#include "ocudu/scheduler/config/csi_helper.h"
#include "ocudu/scheduler/config/serving_cell_config_factory.h"

using namespace ocudu;

////////////////////////////////////////////////////////////////////////////////////////////////////////////////////////

cell_configuration::cell_configuration(const scheduler_expert_config&                  expert_cfg_,
                                       const sched_cell_configuration_request_message& msg,
                                       const sched_bwp_config&                         init_bwp_) :
  expert_cfg(expert_cfg_),
  params(msg.ran),
  cell_index(msg.cell_index),
  cell_group_index(msg.cell_group_index),
  rrm_policy_members(msg.rrm_policy_members),
  max_nof_ue_contexts(msg.max_nof_ue_contexts),
  // Derived parameters.
  nof_dl_prbs(
      get_max_Nprb(params.dl_carrier.carrier_bw, scs_common(), band_helper::get_freq_range(params.dl_carrier.band))),
  nof_ul_prbs(
      get_max_Nprb(params.ul_carrier.carrier_bw, scs_common(), band_helper::get_freq_range(params.ul_carrier.band))),
  nof_slots_per_frame(get_nof_slots_per_subframe(scs_common()) * NOF_SUBFRAMES_PER_FRAME),
  csi_report_trigger_size(
      params.init_bwp.csi.has_value() ? csi_helper::get_csi_report_trigger_size(*params.init_bwp.csi) : 0),
  init_bwp(init_bwp_),
  // NTN parameters.
  ntn_cs_koffset(get_ntn_cs_koffset_slots(params.ntn_params, scs_common())),
  ntn_k_mac_slots(get_ntn_k_mac_slots(params.ntn_params, scs_common())),
  ntn_ref_location_ul_ta(get_ref_location_ul_ta(params.ntn_params))
{
  // Initialize BWP resources.
  bwp_res.emplace(to_bwp_id(0), params, msg.rrm, to_bwp_id(0));

  if (is_tdd()) {
    // Cache list of DL and UL slots in case of TDD
    const unsigned tdd_period_slots = nof_slots_per_tdd_period(*params.tdd_cfg);
    dl_symbols_per_slot_lst.resize(tdd_period_slots);
    ul_symbols_per_slot_lst.resize(tdd_period_slots);
    for (unsigned slot_period_idx = 0; slot_period_idx < dl_symbols_per_slot_lst.size(); ++slot_period_idx) {
      dl_symbols_per_slot_lst[slot_period_idx] =
          get_active_tdd_dl_symbols(
              *params.tdd_cfg, slot_period_idx, params.dl_cfg_common.init_dl_bwp.generic_params.cp)
              .length();
      ul_symbols_per_slot_lst[slot_period_idx] =
          get_active_tdd_ul_symbols(
              *params.tdd_cfg, slot_period_idx, params.ul_cfg_common.init_ul_bwp.generic_params.cp)
              .length();
    }
  }

  if (msg.iab_hsna_cfg.has_value()) {
    update_iab_hsna_config(*msg.iab_hsna_cfg);
  }
}

void cell_configuration::update_iab_hsna_config(const sched_cell_iab_hsna_update& update)
{
  iab_hsna_cfg = update;
}

static bool eval_iab_hsna_res(iab_hsna_resource_type           res,
                              bool                             is_dl,
                              const sched_cell_iab_hsna_update& cfg)
{
  switch (res) {
    case iab_hsna_resource_type::hard:
      return true;
    case iab_hsna_resource_type::not_available:
      return false;
    case iab_hsna_resource_type::soft_ia:
      return cfg.dci_2_5_cfg.enabled ? (cfg.dci_2_5_cfg.active_ai_index != 0) : true;
    case iab_hsna_resource_type::soft: {
      if (not cfg.dci_2_5_cfg.enabled) {
        return not cfg.enforce_strict_soft_dci_2_5;
      }
      switch (cfg.dci_2_5_cfg.active_ai_index) {
        case 0:
          // All Soft -> NA.
          return false;
        case 1:
          // All Soft -> IA.
          return true;
        case 2:
          // Soft DL -> IA, Soft UL -> NA.
          return is_dl;
        case 3:
          // Soft UL -> IA, Soft DL -> NA.
          return not is_dl;
        default:
          return true;
      }
    }
  }
  return true;
}

bool cell_configuration::is_iab_dl_slot_available(slot_point sl) const
{
  if (not iab_hsna_cfg.enabled or iab_hsna_cfg.slots.empty()) {
    return true;
  }
  const unsigned period =
      iab_hsna_cfg.period_slots > 0
          ? std::min<unsigned>(iab_hsna_cfg.period_slots, static_cast<unsigned>(iab_hsna_cfg.slots.size()))
          : static_cast<unsigned>(iab_hsna_cfg.slots.size());
  if (period == 0) {
    return true;
  }
  const size_t                idx      = sl.count() % period;
  const iab_hsna_slot_config& slot_cfg = iab_hsna_cfg.slots[idx];
  const iab_hsna_resource_type res =
      is_dl_enabled(sl) ? slot_cfg.dl : (get_nof_ul_symbol_per_slot(sl) == 0 ? slot_cfg.flex : slot_cfg.dl);
  return eval_iab_hsna_res(res, true, iab_hsna_cfg);
}

bool cell_configuration::is_iab_ul_slot_available(slot_point sl) const
{
  if (not iab_hsna_cfg.enabled or iab_hsna_cfg.slots.empty()) {
    return true;
  }
  const unsigned period =
      iab_hsna_cfg.period_slots > 0
          ? std::min<unsigned>(iab_hsna_cfg.period_slots, static_cast<unsigned>(iab_hsna_cfg.slots.size()))
          : static_cast<unsigned>(iab_hsna_cfg.slots.size());
  if (period == 0) {
    return true;
  }
  const size_t                idx      = sl.count() % period;
  const iab_hsna_slot_config& slot_cfg = iab_hsna_cfg.slots[idx];
  const iab_hsna_resource_type res =
      is_ul_enabled(sl) ? slot_cfg.ul : (get_nof_dl_symbol_per_slot(sl) == 0 ? slot_cfg.flex : slot_cfg.ul);
  return eval_iab_hsna_res(res, false, iab_hsna_cfg);
}

bool cell_configuration::is_iab_switching_slot(slot_point sl) const
{
  if (is_dl_enabled(sl) and is_ul_enabled(sl)) {
    return true;
  }
  if (iab_hsna_cfg.enabled and not iab_hsna_cfg.slots.empty()) {
    const slot_point prev_sl = sl - 1;
    const slot_point next_sl = sl + 1;
    if ((is_iab_dl_slot_available(sl) and not is_iab_dl_slot_available(next_sl)) or
        (is_iab_ul_slot_available(sl) and not is_iab_ul_slot_available(prev_sl))) {
      return true;
    }
  }
  return false;
}
