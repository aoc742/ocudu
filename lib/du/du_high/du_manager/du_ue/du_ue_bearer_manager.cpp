// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "du_ue_bearer_manager.h"

using namespace ocudu;
using namespace odu;

du_ue_srb& du_ue_bearer_manager::add_srb(srb_id_t srb_id)
{
  ocudu_assert(not srbs().contains(srb_id), "SRB-Id={} already exists", srb_id);
  srbs_.emplace(srb_id);
  srbs_[srb_id].srb_id = srb_id;
  return srbs_[srb_id];
}

void du_ue_bearer_manager::add_drb(std::unique_ptr<du_ue_drb> drb)
{
  ocudu_assert(drbs().count(drb->drb_id) == 0, "DRB-Id={} already exists", drb->drb_id);
  drbs_.emplace(drb->drb_id, std::move(drb));
}

std::unique_ptr<du_ue_drb> du_ue_bearer_manager::remove_drb(drb_id_t drb_id)
{
  ocudu_assert(drbs().count(drb_id) > 0, "DRB-Id={} does not exist", drb_id);
  std::unique_ptr<du_ue_drb> drb = std::move(drbs_.at(drb_id));
  drbs_.erase(drb_id);
  return drb;
}

std::optional<lcid_t> du_ue_bearer_manager::allocate_lcid() const
{
  static_vector<lcid_t, MAX_NOF_DRBS> used_lcids;
  for (const auto& drb : drbs()) {
    used_lcids.push_back(drb.second->lcid);
  }
  std::sort(used_lcids.begin(), used_lcids.end());
  if (used_lcids.empty() or used_lcids[0] > LCID_MIN_DRB) {
    return LCID_MIN_DRB;
  }
  auto it = std::adjacent_find(used_lcids.begin(), used_lcids.end(), [](lcid_t l, lcid_t r) { return l + 1 < r; });
  if (it == used_lcids.end()) {
    // no gaps found. Use the last value + 1.
    --it;
  }
  // beginning of the gap + 1.
  lcid_t lcid = uint_to_lcid(static_cast<unsigned>(*it) + 1U);
  if (lcid > LCID_MAX_DRB) {
    return {};
  }
  return lcid;
}

void du_ue_bearer_manager::add_bh_rlc_ch(std::unique_ptr<du_ue_bh_rlc_ch> ch)
{
  ocudu_assert(ch != nullptr, "Null BH RLC channel");
  ocudu_assert(bh_rlc_chs_.count(ch->bh_ch_id) == 0, "BH-RLC-Ch={} already exists", ch->bh_ch_id);
  bh_rlc_chs_.emplace(ch->bh_ch_id, std::move(ch));
}

std::unique_ptr<du_ue_bh_rlc_ch> du_ue_bearer_manager::remove_bh_rlc_ch(bh_rlc_channel_id_t bh_ch_id)
{
  ocudu_assert(bh_rlc_chs_.count(bh_ch_id) > 0, "BH-RLC-Ch={} does not exist", bh_ch_id);
  std::unique_ptr<du_ue_bh_rlc_ch> ch = std::move(bh_rlc_chs_.at(bh_ch_id));
  bh_rlc_chs_.erase(bh_ch_id);
  return ch;
}

du_ue_bh_rlc_ch* du_ue_bearer_manager::find_bh_rlc_ch(bh_rlc_channel_id_t bh_ch_id) const
{
  auto it = bh_rlc_chs_.find(bh_ch_id);
  return it != bh_rlc_chs_.end() ? it->second.get() : nullptr;
}

std::optional<ext_lcid_t> du_ue_bearer_manager::allocate_bh_elcid() const
{
  static_vector<uint32_t, MAX_BH_RLC_CHS_PER_UE> used;
  for (const auto& [ch_id, ch] : bh_rlc_chs_) {
    if (not used.full()) {
      used.push_back(ch->lcid.value());
    }
  }
  std::sort(used.begin(), used.end());
  if (used.empty() or used[0] > MIN_BH_EXT_LCID) {
    return ext_lcid_t{MIN_BH_EXT_LCID};
  }
  auto     it       = std::adjacent_find(used.begin(), used.end(), [](uint32_t l, uint32_t r) { return l + 1 < r; });
  uint32_t next_val = (it == used.end()) ? (used.back() + 1U) : (*it + 1U);
  if (next_val > MAX_BH_EXT_LCID) {
    return std::nullopt;
  }
  return ext_lcid_t{next_val};
}
