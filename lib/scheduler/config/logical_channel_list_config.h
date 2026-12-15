// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "config_ptr.h"
#include "ocudu/scheduler/config/logical_channel_config.h"
#include <algorithm>
#include <array>
#include <utility>

namespace ocudu {

/// Pointer to managed logical channel configuration.
using logical_channel_config_ptr = config_ptr<logical_channel_config>;

/// Pointer to managed backhaul RLC logical channel configuration.
using bh_logical_channel_config_ptr = config_ptr<bh_logical_channel_config>;

/// \brief List of configured logical channels for a given UE.
///
/// This class provides several lookup mechanisms to facilitate scheduling.
class logical_channel_config_list
{
public:
  using value_type     = config_ptr<logical_channel_config>;
  using iterator       = std::vector<config_ptr<logical_channel_config>>::iterator;
  using const_iterator = std::vector<config_ptr<logical_channel_config>>::const_iterator;

  logical_channel_config_list() = default;
  logical_channel_config_list(std::vector<config_ptr<logical_channel_config>>    lc_list_,
                              std::vector<config_ptr<bh_logical_channel_config>> bh_lc_list_ = {}) :
    lc_list(std::move(lc_list_)), bh_lc_list(std::move(bh_lc_list_))
  {
    if (not lc_list.empty()) {
      ocudu_sanity_check(std::is_sorted(lc_list.begin(),
                                        lc_list.end(),
                                        [](const auto& lhs, const auto& rhs) { return lhs->lcid < rhs->lcid; }),
                         "Configured logical channels must be sorted by LCID.");
      ocudu_sanity_check(std::adjacent_find(lc_list.begin(),
                                            lc_list.end(),
                                            [](const auto& lhs, const auto& rhs) { return lhs->lcid == rhs->lcid; }) ==
                             lc_list.end(),
                         "Configured logical channels must have unique LCIDs.");

      // Build lookup LCID -> LC configuration.
      lcid_t max_lcid = lc_list.back()->lcid;
      lcid_to_lc_cfg_lookup.resize(max_lcid + 1, INVALID_LCID);
      for (unsigned i = 0, e = lc_list.size(); i != e; ++i) {
        lcid_to_lc_cfg_lookup[lc_list[i]->lcid] = i;
      }

      // Build list of LCG-IDs.
      auto max_lcg_it = std::max_element(lc_list.begin(), lc_list.end(), [](const auto& lhs, const auto& rhs) {
        return lhs->lc_group < rhs->lc_group;
      });
      lcg_id_map.resize((*max_lcg_it)->lc_group + 1, false);
      for (unsigned i = 0, e = lc_list.size(); i != e; ++i) {
        lcg_id_map[lc_list[i]->lc_group] = true;
      }
    }

    if (not bh_lc_list.empty()) {
      ocudu_sanity_check(std::is_sorted(bh_lc_list.begin(),
                                        bh_lc_list.end(),
                                        [](const auto& lhs, const auto& rhs) { return lhs->lcid < rhs->lcid; }),
                         "Configured BH logical channels must be sorted by eLCID.");
      ocudu_sanity_check(std::adjacent_find(bh_lc_list.begin(),
                                            bh_lc_list.end(),
                                            [](const auto& lhs, const auto& rhs) { return lhs->lcid == rhs->lcid; }) ==
                             bh_lc_list.end(),
                         "Configured BH logical channels must have unique eLCIDs.");

      bh_lcid_to_cfg_lookup.reserve(bh_lc_list.size());
      for (unsigned i = 0, e = bh_lc_list.size(); i != e; ++i) {
        bh_lcid_to_cfg_lookup.emplace_back(bh_lc_list[i]->lcid, i);
        ext_lcg_id_map[bh_lc_list[i]->lc_group.value()] = true;
      }
    }
  }

  /// List of logical channels ordered by LCID.
  span<const config_ptr<logical_channel_config>> logical_channels() const { return lc_list; }

  /// List of configured IAB BH RLC logical channels ordered by eLCID.
  span<const config_ptr<bh_logical_channel_config>> bh_logical_channels() const { return bh_lc_list; }

  /// Checks whether the LCID is present in the list.
  bool contains(lcid_t lcid) const
  {
    return lcid < lcid_to_lc_cfg_lookup.size() and lcid_to_lc_cfg_lookup[lcid] != INVALID_LCID;
  }

  /// Checks whether the BH eLCID is present in the list.
  bool contains(ext_lcid_t lcid) const
  {
    auto it = std::lower_bound(bh_lcid_to_cfg_lookup.begin(),
                               bh_lcid_to_cfg_lookup.end(),
                               lcid,
                               [](const auto& lhs, ext_lcid_t rhs) { return lhs.first < rhs; });
    return it != bh_lcid_to_cfg_lookup.end() and it->first == lcid;
  }

  /// Retrieve logical channel configuration for a given LCID.
  logical_channel_config_ptr operator[](lcid_t lcid) const { return lc_list[lcid_to_lc_cfg_lookup[lcid]]; }

  /// Retrieve BH logical channel configuration for a given eLCID.
  bh_logical_channel_config_ptr operator[](ext_lcid_t lcid) const
  {
    auto it = std::lower_bound(bh_lcid_to_cfg_lookup.begin(),
                               bh_lcid_to_cfg_lookup.end(),
                               lcid,
                               [](const auto& lhs, ext_lcid_t rhs) { return lhs.first < rhs; });
    ocudu_assert(it != bh_lcid_to_cfg_lookup.end() and it->first == lcid, "Invalid BH eLCID={}", lcid);
    return bh_lc_list[it->second];
  }

  /// Checks whether the LCG-ID is present in the list.
  bool contains(lcg_id_t lcg_id) const { return lcg_id < lcg_id_map.size() and lcg_id_map[lcg_id]; }

  /// Checks whether the extended LCG-ID is present in the BH logical channel list.
  bool contains(ext_lcg_id_t lcg_id) const { return ext_lcg_id_map[lcg_id.value()]; }

  /// Number of configured legacy logical channels.
  size_t size() const { return lc_list.size(); }

  /// Comparison of logical channel config lists.
  bool operator==(const logical_channel_config_list& rhs) const
  {
    return lc_list == rhs.lc_list and bh_lc_list == rhs.bh_lc_list;
  }
  bool operator!=(const logical_channel_config_list& rhs) const { return not(*this == rhs); }

  /// Iterate through list of logical channels.
  iterator       begin() { return lc_list.begin(); }
  const_iterator begin() const { return lc_list.begin(); }
  iterator       end() { return lc_list.end(); }
  const_iterator end() const { return lc_list.end(); }

private:
  // List of logical channel configurations.
  std::vector<config_ptr<logical_channel_config>> lc_list;

  // List of IAB Backhaul RLC logical channel configurations.
  std::vector<config_ptr<bh_logical_channel_config>> bh_lc_list;

  // Lookup of LCID to LC config.
  std::vector<unsigned> lcid_to_lc_cfg_lookup;

  // Sparse sorted lookup of BH eLCID to BH LC config index.
  std::vector<std::pair<ext_lcid_t, unsigned>> bh_lcid_to_cfg_lookup;

  // Lookup of LCG-ID to list of LC configs.
  std::vector<bool> lcg_id_map;

  // Lookup of Extended LCG-ID (0..255) presence across BH LC configs.
  std::array<bool, MAX_NOF_IAB_LCGS> ext_lcg_id_map{};
};

/// Pointer to managed list of logical channel configurations.
using logical_channel_config_list_ptr = config_ptr<logical_channel_config_list>;

} // namespace ocudu
