// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "ocudu/bap/bap_routing_table.h"
#include <algorithm>

using namespace ocudu;

void bap_routing_table::configure_local_address(bap_address_t local_bap_addr) noexcept
{
  local_addr = local_bap_addr;
}

bool bap_routing_table::add_or_update_route(const bap_routing_id_t& id, bap_address_t next_hop_bap_addr) noexcept
{
  if (!id.is_valid() || !is_valid_bap_address(next_hop_bap_addr)) {
    return false;
  }
  const route_key_t key = to_key(id);
  auto              it  = routes.find(key);
  if (it != routes.end()) {
    it->second = next_hop_bap_addr;
    return true;
  }
  if (routes.size() >= routes.max_size()) {
    return false;
  }
  routes.emplace(key, next_hop_bap_addr);
  return true;
}

bool bap_routing_table::remove_route(const bap_routing_id_t& id) noexcept
{
  return routes.erase(to_key(id)) > 0U;
}

bool bap_routing_table::has_route(const bap_routing_id_t& id) const noexcept
{
  return routes.contains(to_key(id));
}

bool bap_routing_table::add_or_update_rewrite(const bap_hdr_rewrite_entry_t& entry) noexcept
{
  if (!entry.ingress.is_valid() || !entry.egress.is_valid()) {
    return false;
  }
  const route_key_t key = to_key(entry.ingress);
  auto              it  = rewrites.find(key);
  if (it != rewrites.end()) {
    it->second = entry;
    return true;
  }
  if (rewrites.size() >= rewrites.max_size()) {
    return false;
  }
  rewrites.emplace(key, entry);
  return true;
}

bool bap_routing_table::remove_rewrite(const bap_routing_id_t& ingress_id) noexcept
{
  return rewrites.erase(to_key(ingress_id)) > 0U;
}

bool bap_routing_table::mark_bh_link_down(bap_address_t peer_bap_addr) noexcept
{
  if (!is_valid_bap_address(peer_bap_addr)) {
    return false;
  }
  auto it = bh_link_up.find(peer_bap_addr);
  if (it != bh_link_up.end()) {
    it->second = false;
    return true;
  }
  if (bh_link_up.size() >= bh_link_up.max_size()) {
    return false;
  }
  bh_link_up.emplace(peer_bap_addr, false);
  return true;
}

bool bap_routing_table::mark_bh_link_up(bap_address_t peer_bap_addr) noexcept
{
  if (!is_valid_bap_address(peer_bap_addr)) {
    return false;
  }
  auto it = bh_link_up.find(peer_bap_addr);
  if (it != bh_link_up.end()) {
    it->second = true;
    return true;
  }
  if (bh_link_up.size() >= bh_link_up.max_size()) {
    return false;
  }
  bh_link_up.emplace(peer_bap_addr, true);
  return true;
}

bool bap_routing_table::is_bh_link_up(bap_address_t peer_bap_addr) const noexcept
{
  if (!is_valid_bap_address(peer_bap_addr)) {
    return false;
  }
  auto it = bh_link_up.find(peer_bap_addr);
  if (it == bh_link_up.cend()) {
    return true;
  }
  return it->second;
}

bool bap_routing_table::is_bh_link_up_atomic(bap_address_t                 peer_bap_addr,
                                             span<const std::atomic<bool>> link_up_flags) noexcept
{
  if (!is_valid_bap_address(peer_bap_addr)) {
    return false;
  }
  const size_t idx = peer_bap_addr.value();
  if (idx >= link_up_flags.size()) {
    return true;
  }
  return link_up_flags[idx].load(std::memory_order_acquire);
}

bool bap_routing_table::has_any_up_route_excluding(span<const bap_address_t> excluded_peers) const noexcept
{
  for (const auto& entry : routes) {
    const bap_address_t nh = entry.second;
    if (!is_bh_link_up(nh)) {
      continue;
    }
    const bool excluded = std::any_of(excluded_peers.begin(), excluded_peers.end(), [nh](bap_address_t p) {
      return p == nh;
    });
    if (!excluded) {
      return true;
    }
  }
  return false;
}

bool bap_routing_table::has_any_up_route_excluding(span<const bap_address_t>     excluded_peers,
                                                   span<const std::atomic<bool>> link_up_flags) const noexcept
{
  for (const auto& entry : routes) {
    const bap_address_t nh = entry.second;
    if (!is_bh_link_up_atomic(nh, link_up_flags)) {
      continue;
    }
    const bool excluded =
        std::any_of(excluded_peers.begin(), excluded_peers.end(), [nh](bap_address_t p) { return p == nh; });
    if (!excluded) {
      return true;
    }
  }
  return false;
}

bap_route_action_t bap_routing_table::resolve_rx_pdu(const bap_routing_id_t&      rx_id,
                                                     std::optional<bap_address_t> prior_hop) const noexcept
{
  bap_routing_id_t effective_id     = rx_id;
  bool             header_rewritten = false;
  bool             rel17_rewritten  = false;

  // 1. Rel-17 BAP Header Rewriting (TS 38.340 §5.2.1.2a).
  auto rw_it = rewrites.find(to_key(rx_id));
  if (rw_it != rewrites.cend()) {
    effective_id     = rw_it->second.egress;
    header_rewritten = true;
    rel17_rewritten  = true;
  }

  // 2. Local delivery check (TS 38.340 §5.2.1.2).
  if (is_valid_bap_address(local_addr) && effective_id.bap_address == local_addr) {
    return bap_route_action_t{
        bap_route_action_t::kind::local_delivery, local_addr, effective_id, header_rewritten, rel17_rewritten, false};
  }

  // 3. Primary route lookup.
  auto rt_it = routes.find(to_key(effective_id));
  if (rt_it != routes.cend() && is_bh_link_up(rt_it->second)) {
    return bap_route_action_t{
        bap_route_action_t::kind::forward, rt_it->second, effective_id, header_rewritten, rel17_rewritten, false};
  }

  // 4. Local fast rerouting (TS 38.340 §5.2.1.2) with 2-hop loop prevention (exclude prior_hop).
  // Routes flat_map is sorted by (bap_address, path_id), so the first matching UP entry has the lowest path_id.
  const route_key_t lower_key{effective_id.bap_address.value(), 0};
  for (auto it = routes.lower_bound(lower_key);
       it != routes.cend() && it->first.bap_address == effective_id.bap_address.value();
       ++it) {
    const bap_address_t candidate_nh = it->second;
    if (!is_bh_link_up(candidate_nh)) {
      continue;
    }
    if (prior_hop.has_value() && candidate_nh == *prior_hop) {
      continue;
    }
    bap_routing_id_t rerouted_id = from_key(it->first);
    return bap_route_action_t{
        bap_route_action_t::kind::forward, candidate_nh, rerouted_id, true, rel17_rewritten, true};
  }

  return bap_route_action_t{
      bap_route_action_t::kind::drop_no_route, INVALID_BAP_ADDRESS, effective_id, header_rewritten, rel17_rewritten, false};
}

bap_route_action_t bap_routing_table::resolve_rx_pdu(const bap_routing_id_t&      rx_id,
                                                     std::optional<bap_address_t> prior_hop,
                                                     span<const std::atomic<bool>> link_up_flags) const noexcept
{
  bap_routing_id_t effective_id     = rx_id;
  bool             header_rewritten = false;
  bool             rel17_rewritten  = false;

  auto rw_it = rewrites.find(to_key(rx_id));
  if (rw_it != rewrites.cend()) {
    effective_id     = rw_it->second.egress;
    header_rewritten = true;
    rel17_rewritten  = true;
  }

  if (is_valid_bap_address(local_addr) && effective_id.bap_address == local_addr) {
    return bap_route_action_t{
        bap_route_action_t::kind::local_delivery, local_addr, effective_id, header_rewritten, rel17_rewritten, false};
  }

  auto rt_it = routes.find(to_key(effective_id));
  if (rt_it != routes.cend() && is_bh_link_up_atomic(rt_it->second, link_up_flags)) {
    return bap_route_action_t{
        bap_route_action_t::kind::forward, rt_it->second, effective_id, header_rewritten, rel17_rewritten, false};
  }

  const route_key_t lower_key{effective_id.bap_address.value(), 0};
  for (auto it = routes.lower_bound(lower_key);
       it != routes.cend() && it->first.bap_address == effective_id.bap_address.value();
       ++it) {
    const bap_address_t candidate_nh = it->second;
    if (!is_bh_link_up_atomic(candidate_nh, link_up_flags)) {
      continue;
    }
    if (prior_hop.has_value() && candidate_nh == *prior_hop) {
      continue;
    }
    bap_routing_id_t rerouted_id = from_key(it->first);
    return bap_route_action_t{
        bap_route_action_t::kind::forward, candidate_nh, rerouted_id, true, rel17_rewritten, true};
  }

  return bap_route_action_t{
      bap_route_action_t::kind::drop_no_route, INVALID_BAP_ADDRESS, effective_id, header_rewritten, rel17_rewritten, false};
}

bap_route_action_t bap_routing_table::resolve_tx_pdu(const bap_routing_id_t& tx_id) const noexcept
{
  auto rt_it = routes.find(to_key(tx_id));
  if (rt_it != routes.cend() && is_bh_link_up(rt_it->second)) {
    return bap_route_action_t{bap_route_action_t::kind::forward, rt_it->second, tx_id, false, false, false};
  }

  const route_key_t lower_key{tx_id.bap_address.value(), 0};
  for (auto it = routes.lower_bound(lower_key);
       it != routes.cend() && it->first.bap_address == tx_id.bap_address.value();
       ++it) {
    if (!is_bh_link_up(it->second)) {
      continue;
    }
    return bap_route_action_t{bap_route_action_t::kind::forward, it->second, from_key(it->first), true, false, true};
  }

  return bap_route_action_t{bap_route_action_t::kind::drop_no_route, INVALID_BAP_ADDRESS, tx_id, false, false, false};
}

bap_route_action_t bap_routing_table::resolve_tx_pdu(const bap_routing_id_t&     tx_id,
                                                     span<const std::atomic<bool>> link_up_flags) const noexcept
{
  auto rt_it = routes.find(to_key(tx_id));
  if (rt_it != routes.cend() && is_bh_link_up_atomic(rt_it->second, link_up_flags)) {
    return bap_route_action_t{bap_route_action_t::kind::forward, rt_it->second, tx_id, false, false, false};
  }

  const route_key_t lower_key{tx_id.bap_address.value(), 0};
  for (auto it = routes.lower_bound(lower_key);
       it != routes.cend() && it->first.bap_address == tx_id.bap_address.value();
       ++it) {
    if (!is_bh_link_up_atomic(it->second, link_up_flags)) {
      continue;
    }
    return bap_route_action_t{bap_route_action_t::kind::forward, it->second, from_key(it->first), true, false, true};
  }

  return bap_route_action_t{bap_route_action_t::kind::drop_no_route, INVALID_BAP_ADDRESS, tx_id, false, false, false};
}

void bap_routing_table::clear() noexcept
{
  routes.clear();
  rewrites.clear();
  bh_link_up.clear();
}
