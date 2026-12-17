// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/adt/span.h"
#include "ocudu/adt/static_flat_map.h"
#include "ocudu/bap/bap_types.h"
#include <atomic>
#include <optional>

namespace ocudu {

/// Entry in the BAP Routing Table (TS 38.340 §5.2.1.1).
struct bap_routing_entry_t {
  bap_routing_id_t routing_id;
  bap_address_t    next_hop = INVALID_BAP_ADDRESS;
};

/// Rel-17 BAP Header Rewriting entry (TS 38.340 §5.2.1.2a).
struct bap_hdr_rewrite_entry_t {
  bap_routing_id_t ingress;
  bap_routing_id_t egress;
  bool             non_f1_terminating = false;
};

/// Outcome of BAP routing resolution for RX or TX PDUs.
struct bap_route_action_t {
  enum class kind : uint8_t { local_delivery = 0, forward, drop_no_route };

  kind             type = kind::drop_no_route;
  bap_address_t    next_hop = INVALID_BAP_ADDRESS;
  bap_routing_id_t effective_routing_id{};
  bool             header_rewritten = false;
  bool             rel17_rewritten  = false;
  bool             rerouted         = false;
};

/// \brief Zero-alloc BAP Routing Table supporting TS 38.340 §5.2.1.1, §5.2.1.2 (fast reroute), and §5.2.1.2a
/// (Rel-17 header rewriting).
class bap_routing_table
{
public:
  /// Configures the local BAP Address of this node.
  void configure_local_address(bap_address_t local_bap_addr) noexcept;

  bap_address_t local_address() const noexcept { return local_addr; }

  /// Inserts or updates a routing entry. Returns false if routing_id is invalid, next_hop is invalid, or table is full.
  bool add_or_update_route(const bap_routing_id_t& id, bap_address_t next_hop_bap_addr) noexcept;

  /// Removes a routing entry. Returns true if an entry was removed.
  bool remove_route(const bap_routing_id_t& id) noexcept;

  /// Returns true if an explicit entry exists for id.
  bool has_route(const bap_routing_id_t& id) const noexcept;

  /// Inserts or updates a Rel-17 header rewriting entry. Returns false if invalid or table is full.
  bool add_or_update_rewrite(const bap_hdr_rewrite_entry_t& entry) noexcept;

  /// Removes a Rel-17 header rewriting entry. Returns true if removed.
  bool remove_rewrite(const bap_routing_id_t& ingress_id) noexcept;

  /// Marks the BH link to peer_bap_addr as down (e.g., on BH RLF).
  bool mark_bh_link_down(bap_address_t peer_bap_addr) noexcept;

  /// Marks the BH link to peer_bap_addr as up (e.g., on BH RLF recovery).
  bool mark_bh_link_up(bap_address_t peer_bap_addr) noexcept;

  /// Returns true if peer_bap_addr is not marked down (untracked peers default to UP).
  bool is_bh_link_up(bap_address_t peer_bap_addr) const noexcept;

  /// Returns true if any routing entry has an UP next-hop that is not in excluded_peers.
  bool has_any_up_route_excluding(span<const bap_address_t> excluded_peers) const noexcept;
  bool has_any_up_route_excluding(span<const bap_address_t>        excluded_peers,
                                  span<const std::atomic<bool>>    link_up_flags) const noexcept;

  /// Resolves an incoming BAP Data PDU (TS 38.340 §5.2.1.2 & §5.2.1.2a).
  /// Applies Rel-17 header rewriting first, checks local delivery, checks primary route, and performs
  /// 2-hop loop-free fast rerouting (excluding prior_hop) if the primary link is down or absent.
  bap_route_action_t resolve_rx_pdu(const bap_routing_id_t&      rx_id,
                                    std::optional<bap_address_t> prior_hop = std::nullopt) const noexcept;
  bap_route_action_t resolve_rx_pdu(const bap_routing_id_t&      rx_id,
                                    std::optional<bap_address_t> prior_hop,
                                    span<const std::atomic<bool>> link_up_flags) const noexcept;

  /// Resolves an outgoing (locally originated) BAP Data PDU.
  bap_route_action_t resolve_tx_pdu(const bap_routing_id_t& tx_id) const noexcept;
  bap_route_action_t resolve_tx_pdu(const bap_routing_id_t&     tx_id,
                                    span<const std::atomic<bool>> link_up_flags) const noexcept;

  static bool is_bh_link_up_atomic(bap_address_t peer_bap_addr, span<const std::atomic<bool>> link_up_flags) noexcept;

  size_t num_routes() const noexcept { return routes.size(); }
  size_t num_rewrites() const noexcept { return rewrites.size(); }

  void clear() noexcept;

private:
  struct route_key_t {
    uint16_t bap_address;
    uint16_t path_id;

    friend constexpr bool operator<(const route_key_t& lhs, const route_key_t& rhs) noexcept
    {
      if (lhs.bap_address != rhs.bap_address) {
        return lhs.bap_address < rhs.bap_address;
      }
      return lhs.path_id < rhs.path_id;
    }
  };

  static constexpr route_key_t to_key(const bap_routing_id_t& id) noexcept
  {
    return route_key_t{id.bap_address.value(), id.path_id.value()};
  }

  static constexpr bap_routing_id_t from_key(const route_key_t& key) noexcept
  {
    return bap_routing_id_t{bap_address_t{key.bap_address}, bap_path_id_t{key.path_id}};
  }

  bap_address_t                                                    local_addr = INVALID_BAP_ADDRESS;
  static_flat_map<route_key_t, bap_address_t, BAP_MAX_ROUTING_ENTRIES> routes;
  static_flat_map<route_key_t, bap_hdr_rewrite_entry_t, BAP_MAX_REWRITE_ENTRIES> rewrites;
  static_flat_map<bap_address_t, bool, BAP_MAX_ROUTING_ENTRIES>    bh_link_up;
};

} // namespace ocudu
