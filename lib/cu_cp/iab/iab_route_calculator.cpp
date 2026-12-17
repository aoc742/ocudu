// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "iab_route_calculator.h"
#include <algorithm>
#include <bitset>
#include <limits>
#include <queue>
#include <set>
#include <tuple>
#include <unordered_map>
#include <unordered_set>

using namespace ocudu;
using namespace ocucp;

namespace {

struct adj_edge {
  uint16_t neighbor_bap = 0;
  uint32_t metric       = 1;
  uint16_t bh_rlc_ch    = 1;
};

using adj_map_t = std::map<uint16_t, std::vector<adj_edge>>;

constexpr uint32_t edge_key(uint16_t u, uint16_t v)
{
  const uint16_t a = std::min(u, v);
  const uint16_t b = std::max(u, v);
  return (static_cast<uint32_t>(a) << 16U) | static_cast<uint32_t>(b);
}

struct dijkstra_result {
  bool                  found        = false;
  uint32_t              total_metric = 0;
  std::vector<uint16_t> hops;
};

dijkstra_result run_cycle_free_dijkstra(const adj_map_t&                   adj,
                                        uint16_t                           src,
                                        uint16_t                           dst,
                                        const std::bitset<1024>&           blocked_nodes,
                                        const std::unordered_set<uint32_t>& blocked_edges)
{
  if (src == dst) {
    return {true, 0U, {src}};
  }
  if (blocked_nodes.test(src) or blocked_nodes.test(dst)) {
    return {};
  }

  struct pq_state {
    uint32_t              cost = 0;
    size_t                hops = 0;
    std::vector<uint16_t> path;

    bool operator>(const pq_state& other) const
    {
      if (cost != other.cost) {
        return cost > other.cost;
      }
      if (hops != other.hops) {
        return hops > other.hops;
      }
      return path > other.path;
    }
  };

  std::priority_queue<pq_state, std::vector<pq_state>, std::greater<pq_state>> pq;
  std::unordered_map<uint16_t, std::tuple<uint32_t, size_t, std::vector<uint16_t>>> best;

  pq.push({0U, 0U, {src}});
  best.emplace(src, std::make_tuple(0U, 0U, std::vector<uint16_t>{src}));

  while (not pq.empty()) {
    pq_state cur = pq.top();
    pq.pop();

    const uint16_t u = cur.path.back();
    if (u == dst) {
      return {true, cur.cost, std::move(cur.path)};
    }

    if (auto b_it = best.find(u); b_it != best.end()) {
      if (std::tie(cur.cost, cur.hops, cur.path) > b_it->second) {
        continue;
      }
    }

    auto adj_it = adj.find(u);
    if (adj_it == adj.end()) {
      continue;
    }

    // Track visited nodes in this simple path to guarantee strict cycle freedom.
    std::bitset<1024> path_visited = blocked_nodes;
    for (uint16_t node : cur.path) {
      path_visited.set(node);
    }

    for (const adj_edge& e : adj_it->second) {
      const uint16_t v = e.neighbor_bap;
      if (v >= 1024U or path_visited.test(v)) {
        continue;
      }
      if (blocked_edges.count(edge_key(u, v)) != 0U) {
        continue;
      }

      const uint32_t        next_cost = cur.cost + e.metric;
      const size_t          next_hops = cur.hops + 1U;
      std::vector<uint16_t> next_path = cur.path;
      next_path.push_back(v);

      auto next_tuple = std::make_tuple(next_cost, next_hops, next_path);
      auto v_it       = best.find(v);
      if (v_it == best.end() or next_tuple < v_it->second) {
        best[v] = next_tuple;
        pq.push({next_cost, next_hops, std::move(next_path)});
      }
    }
  }

  return {};
}

uint32_t lookup_edge_metric(const adj_map_t& adj, uint16_t u, uint16_t v)
{
  auto it = adj.find(u);
  if (it != adj.end()) {
    for (const adj_edge& e : it->second) {
      if (e.neighbor_bap == v) {
        return e.metric;
      }
    }
  }
  return 1U;
}

uint16_t lookup_edge_ch(const adj_map_t& adj, uint16_t u, uint16_t v)
{
  auto it = adj.find(u);
  if (it != adj.end()) {
    for (const adj_edge& e : it->second) {
      if (e.neighbor_bap == v) {
        return e.bh_rlc_ch;
      }
    }
  }
  return 1U;
}

bool ip_addr_equal(const f1ap_iab_tnl_address& a, const f1ap_iab_tnl_address& b)
{
  if (a.type != b.type) {
    return false;
  }
  switch (a.type) {
    case f1ap_iab_tnl_address::addr_type::ipv4:
      return a.ipv4_addr == b.ipv4_addr;
    case f1ap_iab_tnl_address::addr_type::ipv6:
      return a.ipv6_addr == b.ipv6_addr;
    case f1ap_iab_tnl_address::addr_type::ipv6_prefix:
      return a.ipv6_prefix == b.ipv6_prefix;
  }
  return false;
}

bool bh_info_equal(const f1ap_bh_info& a, const f1ap_bh_info& b)
{
  if (a.bap_routing_id.has_value() != b.bap_routing_id.has_value()) {
    return false;
  }
  if (a.bap_routing_id.has_value() and
      (a.bap_routing_id->bap_address != b.bap_routing_id->bap_address or
       a.bap_routing_id->bap_path_id != b.bap_routing_id->bap_path_id)) {
    return false;
  }
  if (a.non_f1_terminating_topology_ind != b.non_f1_terminating_topology_ind) {
    return false;
  }
  if (a.egress_bh_rlc_ch_list.size() != b.egress_bh_rlc_ch_list.size()) {
    return false;
  }
  for (size_t i = 0; i != a.egress_bh_rlc_ch_list.size(); ++i) {
    if (a.egress_bh_rlc_ch_list[i].next_hop_bap_address != b.egress_bh_rlc_ch_list[i].next_hop_bap_address or
        a.egress_bh_rlc_ch_list[i].bh_rlc_ch_id != b.egress_bh_rlc_ch_list[i].bh_rlc_ch_id) {
      return false;
    }
  }
  return true;
}

bool ip_to_l2_semantic_equal(const f1ap_ip_to_layer2_traffic_mapping_item& a,
                             const f1ap_ip_to_layer2_traffic_mapping_item& b)
{
  return ip_addr_equal(a.dest_iab_tnl_address, b.dest_iab_tnl_address) and a.dscp_list == b.dscp_list and
         a.ipv6_flow_label == b.ipv6_flow_label and bh_info_equal(a.bh_info, b.bh_info);
}

bool bh_rlc_map_semantic_equal(const f1ap_bap_layer_bh_rlc_ch_mapping_item& a,
                               const f1ap_bap_layer_bh_rlc_ch_mapping_item& b)
{
  return a.prior_hop_bap_address == b.prior_hop_bap_address and a.ingress_bh_rlc_ch_id == b.ingress_bh_rlc_ch_id and
         a.next_hop_bap_address == b.next_hop_bap_address and a.egress_bh_rlc_ch_id == b.egress_bh_rlc_ch_id;
}

bool bap_hdr_rewrite_semantic_equal(const f1ap_bap_hdr_rewriting_added_item& a,
                                    const f1ap_bap_hdr_rewriting_added_item& b)
{
  return a.ingress_routing_id.bap_address == b.ingress_routing_id.bap_address and
         a.ingress_routing_id.bap_path_id == b.ingress_routing_id.bap_path_id and
         a.egress_routing_id.bap_address == b.egress_routing_id.bap_address and
         a.egress_routing_id.bap_path_id == b.egress_routing_id.bap_path_id and
         a.non_f1_terminating_topology_ind == b.non_f1_terminating_topology_ind;
}

uint32_t allocate_next_map_idx(std::unordered_set<uint32_t>& used_idxs, uint32_t& cursor)
{
  while (cursor == 0U or used_idxs.count(cursor) != 0U) {
    cursor = (cursor >= 0x3ffffffU) ? 1U : (cursor + 1U);
  }
  const uint32_t allocated = cursor;
  used_idxs.insert(allocated);
  cursor = (cursor >= 0x3ffffffU) ? 1U : (cursor + 1U);
  return allocated;
}

} // namespace

iab_route_calculation_result iab_route_calculator::calculate(const iab_topology_snapshot& snapshot,
                                                             uint16_t                     max_paths_per_pair)
{
  iab_route_calculation_result result;
  const uint16_t               k_limit = std::clamp<uint16_t>(max_paths_per_pair, 1U, IAB_MAX_PATHS_PER_PAIR);

  std::map<uint16_t, iab_node_record> active_nodes;
  for (const iab_node_record& node : snapshot.nodes) {
    if (node.is_integrated and node.bap_address >= 1U and node.bap_address < 1024U) {
      active_nodes.emplace(node.bap_address, node);
    }
  }

  adj_map_t adj;
  for (const iab_bh_link& link : snapshot.active_links) {
    if (not link.active or link.parent_bap_addr == link.child_bap_addr) {
      continue;
    }
    if (active_nodes.count(link.parent_bap_addr) == 0U or active_nodes.count(link.child_bap_addr) == 0U) {
      continue;
    }
    const uint32_t m = std::max<uint32_t>(1U, link.metric);

    auto upsert_edge = [&](uint16_t u, uint16_t v) {
      auto& vec = adj[u];
      for (auto& existing : vec) {
        if (existing.neighbor_bap == v) {
          if (m < existing.metric) {
            existing.metric    = m;
            existing.bh_rlc_ch = link.default_bh_rlc_ch;
          }
          return;
        }
      }
      vec.push_back({v, m, link.default_bh_rlc_ch});
    };
    upsert_edge(link.parent_bap_addr, link.child_bap_addr);
    upsert_edge(link.child_bap_addr, link.parent_bap_addr);
  }

  for (auto& [u, edges] : adj) {
    (void)u;
    std::sort(edges.begin(), edges.end(), [](const adj_edge& a, const adj_edge& b) {
      return a.neighbor_bap < b.neighbor_bap;
    });
  }

  for (const auto& [bap, node] : active_nodes) {
    iab_node_routing_plan& plan = result.node_plans[bap];
    plan.bap_address            = bap;
    plan.du_index               = node.du_index;
    plan.bap_mapping_capable    = node.bap_mapping_capable;
  }

  // Synthesize cycle-free primary (path_id=0) + Yen/disjoint backup paths (path_id=1..K-1) per (src, dst).
  for (const auto& [src, src_node] : active_nodes) {
    (void)src_node;
    for (const auto& [dst, dst_node] : active_nodes) {
      (void)dst_node;
      if (src == dst) {
        continue;
      }

      std::vector<iab_computed_path> selected;
      std::set<std::vector<uint16_t>> selected_seqs;

      const dijkstra_result primary = run_cycle_free_dijkstra(adj, src, dst, std::bitset<1024>{}, {});
      if (not primary.found) {
        continue;
      }
      selected.push_back({0U, primary.hops, primary.total_metric});
      selected_seqs.insert(primary.hops);

      for (uint16_t path_id = 1U; path_id < k_limit; ++path_id) {
        std::unordered_set<uint32_t> used_edges;
        std::bitset<1024>            used_transit_nodes;
        for (const iab_computed_path& prev : selected) {
          for (size_t i = 0; i + 1U < prev.hops.size(); ++i) {
            used_edges.insert(edge_key(prev.hops[i], prev.hops[i + 1U]));
            if (i > 0U) {
              used_transit_nodes.set(prev.hops[i]);
            }
          }
        }

        struct cand_path {
          size_t                shared_edges   = 0;
          size_t                shared_nodes   = 0;
          uint32_t              total_metric   = 0;
          size_t                hop_count      = 0;
          std::vector<uint16_t> hops;

          bool operator<(const cand_path& o) const
          {
            return std::tie(shared_edges, shared_nodes, total_metric, hop_count, hops) <
                   std::tie(o.shared_edges, o.shared_nodes, o.total_metric, o.hop_count, o.hops);
          }
        };

        std::vector<cand_path> candidates;
        auto                   consider_candidate = [&](std::vector<uint16_t> hops, uint32_t metric) {
          if (hops.size() < 2U or selected_seqs.count(hops) != 0U) {
            return;
          }
          // Verify cycle-free invariant defensively.
          std::bitset<1024> seen;
          for (uint16_t h : hops) {
            if (h >= 1024U or seen.test(h)) {
              return;
            }
            seen.set(h);
          }
          size_t overlap_edges = 0U;
          size_t overlap_nodes = 0U;
          for (size_t i = 0; i + 1U < hops.size(); ++i) {
            if (used_edges.count(edge_key(hops[i], hops[i + 1U])) != 0U) {
              ++overlap_edges;
            }
            if (i > 0U and used_transit_nodes.test(hops[i])) {
              ++overlap_nodes;
            }
          }
          candidates.push_back({overlap_edges, overlap_nodes, metric, hops.size() - 1U, std::move(hops)});
        };

        // 1) Try fully link- and node-disjoint path first.
        {
          const dijkstra_result disj = run_cycle_free_dijkstra(adj, src, dst, used_transit_nodes, used_edges);
          if (disj.found) {
            consider_candidate(disj.hops, disj.total_metric);
          }
        }

        // 2) Yen's K-shortest loopless spur paths over all previously selected paths.
        for (const iab_computed_path& prev : selected) {
          for (size_t spur_idx = 0U; spur_idx + 1U < prev.hops.size(); ++spur_idx) {
            const uint16_t        spur_node = prev.hops[spur_idx];
            std::vector<uint16_t> root_path(prev.hops.begin(), prev.hops.begin() + static_cast<ptrdiff_t>(spur_idx + 1U));

            uint32_t root_metric = 0U;
            std::bitset<1024> blocked_nodes;
            for (size_t r = 0U; r < spur_idx; ++r) {
              blocked_nodes.set(root_path[r]);
              root_metric += lookup_edge_metric(adj, root_path[r], root_path[r + 1U]);
            }

            std::unordered_set<uint32_t> blocked_edges;
            for (const iab_computed_path& q : selected) {
              if (q.hops.size() > spur_idx + 1U and
                  std::equal(root_path.begin(), root_path.end(), q.hops.begin())) {
                blocked_edges.insert(edge_key(q.hops[spur_idx], q.hops[spur_idx + 1U]));
              }
            }

            const dijkstra_result spur = run_cycle_free_dijkstra(adj, spur_node, dst, blocked_nodes, blocked_edges);
            if (spur.found and not spur.hops.empty()) {
              std::vector<uint16_t> full_hops = root_path;
              full_hops.insert(full_hops.end(), spur.hops.begin() + 1, spur.hops.end());
              consider_candidate(std::move(full_hops), root_metric + spur.total_metric);
            }
          }
        }

        if (candidates.empty()) {
          break;
        }
        std::sort(candidates.begin(), candidates.end());
        selected_seqs.insert(candidates.front().hops);
        selected.push_back({path_id, std::move(candidates.front().hops), candidates.front().total_metric});
      }

      // Emit per-hop forwarding entries and transit BH-RLC channel mappings.
      for (const iab_computed_path& p : selected) {
        // Forwarding hops h != dst, INCLUDING h == src (i == 0).
        for (size_t i = 0U; i + 1U < p.hops.size(); ++i) {
          const uint16_t         h        = p.hops[i];
          const uint16_t         next_hop = p.hops[i + 1U];
          iab_node_routing_plan& plan     = result.node_plans[h];

          const bool exists = std::any_of(plan.bh_routing_info.begin(),
                                          plan.bh_routing_info.end(),
                                          [target_dst = dst, pid = p.path_id](const f1ap_bh_routing_info_added_item& item) {
                                            return item.routing_id.bap_address == target_dst and
                                                   item.routing_id.bap_path_id == pid;
                                          });
          if (not exists) {
            f1ap_bh_routing_info_added_item item;
            item.routing_id           = f1ap_bap_routing_id{dst, p.path_id};
            item.next_hop_bap_address = next_hop;
            plan.bh_routing_info.push_back(item);
          }
        }

        // Transit BH RLC channel mapping for intermediate hops (1 <= i <= len - 2).
        for (size_t i = 1U; i + 1U < p.hops.size(); ++i) {
          const uint16_t prev_hop   = p.hops[i - 1U];
          const uint16_t h          = p.hops[i];
          const uint16_t next_hop   = p.hops[i + 1U];
          const uint16_t ingress_ch = lookup_edge_ch(adj, prev_hop, h);
          const uint16_t egress_ch  = lookup_edge_ch(adj, h, next_hop);

          f1ap_bap_layer_bh_rlc_ch_mapping_item map_item;
          map_item.prior_hop_bap_address = prev_hop;
          map_item.ingress_bh_rlc_ch_id  = ingress_ch;
          map_item.next_hop_bap_address  = next_hop;
          map_item.egress_bh_rlc_ch_id   = egress_ch;

          iab_node_routing_plan& plan = result.node_plans[h];
          const bool             dup  = std::any_of(plan.bap_layer_bh_rlc_map.begin(),
                                        plan.bap_layer_bh_rlc_map.end(),
                                        [&](const f1ap_bap_layer_bh_rlc_ch_mapping_item& e) {
                                          return bh_rlc_map_semantic_equal(e, map_item);
                                        });
          if (not dup) {
            plan.bap_layer_bh_rlc_map.push_back(map_item);
          }
        }
      }

      result.paths_by_pair.emplace(std::make_pair(src, dst), std::move(selected));
    }
  }

  // Synthesize Donor-DU DL IP-to-L2 traffic mappings & child UL non-UP traffic mappings.
  const uint16_t donor_bap = snapshot.donor_bap_address;
  if (auto donor_it = result.node_plans.find(donor_bap); donor_it != result.node_plans.end()) {
    iab_node_routing_plan& donor_plan = donor_it->second;

    for (const auto& [child_bap, child_rec] : active_nodes) {
      if (child_bap == donor_bap) {
        continue;
      }

      // Donor -> child DL IP-to-L2 map (even for integrated Stage-1 MTs before child DU F1Setup).
      if (auto dl_it = result.paths_by_pair.find({donor_bap, child_bap});
          dl_it != result.paths_by_pair.end() and not dl_it->second.empty() and dl_it->second.front().hops.size() >= 2U) {
        const uint16_t first_hop = dl_it->second.front().hops[1];
        const uint16_t bh_ch     = lookup_edge_ch(adj, donor_bap, first_hop);

        std::vector<uint32_t> child_ips = child_rec.tnl_ipv4_addrs;
        for (uint32_t ip : child_rec.f1u_tnl_ipv4_addrs) {
          if (std::find(child_ips.begin(), child_ips.end(), ip) == child_ips.end()) {
            child_ips.push_back(ip);
          }
        }
        for (uint32_t ip : child_rec.scg_tnl_ipv4_addrs) {
          if (std::find(child_ips.begin(), child_ips.end(), ip) == child_ips.end()) {
            child_ips.push_back(ip);
          }
        }

        // Check if a disjoint SCG alternate path (path_id = 1) exists for NR-DC DSCP steering.
        const bool has_path1 = (dl_it->second.size() >= 2U and dl_it->second[1].path_id == 1U and
                                dl_it->second[1].hops.size() >= 2U);

        for (uint32_t ip_u32 : child_ips) {
          if (has_path1 and not snapshot.scg_dscp_list.empty() and
              (snapshot.nrdc_enabled or child_rec.scg_parent_bap_address.has_value())) {
            const uint16_t                  scg_first_hop = dl_it->second[1].hops[1];
            const uint16_t                  scg_bh_ch     = lookup_edge_ch(adj, donor_bap, scg_first_hop);
            f1ap_ip_to_layer2_traffic_mapping_item scg_ip_map;
            scg_ip_map.dest_iab_tnl_address.type      = f1ap_iab_tnl_address::addr_type::ipv4;
            scg_ip_map.dest_iab_tnl_address.ipv4_addr = iab_topology_manager::u32_to_ipv4_bytes(ip_u32);
            scg_ip_map.dscp_list                      = snapshot.scg_dscp_list;
            scg_ip_map.bh_info.bap_routing_id         = f1ap_bap_routing_id{child_bap, 1U};
            scg_ip_map.bh_info.egress_bh_rlc_ch_list.push_back({scg_first_hop, scg_bh_ch});
            if (std::none_of(donor_plan.ip_to_l2_traffic_map.begin(),
                             donor_plan.ip_to_l2_traffic_map.end(),
                             [&](const auto& e) { return ip_to_l2_semantic_equal(e, scg_ip_map); })) {
              donor_plan.ip_to_l2_traffic_map.push_back(std::move(scg_ip_map));
            }
          }

          f1ap_ip_to_layer2_traffic_mapping_item ip_map;
          ip_map.dest_iab_tnl_address.type      = f1ap_iab_tnl_address::addr_type::ipv4;
          ip_map.dest_iab_tnl_address.ipv4_addr = iab_topology_manager::u32_to_ipv4_bytes(ip_u32);
          ip_map.bh_info.bap_routing_id         = f1ap_bap_routing_id{child_bap, 0U};
          ip_map.bh_info.egress_bh_rlc_ch_list.push_back({first_hop, bh_ch});

          const bool dup = std::any_of(donor_plan.ip_to_l2_traffic_map.begin(),
                                       donor_plan.ip_to_l2_traffic_map.end(),
                                       [&](const f1ap_ip_to_layer2_traffic_mapping_item& e) {
                                         return ip_to_l2_semantic_equal(e, ip_map);
                                       });
          if (not dup) {
            donor_plan.ip_to_l2_traffic_map.push_back(std::move(ip_map));
          }
        }
      }

      // Synthesize Rel-17 BAP header rewriting rules when a child IAB-MT has an NR-DC SCG parent.
      if (child_rec.scg_parent_bap_address.has_value()) {
        const uint16_t scg_parent_bap = *child_rec.scg_parent_bap_address;
        const bool     inter_donor =
            (child_rec.scg_parent_du_index.value_or(cu_cp_du_index_t::invalid) == cu_cp_du_index_t::invalid);
        auto push_rewrite = [](iab_node_routing_plan& plan, const f1ap_bap_hdr_rewriting_added_item& rw) {
          if (std::none_of(plan.bap_hdr_rewriting_list.begin(),
                           plan.bap_hdr_rewriting_list.end(),
                           [&](const auto& e) { return bap_hdr_rewrite_semantic_equal(e, rw); })) {
            plan.bap_hdr_rewriting_list.push_back(rw);
          }
        };
        push_rewrite(donor_plan,
                     f1ap_bap_hdr_rewriting_added_item{.ingress_routing_id = {child_bap, 1U},
                                                       .egress_routing_id  = {child_bap, 1U},
                                                       .non_f1_terminating_topology_ind = inter_donor});
        push_rewrite(donor_plan,
                     f1ap_bap_hdr_rewriting_added_item{.ingress_routing_id = {scg_parent_bap, 0U},
                                                       .egress_routing_id  = {donor_bap, 0U},
                                                       .non_f1_terminating_topology_ind = inter_donor});
        push_rewrite(donor_plan,
                     f1ap_bap_hdr_rewriting_added_item{.ingress_routing_id = {scg_parent_bap, 1U},
                                                       .egress_routing_id  = {donor_bap, 1U},
                                                       .non_f1_terminating_topology_ind = inter_donor});
        if (auto scg_it = result.node_plans.find(scg_parent_bap);
            scg_it != result.node_plans.end() and scg_parent_bap != donor_bap) {
          push_rewrite(scg_it->second,
                       f1ap_bap_hdr_rewriting_added_item{.ingress_routing_id = {child_bap, 0U},
                                                         .egress_routing_id  = {child_bap, 1U},
                                                         .non_f1_terminating_topology_ind = inter_donor});
          push_rewrite(scg_it->second,
                       f1ap_bap_hdr_rewriting_added_item{.ingress_routing_id = {donor_bap, 0U},
                                                         .egress_routing_id  = {scg_parent_bap, 0U},
                                                         .non_f1_terminating_topology_ind = inter_donor});
          push_rewrite(scg_it->second,
                       f1ap_bap_hdr_rewriting_added_item{.ingress_routing_id = {donor_bap, 1U},
                                                         .egress_routing_id  = {scg_parent_bap, 1U},
                                                         .non_f1_terminating_topology_ind = inter_donor});
        }
      }

      // Child -> Donor UL non-UP traffic map (primary MCG path_id = 0 + SCG path_id = 1 if active).
      if (auto ul_it = result.paths_by_pair.find({child_bap, donor_bap});
          ul_it != result.paths_by_pair.end() and not ul_it->second.empty() and ul_it->second.front().hops.size() >= 2U) {
        const uint16_t         next_hop   = ul_it->second.front().hops[1];
        const uint16_t         bh_ch      = lookup_edge_ch(adj, child_bap, next_hop);
        iab_node_routing_plan& child_plan = result.node_plans[child_bap];

        for (f1ap_non_up_traffic_type t : {f1ap_non_up_traffic_type::ue_associated,
                                           f1ap_non_up_traffic_type::non_ue_associated,
                                           f1ap_non_up_traffic_type::non_f1}) {
          f1ap_ul_bh_non_up_traffic_map_item item;
          item.non_up_traffic_type    = t;
          item.bh_info.bap_routing_id = f1ap_bap_routing_id{donor_bap, 0U};
          item.bh_info.egress_bh_rlc_ch_list.push_back({next_hop, bh_ch});
          child_plan.ul_bh_non_up_traffic_map.push_back(std::move(item));
        }
        if (child_rec.scg_parent_bap_address.has_value() and ul_it->second.size() >= 2U and
            ul_it->second[1].hops.size() >= 2U) {
          const uint16_t scg_next_hop = ul_it->second[1].hops[1];
          const uint16_t scg_bh_ch    = lookup_edge_ch(adj, child_bap, scg_next_hop);
          for (f1ap_non_up_traffic_type t : {f1ap_non_up_traffic_type::ue_associated,
                                             f1ap_non_up_traffic_type::non_ue_associated,
                                             f1ap_non_up_traffic_type::non_f1}) {
            f1ap_ul_bh_non_up_traffic_map_item item;
            item.non_up_traffic_type    = t;
            item.bh_info.bap_routing_id = f1ap_bap_routing_id{donor_bap, 1U};
            item.bh_info.egress_bh_rlc_ch_list.push_back({scg_next_hop, scg_bh_ch});
            child_plan.ul_bh_non_up_traffic_map.push_back(std::move(item));
          }
        }
      }
    }
  }

  return result;
}

iab_du_route_diff iab_route_calculator::compute_route_diff(const iab_node_routing_plan* new_plan,
                                                             const iab_node_routing_plan* committed_plan)
{
  iab_du_route_diff diff;
  if (new_plan == nullptr and committed_plan == nullptr) {
    return diff;
  }

  const iab_node_routing_plan empty_plan{};
  const iab_node_routing_plan& np = new_plan != nullptr ? *new_plan : empty_plan;
  const iab_node_routing_plan& cp = committed_plan != nullptr ? *committed_plan : empty_plan;

  diff.bap_address            = (new_plan != nullptr) ? np.bap_address : cp.bap_address;
  diff.du_index               = (new_plan != nullptr and np.du_index.has_value()) ? np.du_index : cp.du_index;
  diff.bap_mapping_capable    = (new_plan != nullptr) ? np.bap_mapping_capable : cp.bap_mapping_capable;
  diff.updated_committed_plan = np;

  // 1. Diff bh_routing_info (keyed by (bap_address, bap_path_id)).
  for (const auto& new_entry : np.bh_routing_info) {
    auto it = std::find_if(cp.bh_routing_info.begin(), cp.bh_routing_info.end(), [&](const auto& old_entry) {
      return old_entry.routing_id.bap_address == new_entry.routing_id.bap_address and
             old_entry.routing_id.bap_path_id == new_entry.routing_id.bap_path_id;
    });
    if (it == cp.bh_routing_info.end() or it->next_hop_bap_address != new_entry.next_hop_bap_address or
        it->non_f1_terminating_topology_ind != new_entry.non_f1_terminating_topology_ind) {
      diff.bap_map_req.bh_routing_info_added_list.push_back(new_entry);
    }
  }
  for (const auto& old_entry : cp.bh_routing_info) {
    auto it = std::find_if(np.bh_routing_info.begin(), np.bh_routing_info.end(), [&](const auto& new_entry) {
      return new_entry.routing_id.bap_address == old_entry.routing_id.bap_address and
             new_entry.routing_id.bap_path_id == old_entry.routing_id.bap_path_id;
    });
    if (it == np.bh_routing_info.end()) {
      diff.bap_map_req.bh_routing_info_removed_list.push_back(old_entry.routing_id);
    }
  }

  // 2. Diff ip_to_l2_traffic_map while preserving mapping_info_idx of unchanged entries.
  {
    std::unordered_set<uint32_t> used_idxs;
    for (const auto& old_entry : cp.ip_to_l2_traffic_map) {
      used_idxs.insert(old_entry.mapping_info_idx);
      const bool still_present =
          std::any_of(np.ip_to_l2_traffic_map.begin(), np.ip_to_l2_traffic_map.end(), [&](const auto& new_entry) {
            return ip_to_l2_semantic_equal(old_entry, new_entry);
          });
      if (not still_present) {
        diff.bap_map_req.ip_to_l2_traffic_map_to_rem.push_back(old_entry.mapping_info_idx);
      }
    }

    uint32_t cursor = 1U;
    for (auto& new_entry : diff.updated_committed_plan.ip_to_l2_traffic_map) {
      auto it = std::find_if(cp.ip_to_l2_traffic_map.begin(),
                             cp.ip_to_l2_traffic_map.end(),
                             [&](const auto& old_entry) { return ip_to_l2_semantic_equal(old_entry, new_entry); });
      if (it != cp.ip_to_l2_traffic_map.end()) {
        new_entry.mapping_info_idx = it->mapping_info_idx;
      } else {
        new_entry.mapping_info_idx = allocate_next_map_idx(used_idxs, cursor);
        diff.bap_map_req.ip_to_l2_traffic_map_to_add.push_back(new_entry);
      }
    }
  }

  // 3. Diff bap_layer_bh_rlc_map while preserving mapping_info_idx of unchanged entries.
  {
    std::unordered_set<uint32_t> used_idxs;
    for (const auto& old_entry : cp.bap_layer_bh_rlc_map) {
      used_idxs.insert(old_entry.mapping_info_idx);
      const bool still_present =
          std::any_of(np.bap_layer_bh_rlc_map.begin(), np.bap_layer_bh_rlc_map.end(), [&](const auto& new_entry) {
            return bh_rlc_map_semantic_equal(old_entry, new_entry);
          });
      if (not still_present) {
        diff.bap_map_req.bap_layer_bh_rlc_map_to_rem.push_back(old_entry.mapping_info_idx);
      }
    }

    uint32_t cursor = 1U;
    for (auto& new_entry : diff.updated_committed_plan.bap_layer_bh_rlc_map) {
      auto it = std::find_if(cp.bap_layer_bh_rlc_map.begin(),
                             cp.bap_layer_bh_rlc_map.end(),
                             [&](const auto& old_entry) { return bh_rlc_map_semantic_equal(old_entry, new_entry); });
      if (it != cp.bap_layer_bh_rlc_map.end()) {
        new_entry.mapping_info_idx = it->mapping_info_idx;
      } else {
        new_entry.mapping_info_idx = allocate_next_map_idx(used_idxs, cursor);
        diff.bap_map_req.bap_layer_bh_rlc_map_to_add.push_back(new_entry);
      }
    }
  }

  // 4. Diff Rel-17 BAP header rewriting rules (keyed by ingress_routing_id).
  for (const auto& new_rw : np.bap_hdr_rewriting_list) {
    auto it = std::find_if(cp.bap_hdr_rewriting_list.begin(), cp.bap_hdr_rewriting_list.end(), [&](const auto& old_rw) {
      return old_rw.ingress_routing_id.bap_address == new_rw.ingress_routing_id.bap_address and
             old_rw.ingress_routing_id.bap_path_id == new_rw.ingress_routing_id.bap_path_id;
    });
    if (it == cp.bap_hdr_rewriting_list.end() or not bap_hdr_rewrite_semantic_equal(*it, new_rw)) {
      diff.bap_map_req.bap_hdr_rewriting_added_list.push_back(new_rw);
    }
  }
  for (const auto& old_rw : cp.bap_hdr_rewriting_list) {
    auto it = std::find_if(np.bap_hdr_rewriting_list.begin(), np.bap_hdr_rewriting_list.end(), [&](const auto& new_rw) {
      return new_rw.ingress_routing_id.bap_address == old_rw.ingress_routing_id.bap_address and
             new_rw.ingress_routing_id.bap_path_id == old_rw.ingress_routing_id.bap_path_id;
    });
    if (it == np.bap_hdr_rewriting_list.end()) {
      diff.bap_map_req.bap_hdr_rewriting_removed_list.push_back(old_rw.ingress_routing_id);
    }
  }

  return diff;
}

std::vector<f1ap_bap_mapping_configuration_request>
iab_route_calculator::split_bap_mapping_requests(const f1ap_bap_mapping_configuration_request& req)
{
  std::vector<f1ap_bap_mapping_configuration_request> pdus;
  const bool has_ip2l2 =
      not req.ip_to_l2_traffic_map_to_add.empty() or not req.ip_to_l2_traffic_map_to_rem.empty();
  const bool has_bh_rlc =
      not req.bap_layer_bh_rlc_map_to_add.empty() or not req.bap_layer_bh_rlc_map_to_rem.empty();
  const bool has_rewriting =
      not req.bap_hdr_rewriting_added_list.empty() or not req.bap_hdr_rewriting_removed_list.empty();

  if (has_ip2l2 and has_bh_rlc) {
    f1ap_bap_mapping_configuration_request pdu1;
    pdu1.bh_routing_info_added_list     = req.bh_routing_info_added_list;
    pdu1.bh_routing_info_removed_list   = req.bh_routing_info_removed_list;
    pdu1.ip_to_l2_traffic_map_to_add    = req.ip_to_l2_traffic_map_to_add;
    pdu1.ip_to_l2_traffic_map_to_rem    = req.ip_to_l2_traffic_map_to_rem;
    pdu1.bap_hdr_rewriting_added_list   = req.bap_hdr_rewriting_added_list;
    pdu1.bap_hdr_rewriting_removed_list = req.bap_hdr_rewriting_removed_list;
    pdu1.buffer_size_thresh             = req.buffer_size_thresh;
    pdu1.rerouting_enable_ind           = req.rerouting_enable_ind;
    pdus.push_back(std::move(pdu1));

    f1ap_bap_mapping_configuration_request pdu2;
    pdu2.bap_layer_bh_rlc_map_to_add = req.bap_layer_bh_rlc_map_to_add;
    pdu2.bap_layer_bh_rlc_map_to_rem = req.bap_layer_bh_rlc_map_to_rem;
    pdus.push_back(std::move(pdu2));
    return pdus;
  }

  const bool has_routing = not req.bh_routing_info_added_list.empty() or not req.bh_routing_info_removed_list.empty();
  if (has_routing or has_ip2l2 or has_bh_rlc or has_rewriting or req.buffer_size_thresh.has_value() or
      req.rerouting_enable_ind) {
    pdus.push_back(req);
  }
  return pdus;
}
