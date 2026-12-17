// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "iab_topology_manager.h"
#include "ocudu/adt/format.h"
#include <algorithm>
#include <arpa/inet.h>

using namespace ocudu;
using namespace ocucp;

iab_topology_manager::iab_topology_manager(uint16_t                default_bap_address_,
                                           std::string             f1_ip_pool_prefix_,
                                           ocudulog::basic_logger& logger_) :
  donor_bap_addr(static_cast<uint16_t>(default_bap_address_ & 0x3ffU)),
  f1_ip_pool_prefix(std::move(f1_ip_pool_prefix_)),
  logger(logger_)
{
  if (donor_bap_addr == 0U) {
    donor_bap_addr = 0x001U;
  }
  // Reserve .1 in the pool for Donor-DU TUN interface (ocudubap0).
  allocated_ipv4_u32s.insert(make_ipv4_u32(1U));
}

bool iab_topology_manager::has_donor_du() const
{
  auto it = nodes.find(donor_bap_addr);
  return it != nodes.end() and it->second.role == iab_node_role::donor_du and it->second.du_index.has_value();
}

std::array<uint8_t, 3> iab_topology_manager::parse_ipv4_prefix() const
{
  std::array<uint8_t, 3> prefix{10, 53, 3};
  const std::string      probe = f1_ip_pool_prefix + "0";
  struct ::in_addr       in{};
  if (::inet_pton(AF_INET, probe.c_str(), &in) == 1) {
    const uint32_t h = ntohl(in.s_addr);
    prefix[0]        = static_cast<uint8_t>((h >> 24U) & 0xffU);
    prefix[1]        = static_cast<uint8_t>((h >> 16U) & 0xffU);
    prefix[2]        = static_cast<uint8_t>((h >> 8U) & 0xffU);
  }
  return prefix;
}

uint32_t iab_topology_manager::make_ipv4_u32(uint8_t host_octet) const
{
  const auto p = parse_ipv4_prefix();
  return (static_cast<uint32_t>(p[0]) << 24U) | (static_cast<uint32_t>(p[1]) << 16U) |
         (static_cast<uint32_t>(p[2]) << 8U) | static_cast<uint32_t>(host_octet);
}

std::array<uint8_t, 4> iab_topology_manager::u32_to_ipv4_bytes(uint32_t ip_u32)
{
  return {static_cast<uint8_t>((ip_u32 >> 24U) & 0xffU),
          static_cast<uint8_t>((ip_u32 >> 16U) & 0xffU),
          static_cast<uint8_t>((ip_u32 >> 8U) & 0xffU),
          static_cast<uint8_t>(ip_u32 & 0xffU)};
}

uint32_t iab_topology_manager::ipv4_bytes_to_u32(span<const uint8_t> bytes)
{
  if (bytes.size() != 4U) {
    return 0U;
  }
  return (static_cast<uint32_t>(bytes[0]) << 24U) | (static_cast<uint32_t>(bytes[1]) << 16U) |
         (static_cast<uint32_t>(bytes[2]) << 8U) | static_cast<uint32_t>(bytes[3]);
}

transport_layer_address iab_topology_manager::u32_to_tla(uint32_t ip_u32)
{
  const auto bytes = u32_to_ipv4_bytes(ip_u32);
  return transport_layer_address::create_from_bytes(bytes);
}

std::optional<uint32_t> iab_topology_manager::tla_to_u32(const transport_layer_address& tla)
{
  if (tla.empty()) {
    return std::nullopt;
  }
  const auto bytes = tla.to_bytes();
  if (bytes.size() != 4U) {
    return std::nullopt;
  }
  return ipv4_bytes_to_u32(bytes);
}

bool iab_topology_manager::is_bap_in_use(uint16_t bap_addr) const
{
  if (bap_addr == donor_bap_addr or bap_addr < 2U or bap_addr > 0x3ffU) {
    return true;
  }
  if (nodes.find(bap_addr) != nodes.end()) {
    return true;
  }
  for (const auto& [ue, addr] : reserved_ue_bap_addrs) {
    (void)ue;
    if (addr == bap_addr) {
      return true;
    }
  }
  return false;
}

std::optional<uint16_t> iab_topology_manager::allocate_bap_address(std::optional<cu_cp_ue_index_t> ue_idx)
{
  if (ue_idx.has_value()) {
    if (auto it = reserved_ue_bap_addrs.find(*ue_idx); it != reserved_ue_bap_addrs.end()) {
      return it->second;
    }
    for (const auto& [bap, node] : nodes) {
      if (node.mt_ue_index == *ue_idx) {
        return bap;
      }
    }
  }

  // First try monotonically from next_bap_cursor (preserving deterministic 2, 3, ... sequence),
  // wrapping across [2..0x3ff] to recycle any detached/freed BAP addresses.
  for (uint16_t attempt = 0; attempt < 1022U; ++attempt) {
    const uint16_t cand = next_bap_cursor;
    next_bap_cursor     = (next_bap_cursor >= 0x3ffU) ? 2U : static_cast<uint16_t>(next_bap_cursor + 1U);
    if (not is_bap_in_use(cand)) {
      if (ue_idx.has_value()) {
        reserved_ue_bap_addrs.emplace(*ue_idx, cand);
      }
      return cand;
    }
  }

  logger.error("CU-CP IAB BAP address pool [0x002..0x3ff] exhausted (active_nodes={})", nodes.size());
  return std::nullopt;
}

std::optional<uint32_t> iab_topology_manager::allocate_fallback_ipv4(cu_cp_ue_index_t ue_idx)
{
  // Preserve Stage-1 fallback compatibility: .10 + (ue_index % 240) when free.
  const uint8_t preferred_octet = static_cast<uint8_t>(10U + (static_cast<unsigned>(to_underlying(ue_idx)) % 240U));
  const uint32_t preferred_ip   = make_ipv4_u32(preferred_octet);
  if (preferred_octet != 1U and allocated_ipv4_u32s.count(preferred_ip) == 0U) {
    allocated_ipv4_u32s.insert(preferred_ip);
    return preferred_ip;
  }

  // Collision fallback: scan [10..254] then [2..9], always skipping .1.
  for (unsigned oct = 10U; oct <= 254U; ++oct) {
    const uint32_t ip = make_ipv4_u32(static_cast<uint8_t>(oct));
    if (allocated_ipv4_u32s.count(ip) == 0U) {
      allocated_ipv4_u32s.insert(ip);
      return ip;
    }
  }
  for (unsigned oct = 2U; oct <= 9U; ++oct) {
    const uint32_t ip = make_ipv4_u32(static_cast<uint8_t>(oct));
    if (allocated_ipv4_u32s.count(ip) == 0U) {
      allocated_ipv4_u32s.insert(ip);
      return ip;
    }
  }

  logger.error("CU-CP IAB IPv4 TNL pool exhausted for prefix {}", f1_ip_pool_prefix);
  return std::nullopt;
}

f1ap_iab_tnl_address_response
iab_topology_manager::allocate_tnl_addresses_for_du(const f1ap_iab_tnl_address_request& req)
{
  const auto     prefix       = parse_ipv4_prefix();
  const uint32_t donor_tun_ip = make_ipv4_u32(1U);

  for (const auto& rem : req.tnl_addresses_to_remove) {
    if (rem.type == f1ap_iab_tnl_address::addr_type::ipv4) {
      const uint32_t rem_u32 = ipv4_bytes_to_u32(rem.ipv4_addr);
      if (rem_u32 != donor_tun_ip) {
        allocated_ipv4_u32s.erase(rem_u32);
      }
    } else if (rem.type == f1ap_iab_tnl_address::addr_type::ipv6) {
      allocated_ipv6_tags.erase(rem.ipv6_addr[15]);
    } else if (rem.type == f1ap_iab_tnl_address::addr_type::ipv6_prefix) {
      allocated_ipv6_prefix_tags.erase(rem.ipv6_prefix[7]);
    }
  }

  std::unordered_set<uint32_t> skip_ipv4{donor_tun_ip};
  std::unordered_set<uint8_t>  skip_ipv6;
  std::unordered_set<uint8_t>  skip_ipv6_prefix;
  for (const auto& exc : req.tnl_addresses_exception) {
    if (exc.type == f1ap_iab_tnl_address::addr_type::ipv4) {
      skip_ipv4.insert(ipv4_bytes_to_u32(exc.ipv4_addr));
    } else if (exc.type == f1ap_iab_tnl_address::addr_type::ipv6) {
      skip_ipv6.insert(exc.ipv6_addr[15]);
    } else if (exc.type == f1ap_iab_tnl_address::addr_type::ipv6_prefix) {
      skip_ipv6_prefix.insert(exc.ipv6_prefix[7]);
    }
  }

  f1ap_iab_tnl_address_response resp{};
  resp.success = true;
  std::vector<uint32_t> newly_v4;
  std::vector<uint8_t>  newly_v6;
  std::vector<uint8_t>  newly_v6_prefix;

  auto rollback = [&]() {
    for (uint32_t ip : newly_v4) {
      if (ip != donor_tun_ip) {
        allocated_ipv4_u32s.erase(ip);
      }
    }
    for (uint8_t t : newly_v6) {
      allocated_ipv6_tags.erase(t);
    }
    for (uint8_t t : newly_v6_prefix) {
      allocated_ipv6_prefix_tags.erase(t);
    }
    resp.allocated_tnl_addresses.clear();
    resp.success = false;
    resp.cause   = f1ap_cause_transport_t::transport_res_unavailable;
  };

  auto alloc_v4 = [&](uint16_t count, std::optional<f1ap_iab_tnl_address_usage> usage) {
    for (uint16_t i = 0; i != count; ++i) {
      std::optional<uint32_t> chosen;
      for (unsigned attempt = 0; attempt < 253U; ++attempt) {
        if (next_tnl_ipv4_octet < 2U or next_tnl_ipv4_octet >= 255U) {
          next_tnl_ipv4_octet = 2U;
        }
        const uint8_t  oct = next_tnl_ipv4_octet++;
        const uint32_t ip  = (static_cast<uint32_t>(prefix[0]) << 24U) | (static_cast<uint32_t>(prefix[1]) << 16U) |
                            (static_cast<uint32_t>(prefix[2]) << 8U) | static_cast<uint32_t>(oct);
        if (oct != 1U and allocated_ipv4_u32s.count(ip) == 0U and skip_ipv4.count(ip) == 0U) {
          chosen = ip;
          break;
        }
      }
      if (not chosen.has_value()) {
        return false;
      }
      allocated_ipv4_u32s.insert(*chosen);
      newly_v4.push_back(*chosen);
      f1ap_iab_tnl_address addr{};
      addr.type      = f1ap_iab_tnl_address::addr_type::ipv4;
      addr.ipv4_addr = u32_to_ipv4_bytes(*chosen);
      addr.usage     = usage;
      resp.allocated_tnl_addresses.push_back(addr);
    }
    return true;
  };

  auto alloc_v6 = [&](uint16_t count, std::optional<f1ap_iab_tnl_address_usage> usage) {
    for (uint16_t i = 0; i != count; ++i) {
      std::optional<uint8_t> chosen;
      for (unsigned attempt = 0; attempt < 240U; ++attempt) {
        if (next_tnl_ipv6_tag < 10U or next_tnl_ipv6_tag >= 250U) {
          next_tnl_ipv6_tag = 10U;
        }
        const uint8_t cand = next_tnl_ipv6_tag++;
        if (allocated_ipv6_tags.count(cand) == 0U and skip_ipv6.count(cand) == 0U) {
          chosen = cand;
          break;
        }
      }
      if (not chosen.has_value()) {
        return false;
      }
      allocated_ipv6_tags.insert(*chosen);
      newly_v6.push_back(*chosen);
      f1ap_iab_tnl_address addr{};
      addr.type      = f1ap_iab_tnl_address::addr_type::ipv6;
      addr.ipv6_addr = {0xfd, 0x00, 0x00, 0x53, 0x00, 0x03, 0x00, 0x00, 0, 0, 0, 0, 0, 0, 0, *chosen};
      addr.usage     = usage;
      resp.allocated_tnl_addresses.push_back(addr);
    }
    return true;
  };

  auto alloc_v6_prefix = [&](uint16_t count, std::optional<f1ap_iab_tnl_address_usage> usage) {
    for (uint16_t i = 0; i != count; ++i) {
      std::optional<uint8_t> chosen;
      for (unsigned attempt = 0; attempt < 240U; ++attempt) {
        if (next_tnl_ipv6_prefix_tag == 0U or next_tnl_ipv6_prefix_tag >= 250U) {
          next_tnl_ipv6_prefix_tag = 1U;
        }
        const uint8_t cand = next_tnl_ipv6_prefix_tag++;
        if (allocated_ipv6_prefix_tags.count(cand) == 0U and skip_ipv6_prefix.count(cand) == 0U) {
          chosen = cand;
          break;
        }
      }
      if (not chosen.has_value()) {
        return false;
      }
      allocated_ipv6_prefix_tags.insert(*chosen);
      newly_v6_prefix.push_back(*chosen);
      f1ap_iab_tnl_address addr{};
      addr.type        = f1ap_iab_tnl_address::addr_type::ipv6_prefix;
      addr.ipv6_prefix = {0xfd, 0x00, 0x00, 0x53, 0x00, 0x03, 0x00, *chosen};
      addr.usage       = usage;
      resp.allocated_tnl_addresses.push_back(addr);
    }
    return true;
  };

  if (req.ipv4_addresses_requested.has_value()) {
    const auto& v4 = *req.ipv4_addresses_requested;
    if ((v4.all_traffic.has_value() and not alloc_v4(*v4.all_traffic, std::nullopt)) or
        (v4.f1_c.has_value() and not alloc_v4(*v4.f1_c, f1ap_iab_tnl_address_usage::f1_c)) or
        (v4.f1_u.has_value() and not alloc_v4(*v4.f1_u, f1ap_iab_tnl_address_usage::f1_u)) or
        (v4.non_f1.has_value() and not alloc_v4(*v4.non_f1, f1ap_iab_tnl_address_usage::non_f1))) {
      rollback();
      return resp;
    }
  }
  if (req.ipv6_addresses_requested.has_value()) {
    const auto& v6 = *req.ipv6_addresses_requested;
    if ((v6.all_traffic.has_value() and not alloc_v6(*v6.all_traffic, std::nullopt)) or
        (v6.f1_c.has_value() and not alloc_v6(*v6.f1_c, f1ap_iab_tnl_address_usage::f1_c)) or
        (v6.f1_u.has_value() and not alloc_v6(*v6.f1_u, f1ap_iab_tnl_address_usage::f1_u)) or
        (v6.non_f1.has_value() and not alloc_v6(*v6.non_f1, f1ap_iab_tnl_address_usage::non_f1))) {
      rollback();
      return resp;
    }
  }
  if (req.ipv6_prefixes_requested.has_value()) {
    const auto& p6 = *req.ipv6_prefixes_requested;
    if ((p6.all_traffic.has_value() and not alloc_v6_prefix(*p6.all_traffic, std::nullopt)) or
        (p6.f1_c.has_value() and not alloc_v6_prefix(*p6.f1_c, f1ap_iab_tnl_address_usage::f1_c)) or
        (p6.f1_u.has_value() and not alloc_v6_prefix(*p6.f1_u, f1ap_iab_tnl_address_usage::f1_u)) or
        (p6.non_f1.has_value() and not alloc_v6_prefix(*p6.non_f1, f1ap_iab_tnl_address_usage::non_f1))) {
      rollback();
      return resp;
    }
  }

  return resp;
}

bool iab_topology_manager::register_donor_du(cu_cp_du_index_t     du_idx,
                                             gnb_du_id_t          du_id,
                                             uint16_t             bap_addr,
                                             span<const uint32_t> tnl_ips,
                                             bool                 bap_mapping_capable)
{
  const uint16_t effective_bap = static_cast<uint16_t>(bap_addr & 0x3ffU);
  uint16_t       final_bap     = (effective_bap != 0U) ? effective_bap : donor_bap_addr;
  if (final_bap != donor_bap_addr) {
    auto existing_donor = nodes.find(donor_bap_addr);
    const bool primary_occupied_by_other_du =
        existing_donor != nodes.end() and existing_donor->second.du_index.has_value() and
        *existing_donor->second.du_index != du_idx;
    if (not primary_occupied_by_other_du) {
      nodes.erase(donor_bap_addr);
      committed_du_plans.erase(donor_bap_addr);
      donor_bap_addr = final_bap;
    }
  }

  iab_node_record& rec    = nodes[final_bap];
  rec.bap_address         = final_bap;
  rec.role                = iab_node_role::donor_du;
  rec.du_index            = du_idx;
  rec.gnb_du_id           = du_id;
  rec.parent_bap_address  = std::nullopt;
  rec.parent_du_index     = std::nullopt;
  rec.bap_mapping_capable = bap_mapping_capable;
  rec.is_integrated       = true;

  rec.tnl_ipv4_addrs.assign(tnl_ips.begin(), tnl_ips.end());
  if (rec.tnl_ipv4_addrs.empty()) {
    rec.tnl_ipv4_addrs.push_back(make_ipv4_u32(1U));
  }
  for (uint32_t ip : rec.tnl_ipv4_addrs) {
    allocated_ipv4_u32s.insert(ip);
  }

  // If a secondary Donor-DU joined an intra-donor topology, add a wired Donor-DU transit edge between them.
  if (final_bap != donor_bap_addr and has_donor_du()) {
    iab_bh_link transit_link;
    transit_link.parent_bap_addr   = donor_bap_addr;
    transit_link.child_bap_addr    = final_bap;
    transit_link.parent_du_index   = nodes.at(donor_bap_addr).du_index.value_or(cu_cp_du_index_t::invalid);
    transit_link.default_bh_rlc_ch = 1;
    transit_link.active_bh_rlc_chs = {1};
    transit_link.metric            = 1;
    transit_link.active            = true;
    add_or_update_bh_link(transit_link);
  }

  logger.info("Registered Donor-DU (du_index={} gnb_du_id={} bap=0x{:03x} bap_mapping_capable={})",
              du_idx,
              static_cast<uint64_t>(du_id),
              final_bap,
              bap_mapping_capable);
  return true;
}

bool iab_topology_manager::register_iab_mt(cu_cp_ue_index_t     ue_idx,
                                           cu_cp_du_index_t     parent_du_idx,
                                           uint16_t             bap_addr,
                                           uint16_t             parent_bap_addr,
                                           bool                 is_mobile_iab,
                                           span<const uint32_t> f1c_ips,
                                           span<const uint32_t> f1u_ips,
                                           uint16_t             default_bh_rlc_ch,
                                           uint32_t             link_metric)
{
  const uint16_t clean_bap        = static_cast<uint16_t>(bap_addr & 0x3ffU);
  const uint16_t clean_parent_bap = static_cast<uint16_t>(parent_bap_addr & 0x3ffU);
  if (clean_bap == 0U or clean_bap == donor_bap_addr) {
    logger.warning("ue={}: Refusing to register child IAB-MT with invalid/donor bap=0x{:03x}", ue_idx, clean_bap);
    return false;
  }

  reserved_ue_bap_addrs.erase(ue_idx);

  iab_node_record& rec   = nodes[clean_bap];
  rec.bap_address        = clean_bap;
  rec.role               = is_mobile_iab ? iab_node_role::mobile_iab_node : iab_node_role::iab_node;
  rec.mt_ue_index        = ue_idx;
  rec.parent_bap_address = clean_parent_bap;
  rec.parent_du_index    = parent_du_idx;
  rec.is_integrated      = true;

  for (uint32_t ip : f1c_ips) {
    if (std::find(rec.tnl_ipv4_addrs.begin(), rec.tnl_ipv4_addrs.end(), ip) == rec.tnl_ipv4_addrs.end()) {
      rec.tnl_ipv4_addrs.push_back(ip);
    }
    allocated_ipv4_u32s.insert(ip);
  }
  for (uint32_t ip : f1u_ips) {
    if (std::find(rec.f1u_tnl_ipv4_addrs.begin(), rec.f1u_tnl_ipv4_addrs.end(), ip) == rec.f1u_tnl_ipv4_addrs.end()) {
      rec.f1u_tnl_ipv4_addrs.push_back(ip);
    }
    allocated_ipv4_u32s.insert(ip);
  }

  iab_bh_link link;
  link.parent_bap_addr   = clean_parent_bap;
  link.child_bap_addr    = clean_bap;
  link.parent_du_index   = parent_du_idx;
  link.child_mt_ue_index = ue_idx;
  link.default_bh_rlc_ch = default_bh_rlc_ch;
  link.active_bh_rlc_chs = {default_bh_rlc_ch};
  link.metric            = std::max<uint32_t>(1U, link_metric);
  link.active            = true;
  add_or_update_bh_link(link);

  logger.info("Registered integrated {} (ue={} bap=0x{:03x} parent_bap=0x{:03x} parent_du={})",
              is_mobile_iab ? "mobile-IAB-MT" : "IAB-MT",
              ue_idx,
              clean_bap,
              clean_parent_bap,
              parent_du_idx);
  return true;
}

bool iab_topology_manager::migrate_iab_mt_parent(cu_cp_ue_index_t old_ue_index,
                                                 cu_cp_ue_index_t new_ue_index,
                                                 cu_cp_du_index_t new_parent_du_index,
                                                 uint16_t         new_parent_bap_addr,
                                                 uint16_t         default_bh_ch_id)
{
  const std::optional<uint16_t> bap_opt = find_bap_by_ue_index(old_ue_index);
  if (not bap_opt.has_value()) {
    if (auto res_it = reserved_ue_bap_addrs.find(old_ue_index); res_it != reserved_ue_bap_addrs.end()) {
      const uint16_t bap = res_it->second;
      reserved_ue_bap_addrs.erase(res_it);
      reserved_ue_bap_addrs[new_ue_index] = bap;
      return true;
    }
    return false;
  }

  auto node_it = nodes.find(*bap_opt);
  if (node_it == nodes.end() or node_it->second.role == iab_node_role::donor_du) {
    return false;
  }

  const uint16_t child_bap        = node_it->second.bap_address;
  const uint16_t clean_parent_bap = static_cast<uint16_t>(new_parent_bap_addr & 0x3ffU);
  if (clean_parent_bap == 0U or clean_parent_bap == child_bap) {
    logger.warning("ue={} -> {}: Refusing to migrate IAB-MT bap=0x{:03x} to invalid parent_bap=0x{:03x}",
                   old_ue_index,
                   new_ue_index,
                   child_bap,
                   clean_parent_bap);
    return false;
  }

  reserved_ue_bap_addrs.erase(old_ue_index);
  reserved_ue_bap_addrs.erase(new_ue_index);

  node_it->second.mt_ue_index        = new_ue_index;
  node_it->second.parent_du_index    = new_parent_du_index;
  node_it->second.parent_bap_address = clean_parent_bap;

  for (auto it = links.begin(); it != links.end();) {
    if (it->child_mt_ue_index == old_ue_index or it->child_mt_ue_index == new_ue_index) {
      it = links.erase(it);
    } else {
      ++it;
    }
  }

  iab_bh_link link;
  link.parent_bap_addr   = clean_parent_bap;
  link.child_bap_addr    = child_bap;
  link.parent_du_index   = new_parent_du_index;
  link.child_mt_ue_index = new_ue_index;
  link.default_bh_rlc_ch = default_bh_ch_id;
  link.active_bh_rlc_chs = {default_bh_ch_id};
  link.metric            = 1;
  link.active            = true;
  add_or_update_bh_link(link);

  logger.info("Migrated {} (old_ue={} -> new_ue={} bap=0x{:03x} new_parent_bap=0x{:03x} new_parent_du={})",
              node_it->second.role == iab_node_role::mobile_iab_node ? "mobile-IAB-MT" : "IAB-MT",
              old_ue_index,
              new_ue_index,
              child_bap,
              clean_parent_bap,
              new_parent_du_index);
  return true;
}

bool iab_topology_manager::detach_miab_mt_for_inter_donor(uint16_t bap_addr)
{
  const uint16_t clean_bap = static_cast<uint16_t>(bap_addr & 0x3ffU);
  auto           node_it   = nodes.find(clean_bap);
  if (node_it == nodes.end() or node_it->second.role == iab_node_role::donor_du) {
    return false;
  }
  if (node_it->second.mt_ue_index.has_value()) {
    reserved_ue_bap_addrs.erase(*node_it->second.mt_ue_index);
    node_it->second.mt_ue_index.reset();
  }
  node_it->second.parent_du_index.reset();
  node_it->second.parent_bap_address.reset();
  links.erase(std::remove_if(links.begin(),
                             links.end(),
                             [clean_bap](const iab_bh_link& l) { return l.child_bap_addr == clean_bap; }),
              links.end());
  logger.info("Detached old Donor-1 BH leg for migrating mIAB node bap=0x{:03x} (DU anchor preserved)", clean_bap);
  return true;
}

bool iab_topology_manager::update_node_tnl_ips(uint16_t             bap_addr,
                                               span<const uint32_t> f1c_ips,
                                               span<const uint32_t> f1u_ips)
{
  const uint16_t clean_bap = static_cast<uint16_t>(bap_addr & 0x3ffU);
  auto           node_it   = nodes.find(clean_bap);
  if (node_it == nodes.end()) {
    return false;
  }
  release_node_ips(node_it->second);
  node_it->second.tnl_ipv4_addrs.assign(f1c_ips.begin(), f1c_ips.end());
  if (not f1u_ips.empty()) {
    node_it->second.f1u_tnl_ipv4_addrs.assign(f1u_ips.begin(), f1u_ips.end());
  } else {
    node_it->second.f1u_tnl_ipv4_addrs.assign(f1c_ips.begin(), f1c_ips.end());
  }
  for (uint32_t ip : node_it->second.tnl_ipv4_addrs) {
    allocated_ipv4_u32s.insert(ip);
  }
  for (uint32_t ip : node_it->second.f1u_tnl_ipv4_addrs) {
    allocated_ipv4_u32s.insert(ip);
  }
  logger.info("Updated TNL IPv4 addresses for mIAB node bap=0x{:03x} (f1c={} f1u={})",
              clean_bap,
              node_it->second.tnl_ipv4_addrs.size(),
              node_it->second.f1u_tnl_ipv4_addrs.size());
  return true;
}

bool iab_topology_manager::add_or_update_bh_link(const iab_bh_link& link)
{
  if (link.parent_bap_addr == 0U or link.child_bap_addr == 0U or link.parent_bap_addr == link.child_bap_addr) {
    return false;
  }

  for (auto& existing : links) {
    if (existing.parent_bap_addr == link.parent_bap_addr and existing.child_bap_addr == link.child_bap_addr) {
      existing                   = link;
      existing.metric            = std::max<uint32_t>(1U, link.metric);
      if (existing.active_bh_rlc_chs.empty()) {
        existing.active_bh_rlc_chs.push_back(existing.default_bh_rlc_ch);
      }
      return true;
    }
  }

  iab_bh_link added = link;
  added.metric      = std::max<uint32_t>(1U, added.metric);
  if (added.active_bh_rlc_chs.empty()) {
    added.active_bh_rlc_chs.push_back(added.default_bh_rlc_ch);
  }
  links.push_back(std::move(added));
  return true;
}

void iab_topology_manager::configure_nrdc(bool enabled, std::vector<uint8_t> dscp_list)
{
  nrdc_enabled_cfg = enabled;
  scg_dscp_cfg     = std::move(dscp_list);
}

bool iab_topology_manager::register_iab_scg_link(uint16_t             child_bap_addr,
                                                 uint16_t             scg_parent_bap_addr,
                                                 cu_cp_du_index_t     scg_parent_du_idx,
                                                 span<const uint32_t> scg_tnl_ips,
                                                 uint16_t             default_bh_rlc_ch,
                                                 uint32_t             link_metric)
{
  const uint16_t clean_child  = static_cast<uint16_t>(child_bap_addr & 0x3ffU);
  const uint16_t clean_parent = static_cast<uint16_t>(scg_parent_bap_addr & 0x3ffU);
  if (clean_child == 0U or clean_parent == 0U or clean_child == clean_parent) {
    return false;
  }
  auto it = nodes.find(clean_child);
  if (it == nodes.end()) {
    return false;
  }
  it->second.scg_parent_bap_address = clean_parent;
  if (scg_parent_du_idx != cu_cp_du_index_t::invalid) {
    it->second.scg_parent_du_index = scg_parent_du_idx;
  }
  for (uint32_t ip : scg_tnl_ips) {
    if (std::find(it->second.scg_tnl_ipv4_addrs.begin(), it->second.scg_tnl_ipv4_addrs.end(), ip) ==
        it->second.scg_tnl_ipv4_addrs.end()) {
      it->second.scg_tnl_ipv4_addrs.push_back(ip);
    }
    allocated_ipv4_u32s.insert(ip);
  }

  // Ensure an external SCG Donor-DU exists in active_nodes for graph routing when inter-donor.
  if (nodes.find(clean_parent) == nodes.end()) {
    iab_node_record& ext_parent      = nodes[clean_parent];
    ext_parent.bap_address           = clean_parent;
    ext_parent.role                  = iab_node_role::donor_du;
    ext_parent.is_integrated         = true;
    ext_parent.bap_mapping_capable   = false;
  }
  if (clean_parent != donor_bap_addr) {
    iab_bh_link transit;
    transit.parent_bap_addr   = donor_bap_addr;
    transit.child_bap_addr    = clean_parent;
    transit.default_bh_rlc_ch = 1;
    transit.active_bh_rlc_chs = {1};
    transit.metric            = 1;
    transit.active            = true;
    add_or_update_bh_link(transit);
  }

  iab_bh_link scg_link;
  scg_link.parent_bap_addr   = clean_parent;
  scg_link.child_bap_addr    = clean_child;
  scg_link.parent_du_index   = scg_parent_du_idx;
  scg_link.default_bh_rlc_ch = default_bh_rlc_ch;
  scg_link.active_bh_rlc_chs = {default_bh_rlc_ch};
  scg_link.metric            = std::max<uint32_t>(2U, link_metric);
  scg_link.active            = true;
  scg_link.is_scg_link       = true;
  add_or_update_bh_link(scg_link);

  logger.info("Registered NR-DC SCG link child_bap=0x{:03x} -> scg_parent_bap=0x{:03x} (du={})",
              clean_child,
              clean_parent,
              scg_parent_du_idx);
  return true;
}

bool iab_topology_manager::clear_iab_scg_link(uint16_t child_bap_addr)
{
  const uint16_t clean_child = static_cast<uint16_t>(child_bap_addr & 0x3ffU);
  auto           it          = nodes.find(clean_child);
  if (it == nodes.end() or not it->second.scg_parent_bap_address.has_value()) {
    return false;
  }
  const uint16_t scg_parent = *it->second.scg_parent_bap_address;
  it->second.scg_parent_bap_address.reset();
  it->second.scg_parent_du_index.reset();
  for (uint32_t ip : it->second.scg_tnl_ipv4_addrs) {
    allocated_ipv4_u32s.erase(ip);
  }
  it->second.scg_tnl_ipv4_addrs.clear();
  for (auto& link : links) {
    if (link.is_scg_link and link.parent_bap_addr == scg_parent and link.child_bap_addr == clean_child) {
      link.active = false;
    }
  }
  logger.info("Cleared NR-DC SCG link for child_bap=0x{:03x} (old scg_parent=0x{:03x})", clean_child, scg_parent);
  return true;
}

bool iab_topology_manager::set_bh_link_active(uint16_t parent_bap_addr, uint16_t child_bap_addr, bool active)
{
  bool changed = false;
  for (auto& link : links) {
    if (link.parent_bap_addr == parent_bap_addr and link.child_bap_addr == child_bap_addr) {
      if (link.active != active) {
        link.active = active;
        changed     = true;
      }
    }
  }
  return changed;
}

iab_child_du_binding_result iab_topology_manager::bind_child_iab_du(cu_cp_du_index_t        du_idx,
                                                                    gnb_du_id_t             du_id,
                                                                    std::optional<uint16_t> req_bap_addr,
                                                                    span<const uint32_t>    req_tnl_ips)
{
  iab_child_du_binding_result result;
  iab_node_record*            matched_node = nullptr;

  // Priority 1: exact match on non-Donor bap_address.
  if (req_bap_addr.has_value()) {
    const uint16_t bap = static_cast<uint16_t>(*req_bap_addr & 0x3ffU);
    if (auto it = nodes.find(bap); it != nodes.end() and it->second.role != iab_node_role::donor_du) {
      matched_node = &it->second;
    }
  }

  // Priority 2: match by any advertised TNL IPv4 address matching an integrated child IAB-MT.
  if (matched_node == nullptr and not req_tnl_ips.empty()) {
    for (auto& [bap, rec] : nodes) {
      (void)bap;
      if (rec.role == iab_node_role::donor_du) {
        continue;
      }
      auto has_ip_overlap = [&](const std::vector<uint32_t>& known) {
        return std::any_of(req_tnl_ips.begin(), req_tnl_ips.end(), [&](uint32_t ip) {
          return std::find(known.begin(), known.end(), ip) != known.end();
        });
      };
      if (has_ip_overlap(rec.tnl_ipv4_addrs) or has_ip_overlap(rec.f1u_tnl_ipv4_addrs)) {
        matched_node = &rec;
        break;
      }
    }
  }

  if (matched_node == nullptr) {
    return result;
  }

  matched_node->du_index            = du_idx;
  matched_node->gnb_du_id           = du_id;
  matched_node->bap_mapping_capable = req_bap_addr.has_value();
  for (uint32_t ip : req_tnl_ips) {
    if (std::find(matched_node->tnl_ipv4_addrs.begin(), matched_node->tnl_ipv4_addrs.end(), ip) ==
        matched_node->tnl_ipv4_addrs.end()) {
      matched_node->tnl_ipv4_addrs.push_back(ip);
    }
    allocated_ipv4_u32s.insert(ip);
  }

  result.matched            = true;
  result.bap_address        = matched_node->bap_address;
  result.donor_bap_address  = donor_bap_addr;
  result.parent_bap_address = matched_node->parent_bap_address;

  uint16_t parent_bap = matched_node->parent_bap_address.value_or(donor_bap_addr);
  uint16_t bh_ch      = 1U;
  for (const auto& link : links) {
    if (link.active and link.child_bap_addr == matched_node->bap_address) {
      parent_bap = link.parent_bap_addr;
      bh_ch      = link.default_bh_rlc_ch;
      break;
    }
  }
  result.default_bh_rlc_ch = bh_ch;

  if (const auto* donor = find_node(donor_bap_addr); donor != nullptr) {
    for (uint32_t donor_ip : donor->tnl_ipv4_addrs) {
      f1ap_transport_up_layer_address_info info;
      info.ipsec_tnl_address = u32_to_tla(donor_ip);
      result.donor_tnl_addr_info.push_back(std::move(info));
    }
  }

  // Build UL BH non-UP traffic mapping toward Donor-DU using primary path_id = 0.
  for (f1ap_non_up_traffic_type t :
       {f1ap_non_up_traffic_type::ue_associated, f1ap_non_up_traffic_type::non_ue_associated, f1ap_non_up_traffic_type::non_f1}) {
    f1ap_ul_bh_non_up_traffic_map_item item;
    item.non_up_traffic_type    = t;
    item.bh_info.bap_routing_id = f1ap_bap_routing_id{donor_bap_addr, 0U};
    item.bh_info.egress_bh_rlc_ch_list.push_back({parent_bap, bh_ch});
    result.ul_bh_non_up_traffic_map.push_back(std::move(item));
  }

  logger.info("Bound child IAB-DU (du_index={} gnb_du_id={} bap=0x{:03x} parent_bap=0x{:03x} bap_mapping_capable={})",
              du_idx,
              static_cast<uint64_t>(du_id),
              matched_node->bap_address,
              parent_bap,
              matched_node->bap_mapping_capable);
  return result;
}

bool iab_topology_manager::record_du_ul_up_tnl_info(cu_cp_du_index_t                            du_idx,
                                                    span<const f1ap_ul_up_tnl_info_to_update_item> items)
{
  du_ul_up_tnl_updates[du_idx].assign(items.begin(), items.end());
  return not items.empty();
}

void iab_topology_manager::on_miab_f1_setup_outcome(cu_cp_du_index_t                             du_idx,
                                                    const f1ap_miab_f1_setup_outcome_notification& notif)
{
  if (auto bap_opt = find_bap_by_du_index(du_idx); bap_opt.has_value()) {
    logger.debug("du={}: mIAB F1SetupOutcomeNotification for bap=0x{:03x} success={}",
                 du_idx,
                 *bap_opt,
                 notif.success);
  }
}

void iab_topology_manager::release_node_ips(const iab_node_record& node)
{
  const uint32_t donor_tun_ip = make_ipv4_u32(1U);
  for (uint32_t ip : node.tnl_ipv4_addrs) {
    if (ip != donor_tun_ip) {
      allocated_ipv4_u32s.erase(ip);
    }
  }
  for (uint32_t ip : node.f1u_tnl_ipv4_addrs) {
    if (ip != donor_tun_ip) {
      allocated_ipv4_u32s.erase(ip);
    }
  }
}

bool iab_topology_manager::on_du_removed(cu_cp_du_index_t du_idx)
{
  bool dirty = false;
  du_ul_up_tnl_updates.erase(du_idx);

  std::optional<uint16_t> removed_bap = find_bap_by_du_index(du_idx);
  if (not removed_bap.has_value()) {
    return false;
  }

  auto node_it = nodes.find(*removed_bap);
  if (node_it == nodes.end()) {
    return false;
  }

  const uint16_t bap = *removed_bap;
  committed_du_plans.erase(bap);

  // Deactivate any BH link whose parent DU was this removed DU.
  for (auto& link : links) {
    if (link.parent_du_index == du_idx or link.parent_bap_addr == bap) {
      if (link.active) {
        link.active = false;
        dirty       = true;
      }
    }
  }

  if (node_it->second.role == iab_node_role::donor_du) {
    node_it->second.du_index            = std::nullopt;
    node_it->second.bap_mapping_capable = false;
    nodes.erase(node_it);
    dirty = true;
  } else if (not node_it->second.mt_ue_index.has_value()) {
    // Node has no active MT context; remove it and all incident links, recycling its BAP/IPs.
    release_node_ips(node_it->second);
    links.erase(std::remove_if(links.begin(),
                               links.end(),
                               [bap](const iab_bh_link& l) {
                                 return l.parent_bap_addr == bap or l.child_bap_addr == bap;
                               }),
                links.end());
    nodes.erase(node_it);
    dirty = true;
  } else {
    // Detach DU presence and mark node non-forwarding if it acted as transit DU.
    node_it->second.du_index            = std::nullopt;
    node_it->second.gnb_du_id           = gnb_du_id_t::invalid;
    node_it->second.bap_mapping_capable = false;
    dirty                               = true;
  }

  logger.info("Removed IAB DU state (du_index={} bap=0x{:03x} dirty={})", du_idx, bap, dirty);
  return dirty;
}

bool iab_topology_manager::on_ue_removed(cu_cp_ue_index_t ue_idx)
{
  bool dirty = false;
  reserved_ue_bap_addrs.erase(ue_idx);

  // Remove any links belonging to this child MT UE.
  for (auto it = links.begin(); it != links.end();) {
    if (it->child_mt_ue_index == ue_idx) {
      dirty = true;
      it    = links.erase(it);
    } else {
      ++it;
    }
  }

  std::optional<uint16_t> removed_bap = find_bap_by_ue_index(ue_idx);
  if (removed_bap.has_value()) {
    const uint16_t bap = *removed_bap;
    if (auto node_it = nodes.find(bap); node_it != nodes.end()) {
      const bool has_other_active_parent = std::any_of(links.begin(), links.end(), [bap](const iab_bh_link& l) {
        return l.active and l.child_bap_addr == bap;
      });
      if (not has_other_active_parent) {
        release_node_ips(node_it->second);
        committed_du_plans.erase(bap);
        // Also deactivate downstream links from this detached node.
        for (auto& link : links) {
          if (link.parent_bap_addr == bap) {
            link.active = false;
          }
        }
        nodes.erase(node_it);
      } else {
        node_it->second.mt_ue_index.reset();
      }
      dirty = true;
    }
  }

  if (dirty) {
    logger.info("Removed IAB-MT UE state (ue={}) and marked routes dirty", ue_idx);
  }
  return dirty;
}

std::optional<uint16_t> iab_topology_manager::find_bap_by_du_index(cu_cp_du_index_t du_idx) const
{
  for (const auto& [bap, rec] : nodes) {
    if (rec.du_index == du_idx) {
      return bap;
    }
  }
  return std::nullopt;
}

std::optional<uint16_t> iab_topology_manager::find_bap_by_ue_index(cu_cp_ue_index_t ue_idx) const
{
  for (const auto& [bap, rec] : nodes) {
    if (rec.mt_ue_index == ue_idx) {
      return bap;
    }
  }
  return std::nullopt;
}

const iab_node_record* iab_topology_manager::find_node(uint16_t bap_addr) const
{
  auto it = nodes.find(static_cast<uint16_t>(bap_addr & 0x3ffU));
  return it != nodes.end() ? &it->second : nullptr;
}

std::vector<iab_bh_link> iab_topology_manager::get_links() const
{
  return links;
}

iab_topology_snapshot iab_topology_manager::snapshot() const
{
  iab_topology_snapshot snap;
  snap.donor_bap_address = donor_bap_addr;
  snap.nrdc_enabled      = nrdc_enabled_cfg;
  snap.scg_dscp_list     = scg_dscp_cfg;
  snap.nodes.reserve(nodes.size());
  for (const auto& [bap, rec] : nodes) {
    (void)bap;
    snap.nodes.push_back(rec);
  }
  for (const auto& link : links) {
    if (link.active) {
      snap.active_links.push_back(link);
    }
  }
  return snap;
}

const iab_node_routing_plan* iab_topology_manager::find_committed_plan(uint16_t bap_addr) const
{
  auto it = committed_du_plans.find(static_cast<uint16_t>(bap_addr & 0x3ffU));
  return it != committed_du_plans.end() ? &it->second : nullptr;
}

void iab_topology_manager::commit_du_routing_plan(uint16_t bap_addr, iab_node_routing_plan plan)
{
  committed_du_plans[static_cast<uint16_t>(bap_addr & 0x3ffU)] = std::move(plan);
}

void iab_topology_manager::clear_committed_du_routing_plan(uint16_t bap_addr)
{
  committed_du_plans.erase(static_cast<uint16_t>(bap_addr & 0x3ffU));
}

std::vector<f1ap_ul_up_tnl_info_to_update_item>
iab_topology_manager::get_du_ul_up_tnl_info(cu_cp_du_index_t du_idx) const
{
  auto it = du_ul_up_tnl_updates.find(du_idx);
  return it != du_ul_up_tnl_updates.end() ? it->second : std::vector<f1ap_ul_up_tnl_info_to_update_item>{};
}
