// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "ocudu/bap/bap_mapping.h"
#include "ocudu/adt/byte_buffer.h"
#include <algorithm>

using namespace ocudu;

bap_parsed_ip_info_t ocudu::parse_ip_packet_header(span<const uint8_t> pkt) noexcept
{
  bap_parsed_ip_info_t info{};
  if (pkt.empty()) {
    return info;
  }

  const auto version = static_cast<uint8_t>((pkt[0] >> 4U) & 0x0FU);
  if (version == 4U) {
    const auto ihl = static_cast<uint8_t>(pkt[0] & 0x0FU);
    if (ihl < 5U || pkt.size() < 20U) {
      return info;
    }
    info.valid   = true;
    info.is_ipv6 = false;
    info.dscp    = static_cast<uint8_t>((pkt[1] >> 2U) & 0x3FU);
    std::copy_n(pkt.data() + 16, 4, info.dst_addr.begin());
    return info;
  }

  if (version == 6U) {
    if (pkt.size() < 40U) {
      return info;
    }
    info.valid   = true;
    info.is_ipv6 = true;
    info.dscp    = static_cast<uint8_t>(((pkt[0] & 0x0FU) << 2U) | ((pkt[1] >> 6U) & 0x03U));
    info.ipv6_flow_label =
        (static_cast<uint32_t>(pkt[1] & 0x0FU) << 16U) | (static_cast<uint32_t>(pkt[2]) << 8U) | pkt[3];
    std::copy_n(pkt.data() + 24, 16, info.dst_addr.begin());
    return info;
  }

  return info;
}

bap_parsed_ip_info_t ocudu::parse_ip_packet_header(const byte_buffer_view& pkt) noexcept
{
  std::array<uint8_t, 40> hdr_buf{};
  const size_t            copied = copy_segments(pkt, hdr_buf);
  return parse_ip_packet_header(span<const uint8_t>{hdr_buf.data(), copied});
}

void bap_traffic_map_table::set_default_ul(const bap_routing_id_t& routing_id,
                                           bap_address_t           next_hop,
                                           bh_rlc_channel_id_t     egress_ch) noexcept
{
  if (!routing_id.is_valid() || !is_valid_bap_address(next_hop)) {
    default_ul.reset();
    return;
  }
  default_ul = bap_non_up_map_target_t{routing_id, next_hop, egress_ch};
}

bool bap_traffic_map_table::add_ip_mapping(const bap_traffic_map_entry_t& entry) noexcept
{
  if (!entry.routing_id.is_valid()) {
    return false;
  }
  const uint8_t max_prefix = entry.dst_ip.is_ipv6 ? 128U : 32U;
  if (entry.dst_ip.prefix_len > max_prefix) {
    return false;
  }
  if (entry.ipv6_flow_label.has_value() && (!entry.dst_ip.is_ipv6 || *entry.ipv6_flow_label > MAX_IPV6_FLOW_LABEL)) {
    return false;
  }
  for (uint8_t dscp : entry.dscp_list) {
    if (dscp > MAX_BAP_DSCP) {
      return false;
    }
  }
  if (ip_entries.full()) {
    return false;
  }
  ip_entries.push_back(entry);
  return true;
}

size_t bap_traffic_map_table::remove_ip_mappings(const bap_ip_addr_t& dst_ip) noexcept
{
  size_t removed = 0;
  for (auto it = ip_entries.begin(); it != ip_entries.end();) {
    if (it->dst_ip == dst_ip) {
      it = ip_entries.erase(it);
      ++removed;
    } else {
      ++it;
    }
  }
  return removed;
}

bool bap_traffic_map_table::add_or_update_non_up_mapping(bap_non_up_traffic_type_t      type,
                                                         const bap_non_up_map_target_t& target) noexcept
{
  if (!target.routing_id.is_valid()) {
    return false;
  }
  auto it = non_up_entries.find(type);
  if (it != non_up_entries.end()) {
    it->second = target;
    return true;
  }
  if (non_up_entries.size() >= non_up_entries.max_size()) {
    return false;
  }
  non_up_entries.emplace(type, target);
  return true;
}

bool bap_traffic_map_table::remove_non_up_mapping(bap_non_up_traffic_type_t type) noexcept
{
  return non_up_entries.erase(type) > 0U;
}

std::optional<bap_non_up_map_target_t> bap_traffic_map_table::lookup_ip(const bap_parsed_ip_info_t& ip_info) const noexcept
{
  if (!ip_info.valid) {
    return std::nullopt;
  }

  const bap_traffic_map_entry_t* best_entry       = nullptr;
  int                            best_prefix      = -1;
  int                            best_specificity = -1;

  const span<const uint8_t> dst_span{ip_info.dst_addr.data(), ip_info.is_ipv6 ? 16U : 4U};

  for (const auto& entry : ip_entries) {
    if (!entry.dst_ip.matches(dst_span, ip_info.is_ipv6)) {
      continue;
    }
    if (entry.ipv6_flow_label.has_value()) {
      if (!ip_info.is_ipv6 || *entry.ipv6_flow_label != ip_info.ipv6_flow_label) {
        continue;
      }
    }
    if (!entry.dscp_list.empty()) {
      const bool dscp_match =
          std::any_of(entry.dscp_list.begin(), entry.dscp_list.end(), [&ip_info](uint8_t d) { return d == ip_info.dscp; });
      if (!dscp_match) {
        continue;
      }
    }

    const int prefix_score      = static_cast<int>(entry.dst_ip.prefix_len);
    const int specificity_score = (entry.ipv6_flow_label.has_value() ? 1 : 0) + (!entry.dscp_list.empty() ? 1 : 0);

    if (prefix_score > best_prefix || (prefix_score == best_prefix && specificity_score > best_specificity)) {
      best_entry       = &entry;
      best_prefix      = prefix_score;
      best_specificity = specificity_score;
    }
  }

  if (best_entry != nullptr) {
    return bap_non_up_map_target_t{best_entry->routing_id, best_entry->next_hop, best_entry->egress_ch};
  }

  return default_ul;
}

std::optional<bap_non_up_map_target_t>
bap_traffic_map_table::lookup_non_up(bap_non_up_traffic_type_t type) const noexcept
{
  auto it = non_up_entries.find(type);
  if (it != non_up_entries.cend()) {
    return it->second;
  }
  if (type != bap_non_up_traffic_type_t::all) {
    auto all_it = non_up_entries.find(bap_non_up_traffic_type_t::all);
    if (all_it != non_up_entries.cend()) {
      return all_it->second;
    }
  }
  return default_ul;
}

void bap_traffic_map_table::clear() noexcept
{
  ip_entries.clear();
  non_up_entries.clear();
  default_ul.reset();
}

bool bap_transit_map_table::add_or_update_mapping(const bap_transit_map_key_t& key,
                                                  bh_rlc_channel_id_t          egress_ch) noexcept
{
  if (!is_valid_bap_address(key.next_hop)) {
    return false;
  }
  if (key.prior_hop != INVALID_BAP_ADDRESS && !is_valid_bap_address(key.prior_hop)) {
    return false;
  }
  const transit_key_t ikey = to_key(key);
  auto                it   = entries.find(ikey);
  if (it != entries.end()) {
    it->second = egress_ch;
    return true;
  }
  if (entries.size() >= entries.max_size()) {
    return false;
  }
  entries.emplace(ikey, egress_ch);
  return true;
}

bool bap_transit_map_table::remove_mapping(const bap_transit_map_key_t& key) noexcept
{
  return entries.erase(to_key(key)) > 0U;
}

std::optional<bh_rlc_channel_id_t> bap_transit_map_table::lookup(bap_address_t                      prior_hop,
                                                                 std::optional<bh_rlc_channel_id_t> ingress_ch,
                                                                 bap_address_t next_hop) const noexcept
{
  if (!is_valid_bap_address(next_hop)) {
    return std::nullopt;
  }

  // 1. Exact (prior_hop, ingress_ch, next_hop)
  if (is_valid_bap_address(prior_hop) && ingress_ch.has_value()) {
    auto it = entries.find(to_key(bap_transit_map_key_t{prior_hop, ingress_ch, next_hop}));
    if (it != entries.cend()) {
      return it->second;
    }
  }

  // 2. Wildcard ingress (prior_hop, nullopt, next_hop)
  if (is_valid_bap_address(prior_hop)) {
    auto it = entries.find(to_key(bap_transit_map_key_t{prior_hop, std::nullopt, next_hop}));
    if (it != entries.cend()) {
      return it->second;
    }
  }

  // 3. Wildcard prior (INVALID_BAP_ADDRESS, ingress_ch, next_hop)
  if (ingress_ch.has_value()) {
    auto it = entries.find(to_key(bap_transit_map_key_t{INVALID_BAP_ADDRESS, ingress_ch, next_hop}));
    if (it != entries.cend()) {
      return it->second;
    }
  }

  // 4. Wildcard both (INVALID_BAP_ADDRESS, nullopt, next_hop)
  auto it = entries.find(to_key(bap_transit_map_key_t{INVALID_BAP_ADDRESS, std::nullopt, next_hop}));
  if (it != entries.cend()) {
    return it->second;
  }

  // 5. Fallback default UL channel
  return default_ul_ch;
}

void bap_transit_map_table::clear() noexcept
{
  entries.clear();
  default_ul_ch.reset();
}
