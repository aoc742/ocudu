// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/adt/byte_buffer_view.h"
#include "ocudu/adt/span.h"
#include "ocudu/adt/static_flat_map.h"
#include "ocudu/adt/static_vector.h"
#include "ocudu/bap/bap_types.h"
#include <array>
#include <cstdint>
#include <optional>

namespace ocudu {

/// Parsed IPv4/IPv6 header fields used for TS 38.340 §5.2.1.3 traffic classification.
struct bap_parsed_ip_info_t {
  bool                    valid           = false;
  bool                    is_ipv6         = false;
  uint8_t                 dscp            = 0;
  uint32_t                ipv6_flow_label = 0;
  std::array<uint8_t, 16> dst_addr{};
};

/// Parses IPv4 or IPv6 destination address, 6-bit DSCP, and 20-bit IPv6 Flow Label from a contiguous span.
bap_parsed_ip_info_t parse_ip_packet_header(span<const uint8_t> pkt) noexcept;

/// Parses IPv4/IPv6 header fields from a byte_buffer_view using a stack-only 40-byte buffer (zero heap alloc).
bap_parsed_ip_info_t parse_ip_packet_header(const byte_buffer_view& pkt) noexcept;

/// IP-to-BAP traffic mapping rule (TS 38.340 §5.2.1.3 / TS 38.473 IPtolayer2TrafficMappingInfo).
struct bap_traffic_map_entry_t {
  bap_ip_addr_t              dst_ip;
  static_vector<uint8_t, 64> dscp_list;
  std::optional<uint32_t>    ipv6_flow_label;
  bap_routing_id_t           routing_id;
  bap_address_t              next_hop = INVALID_BAP_ADDRESS;
  bh_rlc_channel_id_t        egress_ch{0};
};

/// Result of a traffic mapping lookup.
struct bap_non_up_map_target_t {
  bap_routing_id_t    routing_id;
  bap_address_t       next_hop = INVALID_BAP_ADDRESS;
  bh_rlc_channel_id_t egress_ch{0};

  friend constexpr bool operator==(const bap_non_up_map_target_t& lhs, const bap_non_up_map_target_t& rhs) noexcept
  {
    return lhs.routing_id == rhs.routing_id && lhs.next_hop == rhs.next_hop && lhs.egress_ch == rhs.egress_ch;
  }
  friend constexpr bool operator!=(const bap_non_up_map_target_t& lhs, const bap_non_up_map_target_t& rhs) noexcept
  {
    return !(lhs == rhs);
  }
};

/// \brief Zero-alloc TS 38.340 §5.2.1.3 UL/DL Traffic-to-BH-RLC mapping table (IP and Non-UP).
class bap_traffic_map_table
{
public:
  /// Configures the default UL routing target fallback when no explicit traffic rule matches.
  void set_default_ul(const bap_routing_id_t& routing_id, bap_address_t next_hop, bh_rlc_channel_id_t egress_ch) noexcept;

  /// Clears the default UL fallback.
  void clear_default_ul() noexcept { default_ul.reset(); }

  /// Adds an IP traffic mapping rule. Returns false if invalid fields or table is full.
  bool add_ip_mapping(const bap_traffic_map_entry_t& entry) noexcept;

  /// Removes all IP traffic mapping rules matching dst_ip. Returns count removed.
  size_t remove_ip_mappings(const bap_ip_addr_t& dst_ip) noexcept;

  /// Adds or updates a non-UP traffic mapping rule. Returns false if invalid or full.
  bool add_or_update_non_up_mapping(bap_non_up_traffic_type_t      type,
                                    const bap_non_up_map_target_t& target) noexcept;

  /// Removes a non-UP traffic mapping rule. Returns true if removed.
  bool remove_non_up_mapping(bap_non_up_traffic_type_t type) noexcept;

  /// Looks up the most specific matching IP traffic rule (longest prefix, then flow label + DSCP specificity),
  /// falling back to default_ul if configured.
  std::optional<bap_non_up_map_target_t> lookup_ip(const bap_parsed_ip_info_t& ip_info) const noexcept;

  /// Looks up a non-UP traffic rule (exact type -> all -> default_ul fallback).
  std::optional<bap_non_up_map_target_t> lookup_non_up(bap_non_up_traffic_type_t type) const noexcept;

  size_t num_ip_entries() const noexcept { return ip_entries.size(); }
  size_t num_non_up_entries() const noexcept { return non_up_entries.size(); }

  void clear() noexcept;

private:
  static_vector<bap_traffic_map_entry_t, BAP_MAX_TRAFFIC_MAP_ENTRIES> ip_entries;
  static_flat_map<bap_non_up_traffic_type_t, bap_non_up_map_target_t, 8> non_up_entries;
  std::optional<bap_non_up_map_target_t>                               default_ul;
};

/// Key for transit BH-RLC channel mapping (TS 38.340 §5.2.1.4 / TS 38.473 BAPlayerBHRLCchannelMappingInfo).
struct bap_transit_map_key_t {
  bap_address_t                      prior_hop = INVALID_BAP_ADDRESS;
  std::optional<bh_rlc_channel_id_t> ingress_ch;
  bap_address_t                      next_hop = INVALID_BAP_ADDRESS;

  friend constexpr bool operator==(const bap_transit_map_key_t& lhs, const bap_transit_map_key_t& rhs) noexcept
  {
    return lhs.prior_hop == rhs.prior_hop && lhs.ingress_ch == rhs.ingress_ch && lhs.next_hop == rhs.next_hop;
  }
  friend constexpr bool operator!=(const bap_transit_map_key_t& lhs, const bap_transit_map_key_t& rhs) noexcept
  {
    return !(lhs == rhs);
  }
  friend constexpr bool operator<(const bap_transit_map_key_t& lhs, const bap_transit_map_key_t& rhs) noexcept
  {
    if (lhs.prior_hop != rhs.prior_hop) {
      return lhs.prior_hop < rhs.prior_hop;
    }
    if (lhs.ingress_ch.has_value() != rhs.ingress_ch.has_value()) {
      return !lhs.ingress_ch.has_value();
    }
    if (lhs.ingress_ch.has_value() && *lhs.ingress_ch != *rhs.ingress_ch) {
      return *lhs.ingress_ch < *rhs.ingress_ch;
    }
    return lhs.next_hop < rhs.next_hop;
  }
};

/// \brief Zero-alloc TS 38.340 §5.2.1.4 Transit BH-RLC Channel Mapping table.
class bap_transit_map_table
{
public:
  /// Configures fallback default UL BH RLC channel for transit when no mapping entry matches.
  void set_default_ul_channel(bh_rlc_channel_id_t ch_id) noexcept { default_ul_ch = ch_id; }

  /// Clears fallback default UL BH RLC channel.
  void clear_default_ul_channel() noexcept { default_ul_ch.reset(); }

  /// Inserts or updates a transit mapping rule. Returns false if next_hop is invalid or table is full.
  bool add_or_update_mapping(const bap_transit_map_key_t& key, bh_rlc_channel_id_t egress_ch) noexcept;

  /// Removes a transit mapping rule. Returns true if removed.
  bool remove_mapping(const bap_transit_map_key_t& key) noexcept;

  /// Looks up egress BH RLC channel with specificity precedence:
  /// 1. (prior_hop, ingress_ch, next_hop)
  /// 2. (prior_hop, nullopt, next_hop)
  /// 3. (INVALID_BAP_ADDRESS, ingress_ch, next_hop)
  /// 4. (INVALID_BAP_ADDRESS, nullopt, next_hop)
  /// 5. default_ul_ch if configured
  std::optional<bh_rlc_channel_id_t> lookup(bap_address_t                      prior_hop,
                                            std::optional<bh_rlc_channel_id_t> ingress_ch,
                                            bap_address_t                      next_hop) const noexcept;

  size_t num_entries() const noexcept { return entries.size(); }

  void clear() noexcept;

private:
  struct transit_key_t {
    uint16_t prior_hop;
    uint16_t ingress_ch;
    uint8_t  has_ingress_ch;
    uint16_t next_hop;

    friend constexpr bool operator<(const transit_key_t& lhs, const transit_key_t& rhs) noexcept
    {
      if (lhs.prior_hop != rhs.prior_hop) {
        return lhs.prior_hop < rhs.prior_hop;
      }
      if (lhs.has_ingress_ch != rhs.has_ingress_ch) {
        return lhs.has_ingress_ch < rhs.has_ingress_ch;
      }
      if (lhs.has_ingress_ch != 0U && lhs.ingress_ch != rhs.ingress_ch) {
        return lhs.ingress_ch < rhs.ingress_ch;
      }
      return lhs.next_hop < rhs.next_hop;
    }
  };

  static constexpr transit_key_t to_key(const bap_transit_map_key_t& key) noexcept
  {
    return transit_key_t{key.prior_hop.value(),
                         key.ingress_ch.has_value() ? key.ingress_ch->value() : static_cast<uint16_t>(0),
                         key.ingress_ch.has_value() ? static_cast<uint8_t>(1) : static_cast<uint8_t>(0),
                         key.next_hop.value()};
  }

  static_flat_map<transit_key_t, bh_rlc_channel_id_t, BAP_MAX_TRANSIT_MAP_ENTRIES> entries;
  std::optional<bh_rlc_channel_id_t>                                                default_ul_ch;
};

} // namespace ocudu
