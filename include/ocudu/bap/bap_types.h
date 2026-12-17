// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/adt/byte_buffer.h"
#include "ocudu/adt/span.h"
#include "ocudu/adt/strong_type.h"
#include "fmt/base.h"
#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace ocudu {

/// 3GPP TS 38.340 / TS 38.473 BAP field limits and wire sizes.
constexpr uint16_t MAX_BAP_ADDRESS             = 1023;
constexpr uint16_t MAX_BAP_PATH_ID             = 1023;
constexpr uint32_t MAX_BAP_AVAIL_BUF_KB        = 0xFFFFFFU;
constexpr uint8_t  MAX_BAP_DSCP                = 63;
constexpr uint32_t MAX_IPV6_FLOW_LABEL         = 0xFFFFFU;
constexpr size_t   BAP_DATA_HDR_LEN            = 3;
constexpr size_t   BAP_CTRL_HDR_LEN            = 1;
constexpr size_t   BAP_FC_PER_CH_ENTRY_LEN     = 5;
constexpr size_t   BAP_FC_PER_ROUTE_ENTRY_LEN  = 6;
constexpr size_t   BAP_MAX_FC_ENTRIES          = 64;
constexpr size_t   BAP_MAX_ROUTING_ENTRIES     = 256;
constexpr size_t   BAP_MAX_REWRITE_ENTRIES     = 128;
constexpr size_t   BAP_MAX_TRAFFIC_MAP_ENTRIES = 256;
constexpr size_t   BAP_MAX_TRANSIT_MAP_ENTRIES = 256;
constexpr size_t   BAP_MAX_CHILD_PEERS         = 64;

/// 10-bit BAP Address (TS 38.340 §6.2.2, TS 38.473 §9.3.1.94).
struct bap_address_tag {};
using bap_address_t = strong_type<uint16_t, bap_address_tag, strong_equality, strong_comparison>;

constexpr bap_address_t INVALID_BAP_ADDRESS{0xFFFFU};

constexpr bool is_valid_bap_address(bap_address_t addr) noexcept
{
  return addr.value() <= MAX_BAP_ADDRESS;
}

/// 10-bit BAP Path ID (TS 38.340 §6.2.2, TS 38.473 §9.3.1.94).
struct bap_path_id_tag {};
using bap_path_id_t = strong_type<uint16_t, bap_path_id_tag, strong_equality, strong_comparison>;

constexpr bap_path_id_t INVALID_BAP_PATH_ID{0xFFFFU};

constexpr bool is_valid_bap_path_id(bap_path_id_t path) noexcept
{
  return path.value() <= MAX_BAP_PATH_ID;
}

/// BAP Routing ID: (Destination BAP Address, Path ID) pair (TS 38.340 §5.2.1.1).
struct bap_routing_id_t {
  bap_address_t bap_address{0};
  bap_path_id_t path_id{0};

  constexpr bool is_valid() const noexcept
  {
    return is_valid_bap_address(bap_address) && is_valid_bap_path_id(path_id);
  }

  friend constexpr bool operator==(const bap_routing_id_t& lhs, const bap_routing_id_t& rhs) noexcept
  {
    return lhs.bap_address == rhs.bap_address && lhs.path_id == rhs.path_id;
  }

  friend constexpr bool operator!=(const bap_routing_id_t& lhs, const bap_routing_id_t& rhs) noexcept
  {
    return !(lhs == rhs);
  }

  friend constexpr bool operator<(const bap_routing_id_t& lhs, const bap_routing_id_t& rhs) noexcept
  {
    if (lhs.bap_address != rhs.bap_address) {
      return lhs.bap_address < rhs.bap_address;
    }
    return lhs.path_id < rhs.path_id;
  }
};

/// 16-bit BH RLC Channel ID (TS 38.340 §6.2.3, TS 38.473 §9.3.1.95).
struct bh_rlc_channel_id_tag {};
using bh_rlc_channel_id_t = strong_type<uint16_t, bh_rlc_channel_id_tag, strong_equality, strong_comparison>;

/// Role of the BAP entity in the IAB topology.
enum class bap_node_role_t : uint8_t { donor_du = 0, iab_du, iab_mt };

/// Flow control feedback format configured for the BAP entity (TS 38.340 §5.3).
enum class bap_fc_feedback_type_t : uint8_t { none = 0, per_bh_rlc_ch, per_routing_id, both };

/// Non-UP traffic classification types (TS 38.340 §5.2.1.3 / TS 38.473).
enum class bap_non_up_traffic_type_t : uint8_t {
  f1ap_ue_associated = 0,
  f1ap_non_ue_associated,
  non_f1,
  all
};

/// Backhaul RLF state for a peer link (TS 38.340 §5.4).
enum class bap_bh_rlf_state_t : uint8_t { normal = 0, rlf_detected, recovering };

/// IPv4/IPv6 address + prefix length for TS 38.340 §5.2.1.3 traffic mapping.
struct bap_ip_addr_t {
  bool                    is_ipv6    = false;
  uint8_t                 prefix_len = 32;
  std::array<uint8_t, 16> bytes{};

  /// Construct an IPv4 prefix from a 32-bit network-byte-order integer (e.g. in_addr::s_addr / htonl()).
  static bap_ip_addr_t from_ipv4_be(uint32_t ipv4_net_be, uint8_t prefix = 32) noexcept
  {
    bap_ip_addr_t addr{};
    addr.is_ipv6    = false;
    addr.prefix_len = prefix;
    std::memcpy(addr.bytes.data(), &ipv4_net_be, 4);
    return addr;
  }

  /// Construct an IPv4 prefix from 4 network-order octets.
  static constexpr bap_ip_addr_t from_ipv4_bytes(std::array<uint8_t, 4> octets, uint8_t prefix = 32) noexcept
  {
    bap_ip_addr_t addr{};
    addr.is_ipv6    = false;
    addr.prefix_len = prefix;
    for (size_t i = 0; i < 4; ++i) {
      addr.bytes[i] = octets[i];
    }
    return addr;
  }

  /// Construct an IPv6 prefix from 16 network-order octets.
  static constexpr bap_ip_addr_t from_ipv6_bytes(std::array<uint8_t, 16> octets, uint8_t prefix = 128) noexcept
  {
    bap_ip_addr_t addr{};
    addr.is_ipv6    = true;
    addr.prefix_len = prefix;
    addr.bytes      = octets;
    return addr;
  }

  /// Match a packet destination IP (4 bytes for IPv4, 16 bytes for IPv6) against this prefix.
  bool matches(span<const uint8_t> pkt_dst_ip, bool pkt_is_ipv6) const noexcept
  {
    if (is_ipv6 != pkt_is_ipv6) {
      return false;
    }
    const size_t addr_len = is_ipv6 ? 16U : 4U;
    if (pkt_dst_ip.size() != addr_len) {
      return false;
    }
    const uint8_t max_prefix = is_ipv6 ? 128U : 32U;
    if (prefix_len > max_prefix) {
      return false;
    }
    if (prefix_len == 0U) {
      return true;
    }
    const size_t full_bytes = prefix_len / 8U;
    for (size_t i = 0; i < full_bytes; ++i) {
      if (bytes[i] != pkt_dst_ip[i]) {
        return false;
      }
    }
    const uint8_t rem_bits = prefix_len % 8U;
    if (rem_bits != 0U) {
      const auto mask = static_cast<uint8_t>((0xFFU << (8U - rem_bits)) & 0xFFU);
      if ((bytes[full_bytes] & mask) != (pkt_dst_ip[full_bytes] & mask)) {
        return false;
      }
    }
    return true;
  }

  friend constexpr bool operator==(const bap_ip_addr_t& lhs, const bap_ip_addr_t& rhs) noexcept
  {
    if (lhs.is_ipv6 != rhs.is_ipv6 || lhs.prefix_len != rhs.prefix_len) {
      return false;
    }
    const size_t len = lhs.is_ipv6 ? 16U : 4U;
    for (size_t i = 0; i < len; ++i) {
      if (lhs.bytes[i] != rhs.bytes[i]) {
        return false;
      }
    }
    return true;
  }

  friend constexpr bool operator!=(const bap_ip_addr_t& lhs, const bap_ip_addr_t& rhs) noexcept
  {
    return !(lhs == rhs);
  }
};

/// Flow control feedback entry per BH RLC channel (TS 38.340 §6.2.3).
struct bap_fc_bh_rlc_ch_entry_t {
  bh_rlc_channel_id_t ch_id{0};
  uint32_t            avail_buf_size_kb = 0;

  friend constexpr bool operator==(const bap_fc_bh_rlc_ch_entry_t& lhs, const bap_fc_bh_rlc_ch_entry_t& rhs) noexcept
  {
    return lhs.ch_id == rhs.ch_id && lhs.avail_buf_size_kb == rhs.avail_buf_size_kb;
  }
  friend constexpr bool operator!=(const bap_fc_bh_rlc_ch_entry_t& lhs, const bap_fc_bh_rlc_ch_entry_t& rhs) noexcept
  {
    return !(lhs == rhs);
  }
};

/// Flow control feedback entry per BAP Routing ID (TS 38.340 §6.2.4).
struct bap_fc_routing_id_entry_t {
  bap_routing_id_t routing_id;
  uint32_t         avail_buf_size_kb = 0;

  friend constexpr bool operator==(const bap_fc_routing_id_entry_t& lhs, const bap_fc_routing_id_entry_t& rhs) noexcept
  {
    return lhs.routing_id == rhs.routing_id && lhs.avail_buf_size_kb == rhs.avail_buf_size_kb;
  }
  friend constexpr bool operator!=(const bap_fc_routing_id_entry_t& lhs, const bap_fc_routing_id_entry_t& rhs) noexcept
  {
    return !(lhs == rhs);
  }
};

/// Notifies upper layer upon local delivery of a BAP SDU (header stripped).
class bap_rx_sdu_notifier
{
public:
  virtual ~bap_rx_sdu_notifier() = default;

  virtual void on_new_sdu(byte_buffer sdu) = 0;
};

/// Notifies lower layer (BH RLC channel) of a BAP PDU ready for transmission.
class bap_tx_pdu_notifier
{
public:
  virtual ~bap_tx_pdu_notifier() = default;

  virtual void on_new_pdu(bap_address_t next_hop_bap_addr, bh_rlc_channel_id_t egress_ch, byte_buffer pdu) = 0;
};

/// Notifies control plane / manager of received BAP Control PDU events.
class bap_ctrl_event_notifier
{
public:
  virtual ~bap_ctrl_event_notifier() = default;

  virtual void on_flow_control_feedback_per_ch(bap_address_t peer, span<const bap_fc_bh_rlc_ch_entry_t> entries) = 0;
  virtual void on_flow_control_feedback_per_route(bap_address_t peer, span<const bap_fc_routing_id_entry_t> entries) = 0;
  virtual void on_flow_control_polling(bap_address_t peer)                                                          = 0;
  virtual void on_bh_rlf_indication(bap_address_t peer)                                                             = 0;
  virtual void on_bh_rlf_recovery_indication(bap_address_t peer)                                                    = 0;
};

/// \brief Zero-alloc atomic latency histogram with 8 microsecond-bucket bins for BAP/IPC RT telemetry.
struct bap_latency_histogram_t {
  static constexpr size_t NUM_BUCKETS = 8;
  // Bucket upper bounds in nanoseconds: <10us, <25us, <50us, <100us, <200us, <500us, <1000us, >=1000us.
  static constexpr std::array<uint64_t, NUM_BUCKETS - 1> UPPER_BOUNDS_NS = {
      10000ULL, 25000ULL, 50000ULL, 100000ULL, 200000ULL, 500000ULL, 1000000ULL};

  std::array<std::atomic<uint64_t>, NUM_BUCKETS> buckets{};
  std::atomic<uint64_t>                          count{0};
  std::atomic<uint64_t>                          sum_ns{0};
  std::atomic<uint64_t>                          max_ns{0};

  void record(uint64_t ns) noexcept
  {
    size_t idx = NUM_BUCKETS - 1;
    for (size_t i = 0; i < UPPER_BOUNDS_NS.size(); ++i) {
      if (ns < UPPER_BOUNDS_NS[i]) {
        idx = i;
        break;
      }
    }
    buckets[idx].fetch_add(1U, std::memory_order_relaxed);
    count.fetch_add(1U, std::memory_order_relaxed);
    sum_ns.fetch_add(ns, std::memory_order_relaxed);
    uint64_t prev = max_ns.load(std::memory_order_relaxed);
    while (ns > prev && !max_ns.compare_exchange_weak(prev, ns, std::memory_order_relaxed)) {
    }
  }

  void reset() noexcept
  {
    for (auto& b : buckets) {
      b.store(0, std::memory_order_relaxed);
    }
    count.store(0, std::memory_order_relaxed);
    sum_ns.store(0, std::memory_order_relaxed);
    max_ns.store(0, std::memory_order_relaxed);
  }

  uint64_t estimate_p99_ns() const noexcept
  {
    const uint64_t total = count.load(std::memory_order_relaxed);
    if (total == 0) {
      return 0;
    }
    const uint64_t target = (total * 99ULL + 99ULL) / 100ULL;
    uint64_t       cum    = 0;
    for (size_t i = 0; i < NUM_BUCKETS; ++i) {
      cum += buckets[i].load(std::memory_order_relaxed);
      if (cum >= target) {
        return i < UPPER_BOUNDS_NS.size() ? UPPER_BOUNDS_NS[i] : max_ns.load(std::memory_order_relaxed);
      }
    }
    return max_ns.load(std::memory_order_relaxed);
  }
};

} // namespace ocudu

namespace fmt {

template <>
struct formatter<ocudu::bap_address_t> {
  template <typename ParseContext>
  auto parse(ParseContext& ctx)
  {
    return ctx.begin();
  }

  template <typename FormatContext>
  auto format(ocudu::bap_address_t addr, FormatContext& ctx) const
  {
    if (!ocudu::is_valid_bap_address(addr)) {
      return format_to(ctx.out(), "invalid");
    }
    return format_to(ctx.out(), "{}", addr.value());
  }
};

template <>
struct formatter<ocudu::bap_path_id_t> {
  template <typename ParseContext>
  auto parse(ParseContext& ctx)
  {
    return ctx.begin();
  }

  template <typename FormatContext>
  auto format(ocudu::bap_path_id_t path, FormatContext& ctx) const
  {
    if (!ocudu::is_valid_bap_path_id(path)) {
      return format_to(ctx.out(), "invalid");
    }
    return format_to(ctx.out(), "{}", path.value());
  }
};

template <>
struct formatter<ocudu::bap_routing_id_t> {
  template <typename ParseContext>
  auto parse(ParseContext& ctx)
  {
    return ctx.begin();
  }

  template <typename FormatContext>
  auto format(const ocudu::bap_routing_id_t& id, FormatContext& ctx) const
  {
    return format_to(ctx.out(), "(addr={}, path={})", id.bap_address, id.path_id);
  }
};

template <>
struct formatter<ocudu::bh_rlc_channel_id_t> {
  template <typename ParseContext>
  auto parse(ParseContext& ctx)
  {
    return ctx.begin();
  }

  template <typename FormatContext>
  auto format(ocudu::bh_rlc_channel_id_t ch, FormatContext& ctx) const
  {
    return format_to(ctx.out(), "bh_ch={}", ch.value());
  }
};

} // namespace fmt
