// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/adt/static_flat_map.h"
#include "ocudu/adt/static_vector.h"
#include "ocudu/bap/bap_mapping.h"
#include "ocudu/bap/bap_pdu.h"
#include "ocudu/bap/bap_routing_table.h"
#include "ocudu/bap/bap_types.h"
#include "ocudu/pcap/dlt_pcap.h"
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <limits>
#include <mutex>

namespace ocudu {

/// Configuration parameters for a BAP sublayer entity.
struct bap_entity_config_t {
  bap_address_t          local_bap_address       = INVALID_BAP_ADDRESS;
  bap_node_role_t        role                    = bap_node_role_t::iab_du;
  bap_routing_id_t       default_ul_routing_id{INVALID_BAP_ADDRESS, INVALID_BAP_PATH_ID};
  bap_address_t          default_ul_next_hop     = INVALID_BAP_ADDRESS;
  bh_rlc_channel_id_t    default_ul_bh_rlc_ch{0};
  bh_rlc_channel_id_t    bap_ctrl_pdu_ch{0};
  bap_fc_feedback_type_t fc_feedback_type        = bap_fc_feedback_type_t::both;
  uint32_t               fc_poll_prohibit_ms     = 50;
  uint32_t               fc_feedback_period_ms   = 0;
};

/// Status returned by TX SDU handling.
enum class bap_tx_status_t : uint8_t {
  ok = 0,
  fc_throttled,
  invalid_sdu,
  no_mapping,
  no_route,
  hdr_encode_failed
};

/// Deterministic counters for BAP data and control plane operations.
struct bap_entity_stats_t {
  uint64_t tx_data_pdus          = 0;
  uint64_t rx_data_pdus          = 0;
  uint64_t rx_local_sdus         = 0;
  uint64_t forwarded_pdus        = 0;
  uint64_t rewritten_pdus        = 0;
  uint64_t rerouted_pdus         = 0;
  uint64_t dropped_no_route      = 0;
  uint64_t dropped_no_mapping    = 0;
  uint64_t tx_ctrl_pdus          = 0;
  uint64_t rx_ctrl_pdus          = 0;
  uint64_t rx_reserved_ctrl_pdus = 0;
  uint64_t fc_throttled_pdus     = 0;
};

/// \brief Core 3GPP TS 38.340 BAP Sublayer Entity.
///
/// Handles IP/Non-UP TX classification & encapsulation, RX local delivery vs forwarding,
/// Rel-17 header rewriting, 2-hop loop-free fast rerouting, flow control feedback/polling,
/// and BH RLF detection/indication/recovery state machines.
class bap_entity
{
public:
  bap_entity(const bap_entity_config_t& cfg_,
             bap_rx_sdu_notifier&       rx_notifier_,
             bap_tx_pdu_notifier&       tx_notifier_,
             bap_ctrl_event_notifier*   ctrl_notifier_ = nullptr,
             dlt_pcap*                  pcap_          = nullptr);

  /// Updates configuration (synchronizes local address and default UL fallbacks into tables).
  void configure(const bap_entity_config_t& cfg_);

  bap_entity_config_t config() const noexcept;

  /// Read-only access to the active control-plane snapshot (for control-plane inspection).
  const bap_routing_table&     routing_table() const noexcept { return active_snapshot().routing; }
  const bap_traffic_map_table& traffic_map() const noexcept { return active_snapshot().traffic_map_tbl; }
  const bap_transit_map_table& transit_map() const noexcept { return active_snapshot().transit_map_tbl; }

  /// Lock-free atomic check of whether the backhaul link to peer_bap_addr is UP.
  bool is_bh_link_up(bap_address_t peer_bap_addr) const noexcept;

  /// Thread-safe table mutators protected by internal control mutex (double-buffered RCU publish).
  bool   add_or_update_route(const bap_routing_id_t& id, bap_address_t next_hop_bap_addr) noexcept;
  bool   remove_route(const bap_routing_id_t& id) noexcept;
  bool   add_or_update_rewrite(const bap_hdr_rewrite_entry_t& entry) noexcept;
  bool   remove_rewrite(const bap_routing_id_t& ingress_id) noexcept;
  bool   add_ip_mapping(const bap_traffic_map_entry_t& entry) noexcept;
  size_t remove_ip_mappings(const bap_ip_addr_t& dst_ip) noexcept;
  bool   add_or_update_non_up_mapping(bap_non_up_traffic_type_t      type,
                                      const bap_non_up_map_target_t& target) noexcept;
  bool   remove_non_up_mapping(bap_non_up_traffic_type_t type) noexcept;
  void   set_default_ul(const bap_routing_id_t& routing_id,
                        bap_address_t           next_hop,
                        bh_rlc_channel_id_t     egress_ch) noexcept;
  void   clear_default_ul() noexcept;
  bool   add_or_update_transit_mapping(const bap_transit_map_key_t& key, bh_rlc_channel_id_t egress_ch) noexcept;
  bool   remove_transit_mapping(const bap_transit_map_key_t& key) noexcept;
  bool   mark_bh_link_down(bap_address_t peer_bap_addr) noexcept;
  bool   mark_bh_link_up(bap_address_t peer_bap_addr) noexcept;
  void   clear_tables() noexcept;

  /// Registers or unregisters a downstream child peer for BH RLF propagation (TS 38.340 §5.4).
  bool add_child_peer(bap_address_t child_addr) noexcept;
  bool remove_child_peer(bap_address_t child_addr) noexcept;

  /// Registers or unregisters a peer for periodic flow control feedback emission.
  bool add_fc_peer(bap_address_t peer_addr) noexcept;
  bool remove_fc_peer(bap_address_t peer_addr) noexcept;

  /// Handles an outgoing IP SDU from upper layers (TS 38.340 §5.2.1.3 + §5.2.1.1).
  bap_tx_status_t handle_tx_sdu(byte_buffer sdu);

  /// Handles an outgoing non-UP SDU (F1AP / OAM / etc.) from upper layers.
  bap_tx_status_t handle_tx_non_up_sdu(bap_non_up_traffic_type_t type, byte_buffer sdu);

  /// Handles an incoming BAP Data or Control PDU from a BH RLC channel (TS 38.340 §5.2.1.2, §5.3, §5.4).
  void handle_rx_pdu(bap_address_t prior_hop, bh_rlc_channel_id_t ingress_ch, byte_buffer pdu);

  /// Sets local RX buffer availability reported in outgoing FC Feedback PDUs.
  bool set_local_bh_rlc_avail_buf_kb(bh_rlc_channel_id_t ch_id, uint32_t avail_kb) noexcept;
  bool set_local_route_avail_buf_kb(const bap_routing_id_t& id, uint32_t avail_kb) noexcept;

  /// Returns true if TX toward (next_hop, egress_ch, routing_id) is currently FC-throttled (avail == 0).
  bool is_tx_throttled(bap_address_t       next_hop,
                       bh_rlc_channel_id_t egress_ch,
                       bap_routing_id_t    routing_id) const noexcept;

  /// Sends a Flow Control Polling Control PDU (0x10) to peer on bap_ctrl_pdu_ch.
  bool send_fc_polling(bap_address_t peer);

  /// Manually triggers BH RLF detection for peer: marks link DOWN and sends 0x18 to all child_peers.
  void trigger_bh_rlf(bap_address_t peer);

  /// Manually triggers BH RLF recovery for peer: transitions to normal, marks link UP, sends 0x20 to child_peers.
  void trigger_bh_rlf_recovery(bap_address_t peer);

  /// Returns current BH RLF state for peer (defaults to normal).
  bap_bh_rlf_state_t get_bh_rlf_state(bap_address_t peer) const noexcept;

  /// Advances deterministic protocol clock for fc_poll_prohibit_ms and periodic FC feedback.
  void on_timer_tick_ms(uint64_t now_ms);

  bap_entity_stats_t stats() const noexcept;
  void               reset_stats() noexcept;

  const bap_latency_histogram_t& tx_latency_histogram() const noexcept { return tx_latency_hist; }
  const bap_latency_histogram_t& rx_latency_histogram() const noexcept { return rx_latency_hist; }

private:
  struct table_snapshot_t {
    bap_entity_config_t   cfg;
    bap_routing_table     routing;
    bap_traffic_map_table traffic_map_tbl;
    bap_transit_map_table transit_map_tbl;
  };

  struct snapshot_read_guard {
    const bap_entity& parent;
    uint32_t          idx;

    explicit snapshot_read_guard(const bap_entity& p) noexcept : parent(p)
    {
      for (;;) {
        idx = parent.active_snap_idx.load(std::memory_order_acquire) & 1U;
        parent.snap_readers[idx].fetch_add(1U, std::memory_order_seq_cst);
        if ((parent.active_snap_idx.load(std::memory_order_seq_cst) & 1U) == idx) {
          break;
        }
        parent.snap_readers[idx].fetch_sub(1U, std::memory_order_release);
      }
    }
    ~snapshot_read_guard() { parent.snap_readers[idx].fetch_sub(1U, std::memory_order_release); }
    const table_snapshot_t& get() const noexcept { return parent.snapshots[idx]; }
  };

  struct peer_ch_key_t {
    uint16_t peer;
    uint16_t ch_id;

    friend constexpr bool operator<(const peer_ch_key_t& lhs, const peer_ch_key_t& rhs) noexcept
    {
      if (lhs.peer != rhs.peer) {
        return lhs.peer < rhs.peer;
      }
      return lhs.ch_id < rhs.ch_id;
    }
  };

  struct peer_route_key_t {
    uint16_t peer;
    uint16_t bap_address;
    uint16_t path_id;

    friend constexpr bool operator<(const peer_route_key_t& lhs, const peer_route_key_t& rhs) noexcept
    {
      if (lhs.peer != rhs.peer) {
        return lhs.peer < rhs.peer;
      }
      if (lhs.bap_address != rhs.bap_address) {
        return lhs.bap_address < rhs.bap_address;
      }
      return lhs.path_id < rhs.path_id;
    }
  };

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

  struct fc_timestamp_t {
    uint64_t last_ms = 0;
    bool     sent    = false;
  };

  struct pending_ctrl_tx_t {
    bap_address_t peer = INVALID_BAP_ADDRESS;
    byte_buffer   pdu;
  };
  static constexpr size_t MAX_PENDING_CTRL_TX = 2U * BAP_MAX_CHILD_PEERS + 2U;
  static constexpr size_t FC_ATOMIC_SLOTS       = 256U;

  struct atomic_fc_slot_t {
    std::atomic<uint64_t> packed_key{0};
    std::atomic<uint32_t> avail_kb{std::numeric_limits<uint32_t>::max()};
  };

  struct atomic_stats_t {
    std::atomic<uint64_t> tx_data_pdus{0};
    std::atomic<uint64_t> rx_data_pdus{0};
    std::atomic<uint64_t> rx_local_sdus{0};
    std::atomic<uint64_t> forwarded_pdus{0};
    std::atomic<uint64_t> rewritten_pdus{0};
    std::atomic<uint64_t> rerouted_pdus{0};
    std::atomic<uint64_t> dropped_no_route{0};
    std::atomic<uint64_t> dropped_no_mapping{0};
    std::atomic<uint64_t> tx_ctrl_pdus{0};
    std::atomic<uint64_t> rx_ctrl_pdus{0};
    std::atomic<uint64_t> rx_reserved_ctrl_pdus{0};
    std::atomic<uint64_t> fc_throttled_pdus{0};
  };

  const table_snapshot_t& active_snapshot() const noexcept
  {
    return snapshots[active_snap_idx.load(std::memory_order_acquire) & 1U];
  }

  template <typename MutateFn>
  auto update_snapshot_locked(MutateFn&& fn) -> decltype(fn(std::declval<table_snapshot_t&>()))
  {
    const uint32_t cur = active_snap_idx.load(std::memory_order_relaxed) & 1U;
    const uint32_t nxt = cur ^ 1U;
    while (snap_readers[nxt].load(std::memory_order_seq_cst) != 0U) {
    }
    snapshots[nxt] = snapshots[cur];
    if constexpr (std::is_void_v<decltype(fn(snapshots[nxt]))>) {
      fn(snapshots[nxt]);
      active_snap_idx.store(nxt, std::memory_order_seq_cst);
    } else {
      auto ret = fn(snapshots[nxt]);
      active_snap_idx.store(nxt, std::memory_order_seq_cst);
      return ret;
    }
  }

  static void            configure_snapshot(table_snapshot_t& snap, const bap_entity_config_t& cfg_);
  bool                   add_fc_peer_locked(bap_address_t peer_addr) noexcept;
  bap_tx_status_t        transmit_originated_sdu_lockfree(const table_snapshot_t&        snap,
                                                          const bap_non_up_map_target_t& target,
                                                          byte_buffer                    sdu,
                                                          bap_address_t&                 out_next_hop,
                                                          bh_rlc_channel_id_t&           out_egress_ch,
                                                          byte_buffer&                   out_pdu);
  static uint64_t        pack_fc_ch_key(uint16_t peer, uint16_t ch_id) noexcept;
  static uint64_t        pack_fc_route_key(uint16_t peer, uint16_t bap_address, uint16_t path_id) noexcept;
  static bool            upsert_slot_table(std::array<atomic_fc_slot_t, FC_ATOMIC_SLOTS>& table,
                                           uint64_t                                        packed_key,
                                           uint32_t                                        avail_kb) noexcept;
  uint32_t               lookup_fc_avail(uint64_t packed_key) const noexcept;
  void                   upsert_fc_avail(uint64_t packed_key, uint32_t avail_kb) noexcept;
  void                   consume_fc_budget_key(uint64_t packed_key, uint32_t dec_kb) noexcept;
  bool                   is_tx_throttled_lockfree(bap_address_t       next_hop,
                                                  bh_rlc_channel_id_t egress_ch,
                                                  bap_routing_id_t    routing_id) const noexcept;
  void                   consume_tx_fc_budget_lockfree(bap_address_t       next_hop,
                                                       bh_rlc_channel_id_t egress_ch,
                                                       bap_routing_id_t    routing_id,
                                                       size_t              pdu_len) noexcept;
  void                   emit_fc_feedback_to_peer_locked(bap_address_t                                          peer,
                                                         static_vector<pending_ctrl_tx_t, MAX_PENDING_CTRL_TX>& out_tx);
  bool                   prepare_ctrl_pdu_locked(bap_address_t                                          peer,
                                                 const bap_ctrl_pdu_t&                                  ctrl_pdu,
                                                 static_vector<pending_ctrl_tx_t, MAX_PENDING_CTRL_TX>& out_tx);
  void                   prepare_broadcast_ctrl_locked(bap_ctrl_pdu_type_t                                    type,
                                                       static_vector<pending_ctrl_tx_t, MAX_PENDING_CTRL_TX>& out_tx);
  void                   handle_rx_data_pdu(bap_address_t prior_hop, bh_rlc_channel_id_t ingress_ch, byte_buffer pdu);
  void                   handle_rx_ctrl_pdu(bap_address_t prior_hop, const byte_buffer_view& pdu);
  bool                   has_alternate_up_parent_path_locked(const table_snapshot_t& snap, bap_address_t failed_peer) const noexcept;
  void                   dispatch_ctrl_tx(static_vector<pending_ctrl_tx_t, MAX_PENDING_CTRL_TX>& out_tx, bh_rlc_channel_id_t ctrl_ch);
  void                   write_pcap(const byte_buffer& pdu) const;

  mutable std::mutex                               ctrl_mutex;
  std::array<table_snapshot_t, 2>                  snapshots{};
  std::atomic<uint32_t>                            active_snap_idx{0};
  mutable std::array<std::atomic<uint32_t>, 2>     snap_readers{};
  bap_rx_sdu_notifier&                             rx_notifier;
  bap_tx_pdu_notifier&                             tx_notifier;
  bap_ctrl_event_notifier*                         ctrl_notifier = nullptr;
  dlt_pcap*                                        pcap          = nullptr;

  std::array<std::atomic<bool>, MAX_BAP_ADDRESS + 1>    bh_link_up_flags;
  std::array<std::atomic<uint8_t>, MAX_BAP_ADDRESS + 1> rlf_states_atomic;
  std::array<atomic_fc_slot_t, FC_ATOMIC_SLOTS>         fc_slots;
  std::array<atomic_fc_slot_t, FC_ATOMIC_SLOTS>         local_fc_slots;
  std::atomic<bool>                                     fc_has_entries{false};

  static_flat_map<bap_address_t, fc_timestamp_t, BAP_MAX_ROUTING_ENTRIES> last_fc_sent_ms;
  static_vector<bap_address_t, BAP_MAX_CHILD_PEERS>                       child_peers;
  static_vector<bap_address_t, BAP_MAX_CHILD_PEERS>                       fc_peers;

  uint64_t                current_now_ms                = 0;
  bool                    propagated_rlf_to_children    = false;
  bool                    had_rlf_child_drop            = false;
  bool                    post_rlf_child_window_active  = false;
  bool                    post_rlf_child_recovery_pending = false;
  atomic_stats_t          entity_stats{};
  bap_latency_histogram_t tx_latency_hist{};
  bap_latency_histogram_t rx_latency_hist{};
};

} // namespace ocudu
