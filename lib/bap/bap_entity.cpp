// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "ocudu/bap/bap_entity.h"
#include <algorithm>
#include <chrono>

using namespace ocudu;

bap_entity::bap_entity(const bap_entity_config_t& cfg_,
                       bap_rx_sdu_notifier&       rx_notifier_,
                       bap_tx_pdu_notifier&       tx_notifier_,
                       bap_ctrl_event_notifier*   ctrl_notifier_,
                       dlt_pcap*                  pcap_) :
  rx_notifier(rx_notifier_), tx_notifier(tx_notifier_), ctrl_notifier(ctrl_notifier_), pcap(pcap_)
{
  for (auto& flag : bh_link_up_flags) {
    flag.store(true, std::memory_order_relaxed);
  }
  for (auto& st : rlf_states_atomic) {
    st.store(static_cast<uint8_t>(bap_bh_rlf_state_t::normal), std::memory_order_relaxed);
  }
  configure_snapshot(snapshots[0], cfg_);
  configure_snapshot(snapshots[1], cfg_);
}

void bap_entity::configure_snapshot(table_snapshot_t& snap, const bap_entity_config_t& cfg_)
{
  snap.cfg = cfg_;
  snap.routing.configure_local_address(snap.cfg.local_bap_address);
  if (snap.cfg.default_ul_routing_id.is_valid() && is_valid_bap_address(snap.cfg.default_ul_next_hop)) {
    snap.traffic_map_tbl.set_default_ul(
        snap.cfg.default_ul_routing_id, snap.cfg.default_ul_next_hop, snap.cfg.default_ul_bh_rlc_ch);
    snap.transit_map_tbl.set_default_ul_channel(snap.cfg.default_ul_bh_rlc_ch);
  } else {
    snap.traffic_map_tbl.clear_default_ul();
    snap.transit_map_tbl.clear_default_ul_channel();
  }
}

void bap_entity::configure(const bap_entity_config_t& cfg_)
{
  std::lock_guard<std::mutex> lock(ctrl_mutex);
  update_snapshot_locked([&](table_snapshot_t& snap) { configure_snapshot(snap, cfg_); });
}

bap_entity_config_t bap_entity::config() const noexcept
{
  std::lock_guard<std::mutex> lock(ctrl_mutex);
  return active_snapshot().cfg;
}

bool bap_entity::is_bh_link_up(bap_address_t peer_bap_addr) const noexcept
{
  return bap_routing_table::is_bh_link_up_atomic(peer_bap_addr, bh_link_up_flags);
}

bool bap_entity::add_or_update_route(const bap_routing_id_t& id, bap_address_t next_hop_bap_addr) noexcept
{
  std::lock_guard<std::mutex> lock(ctrl_mutex);
  return update_snapshot_locked([&](table_snapshot_t& snap) {
    return snap.routing.add_or_update_route(id, next_hop_bap_addr);
  });
}

bool bap_entity::remove_route(const bap_routing_id_t& id) noexcept
{
  std::lock_guard<std::mutex> lock(ctrl_mutex);
  return update_snapshot_locked([&](table_snapshot_t& snap) { return snap.routing.remove_route(id); });
}

bool bap_entity::add_or_update_rewrite(const bap_hdr_rewrite_entry_t& entry) noexcept
{
  std::lock_guard<std::mutex> lock(ctrl_mutex);
  return update_snapshot_locked([&](table_snapshot_t& snap) { return snap.routing.add_or_update_rewrite(entry); });
}

bool bap_entity::remove_rewrite(const bap_routing_id_t& ingress_id) noexcept
{
  std::lock_guard<std::mutex> lock(ctrl_mutex);
  return update_snapshot_locked([&](table_snapshot_t& snap) { return snap.routing.remove_rewrite(ingress_id); });
}

bool bap_entity::add_ip_mapping(const bap_traffic_map_entry_t& entry) noexcept
{
  std::lock_guard<std::mutex> lock(ctrl_mutex);
  return update_snapshot_locked([&](table_snapshot_t& snap) { return snap.traffic_map_tbl.add_ip_mapping(entry); });
}

size_t bap_entity::remove_ip_mappings(const bap_ip_addr_t& dst_ip) noexcept
{
  std::lock_guard<std::mutex> lock(ctrl_mutex);
  return update_snapshot_locked([&](table_snapshot_t& snap) { return snap.traffic_map_tbl.remove_ip_mappings(dst_ip); });
}

bool bap_entity::add_or_update_non_up_mapping(bap_non_up_traffic_type_t      type,
                                              const bap_non_up_map_target_t& target) noexcept
{
  std::lock_guard<std::mutex> lock(ctrl_mutex);
  return update_snapshot_locked([&](table_snapshot_t& snap) {
    return snap.traffic_map_tbl.add_or_update_non_up_mapping(type, target);
  });
}

bool bap_entity::remove_non_up_mapping(bap_non_up_traffic_type_t type) noexcept
{
  std::lock_guard<std::mutex> lock(ctrl_mutex);
  return update_snapshot_locked([&](table_snapshot_t& snap) { return snap.traffic_map_tbl.remove_non_up_mapping(type); });
}

void bap_entity::set_default_ul(const bap_routing_id_t& routing_id,
                                bap_address_t           next_hop,
                                bh_rlc_channel_id_t     egress_ch) noexcept
{
  std::lock_guard<std::mutex> lock(ctrl_mutex);
  update_snapshot_locked([&](table_snapshot_t& snap) {
    snap.traffic_map_tbl.set_default_ul(routing_id, next_hop, egress_ch);
    snap.transit_map_tbl.set_default_ul_channel(egress_ch);
  });
}

void bap_entity::clear_default_ul() noexcept
{
  std::lock_guard<std::mutex> lock(ctrl_mutex);
  update_snapshot_locked([&](table_snapshot_t& snap) {
    snap.traffic_map_tbl.clear_default_ul();
    snap.transit_map_tbl.clear_default_ul_channel();
  });
}

bool bap_entity::add_or_update_transit_mapping(const bap_transit_map_key_t& key,
                                               bh_rlc_channel_id_t          egress_ch) noexcept
{
  std::lock_guard<std::mutex> lock(ctrl_mutex);
  return update_snapshot_locked([&](table_snapshot_t& snap) {
    return snap.transit_map_tbl.add_or_update_mapping(key, egress_ch);
  });
}

bool bap_entity::remove_transit_mapping(const bap_transit_map_key_t& key) noexcept
{
  std::lock_guard<std::mutex> lock(ctrl_mutex);
  return update_snapshot_locked([&](table_snapshot_t& snap) { return snap.transit_map_tbl.remove_mapping(key); });
}

bool bap_entity::mark_bh_link_down(bap_address_t peer_bap_addr) noexcept
{
  if (!is_valid_bap_address(peer_bap_addr)) {
    return false;
  }
  bh_link_up_flags[peer_bap_addr.value()].store(false, std::memory_order_release);
  return true;
}

bool bap_entity::mark_bh_link_up(bap_address_t peer_bap_addr) noexcept
{
  if (!is_valid_bap_address(peer_bap_addr)) {
    return false;
  }
  bh_link_up_flags[peer_bap_addr.value()].store(true, std::memory_order_release);
  return true;
}

void bap_entity::clear_tables() noexcept
{
  std::lock_guard<std::mutex> lock(ctrl_mutex);
  update_snapshot_locked([&](table_snapshot_t& snap) {
    snap.routing.clear();
    snap.traffic_map_tbl.clear();
    snap.transit_map_tbl.clear();
  });
  for (auto& flag : bh_link_up_flags) {
    flag.store(true, std::memory_order_release);
  }
}

bool bap_entity::add_child_peer(bap_address_t child_addr) noexcept
{
  if (!is_valid_bap_address(child_addr)) {
    return false;
  }

  static_vector<pending_ctrl_tx_t, MAX_PENDING_CTRL_TX> pending_tx;
  bh_rlc_channel_id_t                                    ctrl_ch{0};
  {
    std::lock_guard<std::mutex> lock(ctrl_mutex);
    if (std::find(child_peers.begin(), child_peers.end(), child_addr) != child_peers.end()) {
      return true;
    }
    if (child_peers.full()) {
      return false;
    }
    child_peers.push_back(child_addr);

    if (!propagated_rlf_to_children && (post_rlf_child_recovery_pending || post_rlf_child_window_active)) {
      const table_snapshot_t& snap = active_snapshot();
      if (has_alternate_up_parent_path_locked(snap, INVALID_BAP_ADDRESS)) {
        ctrl_ch = snap.cfg.bap_ctrl_pdu_ch;
        bap_ctrl_pdu_t rec{};
        rec.type = bap_ctrl_pdu_type_t::bh_rlf_recovery_indication;
        if (prepare_ctrl_pdu_locked(child_addr, rec, pending_tx)) {
          post_rlf_child_recovery_pending = false;
          post_rlf_child_window_active    = false;
        }
      }
    }
  }
  dispatch_ctrl_tx(pending_tx, ctrl_ch);
  return true;
}

bool bap_entity::remove_child_peer(bap_address_t child_addr) noexcept
{
  std::lock_guard<std::mutex> lock(ctrl_mutex);
  auto                        it = std::find(child_peers.begin(), child_peers.end(), child_addr);
  if (it == child_peers.end()) {
    return false;
  }
  child_peers.erase(it);
  if (propagated_rlf_to_children) {
    had_rlf_child_drop = true;
  } else if (post_rlf_child_window_active) {
    post_rlf_child_recovery_pending = true;
    post_rlf_child_window_active    = false;
  }
  return true;
}

bool bap_entity::add_fc_peer(bap_address_t peer_addr) noexcept
{
  std::lock_guard<std::mutex> lock(ctrl_mutex);
  return add_fc_peer_locked(peer_addr);
}

bool bap_entity::add_fc_peer_locked(bap_address_t peer_addr) noexcept
{
  if (!is_valid_bap_address(peer_addr)) {
    return false;
  }
  if (std::find(fc_peers.begin(), fc_peers.end(), peer_addr) != fc_peers.end()) {
    return true;
  }
  if (fc_peers.full()) {
    return false;
  }
  fc_peers.push_back(peer_addr);
  return true;
}

bool bap_entity::remove_fc_peer(bap_address_t peer_addr) noexcept
{
  std::lock_guard<std::mutex> lock(ctrl_mutex);
  auto                        it = std::find(fc_peers.begin(), fc_peers.end(), peer_addr);
  if (it == fc_peers.end()) {
    return false;
  }
  fc_peers.erase(it);
  return true;
}

uint64_t bap_entity::pack_fc_ch_key(uint16_t peer, uint16_t ch_id) noexcept
{
  return (1ULL << 62) | (static_cast<uint64_t>(peer) << 16) | static_cast<uint64_t>(ch_id);
}

uint64_t bap_entity::pack_fc_route_key(uint16_t peer, uint16_t bap_address, uint16_t path_id) noexcept
{
  return (2ULL << 62) | (static_cast<uint64_t>(peer) << 32) | (static_cast<uint64_t>(bap_address) << 16) |
         static_cast<uint64_t>(path_id);
}

uint32_t bap_entity::lookup_fc_avail(uint64_t packed_key) const noexcept
{
  if (!fc_has_entries.load(std::memory_order_acquire)) {
    return std::numeric_limits<uint32_t>::max();
  }
  const size_t start = static_cast<size_t>((packed_key * 11400714819323198485ULL) >> 56U) % FC_ATOMIC_SLOTS;
  for (size_t i = 0; i < FC_ATOMIC_SLOTS; ++i) {
    const size_t   idx = (start + i) & (FC_ATOMIC_SLOTS - 1U);
    const uint64_t k   = fc_slots[idx].packed_key.load(std::memory_order_acquire);
    if (k == 0ULL) {
      return std::numeric_limits<uint32_t>::max();
    }
    if (k == packed_key) {
      return fc_slots[idx].avail_kb.load(std::memory_order_acquire);
    }
  }
  return std::numeric_limits<uint32_t>::max();
}

bool bap_entity::upsert_slot_table(std::array<atomic_fc_slot_t, FC_ATOMIC_SLOTS>& table,
                                   uint64_t                                        packed_key,
                                   uint32_t                                        avail_kb) noexcept
{
  const size_t start = static_cast<size_t>((packed_key * 11400714819323198485ULL) >> 56U) % FC_ATOMIC_SLOTS;
  for (size_t i = 0; i < FC_ATOMIC_SLOTS; ++i) {
    const size_t idx      = (start + i) & (FC_ATOMIC_SLOTS - 1U);
    uint64_t     expected = 0ULL;
    const uint64_t k      = table[idx].packed_key.load(std::memory_order_acquire);
    if (k == packed_key ||
        (k == 0ULL && table[idx].packed_key.compare_exchange_strong(
                          expected, packed_key, std::memory_order_acq_rel, std::memory_order_acquire)) ||
        expected == packed_key) {
      table[idx].avail_kb.store(avail_kb, std::memory_order_release);
      return true;
    }
  }
  return false;
}

void bap_entity::upsert_fc_avail(uint64_t packed_key, uint32_t avail_kb) noexcept
{
  if (upsert_slot_table(fc_slots, packed_key, avail_kb)) {
    fc_has_entries.store(true, std::memory_order_release);
  }
}

void bap_entity::consume_fc_budget_key(uint64_t packed_key, uint32_t dec_kb) noexcept
{
  if (dec_kb == 0U || !fc_has_entries.load(std::memory_order_acquire)) {
    return;
  }
  const size_t start = static_cast<size_t>((packed_key * 11400714819323198485ULL) >> 56U) % FC_ATOMIC_SLOTS;
  for (size_t i = 0; i < FC_ATOMIC_SLOTS; ++i) {
    const size_t   idx = (start + i) & (FC_ATOMIC_SLOTS - 1U);
    const uint64_t k   = fc_slots[idx].packed_key.load(std::memory_order_acquire);
    if (k == 0ULL) {
      return;
    }
    if (k == packed_key) {
      uint32_t prev = fc_slots[idx].avail_kb.load(std::memory_order_acquire);
      while (prev != std::numeric_limits<uint32_t>::max()) {
        const uint32_t next = (prev > dec_kb) ? (prev - dec_kb) : 0U;
        if (fc_slots[idx].avail_kb.compare_exchange_weak(prev, next, std::memory_order_acq_rel)) {
          break;
        }
      }
      return;
    }
  }
}

bap_tx_status_t bap_entity::handle_tx_sdu(byte_buffer sdu)
{
  const auto                   t0      = std::chrono::steady_clock::now();
  const bap_parsed_ip_info_t   ip_info = parse_ip_packet_header(byte_buffer_view{sdu});
  if (!ip_info.valid) {
    return bap_tx_status_t::invalid_sdu;
  }

  bap_address_t       next_hop = INVALID_BAP_ADDRESS;
  bh_rlc_channel_id_t egress_ch{0};
  byte_buffer         out_pdu;
  bap_tx_status_t     status = bap_tx_status_t::ok;

  {
    snapshot_read_guard     guard(*this);
    const table_snapshot_t& snap   = guard.get();
    auto                    target = snap.traffic_map_tbl.lookup_ip(ip_info);
    if (!target.has_value()) {
      entity_stats.dropped_no_mapping.fetch_add(1U, std::memory_order_relaxed);
      return bap_tx_status_t::no_mapping;
    }
    status = transmit_originated_sdu_lockfree(snap, *target, std::move(sdu), next_hop, egress_ch, out_pdu);
    if (status != bap_tx_status_t::ok) {
      return status;
    }
  }

  const auto t1 = std::chrono::steady_clock::now();
  tx_latency_hist.record(
      static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count()));

  write_pcap(out_pdu);
  tx_notifier.on_new_pdu(next_hop, egress_ch, std::move(out_pdu));
  return bap_tx_status_t::ok;
}

bap_tx_status_t bap_entity::handle_tx_non_up_sdu(bap_non_up_traffic_type_t type, byte_buffer sdu)
{
  const auto          t0       = std::chrono::steady_clock::now();
  bap_address_t       next_hop = INVALID_BAP_ADDRESS;
  bh_rlc_channel_id_t egress_ch{0};
  byte_buffer         out_pdu;

  {
    snapshot_read_guard     guard(*this);
    const table_snapshot_t& snap   = guard.get();
    auto                    target = snap.traffic_map_tbl.lookup_non_up(type);
    if (!target.has_value()) {
      entity_stats.dropped_no_mapping.fetch_add(1U, std::memory_order_relaxed);
      return bap_tx_status_t::no_mapping;
    }
    const bap_tx_status_t status =
        transmit_originated_sdu_lockfree(snap, *target, std::move(sdu), next_hop, egress_ch, out_pdu);
    if (status != bap_tx_status_t::ok) {
      return status;
    }
  }

  const auto t1 = std::chrono::steady_clock::now();
  tx_latency_hist.record(
      static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count()));

  write_pcap(out_pdu);
  tx_notifier.on_new_pdu(next_hop, egress_ch, std::move(out_pdu));
  return bap_tx_status_t::ok;
}

bap_tx_status_t bap_entity::transmit_originated_sdu_lockfree(const table_snapshot_t&        snap,
                                                             const bap_non_up_map_target_t& target,
                                                             byte_buffer                    sdu,
                                                             bap_address_t&                 out_next_hop,
                                                             bh_rlc_channel_id_t&           out_egress_ch,
                                                             byte_buffer&                   out_pdu)
{
  bap_address_t       effective_next_hop = INVALID_BAP_ADDRESS;
  bap_routing_id_t    effective_id       = target.routing_id;
  bh_rlc_channel_id_t egress_ch          = target.egress_ch;
  bool                was_rerouted       = false;

  const bap_route_action_t action = snap.routing.resolve_tx_pdu(target.routing_id, bh_link_up_flags);
  if (action.type == bap_route_action_t::kind::forward) {
    effective_next_hop = action.next_hop;
    effective_id       = action.effective_routing_id;
    was_rerouted       = action.rerouted;
    if (is_valid_bap_address(target.next_hop) && effective_next_hop != target.next_hop) {
      if (auto alt_ch = snap.transit_map_tbl.lookup(INVALID_BAP_ADDRESS, std::nullopt, effective_next_hop);
          alt_ch.has_value()) {
        egress_ch = *alt_ch;
      }
    }
  } else {
    if (!snap.routing.has_route(target.routing_id) && is_valid_bap_address(target.next_hop) &&
        is_bh_link_up(target.next_hop)) {
      effective_next_hop = target.next_hop;
    } else {
      entity_stats.dropped_no_route.fetch_add(1U, std::memory_order_relaxed);
      return bap_tx_status_t::no_route;
    }
  }

  if (is_tx_throttled_lockfree(effective_next_hop, egress_ch, effective_id)) {
    entity_stats.fc_throttled_pdus.fetch_add(1U, std::memory_order_relaxed);
    return bap_tx_status_t::fc_throttled;
  }

  auto enc_res = prepend_bap_data_header(sdu, bap_data_header_t{effective_id});
  if (!enc_res.has_value()) {
    return bap_tx_status_t::hdr_encode_failed;
  }

  consume_tx_fc_budget_lockfree(effective_next_hop, egress_ch, effective_id, sdu.length());
  entity_stats.tx_data_pdus.fetch_add(1U, std::memory_order_relaxed);
  if (was_rerouted) {
    entity_stats.rerouted_pdus.fetch_add(1U, std::memory_order_relaxed);
  }
  out_next_hop  = effective_next_hop;
  out_egress_ch = egress_ch;
  out_pdu       = std::move(sdu);
  return bap_tx_status_t::ok;
}

void bap_entity::handle_rx_pdu(bap_address_t prior_hop, bh_rlc_channel_id_t ingress_ch, byte_buffer pdu)
{
  write_pcap(pdu);

  auto is_data = is_bap_data_pdu(byte_buffer_view{pdu});
  if (!is_data.has_value()) {
    return;
  }
  if (*is_data) {
    handle_rx_data_pdu(prior_hop, ingress_ch, std::move(pdu));
  } else {
    handle_rx_ctrl_pdu(prior_hop, byte_buffer_view{pdu});
  }
}

void bap_entity::handle_rx_data_pdu(bap_address_t prior_hop, bh_rlc_channel_id_t ingress_ch, byte_buffer pdu)
{
  const auto t0      = std::chrono::steady_clock::now();
  auto       hdr_res = decode_bap_data_header(byte_buffer_view{pdu});
  if (!hdr_res.has_value()) {
    return;
  }

  enum class rx_dispatch_kind { none, local_delivery, forward };
  rx_dispatch_kind    dispatch_kind = rx_dispatch_kind::none;
  bap_address_t       fwd_next_hop  = INVALID_BAP_ADDRESS;
  bh_rlc_channel_id_t fwd_egress_ch{0};

  {
    snapshot_read_guard     guard(*this);
    const table_snapshot_t& snap = guard.get();
    entity_stats.rx_data_pdus.fetch_add(1U, std::memory_order_relaxed);

    const std::optional<bap_address_t> opt_prior =
        is_valid_bap_address(prior_hop) ? std::optional<bap_address_t>{prior_hop} : std::nullopt;
    const bap_route_action_t action = snap.routing.resolve_rx_pdu(hdr_res->routing_id, opt_prior, bh_link_up_flags);

    switch (action.type) {
      case bap_route_action_t::kind::local_delivery: {
        if (!strip_bap_data_header(pdu).has_value()) {
          return;
        }
        entity_stats.rx_local_sdus.fetch_add(1U, std::memory_order_relaxed);
        dispatch_kind = rx_dispatch_kind::local_delivery;
        break;
      }
      case bap_route_action_t::kind::forward: {
        auto egress_ch = snap.transit_map_tbl.lookup(prior_hop, ingress_ch, action.next_hop);
        if (!egress_ch.has_value()) {
          entity_stats.dropped_no_mapping.fetch_add(1U, std::memory_order_relaxed);
          return;
        }
        if (is_tx_throttled_lockfree(action.next_hop, *egress_ch, action.effective_routing_id)) {
          entity_stats.fc_throttled_pdus.fetch_add(1U, std::memory_order_relaxed);
          return;
        }
        if (action.header_rewritten) {
          if (!rewrite_bap_data_header_in_place(pdu, action.effective_routing_id).has_value()) {
            return;
          }
        }
        if (action.rel17_rewritten) {
          entity_stats.rewritten_pdus.fetch_add(1U, std::memory_order_relaxed);
        }
        if (action.rerouted) {
          entity_stats.rerouted_pdus.fetch_add(1U, std::memory_order_relaxed);
        }
        consume_tx_fc_budget_lockfree(action.next_hop, *egress_ch, action.effective_routing_id, pdu.length());
        entity_stats.forwarded_pdus.fetch_add(1U, std::memory_order_relaxed);
        dispatch_kind = rx_dispatch_kind::forward;
        fwd_next_hop  = action.next_hop;
        fwd_egress_ch = *egress_ch;
        break;
      }
      case bap_route_action_t::kind::drop_no_route: {
        entity_stats.dropped_no_route.fetch_add(1U, std::memory_order_relaxed);
        return;
      }
    }
  }

  const auto t1 = std::chrono::steady_clock::now();
  rx_latency_hist.record(
      static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(t1 - t0).count()));

  if (dispatch_kind == rx_dispatch_kind::local_delivery) {
    rx_notifier.on_new_sdu(std::move(pdu));
  } else if (dispatch_kind == rx_dispatch_kind::forward) {
    tx_notifier.on_new_pdu(fwd_next_hop, fwd_egress_ch, std::move(pdu));
  }
}

void bap_entity::handle_rx_ctrl_pdu(bap_address_t prior_hop, const byte_buffer_view& pdu)
{
  auto ctrl_res = decode_bap_ctrl_pdu(pdu);
  if (!ctrl_res.has_value()) {
    if (ctrl_res.error() == bap_pdu_error_t::reserved_pdu_type) {
      entity_stats.rx_reserved_ctrl_pdus.fetch_add(1U, std::memory_order_relaxed);
    }
    return;
  }

  const bap_ctrl_pdu_t&                                  ctrl = ctrl_res.value();
  static_vector<pending_ctrl_tx_t, MAX_PENDING_CTRL_TX> pending_tx;
  bh_rlc_channel_id_t                                    ctrl_ch{0};

  entity_stats.rx_ctrl_pdus.fetch_add(1U, std::memory_order_relaxed);

  {
    std::lock_guard<std::mutex> lock(ctrl_mutex);
    const table_snapshot_t&     snap = active_snapshot();
    ctrl_ch                          = snap.cfg.bap_ctrl_pdu_ch;

    switch (ctrl.type) {
      case bap_ctrl_pdu_type_t::fc_per_bh_rlc_ch: {
        if (is_valid_bap_address(prior_hop)) {
          for (const auto& entry : ctrl.ch_entries) {
            upsert_fc_avail(pack_fc_ch_key(prior_hop.value(), entry.ch_id.value()), entry.avail_buf_size_kb);
          }
        }
        break;
      }
      case bap_ctrl_pdu_type_t::fc_per_routing_id: {
        if (is_valid_bap_address(prior_hop)) {
          for (const auto& entry : ctrl.route_entries) {
            upsert_fc_avail(
                pack_fc_route_key(
                    prior_hop.value(), entry.routing_id.bap_address.value(), entry.routing_id.path_id.value()),
                entry.avail_buf_size_kb);
          }
        }
        break;
      }
      case bap_ctrl_pdu_type_t::fc_polling: {
        if (is_valid_bap_address(prior_hop)) {
          (void)add_fc_peer_locked(prior_hop);
          bool prohibited = false;
          auto it         = last_fc_sent_ms.find(prior_hop);
          if (it != last_fc_sent_ms.cend() && it->second.sent &&
              (current_now_ms - it->second.last_ms) < snap.cfg.fc_poll_prohibit_ms) {
            prohibited = true;
          }
          if (!prohibited && snap.cfg.fc_feedback_type != bap_fc_feedback_type_t::none) {
            emit_fc_feedback_to_peer_locked(prior_hop, pending_tx);
          }
        }
        break;
      }
      case bap_ctrl_pdu_type_t::bh_rlf_indication: {
        if (is_valid_bap_address(prior_hop)) {
          rlf_states_atomic[prior_hop.value()].store(
              static_cast<uint8_t>(bap_bh_rlf_state_t::rlf_detected), std::memory_order_release);
          mark_bh_link_down(prior_hop);
        }
        if ((snap.cfg.role == bap_node_role_t::iab_du || snap.cfg.role == bap_node_role_t::donor_du) &&
            !has_alternate_up_parent_path_locked(snap, prior_hop)) {
          prepare_broadcast_ctrl_locked(bap_ctrl_pdu_type_t::bh_rlf_indication, pending_tx);
          if (!child_peers.empty()) {
            propagated_rlf_to_children      = true;
            had_rlf_child_drop              = false;
            post_rlf_child_window_active    = false;
            post_rlf_child_recovery_pending = false;
          }
        }
        break;
      }
      case bap_ctrl_pdu_type_t::bh_rlf_recovery_indication: {
        if (is_valid_bap_address(prior_hop)) {
          rlf_states_atomic[prior_hop.value()].store(
              static_cast<uint8_t>(bap_bh_rlf_state_t::normal), std::memory_order_release);
          mark_bh_link_up(prior_hop);
        }
        if (propagated_rlf_to_children) {
          prepare_broadcast_ctrl_locked(bap_ctrl_pdu_type_t::bh_rlf_recovery_indication, pending_tx);
          propagated_rlf_to_children      = false;
          post_rlf_child_window_active    = true;
          if (had_rlf_child_drop) {
            post_rlf_child_recovery_pending = true;
            had_rlf_child_drop              = false;
          }
        }
        break;
      }
    }
  }

  if (ctrl_notifier != nullptr) {
    switch (ctrl.type) {
      case bap_ctrl_pdu_type_t::fc_per_bh_rlc_ch:
        ctrl_notifier->on_flow_control_feedback_per_ch(
            prior_hop, span<const bap_fc_bh_rlc_ch_entry_t>{ctrl.ch_entries.data(), ctrl.ch_entries.size()});
        break;
      case bap_ctrl_pdu_type_t::fc_per_routing_id:
        ctrl_notifier->on_flow_control_feedback_per_route(
            prior_hop, span<const bap_fc_routing_id_entry_t>{ctrl.route_entries.data(), ctrl.route_entries.size()});
        break;
      case bap_ctrl_pdu_type_t::fc_polling:
        ctrl_notifier->on_flow_control_polling(prior_hop);
        break;
      case bap_ctrl_pdu_type_t::bh_rlf_indication:
        ctrl_notifier->on_bh_rlf_indication(prior_hop);
        break;
      case bap_ctrl_pdu_type_t::bh_rlf_recovery_indication:
        ctrl_notifier->on_bh_rlf_recovery_indication(prior_hop);
        break;
    }
  }

  dispatch_ctrl_tx(pending_tx, ctrl_ch);
}

bool bap_entity::set_local_bh_rlc_avail_buf_kb(bh_rlc_channel_id_t ch_id, uint32_t avail_kb) noexcept
{
  if (avail_kb > MAX_BAP_AVAIL_BUF_KB) {
    return false;
  }
  return upsert_slot_table(local_fc_slots, pack_fc_ch_key(0U, ch_id.value()), avail_kb);
}

bool bap_entity::set_local_route_avail_buf_kb(const bap_routing_id_t& id, uint32_t avail_kb) noexcept
{
  if (!id.is_valid() || avail_kb > MAX_BAP_AVAIL_BUF_KB) {
    return false;
  }
  return upsert_slot_table(
      local_fc_slots, pack_fc_route_key(0U, id.bap_address.value(), id.path_id.value()), avail_kb);
}

bool bap_entity::is_tx_throttled(bap_address_t       next_hop,
                                 bh_rlc_channel_id_t egress_ch,
                                 bap_routing_id_t    routing_id) const noexcept
{
  return is_tx_throttled_lockfree(next_hop, egress_ch, routing_id);
}

bool bap_entity::is_tx_throttled_lockfree(bap_address_t       next_hop,
                                          bh_rlc_channel_id_t egress_ch,
                                          bap_routing_id_t    routing_id) const noexcept
{
  if (!is_valid_bap_address(next_hop)) {
    return false;
  }
  if (lookup_fc_avail(pack_fc_ch_key(next_hop.value(), egress_ch.value())) == 0U) {
    return true;
  }
  if (lookup_fc_avail(
          pack_fc_route_key(next_hop.value(), routing_id.bap_address.value(), routing_id.path_id.value())) == 0U) {
    return true;
  }
  return false;
}

void bap_entity::consume_tx_fc_budget_lockfree(bap_address_t       next_hop,
                                               bh_rlc_channel_id_t egress_ch,
                                               bap_routing_id_t    routing_id,
                                               size_t              pdu_len) noexcept
{
  const auto dec_kb = static_cast<uint32_t>((pdu_len + 1023U) / 1024U);
  consume_fc_budget_key(pack_fc_ch_key(next_hop.value(), egress_ch.value()), dec_kb);
  consume_fc_budget_key(
      pack_fc_route_key(next_hop.value(), routing_id.bap_address.value(), routing_id.path_id.value()), dec_kb);
}

bool bap_entity::send_fc_polling(bap_address_t peer)
{
  if (!is_valid_bap_address(peer)) {
    return false;
  }
  bap_ctrl_pdu_t ctrl{};
  ctrl.type = bap_ctrl_pdu_type_t::fc_polling;

  static_vector<pending_ctrl_tx_t, MAX_PENDING_CTRL_TX> pending_tx;
  bh_rlc_channel_id_t                                    ctrl_ch{0};
  bool                                                   ok = false;

  {
    std::lock_guard<std::mutex> lock(ctrl_mutex);
    ctrl_ch = active_snapshot().cfg.bap_ctrl_pdu_ch;
    ok      = prepare_ctrl_pdu_locked(peer, ctrl, pending_tx);
  }

  dispatch_ctrl_tx(pending_tx, ctrl_ch);
  return ok;
}

void bap_entity::trigger_bh_rlf(bap_address_t peer)
{
  if (!is_valid_bap_address(peer)) {
    return;
  }

  static_vector<pending_ctrl_tx_t, MAX_PENDING_CTRL_TX> pending_tx;
  bh_rlc_channel_id_t                                    ctrl_ch{0};

  {
    std::lock_guard<std::mutex> lock(ctrl_mutex);
    ctrl_ch = active_snapshot().cfg.bap_ctrl_pdu_ch;
    mark_bh_link_down(peer);
    rlf_states_atomic[peer.value()].store(
        static_cast<uint8_t>(bap_bh_rlf_state_t::rlf_detected), std::memory_order_release);
    prepare_broadcast_ctrl_locked(bap_ctrl_pdu_type_t::bh_rlf_indication, pending_tx);
    if (!child_peers.empty()) {
      propagated_rlf_to_children      = true;
      had_rlf_child_drop              = false;
      post_rlf_child_window_active    = false;
      post_rlf_child_recovery_pending = false;
    }
  }

  dispatch_ctrl_tx(pending_tx, ctrl_ch);
}

void bap_entity::trigger_bh_rlf_recovery(bap_address_t peer)
{
  if (!is_valid_bap_address(peer)) {
    return;
  }

  static_vector<pending_ctrl_tx_t, MAX_PENDING_CTRL_TX> pending_tx;
  bh_rlc_channel_id_t                                    ctrl_ch{0};

  {
    std::lock_guard<std::mutex> lock(ctrl_mutex);
    ctrl_ch = active_snapshot().cfg.bap_ctrl_pdu_ch;
    rlf_states_atomic[peer.value()].store(static_cast<uint8_t>(bap_bh_rlf_state_t::normal), std::memory_order_release);
    mark_bh_link_up(peer);
    prepare_broadcast_ctrl_locked(bap_ctrl_pdu_type_t::bh_rlf_recovery_indication, pending_tx);
    if (propagated_rlf_to_children) {
      propagated_rlf_to_children   = false;
      post_rlf_child_window_active = true;
      if (had_rlf_child_drop) {
        post_rlf_child_recovery_pending = true;
        had_rlf_child_drop              = false;
      }
    }
  }

  dispatch_ctrl_tx(pending_tx, ctrl_ch);
}

bap_bh_rlf_state_t bap_entity::get_bh_rlf_state(bap_address_t peer) const noexcept
{
  if (!is_valid_bap_address(peer)) {
    return bap_bh_rlf_state_t::normal;
  }
  return static_cast<bap_bh_rlf_state_t>(rlf_states_atomic[peer.value()].load(std::memory_order_acquire));
}

void bap_entity::on_timer_tick_ms(uint64_t now_ms)
{
  static_vector<pending_ctrl_tx_t, MAX_PENDING_CTRL_TX> pending_tx;
  bh_rlc_channel_id_t                                    ctrl_ch{0};

  {
    std::lock_guard<std::mutex> lock(ctrl_mutex);
    const table_snapshot_t&     snap = active_snapshot();
    current_now_ms                   = now_ms;
    ctrl_ch                          = snap.cfg.bap_ctrl_pdu_ch;
    if (snap.cfg.fc_feedback_period_ms == 0U || snap.cfg.fc_feedback_type == bap_fc_feedback_type_t::none) {
      return;
    }
    const auto& target_peers = fc_peers.empty() ? child_peers : fc_peers;
    for (bap_address_t peer : target_peers) {
      auto it = last_fc_sent_ms.find(peer);
      if (it == last_fc_sent_ms.cend() || !it->second.sent ||
          (now_ms - it->second.last_ms) >= snap.cfg.fc_feedback_period_ms) {
        emit_fc_feedback_to_peer_locked(peer, pending_tx);
      }
    }
  }

  dispatch_ctrl_tx(pending_tx, ctrl_ch);
}

bap_entity_stats_t bap_entity::stats() const noexcept
{
  bap_entity_stats_t s{};
  s.tx_data_pdus          = entity_stats.tx_data_pdus.load(std::memory_order_relaxed);
  s.rx_data_pdus          = entity_stats.rx_data_pdus.load(std::memory_order_relaxed);
  s.rx_local_sdus         = entity_stats.rx_local_sdus.load(std::memory_order_relaxed);
  s.forwarded_pdus        = entity_stats.forwarded_pdus.load(std::memory_order_relaxed);
  s.rewritten_pdus        = entity_stats.rewritten_pdus.load(std::memory_order_relaxed);
  s.rerouted_pdus         = entity_stats.rerouted_pdus.load(std::memory_order_relaxed);
  s.dropped_no_route      = entity_stats.dropped_no_route.load(std::memory_order_relaxed);
  s.dropped_no_mapping    = entity_stats.dropped_no_mapping.load(std::memory_order_relaxed);
  s.tx_ctrl_pdus          = entity_stats.tx_ctrl_pdus.load(std::memory_order_relaxed);
  s.rx_ctrl_pdus          = entity_stats.rx_ctrl_pdus.load(std::memory_order_relaxed);
  s.rx_reserved_ctrl_pdus = entity_stats.rx_reserved_ctrl_pdus.load(std::memory_order_relaxed);
  s.fc_throttled_pdus     = entity_stats.fc_throttled_pdus.load(std::memory_order_relaxed);
  return s;
}

void bap_entity::reset_stats() noexcept
{
  entity_stats.tx_data_pdus.store(0, std::memory_order_relaxed);
  entity_stats.rx_data_pdus.store(0, std::memory_order_relaxed);
  entity_stats.rx_local_sdus.store(0, std::memory_order_relaxed);
  entity_stats.forwarded_pdus.store(0, std::memory_order_relaxed);
  entity_stats.rewritten_pdus.store(0, std::memory_order_relaxed);
  entity_stats.rerouted_pdus.store(0, std::memory_order_relaxed);
  entity_stats.dropped_no_route.store(0, std::memory_order_relaxed);
  entity_stats.dropped_no_mapping.store(0, std::memory_order_relaxed);
  entity_stats.tx_ctrl_pdus.store(0, std::memory_order_relaxed);
  entity_stats.rx_ctrl_pdus.store(0, std::memory_order_relaxed);
  entity_stats.rx_reserved_ctrl_pdus.store(0, std::memory_order_relaxed);
  entity_stats.fc_throttled_pdus.store(0, std::memory_order_relaxed);
  tx_latency_hist.reset();
  rx_latency_hist.reset();
}

void bap_entity::emit_fc_feedback_to_peer_locked(bap_address_t                                          peer,
                                                 static_vector<pending_ctrl_tx_t, MAX_PENDING_CTRL_TX>& out_tx)
{
  const bap_entity_config_t& active_cfg = active_snapshot().cfg;
  bool                       sent_any   = false;
  if (active_cfg.fc_feedback_type == bap_fc_feedback_type_t::per_bh_rlc_ch ||
      active_cfg.fc_feedback_type == bap_fc_feedback_type_t::both) {
    bap_ctrl_pdu_t ctrl{};
    ctrl.type = bap_ctrl_pdu_type_t::fc_per_bh_rlc_ch;
    for (const auto& slot : local_fc_slots) {
      const uint64_t k = slot.packed_key.load(std::memory_order_acquire);
      if (k == 0ULL || (k >> 62) != 1ULL) {
        continue;
      }
      const uint32_t avail_kb = slot.avail_kb.load(std::memory_order_acquire);
      if (avail_kb > MAX_BAP_AVAIL_BUF_KB) {
        continue;
      }
      ctrl.ch_entries.push_back(bap_fc_bh_rlc_ch_entry_t{bh_rlc_channel_id_t{static_cast<uint16_t>(k & 0xFFFFU)}, avail_kb});
      if (ctrl.ch_entries.full()) {
        break;
      }
    }
    if (!ctrl.ch_entries.empty()) {
      sent_any |= prepare_ctrl_pdu_locked(peer, ctrl, out_tx);
    }
  }

  if (active_cfg.fc_feedback_type == bap_fc_feedback_type_t::per_routing_id ||
      active_cfg.fc_feedback_type == bap_fc_feedback_type_t::both) {
    bap_ctrl_pdu_t ctrl{};
    ctrl.type = bap_ctrl_pdu_type_t::fc_per_routing_id;
    for (const auto& slot : local_fc_slots) {
      const uint64_t k = slot.packed_key.load(std::memory_order_acquire);
      if (k == 0ULL || (k >> 62) != 2ULL) {
        continue;
      }
      const uint32_t avail_kb = slot.avail_kb.load(std::memory_order_acquire);
      if (avail_kb > MAX_BAP_AVAIL_BUF_KB) {
        continue;
      }
      ctrl.route_entries.push_back(bap_fc_routing_id_entry_t{
          bap_routing_id_t{bap_address_t{static_cast<uint16_t>((k >> 16) & 0xFFFFU)},
                           bap_path_id_t{static_cast<uint16_t>(k & 0xFFFFU)}},
          avail_kb});
      if (ctrl.route_entries.full()) {
        break;
      }
    }
    if (!ctrl.route_entries.empty()) {
      sent_any |= prepare_ctrl_pdu_locked(peer, ctrl, out_tx);
    }
  }

  if (sent_any) {
    auto it = last_fc_sent_ms.find(peer);
    if (it != last_fc_sent_ms.end()) {
      it->second = fc_timestamp_t{current_now_ms, true};
    } else if (last_fc_sent_ms.size() < last_fc_sent_ms.max_size()) {
      last_fc_sent_ms.emplace(peer, fc_timestamp_t{current_now_ms, true});
    }
  }
}

bool bap_entity::prepare_ctrl_pdu_locked(bap_address_t                                          peer,
                                         const bap_ctrl_pdu_t&                                  ctrl_pdu,
                                         static_vector<pending_ctrl_tx_t, MAX_PENDING_CTRL_TX>& out_tx)
{
  if (out_tx.full()) {
    return false;
  }
  auto enc = encode_bap_ctrl_pdu(ctrl_pdu);
  if (!enc.has_value()) {
    return false;
  }
  entity_stats.tx_ctrl_pdus.fetch_add(1U, std::memory_order_relaxed);
  out_tx.push_back(pending_ctrl_tx_t{peer, std::move(enc.value())});
  return true;
}

void bap_entity::prepare_broadcast_ctrl_locked(bap_ctrl_pdu_type_t                                    type,
                                               static_vector<pending_ctrl_tx_t, MAX_PENDING_CTRL_TX>& out_tx)
{
  bap_ctrl_pdu_t ctrl{};
  ctrl.type = type;
  for (bap_address_t child : child_peers) {
    (void)prepare_ctrl_pdu_locked(child, ctrl, out_tx);
  }
}

void bap_entity::dispatch_ctrl_tx(static_vector<pending_ctrl_tx_t, MAX_PENDING_CTRL_TX>& out_tx,
                                  bh_rlc_channel_id_t                                    ctrl_ch)
{
  for (auto& item : out_tx) {
    write_pcap(item.pdu);
    tx_notifier.on_new_pdu(item.peer, ctrl_ch, std::move(item.pdu));
  }
}

bool bap_entity::has_alternate_up_parent_path_locked(const table_snapshot_t& snap,
                                                     bap_address_t           failed_peer) const noexcept
{
  static_vector<bap_address_t, BAP_MAX_CHILD_PEERS + 1> excluded;
  if (is_valid_bap_address(failed_peer)) {
    excluded.push_back(failed_peer);
  }
  for (bap_address_t child : child_peers) {
    if (!excluded.full()) {
      excluded.push_back(child);
    }
  }

  if (snap.routing.has_any_up_route_excluding(span<const bap_address_t>{excluded.data(), excluded.size()},
                                              bh_link_up_flags)) {
    return true;
  }

  if (is_valid_bap_address(snap.cfg.default_ul_next_hop) && snap.cfg.default_ul_next_hop != failed_peer) {
    const bool is_child =
        std::find(child_peers.begin(), child_peers.end(), snap.cfg.default_ul_next_hop) != child_peers.end();
    if (!is_child && is_bh_link_up(snap.cfg.default_ul_next_hop)) {
      return true;
    }
  }
  return false;
}

void bap_entity::write_pcap(const byte_buffer& pdu) const
{
  if (pcap != nullptr && pcap->is_write_enabled()) {
    if (auto copy = pdu.deep_copy(); copy.has_value()) {
      pcap->push_pdu(std::move(copy.value()));
    }
  }
}
