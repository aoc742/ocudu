// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "ocudu/bap/bap_entity.h"
#include <algorithm>

using namespace ocudu;

bap_entity::bap_entity(const bap_entity_config_t& cfg_,
                       bap_rx_sdu_notifier&       rx_notifier_,
                       bap_tx_pdu_notifier&       tx_notifier_,
                       bap_ctrl_event_notifier*   ctrl_notifier_,
                       dlt_pcap*                  pcap_) :
  cfg(cfg_), rx_notifier(rx_notifier_), tx_notifier(tx_notifier_), ctrl_notifier(ctrl_notifier_), pcap(pcap_)
{
  configure(cfg_);
}

void bap_entity::configure(const bap_entity_config_t& cfg_)
{
  cfg = cfg_;
  routing.configure_local_address(cfg.local_bap_address);
  if (cfg.default_ul_routing_id.is_valid() && is_valid_bap_address(cfg.default_ul_next_hop)) {
    traffic_map_tbl.set_default_ul(cfg.default_ul_routing_id, cfg.default_ul_next_hop, cfg.default_ul_bh_rlc_ch);
    transit_map_tbl.set_default_ul_channel(cfg.default_ul_bh_rlc_ch);
  } else {
    traffic_map_tbl.clear_default_ul();
    transit_map_tbl.clear_default_ul_channel();
  }
}

bool bap_entity::add_child_peer(bap_address_t child_addr) noexcept
{
  if (!is_valid_bap_address(child_addr)) {
    return false;
  }
  if (std::find(child_peers.begin(), child_peers.end(), child_addr) != child_peers.end()) {
    return true;
  }
  if (child_peers.full()) {
    return false;
  }
  child_peers.push_back(child_addr);
  return true;
}

bool bap_entity::remove_child_peer(bap_address_t child_addr) noexcept
{
  auto it = std::find(child_peers.begin(), child_peers.end(), child_addr);
  if (it == child_peers.end()) {
    return false;
  }
  child_peers.erase(it);
  return true;
}

bool bap_entity::add_fc_peer(bap_address_t peer_addr) noexcept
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
  auto it = std::find(fc_peers.begin(), fc_peers.end(), peer_addr);
  if (it == fc_peers.end()) {
    return false;
  }
  fc_peers.erase(it);
  return true;
}

bap_tx_status_t bap_entity::handle_tx_sdu(byte_buffer sdu)
{
  const bap_parsed_ip_info_t ip_info = parse_ip_packet_header(byte_buffer_view{sdu});
  if (!ip_info.valid) {
    return bap_tx_status_t::invalid_sdu;
  }
  auto target = traffic_map_tbl.lookup_ip(ip_info);
  if (!target.has_value()) {
    ++entity_stats.dropped_no_mapping;
    return bap_tx_status_t::no_mapping;
  }
  return transmit_originated_sdu(*target, std::move(sdu));
}

bap_tx_status_t bap_entity::handle_tx_non_up_sdu(bap_non_up_traffic_type_t type, byte_buffer sdu)
{
  auto target = traffic_map_tbl.lookup_non_up(type);
  if (!target.has_value()) {
    ++entity_stats.dropped_no_mapping;
    return bap_tx_status_t::no_mapping;
  }
  return transmit_originated_sdu(*target, std::move(sdu));
}

bap_tx_status_t bap_entity::transmit_originated_sdu(const bap_non_up_map_target_t& target, byte_buffer sdu)
{
  bap_address_t       effective_next_hop = INVALID_BAP_ADDRESS;
  bap_routing_id_t    effective_id       = target.routing_id;
  bh_rlc_channel_id_t egress_ch          = target.egress_ch;
  bool                was_rerouted       = false;

  const bap_route_action_t action = routing.resolve_tx_pdu(target.routing_id);
  if (action.type == bap_route_action_t::kind::forward) {
    effective_next_hop = action.next_hop;
    effective_id       = action.effective_routing_id;
    was_rerouted       = action.rerouted;
    if (is_valid_bap_address(target.next_hop) && effective_next_hop != target.next_hop) {
      if (auto alt_ch = transit_map_tbl.lookup(INVALID_BAP_ADDRESS, std::nullopt, effective_next_hop); alt_ch.has_value()) {
        egress_ch = *alt_ch;
      }
    }
  } else {
    if (!routing.has_route(target.routing_id) && is_valid_bap_address(target.next_hop) &&
        routing.is_bh_link_up(target.next_hop)) {
      effective_next_hop = target.next_hop;
    } else {
      ++entity_stats.dropped_no_route;
      return bap_tx_status_t::no_route;
    }
  }

  if (is_tx_throttled(effective_next_hop, egress_ch, effective_id)) {
    ++entity_stats.fc_throttled_pdus;
    return bap_tx_status_t::fc_throttled;
  }

  auto enc_res = prepend_bap_data_header(sdu, bap_data_header_t{effective_id});
  if (!enc_res.has_value()) {
    return bap_tx_status_t::hdr_encode_failed;
  }

  consume_tx_fc_budget(effective_next_hop, egress_ch, effective_id, sdu.length());
  write_pcap(sdu);
  ++entity_stats.tx_data_pdus;
  if (was_rerouted) {
    ++entity_stats.rerouted_pdus;
  }
  tx_notifier.on_new_pdu(effective_next_hop, egress_ch, std::move(sdu));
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
  auto hdr_res = decode_bap_data_header(byte_buffer_view{pdu});
  if (!hdr_res.has_value()) {
    return;
  }

  ++entity_stats.rx_data_pdus;

  const std::optional<bap_address_t> opt_prior =
      is_valid_bap_address(prior_hop) ? std::optional<bap_address_t>{prior_hop} : std::nullopt;
  const bap_route_action_t action = routing.resolve_rx_pdu(hdr_res->routing_id, opt_prior);

  switch (action.type) {
    case bap_route_action_t::kind::local_delivery: {
      if (!strip_bap_data_header(pdu).has_value()) {
        return;
      }
      ++entity_stats.rx_local_sdus;
      rx_notifier.on_new_sdu(std::move(pdu));
      return;
    }
    case bap_route_action_t::kind::forward: {
      auto egress_ch = transit_map_tbl.lookup(prior_hop, ingress_ch, action.next_hop);
      if (!egress_ch.has_value()) {
        ++entity_stats.dropped_no_mapping;
        return;
      }
      if (is_tx_throttled(action.next_hop, *egress_ch, action.effective_routing_id)) {
        ++entity_stats.fc_throttled_pdus;
        return;
      }
      if (action.header_rewritten) {
        if (!rewrite_bap_data_header_in_place(pdu, action.effective_routing_id).has_value()) {
          return;
        }
      }
      if (action.rel17_rewritten) {
        ++entity_stats.rewritten_pdus;
      }
      if (action.rerouted) {
        ++entity_stats.rerouted_pdus;
      }
      consume_tx_fc_budget(action.next_hop, *egress_ch, action.effective_routing_id, pdu.length());
      ++entity_stats.forwarded_pdus;
      tx_notifier.on_new_pdu(action.next_hop, *egress_ch, std::move(pdu));
      return;
    }
    case bap_route_action_t::kind::drop_no_route: {
      ++entity_stats.dropped_no_route;
      return;
    }
  }
}

void bap_entity::handle_rx_ctrl_pdu(bap_address_t prior_hop, const byte_buffer_view& pdu)
{
  auto ctrl_res = decode_bap_ctrl_pdu(pdu);
  if (!ctrl_res.has_value()) {
    if (ctrl_res.error() == bap_pdu_error_t::reserved_pdu_type) {
      ++entity_stats.rx_reserved_ctrl_pdus;
    }
    return;
  }

  ++entity_stats.rx_ctrl_pdus;
  const bap_ctrl_pdu_t& ctrl = ctrl_res.value();

  switch (ctrl.type) {
    case bap_ctrl_pdu_type_t::fc_per_bh_rlc_ch: {
      if (is_valid_bap_address(prior_hop)) {
        for (const auto& entry : ctrl.ch_entries) {
          const peer_ch_key_t key{prior_hop.value(), entry.ch_id.value()};
          auto                it = peer_ch_avail_kb.find(key);
          if (it != peer_ch_avail_kb.end()) {
            it->second = entry.avail_buf_size_kb;
          } else if (peer_ch_avail_kb.size() < peer_ch_avail_kb.max_size()) {
            peer_ch_avail_kb.emplace(key, entry.avail_buf_size_kb);
          }
        }
      }
      if (ctrl_notifier != nullptr) {
        ctrl_notifier->on_flow_control_feedback_per_ch(
            prior_hop, span<const bap_fc_bh_rlc_ch_entry_t>{ctrl.ch_entries.data(), ctrl.ch_entries.size()});
      }
      return;
    }
    case bap_ctrl_pdu_type_t::fc_per_routing_id: {
      if (is_valid_bap_address(prior_hop)) {
        for (const auto& entry : ctrl.route_entries) {
          const peer_route_key_t key{
              prior_hop.value(), entry.routing_id.bap_address.value(), entry.routing_id.path_id.value()};
          auto                   it = peer_route_avail_kb.find(key);
          if (it != peer_route_avail_kb.end()) {
            it->second = entry.avail_buf_size_kb;
          } else if (peer_route_avail_kb.size() < peer_route_avail_kb.max_size()) {
            peer_route_avail_kb.emplace(key, entry.avail_buf_size_kb);
          }
        }
      }
      if (ctrl_notifier != nullptr) {
        ctrl_notifier->on_flow_control_feedback_per_route(
            prior_hop, span<const bap_fc_routing_id_entry_t>{ctrl.route_entries.data(), ctrl.route_entries.size()});
      }
      return;
    }
    case bap_ctrl_pdu_type_t::fc_polling: {
      if (ctrl_notifier != nullptr) {
        ctrl_notifier->on_flow_control_polling(prior_hop);
      }
      if (is_valid_bap_address(prior_hop)) {
        (void)add_fc_peer(prior_hop);
        bool prohibited = false;
        auto it         = last_fc_sent_ms.find(prior_hop);
        if (it != last_fc_sent_ms.cend() && it->second.sent &&
            (current_now_ms - it->second.last_ms) < cfg.fc_poll_prohibit_ms) {
          prohibited = true;
        }
        if (!prohibited && cfg.fc_feedback_type != bap_fc_feedback_type_t::none) {
          emit_fc_feedback_to_peer(prior_hop);
        }
      }
      return;
    }
    case bap_ctrl_pdu_type_t::bh_rlf_indication: {
      if (is_valid_bap_address(prior_hop)) {
        auto rlf_it = rlf_states.find(prior_hop);
        if (rlf_it != rlf_states.end()) {
          rlf_it->second = bap_bh_rlf_state_t::rlf_detected;
        } else if (rlf_states.size() < rlf_states.max_size()) {
          rlf_states.emplace(prior_hop, bap_bh_rlf_state_t::rlf_detected);
        }
        routing.mark_bh_link_down(prior_hop);
      }
      if (ctrl_notifier != nullptr) {
        ctrl_notifier->on_bh_rlf_indication(prior_hop);
      }
      if ((cfg.role == bap_node_role_t::iab_du || cfg.role == bap_node_role_t::donor_du) &&
          !has_alternate_up_parent_path(prior_hop)) {
        broadcast_ctrl_to_children(bap_ctrl_pdu_type_t::bh_rlf_indication);
        if (!child_peers.empty()) {
          propagated_rlf_to_children = true;
        }
      }
      return;
    }
    case bap_ctrl_pdu_type_t::bh_rlf_recovery_indication: {
      if (is_valid_bap_address(prior_hop)) {
        auto rlf_it = rlf_states.find(prior_hop);
        if (rlf_it != rlf_states.end()) {
          // rlf_detected -> recovering -> normal
          rlf_it->second = bap_bh_rlf_state_t::recovering;
          rlf_it->second = bap_bh_rlf_state_t::normal;
        } else if (rlf_states.size() < rlf_states.max_size()) {
          rlf_states.emplace(prior_hop, bap_bh_rlf_state_t::normal);
        }
        routing.mark_bh_link_up(prior_hop);
      }
      if (ctrl_notifier != nullptr) {
        ctrl_notifier->on_bh_rlf_recovery_indication(prior_hop);
      }
      if (propagated_rlf_to_children) {
        broadcast_ctrl_to_children(bap_ctrl_pdu_type_t::bh_rlf_recovery_indication);
        propagated_rlf_to_children = false;
      }
      return;
    }
  }
}

bool bap_entity::set_local_bh_rlc_avail_buf_kb(bh_rlc_channel_id_t ch_id, uint32_t avail_kb) noexcept
{
  if (avail_kb > MAX_BAP_AVAIL_BUF_KB) {
    return false;
  }
  auto it = local_ch_avail_kb.find(ch_id);
  if (it != local_ch_avail_kb.end()) {
    it->second = avail_kb;
    return true;
  }
  if (local_ch_avail_kb.size() >= local_ch_avail_kb.max_size()) {
    return false;
  }
  local_ch_avail_kb.emplace(ch_id, avail_kb);
  return true;
}

bool bap_entity::set_local_route_avail_buf_kb(const bap_routing_id_t& id, uint32_t avail_kb) noexcept
{
  if (!id.is_valid() || avail_kb > MAX_BAP_AVAIL_BUF_KB) {
    return false;
  }
  const route_key_t key{id.bap_address.value(), id.path_id.value()};
  auto              it = local_route_avail_kb.find(key);
  if (it != local_route_avail_kb.end()) {
    it->second = avail_kb;
    return true;
  }
  if (local_route_avail_kb.size() >= local_route_avail_kb.max_size()) {
    return false;
  }
  local_route_avail_kb.emplace(key, avail_kb);
  return true;
}

bool bap_entity::is_tx_throttled(bap_address_t       next_hop,
                                 bh_rlc_channel_id_t egress_ch,
                                 bap_routing_id_t    routing_id) const noexcept
{
  if (!is_valid_bap_address(next_hop)) {
    return false;
  }
  auto ch_it = peer_ch_avail_kb.find(peer_ch_key_t{next_hop.value(), egress_ch.value()});
  if (ch_it != peer_ch_avail_kb.cend() && ch_it->second == 0U) {
    return true;
  }
  auto rt_it = peer_route_avail_kb.find(
      peer_route_key_t{next_hop.value(), routing_id.bap_address.value(), routing_id.path_id.value()});
  if (rt_it != peer_route_avail_kb.cend() && rt_it->second == 0U) {
    return true;
  }
  return false;
}

void bap_entity::consume_tx_fc_budget(bap_address_t       next_hop,
                                      bh_rlc_channel_id_t egress_ch,
                                      bap_routing_id_t    routing_id,
                                      size_t              pdu_len) noexcept
{
  const auto dec_kb = static_cast<uint32_t>((pdu_len + 1023U) / 1024U);
  auto       ch_it  = peer_ch_avail_kb.find(peer_ch_key_t{next_hop.value(), egress_ch.value()});
  if (ch_it != peer_ch_avail_kb.end()) {
    ch_it->second = (ch_it->second > dec_kb) ? (ch_it->second - dec_kb) : 0U;
  }
  auto rt_it = peer_route_avail_kb.find(
      peer_route_key_t{next_hop.value(), routing_id.bap_address.value(), routing_id.path_id.value()});
  if (rt_it != peer_route_avail_kb.end()) {
    rt_it->second = (rt_it->second > dec_kb) ? (rt_it->second - dec_kb) : 0U;
  }
}

bool bap_entity::send_fc_polling(bap_address_t peer)
{
  if (!is_valid_bap_address(peer)) {
    return false;
  }
  bap_ctrl_pdu_t ctrl{};
  ctrl.type = bap_ctrl_pdu_type_t::fc_polling;
  return send_ctrl_pdu(peer, ctrl);
}

void bap_entity::trigger_bh_rlf(bap_address_t peer)
{
  if (!is_valid_bap_address(peer)) {
    return;
  }
  routing.mark_bh_link_down(peer);
  auto it = rlf_states.find(peer);
  if (it != rlf_states.end()) {
    it->second = bap_bh_rlf_state_t::rlf_detected;
  } else if (rlf_states.size() < rlf_states.max_size()) {
    rlf_states.emplace(peer, bap_bh_rlf_state_t::rlf_detected);
  }
  broadcast_ctrl_to_children(bap_ctrl_pdu_type_t::bh_rlf_indication);
  if (!child_peers.empty()) {
    propagated_rlf_to_children = true;
  }
}

void bap_entity::trigger_bh_rlf_recovery(bap_address_t peer)
{
  if (!is_valid_bap_address(peer)) {
    return;
  }
  auto it = rlf_states.find(peer);
  if (it != rlf_states.end()) {
    it->second = bap_bh_rlf_state_t::recovering;
    it->second = bap_bh_rlf_state_t::normal;
  } else if (rlf_states.size() < rlf_states.max_size()) {
    rlf_states.emplace(peer, bap_bh_rlf_state_t::normal);
  }
  routing.mark_bh_link_up(peer);
  broadcast_ctrl_to_children(bap_ctrl_pdu_type_t::bh_rlf_recovery_indication);
  propagated_rlf_to_children = false;
}

bap_bh_rlf_state_t bap_entity::get_bh_rlf_state(bap_address_t peer) const noexcept
{
  auto it = rlf_states.find(peer);
  if (it == rlf_states.cend()) {
    return bap_bh_rlf_state_t::normal;
  }
  return it->second;
}

void bap_entity::on_timer_tick_ms(uint64_t now_ms)
{
  current_now_ms = now_ms;
  if (cfg.fc_feedback_period_ms == 0U || cfg.fc_feedback_type == bap_fc_feedback_type_t::none) {
    return;
  }
  const auto& target_peers = fc_peers.empty() ? child_peers : fc_peers;
  for (bap_address_t peer : target_peers) {
    auto it = last_fc_sent_ms.find(peer);
    if (it == last_fc_sent_ms.cend() || !it->second.sent ||
        (now_ms - it->second.last_ms) >= cfg.fc_feedback_period_ms) {
      emit_fc_feedback_to_peer(peer);
    }
  }
}

void bap_entity::emit_fc_feedback_to_peer(bap_address_t peer)
{
  bool sent_any = false;
  if ((cfg.fc_feedback_type == bap_fc_feedback_type_t::per_bh_rlc_ch ||
       cfg.fc_feedback_type == bap_fc_feedback_type_t::both) &&
      !local_ch_avail_kb.empty()) {
    bap_ctrl_pdu_t ctrl{};
    ctrl.type = bap_ctrl_pdu_type_t::fc_per_bh_rlc_ch;
    for (const auto& kv : local_ch_avail_kb) {
      ctrl.ch_entries.push_back(bap_fc_bh_rlc_ch_entry_t{kv.first, kv.second});
      if (ctrl.ch_entries.full()) {
        break;
      }
    }
    sent_any |= send_ctrl_pdu(peer, ctrl);
  }

  if ((cfg.fc_feedback_type == bap_fc_feedback_type_t::per_routing_id ||
       cfg.fc_feedback_type == bap_fc_feedback_type_t::both) &&
      !local_route_avail_kb.empty()) {
    bap_ctrl_pdu_t ctrl{};
    ctrl.type = bap_ctrl_pdu_type_t::fc_per_routing_id;
    for (const auto& kv : local_route_avail_kb) {
      ctrl.route_entries.push_back(bap_fc_routing_id_entry_t{
          bap_routing_id_t{bap_address_t{kv.first.bap_address}, bap_path_id_t{kv.first.path_id}}, kv.second});
      if (ctrl.route_entries.full()) {
        break;
      }
    }
    sent_any |= send_ctrl_pdu(peer, ctrl);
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

bool bap_entity::send_ctrl_pdu(bap_address_t peer, const bap_ctrl_pdu_t& ctrl_pdu)
{
  auto enc = encode_bap_ctrl_pdu(ctrl_pdu);
  if (!enc.has_value()) {
    return false;
  }
  write_pcap(enc.value());
  ++entity_stats.tx_ctrl_pdus;
  tx_notifier.on_new_pdu(peer, cfg.bap_ctrl_pdu_ch, std::move(enc.value()));
  return true;
}

void bap_entity::broadcast_ctrl_to_children(bap_ctrl_pdu_type_t type)
{
  bap_ctrl_pdu_t ctrl{};
  ctrl.type = type;
  for (bap_address_t child : child_peers) {
    (void)send_ctrl_pdu(child, ctrl);
  }
}

bool bap_entity::has_alternate_up_parent_path(bap_address_t failed_peer) const noexcept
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

  if (routing.has_any_up_route_excluding(span<const bap_address_t>{excluded.data(), excluded.size()})) {
    return true;
  }

  if (is_valid_bap_address(cfg.default_ul_next_hop) && cfg.default_ul_next_hop != failed_peer) {
    const bool is_child =
        std::find(child_peers.begin(), child_peers.end(), cfg.default_ul_next_hop) != child_peers.end();
    if (!is_child && routing.is_bh_link_up(cfg.default_ul_next_hop)) {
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
