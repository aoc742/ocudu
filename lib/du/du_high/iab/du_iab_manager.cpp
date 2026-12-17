// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "du_iab_manager.h"
#include "../du_manager/du_ue/du_ue_manager.h"
#include <algorithm>
#include <arpa/inet.h>
#include <array>
#include <cmath>
#include <cstring>
#include <optional>

using namespace ocudu;
using namespace odu;

namespace {

std::array<uint8_t, 4> parse_ipv4_prefix3(const std::string& prefix_str)
{
  std::array<uint8_t, 4> prefix{10, 53, 3, 0};
  const std::string      probe = prefix_str + "0";
  struct ::in_addr       in{};
  if (::inet_pton(AF_INET, probe.c_str(), &in) == 1) {
    const uint32_t h = ntohl(in.s_addr);
    prefix[0]        = static_cast<uint8_t>((h >> 24U) & 0xffU);
    prefix[1]        = static_cast<uint8_t>((h >> 16U) & 0xffU);
    prefix[2]        = static_cast<uint8_t>((h >> 8U) & 0xffU);
  }
  return prefix;
}

std::optional<std::array<uint8_t, 4>> parse_cidr_ipv4(const std::string& cidr)
{
  const auto        slash   = cidr.find('/');
  const std::string ip_part = (slash == std::string::npos) ? cidr : cidr.substr(0, slash);
  std::array<uint8_t, 4> out{};
  if (::inet_pton(AF_INET, ip_part.c_str(), out.data()) == 1) {
    return out;
  }
  return std::nullopt;
}

bap_ip_addr_t to_bap_ip_addr(const f1ap_iab_tnl_address& tnl)
{
  switch (tnl.type) {
    case f1ap_iab_tnl_address::addr_type::ipv4:
      return bap_ip_addr_t::from_ipv4_bytes(tnl.ipv4_addr, 32);
    case f1ap_iab_tnl_address::addr_type::ipv6:
      return bap_ip_addr_t::from_ipv6_bytes(tnl.ipv6_addr, 128);
    case f1ap_iab_tnl_address::addr_type::ipv6_prefix: {
      std::array<uint8_t, 16> bytes{};
      std::copy_n(tnl.ipv6_prefix.begin(), 8, bytes.begin());
      return bap_ip_addr_t::from_ipv6_bytes(bytes, 64);
    }
  }
  return {};
}

bap_non_up_traffic_type_t to_bap_non_up_traffic_type(f1ap_non_up_traffic_type type)
{
  switch (type) {
    case f1ap_non_up_traffic_type::ue_associated:
      return bap_non_up_traffic_type_t::f1ap_ue_associated;
    case f1ap_non_up_traffic_type::non_ue_associated:
      return bap_non_up_traffic_type_t::f1ap_non_ue_associated;
    case f1ap_non_up_traffic_type::non_f1:
      return bap_non_up_traffic_type_t::non_f1;
    case f1ap_non_up_traffic_type::bap_ctrl_pdu:
      return bap_non_up_traffic_type_t::all;
  }
  return bap_non_up_traffic_type_t::all;
}

} // namespace

du_iab_manager::du_iab_manager(const du_iab_config&    cfg_,
                               du_ue_manager&          ue_mng_,
                               ocudulog::basic_logger& logger_,
                               std::string             pool_prefix_override,
                               bool                    auto_create_tun) :
  cfg(cfg_),
  ue_mng(ue_mng_),
  logger(logger_),
  ipv4_pool_prefix(!pool_prefix_override.empty() ? std::move(pool_prefix_override) : cfg.iab_tnl_ipv4_pool_prefix),
  ipc_alive(std::make_shared<std::atomic<bool>>(true))
{
  ue_mng.set_bap_address(cfg.bap_address);
  if (bap_entity* bap = ue_mng.get_bap_entity(); bap != nullptr) {
    bap_entity_config_t bap_cfg = bap->config();
    bap_cfg.local_bap_address   = bap_address_t{static_cast<uint16_t>(cfg.bap_address & 0x3ffU)};
    bap_cfg.role = (cfg.role == du_iab_role::donor_du) ? bap_node_role_t::donor_du : bap_node_role_t::iab_du;
    bap->configure(bap_cfg);

    if ((cfg.role == du_iab_role::iab_du || cfg.role == du_iab_role::miab_du) && cfg.donor_bap_address != 0 &&
        cfg.parent_bap_address != 0) {
      const bap_routing_id_t default_rid{bap_address_t{cfg.donor_bap_address}, bap_path_id_t{cfg.default_ul_path_id}};
      const bap_address_t       default_nh{cfg.parent_bap_address};
      const bh_rlc_channel_id_t default_ch{cfg.default_ul_bh_rlc_ch != 0 ? cfg.default_ul_bh_rlc_ch : uint16_t{1}};
      if (default_rid.is_valid() && is_valid_bap_address(default_nh)) {
        bap_cfg.default_ul_routing_id = default_rid;
        bap_cfg.default_ul_next_hop   = default_nh;
        bap_cfg.default_ul_bh_rlc_ch  = default_ch;
        bap->configure(bap_cfg);
        if (bap->add_or_update_route(default_rid, default_nh)) {
          routes_by_id[route_key{default_rid.bap_address.value(), default_rid.path_id.value()}] = default_nh.value();
        }
        bap->set_default_ul(default_rid, default_nh, default_ch);
      }
    }
  }

  if (auto tun_ip = parse_cidr_ipv4(cfg.bap_tun_ip_cidr); tun_ip.has_value()) {
    char ip_buf[INET_ADDRSTRLEN] = {};
    if (::inet_ntop(AF_INET, tun_ip->data(), ip_buf, sizeof(ip_buf)) != nullptr) {
      active_f1c_ip = ip_buf;
      active_f1u_ip = ip_buf;
    }
  }

  ue_mng.register_ul_bh_non_up_traffic_map_handler(
      [this](span<const f1ap_ul_bh_non_up_traffic_map_item> mappings) { apply_ul_bh_non_up_traffic_map(mappings); });

  logger.info("IAB timing sync configured: bap=0x{:03x} clock_sync_source={} timing_alignment_mode={} max_slew_samples={}",
              cfg.bap_address,
              cfg.clock_sync_source,
              cfg.timing_alignment_mode,
              cfg.max_slew_samples_per_step);

  if (cfg.role == du_iab_role::donor_du) {
    // Always reserve .1 (ocudubap0 local address) and the configured TUN host octet from the TNL pool.
    reserved_ipv4_octets.insert(1);
    const std::array<uint8_t, 4> pool_prefix = parse_ipv4_prefix3(ipv4_pool_prefix);
    if (auto tun_ip = parse_cidr_ipv4(cfg.bap_tun_ip_cidr); tun_ip.has_value()) {
      if ((*tun_ip)[0] == pool_prefix[0] && (*tun_ip)[1] == pool_prefix[1] && (*tun_ip)[2] == pool_prefix[2]) {
        reserved_ipv4_octets.insert((*tun_ip)[3]);
      }
    }

    if (auto_create_tun) {
      auto io = create_linux_tun_io(cfg.bap_tun_ifname, cfg.bap_tun_ip_cidr, logger);
      if (io != nullptr) {
        (void)install_tun_io(std::move(io));
      }
    }
  } else if (cfg.role == du_iab_role::iab_du || cfg.role == du_iab_role::miab_du) {
    if (du_iab_ipc_client* client = ue_mng.get_iab_ipc_client(); client != nullptr) {
      (void)install_ipc_client(client);
    }
  }
}

du_iab_manager::~du_iab_manager()
{
  stop();
}

bool du_iab_manager::install_tun_io(std::unique_ptr<du_bap_tun_io> io)
{
  ue_mng.register_bap_tun_bridge(nullptr);
  if (tun_bridge != nullptr) {
    tun_bridge->stop();
    tun_bridge.reset();
  }

  if (io == nullptr) {
    return false;
  }

  bap_entity* bap = ue_mng.get_bap_entity();
  if (bap == nullptr) {
    return false;
  }

  tun_bridge = std::make_unique<du_bap_tun_bridge>(std::move(io), *bap, logger);
  ue_mng.register_bap_tun_bridge(tun_bridge.get());
  return tun_bridge->start();
}

void du_iab_manager::set_tnl_ip_migration_handler(tnl_ip_migration_handler_t handler)
{
  std::lock_guard<std::mutex> lock(mutex);
  tnl_ip_migration_handler = std::move(handler);
}

bool du_iab_manager::install_ipc_client(du_iab_ipc_client* client)
{
  if (ipc_client != nullptr) {
    ipc_client->set_rx_pdu_callback({});
    ipc_client->set_bh_rlf_callback({});
    ipc_client->set_timing_sync_callback({});
    ipc_client->set_hsna_cfg_callback({});
    ipc_client->set_mt_update_callback({});
    ipc_client = nullptr;
  }

  ipc_client = client;
  ue_mng.register_iab_ipc_client(client);

  if (client == nullptr) {
    return true;
  }

  if (auto initial_ready = client->cached_mt_ready();
      initial_ready.has_value() && initial_ready->has_ipv4 != 0 &&
      (initial_ready->f1c_ipv4_be != 0 || initial_ready->f1u_ipv4_be != 0)) {
    char           ip_c[INET_ADDRSTRLEN] = {};
    char           ip_u[INET_ADDRSTRLEN] = {};
    const bool     has_c                 = (initial_ready->f1c_ipv4_be != 0) &&
                       (::inet_ntop(AF_INET, &initial_ready->f1c_ipv4_be, ip_c, sizeof(ip_c)) != nullptr);
    const uint32_t be_u = (initial_ready->f1u_ipv4_be != 0) ? initial_ready->f1u_ipv4_be : initial_ready->f1c_ipv4_be;
    const bool     has_u =
        (be_u != 0) && (::inet_ntop(AF_INET, &be_u, ip_u, sizeof(ip_u)) != nullptr);
    std::lock_guard<std::mutex> lock(mutex);
    if (has_c && active_f1c_ip.empty()) {
      active_f1c_ip = ip_c;
    }
    if (has_u && (active_f1u_ip.empty() || (initial_ready->f1u_ipv4_be != 0 && active_f1u_ip == active_f1c_ip))) {
      active_f1u_ip = ip_u;
    }
  }

  bap_entity* bap = ue_mng.get_bap_entity();
  if (bap == nullptr) {
    return false;
  }

  ipc_alive->store(true, std::memory_order_release);
  auto alive_token = ipc_alive;

  client->set_rx_pdu_callback([this, alive_token](uint16_t            prior_hop_bap,
                                                  uint16_t            ingress_ch,
                                                  uint16_t            next_hop_bap,
                                                  uint16_t            egress_ch,
                                                  uint16_t            flags,
                                                  span<const uint8_t> pdu) {
    (void)next_hop_bap;
    (void)egress_ch;
    (void)flags;
    if (!alive_token->load(std::memory_order_acquire)) {
      return;
    }
    expected<byte_buffer> bb = byte_buffer::create(pdu);
    if (!bb.has_value()) {
      logger.warning("IAB IPC: failed to allocate byte_buffer for RX PDU (len={})", pdu.size());
      return;
    }
    if (!ue_mng.get_du_mng_exec().execute([this, alive_token, prior_hop_bap, ingress_ch, pkt = std::move(bb.value())]() mutable {
          if (!alive_token->load(std::memory_order_acquire)) {
            return;
          }
          if (bap_entity* ent = ue_mng.get_bap_entity(); ent != nullptr) {
            ent->handle_rx_pdu(bap_address_t{prior_hop_bap}, bh_rlc_channel_id_t{ingress_ch}, std::move(pkt));
          }
        })) {
      logger.warning("IAB IPC: dropped MT->DU BAP RX PDU because DU manager executor queue is full");
    }
  });

  client->set_bh_rlf_callback([this, alive_token](const iab_ipc_bh_rlf_event_t& ev) {
    if (!alive_token->load(std::memory_order_acquire)) {
      return;
    }
    if (!ue_mng.get_du_mng_exec().execute([this, alive_token, ev]() {
          if (!alive_token->load(std::memory_order_acquire)) {
            return;
          }
          bap_entity* ent = ue_mng.get_bap_entity();
          if (ent == nullptr) {
            return;
          }
          const bap_address_t parent{ev.parent_bap_address};
          if (!is_valid_bap_address(parent)) {
            return;
          }
          if (ev.state == IAB_IPC_BH_RLF_DETECTED) {
            ent->trigger_bh_rlf(parent);
          } else {
            ent->trigger_bh_rlf_recovery(parent);
          }
        })) {
      logger.warning("IAB IPC: failed to dispatch BH RLF event because DU manager executor queue is full");
    }
  });

  client->set_hsna_cfg_callback([this, alive_token](const iab_ipc_tdd_hsna_cfg_t& hsna_cfg) {
    if (!alive_token->load(std::memory_order_acquire)) {
      return;
    }
    if (!ue_mng.get_du_mng_exec().execute([this, alive_token, hsna_cfg]() {
          if (!alive_token->load(std::memory_order_acquire)) {
            return;
          }
          apply_ipc_hsna_config(hsna_cfg);
        })) {
      logger.warning("IAB IPC: failed to dispatch TDD_HSNA_CFG because DU manager executor queue is full");
    }
  });

  client->set_timing_sync_callback([this, alive_token](const iab_ipc_timing_sync_t& sync) {
    if (!alive_token->load(std::memory_order_acquire)) {
      return;
    }
    if (!ue_mng.get_du_mng_exec().execute([this, alive_token, sync]() {
          if (!alive_token->load(std::memory_order_acquire)) {
            return;
          }
          timing_sync_handler_t ts_cb;
          {
            std::lock_guard<std::mutex> lock(mutex);
            latest_timing_sync = sync;
            ts_cb              = timing_sync_handler;
          }
          logger.info("IAB IPC: received TIMING_SYNC (t_delta_ns={}, ta_ns={}, sfn={}, slot={}, ppm_q8={})",
                      sync.t_delta_ns,
                      sync.ta_ns,
                      sync.sfn,
                      sync.slot,
                      sync.clock_offset_ppm_q8);
          apply_timing_sync(sync);
          if (ts_cb) {
            ts_cb(sync);
          }
        })) {
      logger.warning("IAB IPC: failed to dispatch TIMING_SYNC because DU manager executor queue is full");
    }
  });

  client->set_mt_update_callback([this, alive_token](const iab_ipc_mt_ready_t& upd) {
    if (!alive_token->load(std::memory_order_acquire)) {
      return;
    }
    if (!ue_mng.get_du_mng_exec().execute([this, alive_token, upd]() {
          if (!alive_token->load(std::memory_order_acquire)) {
            return;
          }
          apply_mt_update(upd);
        })) {
      logger.warning("IAB IPC: failed to dispatch MT_UPDATE because DU manager executor queue is full");
    }
  });

  return true;
}

void du_iab_manager::apply_mt_update(const iab_ipc_mt_ready_t& upd)
{
  tnl_ip_migration_handler_t migrated_cb;
  std::string                new_f1c_ip;
  std::string                new_f1u_ip;
  {
    std::lock_guard<std::mutex> lock(mutex);
    bap_entity*                 ent = ue_mng.get_bap_entity();
    if (ent == nullptr) {
      return;
    }
    if (upd.bap_address != 0) {
      const uint16_t masked_bap = static_cast<uint16_t>(upd.bap_address & 0x3ffU);
      cfg.bap_address           = masked_bap;
      ue_mng.set_bap_address(masked_bap);
    }
    if (upd.donor_bap_address != 0) {
      cfg.donor_bap_address = static_cast<uint16_t>(upd.donor_bap_address & 0x3ffU);
    }
    if (upd.parent_bap_address != 0) {
      cfg.parent_bap_address = static_cast<uint16_t>(upd.parent_bap_address & 0x3ffU);
    }
    cfg.default_ul_path_id = static_cast<uint16_t>(upd.default_ul_path_id & 0x3ffU);
    if (upd.default_ul_bh_rlc_ch != 0) {
      cfg.default_ul_bh_rlc_ch = upd.default_ul_bh_rlc_ch;
    }

    const uint16_t donor_bap  = (upd.donor_bap_address != 0) ? upd.donor_bap_address : cfg.donor_bap_address;
    const uint16_t parent_bap = (upd.parent_bap_address != 0) ? upd.parent_bap_address : cfg.parent_bap_address;
    const uint16_t ul_ch      = (upd.default_ul_bh_rlc_ch != 0)
                                    ? upd.default_ul_bh_rlc_ch
                                    : (cfg.default_ul_bh_rlc_ch != 0 ? cfg.default_ul_bh_rlc_ch : uint16_t{1});

    bap_entity_config_t bap_cfg = ent->config();
    if (upd.bap_address != 0) {
      bap_cfg.local_bap_address = bap_address_t{static_cast<uint16_t>(upd.bap_address & 0x3ffU)};
    }
    const bap_routing_id_t    default_rid{bap_address_t{static_cast<uint16_t>(donor_bap & 0x3ffU)},
                                          bap_path_id_t{static_cast<uint16_t>(upd.default_ul_path_id & 0x3ffU)}};
    const bap_address_t       default_nh{static_cast<uint16_t>(parent_bap & 0x3ffU)};
    const bh_rlc_channel_id_t default_ch{ul_ch};
    if (default_rid.is_valid() && is_valid_bap_address(default_nh)) {
      bap_cfg.default_ul_routing_id = default_rid;
      bap_cfg.default_ul_next_hop   = default_nh;
      bap_cfg.default_ul_bh_rlc_ch  = default_ch;
      ent->configure(bap_cfg);
      if (ent->add_or_update_route(default_rid, default_nh)) {
        routes_by_id[route_key{default_rid.bap_address.value(), default_rid.path_id.value()}] = default_nh.value();
      }
      ent->set_default_ul(default_rid, default_nh, default_ch);
      if (ent->get_bh_rlf_state(default_nh) != bap_bh_rlf_state_t::normal) {
        ent->trigger_bh_rlf_recovery(default_nh);
      } else {
        (void)ent->mark_bh_link_up(default_nh);
      }
    } else {
      ent->configure(bap_cfg);
    }

    if (upd.has_ipv4 != 0 && upd.f1c_ipv4_be != 0) {
      char           ip_c[INET_ADDRSTRLEN] = {};
      char           ip_u[INET_ADDRSTRLEN] = {};
      const uint32_t be_u                  = (upd.f1u_ipv4_be != 0) ? upd.f1u_ipv4_be : upd.f1c_ipv4_be;
      if (::inet_ntop(AF_INET, &upd.f1c_ipv4_be, ip_c, sizeof(ip_c)) != nullptr &&
          ::inet_ntop(AF_INET, &be_u, ip_u, sizeof(ip_u)) != nullptr) {
        const bool f1c_changed = (std::string(ip_c) != active_f1c_ip);
        const bool f1u_changed = (std::string(ip_u) != active_f1u_ip);
        if (f1c_changed) {
          active_f1c_ip = ip_c;
          new_f1c_ip    = active_f1c_ip;
        }
        if (f1u_changed) {
          active_f1u_ip = ip_u;
          new_f1u_ip    = active_f1u_ip;
        }
        if (f1c_changed || f1u_changed) {
          migrated_cb = tnl_ip_migration_handler;
        }
      }
    }
    logger.info("IAB IPC: received MT_UPDATE bap=0x{:03x} donor=0x{:03x} parent=0x{:03x} f1c={} f1u={}",
                cfg.bap_address,
                cfg.donor_bap_address,
                cfg.parent_bap_address,
                active_f1c_ip,
                active_f1u_ip);
  }
  if (migrated_cb && (!new_f1c_ip.empty() || !new_f1u_ip.empty())) {
    migrated_cb(new_f1c_ip, new_f1u_ip);
  }
}

void du_iab_manager::apply_ul_bh_non_up_traffic_map(span<const f1ap_ul_bh_non_up_traffic_map_item> mappings)
{
  std::lock_guard<std::mutex> lock(mutex);
  bap_entity*                 bap = ue_mng.get_bap_entity();
  if (bap == nullptr) {
    return;
  }

  for (const auto& item : mappings) {
    if (!item.bh_info.bap_routing_id.has_value() || item.bh_info.egress_bh_rlc_ch_list.empty()) {
      continue;
    }
    const bap_routing_id_t rid{bap_address_t{item.bh_info.bap_routing_id->bap_address},
                               bap_path_id_t{item.bh_info.bap_routing_id->bap_path_id}};
    const bap_address_t       nh{item.bh_info.egress_bh_rlc_ch_list.front().next_hop_bap_address};
    const bh_rlc_channel_id_t ch{item.bh_info.egress_bh_rlc_ch_list.front().bh_rlc_ch_id};
    if (!rid.is_valid() || !is_valid_bap_address(nh)) {
      continue;
    }
    if (bap->add_or_update_route(rid, nh)) {
      routes_by_id[route_key{rid.bap_address.value(), rid.path_id.value()}] = nh.value();
    }
    (void)bap->add_or_update_non_up_mapping(to_bap_non_up_traffic_type(item.non_up_traffic_type),
                                            bap_non_up_map_target_t{rid, nh, ch});
    if (cfg.role != du_iab_role::donor_du &&
        (item.non_up_traffic_type == f1ap_non_up_traffic_type::non_ue_associated ||
         item.non_up_traffic_type == f1ap_non_up_traffic_type::non_f1)) {
      bap_entity_config_t bap_cfg   = bap->config();
      bap_cfg.default_ul_routing_id = rid;
      bap_cfg.default_ul_next_hop   = nh;
      bap_cfg.default_ul_bh_rlc_ch  = ch;
      bap->configure(bap_cfg);
      bap->set_default_ul(rid, nh, ch);
    }
  }
}

void du_iab_manager::stop()
{
  if (const bap_entity* bap = ue_mng.get_bap_entity(); bap != nullptr) {
    const auto&  tx_hist    = bap->tx_latency_histogram();
    const auto&  rx_hist    = bap->rx_latency_histogram();
    const double tx_p99_us  = static_cast<double>(tx_hist.estimate_p99_ns()) * 1e-3;
    const double rx_p99_us  = static_cast<double>(rx_hist.estimate_p99_ns()) * 1e-3;
    const double bap_p99_us = std::max(tx_p99_us, rx_p99_us);
    logger.info("IAB BAP RT summary: bap=0x{:03x} bap_p99_us={:.1f} tx_p99_us={:.1f} rx_p99_us={:.1f} tx_pdus={} rx_pdus={}",
                cfg.bap_address,
                bap_p99_us,
                tx_p99_us,
                rx_p99_us,
                tx_hist.count.load(std::memory_order_relaxed),
                rx_hist.count.load(std::memory_order_relaxed));
  }
  if (ipc_alive != nullptr) {
    ipc_alive->store(false, std::memory_order_release);
  }
  if (ipc_client != nullptr) {
    ipc_client->set_rx_pdu_callback({});
    ipc_client->set_bh_rlf_callback({});
    ipc_client->set_timing_sync_callback({});
    ipc_client->set_hsna_cfg_callback({});
    ipc_client->set_mt_update_callback({});
    ipc_client = nullptr;
  }
  ue_mng.register_iab_ipc_client(nullptr);
  ue_mng.register_ul_bh_non_up_traffic_map_handler({});
  ue_mng.register_bap_tun_bridge(nullptr);
  if (tun_bridge != nullptr) {
    tun_bridge->stop();
  }
}

f1ap_iab_tnl_address_response
du_iab_manager::handle_tnl_address_allocation(const f1ap_iab_tnl_address_request& request)
{
  std::lock_guard<std::mutex> lock(mutex);

  if (cfg.role != du_iab_role::donor_du) {
    logger.warning("Rejecting F1AP Proc 34 IABTNLAddressRequest on non-donor DU (bap=0x{:03x})", cfg.bap_address);
    f1ap_iab_tnl_address_response resp{};
    resp.success = false;
    resp.cause   = f1ap_cause_transport_t::transport_res_unavailable;
    return resp;
  }

  const std::array<uint8_t, 4> prefix = parse_ipv4_prefix3(ipv4_pool_prefix);

  for (const auto& rem : request.tnl_addresses_to_remove) {
    if (rem.type == f1ap_iab_tnl_address::addr_type::ipv4 && rem.ipv4_addr[0] == prefix[0] &&
        rem.ipv4_addr[1] == prefix[1] && rem.ipv4_addr[2] == prefix[2]) {
      allocated_ipv4_octets.erase(rem.ipv4_addr[3]);
    } else if (rem.type == f1ap_iab_tnl_address::addr_type::ipv6) {
      allocated_ipv6_tags.erase(rem.ipv6_addr[15]);
    } else if (rem.type == f1ap_iab_tnl_address::addr_type::ipv6_prefix) {
      allocated_ipv6_prefix_tags.erase(rem.ipv6_prefix[7]);
    }
  }

  std::unordered_set<uint8_t> skip_ipv4 = reserved_ipv4_octets;
  std::unordered_set<uint8_t> skip_ipv6;
  std::unordered_set<uint8_t> skip_ipv6_prefix;
  for (const auto& exc : request.tnl_addresses_exception) {
    if (exc.type == f1ap_iab_tnl_address::addr_type::ipv4 && exc.ipv4_addr[0] == prefix[0] &&
        exc.ipv4_addr[1] == prefix[1] && exc.ipv4_addr[2] == prefix[2]) {
      skip_ipv4.insert(exc.ipv4_addr[3]);
    } else if (exc.type == f1ap_iab_tnl_address::addr_type::ipv6) {
      skip_ipv6.insert(exc.ipv6_addr[15]);
    } else if (exc.type == f1ap_iab_tnl_address::addr_type::ipv6_prefix) {
      skip_ipv6_prefix.insert(exc.ipv6_prefix[7]);
    }
  }

  f1ap_iab_tnl_address_response resp{};
  resp.success = true;
  std::vector<uint8_t> newly_v4;
  std::vector<uint8_t> newly_v6;
  std::vector<uint8_t> newly_v6_prefix;

  auto rollback = [&]() {
    for (uint8_t h : newly_v4) {
      allocated_ipv4_octets.erase(h);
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

  auto alloc_ipv4 = [&](uint16_t count, std::optional<f1ap_iab_tnl_address_usage> usage) {
    for (uint16_t i = 0; i != count; ++i) {
      std::optional<uint8_t> chosen;
      for (unsigned attempt = 0; attempt < 253U; ++attempt) {
        if (next_ipv4_host_octet < 2U || next_ipv4_host_octet > 254U) {
          next_ipv4_host_octet = 2U;
        }
        const uint8_t cand = next_ipv4_host_octet++;
        if (allocated_ipv4_octets.count(cand) == 0 && skip_ipv4.count(cand) == 0) {
          chosen = cand;
          break;
        }
      }
      if (!chosen.has_value()) {
        return false;
      }
      allocated_ipv4_octets.insert(*chosen);
      newly_v4.push_back(*chosen);
      f1ap_iab_tnl_address addr{};
      addr.type      = f1ap_iab_tnl_address::addr_type::ipv4;
      addr.ipv4_addr = {prefix[0], prefix[1], prefix[2], *chosen};
      addr.usage     = usage;
      resp.allocated_tnl_addresses.push_back(addr);
    }
    return true;
  };

  auto alloc_ipv6 = [&](uint16_t count, std::optional<f1ap_iab_tnl_address_usage> usage) {
    for (uint16_t i = 0; i != count; ++i) {
      std::optional<uint8_t> chosen;
      for (unsigned attempt = 0; attempt < 240U; ++attempt) {
        if (next_ipv6_tag < 10U || next_ipv6_tag >= 250U) {
          next_ipv6_tag = 10U;
        }
        const uint8_t cand = next_ipv6_tag++;
        if (allocated_ipv6_tags.count(cand) == 0 && skip_ipv6.count(cand) == 0) {
          chosen = cand;
          break;
        }
      }
      if (!chosen.has_value()) {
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

  auto alloc_ipv6_prefix = [&](uint16_t count, std::optional<f1ap_iab_tnl_address_usage> usage) {
    for (uint16_t i = 0; i != count; ++i) {
      std::optional<uint8_t> chosen;
      for (unsigned attempt = 0; attempt < 240U; ++attempt) {
        if (next_ipv6_prefix_tag == 0U || next_ipv6_prefix_tag >= 250U) {
          next_ipv6_prefix_tag = 1U;
        }
        const uint8_t cand = next_ipv6_prefix_tag++;
        if (allocated_ipv6_prefix_tags.count(cand) == 0 && skip_ipv6_prefix.count(cand) == 0) {
          chosen = cand;
          break;
        }
      }
      if (!chosen.has_value()) {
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

  if (request.ipv4_addresses_requested.has_value()) {
    const auto& req = *request.ipv4_addresses_requested;
    if ((req.all_traffic.has_value() && !alloc_ipv4(*req.all_traffic, std::nullopt)) ||
        (req.f1_c.has_value() && !alloc_ipv4(*req.f1_c, f1ap_iab_tnl_address_usage::f1_c)) ||
        (req.f1_u.has_value() && !alloc_ipv4(*req.f1_u, f1ap_iab_tnl_address_usage::f1_u)) ||
        (req.non_f1.has_value() && !alloc_ipv4(*req.non_f1, f1ap_iab_tnl_address_usage::non_f1))) {
      rollback();
      return resp;
    }
  }
  if (request.ipv6_addresses_requested.has_value()) {
    const auto& req = *request.ipv6_addresses_requested;
    if ((req.all_traffic.has_value() && !alloc_ipv6(*req.all_traffic, std::nullopt)) ||
        (req.f1_c.has_value() && !alloc_ipv6(*req.f1_c, f1ap_iab_tnl_address_usage::f1_c)) ||
        (req.f1_u.has_value() && !alloc_ipv6(*req.f1_u, f1ap_iab_tnl_address_usage::f1_u)) ||
        (req.non_f1.has_value() && !alloc_ipv6(*req.non_f1, f1ap_iab_tnl_address_usage::non_f1))) {
      rollback();
      return resp;
    }
  }
  if (request.ipv6_prefixes_requested.has_value()) {
    const auto& req = *request.ipv6_prefixes_requested;
    if ((req.all_traffic.has_value() && !alloc_ipv6_prefix(*req.all_traffic, std::nullopt)) ||
        (req.f1_c.has_value() && !alloc_ipv6_prefix(*req.f1_c, f1ap_iab_tnl_address_usage::f1_c)) ||
        (req.f1_u.has_value() && !alloc_ipv6_prefix(*req.f1_u, f1ap_iab_tnl_address_usage::f1_u)) ||
        (req.non_f1.has_value() && !alloc_ipv6_prefix(*req.non_f1, f1ap_iab_tnl_address_usage::non_f1))) {
      rollback();
      return resp;
    }
  }

  return resp;
}

void du_iab_manager::remove_ip_mapping_by_idx_locked(bap_entity& bap, uint32_t mapping_info_idx)
{
  auto it = ip_entries_by_idx.find(mapping_info_idx);
  if (it == ip_entries_by_idx.end()) {
    return;
  }
  const bap_ip_addr_t target_ip = it->second.dst_ip;
  (void)bap.remove_ip_mappings(target_ip);
  ip_entries_by_idx.erase(it);

  // Re-insert any remaining entries sharing the same dst_ip (e.g. distinct DSCP rules).
  for (const auto& [other_idx, other_entry] : ip_entries_by_idx) {
    (void)other_idx;
    if (other_entry.dst_ip == target_ip) {
      (void)bap.add_ip_mapping(other_entry);
    }
  }
}

f1ap_bap_mapping_configuration_response
du_iab_manager::handle_bap_mapping_configuration(const f1ap_bap_mapping_configuration_request& request)
{
  std::lock_guard<std::mutex> lock(mutex);

  bap_entity* bap = ue_mng.get_bap_entity();
  if (bap == nullptr) {
    return {false, cause_misc_t::unspecified};
  }

  // Validate all entries before applying mutations.
  for (const auto& item : request.bh_routing_info_added_list) {
    const bap_routing_id_t rid{bap_address_t{item.routing_id.bap_address}, bap_path_id_t{item.routing_id.bap_path_id}};
    const bap_address_t    nh{item.next_hop_bap_address};
    if (!rid.is_valid() || !is_valid_bap_address(nh)) {
      return {false, f1ap_cause_radio_network_t::unspecified};
    }
  }

  std::vector<std::pair<uint32_t, bap_traffic_map_entry_t>> validated_ip_adds;
  validated_ip_adds.reserve(request.ip_to_l2_traffic_map_to_add.size());
  for (const auto& item : request.ip_to_l2_traffic_map_to_add) {
    if (!item.bh_info.bap_routing_id.has_value() || item.bh_info.egress_bh_rlc_ch_list.empty()) {
      return {false, f1ap_cause_radio_network_t::unspecified};
    }
    const bap_routing_id_t rid{bap_address_t{item.bh_info.bap_routing_id->bap_address},
                               bap_path_id_t{item.bh_info.bap_routing_id->bap_path_id}};
    const bap_address_t    nh{item.bh_info.egress_bh_rlc_ch_list.front().next_hop_bap_address};
    if (!rid.is_valid() || !is_valid_bap_address(nh)) {
      return {false, f1ap_cause_radio_network_t::unspecified};
    }
    if (item.dscp_list.size() > 64U) {
      return {false, f1ap_cause_radio_network_t::unspecified};
    }
    bap_traffic_map_entry_t entry{};
    entry.dst_ip = to_bap_ip_addr(item.dest_iab_tnl_address);
    for (uint8_t d : item.dscp_list) {
      if (d > MAX_BAP_DSCP) {
        return {false, f1ap_cause_radio_network_t::unspecified};
      }
      entry.dscp_list.push_back(d);
    }
    if (item.ipv6_flow_label.has_value()) {
      if (!entry.dst_ip.is_ipv6 || *item.ipv6_flow_label > MAX_IPV6_FLOW_LABEL) {
        return {false, f1ap_cause_radio_network_t::unspecified};
      }
      entry.ipv6_flow_label = item.ipv6_flow_label;
    }
    entry.routing_id = rid;
    entry.next_hop   = nh;
    entry.egress_ch  = bh_rlc_channel_id_t{item.bh_info.egress_bh_rlc_ch_list.front().bh_rlc_ch_id};
    validated_ip_adds.emplace_back(item.mapping_info_idx, std::move(entry));
  }

  std::vector<std::tuple<uint32_t, bap_transit_map_key_t, bh_rlc_channel_id_t>> validated_transit_adds;
  validated_transit_adds.reserve(request.bap_layer_bh_rlc_map_to_add.size());
  for (const auto& item : request.bap_layer_bh_rlc_map_to_add) {
    if (!item.next_hop_bap_address.has_value() || !item.egress_bh_rlc_ch_id.has_value()) {
      return {false, f1ap_cause_radio_network_t::unspecified};
    }
    bap_transit_map_key_t key{};
    key.prior_hop = item.prior_hop_bap_address.has_value() ? bap_address_t{*item.prior_hop_bap_address} : INVALID_BAP_ADDRESS;
    if (key.prior_hop != INVALID_BAP_ADDRESS && !is_valid_bap_address(key.prior_hop)) {
      return {false, f1ap_cause_radio_network_t::unspecified};
    }
    if (item.ingress_bh_rlc_ch_id.has_value()) {
      key.ingress_ch = bh_rlc_channel_id_t{*item.ingress_bh_rlc_ch_id};
    }
    key.next_hop = bap_address_t{*item.next_hop_bap_address};
    if (!is_valid_bap_address(key.next_hop)) {
      return {false, f1ap_cause_radio_network_t::unspecified};
    }
    validated_transit_adds.emplace_back(
        item.mapping_info_idx, key, bh_rlc_channel_id_t{*item.egress_bh_rlc_ch_id});
  }

  // Rollback journal so Proc 32 failures leave bap_entity and reverse maps completely unchanged.
  std::vector<bap_routing_id_t>                             added_routes;
  std::vector<std::pair<bap_routing_id_t, bap_address_t>>   saved_routes;
  std::unordered_set<uint64_t>                              touched_route_keys;
  std::vector<uint32_t>                                     added_ip_indices;
  std::vector<std::pair<uint32_t, bap_traffic_map_entry_t>> saved_ip_entries;
  std::unordered_set<uint32_t>                              touched_ip_indices;
  std::vector<uint32_t>                                     added_transit_indices;
  std::vector<std::pair<uint32_t, transit_map_record>>      saved_transit_entries;
  std::unordered_set<uint32_t>                              touched_transit_indices;

  auto record_route_prestate = [&](const bap_routing_id_t& rid) {
    const uint64_t rtag = (static_cast<uint64_t>(rid.bap_address.value()) << 16U) | rid.path_id.value();
    if (touched_route_keys.insert(rtag).second) {
      if (auto it = routes_by_id.find(route_key{rid.bap_address.value(), rid.path_id.value()});
          it != routes_by_id.end()) {
        saved_routes.emplace_back(rid, bap_address_t{it->second});
      }
    }
  };

  auto record_ip_prestate = [&](uint32_t idx) {
    if (touched_ip_indices.insert(idx).second) {
      if (auto it = ip_entries_by_idx.find(idx); it != ip_entries_by_idx.end()) {
        saved_ip_entries.emplace_back(idx, it->second);
      }
    }
  };

  auto record_transit_prestate = [&](uint32_t idx) {
    if (touched_transit_indices.insert(idx).second) {
      if (auto it = transit_entries_by_idx.find(idx); it != transit_entries_by_idx.end()) {
        saved_transit_entries.emplace_back(idx, it->second);
      }
    }
  };

  auto rollback = [&]() {
    for (uint32_t idx : added_transit_indices) {
      if (auto it = transit_entries_by_idx.find(idx); it != transit_entries_by_idx.end()) {
        (void)bap->remove_transit_mapping(it->second.key);
        transit_entries_by_idx.erase(it);
      }
    }
    for (const auto& [idx, rec] : saved_transit_entries) {
      if (bap->add_or_update_transit_mapping(rec.key, rec.egress_ch)) {
        transit_entries_by_idx.emplace(idx, rec);
      }
    }

    for (uint32_t idx : added_ip_indices) {
      remove_ip_mapping_by_idx_locked(*bap, idx);
    }
    for (const auto& [idx, entry] : saved_ip_entries) {
      if (bap->add_ip_mapping(entry)) {
        ip_entries_by_idx.emplace(idx, entry);
      }
    }

    for (const auto& rid : added_routes) {
      (void)bap->remove_route(rid);
      routes_by_id.erase(route_key{rid.bap_address.value(), rid.path_id.value()});
    }
    for (const auto& [rid, old_nh] : saved_routes) {
      if (bap->add_or_update_route(rid, old_nh)) {
        routes_by_id[route_key{rid.bap_address.value(), rid.path_id.value()}] = old_nh.value();
      }
    }
  };

  // Apply routing removals and additions.
  for (const auto& rem_id : request.bh_routing_info_removed_list) {
    const bap_routing_id_t rid{bap_address_t{rem_id.bap_address}, bap_path_id_t{rem_id.bap_path_id}};
    record_route_prestate(rid);
    (void)bap->remove_route(rid);
    routes_by_id.erase(route_key{rem_id.bap_address, rem_id.bap_path_id});
  }
  for (const auto& add_item : request.bh_routing_info_added_list) {
    const bap_routing_id_t rid{bap_address_t{add_item.routing_id.bap_address},
                               bap_path_id_t{add_item.routing_id.bap_path_id}};
    record_route_prestate(rid);
    if (!bap->add_or_update_route(rid, bap_address_t{add_item.next_hop_bap_address})) {
      rollback();
      return {false, f1ap_cause_transport_t::transport_res_unavailable};
    }
    added_routes.push_back(rid);
    routes_by_id[route_key{add_item.routing_id.bap_address, add_item.routing_id.bap_path_id}] =
        add_item.next_hop_bap_address;
  }

  // Apply IP-to-L2 traffic mapping removals and additions using mapping_info_idx reverse map.
  for (uint32_t rem_idx : request.ip_to_l2_traffic_map_to_rem) {
    record_ip_prestate(rem_idx);
    remove_ip_mapping_by_idx_locked(*bap, rem_idx);
  }
  for (const auto& [idx, entry] : validated_ip_adds) {
    record_ip_prestate(idx);
    remove_ip_mapping_by_idx_locked(*bap, idx);
    if (!bap->add_ip_mapping(entry)) {
      rollback();
      return {false, f1ap_cause_transport_t::transport_res_unavailable};
    }
    ip_entries_by_idx.emplace(idx, entry);
    added_ip_indices.push_back(idx);
  }

  // Apply transit BH RLC channel mapping removals and additions using mapping_info_idx reverse map.
  for (uint32_t rem_idx : request.bap_layer_bh_rlc_map_to_rem) {
    record_transit_prestate(rem_idx);
    auto it = transit_entries_by_idx.find(rem_idx);
    if (it != transit_entries_by_idx.end()) {
      (void)bap->remove_transit_mapping(it->second.key);
      transit_entries_by_idx.erase(it);
    }
  }
  for (const auto& [idx, key, egress_ch] : validated_transit_adds) {
    record_transit_prestate(idx);
    if (auto it = transit_entries_by_idx.find(idx); it != transit_entries_by_idx.end()) {
      (void)bap->remove_transit_mapping(it->second.key);
      transit_entries_by_idx.erase(it);
    }
    if (!bap->add_or_update_transit_mapping(key, egress_ch)) {
      rollback();
      return {false, f1ap_cause_transport_t::transport_res_unavailable};
    }
    transit_entries_by_idx.emplace(idx, transit_map_record{key, egress_ch});
    added_transit_indices.push_back(idx);
  }

  if (cfg.role == du_iab_role::iab_du || cfg.role == du_iab_role::miab_du) {
    const bap_entity_config_t cur_cfg      = bap->config();
    const uint16_t            target_donor = (cfg.donor_bap_address != 0)
                                                 ? cfg.donor_bap_address
                                                 : (cur_cfg.default_ul_routing_id.is_valid()
                                                        ? cur_cfg.default_ul_routing_id.bap_address.value()
                                                        : uint16_t{0});
    const uint16_t            local_bap    = static_cast<uint16_t>(cfg.bap_address & 0x3ffU);

    if (!request.bh_routing_info_added_list.empty()) {
      const f1ap_bh_routing_info_added_item* donor_route = nullptr;
      for (const auto& add_item : request.bh_routing_info_added_list) {
        if (target_donor != 0 && add_item.routing_id.bap_address == target_donor) {
          if (donor_route == nullptr || add_item.routing_id.bap_path_id == cfg.default_ul_path_id) {
            donor_route = &add_item;
          }
        }
      }
      if (donor_route != nullptr && is_valid_bap_address(bap_address_t{donor_route->next_hop_bap_address})) {
        const uint16_t ul_ch = (cfg.default_ul_bh_rlc_ch != 0)
                                   ? cfg.default_ul_bh_rlc_ch
                                   : (cur_cfg.default_ul_bh_rlc_ch != bh_rlc_channel_id_t{0}
                                          ? cur_cfg.default_ul_bh_rlc_ch.value()
                                          : uint16_t{1});
        const bap_routing_id_t    new_rid{bap_address_t{donor_route->routing_id.bap_address},
                                          bap_path_id_t{donor_route->routing_id.bap_path_id}};
        const bap_address_t       new_nh{donor_route->next_hop_bap_address};
        const bh_rlc_channel_id_t new_ch{ul_ch};

        cfg.parent_bap_address = new_nh.value();
        cfg.default_ul_path_id = new_rid.path_id.value();

        bap_entity_config_t updated_cfg   = cur_cfg;
        updated_cfg.default_ul_routing_id = new_rid;
        updated_cfg.default_ul_next_hop   = new_nh;
        updated_cfg.default_ul_bh_rlc_ch  = new_ch;
        bap->configure(updated_cfg);
        bap->set_default_ul(new_rid, new_nh, new_ch);
        if (bap->get_bh_rlf_state(new_nh) != bap_bh_rlf_state_t::normal) {
          bap->trigger_bh_rlf_recovery(new_nh);
        } else {
          (void)bap->mark_bh_link_up(new_nh);
        }

        if (ipc_client != nullptr) {
          iab_ipc_parent_route_cfg_t route_cfg{};
          route_cfg.parent_bap_address   = new_nh.value();
          route_cfg.donor_bap_address    = new_rid.bap_address.value();
          route_cfg.default_ul_path_id   = new_rid.path_id.value();
          route_cfg.default_ul_bh_rlc_ch = new_ch.value();
          route_cfg.replace_routes       = 1;
          (void)ipc_client->send_parent_route_cfg(route_cfg);
        }
      }
    }

    // Push downstream child/subtree DL routes (additions and removals) to the colocated IAB-MT BAP entity.
    if (ipc_client != nullptr && target_donor != 0) {
      for (const auto& rem_id : request.bh_routing_info_removed_list) {
        if (rem_id.bap_address != target_donor && rem_id.bap_address != local_bap) {
          iab_ipc_bap_route_cfg_t route_msg{};
          route_msg.bap_address = rem_id.bap_address;
          route_msg.bap_path_id = rem_id.bap_path_id;
          route_msg.is_remove   = 1;
          (void)ipc_client->send_bap_route_cfg(route_msg);
        }
      }
      for (const auto& add_item : request.bh_routing_info_added_list) {
        if (add_item.routing_id.bap_address != target_donor && add_item.routing_id.bap_address != local_bap) {
          iab_ipc_bap_route_cfg_t route_msg{};
          route_msg.bap_address          = add_item.routing_id.bap_address;
          route_msg.bap_path_id          = add_item.routing_id.bap_path_id;
          route_msg.next_hop_bap_address = add_item.next_hop_bap_address;
          route_msg.is_remove            = 0;
          (void)ipc_client->send_bap_route_cfg(route_msg);
        }
      }
    }
  }

  return {true, std::nullopt};
}

f1ap_iab_up_configuration_update_response
du_iab_manager::handle_iab_up_configuration_update(const f1ap_iab_up_configuration_update_request& request)
{
  std::lock_guard<std::mutex> lock(mutex);

  bap_entity* bap = ue_mng.get_bap_entity();
  if (bap == nullptr) {
    return {false, {}, cause_misc_t::unspecified};
  }

  for (const auto& item : request.ul_up_tnl_info_to_update_list) {
    if (item.bh_info.bap_routing_id.has_value()) {
      const bap_routing_id_t rid{bap_address_t{item.bh_info.bap_routing_id->bap_address},
                                 bap_path_id_t{item.bh_info.bap_routing_id->bap_path_id}};
      if (!rid.is_valid()) {
        return {false, {}, f1ap_cause_radio_network_t::unspecified};
      }
    }
    for (const auto& e : item.bh_info.egress_bh_rlc_ch_list) {
      if (!is_valid_bap_address(bap_address_t{e.next_hop_bap_address})) {
        return {false, {}, f1ap_cause_radio_network_t::unspecified};
      }
    }
  }

  for (const auto& item : request.ul_up_tnl_info_to_update_list) {
    auto it = std::find_if(recorded_ul_up_tnl_info.begin(),
                           recorded_ul_up_tnl_info.end(),
                           [&item](const f1ap_ul_up_tnl_info_to_update_item& existing) {
                             return existing.ul_up_tnl_info == item.ul_up_tnl_info;
                           });
    f1ap_ul_up_tnl_info_to_update_item updated = item;
    if (updated.new_ul_up_tnl_info.has_value()) {
      updated.ul_up_tnl_info = *updated.new_ul_up_tnl_info;
      updated.new_ul_up_tnl_info.reset();
    }
    if (it != recorded_ul_up_tnl_info.end()) {
      *it = updated;
    } else {
      recorded_ul_up_tnl_info.push_back(updated);
    }

    if (item.bh_info.bap_routing_id.has_value() && !item.bh_info.egress_bh_rlc_ch_list.empty()) {
      const bap_routing_id_t rid{bap_address_t{item.bh_info.bap_routing_id->bap_address},
                                 bap_path_id_t{item.bh_info.bap_routing_id->bap_path_id}};
      const bap_address_t       nh{item.bh_info.egress_bh_rlc_ch_list.front().next_hop_bap_address};
      const bh_rlc_channel_id_t ch{item.bh_info.egress_bh_rlc_ch_list.front().bh_rlc_ch_id};
      if (bap->add_or_update_route(rid, nh)) {
        routes_by_id[route_key{rid.bap_address.value(), rid.path_id.value()}] = nh.value();
      }
      if (cfg.role != du_iab_role::donor_du) {
        bap->set_default_ul(rid, nh, ch);
      }
    }
  }

  for (const auto& addr_upd : request.ul_up_tnl_address_to_update_list) {
    recorded_ul_up_tnl_addr_updates.push_back(addr_upd);
    for (auto& rec : recorded_ul_up_tnl_info) {
      if (rec.ul_up_tnl_info.tp_address == addr_upd.old_ip_address) {
        rec.ul_up_tnl_info.tp_address = addr_upd.new_ip_address;
      }
    }
  }

  return {true, {}, std::nullopt};
}

std::vector<f1ap_ul_up_tnl_info_to_update_item> du_iab_manager::get_recorded_ul_up_tnl_info() const
{
  std::lock_guard<std::mutex> lock(mutex);
  return recorded_ul_up_tnl_info;
}

std::vector<f1ap_up_tnl_address_update_item> du_iab_manager::get_recorded_ul_up_tnl_addr_updates() const
{
  std::lock_guard<std::mutex> lock(mutex);
  return recorded_ul_up_tnl_addr_updates;
}

void du_iab_manager::set_hsna_update_handler(hsna_update_handler_t handler)
{
  std::lock_guard<std::mutex> lock(mutex);
  hsna_update_handler = std::move(handler);
}

void du_iab_manager::set_timing_sync_handler(timing_sync_handler_t handler)
{
  std::lock_guard<std::mutex> lock(mutex);
  timing_sync_handler = std::move(handler);
}

void du_iab_manager::set_ru_timing_sync_handler(iab_ru_timing_sync_handler* handler)
{
  std::lock_guard<std::mutex> lock(mutex);
  ru_timing_sync_handler = handler;
}

void du_iab_manager::apply_timing_sync(const iab_ipc_timing_sync_t& sync)
{
  iab_ru_timing_sync_handler* hw = nullptr;
  {
    std::lock_guard<std::mutex> lock(mutex);
    latest_timing_sync = sync;
    hw                 = ru_timing_sync_handler;
  }

  double srate_hz = 23.04e6;
  if (hw != nullptr) {
    const double hw_rate = hw->get_sampling_rate_hz(0);
    if (hw_rate > 0.0) {
      srate_hz = hw_rate;
    }
  }

  if (cfg.clock_sync_source == "internal") {
    logger.info("IAB OTA timing sync skipped (clock_sync_source=internal): t_delta_ns={} ta_ns={}",
                sync.t_delta_ns,
                sync.ta_ns);
    return;
  }

  const int64_t total_advance_ns     = static_cast<int64_t>(sync.ta_ns / 2ULL) + sync.t_delta_ns;
  const int64_t target_samples       = static_cast<int64_t>(std::llround(static_cast<double>(total_advance_ns) * 1e-9 * srate_hz));
  const int64_t max_subframe_samples = static_cast<int64_t>(std::llround(1e-3 * srate_hz));
  const int64_t clamped_target       = std::clamp<int64_t>(target_samples, -max_subframe_samples, max_subframe_samples);
  const int64_t max_step             = std::max<int64_t>(1, cfg.max_slew_samples_per_step);
  const int64_t cur                  = current_sfn0_offset_samples.load(std::memory_order_relaxed);
  const int64_t delta                = std::clamp<int64_t>(clamped_target - cur, -max_step, max_step);
  const int64_t next_offset          = cur + delta;
  current_sfn0_offset_samples.store(next_offset, std::memory_order_relaxed);

  if (hw != nullptr) {
    (void)hw->set_sfn0_fine_offset(0, next_offset);
  }
  const int64_t du_tx_delta_ns  = static_cast<int64_t>(std::llround(static_cast<double>(next_offset) * 1e9 / srate_hz));
  const double  timing_error_us = static_cast<double>(total_advance_ns - du_tx_delta_ns) * 1e-3;
  logger.info("IAB OTA timing sync: clock_sync_source={} t_delta_ns={} ta_ns={} du_tx_delta_ns={} timing_error_us={:.3f} target_samples={} cur={} next_sfn0_offset={}",
              cfg.clock_sync_source,
              sync.t_delta_ns,
              sync.ta_ns,
              du_tx_delta_ns,
              timing_error_us,
              clamped_target,
              cur,
              next_offset);
}

sched_cell_iab_hsna_update du_iab_manager::build_effective_hsna_locked() const
{
  auto map_ipc_res = [](uint8_t v) -> iab_hsna_resource_type {
    switch (v) {
      case 1:
        return iab_hsna_resource_type::soft;
      case 2:
        return iab_hsna_resource_type::not_available;
      case 3:
        return iab_hsna_resource_type::soft_ia;
      case 0:
      default:
        return iab_hsna_resource_type::hard;
    }
  };
  auto apply_ipc_on_f1ap = [](iab_hsna_resource_type f1ap_res, uint8_t ipc_val) {
    // TS 38.473 + TS 38.213 §14: F1AP Hard/NA slots are authoritative for the child DU.
    // MT DCI 2_5 / IPC only controls whether F1AP Soft slots are available (3 = soft_ia) or unavailable (2 = NA).
    if (f1ap_res != iab_hsna_resource_type::soft and f1ap_res != iab_hsna_resource_type::soft_ia) {
      return f1ap_res;
    }
    switch (ipc_val) {
      case 3:
        return iab_hsna_resource_type::soft_ia;
      case 2:
        return iab_hsna_resource_type::not_available;
      case 1:
      case 0:
      default:
        return iab_hsna_resource_type::soft;
    }
  };

  if (f1ap_hsna_cfg.has_value()) {
    sched_cell_iab_hsna_update eff = *f1ap_hsna_cfg;
    if (latest_ipc_hsna_cfg.has_value() and latest_ipc_hsna_cfg->num_entries > 0) {
      const uint32_t ipc_count = std::min<uint32_t>(latest_ipc_hsna_cfg->num_entries, IAB_IPC_MAX_HSNA_SLOTS);
      for (size_t i = 0; i < eff.slots.size(); ++i) {
        const uint32_t idx = static_cast<uint32_t>(i % ipc_count);
        eff.slots[i].dl    = apply_ipc_on_f1ap(eff.slots[i].dl, latest_ipc_hsna_cfg->dl_type[idx]);
        eff.slots[i].ul    = apply_ipc_on_f1ap(eff.slots[i].ul, latest_ipc_hsna_cfg->ul_type[idx]);
        eff.slots[i].flex  = apply_ipc_on_f1ap(eff.slots[i].flex, latest_ipc_hsna_cfg->flex_type[idx]);
      }
    }
    if (not cfg.tdd_hsna_enforce) {
      eff.enabled = false;
    }
    if (cfg.dci_2_5_enabled and not eff.dci_2_5_cfg.enabled) {
      eff.dci_2_5_cfg.enabled           = true;
      eff.dci_2_5_cfg.ai_rnti           = to_rnti(cfg.ai_rnti);
      eff.dci_2_5_cfg.payload_size_bits = cfg.dci_2_5_payload_size_bits;
      eff.dci_2_5_cfg.period_slots      = cfg.dci_2_5_period_slots;
      eff.dci_2_5_cfg.active_ai_index   = cfg.dci_2_5_active_ai_index;
    }
    eff.enforce_strict_soft_dci_2_5 |= cfg.enforce_strict_soft_dci_2_5;
    return eff;
  }

  sched_cell_iab_hsna_update eff{};
  if (latest_ipc_hsna_cfg.has_value()) {
    const uint32_t count            = std::min<uint32_t>(latest_ipc_hsna_cfg->num_entries, IAB_IPC_MAX_HSNA_SLOTS);
    eff.enabled                     = cfg.tdd_hsna_enforce && (count > 0);
    eff.enforce_strict_soft_dci_2_5 = cfg.enforce_strict_soft_dci_2_5;
    eff.period_slots                = latest_ipc_hsna_cfg->period_slots > 0 ? latest_ipc_hsna_cfg->period_slots : 20U;
    eff.slots.reserve(count);
    for (uint32_t i = 0; i < count; ++i) {
      iab_hsna_slot_config sc{};
      sc.dl   = map_ipc_res(latest_ipc_hsna_cfg->dl_type[i]);
      sc.ul   = map_ipc_res(latest_ipc_hsna_cfg->ul_type[i]);
      sc.flex = map_ipc_res(latest_ipc_hsna_cfg->flex_type[i]);
      eff.slots.push_back(sc);
    }
    if (cfg.dci_2_5_enabled) {
      eff.dci_2_5_cfg.enabled           = true;
      eff.dci_2_5_cfg.ai_rnti           = to_rnti(cfg.ai_rnti);
      eff.dci_2_5_cfg.payload_size_bits = cfg.dci_2_5_payload_size_bits;
      eff.dci_2_5_cfg.period_slots      = cfg.dci_2_5_period_slots;
      eff.dci_2_5_cfg.active_ai_index   = cfg.dci_2_5_active_ai_index;
    }
  }
  return eff;
}

void du_iab_manager::apply_hsna_config_update(sched_cell_iab_hsna_update update)
{
  sched_cell_iab_hsna_update effective;
  hsna_update_handler_t      handler;
  {
    std::lock_guard<std::mutex> lock(mutex);
    f1ap_hsna_cfg   = std::move(update);
    effective       = build_effective_hsna_locked();
    latest_hsna_cfg = effective;
    handler         = hsna_update_handler;
  }

  logger.info("IAB TDD H/S/NA updated (enabled={}, period_slots={}, slots={}, dci_2_5={}, ai_rnti={}, ai_idx={})",
              effective.enabled,
              effective.period_slots,
              effective.slots.size(),
              effective.dci_2_5_cfg.enabled,
              effective.dci_2_5_cfg.ai_rnti,
              effective.dci_2_5_cfg.active_ai_index);

  if (handler) {
    handler(effective);
  }
}

void du_iab_manager::apply_ipc_hsna_config(const iab_ipc_tdd_hsna_cfg_t& hsna_cfg)
{
  sched_cell_iab_hsna_update effective;
  hsna_update_handler_t      handler;
  {
    std::lock_guard<std::mutex> lock(mutex);
    latest_ipc_hsna_cfg = hsna_cfg;
    effective           = build_effective_hsna_locked();
    latest_hsna_cfg     = effective;
    handler             = hsna_update_handler;
  }

  logger.info("IAB TDD H/S/NA IPC updated (enabled={}, period_slots={}, slots={}, dci_2_5={}, ai_rnti={}, ai_idx={})",
              effective.enabled,
              effective.period_slots,
              effective.slots.size(),
              effective.dci_2_5_cfg.enabled,
              effective.dci_2_5_cfg.ai_rnti,
              effective.dci_2_5_cfg.active_ai_index);

  if (handler) {
    handler(effective);
  }
}

std::optional<sched_cell_iab_hsna_update> du_iab_manager::get_latest_hsna_config() const
{
  std::lock_guard<std::mutex> lock(mutex);
  return latest_hsna_cfg;
}

std::optional<iab_ipc_timing_sync_t> du_iab_manager::get_latest_timing_sync() const
{
  std::lock_guard<std::mutex> lock(mutex);
  return latest_timing_sync;
}

void du_iab_manager::handle_iab_stc_info(const f1ap_iab_stc_info& stc)
{
  {
    std::lock_guard<std::mutex> lock(mutex);
    latest_stc_info = stc;
  }
  if (not stc.items.empty()) {
    const auto& first = stc.items.front();
    logger.info("IAB STC Info updated (items={}, ssb_freq={}, scs_khz={}, period_sf={}, offset={})",
                stc.items.size(),
                first.ssb_freq_info,
                first.ssb_subcarrier_spacing_khz,
                first.ssb_tx_periodicity_sf,
                first.ssb_tx_timing_offset);
  }
}

std::optional<f1ap_iab_stc_info> du_iab_manager::get_latest_stc_info() const
{
  std::lock_guard<std::mutex> lock(mutex);
  return latest_stc_info;
}
