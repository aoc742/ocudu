// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "ocudu/bap/bap_entity.h"
#include "ocudu/bap/bap_pcap.h"
#include <gtest/gtest.h>
#include <vector>

using namespace ocudu;

namespace {

struct captured_tx_pdu_t {
  bap_address_t       next_hop;
  bh_rlc_channel_id_t egress_ch;
  byte_buffer         pdu;
};

class mock_rx_sdu_notifier final : public bap_rx_sdu_notifier
{
public:
  void on_new_sdu(byte_buffer sdu) override { sdus.push_back(std::move(sdu)); }
  std::vector<byte_buffer> sdus;
};

class mock_tx_pdu_notifier final : public bap_tx_pdu_notifier
{
public:
  void on_new_pdu(bap_address_t next_hop_bap_addr, bh_rlc_channel_id_t egress_ch, byte_buffer pdu) override
  {
    pdus.push_back(captured_tx_pdu_t{next_hop_bap_addr, egress_ch, std::move(pdu)});
  }
  std::vector<captured_tx_pdu_t> pdus;
};

class mock_ctrl_event_notifier final : public bap_ctrl_event_notifier
{
public:
  void on_flow_control_feedback_per_ch(bap_address_t peer, span<const bap_fc_bh_rlc_ch_entry_t> entries) override
  {
    ++fc_ch_calls;
    last_peer = peer;
    last_ch_entries.assign(entries.begin(), entries.end());
  }
  void on_flow_control_feedback_per_route(bap_address_t peer, span<const bap_fc_routing_id_entry_t> entries) override
  {
    ++fc_route_calls;
    last_peer = peer;
    last_route_entries.assign(entries.begin(), entries.end());
  }
  void on_flow_control_polling(bap_address_t peer) override
  {
    ++poll_calls;
    last_peer = peer;
  }
  void on_bh_rlf_indication(bap_address_t peer) override
  {
    ++rlf_ind_calls;
    last_peer = peer;
  }
  void on_bh_rlf_recovery_indication(bap_address_t peer) override
  {
    ++rlf_rec_calls;
    last_peer = peer;
  }

  size_t                                 fc_ch_calls    = 0;
  size_t                                 fc_route_calls = 0;
  size_t                                 poll_calls     = 0;
  size_t                                 rlf_ind_calls  = 0;
  size_t                                 rlf_rec_calls  = 0;
  bap_address_t                          last_peer      = INVALID_BAP_ADDRESS;
  std::vector<bap_fc_bh_rlc_ch_entry_t>  last_ch_entries;
  std::vector<bap_fc_routing_id_entry_t> last_route_entries;
};

class recording_dlt_pcap final : public dlt_pcap
{
public:
  void flush() override {}
  void close() override {}
  bool is_write_enabled() const override { return enabled; }
  void push_pdu(const_span<uint8_t> pdu) override { span_count++; }
  void push_pdu(byte_buffer pdu) override { bb_pdus.push_back(std::move(pdu)); }

  bool                     enabled    = true;
  size_t                   span_count = 0;
  std::vector<byte_buffer> bb_pdus;
};

std::vector<uint8_t> hex_to_bytes(const char* hex)
{
  std::string          s(hex);
  std::vector<uint8_t> out;
  out.reserve(s.size() / 2);
  for (size_t i = 0; i + 1 < s.size(); i += 2) {
    out.push_back(static_cast<uint8_t>(std::stoul(s.substr(i, 2), nullptr, 16)));
  }
  return out;
}

std::string bb_to_hex(const byte_buffer& bb)
{
  static constexpr char kHex[] = "0123456789abcdef";
  std::vector<uint8_t>  tmp(bb.length());
  copy_segments(bb, tmp);
  std::string out;
  out.reserve(tmp.size() * 2);
  for (uint8_t b : tmp) {
    out.push_back(kHex[(b >> 4U) & 0x0FU]);
    out.push_back(kHex[b & 0x0FU]);
  }
  return out;
}

bap_entity_config_t make_default_cfg()
{
  bap_entity_config_t cfg{};
  cfg.local_bap_address     = bap_address_t{10};
  cfg.role                  = bap_node_role_t::iab_du;
  cfg.default_ul_routing_id = bap_routing_id_t{bap_address_t{0}, bap_path_id_t{1}};
  cfg.default_ul_next_hop   = bap_address_t{1};
  cfg.default_ul_bh_rlc_ch  = bh_rlc_channel_id_t{1};
  cfg.bap_ctrl_pdu_ch       = bh_rlc_channel_id_t{0};
  cfg.fc_feedback_type      = bap_fc_feedback_type_t::both;
  cfg.fc_poll_prohibit_ms   = 50;
  cfg.fc_feedback_period_ms = 0;
  return cfg;
}

} // namespace

TEST(bap_entity_test, tx_ip_sdu_and_rx_local_delivery_with_pcap)
{
  mock_rx_sdu_notifier     rx_notif;
  mock_tx_pdu_notifier     tx_notif;
  mock_ctrl_event_notifier ctrl_notif;
  recording_dlt_pcap       pcap;

  bap_entity entity(make_default_cfg(), rx_notif, tx_notif, &ctrl_notif, &pcap);

  bap_traffic_map_entry_t rule{};
  rule.dst_ip     = bap_ip_addr_t::from_ipv4_bytes({10, 53, 1, 11}, 32);
  rule.dscp_list.push_back(46);
  rule.routing_id = bap_routing_id_t{bap_address_t{10}, bap_path_id_t{3}};
  rule.next_hop   = bap_address_t{1};
  rule.egress_ch  = bh_rlc_channel_id_t{5};
  ASSERT_TRUE(entity.add_ip_mapping(rule));

  const auto ipv4_bytes = hex_to_bytes("45b8001400010000401100000a3501140a35010b");
  auto       sdu        = byte_buffer::create(ipv4_bytes).value();
  EXPECT_EQ(entity.handle_tx_sdu(std::move(sdu)), bap_tx_status_t::ok);
  ASSERT_EQ(tx_notif.pdus.size(), 1U);
  EXPECT_EQ(tx_notif.pdus[0].next_hop, bap_address_t{1});
  EXPECT_EQ(tx_notif.pdus[0].egress_ch, bh_rlc_channel_id_t{5});
  EXPECT_EQ(bb_to_hex(tx_notif.pdus[0].pdu), "80280345b8001400010000401100000a3501140a35010b");
  EXPECT_EQ(pcap.bb_pdus.size(), 1U);

  // Feed the generated PDU into RX (dest=10 == local_bap_address) -> local delivery strips 3B header.
  entity.handle_rx_pdu(bap_address_t{1}, bh_rlc_channel_id_t{5}, std::move(tx_notif.pdus[0].pdu));
  ASSERT_EQ(rx_notif.sdus.size(), 1U);
  EXPECT_EQ(bb_to_hex(rx_notif.sdus[0]), "45b8001400010000401100000a3501140a35010b");
  EXPECT_EQ(entity.stats().tx_data_pdus, 1U);
  EXPECT_EQ(entity.stats().rx_data_pdus, 1U);
  EXPECT_EQ(entity.stats().rx_local_sdus, 1U);
  EXPECT_EQ(pcap.bb_pdus.size(), 2U);

  // Disabled PCAP writes zero records.
  pcap.enabled = false;
  bap_pcap helper = bap_pcap::create_null();
  EXPECT_FALSE(helper.is_write_enabled());
}

TEST(bap_entity_test, rx_transit_rewrite_and_fast_reroute)
{
  mock_rx_sdu_notifier rx_notif;
  mock_tx_pdu_notifier tx_notif;
  bap_entity           entity(make_default_cfg(), rx_notif, tx_notif);

  // Rel-17 rewrite (20, 1) -> (30, 2)
  ASSERT_TRUE(entity.add_or_update_rewrite(bap_hdr_rewrite_entry_t{
      bap_routing_id_t{bap_address_t{20}, bap_path_id_t{1}}, bap_routing_id_t{bap_address_t{30}, bap_path_id_t{2}}, false}));
  // Routes for dest 30: primary path 2 -> peer 15, backup path 3 -> peer 16.
  ASSERT_TRUE(entity.add_or_update_route(bap_routing_id_t{bap_address_t{30}, bap_path_id_t{2}},
                                         bap_address_t{15}));
  ASSERT_TRUE(entity.add_or_update_route(bap_routing_id_t{bap_address_t{30}, bap_path_id_t{3}},
                                         bap_address_t{16}));
  ASSERT_TRUE(entity.add_or_update_transit_mapping(
      bap_transit_map_key_t{bap_address_t{1}, bh_rlc_channel_id_t{2}, bap_address_t{15}}, bh_rlc_channel_id_t{101}));
  ASSERT_TRUE(entity.add_or_update_transit_mapping(
      bap_transit_map_key_t{bap_address_t{1}, bh_rlc_channel_id_t{2}, bap_address_t{16}}, bh_rlc_channel_id_t{102}));

  // 1. Primary path UP: Rel-17 rewrite to (30, 2) over egress_ch 101.
  auto pdu1 = byte_buffer::create(std::array<uint8_t, 2>{0xCA, 0xFE}).value();
  ASSERT_TRUE(prepend_bap_data_header(pdu1, bap_data_header_t{bap_routing_id_t{bap_address_t{20}, bap_path_id_t{1}}})
                  .has_value());
  entity.handle_rx_pdu(bap_address_t{1}, bh_rlc_channel_id_t{2}, std::move(pdu1));
  ASSERT_EQ(tx_notif.pdus.size(), 1U);
  EXPECT_EQ(tx_notif.pdus[0].next_hop, bap_address_t{15});
  EXPECT_EQ(tx_notif.pdus[0].egress_ch, bh_rlc_channel_id_t{101});
  auto hdr1 = decode_bap_data_header(byte_buffer_view{tx_notif.pdus[0].pdu});
  ASSERT_TRUE(hdr1.has_value());
  EXPECT_EQ(hdr1->routing_id, (bap_routing_id_t{bap_address_t{30}, bap_path_id_t{2}}));

  // 2. Mark peer 15 down -> Rel-17 rewrite + fast reroute to (30, 3) via peer 16 on egress_ch 102.
  ASSERT_TRUE(entity.mark_bh_link_down(bap_address_t{15}));
  auto pdu2 = byte_buffer::create(std::array<uint8_t, 2>{0xBE, 0xEF}).value();
  ASSERT_TRUE(prepend_bap_data_header(pdu2, bap_data_header_t{bap_routing_id_t{bap_address_t{20}, bap_path_id_t{1}}})
                  .has_value());
  entity.handle_rx_pdu(bap_address_t{1}, bh_rlc_channel_id_t{2}, std::move(pdu2));
  ASSERT_EQ(tx_notif.pdus.size(), 2U);
  EXPECT_EQ(tx_notif.pdus[1].next_hop, bap_address_t{16});
  EXPECT_EQ(tx_notif.pdus[1].egress_ch, bh_rlc_channel_id_t{102});
  auto hdr2 = decode_bap_data_header(byte_buffer_view{tx_notif.pdus[1].pdu});
  ASSERT_TRUE(hdr2.has_value());
  EXPECT_EQ(hdr2->routing_id, (bap_routing_id_t{bap_address_t{30}, bap_path_id_t{3}}));
  EXPECT_EQ(entity.stats().forwarded_pdus, 2U);
  EXPECT_EQ(entity.stats().rewritten_pdus, 2U);
  EXPECT_EQ(entity.stats().rerouted_pdus, 1U);
}

TEST(bap_entity_test, flow_control_throttling_polling_and_periodic_feedback)
{
  mock_rx_sdu_notifier     rx_notif;
  mock_tx_pdu_notifier     tx_notif;
  mock_ctrl_event_notifier ctrl_notif;

  auto cfg                  = make_default_cfg();
  cfg.fc_poll_prohibit_ms   = 50;
  cfg.fc_feedback_period_ms = 100;
  bap_entity entity(cfg, rx_notif, tx_notif, &ctrl_notif);

  ASSERT_TRUE(entity.add_or_update_non_up_mapping(
      bap_non_up_traffic_type_t::f1ap_ue_associated,
      bap_non_up_map_target_t{
          bap_routing_id_t{bap_address_t{0}, bap_path_id_t{1}}, bap_address_t{1}, bh_rlc_channel_id_t{5}}));

  // Uninitialized peer starts unthrottled.
  EXPECT_FALSE(entity.is_tx_throttled(
      bap_address_t{1}, bh_rlc_channel_id_t{5}, bap_routing_id_t{bap_address_t{0}, bap_path_id_t{1}}));

  // Receive FC Feedback per BH RLC channel with 0 KB available -> throttles TX.
  bap_ctrl_pdu_t fc0{};
  fc0.type = bap_ctrl_pdu_type_t::fc_per_bh_rlc_ch;
  fc0.ch_entries.push_back(bap_fc_bh_rlc_ch_entry_t{bh_rlc_channel_id_t{5}, 0});
  entity.handle_rx_pdu(bap_address_t{1}, bh_rlc_channel_id_t{0}, encode_bap_ctrl_pdu(fc0).value());
  EXPECT_EQ(ctrl_notif.fc_ch_calls, 1U);
  EXPECT_TRUE(entity.is_tx_throttled(
      bap_address_t{1}, bh_rlc_channel_id_t{5}, bap_routing_id_t{bap_address_t{0}, bap_path_id_t{1}}));

  auto sdu1 = byte_buffer::create(std::array<uint8_t, 4>{1, 2, 3, 4}).value();
  EXPECT_EQ(entity.handle_tx_non_up_sdu(bap_non_up_traffic_type_t::f1ap_ue_associated, std::move(sdu1)),
            bap_tx_status_t::fc_throttled);
  EXPECT_EQ(entity.stats().fc_throttled_pdus, 1U);
  EXPECT_TRUE(tx_notif.pdus.empty());

  // Refresh with 1 KB -> TX succeeds and consumes 1 KB -> subsequent TX throttled until refreshed.
  bap_ctrl_pdu_t fc1{};
  fc1.type = bap_ctrl_pdu_type_t::fc_per_bh_rlc_ch;
  fc1.ch_entries.push_back(bap_fc_bh_rlc_ch_entry_t{bh_rlc_channel_id_t{5}, 1});
  entity.handle_rx_pdu(bap_address_t{1}, bh_rlc_channel_id_t{0}, encode_bap_ctrl_pdu(fc1).value());

  auto sdu2 = byte_buffer::create(std::array<uint8_t, 4>{1, 2, 3, 4}).value();
  EXPECT_EQ(entity.handle_tx_non_up_sdu(bap_non_up_traffic_type_t::f1ap_ue_associated, std::move(sdu2)),
            bap_tx_status_t::ok);
  EXPECT_EQ(tx_notif.pdus.size(), 1U);
  EXPECT_TRUE(entity.is_tx_throttled(
      bap_address_t{1}, bh_rlc_channel_id_t{5}, bap_routing_id_t{bap_address_t{0}, bap_path_id_t{1}}));

  // Configure local RX buffer availability and receive FC Polling (0x10) from peer 2.
  ASSERT_TRUE(entity.set_local_bh_rlc_avail_buf_kb(bh_rlc_channel_id_t{5}, 2048));
  ASSERT_TRUE(entity.set_local_route_avail_buf_kb(bap_routing_id_t{bap_address_t{10}, bap_path_id_t{1}}, 4096));

  tx_notif.pdus.clear();
  bap_ctrl_pdu_t poll{};
  poll.type = bap_ctrl_pdu_type_t::fc_polling;
  entity.on_timer_tick_ms(10);
  entity.handle_rx_pdu(bap_address_t{2}, bh_rlc_channel_id_t{0}, encode_bap_ctrl_pdu(poll).value());
  EXPECT_EQ(ctrl_notif.poll_calls, 1U);
  // Expect both 0x00 and 0x01 emitted to peer 2.
  ASSERT_EQ(tx_notif.pdus.size(), 2U);
  EXPECT_EQ(tx_notif.pdus[0].next_hop, bap_address_t{2});

  // Second poll at t=30ms (< 50ms prohibit) is suppressed; at t=60ms (>= 50ms) replies again.
  entity.on_timer_tick_ms(30);
  entity.handle_rx_pdu(bap_address_t{2}, bh_rlc_channel_id_t{0}, encode_bap_ctrl_pdu(poll).value());
  EXPECT_EQ(tx_notif.pdus.size(), 2U);

  entity.on_timer_tick_ms(60);
  entity.handle_rx_pdu(bap_address_t{2}, bh_rlc_channel_id_t{0}, encode_bap_ctrl_pdu(poll).value());
  EXPECT_EQ(tx_notif.pdus.size(), 4U);

  // Periodic FC feedback at t=160ms (>= 100ms period since t=60ms).
  entity.on_timer_tick_ms(160);
  EXPECT_EQ(tx_notif.pdus.size(), 6U);
}

TEST(bap_entity_test, bh_rlf_indication_recovery_and_reserved_ctrl_pdu)
{
  mock_rx_sdu_notifier     rx_notif;
  mock_tx_pdu_notifier     tx_notif;
  mock_ctrl_event_notifier ctrl_notif;

  auto cfg                = make_default_cfg();
  cfg.local_bap_address   = bap_address_t{10};
  cfg.role                = bap_node_role_t::iab_du;
  cfg.default_ul_next_hop = bap_address_t{1};
  bap_entity entity(cfg, rx_notif, tx_notif, &ctrl_notif);

  ASSERT_TRUE(entity.add_child_peer(bap_address_t{20}));
  ASSERT_TRUE(entity.add_or_update_route(bap_routing_id_t{bap_address_t{0}, bap_path_id_t{1}},
                                         bap_address_t{1}));
  ASSERT_TRUE(entity.add_or_update_route(bap_routing_id_t{bap_address_t{0}, bap_path_id_t{2}},
                                         bap_address_t{2}));

  // Reserved control PDU (0x78aabb) ignored cleanly.
  const auto reserved = hex_to_bytes("78aabb");
  entity.handle_rx_pdu(bap_address_t{1}, bh_rlc_channel_id_t{0}, byte_buffer::create(reserved).value());
  EXPECT_EQ(entity.stats().rx_reserved_ctrl_pdus, 1U);
  EXPECT_EQ(entity.stats().rx_ctrl_pdus, 0U);

  // RX BH RLF Indication (0x18) from parent 1: parent 2 is still UP -> does NOT propagate 0x18 to child 20.
  bap_ctrl_pdu_t rlf{};
  rlf.type = bap_ctrl_pdu_type_t::bh_rlf_indication;
  entity.handle_rx_pdu(bap_address_t{1}, bh_rlc_channel_id_t{0}, encode_bap_ctrl_pdu(rlf).value());
  EXPECT_EQ(ctrl_notif.rlf_ind_calls, 1U);
  EXPECT_EQ(entity.get_bh_rlf_state(bap_address_t{1}), bap_bh_rlf_state_t::rlf_detected);
  EXPECT_FALSE(entity.is_bh_link_up(bap_address_t{1}));
  EXPECT_TRUE(tx_notif.pdus.empty());

  // RX BH RLF Indication (0x18) from parent 2: no UP parent path remains -> propagates 0x18 to child 20!
  entity.handle_rx_pdu(bap_address_t{2}, bh_rlc_channel_id_t{0}, encode_bap_ctrl_pdu(rlf).value());
  EXPECT_EQ(ctrl_notif.rlf_ind_calls, 2U);
  ASSERT_EQ(tx_notif.pdus.size(), 1U);
  EXPECT_EQ(tx_notif.pdus[0].next_hop, bap_address_t{20});
  EXPECT_EQ(bb_to_hex(tx_notif.pdus[0].pdu), "18");

  // RX BH RLF Recovery Indication (0x20) from parent 2 -> recovers link and propagates 0x20 to child 20.
  bap_ctrl_pdu_t rec{};
  rec.type = bap_ctrl_pdu_type_t::bh_rlf_recovery_indication;
  entity.handle_rx_pdu(bap_address_t{2}, bh_rlc_channel_id_t{0}, encode_bap_ctrl_pdu(rec).value());
  EXPECT_EQ(ctrl_notif.rlf_rec_calls, 1U);
  EXPECT_EQ(entity.get_bh_rlf_state(bap_address_t{2}), bap_bh_rlf_state_t::normal);
  EXPECT_TRUE(entity.is_bh_link_up(bap_address_t{2}));
  ASSERT_EQ(tx_notif.pdus.size(), 2U);
  EXPECT_EQ(tx_notif.pdus[1].next_hop, bap_address_t{20});
  EXPECT_EQ(bb_to_hex(tx_notif.pdus[1].pdu), "20");

  // Manual trigger_bh_rlf / trigger_bh_rlf_recovery on peer 2.
  entity.trigger_bh_rlf(bap_address_t{2});
  EXPECT_EQ(entity.get_bh_rlf_state(bap_address_t{2}), bap_bh_rlf_state_t::rlf_detected);
  EXPECT_FALSE(entity.is_bh_link_up(bap_address_t{2}));
  ASSERT_EQ(tx_notif.pdus.size(), 3U);
  EXPECT_EQ(bb_to_hex(tx_notif.pdus[2].pdu), "18");

  entity.trigger_bh_rlf_recovery(bap_address_t{2});
  EXPECT_EQ(entity.get_bh_rlf_state(bap_address_t{2}), bap_bh_rlf_state_t::normal);
  EXPECT_TRUE(entity.is_bh_link_up(bap_address_t{2}));
  ASSERT_EQ(tx_notif.pdus.size(), 4U);
  EXPECT_EQ(bb_to_hex(tx_notif.pdus[3].pdu), "20");
}

TEST(bap_entity_test, fc_timer_periodic_feedback_and_throttling_recovery)
{
  mock_rx_sdu_notifier rx_notif;
  mock_tx_pdu_notifier tx_notif;

  auto cfg                  = make_default_cfg();
  cfg.local_bap_address     = bap_address_t{10};
  cfg.role                  = bap_node_role_t::iab_du;
  cfg.fc_feedback_type      = bap_fc_feedback_type_t::both;
  cfg.fc_feedback_period_ms = 20;
  cfg.bap_ctrl_pdu_ch       = bh_rlc_channel_id_t{0};
  cfg.default_ul_routing_id = bap_routing_id_t{bap_address_t{1}, bap_path_id_t{0}};
  cfg.default_ul_next_hop   = bap_address_t{2};
  cfg.default_ul_bh_rlc_ch  = bh_rlc_channel_id_t{1};
  bap_entity entity(cfg, rx_notif, tx_notif);

  ASSERT_TRUE(entity.add_or_update_route(bap_routing_id_t{bap_address_t{1}, bap_path_id_t{0}},
                                         bap_address_t{2}));
  ASSERT_TRUE(entity.add_fc_peer(bap_address_t{20}));
  ASSERT_TRUE(entity.set_local_bh_rlc_avail_buf_kb(bh_rlc_channel_id_t{1}, 64U));

  // Periodic timer emission occurs only once per fc_feedback_period_ms.
  entity.on_timer_tick_ms(100);
  ASSERT_EQ(tx_notif.pdus.size(), 1U);
  EXPECT_EQ(tx_notif.pdus[0].next_hop, bap_address_t{20});
  EXPECT_EQ(tx_notif.pdus[0].egress_ch, bh_rlc_channel_id_t{0});

  entity.on_timer_tick_ms(115);
  EXPECT_EQ(tx_notif.pdus.size(), 1U);

  entity.on_timer_tick_ms(120);
  EXPECT_EQ(tx_notif.pdus.size(), 2U);

  // Incoming zero-buffer FC feedback throttles TX toward parent; non-zero feedback unthrottles.
  bap_ctrl_pdu_t fb_zero{};
  fb_zero.type = bap_ctrl_pdu_type_t::fc_per_bh_rlc_ch;
  fb_zero.ch_entries.push_back(bap_fc_bh_rlc_ch_entry_t{bh_rlc_channel_id_t{1}, 0});
  entity.handle_rx_pdu(bap_address_t{2}, bh_rlc_channel_id_t{0}, encode_bap_ctrl_pdu(fb_zero).value());
  EXPECT_TRUE(entity.is_tx_throttled(
      bap_address_t{2}, bh_rlc_channel_id_t{1}, bap_routing_id_t{bap_address_t{1}, bap_path_id_t{0}}));

  auto sdu = byte_buffer::create(std::array<uint8_t, 5>{1, 2, 3, 4, 5});
  ASSERT_TRUE(sdu.has_value());
  EXPECT_EQ(entity.handle_tx_non_up_sdu(bap_non_up_traffic_type_t::f1ap_non_ue_associated, std::move(sdu.value())),
            bap_tx_status_t::fc_throttled);

  bap_ctrl_pdu_t fb_open{};
  fb_open.type = bap_ctrl_pdu_type_t::fc_per_bh_rlc_ch;
  fb_open.ch_entries.push_back(bap_fc_bh_rlc_ch_entry_t{bh_rlc_channel_id_t{1}, 64U});
  entity.handle_rx_pdu(bap_address_t{2}, bh_rlc_channel_id_t{0}, encode_bap_ctrl_pdu(fb_open).value());
  EXPECT_FALSE(entity.is_tx_throttled(
      bap_address_t{2}, bh_rlc_channel_id_t{1}, bap_routing_id_t{bap_address_t{1}, bap_path_id_t{0}}));
}

TEST(bap_entity_test, stage3_reattaching_child_receives_bh_rlf_recovery_indication)
{
  mock_rx_sdu_notifier rx_notif;
  mock_tx_pdu_notifier tx_notif;

  auto cfg                  = make_default_cfg();
  cfg.local_bap_address     = bap_address_t{2};
  cfg.role                  = bap_node_role_t::iab_du;
  cfg.bap_ctrl_pdu_ch       = bh_rlc_channel_id_t{0};
  cfg.default_ul_routing_id = bap_routing_id_t{bap_address_t{1}, bap_path_id_t{0}};
  cfg.default_ul_next_hop   = bap_address_t{1};
  cfg.default_ul_bh_rlc_ch  = bh_rlc_channel_id_t{1};
  bap_entity entity(cfg, rx_notif, tx_notif);

  ASSERT_TRUE(entity.add_or_update_route(bap_routing_id_t{bap_address_t{1}, bap_path_id_t{0}}, bap_address_t{1}));
  ASSERT_TRUE(entity.add_child_peer(bap_address_t{3}));

  // 1. Upstream RLF propagates 0x18 to child 0x003.
  entity.trigger_bh_rlf(bap_address_t{1});
  ASSERT_EQ(tx_notif.pdus.size(), 1U);
  EXPECT_EQ(tx_notif.pdus[0].next_hop, bap_address_t{3});
  EXPECT_EQ(bb_to_hex(tx_notif.pdus[0].pdu), "18");

  // 2. Upstream recovers while child 0x003 is dying, then 0x003 detaches.
  entity.trigger_bh_rlf_recovery(bap_address_t{1});
  ASSERT_EQ(tx_notif.pdus.size(), 2U);
  EXPECT_EQ(bb_to_hex(tx_notif.pdus[1].pdu), "20");
  ASSERT_TRUE(entity.remove_child_peer(bap_address_t{3}));

  // 3. Re-attaching child 0x004 via add_child_peer receives a single 0x20 recovery indication.
  ASSERT_TRUE(entity.add_child_peer(bap_address_t{4}));
  ASSERT_EQ(tx_notif.pdus.size(), 3U);
  EXPECT_EQ(tx_notif.pdus[2].next_hop, bap_address_t{4});
  EXPECT_EQ(bb_to_hex(tx_notif.pdus[2].pdu), "20");

  // 4. Another child attaching afterwards does NOT receive a duplicate 0x20.
  ASSERT_TRUE(entity.add_child_peer(bap_address_t{5}));
  EXPECT_EQ(tx_notif.pdus.size(), 3U);
}

TEST(bap_entity_test, nrdc_dscp_steering_rel17_rewrite_and_dual_cg_failover)
{
  mock_rx_sdu_notifier rx_notif;
  mock_tx_pdu_notifier tx_notif;
  bap_entity_config_t  cfg = make_default_cfg();
  cfg.local_bap_address    = bap_address_t{2};
  bap_entity entity(cfg, rx_notif, tx_notif);

  // Dual-parent routes: MCG (0x001, path 0 -> nh=0x001), SCG backup (0x001, path 1 -> nh=0x00a), and SCG (0x00a, path 1 -> nh=0x00a).
  ASSERT_TRUE(entity.add_or_update_route(bap_routing_id_t{bap_address_t{1}, bap_path_id_t{0}}, bap_address_t{1}));
  ASSERT_TRUE(entity.add_or_update_route(bap_routing_id_t{bap_address_t{1}, bap_path_id_t{1}}, bap_address_t{0x00a}));
  ASSERT_TRUE(entity.add_or_update_route(bap_routing_id_t{bap_address_t{0x00a}, bap_path_id_t{1}}, bap_address_t{0x00a}));

  // DSCP 0 -> MCG path 0; DSCP 46 (EF) -> SCG path 1.
  bap_ip_addr_t dst_ip = bap_ip_addr_t::from_ipv4_bytes({10U, 53U, 1U, 10U});
  bap_traffic_map_entry_t mcg_map{};
  mcg_map.dst_ip     = dst_ip;
  mcg_map.dscp_list.push_back(0U);
  mcg_map.routing_id = bap_routing_id_t{bap_address_t{1}, bap_path_id_t{0}};
  mcg_map.next_hop   = bap_address_t{1};
  mcg_map.egress_ch  = bh_rlc_channel_id_t{1};
  ASSERT_TRUE(entity.add_ip_mapping(mcg_map));

  bap_traffic_map_entry_t scg_map{};
  scg_map.dst_ip     = dst_ip;
  scg_map.dscp_list.push_back(46U);
  scg_map.routing_id = bap_routing_id_t{bap_address_t{0x00a}, bap_path_id_t{1}};
  scg_map.next_hop   = bap_address_t{0x00a};
  scg_map.egress_ch  = bh_rlc_channel_id_t{2};
  ASSERT_TRUE(entity.add_ip_mapping(scg_map));

  // Build two minimal 20-byte IPv4 packets toward 10.53.1.10 with DSCP 0 and DSCP 46.
  auto make_ipv4_with_dscp = [](uint8_t dscp) {
    std::array<uint8_t, 20> ip{};
    ip[0]  = 0x45U;
    ip[1]  = static_cast<uint8_t>(dscp << 2U);
    ip[2]  = 0x00U;
    ip[3]  = 0x14U;
    ip[9]  = 17U;
    ip[16] = 10U;
    ip[17] = 53U;
    ip[18] = 1U;
    ip[19] = 10U;
    return byte_buffer::create(ip).value();
  };

  EXPECT_EQ(entity.handle_tx_sdu(make_ipv4_with_dscp(0U)), bap_tx_status_t::ok);
  EXPECT_EQ(entity.handle_tx_sdu(make_ipv4_with_dscp(46U)), bap_tx_status_t::ok);
  ASSERT_EQ(tx_notif.pdus.size(), 2U);
  EXPECT_EQ(tx_notif.pdus[0].next_hop, bap_address_t{1});
  EXPECT_EQ(tx_notif.pdus[0].egress_ch, bh_rlc_channel_id_t{1});
  EXPECT_EQ(tx_notif.pdus[1].next_hop, bap_address_t{0x00a});
  EXPECT_EQ(tx_notif.pdus[1].egress_ch, bh_rlc_channel_id_t{2});

  // Rel-17 BAP header rewriting: (dst=0x005, path=0) -> (dst=0x00a, path=1).
  ASSERT_TRUE(entity.add_or_update_route(bap_routing_id_t{bap_address_t{5}, bap_path_id_t{0}}, bap_address_t{1}));
  ASSERT_TRUE(entity.add_or_update_rewrite(bap_hdr_rewrite_entry_t{
      .ingress            = bap_routing_id_t{bap_address_t{5}, bap_path_id_t{0}},
      .egress             = bap_routing_id_t{bap_address_t{0x00a}, bap_path_id_t{1}},
      .non_f1_terminating = true}));
  bap_data_header_t rw_in{};
  rw_in.routing_id = bap_routing_id_t{bap_address_t{5}, bap_path_id_t{0}};
  std::array<uint8_t, 3> hdr_bytes{};
  ASSERT_TRUE(encode_bap_data_header(span<uint8_t>{hdr_bytes}, rw_in).has_value());
  byte_buffer rx_pdu = byte_buffer::create(hdr_bytes).value();
  ASSERT_TRUE(rx_pdu.append(std::array<uint8_t, 4>{0xaa, 0xbb, 0xcc, 0xdd}));
  entity.handle_rx_pdu(bap_address_t{99}, bh_rlc_channel_id_t{1}, std::move(rx_pdu));
  ASSERT_EQ(tx_notif.pdus.size(), 3U);
  EXPECT_EQ(tx_notif.pdus[2].next_hop, bap_address_t{0x00a});
  EXPECT_GE(entity.stats().rewritten_pdus, 1ULL);

  // Symmetric fast reroute when MCG link goes DOWN: TX PDU toward MCG path fails over to UP SCG leg!
  ASSERT_TRUE(entity.mark_bh_link_down(bap_address_t{1}));
  EXPECT_EQ(entity.handle_tx_sdu(make_ipv4_with_dscp(0U)), bap_tx_status_t::ok);
  ASSERT_EQ(tx_notif.pdus.size(), 4U);
  EXPECT_EQ(tx_notif.pdus[3].next_hop, bap_address_t{0x00a});
  EXPECT_GE(entity.stats().rerouted_pdus, 1ULL);
}
