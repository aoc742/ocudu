// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "lib/du/du_high/du_manager/du_ue/du_bearer.h"
#include "lib/du/du_high/du_manager/du_ue/du_ue_bearer_manager.h"
#include "tests/unittests/du_manager/du_manager_test_helpers.h"
#include "ocudu/bap/bap_entity.h"
#include "ocudu/bap/bap_pdu.h"
#include "ocudu/du/du_cell_config_helpers.h"
#include "ocudu/rlc/rlc_config.h"
#include <gtest/gtest.h>
#include <vector>

using namespace ocudu;
using namespace odu;

namespace {

class mock_bap_rx_sdu_notifier final : public bap_rx_sdu_notifier
{
public:
  std::vector<byte_buffer> sdus;

  void on_new_sdu(byte_buffer sdu) override { sdus.push_back(std::move(sdu)); }
};

class mock_bap_ctrl_event_notifier final : public bap_ctrl_event_notifier
{
public:
  unsigned                              bh_rlf_count = 0;
  std::vector<bap_fc_bh_rlc_ch_entry_t> last_fc_ch_entries;

  void on_flow_control_feedback_per_ch(bap_address_t /*peer*/, span<const bap_fc_bh_rlc_ch_entry_t> entries) override
  {
    last_fc_ch_entries.assign(entries.begin(), entries.end());
  }
  void on_flow_control_feedback_per_route(bap_address_t, span<const bap_fc_routing_id_entry_t>) override {}
  void on_flow_control_polling(bap_address_t) override {}
  void on_bh_rlf_indication(bap_address_t /*peer*/) override { ++bh_rlf_count; }
  void on_bh_rlf_recovery_indication(bap_address_t /*peer*/) override {}
};

class spy_bap_tx_pdu_notifier final : public bap_tx_pdu_notifier
{
public:
  struct tx_entry {
    bap_address_t       next_hop;
    bh_rlc_channel_id_t ch_id;
    byte_buffer         pdu;
  };
  std::vector<tx_entry> tx_pdus;
  bap_tx_pdu_notifier*  forward_to = nullptr;

  void on_new_pdu(bap_address_t next_hop_bap_addr, bh_rlc_channel_id_t egress_ch, byte_buffer pdu) override
  {
    tx_pdus.push_back(tx_entry{next_hop_bap_addr, egress_ch, pdu.copy()});
    if (forward_to != nullptr) {
      forward_to->on_new_pdu(next_hop_bap_addr, egress_ch, std::move(pdu));
    }
  }
};

class spy_mac_ue_info_handler final : public mac_ue_control_information_handler
{
public:
  std::vector<mac_dl_buffer_state_indication_message>    dl_updates;
  std::vector<mac_bh_dl_buffer_state_indication_message> bh_dl_updates;

  void handle_dl_buffer_state_update(const mac_dl_buffer_state_indication_message& dl_bs) override
  {
    dl_updates.push_back(dl_bs);
  }
  void handle_bh_dl_buffer_state_update(const mac_bh_dl_buffer_state_indication_message& dl_bs) override
  {
    bh_dl_updates.push_back(dl_bs);
  }
};

} // namespace

class du_bh_rlc_bearer_test : public ::testing::Test
{
protected:
  du_bh_rlc_bearer_test()
  {
    ocudulog::init();
    du_mng = std::make_unique<du_manager_test_bench>(
        std::vector<du_cell_config>{config_helpers::make_default_du_cell_config()});
  }

  ~du_bh_rlc_bearer_test() override { ocudulog::flush(); }

  static rlc_config make_am_rlc_cfg()
  {
    rlc_config cfg{};
    cfg.mode                    = rlc_mode::am;
    cfg.am.tx.sn_field_length   = rlc_am_sn_size::size12bits;
    cfg.am.tx.pdcp_sn_len       = pdcp_sn_size::size12bits;
    cfg.am.tx.is_bh_rlc         = true;
    cfg.am.tx.queue_size        = 256;
    cfg.am.tx.queue_size_bytes  = 64U * 1024U;
    cfg.am.rx.sn_field_length   = rlc_am_sn_size::size12bits;
    cfg.am.tx.max_retx_thresh   = 4;
    cfg.am.tx.poll_pdu          = 16;
    cfg.am.tx.poll_byte         = 25000;
    cfg.am.tx.t_poll_retx       = 45;
    cfg.am.rx.t_reassembly      = 35;
    cfg.am.rx.t_status_prohibit = 10;
    return cfg;
  }

  static byte_buffer make_ipv4_sdu(uint16_t payload_bytes)
  {
    const uint16_t       total_len = static_cast<uint16_t>(20U + payload_bytes);
    std::vector<uint8_t> pkt(total_len, 0xab);
    pkt[0]  = 0x45;
    pkt[1]  = 0x00;
    pkt[2]  = static_cast<uint8_t>((total_len >> 8U) & 0xffU);
    pkt[3]  = static_cast<uint8_t>(total_len & 0xffU);
    pkt[8]  = 64;
    pkt[9]  = 17;
    pkt[16] = 10;
    pkt[17] = 45;
    pkt[18] = 0;
    pkt[19] = 2;
    return byte_buffer::create(pkt).value();
  }

  std::unique_ptr<du_manager_test_bench> du_mng;
};

TEST_F(du_bh_rlc_bearer_test, allocate_bh_elcid_starts_at_min_and_finds_gaps)
{
  du_ue_bearer_manager bearers;
  ASSERT_EQ(bearers.allocate_bh_elcid(), ext_lcid_t{MIN_BH_EXT_LCID});

  bap_entity_config_t bap_cfg{};
  bap_cfg.local_bap_address = bap_address_t{10};
  mock_bap_rx_sdu_notifier rx_notif;
  spy_bap_tx_pdu_notifier  tx_notif;
  bap_entity               bap(bap_cfg, rx_notif, tx_notif);
  rlc_config               am_cfg = make_am_rlc_cfg();

  auto make_ch = [&](uint16_t id_val, ext_lcid_t elcid) {
    return create_bh_rlc_ch(bh_rlc_creation_info{to_du_ue_index(0),
                                                 to_du_cell_index(0),
                                                 bh_rlc_channel_id_t{id_val},
                                                 elcid,
                                                 bap_address_t{20},
                                                 am_cfg,
                                                 bap,
                                                 du_mng->params,
                                                 du_mng->mem_resources});
  };

  auto ch0 = make_ch(0, ext_lcid_t{MIN_BH_EXT_LCID});
  auto ch1 = make_ch(1, ext_lcid_t{MIN_BH_EXT_LCID + 1});
  auto ch2 = make_ch(2, ext_lcid_t{MIN_BH_EXT_LCID + 2});
  ASSERT_NE(ch0, nullptr);
  ASSERT_NE(ch1, nullptr);
  ASSERT_NE(ch2, nullptr);

  bearers.add_bh_rlc_ch(std::move(ch0));
  bearers.add_bh_rlc_ch(std::move(ch1));
  bearers.add_bh_rlc_ch(std::move(ch2));
  ASSERT_EQ(bearers.allocate_bh_elcid(), ext_lcid_t{MIN_BH_EXT_LCID + 3});

  auto removed = bearers.remove_bh_rlc_ch(bh_rlc_channel_id_t{1});
  removed->stop();
  ASSERT_EQ(bearers.allocate_bh_elcid(), ext_lcid_t{MIN_BH_EXT_LCID + 1});

  while (not bearers.bh_rlc_chs().empty()) {
    auto ch = bearers.remove_bh_rlc_ch(bearers.bh_rlc_chs().begin()->first);
    ch->stop();
  }
}

TEST_F(du_bh_rlc_bearer_test, bidirectional_bap_data_and_control_bypass_pdcp_and_update_buffer_state)
{
  spy_mac_ue_info_handler spy_mac;

  // Side A (TX IAB-DU / Parent DU) and Side B (RX Child IAB-MT).
  bap_entity_config_t cfg_a{};
  cfg_a.local_bap_address = bap_address_t{1};
  cfg_a.role              = bap_node_role_t::iab_du;
  cfg_a.bap_ctrl_pdu_ch   = bh_rlc_channel_id_t{5};
  mock_bap_rx_sdu_notifier     rx_a;
  spy_bap_tx_pdu_notifier      tx_a;
  mock_bap_ctrl_event_notifier ctrl_a;
  bap_entity                   bap_a(cfg_a, rx_a, tx_a, &ctrl_a);

  bap_entity_config_t cfg_b{};
  cfg_b.local_bap_address = bap_address_t{2};
  cfg_b.role              = bap_node_role_t::iab_du;
  cfg_b.bap_ctrl_pdu_ch   = bh_rlc_channel_id_t{5};
  mock_bap_rx_sdu_notifier     rx_b;
  spy_bap_tx_pdu_notifier      tx_b;
  mock_bap_ctrl_event_notifier ctrl_b;
  bap_entity                   bap_b(cfg_b, rx_b, tx_b, &ctrl_b);

  // Configure routing and traffic mapping on BAP A -> BAP B on bh_ch_id=5.
  ASSERT_TRUE(bap_a.routing_table().add_or_update_route(bap_routing_id_t{bap_address_t{2}, bap_path_id_t{1}},
                                                        bap_address_t{2}));
  bap_a.traffic_map().set_default_ul(
      bap_routing_id_t{bap_address_t{2}, bap_path_id_t{1}}, bap_address_t{2}, bh_rlc_channel_id_t{5});
  ASSERT_TRUE(bap_a.add_child_peer(bap_address_t{3}));

  rlc_config am_cfg = make_am_rlc_cfg();
  auto       ch_a   = create_bh_rlc_ch(bh_rlc_creation_info{to_du_ue_index(0),
                                                    to_du_cell_index(0),
                                                    bh_rlc_channel_id_t{5},
                                                    ext_lcid_t{320},
                                                    bap_address_t{2},
                                                    am_cfg,
                                                    bap_a,
                                                    du_mng->params,
                                                    du_mng->mem_resources,
                                                    64U * 1024U});
  auto       ch_b   = create_bh_rlc_ch(bh_rlc_creation_info{to_du_ue_index(1),
                                                    to_du_cell_index(0),
                                                    bh_rlc_channel_id_t{5},
                                                    ext_lcid_t{320},
                                                    bap_address_t{1},
                                                    am_cfg,
                                                    bap_b,
                                                    du_mng->params,
                                                    du_mng->mem_resources,
                                                    64U * 1024U});
  ASSERT_NE(ch_a, nullptr);
  ASSERT_NE(ch_b, nullptr);

  // Route ch_a's buffer-state notifier to our spy MAC handler so we can verify BH eLCID=320 updates directly.
  ch_a->connector.rlc_tx_buffer_state_notif.connect(
      to_du_ue_index(0), ext_lcid_t{320}, bh_rlc_channel_id_t{5}, spy_mac, &bap_a, 64U * 1024U);
  tx_a.forward_to = &ch_a->connector.bap_tx_pdu_notif;

  // Send a BAP Data SDU from BAP A destined to BAP B (local delivery).
  byte_buffer sdu          = make_ipv4_sdu(16);
  byte_buffer expected_sdu = sdu.deep_copy().value();
  ASSERT_EQ(bap_a.handle_tx_sdu(std::move(sdu)), bap_tx_status_t::ok);

  // Drain worker tasks so RLC TX processes handle_sdu and triggers buffer state update.
  while (du_mng->worker.run_pending_tasks()) {
  }

  // Verify MAC received handle_bh_dl_buffer_state_update with eLCID=320 and non-zero pending bytes,
  // and no legacy DL updates were triggered.
  EXPECT_TRUE(spy_mac.dl_updates.empty());
  ASSERT_FALSE(spy_mac.bh_dl_updates.empty());
  EXPECT_EQ(spy_mac.bh_dl_updates.back().lcid, ext_lcid_t{320});
  EXPECT_GT(spy_mac.bh_dl_updates.back().bs, 0U);

  // Pull RLC PDU from ch_a MAC TX builder and deliver into ch_b MAC RX notifier.
  std::vector<uint8_t> mac_sdu_buf(256);
  const size_t         pdu_len = ch_a->connector.mac_tx_sdu_notifier.on_new_tx_sdu(mac_sdu_buf);
  ASSERT_GT(pdu_len, 0U);
  byte_buffer rx_slice_buf = byte_buffer::create(span<const uint8_t>{mac_sdu_buf.data(), pdu_len}).value();
  ch_b->connector.mac_rx_sdu_notifier.on_new_sdu(byte_buffer_slice{std::move(rx_slice_buf)});

  while (du_mng->worker.run_pending_tasks()) {
  }

  // Verify BAP B delivered exact original SDU locally (no PDCP/SDAP header added or stripped).
  ASSERT_EQ(rx_b.sdus.size(), 1U);
  EXPECT_EQ(rx_b.sdus[0], expected_sdu);

  // Test BAP Flow Control feedback carries the BH RLC avail_buf_kb set by bh_rlc_tx_buffer_state_adapter.
  bap_b.on_timer_tick_ms(100);
  ASSERT_TRUE(bap_b.send_fc_polling(bap_address_t{1}));
  ASSERT_FALSE(tx_b.tx_pdus.empty());
  bap_a.handle_rx_pdu(bap_address_t{2}, bh_rlc_channel_id_t{5}, tx_b.tx_pdus.back().pdu.copy());
  ASSERT_GE(tx_a.tx_pdus.size(), 2U);
  bap_b.handle_rx_pdu(bap_address_t{1}, bh_rlc_channel_id_t{5}, tx_a.tx_pdus.back().pdu.copy());
  ASSERT_FALSE(ctrl_b.last_fc_ch_entries.empty());
  EXPECT_EQ(ctrl_b.last_fc_ch_entries[0].ch_id, bh_rlc_channel_id_t{5});
  EXPECT_GT(ctrl_b.last_fc_ch_entries[0].avail_buf_size_kb, 0U);

  // Test RLC AM max_retx triggers BAP BH RLF Indication (PDU Type 0x03 / byte0 = 0x18).
  const size_t tx_before_rlf = tx_a.tx_pdus.size();
  ch_a->connector.rlc_tx_ctrl_notif.on_max_retx(rb_id_t(drb_id_t::drb1));
  ASSERT_GT(tx_a.tx_pdus.size(), tx_before_rlf);
  const byte_buffer& rlf_ctrl_pdu = tx_a.tx_pdus.back().pdu;
  ASSERT_EQ(rlf_ctrl_pdu.length(), BAP_CTRL_HDR_LEN);
  EXPECT_EQ(rlf_ctrl_pdu[0] & 0x80U, 0U);
  EXPECT_EQ((rlf_ctrl_pdu[0] >> 3U) & 0x0fU, static_cast<uint8_t>(bap_ctrl_pdu_type_t::bh_rlf_indication));

  ch_a->stop();
  ch_b->stop();
}
