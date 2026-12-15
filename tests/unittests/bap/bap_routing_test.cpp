// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "ocudu/bap/bap_routing_table.h"
#include <gtest/gtest.h>

using namespace ocudu;

TEST(bap_routing_test, local_delivery_vs_forward_and_drop)
{
  bap_routing_table tbl;
  tbl.configure_local_address(bap_address_t{10});

  ASSERT_TRUE(tbl.add_or_update_route(bap_routing_id_t{bap_address_t{20}, bap_path_id_t{1}}, bap_address_t{11}));

  // Local delivery when destination == local address.
  auto act_local = tbl.resolve_rx_pdu(bap_routing_id_t{bap_address_t{10}, bap_path_id_t{3}});
  EXPECT_EQ(act_local.type, bap_route_action_t::kind::local_delivery);
  EXPECT_EQ(act_local.next_hop, bap_address_t{10});
  EXPECT_FALSE(act_local.header_rewritten);

  // Forward when destination != local address and route exists.
  auto act_fwd = tbl.resolve_rx_pdu(bap_routing_id_t{bap_address_t{20}, bap_path_id_t{1}}, bap_address_t{1});
  EXPECT_EQ(act_fwd.type, bap_route_action_t::kind::forward);
  EXPECT_EQ(act_fwd.next_hop, bap_address_t{11});
  EXPECT_EQ(act_fwd.effective_routing_id, (bap_routing_id_t{bap_address_t{20}, bap_path_id_t{1}}));
  EXPECT_FALSE(act_fwd.header_rewritten);

  // Drop when unknown destination.
  auto act_drop = tbl.resolve_rx_pdu(bap_routing_id_t{bap_address_t{99}, bap_path_id_t{1}});
  EXPECT_EQ(act_drop.type, bap_route_action_t::kind::drop_no_route);
}

TEST(bap_routing_test, local_fast_rerouting_and_two_hop_loop_prevention)
{
  bap_routing_table tbl;
  tbl.configure_local_address(bap_address_t{5});

  // Multiple paths to dest 100: path 1 via peer 10, path 2 via peer 20, path 3 via peer 30.
  ASSERT_TRUE(tbl.add_or_update_route(bap_routing_id_t{bap_address_t{100}, bap_path_id_t{1}}, bap_address_t{10}));
  ASSERT_TRUE(tbl.add_or_update_route(bap_routing_id_t{bap_address_t{100}, bap_path_id_t{2}}, bap_address_t{20}));
  ASSERT_TRUE(tbl.add_or_update_route(bap_routing_id_t{bap_address_t{100}, bap_path_id_t{3}}, bap_address_t{30}));

  // Mark primary peer 10 down -> reroutes to lowest UP path_id (path 2 via peer 20).
  ASSERT_TRUE(tbl.mark_bh_link_down(bap_address_t{10}));
  auto act = tbl.resolve_rx_pdu(bap_routing_id_t{bap_address_t{100}, bap_path_id_t{1}}, bap_address_t{2});
  EXPECT_EQ(act.type, bap_route_action_t::kind::forward);
  EXPECT_EQ(act.next_hop, bap_address_t{20});
  EXPECT_EQ(act.effective_routing_id.path_id, bap_path_id_t{2});
  EXPECT_TRUE(act.header_rewritten);
  EXPECT_TRUE(act.rerouted);

  // 2-hop loop prevention: if PDU arrived from prior_hop=20, must NOT bounce back to 20 -> picks path 3 via 30.
  auto act_no_loop = tbl.resolve_rx_pdu(bap_routing_id_t{bap_address_t{100}, bap_path_id_t{1}}, bap_address_t{20});
  EXPECT_EQ(act_no_loop.type, bap_route_action_t::kind::forward);
  EXPECT_EQ(act_no_loop.next_hop, bap_address_t{30});
  EXPECT_EQ(act_no_loop.effective_routing_id.path_id, bap_path_id_t{3});
  EXPECT_TRUE(act_no_loop.header_rewritten);
  EXPECT_TRUE(act_no_loop.rerouted);

  // If peer 30 also goes down and prior_hop=20, no loop-free path remains -> drop_no_route.
  ASSERT_TRUE(tbl.mark_bh_link_down(bap_address_t{30}));
  auto act_fail = tbl.resolve_rx_pdu(bap_routing_id_t{bap_address_t{100}, bap_path_id_t{1}}, bap_address_t{20});
  EXPECT_EQ(act_fail.type, bap_route_action_t::kind::drop_no_route);

  // Bring peer 10 back up -> primary path restored without reroute.
  ASSERT_TRUE(tbl.mark_bh_link_up(bap_address_t{10}));
  auto act_restored = tbl.resolve_rx_pdu(bap_routing_id_t{bap_address_t{100}, bap_path_id_t{1}}, bap_address_t{2});
  EXPECT_EQ(act_restored.type, bap_route_action_t::kind::forward);
  EXPECT_EQ(act_restored.next_hop, bap_address_t{10});
  EXPECT_FALSE(act_restored.header_rewritten);
  EXPECT_FALSE(act_restored.rerouted);
}

TEST(bap_routing_test, rel17_header_rewriting_before_delivery_and_reroute)
{
  bap_routing_table tbl;
  tbl.configure_local_address(bap_address_t{50});

  // Rewrite (10, 1) -> (200, 4) for forwarding.
  ASSERT_TRUE(tbl.add_or_update_rewrite(bap_hdr_rewrite_entry_t{
      bap_routing_id_t{bap_address_t{10}, bap_path_id_t{1}}, bap_routing_id_t{bap_address_t{200}, bap_path_id_t{4}}, true}));
  ASSERT_TRUE(tbl.add_or_update_route(bap_routing_id_t{bap_address_t{200}, bap_path_id_t{4}}, bap_address_t{60}));
  ASSERT_TRUE(tbl.add_or_update_route(bap_routing_id_t{bap_address_t{200}, bap_path_id_t{5}}, bap_address_t{61}));

  auto act_rw = tbl.resolve_rx_pdu(bap_routing_id_t{bap_address_t{10}, bap_path_id_t{1}}, bap_address_t{1});
  EXPECT_EQ(act_rw.type, bap_route_action_t::kind::forward);
  EXPECT_EQ(act_rw.next_hop, bap_address_t{60});
  EXPECT_EQ(act_rw.effective_routing_id, (bap_routing_id_t{bap_address_t{200}, bap_path_id_t{4}}));
  EXPECT_TRUE(act_rw.header_rewritten);
  EXPECT_TRUE(act_rw.rel17_rewritten);
  EXPECT_FALSE(act_rw.rerouted);

  // If rewritten next_hop 60 goes down, fast reroute selects (200, 5) via 61.
  ASSERT_TRUE(tbl.mark_bh_link_down(bap_address_t{60}));
  auto act_rw_reroute = tbl.resolve_rx_pdu(bap_routing_id_t{bap_address_t{10}, bap_path_id_t{1}}, bap_address_t{1});
  EXPECT_EQ(act_rw_reroute.type, bap_route_action_t::kind::forward);
  EXPECT_EQ(act_rw_reroute.next_hop, bap_address_t{61});
  EXPECT_EQ(act_rw_reroute.effective_routing_id, (bap_routing_id_t{bap_address_t{200}, bap_path_id_t{5}}));
  EXPECT_TRUE(act_rw_reroute.header_rewritten);
  EXPECT_TRUE(act_rw_reroute.rel17_rewritten);
  EXPECT_TRUE(act_rw_reroute.rerouted);

  // Rewrite to local BAP address -> local_delivery.
  ASSERT_TRUE(tbl.add_or_update_rewrite(bap_hdr_rewrite_entry_t{
      bap_routing_id_t{bap_address_t{11}, bap_path_id_t{2}}, bap_routing_id_t{bap_address_t{50}, bap_path_id_t{9}}, false}));
  auto act_rw_local = tbl.resolve_rx_pdu(bap_routing_id_t{bap_address_t{11}, bap_path_id_t{2}});
  EXPECT_EQ(act_rw_local.type, bap_route_action_t::kind::local_delivery);
  EXPECT_TRUE(act_rw_local.header_rewritten);
  EXPECT_TRUE(act_rw_local.rel17_rewritten);
}

TEST(bap_routing_test, tx_origination_and_table_limits)
{
  bap_routing_table tbl;
  ASSERT_TRUE(tbl.add_or_update_route(bap_routing_id_t{bap_address_t{0}, bap_path_id_t{1}}, bap_address_t{1}));
  ASSERT_TRUE(tbl.add_or_update_route(bap_routing_id_t{bap_address_t{0}, bap_path_id_t{2}}, bap_address_t{2}));

  auto tx1 = tbl.resolve_tx_pdu(bap_routing_id_t{bap_address_t{0}, bap_path_id_t{1}});
  EXPECT_EQ(tx1.type, bap_route_action_t::kind::forward);
  EXPECT_EQ(tx1.next_hop, bap_address_t{1});
  EXPECT_FALSE(tx1.rerouted);

  ASSERT_TRUE(tbl.mark_bh_link_down(bap_address_t{1}));
  auto tx2 = tbl.resolve_tx_pdu(bap_routing_id_t{bap_address_t{0}, bap_path_id_t{1}});
  EXPECT_EQ(tx2.type, bap_route_action_t::kind::forward);
  EXPECT_EQ(tx2.next_hop, bap_address_t{2});
  EXPECT_EQ(tx2.effective_routing_id.path_id, bap_path_id_t{2});
  EXPECT_TRUE(tx2.header_rewritten);
  EXPECT_TRUE(tx2.rerouted);

  // Invalid inputs rejected cleanly.
  EXPECT_FALSE(tbl.add_or_update_route(bap_routing_id_t{bap_address_t{1024}, bap_path_id_t{0}}, bap_address_t{1}));
  EXPECT_FALSE(tbl.add_or_update_route(bap_routing_id_t{bap_address_t{1}, bap_path_id_t{0}}, INVALID_BAP_ADDRESS));
}
