// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "du_manager_test_helpers.h"
#include "lib/du/du_high/du_manager/du_manager_impl.h"
#include "lib/du/du_high/du_manager/du_ue/du_ue_manager.h"
#include "lib/du/du_high/du_manager/metrics/du_procedure_metrics_collector.h"
#include "lib/du/du_high/iab/du_iab_manager.h"
#include "ocudu/bap/bap_pdu.h"
#include "ocudu/du/du_cell_config_helpers.h"
#include "ocudu/iab/iab_mt_du_ipc.h"
#include "ocudu/support/async/async_test_utils.h"
#include <array>
#include <atomic>
#include <gtest/gtest.h>
#include <thread>
#include <tuple>
#include <vector>

using namespace ocudu;
using namespace odu;

namespace {

class capturing_iab_f1ap_dummy final : public f1ap_test_dummy
{
public:
  bool                                              f1_setup_seen = false;
  std::optional<uint16_t>                           last_bap_address;
  std::vector<f1ap_transport_up_layer_address_info> last_tnl_addr_info;

  async_task<f1_setup_result> handle_f1_setup_request(const f1_setup_request_message& request) override
  {
    f1_setup_seen      = true;
    last_bap_address   = request.bap_address;
    last_tnl_addr_info = request.tnl_addr_info_to_add;
    return f1ap_test_dummy::handle_f1_setup_request(request);
  }
};

struct ipc_pdu_record {
  uint16_t             prior_hop;
  uint16_t             next_hop;
  uint16_t             ingress_ch;
  uint16_t             egress_ch;
  uint16_t             flags;
  std::vector<uint8_t> bytes;
};

} // namespace

TEST(du_iab_manager_test, iab_du_f1_setup_populates_bap_and_tnl_and_applies_ul_bh_non_up_map)
{
  std::vector<du_cell_config> cell_cfgs{config_helpers::make_default_du_cell_config()};
  du_manager_test_bench       bench(cell_cfgs);
  capturing_iab_f1ap_dummy    f1ap_cap;

  bench.params.ran.iab.role                 = du_iab_role::iab_du;
  bench.params.ran.iab.bap_address          = 0x002U;
  bench.params.ran.iab.bap_tun_ip_cidr      = "10.53.3.10/24";
  bench.params.ran.iab.donor_bap_address    = 0x001U;
  bench.params.ran.iab.parent_bap_address   = 0x001U;
  bench.params.ran.iab.default_ul_path_id   = 0U;
  bench.params.ran.iab.default_ul_bh_rlc_ch = 1U;

  du_manager_params custom_params{
      bench.params.ran,
      bench.params.services,
      {f1ap_cap,
       f1ap_cap,
       f1ap_cap,
       nullptr,
       false,
       std::chrono::milliseconds{3000}},
      bench.params.f1u,
      {bench.mac,
       f1ap_cap,
       f1ap_cap,
       bench.rlc_pcap,
       nullptr,
       rlc_drb_rx_window_seg_size,
       rlc_drb_rx_window_seg_pool_size,
       rlc_drb_tx_window_seg_size,
       rlc_drb_tx_window_seg_pool_size,
       rlc_srb_rx_window_seg_size,
       rlc_srb_rx_window_seg_pool_size,
       rlc_srb_tx_window_seg_size,
       rlc_srb_tx_window_seg_pool_size},
      bench.params.mac,
      bench.params.metrics,
      bench.params.test_cfg,
      bench.params.ntn,
      bench.params.ran.iab.iab_tnl_ipv4_pool_prefix};

  f1_setup_success resp{};
  resp.cells_to_activate.resize(1);
  resp.cells_to_activate[0].cgi = cell_cfgs[0].nr_cgi;
  resp.bap_address              = 0x002U;
  f1ap_ul_bh_non_up_traffic_map_item map_item{};
  map_item.non_up_traffic_type           = f1ap_non_up_traffic_type::non_ue_associated;
  map_item.bh_info.bap_routing_id        = f1ap_bap_routing_id{0x001U, 3U};
  map_item.bh_info.egress_bh_rlc_ch_list = {{0x001U, 2U}};
  resp.ul_bh_non_up_traffic_map.push_back(map_item);

  f1ap_cap.wait_f1_setup.result = std::move(resp);
  f1ap_cap.wait_f1_setup.ready_ev.set();
  f1ap_cap.wait_f1_removal.ready_ev.set();
  bench.mac.mac_cell.wait_start.ready_ev.set();
  bench.mac.mac_cell.wait_stop.ready_ev.set();

  auto du_mng = std::make_unique<du_manager_impl>(custom_params);
  du_mng->get_controller().start();
  bench.worker.run_pending_tasks();

  ASSERT_TRUE(f1ap_cap.f1_setup_seen);
  ASSERT_TRUE(f1ap_cap.last_bap_address.has_value());
  EXPECT_EQ(*f1ap_cap.last_bap_address, 0x002U);
  ASSERT_EQ(f1ap_cap.last_tnl_addr_info.size(), 1U);
  EXPECT_EQ(f1ap_cap.last_tnl_addr_info[0].ipsec_tnl_address.to_string(), "10.53.3.10");
  ASSERT_EQ(f1ap_cap.last_tnl_addr_info[0].gtp_tnl_addresses.size(), 1U);
  EXPECT_EQ(f1ap_cap.last_tnl_addr_info[0].gtp_tnl_addresses[0].to_string(), "10.53.3.10");

  bap_entity* bap = du_mng->get_ue_manager().get_bap_entity();
  ASSERT_NE(bap, nullptr);
  const bap_entity_config_t bap_cfg = bap->config();
  EXPECT_EQ(bap_cfg.local_bap_address, bap_address_t{0x002U});
  EXPECT_EQ(bap_cfg.role, bap_node_role_t::iab_du);
  EXPECT_EQ(bap_cfg.default_ul_routing_id, (bap_routing_id_t{bap_address_t{0x001U}, bap_path_id_t{3U}}));
  EXPECT_EQ(bap_cfg.default_ul_next_hop, bap_address_t{0x001U});
  EXPECT_EQ(bap_cfg.default_ul_bh_rlc_ch, bh_rlc_channel_id_t{2U});
  EXPECT_TRUE(bap->routing_table().has_route(bap_routing_id_t{bap_address_t{0x001U}, bap_path_id_t{3U}}));

  std::atomic<bool> done{false};
  std::thread       stopper([&]() {
    du_mng->get_controller().stop();
    done = true;
  });
  while (!done) {
    bench.worker.run_pending_tasks();
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  stopper.join();
}

TEST(du_iab_manager_test, bap_tx_dispatcher_forwards_non_child_ul_to_ipc_sink_while_preserving_child_peer_tx)
{
  std::vector<du_cell_config>    cells{config_helpers::make_default_du_cell_config()};
  du_manager_test_bench          bench(cells);
  du_procedure_metrics_collector proc_metrics{false};
  bench.params.ran.iab.role                 = du_iab_role::iab_du;
  bench.params.ran.iab.bap_address          = 0x002U;
  bench.params.ran.iab.donor_bap_address    = 0x001U;
  bench.params.ran.iab.parent_bap_address   = 0x001U;
  bench.params.ran.iab.default_ul_path_id   = 0U;
  bench.params.ran.iab.default_ul_bh_rlc_ch = 1U;

  auto ue_mng = std::make_unique<du_ue_manager>(
      bench.params, bench.mem_resources, bench.cell_res_alloc, bench.cell_mng, proc_metrics);
  du_iab_manager iab_mng(bench.params.ran.iab, *ue_mng, bench.logger, {}, /*auto_create_tun=*/false);

  std::vector<ipc_pdu_record> ul_records;
  ue_mng->register_ul_ipc_transit_sink([&](uint16_t            prior_hop,
                                           uint16_t            next_hop,
                                           uint16_t            ingress_ch,
                                           uint16_t            egress_ch,
                                           uint16_t            flags,
                                           span<const uint8_t> pdu) -> bool {
    ul_records.push_back(ipc_pdu_record{
        prior_hop, next_hop, ingress_ch, egress_ch, flags, std::vector<uint8_t>(pdu.begin(), pdu.end())});
    return true;
  });

  // 1) Non-child UL transit PDU (next_hop=0x001, not in bh_peer_bindings) goes to IPC sink.
  bap_entity* bap = ue_mng->get_bap_entity();
  ASSERT_NE(bap, nullptr);
  expected<byte_buffer> ul_sdu = byte_buffer::create(std::array<uint8_t, 4>{0xaa, 0xbb, 0xcc, 0xdd});
  ASSERT_TRUE(ul_sdu.has_value());
  EXPECT_EQ(bap->handle_tx_non_up_sdu(bap_non_up_traffic_type_t::f1ap_non_ue_associated, std::move(ul_sdu.value())),
            bap_tx_status_t::ok);
  ASSERT_EQ(ul_records.size(), 1U);
  EXPECT_EQ(ul_records[0].prior_hop, 0x002U);
  EXPECT_EQ(ul_records[0].next_hop, 0x001U);
  EXPECT_EQ(ul_records[0].egress_ch, 1U);
  EXPECT_EQ(ul_records[0].flags, IAB_SHM_FLAG_PRE_ROUTED);

  // 2) Child peer DL transit PDU (next_hop=0x003) still goes to child peer notifier, NOT IPC sink.
  struct recording_tx_notifier final : public bap_tx_pdu_notifier {
    std::vector<std::tuple<bap_address_t, bh_rlc_channel_id_t, std::vector<uint8_t>>> tx_pdus;
    void on_new_pdu(bap_address_t next_hop, bh_rlc_channel_id_t egress_ch, byte_buffer pdu) override
    {
      std::vector<uint8_t> bytes;
      for (span<const uint8_t> seg : pdu.segments()) {
        bytes.insert(bytes.end(), seg.begin(), seg.end());
      }
      tx_pdus.emplace_back(next_hop, egress_ch, std::move(bytes));
    }
  } child_tx;

  ue_mng->bind_bh_tx_target(to_du_ue_index(0), bap_address_t{0x003U}, bh_rlc_channel_id_t{1U}, &child_tx);
  ASSERT_TRUE(bap->add_or_update_route(bap_routing_id_t{bap_address_t{0x003U}, bap_path_id_t{0U}}, bap_address_t{0x003U}));
  ASSERT_TRUE(bap->add_or_update_transit_mapping(
      bap_transit_map_key_t{bap_address_t{0x001U}, bh_rlc_channel_id_t{1U}, bap_address_t{0x003U}},
      bh_rlc_channel_id_t{1U}));

  bap_data_header_t hdr{};
  hdr.routing_id               = bap_routing_id_t{bap_address_t{0x003U}, bap_path_id_t{0U}};
  expected<byte_buffer> dl_pdu = byte_buffer::create(std::array<uint8_t, 3>{1, 2, 3});
  ASSERT_TRUE(dl_pdu.has_value());
  ASSERT_TRUE(prepend_bap_data_header(dl_pdu.value(), hdr).has_value());
  bap->handle_rx_pdu(bap_address_t{0x001U}, bh_rlc_channel_id_t{1U}, std::move(dl_pdu.value()));
  bench.worker.run_pending_tasks();

  EXPECT_EQ(ul_records.size(), 1U);
  ASSERT_EQ(child_tx.tx_pdus.size(), 1U);
  EXPECT_EQ(std::get<0>(child_tx.tx_pdus[0]), bap_address_t{0x003U});
  EXPECT_EQ(std::get<1>(child_tx.tx_pdus[0]), bh_rlc_channel_id_t{1U});

  iab_mng.stop();
}
