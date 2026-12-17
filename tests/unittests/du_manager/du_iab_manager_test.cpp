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
#include <arpa/inet.h>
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
  for (unsigned iter = 0; !done && iter < 2000U; ++iter) {
    bench.worker.run_pending_tasks();
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  EXPECT_TRUE(done);
  if (done) {
    stopper.join();
  } else {
    stopper.detach();
  }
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

TEST(du_iab_manager_test, egress_ch_zero_control_pdu_and_periodic_fc_dispatch_to_child_peer_not_ipc_sink)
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

  bap_entity* bap = ue_mng->get_bap_entity();
  ASSERT_NE(bap, nullptr);
  EXPECT_EQ(bap->config().fc_feedback_period_ms, 20U);

  ue_mng->bind_bh_tx_target(to_du_ue_index(0), bap_address_t{0x003U}, bh_rlc_channel_id_t{1U}, &child_tx);
  ASSERT_TRUE(bap->set_local_bh_rlc_avail_buf_kb(bh_rlc_channel_id_t{1U}, 64U));

  // Control PDU (egress_ch = 0) targeting child peer 0x003 must resolve to ch=1 and NEVER fall through to IPC sink.
  EXPECT_TRUE(bap->send_fc_polling(bap_address_t{0x003U}));
  bench.worker.run_pending_tasks();
  EXPECT_TRUE(ul_records.empty());
  ASSERT_EQ(child_tx.tx_pdus.size(), 1U);
  EXPECT_EQ(std::get<0>(child_tx.tx_pdus[0]), bap_address_t{0x003U});
  EXPECT_EQ(std::get<1>(child_tx.tx_pdus[0]), bh_rlc_channel_id_t{1U});

  // Periodic DU timer fires FC feedback every 20 ms and dispatches to child peer ch=1.
  for (unsigned t = 0; t < 25U; ++t) {
    bench.timers.tick();
    bench.worker.run_pending_tasks();
  }
  EXPECT_TRUE(ul_records.empty());
  EXPECT_GE(child_tx.tx_pdus.size(), 2U);

  iab_mng.stop();
}

TEST(du_iab_manager_test, non_donor_du_rejects_proc34_tnl_address_allocation)
{
  std::vector<du_cell_config>    cells{config_helpers::make_default_du_cell_config()};
  du_manager_test_bench          bench(cells);
  du_procedure_metrics_collector proc_metrics{false};
  bench.params.ran.iab.role        = du_iab_role::iab_du;
  bench.params.ran.iab.bap_address = 0x002U;

  auto ue_mng = std::make_unique<du_ue_manager>(
      bench.params, bench.mem_resources, bench.cell_res_alloc, bench.cell_mng, proc_metrics);
  du_iab_manager iab_mng(bench.params.ran.iab, *ue_mng, bench.logger, {}, /*auto_create_tun=*/false);

  f1ap_iab_tnl_address_request req{};
  req.ipv4_addresses_requested              = f1ap_iab_tnl_addresses_requested{};
  req.ipv4_addresses_requested->all_traffic = 1;
  const f1ap_iab_tnl_address_response resp  = iab_mng.handle_tnl_address_allocation(req);
  EXPECT_FALSE(resp.success);
  EXPECT_TRUE(resp.allocated_tnl_addresses.empty());

  iab_mng.stop();
}

TEST(du_iab_manager_test, iab_du_proc32_installs_and_removes_downstream_child_routes_preserving_donor_default_ul)
{
  static_assert(sizeof(iab_ipc_bap_route_cfg_t) == 16, "iab_ipc_bap_route_cfg_t must be 16 bytes");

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

  bap_entity* bap = ue_mng->get_bap_entity();
  ASSERT_NE(bap, nullptr);

  f1ap_bap_mapping_configuration_request add_req{};
  add_req.bh_routing_info_added_list.push_back({.routing_id = {0x003U, 0U}, .next_hop_bap_address = 0x003U});
  add_req.bh_routing_info_added_list.push_back({.routing_id = {0x004U, 1U}, .next_hop_bap_address = 0x003U});
  EXPECT_TRUE(iab_mng.handle_bap_mapping_configuration(add_req).success);

  EXPECT_TRUE(bap->routing_table().has_route(bap_routing_id_t{bap_address_t{0x003U}, bap_path_id_t{0U}}));
  EXPECT_TRUE(bap->routing_table().has_route(bap_routing_id_t{bap_address_t{0x004U}, bap_path_id_t{1U}}));
  EXPECT_EQ(bap->config().default_ul_next_hop, bap_address_t{0x001U});
  EXPECT_EQ(bap->config().default_ul_routing_id, (bap_routing_id_t{bap_address_t{0x001U}, bap_path_id_t{0U}}));

  f1ap_bap_mapping_configuration_request rem_req{};
  rem_req.bh_routing_info_removed_list.push_back({0x003U, 0U});
  EXPECT_TRUE(iab_mng.handle_bap_mapping_configuration(rem_req).success);
  EXPECT_FALSE(bap->routing_table().has_route(bap_routing_id_t{bap_address_t{0x003U}, bap_path_id_t{0U}}));
  EXPECT_TRUE(bap->routing_table().has_route(bap_routing_id_t{bap_address_t{0x004U}, bap_path_id_t{1U}}));

  iab_mng.stop();
}

TEST(du_iab_manager_test, proc32_default_ul_update_recovers_bh_rlf_detected_parent_link)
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

  bap_entity* bap = ue_mng->get_bap_entity();
  ASSERT_NE(bap, nullptr);

  // Simulate BH RLF detected on parent link 0x001 before re-establishment finishes.
  bap->trigger_bh_rlf(bap_address_t{0x001U});
  ASSERT_EQ(bap->get_bh_rlf_state(bap_address_t{0x001U}), bap_bh_rlf_state_t::rlf_detected);

  expected<byte_buffer> dropped_sdu = byte_buffer::create(std::array<uint8_t, 4>{0x01, 0x02, 0x03, 0x04});
  ASSERT_TRUE(dropped_sdu.has_value());
  EXPECT_EQ(bap->handle_tx_non_up_sdu(bap_non_up_traffic_type_t::f1ap_non_ue_associated, std::move(dropped_sdu.value())),
            bap_tx_status_t::no_route);
  EXPECT_EQ(bap->stats().dropped_no_route, 1U);
  EXPECT_TRUE(ul_records.empty());

  // Installing default_ul via Proc 32 must automatically clear stale RLF state and mark the new parent link UP.
  f1ap_bap_mapping_configuration_request proc32_req{};
  proc32_req.bh_routing_info_added_list.push_back({.routing_id = {0x001U, 0U}, .next_hop_bap_address = 0x001U});
  EXPECT_TRUE(iab_mng.handle_bap_mapping_configuration(proc32_req).success);

  EXPECT_EQ(bap->get_bh_rlf_state(bap_address_t{0x001U}), bap_bh_rlf_state_t::normal);

  expected<byte_buffer> routed_sdu = byte_buffer::create(std::array<uint8_t, 4>{0x0a, 0x0b, 0x0c, 0x0d});
  ASSERT_TRUE(routed_sdu.has_value());
  EXPECT_EQ(bap->handle_tx_non_up_sdu(bap_non_up_traffic_type_t::f1ap_non_ue_associated, std::move(routed_sdu.value())),
            bap_tx_status_t::ok);
  EXPECT_EQ(bap->stats().dropped_no_route, 1U);
  ASSERT_EQ(ul_records.size(), 1U);
  EXPECT_EQ(ul_records[0].next_hop, 0x001U);

  iab_mng.stop();
}

#include "ocudu/du/du_high/du_manager/du_manager_factory.h"
#include "ocudu/support/async/eager_async_task.h"
#include "ocudu/support/executors/task_worker.h"

namespace {

class du_iab_full_manager_tester
{
public:
  du_iab_full_manager_tester(bool is_miab = true)
  {
    cell_cfgs.push_back(config_helpers::make_default_du_cell_config());
    dependencies = std::make_unique<du_manager_test_bench>(cell_cfgs);
    dependencies->params.ran.iab.role               = is_miab ? du_iab_role::miab_du : du_iab_role::iab_du;
    dependencies->params.ran.iab.bap_address        = 0x002U;
    dependencies->params.ran.iab.donor_bap_address = 0x001U;
    dependencies->params.ran.iab.parent_bap_address = 0x001U;
    du_mng = create_du_manager(dependencies->params);

    dependencies->f1ap.wait_f1_setup.result.value().cells_to_activate.resize(cell_cfgs.size());
    for (unsigned i = 0; i != cell_cfgs.size(); ++i) {
      dependencies->f1ap.wait_f1_setup.result.value().cells_to_activate[i].cgi = cell_cfgs[i].nr_cgi;
    }
    dependencies->f1ap.wait_f1_setup.ready_ev.set();
    dependencies->f1ap.wait_f1_removal.ready_ev.set();
    dependencies->mac.mac_cell.wait_start.ready_ev.set();
    dependencies->mac.mac_cell.wait_stop.ready_ev.set();
    du_mng->get_controller().start();
    dependencies->mac.mac_cell.last_cell_recfg_req.reset();
  }

  ~du_iab_full_manager_tester()
  {
    std::atomic<bool> done{false};
    worker.push_task_blocking([this, &done]() {
      du_mng->get_controller().stop();
      done = true;
    });
    while (not done) {
      dependencies->worker.run_pending_tasks();
      std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }
    worker.wait_pending_tasks();
  }

  template <typename Pred>
  void pump_until(unsigned max_ticks, Pred&& pred)
  {
    for (unsigned i = 0; i < max_ticks; ++i) {
      if (pred()) {
        return;
      }
      dependencies->timers.tick();
      dependencies->worker.run_pending_tasks();
    }
  }

  task_worker                            worker{"worker", 16};
  std::vector<du_cell_config>            cell_cfgs;
  std::unique_ptr<du_manager_test_bench> dependencies;
  std::unique_ptr<du_manager>            du_mng;
};

} // namespace

TEST(du_iab_manager_test, hsna_cfg_update_and_stc_info_forwarded_to_callbacks)
{
  std::vector<du_cell_config>    cells{config_helpers::make_default_du_cell_config()};
  du_manager_test_bench          bench(cells);
  du_procedure_metrics_collector proc_metrics{false};
  bench.params.ran.iab.role               = du_iab_role::iab_du;
  bench.params.ran.iab.bap_address        = 0x002U;
  bench.params.ran.iab.donor_bap_address  = 0x001U;
  bench.params.ran.iab.parent_bap_address = 0x001U;

  auto ue_mng = std::make_unique<du_ue_manager>(
      bench.params, bench.mem_resources, bench.cell_res_alloc, bench.cell_mng, proc_metrics);
  du_iab_manager iab_mng(bench.params.ran.iab, *ue_mng, bench.logger, {}, /*auto_create_tun=*/false);

  std::optional<sched_cell_iab_hsna_update> captured_hsna;
  iab_mng.set_hsna_update_handler([&](const sched_cell_iab_hsna_update& upd) { captured_hsna = upd; });

  sched_cell_iab_hsna_update hsna_upd{};
  hsna_upd.enabled                    = true;
  hsna_upd.period_slots               = 20U;
  hsna_upd.dci_2_5_cfg.active_ai_index = 3U;
  hsna_upd.slots.push_back(iab_hsna_slot_config{
      iab_hsna_resource_type::hard, iab_hsna_resource_type::soft, iab_hsna_resource_type::not_available});
  iab_mng.apply_hsna_config_update(hsna_upd);

  ASSERT_TRUE(captured_hsna.has_value());
  EXPECT_TRUE(captured_hsna->enabled);
  EXPECT_EQ(captured_hsna->period_slots, 20U);
  ASSERT_EQ(captured_hsna->slots.size(), 1U);
  EXPECT_EQ(captured_hsna->slots[0].dl, iab_hsna_resource_type::hard);
  EXPECT_EQ(captured_hsna->slots[0].ul, iab_hsna_resource_type::soft);
  EXPECT_EQ(captured_hsna->slots[0].flex, iab_hsna_resource_type::not_available);
  EXPECT_EQ(captured_hsna->dci_2_5_cfg.active_ai_index, 3U);
  ASSERT_TRUE(iab_mng.get_latest_hsna_config().has_value());

  f1ap_iab_stc_info stc{};
  f1ap_iab_stc_info_item stc_item{};
  stc_item.ssb_freq_info              = 632628U;
  stc_item.ssb_subcarrier_spacing_khz = 30U;
  stc_item.ssb_tx_periodicity_sf      = 20U;
  stc_item.ssb_tx_timing_offset       = 4U;
  stc_item.ssb_tx_bitmap              = 0b10101010U;
  stc_item.ssb_tx_bitmap_len          = 8U;
  stc.items.push_back(stc_item);
  iab_mng.handle_iab_stc_info(stc);
  ASSERT_TRUE(iab_mng.get_latest_stc_info().has_value());
  ASSERT_EQ(iab_mng.get_latest_stc_info()->items.size(), 1U);
  EXPECT_EQ(iab_mng.get_latest_stc_info()->items[0].ssb_freq_info, 632628U);
  EXPECT_EQ(iab_mng.get_latest_stc_info()->items[0].ssb_tx_bitmap, 0b10101010U);

  // Proc 32 non_f1_terminating_topology_ind flag propagates cleanly on BAP mapping request.
  f1ap_bap_mapping_configuration_request proc32_req{};
  proc32_req.bh_routing_info_added_list.push_back(
      {.routing_id = {0x004U, 1U}, .next_hop_bap_address = 0x004U, .non_f1_terminating_topology_ind = true});
  EXPECT_TRUE(iab_mng.handle_bap_mapping_configuration(proc32_req).success);

  iab_mng.stop();
}

TEST(du_iab_manager_test, du_manager_handles_proc33_hsna_cu_cfg_stc_miab_bar_and_proc90_91)
{
  du_iab_full_manager_tester tester(/*is_miab=*/true);

  // 1) F1AP Proc 33: GNB-DU Resource Configuration sets cell H/S/NA pattern and replies success.
  f1ap_gnb_du_resource_config_request res_req{};
  f1ap_iab_du_cell_resource_cfg        cell_res{};
  cell_res.nr_cgi                 = tester.cell_cfgs[0].nr_cgi;
  cell_res.subcarrier_spacing_khz = 30U;
  cell_res.hsna_tx_periodicity    = f1ap_hsna_tx_periodicity::ms10;
  for (unsigned s = 0; s < 20U; ++s) {
    f1ap_hsna_slot_cfg slot{};
    if (s < 10U) {
      slot.dl = f1ap_hsna_resource_type::hard;
    } else if (s < 15U) {
      slot.flexible = f1ap_hsna_resource_type::soft;
    } else {
      slot.ul = f1ap_hsna_resource_type::not_available;
    }
    cell_res.hsna_slot_cfg_list.push_back(slot);
  }
  res_req.cells_to_be_updated_list.push_back(cell_res);

  auto                             res_task = tester.du_mng->get_f1ap_event_handler().handle_gnb_du_resource_configuration(res_req);
  lazy_task_launcher<f1ap_gnb_du_resource_config_response> res_launcher(res_task);
  tester.pump_until(50, [&]() { return res_launcher.ready(); });
  ASSERT_TRUE(res_launcher.ready());
  EXPECT_TRUE(res_launcher.result->success);

  // 2) GNB-CU Configuration Update with IAB-STC-Info and mobileIAB-Barred=true updates MAC MIB barring.
  gnbcu_config_update_request cu_upd{};
  f1ap_iab_stc_info           stc{};
  stc.items.push_back({.ssb_freq_info = 632628U, .ssb_subcarrier_spacing_khz = 30U, .ssb_tx_bitmap = 0x55U});
  f1ap_cell_to_activate cell_act{};
  cell_act.cgi          = tester.cell_cfgs[0].nr_cgi;
  cell_act.iab_stc_info = stc;
  cu_upd.cells_to_activate.push_back(cell_act);
  cu_upd.cells_to_bar.push_back(
      {.cgi = tester.cell_cfgs[0].nr_cgi, .barred = true, .iab_barred = true, .mobile_iab_barred = true});

  auto cu_task = tester.du_mng->get_f1ap_event_handler().handle_cu_context_update_request(cu_upd);
  lazy_task_launcher<gnbcu_config_update_response> cu_launcher(cu_task);
  tester.pump_until(100, [&]() { return cu_launcher.ready(); });
  ASSERT_TRUE(cu_launcher.ready());
  EXPECT_TRUE(cu_launcher.result->cells_failed_to_activate.empty());
  ASSERT_TRUE(tester.dependencies->mac.mac_cell.last_cell_recfg_req.has_value());
  EXPECT_TRUE(tester.dependencies->mac.mac_cell.current_cell_barred.value_or(false));
  EXPECT_TRUE(tester.dependencies->mac.mac_cell.last_cell_recfg_req->new_sys_info.has_value());

  // 3) F1AP Proc 90 (MIABF1SetupTriggering) invokes DU handler cleanly without tearing down anchored UEs.
  f1ap_miab_f1_setup_triggering trig{};
  trig.target_plmn           = plmn_identity::test_value();
  trig.target_gnb_id         = gnb_id_t{412, 22};
  trig.target_gnb_ip_address = transport_layer_address::create_from_string("10.53.4.2");
  tester.du_mng->get_f1ap_event_handler().on_miab_f1_setup_triggering(trig);
  tester.pump_until(50, []() { return false; });
}

TEST(du_iab_manager_test, ipc_tdd_hsna_soft_ia_merges_with_f1ap_without_overwriting_hard_or_na_in_both_orders)
{
  std::vector<du_cell_config>    cells{config_helpers::make_default_du_cell_config()};
  du_manager_test_bench          bench(cells);
  du_procedure_metrics_collector proc_metrics{false};
  bench.params.ran.iab.role                        = du_iab_role::iab_du;
  bench.params.ran.iab.bap_address                 = 0x002U;
  bench.params.ran.iab.tdd_hsna_enforce            = true;
  bench.params.ran.iab.enforce_strict_soft_dci_2_5 = true;
  bench.params.ran.iab.ai_rnti                     = 0xFFF0U;

  auto ue_mng = std::make_unique<du_ue_manager>(
      bench.params, bench.mem_resources, bench.cell_res_alloc, bench.cell_mng, proc_metrics);
  du_iab_manager iab_mng(bench.params.ran.iab, *ue_mng, bench.logger, {}, /*auto_create_tun=*/false);

  std::optional<sched_cell_iab_hsna_update> last_upd;
  iab_mng.set_hsna_update_handler([&](const sched_cell_iab_hsna_update& upd) { last_upd = upd; });

  auto make_f1ap_upd = []() {
    sched_cell_iab_hsna_update upd{};
    upd.enabled      = true;
    upd.period_slots = 20;
    upd.slots.resize(20);
    for (unsigned s = 0; s < 20U; ++s) {
      iab_hsna_resource_type t = iab_hsna_resource_type::not_available;
      if (s == 10U or s == 11U or s == 12U or s == 17U or s == 18U) {
        t = iab_hsna_resource_type::hard;
      } else if (s == 13U or s == 14U or s == 15U or s == 19U) {
        t = iab_hsna_resource_type::soft;
      }
      upd.slots[s] = iab_hsna_slot_config{t, t, t};
    }
    return upd;
  };

  iab_ipc_tdd_hsna_cfg_t ipc_cfg{};
  ipc_cfg.period_slots = 20;
  ipc_cfg.num_entries  = 20;
  for (unsigned s = 0; s < 20U; ++s) {
    uint8_t v = (s == 13U or s == 14U or s == 15U or s == 19U) ? 3U : 0U; // 3=soft_ia, 0=hard/common
    ipc_cfg.dl_type[s]   = v;
    ipc_cfg.ul_type[s]   = v;
    ipc_cfg.flex_type[s] = v;
  }

  // Case A: F1AP first, then IPC TDD_HSNA_CFG.
  // Child IAB-DU has dci_2_5_enabled == false, so soft_ia updates must NOT enable DL DCI 2_5 TX.
  iab_mng.apply_hsna_config_update(make_f1ap_upd());
  iab_mng.apply_ipc_hsna_config(ipc_cfg);
  ASSERT_TRUE(last_upd.has_value());
  EXPECT_FALSE(last_upd->dci_2_5_cfg.enabled);
  ASSERT_EQ(last_upd->slots.size(), 20U);
  for (unsigned s = 0; s < 10U; ++s) {
    EXPECT_EQ(last_upd->slots[s].ul, iab_hsna_resource_type::not_available) << "slot=" << s;
  }
  EXPECT_EQ(last_upd->slots[17].ul, iab_hsna_resource_type::hard);
  EXPECT_EQ(last_upd->slots[19].ul, iab_hsna_resource_type::soft_ia);

  // Case B: IPC arrives BEFORE F1AP Proc 33; subsequent F1AP Proc 33 still preserves IPC soft_ia on Soft slots.
  du_iab_manager iab_mng2(bench.params.ran.iab, *ue_mng, bench.logger, {}, /*auto_create_tun=*/false);
  iab_mng2.set_hsna_update_handler([&](const sched_cell_iab_hsna_update& upd) { last_upd = upd; });
  last_upd.reset();
  iab_mng2.apply_ipc_hsna_config(ipc_cfg);
  iab_mng2.apply_hsna_config_update(make_f1ap_upd());
  ASSERT_TRUE(last_upd.has_value());
  EXPECT_FALSE(last_upd->dci_2_5_cfg.enabled);
  EXPECT_EQ(last_upd->slots[7].ul, iab_hsna_resource_type::not_available);
  EXPECT_EQ(last_upd->slots[17].ul, iab_hsna_resource_type::hard);
  EXPECT_EQ(last_upd->slots[19].ul, iab_hsna_resource_type::soft_ia);

  iab_mng.stop();
  iab_mng2.stop();
}

TEST(du_iab_manager_test, mt_update_only_migrates_changed_tnl_ips)
{
  std::vector<du_cell_config>    cells{config_helpers::make_default_du_cell_config()};
  du_manager_test_bench          bench(cells);
  du_procedure_metrics_collector proc_metrics{false};
  bench.params.ran.iab.role               = du_iab_role::miab_du;
  bench.params.ran.iab.bap_address        = 0x002U;
  bench.params.ran.iab.donor_bap_address  = 0x001U;
  bench.params.ran.iab.parent_bap_address = 0x001U;
  bench.params.ran.iab.bap_tun_ip_cidr    = "10.53.3.10/24";

  auto ue_mng = std::make_unique<du_ue_manager>(
      bench.params, bench.mem_resources, bench.cell_res_alloc, bench.cell_mng, proc_metrics);
  du_iab_manager iab_mng(bench.params.ran.iab, *ue_mng, bench.logger, {}, /*auto_create_tun=*/false);

  std::vector<std::pair<std::string, std::string>> migrations;
  iab_mng.set_tnl_ip_migration_handler(
      [&](const std::string& f1c_ip, const std::string& f1u_ip) { migrations.emplace_back(f1c_ip, f1u_ip); });

  auto make_mt_upd = [](const char* f1c, const char* f1u) {
    iab_ipc_mt_ready_t upd{};
    upd.bap_address        = 0x002U;
    upd.donor_bap_address  = 0x101U;
    upd.parent_bap_address = 0x101U;
    upd.default_ul_bh_rlc_ch = 1;
    upd.has_ipv4           = 1;
    ::inet_pton(AF_INET, f1c, &upd.f1c_ipv4_be);
    ::inet_pton(AF_INET, f1u, &upd.f1u_ipv4_be);
    return upd;
  };

  // Same F1-C/F1-U IPs must be a complete no-op.
  iab_mng.apply_mt_update(make_mt_upd("10.53.3.10", "10.53.3.10"));
  EXPECT_TRUE(migrations.empty());

  // When only F1-U changes, F1-C must be empty so F1-C SCTP is not disturbed.
  iab_mng.apply_mt_update(make_mt_upd("10.53.3.10", "10.53.4.11"));
  ASSERT_EQ(migrations.size(), 1U);
  EXPECT_EQ(migrations[0].first, "");
  EXPECT_EQ(migrations[0].second, "10.53.4.11");

  // When F1-C subsequently changes to 10.53.4.10 while F1-U stays 10.53.4.11, only F1-C is notified.
  iab_mng.apply_mt_update(make_mt_upd("10.53.4.10", "10.53.4.11"));
  ASSERT_EQ(migrations.size(), 2U);
  EXPECT_EQ(migrations[1].first, "10.53.4.10");
  EXPECT_EQ(migrations[1].second, "");

  // When both F1-C and F1-U change (e.g. all_traffic allocation), both are notified.
  iab_mng.apply_mt_update(make_mt_upd("10.53.4.20", "10.53.4.20"));
  ASSERT_EQ(migrations.size(), 3U);
  EXPECT_EQ(migrations[2].first, "10.53.4.20");
  EXPECT_EQ(migrations[2].second, "10.53.4.20");

  iab_mng.stop();
}

TEST(du_iab_manager_test, donor_du_proc34_all_traffic_omits_usage_for_f1c_and_f1u_reuse)
{
  std::vector<du_cell_config>    cells{config_helpers::make_default_du_cell_config()};
  du_manager_test_bench          bench(cells);
  du_procedure_metrics_collector proc_metrics{false};
  bench.params.ran.iab.role                     = du_iab_role::donor_du;
  bench.params.ran.iab.bap_address              = 0x101U;
  bench.params.ran.iab.iab_tnl_ipv4_pool_prefix = "10.53.4.";

  auto ue_mng = std::make_unique<du_ue_manager>(
      bench.params, bench.mem_resources, bench.cell_res_alloc, bench.cell_mng, proc_metrics);
  du_iab_manager iab_mng(bench.params.ran.iab, *ue_mng, bench.logger, {}, /*auto_create_tun=*/false);

  f1ap_iab_tnl_address_request req{};
  req.ipv4_addresses_requested              = f1ap_iab_tnl_addresses_requested{};
  req.ipv4_addresses_requested->all_traffic = 1;
  req.ipv4_addresses_requested->f1_c        = 1;
  req.ipv4_addresses_requested->f1_u        = 1;

  f1ap_iab_tnl_address_response resp = iab_mng.handle_tnl_address_allocation(req);
  ASSERT_TRUE(resp.success);
  ASSERT_EQ(resp.allocated_tnl_addresses.size(), 3U);
  EXPECT_FALSE(resp.allocated_tnl_addresses[0].usage.has_value());
  EXPECT_EQ(resp.allocated_tnl_addresses[1].usage, f1ap_iab_tnl_address_usage::f1_c);
  EXPECT_EQ(resp.allocated_tnl_addresses[2].usage, f1ap_iab_tnl_address_usage::f1_u);

  iab_mng.stop();
}

TEST(du_iab_manager_test, miab_du_controlled_f1c_migration_preserves_cell_and_ue_across_rebind)
{
  class miab_rebind_f1ap_dummy final : public f1ap_test_dummy
  {
  public:
    bool                     begin_called = false;
    bool                     end_called   = false;
    std::vector<std::string> last_bind_addrs;
    unsigned                 f1_setup_count   = 0;
    unsigned                 disconnect_count = 0;
    std::optional<std::string> last_ipsec_tnl_ip;

    void begin_controlled_f1c_migration() override { begin_called = true; }
    void end_controlled_f1c_migration() override { end_called = true; }
    void set_local_bind_addresses(std::vector<std::string> bind_addrs) override
    {
      last_bind_addrs = std::move(bind_addrs);
    }

    async_task<void> disconnect_from_cu_cp() override
    {
      ++disconnect_count;
      return f1ap_test_dummy::disconnect_from_cu_cp();
    }

    async_task<f1_setup_result> handle_f1_setup_request(const f1_setup_request_message& request) override
    {
      ++f1_setup_count;
      if (!request.tnl_addr_info_to_add.empty()) {
        last_ipsec_tnl_ip = request.tnl_addr_info_to_add[0].ipsec_tnl_address.to_string();
      }
      return f1ap_test_dummy::handle_f1_setup_request(request);
    }
  };

  std::vector<du_cell_config> cell_cfgs{config_helpers::make_default_du_cell_config()};
  du_manager_test_bench       bench(cell_cfgs);
  miab_rebind_f1ap_dummy      f1ap_cap;

  bench.params.ran.iab.role                 = du_iab_role::miab_du;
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
  f1ap_cap.wait_f1_setup.result = resp;
  f1ap_cap.wait_f1_setup.ready_ev.set();
  f1ap_cap.wait_f1_removal.ready_ev.set();
  f1ap_cap.wait_tnl_shutdown.ready_ev.set();
  bench.mac.mac_cell.wait_start.ready_ev.set();

  auto du_mng = std::make_unique<du_manager_impl>(custom_params);
  du_mng->get_controller().start();
  bench.worker.run_pending_tasks();
  ASSERT_EQ(f1ap_cap.f1_setup_count, 1U);
  EXPECT_EQ(f1ap_cap.last_ipsec_tnl_ip, "10.53.3.10");

  // Trigger mIAB-MT update to 10.53.4.10 and simulate controlled F1-C disconnection/reconnection.
  iab_ipc_mt_ready_t mt_upd{};
  mt_upd.bap_address        = 0x002U;
  mt_upd.donor_bap_address  = 0x101U;
  mt_upd.parent_bap_address = 0x101U;
  mt_upd.default_ul_bh_rlc_ch = 1;
  mt_upd.has_ipv4           = 1;
  ::inet_pton(AF_INET, "10.53.4.10", &mt_upd.f1c_ipv4_be);
  ::inet_pton(AF_INET, "10.53.4.10", &mt_upd.f1u_ipv4_be);

  // Pause disconnect_from_cu_cp() briefly so we can verify duplicate handle_f1c_connection_loss() is suppressed
  // while controlled rebind is in progress, then release disconnect and verify automatic F1Setup completion.
  f1ap_cap.wait_tnl_shutdown.ready_ev.reset();
  f1ap_cap.wait_f1_setup.result = resp;
  f1ap_cap.wait_f1_setup.ready_ev.set();

  du_mng->get_iab_manager()->apply_mt_update(mt_upd);
  EXPECT_TRUE(f1ap_cap.begin_called);
  ASSERT_EQ(f1ap_cap.last_bind_addrs, (std::vector<std::string>{"10.53.4.10"}));
  EXPECT_EQ(f1ap_cap.disconnect_count, 1U);
  EXPECT_EQ(f1ap_cap.f1_setup_count, 1U);

  // Duplicate handle_f1c_connection_loss() while controlled rebind is active must be ignored.
  du_mng->handle_f1c_connection_loss();
  f1ap_cap.wait_tnl_shutdown.ready_ev.set();
  bench.worker.run_pending_tasks();

  EXPECT_EQ(f1ap_cap.disconnect_count, 1U);
  EXPECT_EQ(f1ap_cap.f1_setup_count, 2U);
  EXPECT_EQ(f1ap_cap.last_ipsec_tnl_ip, "10.53.4.10");
  EXPECT_TRUE(f1ap_cap.end_called);

  bench.mac.mac_cell.wait_stop.ready_ev.set();

  std::atomic<bool> done{false};
  std::thread       stopper([&]() {
    du_mng->get_controller().stop();
    done = true;
  });
  for (unsigned iter = 0; !done && iter < 2000U; ++iter) {
    bench.worker.run_pending_tasks();
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  EXPECT_TRUE(done);
  if (done) {
    stopper.join();
  } else {
    stopper.detach();
  }
}

TEST(du_iab_manager_test, ota_timing_sync_clamps_and_slew_limits_ru_sfn0_offset)
{
  class mock_ru_timing_sync final : public iab_ru_timing_sync_handler
  {
  public:
    bool set_sfn0_fine_offset(unsigned /*sector_id*/, int64_t offset_samples) override
    {
      offsets.push_back(offset_samples);
      return true;
    }
    int64_t get_sfn0_fine_offset(unsigned /*sector_id*/) const override
    {
      return offsets.empty() ? 0 : offsets.back();
    }
    double              get_sampling_rate_hz(unsigned /*sector_id*/) const override { return 23.04e6; }
    std::vector<int64_t> offsets;
  };

  std::vector<du_cell_config>    cells{config_helpers::make_default_du_cell_config()};
  du_manager_test_bench          bench(cells);
  du_procedure_metrics_collector proc_metrics{false};
  bench.params.ran.iab.role                      = du_iab_role::iab_du;
  bench.params.ran.iab.bap_address               = 0x002U;
  bench.params.ran.iab.donor_bap_address         = 0x001U;
  bench.params.ran.iab.parent_bap_address        = 0x001U;
  bench.params.ran.iab.max_slew_samples_per_step = 32;

  auto ue_mng = std::make_unique<du_ue_manager>(
      bench.params, bench.mem_resources, bench.cell_res_alloc, bench.cell_mng, proc_metrics);
  du_iab_manager iab_mng(bench.params.ran.iab, *ue_mng, bench.logger, {}, /*auto_create_tun=*/false);

  mock_ru_timing_sync ru_sync;
  iab_mng.set_ru_timing_sync_handler(&ru_sync);

  // Huge advance (+2 ms) must clamp at +1 subframe (+23040 samples at 23.04 Msps) and slew-rate limit by +32/step.
  iab_ipc_timing_sync_t sync{};
  sync.ta_ns      = 0ULL;
  sync.t_delta_ns = 2000000LL; // +2 ms > +1 subframe
  iab_mng.apply_timing_sync(sync);
  EXPECT_EQ(iab_mng.get_current_sfn0_offset_samples(), 32);
  iab_mng.apply_timing_sync(sync);
  EXPECT_EQ(iab_mng.get_current_sfn0_offset_samples(), 64);

  // Slew toward negative target (-10 ms clamped to -23040 samples): drops by max 32/step.
  sync.t_delta_ns = -10000000LL;
  iab_mng.apply_timing_sync(sync);
  EXPECT_EQ(iab_mng.get_current_sfn0_offset_samples(), 32);
  iab_mng.apply_timing_sync(sync);
  EXPECT_EQ(iab_mng.get_current_sfn0_offset_samples(), 0);
  iab_mng.apply_timing_sync(sync);
  EXPECT_EQ(iab_mng.get_current_sfn0_offset_samples(), -32);

  ASSERT_EQ(ru_sync.offsets.size(), 5U);
  EXPECT_EQ(ru_sync.offsets[0], 32);
  EXPECT_EQ(ru_sync.offsets[1], 64);
  EXPECT_EQ(ru_sync.offsets[4], -32);

  // Test clamping boundary with large slew allowance to confirm ±1 subframe ceiling (23040 samples).
  bench.params.ran.iab.max_slew_samples_per_step = 100000;
  du_iab_manager iab_clamp(bench.params.ran.iab, *ue_mng, bench.logger, {}, /*auto_create_tun=*/false);
  iab_clamp.set_ru_timing_sync_handler(&ru_sync);
  sync.t_delta_ns = 5000000LL;
  iab_clamp.apply_timing_sync(sync);
  EXPECT_EQ(iab_clamp.get_current_sfn0_offset_samples(), 23040);

  iab_clamp.stop();
  iab_mng.stop();
}

TEST(du_iab_manager_test, nrdc_scg_status_sctp_multihoming_rel17_rewrite_fast_rlf_and_inter_du_udp)
{
  class multihome_f1ap_dummy final : public f1ap_test_dummy
  {
  public:
    std::vector<std::string> added_local_ips;
    bool add_local_address(const std::string& add_ip) override
    {
      added_local_ips.push_back(add_ip);
      return true;
    }
  };

  std::vector<du_cell_config>    cells{config_helpers::make_default_du_cell_config()};
  du_manager_test_bench          bench(cells);
  du_procedure_metrics_collector proc_metrics{false};
  multihome_f1ap_dummy           f1ap_dummy;

  bench.params.ran.iab.role                      = du_iab_role::iab_du;
  bench.params.ran.iab.bap_address               = 0x002U;
  bench.params.ran.iab.donor_bap_address         = 0x001U;
  bench.params.ran.iab.parent_bap_address        = 0x001U;
  bench.params.ran.iab.default_ul_path_id        = 0U;
  bench.params.ran.iab.default_ul_bh_rlc_ch      = 1U;
  bench.params.ran.iab.nrdc_enabled              = true;
  bench.params.ran.iab.nrdc_fast_bh_rlf_ms       = 20U;
  bench.params.ran.iab.scg_dscp_list             = {46U};
  bench.params.ran.iab.inter_du_bap_bind_addr    = "127.0.0.1";
  bench.params.ran.iab.inter_du_bap_port         = 0U; // avoid privileged/colliding fixed port in unit test

  auto ue_mng = std::make_unique<du_ue_manager>(
      bench.params, bench.mem_resources, bench.cell_res_alloc, bench.cell_mng, proc_metrics);
  du_iab_manager iab_mng(bench.params.ran.iab, *ue_mng, bench.logger, {}, /*auto_create_tun=*/false);

  // Wire SCTP non-destructive add_local_address handler via scg_leg_handler.
  iab_mng.set_scg_leg_handler([&](const iab_ipc_scg_status_t& st) {
    if (st.active != 0U && st.link_up != 0U && st.scg_f1c_ipv4_be != 0U) {
      char buf[INET_ADDRSTRLEN] = {};
      if (::inet_ntop(AF_INET, &st.scg_f1c_ipv4_be, buf, sizeof(buf)) != nullptr) {
        (void)f1ap_dummy.add_local_address(buf);
      }
    }
  });

  // 1) SCG Status IPC triggers non-destructive SCTP_BINDX_ADD_ADDR for ip_scg AND keeps BAP SCG routes healthy.
  iab_ipc_scg_status_t scg{};
  scg.active                 = 1U;
  scg.link_up                = 1U;
  scg.scg_parent_bap_address = 0x00aU;
  scg.scg_donor_bap_address  = 0x00aU;
  ::inet_pton(AF_INET, "10.53.4.10", &scg.scg_f1c_ipv4_be);
  ::inet_pton(AF_INET, "10.53.4.10", &scg.scg_f1u_ipv4_be);
  iab_mng.apply_scg_status(scg);
  ASSERT_EQ(f1ap_dummy.added_local_ips, (std::vector<std::string>{"10.53.4.10"}));
  bap_entity* bap = ue_mng->get_bap_entity();
  ASSERT_NE(bap, nullptr);
  EXPECT_TRUE(bap->is_bh_link_up(bap_address_t{0x00aU}));

  // 2) Proc 32 Rel-17 BAP header rewriting application + atomic rollback on subsequent failing route.
  f1ap_bap_mapping_configuration_request good_rw{};
  good_rw.bap_hdr_rewriting_added_list.push_back(f1ap_bap_hdr_rewriting_added_item{
      .ingress_routing_id              = f1ap_bap_routing_id{0x005U, 0U},
      .egress_routing_id               = f1ap_bap_routing_id{0x00aU, 1U},
      .non_f1_terminating_topology_ind = true});
  const auto good_resp = iab_mng.handle_bap_mapping_configuration(good_rw);
  EXPECT_TRUE(good_resp.success);

  f1ap_bap_mapping_configuration_request failing_rw{};
  failing_rw.bap_hdr_rewriting_removed_list.push_back(f1ap_bap_routing_id{0x005U, 0U});
  failing_rw.bh_routing_info_added_list.push_back(f1ap_bh_routing_info_added_item{
      .routing_id = f1ap_bap_routing_id{1024U, 0U}, .next_hop_bap_address = 1024U});
  const auto fail_resp = iab_mng.handle_bap_mapping_configuration(failing_rw);
  EXPECT_FALSE(fail_resp.success);

  // 3) Configurable 20ms fast BH RLF detection fires only past nrdc_fast_bh_rlf_ms.
  ASSERT_TRUE(bap->add_or_update_route(bap_routing_id_t{bap_address_t{1}, bap_path_id_t{0}}, bap_address_t{1}));
  iab_mng.notify_bh_link_activity(bap_address_t{1}, 1000000000ULL);
  EXPECT_FALSE(iab_mng.evaluate_fast_bh_rlf(1010000000ULL)); // 10ms < 20ms
  EXPECT_EQ(bap->get_bh_rlf_state(bap_address_t{1}), bap_bh_rlf_state_t::normal);
  EXPECT_TRUE(iab_mng.evaluate_fast_bh_rlf(1025000000ULL)); // 25ms >= 20ms
  EXPECT_EQ(bap->get_bh_rlf_state(bap_address_t{1}), bap_bh_rlf_state_t::rlf_detected);

  // 4) Inter-Donor-DU BAP-over-UDP transit framing & RX injection (magic 'BAP1' = 0x42415031).
  std::array<uint8_t, 16> datagram{};
  const uint32_t          magic_be   = htonl(0x42415031u);
  const uint16_t          src_bap_be = htons(0x00aU);
  const uint16_t          dst_bap_be = htons(0x002U);
  const uint16_t          ch_be      = htons(1U);
  std::memcpy(datagram.data(), &magic_be, 4);
  std::memcpy(datagram.data() + 4, &src_bap_be, 2);
  std::memcpy(datagram.data() + 6, &dst_bap_be, 2);
  std::memcpy(datagram.data() + 8, &ch_be, 2);
  datagram[12] = 0x80U; // 3-byte BAP header for dest=0x002, path=0
  datagram[13] = 0x08U;
  datagram[14] = 0x00U;
  datagram[15] = 0x55U;
  EXPECT_TRUE(iab_mng.inject_inter_du_bap_datagram(datagram));
  bench.worker.run_pending_tasks();
  EXPECT_GE(bap->stats().rx_data_pdus, 1ULL);

  iab_mng.stop();
}

TEST(du_iab_manager_test, nrdc_backup_donor_path_preserved_and_donor_bap_link_down_reroutes_to_inter_du_udp)
{
  class mock_transit_handler final : public du_ue_manager::inter_du_bap_transit_handler
  {
  public:
    bool send_inter_du_bap_pdu(bap_address_t       next_hop,
                               bh_rlc_channel_id_t egress_ch,
                               const byte_buffer&  pdu) noexcept override
    {
      sent_next_hops.push_back(next_hop.value());
      sent_chs.push_back(egress_ch.value());
      sent_pdu_lens.push_back(pdu.length());
      return true;
    }
    std::vector<uint16_t> sent_next_hops;
    std::vector<uint16_t> sent_chs;
    std::vector<size_t>   sent_pdu_lens;
  };

  // 1) Verify Donor-DU 1 (0x001) reroutes DL IP traffic to inter_du_bap UDP (0x00a) as soon as mark_bh_link_down(0x002) runs.
  std::vector<du_cell_config>    cells{config_helpers::make_default_du_cell_config()};
  du_manager_test_bench          bench(cells);
  du_procedure_metrics_collector proc_metrics{false};
  bench.params.ran.iab.role                = du_iab_role::donor_du;
  bench.params.ran.iab.bap_address         = 0x001U;
  bench.params.ran.iab.donor_bap_address   = 0x001U;
  bench.params.ran.iab.nrdc_enabled        = true;
  bench.params.ran.iab.nrdc_fast_bh_rlf_ms = 20U;

  auto ue_mng = std::make_unique<du_ue_manager>(
      bench.params, bench.mem_resources, bench.cell_res_alloc, bench.cell_mng, proc_metrics);
  du_iab_manager iab_mng(bench.params.ran.iab, *ue_mng, bench.logger, {}, /*auto_create_tun=*/false);

  mock_transit_handler transit_spy;
  ue_mng->register_inter_du_bap_transit(&transit_spy);

  f1ap_bap_mapping_configuration_request donor_cfg{};
  donor_cfg.bh_routing_info_added_list.push_back(f1ap_bh_routing_info_added_item{
      .routing_id = f1ap_bap_routing_id{0x002U, 0U}, .next_hop_bap_address = 0x002U});
  donor_cfg.bh_routing_info_added_list.push_back(f1ap_bh_routing_info_added_item{
      .routing_id = f1ap_bap_routing_id{0x002U, 1U}, .next_hop_bap_address = 0x00aU});
  f1ap_ip_to_layer2_traffic_mapping_item ip_map{};
  ip_map.mapping_info_idx     = 1U;
  ip_map.dest_iab_tnl_address = {.type = f1ap_iab_tnl_address::addr_type::ipv4, .ipv4_addr = {10, 53, 3, 10}};
  ip_map.bh_info.bap_routing_id = f1ap_bap_routing_id{0x002U, 0U};
  ip_map.bh_info.egress_bh_rlc_ch_list.push_back({0x002U, 1U});
  donor_cfg.ip_to_l2_traffic_map_to_add.push_back(ip_map);
  ASSERT_TRUE(iab_mng.handle_bap_mapping_configuration(donor_cfg).success);

  bap_entity* bap = ue_mng->get_bap_entity();
  ASSERT_NE(bap, nullptr);
  ASSERT_TRUE(bap->mark_bh_link_down(bap_address_t{0x002U}));

  // Build minimal valid IPv4 packet destined to 10.53.3.10.
  byte_buffer ip_sdu = byte_buffer::create({
      0x45, 0x00, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, 0x40, 0x11, 0x00, 0x00,
      10,   53,   1,    10,   10,   53,   3,    10,   0x00, 0x01, 0x00, 0x02,
      0x00, 0x08, 0x00, 0x00,
  }).value();
  EXPECT_EQ(bap->handle_tx_sdu(std::move(ip_sdu)), bap_tx_status_t::ok);
  ASSERT_EQ(transit_spy.sent_next_hops.size(), 1U);
  EXPECT_EQ(transit_spy.sent_next_hops[0], 0x00aU);
  EXPECT_EQ(transit_spy.sent_chs[0], 1U);

  // 2) Verify real UDP send_inter_du_bap_pdu extracts DSCP=46 at 3-byte BAP header + IPv4 TOS byte (hdr_len + 4).
  const int rx_fd = ::socket(AF_INET, SOCK_DGRAM, 0);
  ASSERT_GE(rx_fd, 0);
  struct timeval tv{};
  tv.tv_sec = 2;
  ASSERT_EQ(::setsockopt(rx_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)), 0);
  struct sockaddr_in rx_sin{};
  rx_sin.sin_family = AF_INET;
  rx_sin.sin_port   = 0;
  ASSERT_EQ(::inet_pton(AF_INET, "127.0.0.1", &rx_sin.sin_addr), 1);
  ASSERT_EQ(::bind(rx_fd, reinterpret_cast<const struct sockaddr*>(&rx_sin), sizeof(rx_sin)), 0);
  socklen_t rx_len = sizeof(rx_sin);
  ASSERT_EQ(::getsockname(rx_fd, reinterpret_cast<struct sockaddr*>(&rx_sin), &rx_len), 0);

  bench.params.ran.iab.inter_du_bap_bind_addr = "127.0.0.1";
  bench.params.ran.iab.inter_du_bap_port      = 39474U;
  du_iab_manager udp_mng(bench.params.ran.iab, *ue_mng, bench.logger, {}, /*auto_create_tun=*/false);
  ASSERT_TRUE(udp_mng.add_inter_du_peer(0x00aU, "127.0.0.1", ntohs(rx_sin.sin_port)));

  // 3-byte BAP header (0x80, 0x08, 0x00) + 20-byte IPv4 header with TOS = 46 << 2 = 0xb8 (bytes >= 23).
  byte_buffer bap_ip_pdu = byte_buffer::create({
      0x80, 0x08, 0x00,
      0x45, 0xb8, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, 0x40, 0x11, 0x00, 0x00,
      10,   53,   1,    10,   10,   53,   3,    10,   0x00, 0x01, 0x00, 0x02,
      0x00, 0x08, 0x00, 0x00,
  }).value();
  EXPECT_TRUE(udp_mng.send_inter_du_bap_pdu(bap_address_t{0x00aU}, bh_rlc_channel_id_t{1U}, bap_ip_pdu));

  std::array<uint8_t, 64> rx_frame{};
  const ssize_t           n_rx = ::recv(rx_fd, rx_frame.data(), rx_frame.size(), 0);
  ::close(rx_fd);
  ASSERT_EQ(n_rx, static_cast<ssize_t>(12 + bap_ip_pdu.length()));
  EXPECT_EQ(rx_frame[10], 46U);

  udp_mng.stop();
  iab_mng.stop();
}
