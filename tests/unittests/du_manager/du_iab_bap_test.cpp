// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "du_manager_test_helpers.h"
#include "lib/du/du_high/adapters/f1ap_adapters.h"
#include "lib/du/du_high/du_manager/du_manager_impl.h"
#include "lib/du/du_high/iab/du_bap_tun_bridge.h"
#include "lib/du/du_high/iab/du_iab_manager.h"
#include "ocudu/bap/bap_pdu.h"
#include "ocudu/du/du_cell_config_helpers.h"
#include "ocudu/support/async/async_test_utils.h"
#include "ocudu/support/executors/task_worker.h"
#include <atomic>
#include <chrono>
#include <gtest/gtest.h>
#include <mutex>
#include <thread>
#include <vector>

using namespace ocudu;
using namespace odu;

namespace {

template <typename T>
T run_sync_task(async_task<T> task)
{
  lazy_task_launcher<T> launcher(task);
  EXPECT_TRUE(launcher.ready());
  return std::move(launcher.result).value();
}

class capturing_f1ap_dummy final : public f1ap_test_dummy
{
public:
  bool                                              f1_setup_seen = false;
  std::optional<uint16_t>                           last_f1_setup_bap_address;
  std::vector<f1ap_transport_up_layer_address_info> last_f1_setup_tnl_addr_info;

  async_task<f1_setup_result> handle_f1_setup_request(const f1_setup_request_message& request) override
  {
    f1_setup_seen               = true;
    last_f1_setup_bap_address   = request.bap_address;
    last_f1_setup_tnl_addr_info = request.tnl_addr_info_to_add;
    return f1ap_test_dummy::handle_f1_setup_request(request);
  }
};

class loopback_tun_io final : public du_bap_tun_io
{
public:
  int write_packet(span<const uint8_t> pkt) override
  {
    if (stopped.load(std::memory_order_acquire)) {
      return -1;
    }
    std::lock_guard<std::mutex> lock(mtx);
    written_packets.emplace_back(pkt.begin(), pkt.end());
    return static_cast<int>(pkt.size());
  }

  void start_reader(unique_function<void(byte_buffer)> on_rx_ip_pkt) override
  {
    std::lock_guard<std::mutex> lock(mtx);
    reader_cb = std::move(on_rx_ip_pkt);
    started.store(true, std::memory_order_release);
  }

  void stop() override { stopped.store(true, std::memory_order_release); }

  void inject_dl_packet(span<const uint8_t> pkt)
  {
    if (stopped.load(std::memory_order_acquire)) {
      return;
    }
    if (auto bb = byte_buffer::create(pkt); bb.has_value()) {
      std::lock_guard<std::mutex> lock(mtx);
      if (!reader_cb.is_empty() && !stopped.load(std::memory_order_acquire)) {
        reader_cb(std::move(bb.value()));
      }
    }
  }

  std::vector<std::vector<uint8_t>> take_written_packets()
  {
    std::lock_guard<std::mutex> lock(mtx);
    return std::move(written_packets);
  }

  size_t written_count() const
  {
    std::lock_guard<std::mutex> lock(mtx);
    return written_packets.size();
  }

  std::atomic<bool> started{false};
  std::atomic<bool> stopped{false};

private:
  mutable std::mutex                mtx;
  unique_function<void(byte_buffer)> reader_cb;
  std::vector<std::vector<uint8_t>> written_packets;
};

std::vector<uint8_t> make_ipv4_udp_packet(std::array<uint8_t, 4> src_ip,
                                          std::array<uint8_t, 4> dst_ip,
                                          uint16_t               src_port,
                                          uint16_t               dst_port,
                                          span<const uint8_t>    payload)
{
  const uint16_t       udp_len   = static_cast<uint16_t>(8U + payload.size());
  const uint16_t       total_len = static_cast<uint16_t>(20U + udp_len);
  std::vector<uint8_t> pkt(total_len, 0);
  pkt[0]  = 0x45;
  pkt[1]  = 0x00;
  pkt[2]  = static_cast<uint8_t>((total_len >> 8U) & 0xffU);
  pkt[3]  = static_cast<uint8_t>(total_len & 0xffU);
  pkt[8]  = 64;
  pkt[9]  = 17; // UDP
  pkt[12] = src_ip[0];
  pkt[13] = src_ip[1];
  pkt[14] = src_ip[2];
  pkt[15] = src_ip[3];
  pkt[16] = dst_ip[0];
  pkt[17] = dst_ip[1];
  pkt[18] = dst_ip[2];
  pkt[19] = dst_ip[3];
  pkt[20] = static_cast<uint8_t>((src_port >> 8U) & 0xffU);
  pkt[21] = static_cast<uint8_t>(src_port & 0xffU);
  pkt[22] = static_cast<uint8_t>((dst_port >> 8U) & 0xffU);
  pkt[23] = static_cast<uint8_t>(dst_port & 0xffU);
  pkt[24] = static_cast<uint8_t>((udp_len >> 8U) & 0xffU);
  pkt[25] = static_cast<uint8_t>(udp_len & 0xffU);
  std::copy(payload.begin(), payload.end(), pkt.begin() + 28);
  return pkt;
}

class donor_du_test_harness
{
public:
  explicit donor_du_test_harness(du_iab_role role) :
    cells({config_helpers::make_default_du_cell_config()}),
    bench(cells),
    f1ap_adapter(timer_factory{bench.timers, bench.du_mng_exec})
  {
    bench.params.ran.iab.role                     = role;
    bench.params.ran.iab.bap_address              = 0x001;
    bench.params.ran.iab.bap_tun_ifname           = "ocudubap0";
    bench.params.ran.iab.bap_tun_ip_cidr          = "10.53.3.1/24";
    bench.params.ran.iab.iab_tnl_ipv4_pool_prefix = "10.53.3.";

    // Construct fresh du_manager_params referencing capturing_f1ap while reusing bench resources.
    du_manager_params custom_params{
        bench.params.ran,
        bench.params.services,
        {capturing_f1ap,
         capturing_f1ap,
         capturing_f1ap,
         nullptr,
         false,
         std::chrono::milliseconds{3000}},
        bench.params.f1u,
        {bench.mac,
         capturing_f1ap,
         capturing_f1ap,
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

    du_mng = std::make_unique<du_manager_impl>(custom_params);
    f1ap_adapter.connect(du_mng->get_f1ap_event_handler());

    capturing_f1ap.wait_f1_setup.result.value().cells_to_activate.resize(cells.size());
    for (unsigned i = 0; i != cells.size(); ++i) {
      capturing_f1ap.wait_f1_setup.result.value().cells_to_activate[i].cgi = cells[i].nr_cgi;
    }
    capturing_f1ap.wait_f1_setup.ready_ev.set();
    capturing_f1ap.wait_f1_removal.ready_ev.set();
    bench.mac.mac_cell.wait_start.ready_ev.set();
    bench.mac.mac_cell.wait_stop.ready_ev.set();

    du_mng->get_controller().start();
  }

  ~donor_du_test_harness()
  {
    std::atomic<bool> done{false};
    stop_worker.push_task_blocking([this, &done]() {
      du_mng->get_controller().stop();
      done = true;
    });
    while (!done) {
      bench.worker.run_pending_tasks();
      std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }
    stop_worker.wait_pending_tasks();
  }

  loopback_tun_io* install_loopback_tun()
  {
    auto io  = std::make_unique<loopback_tun_io>();
    auto* p  = io.get();
    EXPECT_NE(du_mng->get_iab_manager(), nullptr);
    EXPECT_TRUE(du_mng->get_iab_manager()->install_tun_io(std::move(io)));
    return p;
  }

  du_ue_index_t create_and_configure_bh_ue(uint16_t child_bap_addr, uint16_t bh_ch_id)
  {
    capturing_f1ap.next_ue_create_response.result = true;
    capturing_f1ap.next_ue_create_response.f1ap_ue_id = int_to_gnb_du_ue_f1ap_id(next_f1ap_id++);
    const du_ue_index_t ue_idx = du_mng->find_unused_du_ue_index();
    capturing_f1ap.f1ap_ues.emplace(ue_idx);
    capturing_f1ap.f1ap_ues[ue_idx].f1c_bearers.emplace(srb_id_t::srb0);
    capturing_f1ap.f1ap_ues[ue_idx].f1c_bearers.emplace(srb_id_t::srb1);
    capturing_f1ap.next_ue_create_response.f1c_bearers_added = {
        &capturing_f1ap.f1ap_ues[ue_idx].f1c_bearers[srb_id_t::srb0],
        &capturing_f1ap.f1ap_ues[ue_idx].f1c_bearers[srb_id_t::srb1]};

    f1ap_ue_context_creation_request create_req{};
    create_req.ue_index    = ue_idx;
    create_req.pcell_index = to_du_cell_index(0);

    bench.mac.wait_ue_create.result.ue_index        = ue_idx;
    bench.mac.wait_ue_create.result.cell_index      = to_du_cell_index(0);
    bench.mac.wait_ue_create.result.allocated_crnti = to_rnti(0x4601 + to_underlying(ue_idx));
    bench.mac.wait_ue_create.ready_ev.set();

    auto                   create_t = du_mng->handle_ue_context_creation(create_req);
    lazy_task_launcher     create_l{create_t};
    bench.worker.run_pending_tasks();
    EXPECT_TRUE(create_l.ready());
    EXPECT_TRUE(create_l.result.value().result);

    f1ap_ue_context_update_request upd_req{};
    upd_req.ue_index        = ue_idx;
    upd_req.cfg_bap_address = child_bap_addr;
    f1ap_bh_ch_to_setup bh_ch;
    bh_ch.bh_rlc_ch_id = bh_ch_id;
    bh_ch.mode         = rlc_mode::am;
    upd_req.bh_chs_to_setup.push_back(bh_ch);

    bench.mac.wait_ue_reconf.result.ue_index = ue_idx;
    bench.mac.wait_ue_reconf.result.result   = true;
    bench.mac.wait_ue_reconf.ready_ev.set();

    auto               upd_t = du_mng->handle_ue_context_update(upd_req);
    lazy_task_launcher upd_l{upd_t};
    bench.worker.run_pending_tasks();
    EXPECT_TRUE(upd_l.ready());
    EXPECT_TRUE(upd_l.result.value().result);
    return ue_idx;
  }

  std::vector<du_cell_config>      cells;
  du_manager_test_bench            bench;
  capturing_f1ap_dummy             capturing_f1ap;
  task_worker                      stop_worker{"iab_stop_worker", 16};
  std::unique_ptr<du_manager_impl> du_mng;
  f1ap_du_configurator_adapter     f1ap_adapter;
  uint64_t                         next_f1ap_id = 0;
};

} // namespace

TEST(du_iab_bap_test, donor_du_f1_setup_carries_bap_and_tnl_ip_while_access_du_omits_them)
{
  {
    donor_du_test_harness donor(du_iab_role::donor_du);
    ASSERT_NE(donor.du_mng->get_iab_manager(), nullptr);
    ASSERT_TRUE(donor.capturing_f1ap.f1_setup_seen);
    EXPECT_EQ(donor.capturing_f1ap.last_f1_setup_bap_address, std::optional<uint16_t>{0x001U});
    ASSERT_EQ(donor.capturing_f1ap.last_f1_setup_tnl_addr_info.size(), 1U);
    EXPECT_EQ(donor.capturing_f1ap.last_f1_setup_tnl_addr_info[0].ipsec_tnl_address,
              transport_layer_address::create_from_string("10.53.3.1"));
    EXPECT_TRUE(donor.capturing_f1ap.last_f1_setup_tnl_addr_info[0].gtp_tnl_addresses.empty());
  }

  {
    donor_du_test_harness access(du_iab_role::access_du);
    EXPECT_EQ(access.du_mng->get_iab_manager(), nullptr);
    ASSERT_TRUE(access.capturing_f1ap.f1_setup_seen);
    EXPECT_FALSE(access.capturing_f1ap.last_f1_setup_bap_address.has_value());
    EXPECT_TRUE(access.capturing_f1ap.last_f1_setup_tnl_addr_info.empty());
  }
}

TEST(du_iab_bap_test, linux_tun_io_fails_gracefully_on_invalid_input)
{
  ocudulog::init();
  auto& logger = ocudulog::fetch_basic_logger("TEST");
  EXPECT_EQ(create_linux_tun_io("ocudubap0", "not_a_cidr", logger), nullptr);
}

TEST(du_iab_bap_test, proc34_excludes_donor_tun_address_and_recycles_removed_addresses)
{
  donor_du_test_harness harness(du_iab_role::donor_du);

  f1ap_iab_tnl_address_request req{};
  req.ipv4_addresses_requested               = f1ap_iab_tnl_addresses_requested{};
  req.ipv4_addresses_requested->all_traffic  = 253; // Exhaust entire [2..254] pool (excluding .1) to force wraparound past .1.
  const auto resp1 = run_sync_task(harness.f1ap_adapter.request_iab_tnl_address_allocation(req));
  ASSERT_TRUE(resp1.success);
  ASSERT_EQ(resp1.allocated_tnl_addresses.size(), 253U);

  for (const auto& addr : resp1.allocated_tnl_addresses) {
    ASSERT_EQ(addr.type, f1ap_iab_tnl_address::addr_type::ipv4);
    EXPECT_NE(addr.ipv4_addr, (std::array<uint8_t, 4>{10, 53, 3, 1}));
  }

  // Remove the first address and verify it can be re-allocated cleanly while .1 remains reserved.
  f1ap_iab_tnl_address_request rem_req{};
  rem_req.tnl_addresses_to_remove.push_back(resp1.allocated_tnl_addresses.front());
  rem_req.ipv4_addresses_requested               = f1ap_iab_tnl_addresses_requested{};
  rem_req.ipv4_addresses_requested->all_traffic  = 1;
  const auto resp2 = run_sync_task(harness.f1ap_adapter.request_iab_tnl_address_allocation(rem_req));
  ASSERT_TRUE(resp2.success);
  ASSERT_EQ(resp2.allocated_tnl_addresses.size(), 1U);
  EXPECT_EQ(resp2.allocated_tnl_addresses[0].ipv4_addr, resp1.allocated_tnl_addresses.front().ipv4_addr);
}

TEST(du_iab_bap_test, proc32_proc35_dl_tun_to_bh_rlc_and_ul_bap_to_tun_adaptation)
{
  donor_du_test_harness harness(du_iab_role::donor_du);
  loopback_tun_io*      tun = harness.install_loopback_tun();
  ASSERT_TRUE(tun->started.load());

  const du_ue_index_t ue_idx = harness.create_and_configure_bh_ue(/*child_bap_addr=*/2U, /*bh_ch_id=*/1U);
  du_ue*              ue     = harness.du_mng->get_ue_manager().find_ue(ue_idx);
  ASSERT_NE(ue, nullptr);
  du_ue_bh_rlc_ch* bh_ch = ue->bearers.find_bh_rlc_ch(bh_rlc_channel_id_t{1});
  ASSERT_NE(bh_ch, nullptr);

  // 1. F1AP Proc 32 (via f1ap_du_configurator_adapter): add route + IP-to-L2 map + transit map.
  f1ap_bap_mapping_configuration_request proc32{};
  proc32.bh_routing_info_added_list.push_back(
      f1ap_bh_routing_info_added_item{f1ap_bap_routing_id{2U, 0U}, 2U, false});

  f1ap_ip_to_layer2_traffic_mapping_item ip_item{};
  ip_item.mapping_info_idx                  = 42U;
  ip_item.dest_iab_tnl_address.type         = f1ap_iab_tnl_address::addr_type::ipv4;
  ip_item.dest_iab_tnl_address.ipv4_addr    = {10, 53, 3, 10};
  ip_item.bh_info.bap_routing_id            = f1ap_bap_routing_id{2U, 0U};
  ip_item.bh_info.egress_bh_rlc_ch_list.push_back(f1ap_egress_bh_rlc_ch_item{2U, 1U});
  proc32.ip_to_l2_traffic_map_to_add.push_back(ip_item);

  f1ap_bap_layer_bh_rlc_ch_mapping_item transit_item{};
  transit_item.mapping_info_idx      = 7U;
  transit_item.prior_hop_bap_address = 2U;
  transit_item.ingress_bh_rlc_ch_id  = 1U;
  transit_item.next_hop_bap_address  = 3U;
  transit_item.egress_bh_rlc_ch_id   = 1U;
  proc32.bap_layer_bh_rlc_map_to_add.push_back(transit_item);

  EXPECT_TRUE(run_sync_task(harness.f1ap_adapter.request_bap_mapping_configuration(proc32)).success);

  bap_entity* bap = harness.du_mng->get_ue_manager().get_bap_entity();
  ASSERT_NE(bap, nullptr);
  EXPECT_EQ(bap->config().role, bap_node_role_t::donor_du);
  EXPECT_EQ(bap->transit_map().num_entries(), 1U);

  // 2. DL: Inject IPv4 UDP packet into TUN -> BAP encapsulates -> UE ctrl_executor -> BH-RLC TX -> MAC TX builder.
  const std::array<uint8_t, 5> dl_payload = {'H', 'E', 'L', 'L', 'O'};
  const std::vector<uint8_t>   dl_pkt =
      make_ipv4_udp_packet({10, 53, 3, 1}, {10, 53, 3, 10}, 5000, 6000, dl_payload);
  tun->inject_dl_packet(dl_pkt);
  harness.bench.worker.run_pending_tasks();

  EXPECT_EQ(bap->stats().tx_data_pdus, 1U);
  std::vector<uint8_t> mac_sdu_buf(256);
  const size_t         mac_len = bh_ch->connector.mac_tx_sdu_notifier.on_new_tx_sdu(mac_sdu_buf);
  ASSERT_GT(mac_len, dl_pkt.size());
  // Verify the BAP-encapsulated payload contains the exact IPv4 packet bytes at the tail.
  const span<const uint8_t> mac_span{mac_sdu_buf.data(), mac_len};
  auto it = std::search(mac_span.begin(), mac_span.end(), dl_pkt.begin(), dl_pkt.end());
  EXPECT_NE(it, mac_span.end());

  // 3. UL: Inject BAP Data PDU destined to Donor-DU (0x001) -> stripped -> written to TUN write_packet().
  const std::array<uint8_t, 4> ul_payload = {'P', 'O', 'N', 'G'};
  const std::vector<uint8_t>   ul_pkt =
      make_ipv4_udp_packet({10, 53, 3, 10}, {10, 53, 3, 1}, 6000, 5000, ul_payload);
  byte_buffer ul_pdu = byte_buffer::create(ul_pkt).value();
  ASSERT_TRUE(prepend_bap_data_header(ul_pdu, bap_data_header_t{bap_routing_id_t{bap_address_t{1}, bap_path_id_t{0}}})
                  .has_value());

  bap->handle_rx_pdu(bap_address_t{2}, bh_rlc_channel_id_t{1}, std::move(ul_pdu));
  EXPECT_EQ(bap->stats().rx_local_sdus, 1U);
  const auto written = tun->take_written_packets();
  ASSERT_EQ(written.size(), 1U);
  EXPECT_EQ(written[0], ul_pkt);

  // Invalid non-IP UL payload is dropped cleanly before TUN write.
  byte_buffer bad_pdu = byte_buffer::create(std::array<uint8_t, 4>{0x00, 0x01, 0x02, 0x03}).value();
  ASSERT_TRUE(prepend_bap_data_header(bad_pdu, bap_data_header_t{bap_routing_id_t{bap_address_t{1}, bap_path_id_t{0}}})
                  .has_value());
  bap->handle_rx_pdu(bap_address_t{2}, bh_rlc_channel_id_t{1}, std::move(bad_pdu));
  EXPECT_EQ(tun->written_count(), 0U);
  EXPECT_EQ(harness.du_mng->get_iab_manager()->get_tun_bridge()->ul_dropped_invalid(), 1U);

  // 4. Proc 32 Removal via mapping_info_idx: remove IP-to-L2 idx 42 and transit idx 7.
  f1ap_bap_mapping_configuration_request proc32_rem{};
  proc32_rem.ip_to_l2_traffic_map_to_rem.push_back(42U);
  proc32_rem.bap_layer_bh_rlc_map_to_rem.push_back(7U);
  EXPECT_TRUE(run_sync_task(harness.f1ap_adapter.request_bap_mapping_configuration(proc32_rem)).success);
  EXPECT_EQ(bap->transit_map().num_entries(), 0U);

  // DL packet after mapping removal should fail with dropped_no_mapping.
  tun->inject_dl_packet(dl_pkt);
  EXPECT_EQ(bap->stats().dropped_no_mapping, 1U);

  // 5. Proc 35 IABUPConfigurationUpdate via f1ap_du_configurator_adapter.
  f1ap_iab_up_configuration_update_request proc35{};
  f1ap_ul_up_tnl_info_to_update_item       up_item{};
  up_item.ul_up_tnl_info.tp_address = transport_layer_address::create_from_string("10.53.1.11");
  up_item.ul_up_tnl_info.gtp_teid   = int_to_gtpu_teid(0x1234);
  up_item.bh_info.bap_routing_id    = f1ap_bap_routing_id{1U, 0U};
  up_item.bh_info.egress_bh_rlc_ch_list.push_back(f1ap_egress_bh_rlc_ch_item{2U, 1U});
  proc35.ul_up_tnl_info_to_update_list.push_back(up_item);
  proc35.ul_up_tnl_address_to_update_list.push_back(
      {transport_layer_address::create_from_string("10.53.1.11"),
       transport_layer_address::create_from_string("10.53.1.12")});

  EXPECT_TRUE(run_sync_task(harness.f1ap_adapter.request_iab_up_configuration_update(proc35)).success);
  const auto recorded = harness.du_mng->get_iab_manager()->get_recorded_ul_up_tnl_info();
  ASSERT_EQ(recorded.size(), 1U);
  EXPECT_EQ(recorded[0].ul_up_tnl_info.tp_address, transport_layer_address::create_from_string("10.53.1.12"));
}

TEST(du_iab_bap_test, concurrent_tun_reader_rx_and_safe_shutdown)
{
  donor_du_test_harness harness(du_iab_role::donor_du);
  loopback_tun_io*      tun = harness.install_loopback_tun();
  (void)harness.create_and_configure_bh_ue(/*child_bap_addr=*/2U, /*bh_ch_id=*/1U);

  f1ap_bap_mapping_configuration_request proc32{};
  proc32.bh_routing_info_added_list.push_back({f1ap_bap_routing_id{2U, 0U}, 2U, false});
  f1ap_ip_to_layer2_traffic_mapping_item ip_item{};
  ip_item.mapping_info_idx               = 1U;
  ip_item.dest_iab_tnl_address.type      = f1ap_iab_tnl_address::addr_type::ipv4;
  ip_item.dest_iab_tnl_address.ipv4_addr = {10, 53, 3, 10};
  ip_item.bh_info.bap_routing_id         = f1ap_bap_routing_id{2U, 0U};
  ip_item.bh_info.egress_bh_rlc_ch_list.push_back({2U, 1U});
  proc32.ip_to_l2_traffic_map_to_add.push_back(ip_item);
  ASSERT_TRUE(run_sync_task(harness.f1ap_adapter.request_bap_mapping_configuration(proc32)).success);

  bap_entity* bap = harness.du_mng->get_ue_manager().get_bap_entity();
  ASSERT_NE(bap, nullptr);

  const std::array<uint8_t, 4> payload = {1, 2, 3, 4};
  const std::vector<uint8_t>   dl_pkt  = make_ipv4_udp_packet({10, 53, 3, 1}, {10, 53, 3, 10}, 1000, 2000, payload);
  const std::vector<uint8_t>   ul_pkt  = make_ipv4_udp_packet({10, 53, 3, 10}, {10, 53, 3, 1}, 2000, 1000, payload);

  std::atomic<bool> run_threads{true};
  std::atomic<bool> dl_done{false};
  std::thread       dl_thr([&]() {
    while (run_threads.load(std::memory_order_relaxed)) {
      tun->inject_dl_packet(dl_pkt);
      std::this_thread::sleep_for(std::chrono::microseconds{200});
    }
    dl_done.store(true, std::memory_order_release);
  });
  std::thread       ul_thr([&]() {
    while (run_threads.load(std::memory_order_relaxed)) {
      byte_buffer pdu = byte_buffer::create(ul_pkt).value();
      if (prepend_bap_data_header(pdu, bap_data_header_t{bap_routing_id_t{bap_address_t{1}, bap_path_id_t{0}}})
              .has_value()) {
        bap->handle_rx_pdu(bap_address_t{2}, bh_rlc_channel_id_t{1}, std::move(pdu));
      }
      (void)bap->stats();
    }
  });

  for (int i = 0; i < 50; ++i) {
    harness.bench.worker.run_pending_tasks();
    std::this_thread::sleep_for(std::chrono::milliseconds{1});
  }

  // Stop TUN bridge while threads are still winding down, then drain worker and join threads cleanly.
  harness.du_mng->get_ue_manager().stop_bap_tun_bridge();
  EXPECT_TRUE(tun->stopped.load());
  run_threads.store(false, std::memory_order_relaxed);
  while (!dl_done.load(std::memory_order_acquire)) {
    harness.bench.worker.run_pending_tasks();
    std::this_thread::sleep_for(std::chrono::milliseconds{1});
  }
  dl_thr.join();
  ul_thr.join();

  harness.bench.worker.run_pending_tasks();
  const auto st = bap->stats();
  EXPECT_GT(st.tx_data_pdus, 0U);
  EXPECT_GT(st.rx_local_sdus, 0U);
}

TEST(du_iab_bap_test, bap_tx_queued_pdu_drops_cleanly_after_bh_unbind_and_ue_delete)
{
  donor_du_test_harness harness(du_iab_role::donor_du);
  loopback_tun_io*      tun = harness.install_loopback_tun();
  const du_ue_index_t   ue_idx = harness.create_and_configure_bh_ue(/*child_bap_addr=*/2U, /*bh_ch_id=*/1U);

  f1ap_bap_mapping_configuration_request proc32{};
  proc32.bh_routing_info_added_list.push_back({f1ap_bap_routing_id{2U, 0U}, 2U, false});
  f1ap_ip_to_layer2_traffic_mapping_item ip_item{};
  ip_item.mapping_info_idx               = 1U;
  ip_item.dest_iab_tnl_address.type      = f1ap_iab_tnl_address::addr_type::ipv4;
  ip_item.dest_iab_tnl_address.ipv4_addr = {10, 53, 3, 10};
  ip_item.bh_info.bap_routing_id         = f1ap_bap_routing_id{2U, 0U};
  ip_item.bh_info.egress_bh_rlc_ch_list.push_back({2U, 1U});
  proc32.ip_to_l2_traffic_map_to_add.push_back(ip_item);
  ASSERT_TRUE(run_sync_task(harness.f1ap_adapter.request_bap_mapping_configuration(proc32)).success);

  // Queue a BAP TX PDU onto ue_execs.ctrl_executor(ue_idx) BEFORE running worker tasks.
  const std::array<uint8_t, 4> payload = {'Q', 'U', 'E', 'U'};
  const std::vector<uint8_t>   dl_pkt  = make_ipv4_udp_packet({10, 53, 3, 1}, {10, 53, 3, 10}, 5000, 6000, payload);
  tun->inject_dl_packet(dl_pkt);

  // Remove BH RLC channel BEFORE the queued ctrl_executor task executes; unbind_bh_tx_target must deactivate the
  // slot so the queued lambda drops cleanly without accessing ue_db or freed du_ue_bh_rlc_ch.
  f1ap_ue_context_update_request rem_req{};
  rem_req.ue_index = ue_idx;
  rem_req.bh_chs_to_rem.push_back(1U);
  harness.bench.mac.wait_ue_reconf.result.ue_index = ue_idx;
  harness.bench.mac.wait_ue_reconf.result.result   = true;
  harness.bench.mac.wait_ue_reconf.ready_ev.set();
  auto               rem_t = harness.du_mng->handle_ue_context_update(rem_req);
  lazy_task_launcher rem_l{rem_t};
  harness.bench.worker.run_pending_tasks();
  ASSERT_TRUE(rem_l.ready());
  EXPECT_TRUE(rem_l.result.value().result);
  EXPECT_EQ(harness.du_mng->get_ue_manager().find_ue(ue_idx)->bearers.find_bh_rlc_ch(bh_rlc_channel_id_t{1}), nullptr);

  // Re-add a BH RLC channel, queue another PDU, then delete the entire UE before draining ctrl_executor.
  f1ap_ue_context_update_request readd_req{};
  readd_req.ue_index = ue_idx;
  f1ap_bh_ch_to_setup bh_ch;
  bh_ch.bh_rlc_ch_id = 1U;
  bh_ch.mode         = rlc_mode::am;
  readd_req.bh_chs_to_setup.push_back(bh_ch);
  harness.bench.mac.wait_ue_reconf.result.ue_index = ue_idx;
  harness.bench.mac.wait_ue_reconf.result.result   = true;
  harness.bench.mac.wait_ue_reconf.ready_ev.set();
  auto               readd_t = harness.du_mng->handle_ue_context_update(readd_req);
  lazy_task_launcher readd_l{readd_t};
  harness.bench.worker.run_pending_tasks();
  ASSERT_TRUE(readd_l.ready());
  ASSERT_TRUE(readd_l.result.value().result);

  tun->inject_dl_packet(dl_pkt);

  harness.bench.mac.wait_ue_delete.result.result = true;
  harness.bench.mac.wait_ue_delete.ready_ev.set();
  auto               del_t = harness.du_mng->handle_ue_delete_request(f1ap_ue_delete_request{ue_idx});
  lazy_task_launcher del_l{del_t};
  harness.bench.worker.run_pending_tasks();
  ASSERT_TRUE(del_l.ready());
  EXPECT_EQ(harness.du_mng->get_ue_manager().find_ue(ue_idx), nullptr);
}

TEST(du_iab_bap_test, concurrent_bap_tx_bursts_against_bh_unbind_and_ue_removal_are_race_free)
{
  donor_du_test_harness harness(du_iab_role::donor_du);
  loopback_tun_io*      tun = harness.install_loopback_tun();

  f1ap_bap_mapping_configuration_request proc32{};
  proc32.bh_routing_info_added_list.push_back({f1ap_bap_routing_id{2U, 0U}, 2U, false});
  f1ap_ip_to_layer2_traffic_mapping_item ip_item{};
  ip_item.mapping_info_idx               = 1U;
  ip_item.dest_iab_tnl_address.type      = f1ap_iab_tnl_address::addr_type::ipv4;
  ip_item.dest_iab_tnl_address.ipv4_addr = {10, 53, 3, 10};
  ip_item.bh_info.bap_routing_id         = f1ap_bap_routing_id{2U, 0U};
  ip_item.bh_info.egress_bh_rlc_ch_list.push_back({2U, 1U});
  proc32.ip_to_l2_traffic_map_to_add.push_back(ip_item);
  ASSERT_TRUE(run_sync_task(harness.f1ap_adapter.request_bap_mapping_configuration(proc32)).success);

  const std::array<uint8_t, 4> payload = {'R', 'A', 'C', 'E'};
  const std::vector<uint8_t>   dl_pkt  = make_ipv4_udp_packet({10, 53, 3, 1}, {10, 53, 3, 10}, 5000, 6000, payload);

  std::atomic<bool> keep_sending{true};
  std::thread       tx_thr([&]() {
    while (keep_sending.load(std::memory_order_relaxed)) {
      tun->inject_dl_packet(dl_pkt);
      std::this_thread::yield();
    }
  });

  for (int iter = 0; iter < 10; ++iter) {
    const du_ue_index_t ue_idx = harness.create_and_configure_bh_ue(/*child_bap_addr=*/2U, /*bh_ch_id=*/1U);
    harness.bench.worker.run_pending_tasks();

    f1ap_ue_context_update_request rem_req{};
    rem_req.ue_index = ue_idx;
    rem_req.bh_chs_to_rem.push_back(1U);
    harness.bench.mac.wait_ue_reconf.result.ue_index = ue_idx;
    harness.bench.mac.wait_ue_reconf.result.result   = true;
    harness.bench.mac.wait_ue_reconf.ready_ev.set();
    auto               rem_t = harness.du_mng->handle_ue_context_update(rem_req);
    lazy_task_launcher rem_l{rem_t};
    harness.bench.worker.run_pending_tasks();
    ASSERT_TRUE(rem_l.ready());

    harness.bench.mac.wait_ue_delete.result.result = true;
    harness.bench.mac.wait_ue_delete.ready_ev.set();
    auto               del_t = harness.du_mng->handle_ue_delete_request(f1ap_ue_delete_request{ue_idx});
    lazy_task_launcher del_l{del_t};
    harness.bench.worker.run_pending_tasks();
    ASSERT_TRUE(del_l.ready());
  }

  keep_sending.store(false, std::memory_order_relaxed);
  tx_thr.join();
  harness.du_mng->get_ue_manager().stop_bap_tun_bridge();
  harness.bench.worker.run_pending_tasks();
}

TEST(du_iab_bap_test, proc32_rolls_back_atomically_on_capacity_failure)
{
  donor_du_test_harness harness(du_iab_role::donor_du);
  bap_entity*           bap = harness.du_mng->get_ue_manager().get_bap_entity();
  ASSERT_NE(bap, nullptr);

  // Seed initial route {2,0}, transit idx=200, and fill IP traffic map to BAP_MAX_TRAFFIC_MAP_ENTRIES - 1.
  f1ap_bap_mapping_configuration_request seed{};
  seed.bh_routing_info_added_list.push_back(f1ap_bh_routing_info_added_item{f1ap_bap_routing_id{2U, 0U}, 2U, false});

  f1ap_bap_layer_bh_rlc_ch_mapping_item seed_transit{};
  seed_transit.mapping_info_idx      = 200U;
  seed_transit.prior_hop_bap_address = 2U;
  seed_transit.ingress_bh_rlc_ch_id  = 1U;
  seed_transit.next_hop_bap_address  = 3U;
  seed_transit.egress_bh_rlc_ch_id   = 1U;
  seed.bap_layer_bh_rlc_map_to_add.push_back(seed_transit);

  for (size_t i = 0; i + 1 < BAP_MAX_TRAFFIC_MAP_ENTRIES; ++i) {
    f1ap_ip_to_layer2_traffic_mapping_item ip_item{};
    ip_item.mapping_info_idx               = static_cast<uint32_t>(100U + i);
    ip_item.dest_iab_tnl_address.type      = f1ap_iab_tnl_address::addr_type::ipv4;
    ip_item.dest_iab_tnl_address.ipv4_addr = {10,
                                              54,
                                              static_cast<uint8_t>(i >> 8U),
                                              static_cast<uint8_t>(i & 0xffU)};
    ip_item.bh_info.bap_routing_id         = f1ap_bap_routing_id{2U, 0U};
    ip_item.bh_info.egress_bh_rlc_ch_list.push_back(f1ap_egress_bh_rlc_ch_item{2U, 1U});
    seed.ip_to_l2_traffic_map_to_add.push_back(ip_item);
  }
  ASSERT_TRUE(run_sync_task(harness.f1ap_adapter.request_bap_mapping_configuration(seed)).success);
  ASSERT_EQ(bap->routing_table().num_routes(), 1U);
  ASSERT_EQ(bap->traffic_map().num_ip_entries(), BAP_MAX_TRAFFIC_MAP_ENTRIES - 1U);
  ASSERT_EQ(bap->transit_map().num_entries(), 1U);

  // Send a failing Proc 32 request that mutates routes and transit entries, removes idx=100 (freeing 1 slot ->
  // total 254), and attempts 3 IP additions (300 & 301 succeed -> 256, 302 overflows -> must roll back everything!).
  f1ap_bap_mapping_configuration_request failing_req{};
  failing_req.bh_routing_info_removed_list.push_back(f1ap_bap_routing_id{2U, 0U});
  failing_req.bh_routing_info_added_list.push_back(
      f1ap_bh_routing_info_added_item{f1ap_bap_routing_id{3U, 0U}, 3U, false});
  failing_req.ip_to_l2_traffic_map_to_rem.push_back(100U);
  for (uint32_t k = 0; k < 3; ++k) {
    f1ap_ip_to_layer2_traffic_mapping_item ip_item{};
    ip_item.mapping_info_idx               = 500U + k;
    ip_item.dest_iab_tnl_address.type      = f1ap_iab_tnl_address::addr_type::ipv4;
    ip_item.dest_iab_tnl_address.ipv4_addr = {10, 55, 0, static_cast<uint8_t>(10U + k)};
    ip_item.bh_info.bap_routing_id         = f1ap_bap_routing_id{3U, 0U};
    ip_item.bh_info.egress_bh_rlc_ch_list.push_back(f1ap_egress_bh_rlc_ch_item{3U, 1U});
    failing_req.ip_to_l2_traffic_map_to_add.push_back(ip_item);
  }
  failing_req.bap_layer_bh_rlc_map_to_rem.push_back(200U);

  const auto fail_resp = run_sync_task(harness.f1ap_adapter.request_bap_mapping_configuration(failing_req));
  EXPECT_FALSE(fail_resp.success);
  ASSERT_TRUE(fail_resp.cause.has_value());

  // Verify pre-failure state is intact across routing, IP traffic map, and transit map tables.
  EXPECT_EQ(bap->routing_table().num_routes(), 1U);
  EXPECT_TRUE(bap->routing_table().has_route(bap_routing_id_t{bap_address_t{2}, bap_path_id_t{0}}));
  EXPECT_FALSE(bap->routing_table().has_route(bap_routing_id_t{bap_address_t{3}, bap_path_id_t{0}}));
  EXPECT_EQ(bap->traffic_map().num_ip_entries(), BAP_MAX_TRAFFIC_MAP_ENTRIES - 1U);
  EXPECT_EQ(bap->transit_map().num_entries(), 1U);
  EXPECT_EQ(bap->transit_map().lookup(bap_address_t{2}, bh_rlc_channel_id_t{1}, bap_address_t{3}),
            std::optional<bh_rlc_channel_id_t>{bh_rlc_channel_id_t{1}});

  bap_parsed_ip_info_t seeded_hdr{};
  seeded_hdr.valid = true;
  std::copy_n(std::array<uint8_t, 4>{10, 54, 0, 0}.begin(), 4, seeded_hdr.dst_addr.begin());
  EXPECT_TRUE(bap->traffic_map().lookup_ip(seeded_hdr).has_value());

  bap_parsed_ip_info_t aborted_hdr{};
  aborted_hdr.valid = true;
  std::copy_n(std::array<uint8_t, 4>{10, 55, 0, 10}.begin(), 4, aborted_hdr.dst_addr.begin());
  EXPECT_FALSE(bap->traffic_map().lookup_ip(aborted_hdr).has_value());
}

TEST(du_iab_bap_test, unknown_bh_rlc_channel_removal_does_not_assert)
{
  donor_du_test_harness harness(du_iab_role::donor_du);
  const du_ue_index_t   ue_idx = harness.create_and_configure_bh_ue(/*child_bap_addr=*/2U, /*bh_ch_id=*/1U);

  f1ap_ue_context_update_request rem_req{};
  rem_req.ue_index = ue_idx;
  rem_req.bh_chs_to_rem.push_back(99U);
  harness.bench.mac.wait_ue_reconf.result.ue_index = ue_idx;
  harness.bench.mac.wait_ue_reconf.result.result   = true;
  harness.bench.mac.wait_ue_reconf.ready_ev.set();

  auto               rem_t = harness.du_mng->handle_ue_context_update(rem_req);
  lazy_task_launcher rem_l{rem_t};
  harness.bench.worker.run_pending_tasks();
  ASSERT_TRUE(rem_l.ready());
  EXPECT_TRUE(rem_l.result.value().result);
  EXPECT_NE(harness.du_mng->get_ue_manager().find_ue(ue_idx)->bearers.find_bh_rlc_ch(bh_rlc_channel_id_t{1}), nullptr);
}
