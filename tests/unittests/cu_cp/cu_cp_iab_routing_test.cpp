// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "lib/cu_cp/cu_cp_impl.h"
#include "lib/cu_cp/iab/iab_route_calculator.h"
#include "lib/cu_cp/iab/iab_topology_manager.h"
#include "lib/f1ap/asn1_helpers.h"
#include "tests/test_doubles/e1ap/e1ap_cu_cp_test_messages.h"
#include "tests/test_doubles/f1ap/f1ap_test_message_validators.h"
#include "tests/test_doubles/f1ap/f1ap_test_messages.h"
#include "tests/test_doubles/ngap/ngap_test_message_validators.h"
#include "tests/test_doubles/rrc/rrc_test_messages.h"
#include "tests/unittests/cu_cp/test_doubles/mock_amf.h"
#include "tests/unittests/cu_cp/test_doubles/mock_cu_up.h"
#include "tests/unittests/cu_cp/test_doubles/mock_du.h"
#include "tests/unittests/cu_cp/test_helpers.h"
#include "tests/unittests/ngap/ngap_test_messages.h"
#include "ocudu/asn1/f1ap/common.h"
#include "ocudu/asn1/f1ap/f1ap_pdu_contents.h"
#include "ocudu/asn1/ngap/ngap_pdu_contents.h"
#include "ocudu/asn1/rrc_nr/dl_dcch_msg.h"
#include "ocudu/asn1/rrc_nr/ul_dcch_msg.h"
#include "ocudu/cu_cp/cu_cp_configuration.h"
#include "ocudu/e1ap/common/e1ap_message.h"
#include "ocudu/f1ap/f1ap_message.h"
#include "ocudu/ngap/ngap_message.h"
#include "ocudu/security/security.h"
#include "ocudu/support/executors/task_worker.h"
#include <gtest/gtest.h>
#include <set>
#include <thread>
#include <unordered_set>

using namespace ocudu;
using namespace ocucp;

namespace {

constexpr uint32_t ipv4_u32(uint8_t a, uint8_t b, uint8_t c, uint8_t d)
{
  return (static_cast<uint32_t>(a) << 24U) | (static_cast<uint32_t>(b) << 16U) | (static_cast<uint32_t>(c) << 8U) |
         static_cast<uint32_t>(d);
}

byte_buffer create_iab_rrc_setup_complete(bool is_mobile_iab = false)
{
  asn1::rrc_nr::ul_dcch_msg_s msg = test_helpers::create_rrc_setup_complete();
  auto& setup_comp                = msg.msg.c1().rrc_setup_complete().crit_exts.rrc_setup_complete();
  setup_comp.non_crit_ext_present = true;
  auto& v1610                     = setup_comp.non_crit_ext;
  if (is_mobile_iab) {
    v1610.non_crit_ext_present                                                 = true;
    v1610.non_crit_ext.non_crit_ext_present                                    = true;
    v1610.non_crit_ext.non_crit_ext.non_crit_ext_present                       = true;
    v1610.non_crit_ext.non_crit_ext.non_crit_ext.mobile_iab_node_ind_r18_present = true;
  } else {
    v1610.iab_node_ind_r16_present = true;
  }
  return test_helpers::pack_ul_dcch_msg(msg);
}

f1ap_message make_iab_f1_setup_request(gnb_du_id_t                                   du_id,
                                       const test_helpers::served_cell_item_info&    cell,
                                       std::optional<uint16_t>                       bap_addr,
                                       std::optional<std::string>                    ipsec_tnl_ip)
{
  f1ap_message msg = test_helpers::generate_f1_setup_request(du_id, {cell});
  auto&        req = msg.pdu.init_msg().value.f1_setup_request();
  if (bap_addr.has_value()) {
    req->bap_address_present = true;
    req->bap_address.from_number(*bap_addr, 10);
  }
  if (ipsec_tnl_ip.has_value()) {
    f1ap_transport_up_layer_address_info tnl;
    tnl.ipsec_tnl_address                      = transport_layer_address::create_from_string(*ipsec_tnl_ip);
    req->transport_layer_address_info_present  = true;
    req->transport_layer_address_info          = transport_layer_address_info_to_asn1({&tnl, 1});
  }
  return msg;
}

f1ap_message make_bap_mapping_ack(uint8_t tx_id)
{
  f1ap_message msg;
  msg.pdu.set_successful_outcome().load_info_obj(ASN1_F1AP_ID_BAP_MAP_CFG);
  msg.pdu.successful_outcome().value.bap_map_cfg_ack()->transaction_id = tx_id;
  return msg;
}

f1ap_message make_bap_mapping_fail(uint8_t tx_id)
{
  f1ap_message msg;
  msg.pdu.set_unsuccessful_outcome().load_info_obj(ASN1_F1AP_ID_BAP_MAP_CFG);
  auto& fail                    = msg.pdu.unsuccessful_outcome().value.bap_map_cfg_fail();
  fail->transaction_id          = tx_id;
  fail->cause.set_radio_network().value = asn1::f1ap::cause_radio_network_opts::unspecified;
  return msg;
}

bool has_route_entry(const iab_node_routing_plan& plan, uint16_t dst_bap, uint16_t path_id, uint16_t next_hop)
{
  return std::any_of(plan.bh_routing_info.begin(), plan.bh_routing_info.end(), [&](const auto& item) {
    return item.routing_id.bap_address == dst_bap and item.routing_id.bap_path_id == path_id and
           item.next_hop_bap_address == next_hop;
  });
}

bool has_ip_to_l2_entry(const iab_node_routing_plan& plan,
                        uint32_t                     dst_ip_u32,
                        uint16_t                     dst_bap,
                        uint16_t                     path_id,
                        uint16_t                     next_hop,
                        uint16_t                     ch_id)
{
  const auto bytes = iab_topology_manager::u32_to_ipv4_bytes(dst_ip_u32);
  return std::any_of(plan.ip_to_l2_traffic_map.begin(), plan.ip_to_l2_traffic_map.end(), [&](const auto& item) {
    return item.dest_iab_tnl_address.type == f1ap_iab_tnl_address::addr_type::ipv4 and
           item.dest_iab_tnl_address.ipv4_addr == bytes and item.bh_info.bap_routing_id.has_value() and
           item.bh_info.bap_routing_id->bap_address == dst_bap and item.bh_info.bap_routing_id->bap_path_id == path_id and
           item.bh_info.egress_bh_rlc_ch_list.size() == 1U and
           item.bh_info.egress_bh_rlc_ch_list[0].next_hop_bap_address == next_hop and
           item.bh_info.egress_bh_rlc_ch_list[0].bh_rlc_ch_id == ch_id;
  });
}

bool has_transit_map_entry(const iab_node_routing_plan& plan,
                           uint16_t                     prior_hop,
                           uint16_t                     in_ch,
                           uint16_t                     next_hop,
                           uint16_t                     out_ch)
{
  return std::any_of(plan.bap_layer_bh_rlc_map.begin(), plan.bap_layer_bh_rlc_map.end(), [&](const auto& item) {
    return item.prior_hop_bap_address == prior_hop and item.ingress_bh_rlc_ch_id == in_ch and
           item.next_hop_bap_address == next_hop and item.egress_bh_rlc_ch_id == out_ch;
  });
}

class live_iab_routing_env
{
public:
  live_iab_routing_env() : timers(64), amf(create_mock_amf())
  {
    ocudulog::fetch_basic_logger("TEST").set_level(ocudulog::basic_levels::debug);
    ocudulog::fetch_basic_logger("CU-CP").set_level(ocudulog::basic_levels::debug);
    ocudulog::init();

    cfg.admission.max_nof_dus         = 8;
    cfg.admission.max_nof_cu_ups      = 4;
    cfg.admission.max_nof_ues         = 64;
    cfg.admission.max_nof_drbs_per_ue = 8;

    cfg.iab.enabled                  = true;
    cfg.iab.mobile_iab_enabled       = true;
    cfg.iab.iab_allow_unauth_open5gs = false;
    cfg.iab.default_bap_address      = 0x001;
    cfg.iab.f1_ip_pool_prefix        = "10.53.3.";

    const supported_tracking_area default_ta{
        7, {{plmn_identity::test_value(), {s_nssai_t{slice_service_type{1}, slice_differentiator{}}}}}};
    cfg.ngap.amfs.push_back(cu_cp_configuration::amf_configuration{
        {default_ta}, transport_layer_address::create_from_string("10.12.1.100")});

    cfg.rrc.rrc_procedure_guard_time_ms = std::chrono::milliseconds{5000};
    cfg.f1ap.proc_timeout               = std::chrono::milliseconds{5000};
    cfg.e1ap.proc_timeout               = std::chrono::milliseconds{5000};
    cfg.ue.request_pdu_session_timeout  = std::chrono::seconds{40};

    cu_cp_dependencies deps{.n2_gws            = {amf.get()},
                            .ng_setup_notifier = nullptr,
                            .xnc_gws           = {},
                            .cu_cp_executor    = exec,
                            .timers            = timers,
                            .metrics_notifier  = nullptr};
    cu_cp = std::make_unique<cu_cp_impl>(cfg, deps);

    ngap_message ng_resp = generate_ng_setup_response(plmn_identity::test_value());
    auto&        asn1_ng = ng_resp.pdu.successful_outcome().value.ng_setup_resp();
    asn1_ng->iab_supported_present        = true;
    asn1_ng->iab_supported                = asn1::ngap::iab_supported_opts::true_value;
    asn1_ng->mobile_iab_supported_present = true;
    asn1_ng->mobile_iab_supported         = asn1::ngap::mobile_iab_supported_opts::true_value;
    amf->enqueue_next_tx_pdu(ng_resp);
    cu_cp->start();

    ngap_message ng_req;
    report_fatal_error_if_not(amf->try_pop_rx_pdu(ng_req), "Expected NGSetupRequest");

    cu_up = create_mock_cu_up(cu_cp->get_e1_handler());
    cu_up->push_tx_pdu(generate_valid_cu_up_e1_setup_request());
    e1ap_message e1_pdu;
    report_fatal_error_if_not(wait_e1ap_tx(e1_pdu), "Expected E1SetupResponse");
  }

  ~live_iab_routing_env()
  {
    if (cu_cp) {
      cu_cp->stop();
    }
    dus.clear();
    cu_up.reset();
    worker.stop();
    ocudulog::flush();
  }

  bool tick_until(std::chrono::milliseconds timeout, const std::function<bool()>& stop_condition)
  {
    for (unsigned i = 0; i != timeout.count(); ++i) {
      if (stop_condition()) {
        return true;
      }
      worker.push_task_blocking([this]() { timers.tick(); });
      std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }
    return stop_condition();
  }

  bool wait_ngap_tx(ngap_message& pdu, std::chrono::milliseconds timeout = std::chrono::milliseconds{1500})
  {
    return tick_until(timeout, [&]() { return amf->try_pop_rx_pdu(pdu); });
  }

  bool wait_f1ap_tx(size_t                    du_slot,
                    f1ap_message&             pdu,
                    std::chrono::milliseconds timeout = std::chrono::milliseconds{1500})
  {
    return tick_until(timeout, [&]() { return dus[du_slot]->try_pop_dl_pdu(pdu); });
  }

  bool wait_e1ap_tx(e1ap_message& pdu, std::chrono::milliseconds timeout = std::chrono::milliseconds{1500})
  {
    return tick_until(timeout, [&]() { return cu_up->try_pop_rx_pdu(pdu); });
  }

  size_t connect_du(gnb_du_id_t                                 du_id,
                    const test_helpers::served_cell_item_info&  cell,
                    std::optional<uint16_t>                     bap_addr,
                    std::optional<std::string>                  ipsec_tnl_ip,
                    f1ap_message&                               out_f1_setup_resp)
  {
    dus.push_back(create_mock_du({cu_cp->get_f1c_handler()}));
    const size_t slot = dus.size() - 1U;
    dus[slot]->push_ul_pdu(make_iab_f1_setup_request(du_id, cell, bap_addr, ipsec_tnl_ip));
    EXPECT_TRUE(wait_f1ap_tx(slot, out_f1_setup_resp));
    EXPECT_EQ(out_f1_setup_resp.pdu.type().value, asn1::f1ap::f1ap_pdu_c::types_opts::successful_outcome);
    return slot;
  }

  void attach_iab_mt_stage1(size_t                     du_slot,
                            const nr_cell_global_id_t& cgi,
                            gnb_du_ue_f1ap_id_t        du_ue_id,
                            rnti_t                     crnti,
                            amf_ue_id_t                amf_ue_id,
                            uint32_t                   allocated_ipv4_u32,
                            std::optional<size_t>      proc34_du_slot = std::nullopt)
  {
    f1ap_message init_ul = test_helpers::generate_init_ul_rrc_message_transfer(du_ue_id, crnti);
    init_ul.pdu.init_msg().value.init_ul_rrc_msg_transfer()->nr_cgi = cgi_to_asn1(cgi);
    dus[du_slot]->push_ul_pdu(init_ul);

    f1ap_message f1ap_pdu;
    ASSERT_TRUE(wait_f1ap_tx(du_slot, f1ap_pdu));
    ASSERT_TRUE(test_helpers::is_valid_dl_rrc_message_transfer_with_msg4(f1ap_pdu));
    const gnb_cu_ue_f1ap_id_t cu_ue_id =
        int_to_gnb_cu_ue_f1ap_id(f1ap_pdu.pdu.init_msg().value.dl_rrc_msg_transfer()->gnb_cu_ue_f1ap_id);

    dus[du_slot]->push_rrc_ul_dcch_message(du_ue_id, srb_id_t::srb1, create_iab_rrc_setup_complete(false));

    ngap_message ngap_pdu;
    ASSERT_TRUE(wait_ngap_tx(ngap_pdu));
    ASSERT_TRUE(test_helpers::is_valid_init_ue_message(ngap_pdu));
    const ran_ue_id_t ran_ue_id = uint_to_ran_ue_id(ngap_pdu.pdu.init_msg().value.init_ue_msg()->ran_ue_ngap_id);

    amf->push_tx_pdu(generate_downlink_nas_transport_message(amf_ue_id, ran_ue_id));
    ASSERT_TRUE(wait_f1ap_tx(du_slot, f1ap_pdu));
    dus[du_slot]->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
        du_ue_id,
        cu_ue_id,
        srb_id_t::srb1,
        make_byte_buffer("00013a0abf002b96882dac46355c4f34464ddaf7b43fde37ae8000000000").value()));
    ASSERT_TRUE(wait_ngap_tx(ngap_pdu));

    amf->push_tx_pdu(generate_downlink_nas_transport_message(amf_ue_id, ran_ue_id));
    ASSERT_TRUE(wait_f1ap_tx(du_slot, f1ap_pdu));
    dus[du_slot]->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
        du_ue_id,
        cu_ue_id,
        srb_id_t::srb1,
        make_byte_buffer("00023a1cbf0243241cb5003f002f3b80048290a1b283800000f8b880103f0020bc800680807888787f800008192a3b4"
                         "c080080170170700c0080a980808000000000")
            .value()));
    ASSERT_TRUE(wait_ngap_tx(ngap_pdu));

    ngap_message ics_req = generate_valid_initial_context_setup_request_message(amf_ue_id, ran_ue_id);
    auto&        asn_ics = ics_req.pdu.init_msg().value.init_context_setup_request();
    asn_ics->iab_authorized_present = true;
    asn_ics->iab_authorized         = asn1::ngap::iab_authorized_opts::authorized;
    amf->push_tx_pdu(ics_req);

    ASSERT_TRUE(wait_f1ap_tx(du_slot, f1ap_pdu));
    ASSERT_TRUE(test_helpers::is_valid_ue_context_setup_request(f1ap_pdu));
    dus[du_slot]->push_ul_pdu(test_helpers::generate_ue_context_setup_response(cu_ue_id, du_ue_id));
    dus[du_slot]->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
        du_ue_id, cu_ue_id, srb_id_t::srb1, make_byte_buffer("00032a00fd5ec7ff").value()));

    ASSERT_TRUE(wait_f1ap_tx(du_slot, f1ap_pdu));
    ASSERT_TRUE(test_helpers::is_valid_dl_rrc_message_transfer(f1ap_pdu));
    auto cap_info = test_helpers::create_ue_capability_info(2, false);
    dus[du_slot]->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
        du_ue_id, cu_ue_id, srb_id_t::srb1, generate_protected_ul_dcch_pdu(cap_info, 4)));

    // Registration Accept.
    ASSERT_TRUE(wait_f1ap_tx(du_slot, f1ap_pdu));
    ASSERT_TRUE(test_helpers::is_valid_dl_rrc_message_transfer(f1ap_pdu));

    // Proc 34 IABTNLAddressRequest terminates on the Donor-DU (proc34_du_slot), not on intermediate parent DUs.
    const size_t proc34_slot = proc34_du_slot.value_or(du_slot);
    ASSERT_TRUE(wait_f1ap_tx(proc34_slot, f1ap_pdu));
    ASSERT_EQ(f1ap_pdu.pdu.init_msg().value.type().value,
              asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::iab_tnl_address_request);
    {
      f1ap_message                  tnl_resp_pdu;
      f1ap_iab_tnl_address_response resp_data;
      resp_data.success = true;
      f1ap_iab_tnl_address addr;
      addr.type      = f1ap_iab_tnl_address::addr_type::ipv4;
      addr.ipv4_addr = iab_topology_manager::u32_to_ipv4_bytes(allocated_ipv4_u32);
      addr.usage     = f1ap_iab_tnl_address_usage::f1_c;
      resp_data.allocated_tnl_addresses.push_back(addr);

      tnl_resp_pdu.pdu.set_successful_outcome().load_info_obj(ASN1_F1AP_ID_IAB_TNL_ADDRESS_ALLOC);
      auto& asn_resp           = tnl_resp_pdu.pdu.successful_outcome().value.iab_tnl_address_resp();
      asn_resp->transaction_id = f1ap_pdu.pdu.init_msg().value.iab_tnl_address_request()->transaction_id;
      fill_asn1_iab_tnl_address_response(*asn_resp, resp_data);
      dus[proc34_slot]->push_ul_pdu(tnl_resp_pdu);
    }

    // UEContextModificationRequest (BH-RLC setup).
    ASSERT_TRUE(wait_f1ap_tx(du_slot, f1ap_pdu));
    ASSERT_EQ(f1ap_pdu.pdu.init_msg().value.type().value,
              asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::ue_context_mod_request);
    dus[du_slot]->push_ul_pdu(test_helpers::generate_ue_context_modification_response(
        du_ue_id, cu_ue_id, crnti, {}, {}, generate_container_with_cell_group_config()));

    // RRCReconfiguration carrying bap-Config-r16 (defaultUL-BAP-RoutingID path_id = 0).
    ASSERT_TRUE(wait_f1ap_tx(du_slot, f1ap_pdu));
    ASSERT_TRUE(test_helpers::is_valid_dl_rrc_message_transfer(f1ap_pdu));
    const byte_buffer           dl_dcch_bytes = test_helpers::extract_dl_dcch_msg(test_helpers::get_rrc_container(f1ap_pdu));
    asn1::cbit_ref              bref(dl_dcch_bytes);
    asn1::rrc_nr::dl_dcch_msg_s dl_dcch;
    ASSERT_EQ(asn1::unpack(dl_dcch, bref), asn1::OCUDUASN_SUCCESS);
    const auto& rrc_recfg = dl_dcch.msg.c1().rrc_recfg();
    const auto& v1610     = rrc_recfg.crit_exts.rrc_recfg().non_crit_ext.non_crit_ext.non_crit_ext.non_crit_ext;
    ASSERT_TRUE(v1610.bap_cfg_r16_present);
    EXPECT_EQ(v1610.bap_cfg_r16.setup().default_ul_bap_routing_id_r16.bap_path_id_r16.to_number(), 0U);

    dus[du_slot]->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
        du_ue_id, cu_ue_id, srb_id_t::srb1, generate_rrc_reconfiguration_complete_pdu(rrc_recfg.rrc_transaction_id, 5)));

    // InitialContextSetupResponse arrives immediately without waiting for Proc 32.
    ASSERT_TRUE(wait_ngap_tx(ngap_pdu));
    ASSERT_TRUE(test_helpers::is_valid_initial_context_setup_response(ngap_pdu));
    ASSERT_TRUE(wait_ngap_tx(ngap_pdu));
    ASSERT_TRUE(test_helpers::is_valid_ue_radio_capability_info_indication(ngap_pdu));
  }

  task_worker                           worker{"cu_cp_route_w", 1024};
  task_worker_executor                  exec{worker};
  timer_manager                         timers;
  cu_cp_configuration                   cfg;
  std::unique_ptr<mock_amf>             amf;
  std::unique_ptr<mock_cu_up>           cu_up;
  std::vector<std::unique_ptr<mock_du>> dus;
  std::unique_ptr<cu_cp_impl>           cu_cp;
};

} // namespace

// 3GPP TS 38.401 §6.1 / TS 38.473 §8.2.10: Unique global 10-bit BAP & IPv4 TNL allocation + recycling on detach.
TEST(cu_cp_iab_routing_test, unique_bap_and_tnl_ip_allocation_and_recycling)
{
  iab_topology_manager topo(0x001U, "10.53.3.");

  const auto bap1 = topo.allocate_bap_address(uint_to_ue_index(0));
  const auto bap2 = topo.allocate_bap_address(uint_to_ue_index(1));
  ASSERT_TRUE(bap1.has_value());
  ASSERT_TRUE(bap2.has_value());
  EXPECT_EQ(*bap1, 2U);
  EXPECT_EQ(*bap2, 3U);
  // Idempotent for same UE index.
  EXPECT_EQ(topo.allocate_bap_address(uint_to_ue_index(0)), 2U);

  // Fallback IPv4 preserves .10 + ue_index when unallocated and skips .1 (Donor TUN).
  const auto ip0 = topo.allocate_fallback_ipv4(uint_to_ue_index(0));
  const auto ip1 = topo.allocate_fallback_ipv4(uint_to_ue_index(1));
  ASSERT_TRUE(ip0.has_value());
  ASSERT_TRUE(ip1.has_value());
  EXPECT_EQ(*ip0, ipv4_u32(10, 53, 3, 10));
  EXPECT_EQ(*ip1, ipv4_u32(10, 53, 3, 11));

  // DU-initiated proc 34 pool skips .1 and active assignments.
  f1ap_iab_tnl_address_request proc34_req;
  proc34_req.ipv4_addresses_requested = f1ap_iab_tnl_addresses_requested{.all_traffic = 2};
  const f1ap_iab_tnl_address_response proc34_resp = topo.allocate_tnl_addresses_for_du(proc34_req);
  ASSERT_TRUE(proc34_resp.success);
  ASSERT_EQ(proc34_resp.allocated_tnl_addresses.size(), 2U);
  for (const auto& addr : proc34_resp.allocated_tnl_addresses) {
    const uint32_t u32 = iab_topology_manager::ipv4_bytes_to_u32(addr.ipv4_addr);
    EXPECT_NE(u32, ipv4_u32(10, 53, 3, 1));
    EXPECT_NE(u32, *ip0);
    EXPECT_NE(u32, *ip1);
  }

  // Register UE 0, then remove it -> BAP address 2 and IP 10.53.3.10 are recycled.
  topo.register_donor_du(
      uint_to_cu_cp_du_index(0), int_to_gnb_du_id(1), 0x001U, std::array<uint32_t, 1>{ipv4_u32(10, 53, 3, 1)}, true);
  topo.register_iab_mt(uint_to_ue_index(0),
                       uint_to_cu_cp_du_index(0),
                       *bap1,
                       0x001U,
                       false,
                       std::array<uint32_t, 1>{*ip0},
                       {},
                       1U);
  EXPECT_TRUE(topo.on_ue_removed(uint_to_ue_index(0)));
  EXPECT_EQ(topo.find_node(*bap1), nullptr);

  // Fill remaining 1020 free slots (bap 4..1023; bap=3 is still held by ue=1), leaving freed bap=2 available.
  for (uint16_t i = 2; i < 1022U; ++i) {
    const auto b = topo.allocate_bap_address(uint_to_ue_index(i));
    ASSERT_TRUE(b.has_value());
    EXPECT_NE(*b, 0x001U);
  }
  const auto recycled = topo.allocate_bap_address(uint_to_ue_index(2000));
  ASSERT_TRUE(recycled.has_value());
  EXPECT_EQ(*recycled, 2U);
}

// 3GPP TS 38.401 §6.1 / TS 38.340 §5.2: 3+ hop tree topology routing, Donor IP-to-L2 map, and transit BH-RLC maps.
TEST(cu_cp_iab_routing_test, three_hop_tree_topology_synthesizes_forwarding_ip_and_transit_maps)
{
  iab_topology_manager topo(0x001U, "10.53.3.");

  // Donor (0x001) -> Hop-1 A (0x002) -> Hop-2 C (0x004) -> Hop-3 D (0x005).
  topo.register_donor_du(
      uint_to_cu_cp_du_index(0), int_to_gnb_du_id(1), 0x001U, std::array<uint32_t, 1>{ipv4_u32(10, 53, 3, 1)}, true);
  topo.register_iab_mt(uint_to_ue_index(0),
                       uint_to_cu_cp_du_index(0),
                       0x002U,
                       0x001U,
                       false,
                       std::array<uint32_t, 1>{ipv4_u32(10, 53, 3, 10)},
                       {},
                       1U);
  topo.bind_child_iab_du(uint_to_cu_cp_du_index(1), int_to_gnb_du_id(2), 0x002U, {});

  topo.register_iab_mt(uint_to_ue_index(1),
                       uint_to_cu_cp_du_index(1),
                       0x004U,
                       0x002U,
                       false,
                       std::array<uint32_t, 1>{ipv4_u32(10, 53, 3, 11)},
                       {},
                       1U);
  topo.bind_child_iab_du(uint_to_cu_cp_du_index(2), int_to_gnb_du_id(3), 0x004U, {});

  topo.register_iab_mt(uint_to_ue_index(2),
                       uint_to_cu_cp_du_index(2),
                       0x005U,
                       0x004U,
                       true,
                       std::array<uint32_t, 1>{ipv4_u32(10, 53, 3, 12)},
                       {},
                       1U);

  const iab_route_calculation_result res = iab_route_calculator::calculate(topo.snapshot(), 4U);

  // Verify 3-hop path Donor (1) -> A (2) -> C (4) -> D (5) has path_id=0 and no spurious backup paths in a tree.
  const auto p_it = res.paths_by_pair.find({0x001U, 0x005U});
  ASSERT_NE(p_it, res.paths_by_pair.end());
  ASSERT_EQ(p_it->second.size(), 1U);
  EXPECT_EQ(p_it->second[0].path_id, 0U);
  EXPECT_EQ(p_it->second[0].hops, (std::vector<uint16_t>{0x001U, 0x002U, 0x004U, 0x005U}));

  // Forwarding entries MUST exist for h != dst INCLUDING h == src (0x001 -> 0x002 for dst=0x005).
  const auto& donor_plan = res.node_plans.at(0x001U);
  const auto& a_plan     = res.node_plans.at(0x002U);
  const auto& c_plan     = res.node_plans.at(0x004U);
  const auto& d_plan     = res.node_plans.at(0x005U);

  EXPECT_TRUE(has_route_entry(donor_plan, 0x002U, 0U, 0x002U));
  EXPECT_TRUE(has_route_entry(donor_plan, 0x004U, 0U, 0x002U));
  EXPECT_TRUE(has_route_entry(donor_plan, 0x005U, 0U, 0x002U));
  EXPECT_TRUE(has_route_entry(a_plan, 0x004U, 0U, 0x004U));
  EXPECT_TRUE(has_route_entry(a_plan, 0x005U, 0U, 0x004U));
  EXPECT_TRUE(has_route_entry(a_plan, 0x001U, 0U, 0x001U));
  EXPECT_TRUE(has_route_entry(c_plan, 0x005U, 0U, 0x005U));
  EXPECT_TRUE(has_route_entry(c_plan, 0x001U, 0U, 0x002U));
  EXPECT_TRUE(has_route_entry(d_plan, 0x001U, 0U, 0x004U));

  // Donor-DU DL IP-to-L2 traffic map covers all 3 integrated nodes via path_id=0 and next_hop=0x002.
  EXPECT_TRUE(has_ip_to_l2_entry(donor_plan, ipv4_u32(10, 53, 3, 10), 0x002U, 0U, 0x002U, 1U));
  EXPECT_TRUE(has_ip_to_l2_entry(donor_plan, ipv4_u32(10, 53, 3, 11), 0x004U, 0U, 0x002U, 1U));
  EXPECT_TRUE(has_ip_to_l2_entry(donor_plan, ipv4_u32(10, 53, 3, 12), 0x005U, 0U, 0x002U, 1U));

  // Transit nodes (A=0x002, C=0x004) receive bidirectional bap_layer_bh_rlc_map entries; leaf/origin D has none.
  EXPECT_TRUE(has_transit_map_entry(a_plan, 0x001U, 1U, 0x004U, 1U));
  EXPECT_TRUE(has_transit_map_entry(a_plan, 0x004U, 1U, 0x001U, 1U));
  EXPECT_TRUE(has_transit_map_entry(c_plan, 0x002U, 1U, 0x005U, 1U));
  EXPECT_TRUE(has_transit_map_entry(c_plan, 0x005U, 1U, 0x002U, 1U));
  EXPECT_TRUE(d_plan.bap_layer_bh_rlc_map.empty());
}

// 3GPP TS 38.340 §5.2 / TS 38.473 §8.14.2: Diamond topology cycle prevention, disjoint backup paths,
// and incremental diff rerouting upon link-down / on_du_removed.
TEST(cu_cp_iab_routing_test, diamond_topology_disjoint_backup_paths_and_incremental_rerouting)
{
  iab_topology_manager topo(0x001U, "10.53.3.");

  // Diamond + Hop-3:
  // Donor (0x001) -> A (0x002) & B (0x003) -> C (0x004) -> D (0x005), plus cross-link A<->B creating a cycle.
  topo.register_donor_du(
      uint_to_cu_cp_du_index(0), int_to_gnb_du_id(1), 0x001U, std::array<uint32_t, 1>{ipv4_u32(10, 53, 3, 1)}, true);
  topo.register_iab_mt(uint_to_ue_index(0),
                       uint_to_cu_cp_du_index(0),
                       0x002U,
                       0x001U,
                       false,
                       std::array<uint32_t, 1>{ipv4_u32(10, 53, 3, 10)},
                       {},
                       1U,
                       /*metric=*/1U);
  topo.bind_child_iab_du(uint_to_cu_cp_du_index(1), int_to_gnb_du_id(2), 0x002U, {});

  topo.register_iab_mt(uint_to_ue_index(1),
                       uint_to_cu_cp_du_index(0),
                       0x003U,
                       0x001U,
                       false,
                       std::array<uint32_t, 1>{ipv4_u32(10, 53, 3, 11)},
                       {},
                       1U,
                       /*metric=*/2U);
  topo.bind_child_iab_du(uint_to_cu_cp_du_index(2), int_to_gnb_du_id(3), 0x003U, {});

  topo.register_iab_mt(uint_to_ue_index(2),
                       uint_to_cu_cp_du_index(1),
                       0x004U,
                       0x002U,
                       false,
                       std::array<uint32_t, 1>{ipv4_u32(10, 53, 3, 12)},
                       {},
                       1U,
                       /*metric=*/1U);
  topo.add_or_update_bh_link({.parent_bap_addr   = 0x003U,
                              .child_bap_addr    = 0x004U,
                              .parent_du_index   = uint_to_cu_cp_du_index(2),
                              .child_mt_ue_index = uint_to_ue_index(2),
                              .default_bh_rlc_ch = 1U,
                              .metric            = 2U,
                              .active            = true});
  // Add cycle-inducing cross-link A <-> B.
  topo.add_or_update_bh_link({.parent_bap_addr   = 0x002U,
                              .child_bap_addr    = 0x003U,
                              .parent_du_index   = uint_to_cu_cp_du_index(1),
                              .child_mt_ue_index = uint_to_ue_index(1),
                              .default_bh_rlc_ch = 1U,
                              .metric            = 1U,
                              .active            = true});

  topo.bind_child_iab_du(uint_to_cu_cp_du_index(3), int_to_gnb_du_id(4), 0x004U, {});
  topo.register_iab_mt(uint_to_ue_index(3),
                       uint_to_cu_cp_du_index(3),
                       0x005U,
                       0x004U,
                       false,
                       std::array<uint32_t, 1>{ipv4_u32(10, 53, 3, 13)},
                       {},
                       1U,
                       /*metric=*/1U);

  const iab_route_calculation_result res1 = iab_route_calculator::calculate(topo.snapshot(), 4U);

  // Verify zero cycles across ALL computed paths.
  for (const auto& [pair, paths] : res1.paths_by_pair) {
    (void)pair;
    for (const auto& p : paths) {
      std::unordered_set<uint16_t> seen(p.hops.begin(), p.hops.end());
      EXPECT_EQ(seen.size(), p.hops.size()) << "Cycle detected in computed path!";
    }
  }

  // Verify Donor -> C (0x004) has primary path_id=0 (via A=0x002) and node/link-disjoint path_id=1 (via B=0x003).
  const auto& dc_paths = res1.paths_by_pair.at({0x001U, 0x004U});
  ASSERT_GE(dc_paths.size(), 2U);
  EXPECT_EQ(dc_paths[0].path_id, 0U);
  EXPECT_EQ(dc_paths[0].hops, (std::vector<uint16_t>{0x001U, 0x002U, 0x004U}));
  EXPECT_EQ(dc_paths[1].path_id, 1U);
  EXPECT_EQ(dc_paths[1].hops, (std::vector<uint16_t>{0x001U, 0x003U, 0x004U}));

  // Verify Donor -> Hop-3 D (0x005) has primary via A (path_id=0) and backup via B (path_id=1).
  const auto& dd_paths = res1.paths_by_pair.at({0x001U, 0x005U});
  ASSERT_GE(dd_paths.size(), 2U);
  EXPECT_EQ(dd_paths[0].hops, (std::vector<uint16_t>{0x001U, 0x002U, 0x004U, 0x005U}));
  EXPECT_EQ(dd_paths[1].hops, (std::vector<uint16_t>{0x001U, 0x003U, 0x004U, 0x005U}));

  const auto& donor_plan1 = res1.node_plans.at(0x001U);
  EXPECT_TRUE(has_route_entry(donor_plan1, 0x004U, 0U, 0x002U));
  EXPECT_TRUE(has_route_entry(donor_plan1, 0x004U, 1U, 0x003U));
  EXPECT_TRUE(has_route_entry(donor_plan1, 0x005U, 0U, 0x002U));
  EXPECT_TRUE(has_route_entry(donor_plan1, 0x005U, 1U, 0x003U));

  // Commit Donor-DU initial plan; unchanged recalculation produces empty diff.
  const iab_du_route_diff init_diff = iab_route_calculator::compute_route_diff(&donor_plan1, nullptr);
  EXPECT_FALSE(init_diff.empty());
  topo.commit_du_routing_plan(0x001U, init_diff.updated_committed_plan);
  EXPECT_TRUE(iab_route_calculator::compute_route_diff(&donor_plan1, topo.find_committed_plan(0x001U)).empty());

  // Simulate Hop-1 A DU removal (on_du_removed(1)) -> disables A->C and A<->B, forcing C & D to reroute via B.
  EXPECT_TRUE(topo.on_du_removed(uint_to_cu_cp_du_index(1)));
  const iab_route_calculation_result res2        = iab_route_calculator::calculate(topo.snapshot(), 4U);
  const auto&                        donor_plan2 = res2.node_plans.at(0x001U);

  const auto& dd_paths2 = res2.paths_by_pair.at({0x001U, 0x005U});
  ASSERT_EQ(dd_paths2.size(), 1U);
  EXPECT_EQ(dd_paths2[0].hops, (std::vector<uint16_t>{0x001U, 0x003U, 0x004U, 0x005U}));

  // Diff against committed Donor plan updates primary routes for 0x004/0x005 to next_hop=0x003,
  // removes old path_id=1 routes and old ip_to_l2 entries via 0x002, and installs ip_to_l2 via 0x003.
  const iab_du_route_diff reroute_diff =
      iab_route_calculator::compute_route_diff(&donor_plan2, topo.find_committed_plan(0x001U));
  EXPECT_FALSE(reroute_diff.empty());
  EXPECT_FALSE(reroute_diff.bap_map_req.bh_routing_info_added_list.empty());
  EXPECT_FALSE(reroute_diff.bap_map_req.bh_routing_info_removed_list.empty());
  EXPECT_FALSE(reroute_diff.bap_map_req.ip_to_l2_traffic_map_to_rem.empty());
  EXPECT_FALSE(reroute_diff.bap_map_req.ip_to_l2_traffic_map_to_add.empty());
  EXPECT_TRUE(has_ip_to_l2_entry(reroute_diff.updated_committed_plan, ipv4_u32(10, 53, 3, 12), 0x004U, 0U, 0x003U, 1U));
  EXPECT_TRUE(has_ip_to_l2_entry(reroute_diff.updated_committed_plan, ipv4_u32(10, 53, 3, 13), 0x005U, 0U, 0x003U, 1U));
}

// 3GPP TS 38.473 §9.3.1.99: TrafficMappingInfo CHOICE split when both IP-to-L2 and BAP-layer BH-RLC maps exist.
TEST(cu_cp_iab_routing_test, proc32_splits_asn1_traffic_mapping_info_choice)
{
  f1ap_bap_mapping_configuration_request combined;
  combined.bh_routing_info_added_list.push_back({{0x004U, 0U}, 0x004U, false});
  f1ap_ip_to_layer2_traffic_mapping_item ip_item;
  ip_item.mapping_info_idx                 = 7;
  ip_item.dest_iab_tnl_address.type        = f1ap_iab_tnl_address::addr_type::ipv4;
  ip_item.dest_iab_tnl_address.ipv4_addr   = {10, 53, 3, 11};
  ip_item.bh_info.bap_routing_id           = f1ap_bap_routing_id{0x004U, 0U};
  ip_item.bh_info.egress_bh_rlc_ch_list.push_back({0x004U, 1U});
  combined.ip_to_l2_traffic_map_to_add.push_back(ip_item);
  combined.bap_layer_bh_rlc_map_to_add.push_back({9U, 0x001U, 1U, 0x004U, 1U});

  const std::vector<f1ap_bap_mapping_configuration_request> pdus =
      iab_route_calculator::split_bap_mapping_requests(combined);
  ASSERT_EQ(pdus.size(), 2U);

  asn1::f1ap::bap_map_cfg_ies_container c1;
  fill_asn1_bap_map_cfg_request(c1, pdus[0]);
  const f1ap_bap_mapping_configuration_request roundtrip1 = asn1_to_bap_map_cfg_request(c1);
  ASSERT_EQ(roundtrip1.bh_routing_info_added_list.size(), 1U);
  ASSERT_EQ(roundtrip1.ip_to_l2_traffic_map_to_add.size(), 1U);
  EXPECT_EQ(roundtrip1.ip_to_l2_traffic_map_to_add[0].mapping_info_idx, 7U);
  EXPECT_TRUE(roundtrip1.bap_layer_bh_rlc_map_to_add.empty());

  asn1::f1ap::bap_map_cfg_ies_container c2;
  fill_asn1_bap_map_cfg_request(c2, pdus[1]);
  const f1ap_bap_mapping_configuration_request roundtrip2 = asn1_to_bap_map_cfg_request(c2);
  EXPECT_TRUE(roundtrip2.ip_to_l2_traffic_map_to_add.empty());
  ASSERT_EQ(roundtrip2.bap_layer_bh_rlc_map_to_add.size(), 1U);
  EXPECT_EQ(roundtrip2.bap_layer_bh_rlc_map_to_add[0].mapping_info_idx, 9U);
}

// 3GPP TS 38.473 §8.2.3 & §8.14.2: Live cu_cp_impl child-before-Donor disambiguation, Proc 32 dispatch to
// bap_mapping_capable Donor-DU, commit-only-on-ACK, and skip of non-capable DUs.
TEST(cu_cp_iab_routing_test, live_cu_cp_dispatches_proc32_only_to_bap_capable_du_and_disambiguates_child)
{
  // Subtest A: bap_mapping_capable Donor-DU + child-before-Donor disambiguation + commit-only-on-ACK.
  {
    live_iab_routing_env env;
    test_helpers::served_cell_item_info donor_cell;
    f1ap_message                        f1_resp;
    const size_t donor_slot =
        env.connect_du(int_to_gnb_du_id(0x11), donor_cell, /*bap_addr=*/0x001U, "10.53.3.1", f1_resp);
    ASSERT_TRUE(f1_resp.pdu.successful_outcome().value.f1_setup_resp()->bap_address_present);
    EXPECT_EQ(f1_resp.pdu.successful_outcome().value.f1_setup_resp()->bap_address.to_number(), 0x001U);

    // Attach IAB-MT #1 on Donor-DU -> InitialContextSetupResponse finishes non-blockingly,
    // and Donor-DU receives F1AP Proc 32 BAPMappingConfiguration!
    env.attach_iab_mt_stage1(donor_slot,
                             nr_cell_global_id_t{donor_cell.plmn_id, donor_cell.nci},
                             int_to_gnb_du_ue_f1ap_id(10),
                             to_rnti(0x4601),
                             uint_to_amf_ue_id(100),
                             ipv4_u32(10, 53, 3, 10));

    f1ap_message proc32_pdu;
    ASSERT_TRUE(env.wait_f1ap_tx(donor_slot, proc32_pdu));
    ASSERT_EQ(proc32_pdu.pdu.type().value, asn1::f1ap::f1ap_pdu_c::types_opts::init_msg);
    ASSERT_EQ(proc32_pdu.pdu.init_msg().value.type().value,
              asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::bap_map_cfg);

    const auto&                       asn_cfg = proc32_pdu.pdu.init_msg().value.bap_map_cfg();
    const f1ap_bap_mapping_configuration_request parsed = asn1_to_bap_map_cfg_request(*asn_cfg);
    ASSERT_EQ(parsed.bh_routing_info_added_list.size(), 1U);
    EXPECT_EQ(parsed.bh_routing_info_added_list[0].routing_id.bap_address, 2U);
    EXPECT_EQ(parsed.bh_routing_info_added_list[0].routing_id.bap_path_id, 0U);
    EXPECT_EQ(parsed.bh_routing_info_added_list[0].next_hop_bap_address, 2U);
    ASSERT_EQ(parsed.ip_to_l2_traffic_map_to_add.size(), 1U);
    EXPECT_EQ(iab_topology_manager::ipv4_bytes_to_u32(parsed.ip_to_l2_traffic_map_to_add[0].dest_iab_tnl_address.ipv4_addr),
              ipv4_u32(10, 53, 3, 10));

    // Respond with Failure first -> committed snapshot MUST remain empty!
    env.dus[donor_slot]->push_ul_pdu(make_bap_mapping_fail(asn_cfg->transaction_id));
    ASSERT_TRUE(env.tick_until(std::chrono::milliseconds{200}, [&]() {
      return env.cu_cp->get_iab_topology_manager()->find_committed_plan(0x001U) == nullptr;
    }));

    // Connect child IAB-DU WITHOUT bap_address, carrying only its Stage-1 TNL IP 10.53.3.10.
    // Child-before-Donor disambiguation MUST bind it as child bap=2 (NOT Donor) and return UL BH non-UP map.
    test_helpers::served_cell_item_info child_cell;
    child_cell.nci = nr_cell_identity::create(gnb_id_t{411, 22}, 1U).value();
    child_cell.pci = 1;
    f1ap_message child_f1_resp;
    env.connect_du(int_to_gnb_du_id(0x22), child_cell, /*bap_addr=*/std::nullopt, "10.53.3.10", child_f1_resp);
    const auto& child_resp_ies = child_f1_resp.pdu.successful_outcome().value.f1_setup_resp();
    ASSERT_TRUE(child_resp_ies->bap_address_present);
    EXPECT_EQ(child_resp_ies->bap_address.to_number(), 2U);
    EXPECT_TRUE(child_resp_ies->transport_layer_address_info_present);
    EXPECT_TRUE(child_resp_ies->ul_bh_non_up_traffic_map_present);

    // Child F1Setup triggered route update -> Donor receives Proc 32 again (since previous snapshot wasn't committed);
    // ACK it this time and verify snapshot commits!
    ASSERT_TRUE(env.wait_f1ap_tx(donor_slot, proc32_pdu));
    ASSERT_EQ(proc32_pdu.pdu.init_msg().value.type().value,
              asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::bap_map_cfg);
    env.dus[donor_slot]->push_ul_pdu(
        make_bap_mapping_ack(proc32_pdu.pdu.init_msg().value.bap_map_cfg()->transaction_id));
    ASSERT_TRUE(env.tick_until(std::chrono::milliseconds{500}, [&]() {
      return env.cu_cp->get_iab_topology_manager()->find_committed_plan(0x001U) != nullptr;
    }));
  }

  // Subtest B: Non-bap_mapping_capable DU (no bap_address in F1SetupRequest) MUST NOT receive Proc 32.
  {
    live_iab_routing_env                env;
    test_helpers::served_cell_item_info donor_cell;
    f1ap_message                        f1_resp;
    const size_t donor_slot =
        env.connect_du(int_to_gnb_du_id(0x11), donor_cell, /*bap_addr=*/std::nullopt, std::nullopt, f1_resp);

    env.attach_iab_mt_stage1(donor_slot,
                             nr_cell_global_id_t{donor_cell.plmn_id, donor_cell.nci},
                             int_to_gnb_du_ue_f1ap_id(10),
                             to_rnti(0x4601),
                             uint_to_amf_ue_id(100),
                             ipv4_u32(10, 53, 3, 10));

    f1ap_message unexpected_pdu;
    EXPECT_FALSE(env.wait_f1ap_tx(donor_slot, unexpected_pdu, std::chrono::milliseconds{100}));
  }

  // Subtest C: Live multi-hop cu_cp_impl (Donor 0x001 -> Hop-1 IAB-DU 0x002 -> Hop-2 IAB-MT 0x003)
  // dispatches Proc 32 to Donor and split Proc 32 (routing + transit BH-RLC map) to Hop-1 DU.
  {
    live_iab_routing_env                env;
    test_helpers::served_cell_item_info donor_cell;
    f1ap_message                        f1_resp;
    const size_t donor_slot =
        env.connect_du(int_to_gnb_du_id(0x11), donor_cell, /*bap_addr=*/0x001U, "10.53.3.1", f1_resp);

    // Hop-1 IAB-MT (bap=0x002, IP=10.53.3.10) attaches on Donor-DU.
    env.attach_iab_mt_stage1(donor_slot,
                             nr_cell_global_id_t{donor_cell.plmn_id, donor_cell.nci},
                             int_to_gnb_du_ue_f1ap_id(10),
                             to_rnti(0x4601),
                             uint_to_amf_ue_id(100),
                             ipv4_u32(10, 53, 3, 10));

    f1ap_message pdu;
    ASSERT_TRUE(env.wait_f1ap_tx(donor_slot, pdu));
    ASSERT_EQ(pdu.pdu.init_msg().value.type().value,
              asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::bap_map_cfg);
    env.dus[donor_slot]->push_ul_pdu(make_bap_mapping_ack(pdu.pdu.init_msg().value.bap_map_cfg()->transaction_id));
    ASSERT_TRUE(env.tick_until(std::chrono::milliseconds{500}, [&]() {
      return env.cu_cp->get_iab_topology_manager()->find_committed_plan(0x001U) != nullptr;
    }));

    // Hop-1 child IAB-DU connects WITH bap_address=0x002 (bap_mapping_capable=true).
    test_helpers::served_cell_item_info hop1_cell;
    hop1_cell.nci = nr_cell_identity::create(gnb_id_t{411, 22}, 1U).value();
    hop1_cell.pci = 1;
    f1ap_message hop1_f1_resp;
    const size_t hop1_slot =
        env.connect_du(int_to_gnb_du_id(0x22), hop1_cell, /*bap_addr=*/0x002U, "10.53.3.10", hop1_f1_resp);
    ASSERT_TRUE(env.wait_f1ap_tx(hop1_slot, pdu));
    ASSERT_EQ(pdu.pdu.init_msg().value.type().value,
              asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::bap_map_cfg);
    env.dus[hop1_slot]->push_ul_pdu(make_bap_mapping_ack(pdu.pdu.init_msg().value.bap_map_cfg()->transaction_id));
    ASSERT_TRUE(env.tick_until(std::chrono::milliseconds{500}, [&]() {
      return env.cu_cp->get_iab_topology_manager()->find_committed_plan(0x002U) != nullptr;
    }));

    // Hop-2 IAB-MT (bap=0x003, IP=10.53.3.11) attaches via Hop-1 DU, while Proc 34 goes to Donor-DU.
    env.attach_iab_mt_stage1(hop1_slot,
                             nr_cell_global_id_t{hop1_cell.plmn_id, hop1_cell.nci},
                             int_to_gnb_du_ue_f1ap_id(20),
                             to_rnti(0x4602),
                             uint_to_amf_ue_id(101),
                             ipv4_u32(10, 53, 3, 11),
                             donor_slot);

    // Donor receives Proc 32 for Hop-2 (bap=3, next_hop=2, IP=10.53.3.11).
    ASSERT_TRUE(env.wait_f1ap_tx(donor_slot, pdu));
    ASSERT_EQ(pdu.pdu.init_msg().value.type().value,
              asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::bap_map_cfg);
    const f1ap_bap_mapping_configuration_request donor_upd =
        asn1_to_bap_map_cfg_request(*pdu.pdu.init_msg().value.bap_map_cfg());
    EXPECT_FALSE(donor_upd.bh_routing_info_added_list.empty());
    EXPECT_FALSE(donor_upd.ip_to_l2_traffic_map_to_add.empty());
    EXPECT_EQ(donor_upd.ip_to_l2_traffic_map_to_add[0].bh_info.bap_routing_id->bap_address, 3U);
    EXPECT_EQ(donor_upd.ip_to_l2_traffic_map_to_add[0].bh_info.egress_bh_rlc_ch_list[0].next_hop_bap_address, 2U);
    env.dus[donor_slot]->push_ul_pdu(make_bap_mapping_ack(pdu.pdu.init_msg().value.bap_map_cfg()->transaction_id));

    // Hop-1 DU receives Proc 32 containing routing + transit BH-RLC channel mappings (0x001 <-> 0x003).
    ASSERT_TRUE(env.wait_f1ap_tx(hop1_slot, pdu));
    ASSERT_EQ(pdu.pdu.init_msg().value.type().value,
              asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::bap_map_cfg);
    const f1ap_bap_mapping_configuration_request hop1_upd =
        asn1_to_bap_map_cfg_request(*pdu.pdu.init_msg().value.bap_map_cfg());
    EXPECT_FALSE(hop1_upd.bh_routing_info_added_list.empty());
    EXPECT_EQ(hop1_upd.bap_layer_bh_rlc_map_to_add.size(), 2U);
    env.dus[hop1_slot]->push_ul_pdu(make_bap_mapping_ack(pdu.pdu.init_msg().value.bap_map_cfg()->transaction_id));

    ASSERT_TRUE(env.tick_until(std::chrono::milliseconds{500}, [&]() {
      const auto* hop1_committed = env.cu_cp->get_iab_topology_manager()->find_committed_plan(0x002U);
      return hop1_committed != nullptr and hop1_committed->bap_layer_bh_rlc_map.size() == 2U;
    }));
  }
}

// Gate-2 [M2]: When Proc 32 CHOICE splitting emits two PDUs and PDU #0 is ACKed while PDU #1 fails,
// CU-CP commits PDU #0's prefix state so the next route update retries ONLY PDU #1 (no duplicate PDU #0).
TEST(cu_cp_iab_routing_test, split_proc32_partial_ack_commits_prefix_and_retries_only_bh_rlc_map)
{
  live_iab_routing_env                env;
  test_helpers::served_cell_item_info donor_cell;
  f1ap_message                        f1_resp;
  const size_t donor_slot =
      env.connect_du(int_to_gnb_du_id(0x11), donor_cell, /*bap_addr=*/0x001U, "10.53.3.1", f1_resp);

  // Attach MT1 (0x002, 10.53.3.10) on Donor -> ACK single Proc 32.
  env.attach_iab_mt_stage1(donor_slot,
                           nr_cell_global_id_t{donor_cell.plmn_id, donor_cell.nci},
                           int_to_gnb_du_ue_f1ap_id(10),
                           to_rnti(0x4601),
                           uint_to_amf_ue_id(100),
                           ipv4_u32(10, 53, 3, 10));

  f1ap_message pdu;
  ASSERT_TRUE(env.wait_f1ap_tx(donor_slot, pdu));
  ASSERT_EQ(pdu.pdu.init_msg().value.type().value, asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::bap_map_cfg);
  env.dus[donor_slot]->push_ul_pdu(make_bap_mapping_ack(pdu.pdu.init_msg().value.bap_map_cfg()->transaction_id));
  ASSERT_TRUE(env.tick_until(std::chrono::milliseconds{500}, [&]() {
    const auto* committed = env.cu_cp->get_iab_topology_manager()->find_committed_plan(0x001U);
    return committed != nullptr and committed->ip_to_l2_traffic_map.size() == 1U;
  }));

  // Attach MT2 (0x003, 10.53.3.11) on Donor -> Donor becomes transit between 0x002 <-> 0x003 AND gets
  // ip_to_l2 for 10.53.3.11, so split_bap_mapping_requests produces 2 PDUs: pdu0 (routing+ip2l2), pdu1 (bh_rlc_map).
  env.attach_iab_mt_stage1(donor_slot,
                           nr_cell_global_id_t{donor_cell.plmn_id, donor_cell.nci},
                           int_to_gnb_du_ue_f1ap_id(11),
                           to_rnti(0x4602),
                           uint_to_amf_ue_id(101),
                           ipv4_u32(10, 53, 3, 11));

  // PDU #0: routing + ip_to_l2 -> ACK it.
  ASSERT_TRUE(env.wait_f1ap_tx(donor_slot, pdu));
  ASSERT_EQ(pdu.pdu.init_msg().value.type().value, asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::bap_map_cfg);
  const f1ap_bap_mapping_configuration_request pdu0 =
      asn1_to_bap_map_cfg_request(*pdu.pdu.init_msg().value.bap_map_cfg());
  EXPECT_FALSE(pdu0.bh_routing_info_added_list.empty());
  EXPECT_FALSE(pdu0.ip_to_l2_traffic_map_to_add.empty());
  EXPECT_TRUE(pdu0.bap_layer_bh_rlc_map_to_add.empty());
  env.dus[donor_slot]->push_ul_pdu(make_bap_mapping_ack(pdu.pdu.init_msg().value.bap_map_cfg()->transaction_id));

  // PDU #1: transit bap_layer_bh_rlc_map -> reject with Failure!
  ASSERT_TRUE(env.wait_f1ap_tx(donor_slot, pdu));
  ASSERT_EQ(pdu.pdu.init_msg().value.type().value, asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::bap_map_cfg);
  const f1ap_bap_mapping_configuration_request pdu1 =
      asn1_to_bap_map_cfg_request(*pdu.pdu.init_msg().value.bap_map_cfg());
  EXPECT_TRUE(pdu1.bh_routing_info_added_list.empty());
  EXPECT_TRUE(pdu1.ip_to_l2_traffic_map_to_add.empty());
  EXPECT_EQ(pdu1.bap_layer_bh_rlc_map_to_add.size(), 2U);
  env.dus[donor_slot]->push_ul_pdu(make_bap_mapping_fail(pdu.pdu.init_msg().value.bap_map_cfg()->transaction_id));

  // Donor snapshot MUST reflect ACKed PDU #0 (routing + 2 ip_to_l2 entries) while keeping bh_rlc_map empty.
  ASSERT_TRUE(env.tick_until(std::chrono::milliseconds{500}, [&]() {
    const auto* committed = env.cu_cp->get_iab_topology_manager()->find_committed_plan(0x001U);
    return committed != nullptr and committed->ip_to_l2_traffic_map.size() == 2U and
           committed->bap_layer_bh_rlc_map.empty() and has_route_entry(*committed, 0x003U, 0U, 0x003U);
  }));

  // Trigger another route update via Child MT1 DU F1Setup (which leaves Donor's topology unchanged).
  // Donor MUST receive ONLY PDU #1 (bap_layer_bh_rlc_map_to_add), NOT re-sending PDU #0!
  test_helpers::served_cell_item_info child1_cell;
  child1_cell.nci = nr_cell_identity::create(gnb_id_t{411, 22}, 1U).value();
  child1_cell.pci = 1;
  f1ap_message child1_f1_resp;
  env.connect_du(int_to_gnb_du_id(0x22), child1_cell, /*bap_addr=*/0x002U, "10.53.3.10", child1_f1_resp);

  ASSERT_TRUE(env.wait_f1ap_tx(donor_slot, pdu));
  ASSERT_EQ(pdu.pdu.init_msg().value.type().value, asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::bap_map_cfg);
  const f1ap_bap_mapping_configuration_request retry_pdu =
      asn1_to_bap_map_cfg_request(*pdu.pdu.init_msg().value.bap_map_cfg());
  EXPECT_TRUE(retry_pdu.bh_routing_info_added_list.empty());
  EXPECT_TRUE(retry_pdu.bh_routing_info_removed_list.empty());
  EXPECT_TRUE(retry_pdu.ip_to_l2_traffic_map_to_add.empty());
  EXPECT_TRUE(retry_pdu.ip_to_l2_traffic_map_to_rem.empty());
  EXPECT_EQ(retry_pdu.bap_layer_bh_rlc_map_to_add.size(), 2U);
  env.dus[donor_slot]->push_ul_pdu(make_bap_mapping_ack(pdu.pdu.init_msg().value.bap_map_cfg()->transaction_id));

  ASSERT_TRUE(env.tick_until(std::chrono::milliseconds{500}, [&]() {
    const auto* committed = env.cu_cp->get_iab_topology_manager()->find_committed_plan(0x001U);
    return committed != nullptr and committed->ip_to_l2_traffic_map.size() == 2U and
           committed->bap_layer_bh_rlc_map.size() == 2U;
  }));
}

// Gate-2 [M3]: Fallback IPv4 pool exhaustion returns std::nullopt without duplicate IP collision,
// and live iab_integration_routine / Proc 34 fail cleanly on exhaustion.
TEST(cu_cp_iab_routing_test, fallback_ipv4_pool_exhaustion_returns_nullopt_without_collision)
{
  // Part A: iab_topology_manager direct exhaustion check across all 253 host addresses [2..254].
  {
    iab_topology_manager topo(0x001U, "10.53.3.");
    topo.register_donor_du(
        uint_to_cu_cp_du_index(0), int_to_gnb_du_id(1), 0x001U, std::array<uint32_t, 1>{ipv4_u32(10, 53, 3, 1)}, true);

    std::unordered_set<uint32_t> seen;
    for (unsigned i = 0; i < 253U; ++i) {
      const std::optional<uint32_t> ip = topo.allocate_fallback_ipv4(uint_to_ue_index(i));
      ASSERT_TRUE(ip.has_value()) << "Expected allocation to succeed at i=" << i;
      EXPECT_NE(*ip, ipv4_u32(10, 53, 3, 1));
      EXPECT_TRUE(seen.insert(*ip).second) << "Collision detected at i=" << i;
    }
    EXPECT_EQ(seen.size(), 253U);

    // 254th allocation MUST fail cleanly with std::nullopt instead of colliding with preferred_ip.
    EXPECT_FALSE(topo.allocate_fallback_ipv4(uint_to_ue_index(0)).has_value());
    EXPECT_FALSE(topo.allocate_fallback_ipv4(uint_to_ue_index(999)).has_value());

    f1ap_iab_tnl_address_request proc34_req;
    proc34_req.ipv4_addresses_requested = f1ap_iab_tnl_addresses_requested{.all_traffic = 1};
    const f1ap_iab_tnl_address_response proc34_resp = topo.allocate_tnl_addresses_for_du(proc34_req);
    EXPECT_FALSE(proc34_resp.success);
  }

  // Part B: Live cu_cp_impl integration routine aborts cleanly before RRCReconfiguration when IPv4 pool is exhausted.
  {
    live_iab_routing_env                env;
    test_helpers::served_cell_item_info donor_cell;
    f1ap_message                        f1_resp;
    const size_t donor_slot =
        env.connect_du(int_to_gnb_du_id(0x11), donor_cell, /*bap_addr=*/0x001U, "10.53.3.1", f1_resp);

    // Drain all 253 usable IPv4 addresses in the live CU-CP topology manager.
    iab_topology_manager* topo = env.cu_cp->get_iab_topology_manager();
    ASSERT_NE(topo, nullptr);
    for (unsigned i = 0; i < 253U; ++i) {
      ASSERT_TRUE(topo->allocate_fallback_ipv4(uint_to_ue_index(1000U + i)).has_value());
    }
    EXPECT_FALSE(topo->allocate_fallback_ipv4(uint_to_ue_index(9999U)).has_value());

    // Drive Stage-1 UE up to Proc 34 + UEContextModificationRequest, rejecting Proc 34 with unspecified so
    // iab_integration_routine exercises allocate_fallback_ipv4.
    const auto                  cgi       = nr_cell_global_id_t{donor_cell.plmn_id, donor_cell.nci};
    const gnb_du_ue_f1ap_id_t   du_ue_id  = int_to_gnb_du_ue_f1ap_id(15);
    const rnti_t                crnti     = to_rnti(0x4615);
    const amf_ue_id_t           amf_ue_id = uint_to_amf_ue_id(150);

    f1ap_message init_ul = test_helpers::generate_init_ul_rrc_message_transfer(du_ue_id, crnti);
    init_ul.pdu.init_msg().value.init_ul_rrc_msg_transfer()->nr_cgi = cgi_to_asn1(cgi);
    env.dus[donor_slot]->push_ul_pdu(init_ul);

    f1ap_message f1ap_pdu;
    ASSERT_TRUE(env.wait_f1ap_tx(donor_slot, f1ap_pdu));
    const gnb_cu_ue_f1ap_id_t cu_ue_id =
        int_to_gnb_cu_ue_f1ap_id(f1ap_pdu.pdu.init_msg().value.dl_rrc_msg_transfer()->gnb_cu_ue_f1ap_id);
    env.dus[donor_slot]->push_rrc_ul_dcch_message(du_ue_id, srb_id_t::srb1, create_iab_rrc_setup_complete(false));

    ngap_message ngap_pdu;
    ASSERT_TRUE(env.wait_ngap_tx(ngap_pdu));
    const ran_ue_id_t ran_ue_id = uint_to_ran_ue_id(ngap_pdu.pdu.init_msg().value.init_ue_msg()->ran_ue_ngap_id);

    env.amf->push_tx_pdu(generate_downlink_nas_transport_message(amf_ue_id, ran_ue_id));
    ASSERT_TRUE(env.wait_f1ap_tx(donor_slot, f1ap_pdu));
    env.dus[donor_slot]->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
        du_ue_id,
        cu_ue_id,
        srb_id_t::srb1,
        make_byte_buffer("00013a0abf002b96882dac46355c4f34464ddaf7b43fde37ae8000000000").value()));
    ASSERT_TRUE(env.wait_ngap_tx(ngap_pdu));

    env.amf->push_tx_pdu(generate_downlink_nas_transport_message(amf_ue_id, ran_ue_id));
    ASSERT_TRUE(env.wait_f1ap_tx(donor_slot, f1ap_pdu));
    env.dus[donor_slot]->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
        du_ue_id,
        cu_ue_id,
        srb_id_t::srb1,
        make_byte_buffer("00023a1cbf0243241cb5003f002f3b80048290a1b283800000f8b880103f0020bc800680807888787f800008192a3b4"
                         "c080080170170700c0080a980808000000000")
            .value()));
    ASSERT_TRUE(env.wait_ngap_tx(ngap_pdu));

    ngap_message ics_req = generate_valid_initial_context_setup_request_message(amf_ue_id, ran_ue_id);
    auto&        asn_ics = ics_req.pdu.init_msg().value.init_context_setup_request();
    asn_ics->iab_authorized_present = true;
    asn_ics->iab_authorized         = asn1::ngap::iab_authorized_opts::authorized;
    env.amf->push_tx_pdu(ics_req);

    ASSERT_TRUE(env.wait_f1ap_tx(donor_slot, f1ap_pdu));
    env.dus[donor_slot]->push_ul_pdu(test_helpers::generate_ue_context_setup_response(cu_ue_id, du_ue_id));
    env.dus[donor_slot]->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
        du_ue_id, cu_ue_id, srb_id_t::srb1, make_byte_buffer("00032a00fd5ec7ff").value()));

    ASSERT_TRUE(env.wait_f1ap_tx(donor_slot, f1ap_pdu));
    auto cap_info = test_helpers::create_ue_capability_info(2, false);
    env.dus[donor_slot]->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
        du_ue_id, cu_ue_id, srb_id_t::srb1, generate_protected_ul_dcch_pdu(cap_info, 4)));

    // Registration Accept.
    ASSERT_TRUE(env.wait_f1ap_tx(donor_slot, f1ap_pdu));

    // Proc 34 IABTNLAddressRequest -> reject with unspecified so fallback runs and hits exhausted pool.
    ASSERT_TRUE(env.wait_f1ap_tx(donor_slot, f1ap_pdu));
    ASSERT_EQ(f1ap_pdu.pdu.init_msg().value.type().value,
              asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::iab_tnl_address_request);
    {
      f1ap_message tnl_fail_pdu;
      tnl_fail_pdu.pdu.set_unsuccessful_outcome().load_info_obj(ASN1_F1AP_ID_IAB_TNL_ADDRESS_ALLOC);
      auto& fail                    = tnl_fail_pdu.pdu.unsuccessful_outcome().value.iab_tnl_address_fail();
      fail->transaction_id          = f1ap_pdu.pdu.init_msg().value.iab_tnl_address_request()->transaction_id;
      fail->cause.set_radio_network().value = asn1::f1ap::cause_radio_network_opts::unspecified;
      env.dus[donor_slot]->push_ul_pdu(tnl_fail_pdu);
    }

    // UEContextModificationRequest succeeds, then iab_integration_routine MUST abort before RRCReconfiguration!
    ASSERT_TRUE(env.wait_f1ap_tx(donor_slot, f1ap_pdu));
    ASSERT_EQ(f1ap_pdu.pdu.init_msg().value.type().value,
              asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::ue_context_mod_request);
    env.dus[donor_slot]->push_ul_pdu(test_helpers::generate_ue_context_modification_response(
        du_ue_id, cu_ue_id, crnti, {}, {}, generate_container_with_cell_group_config()));

    ASSERT_TRUE(env.wait_ngap_tx(ngap_pdu));
    ASSERT_TRUE(test_helpers::is_valid_initial_context_setup_response(ngap_pdu));

    f1ap_message unexpected_rrc;
    EXPECT_FALSE(env.wait_f1ap_tx(donor_slot, unexpected_rrc, std::chrono::milliseconds{100}));
    EXPECT_EQ(topo->find_node(0x002U), nullptr);
  }
}

TEST(cu_cp_iab_routing_test, migrate_iab_mt_parent_preserves_subtree_and_prevents_old_ue_removal_drop)
{
  iab_topology_manager topo(0x001U, "10.53.3.");
  const uint32_t       donor_ip  = ipv4_u32(10, 53, 3, 1);
  const uint32_t       p_a_ip    = ipv4_u32(10, 53, 3, 10);
  const uint32_t       p_b_ip    = ipv4_u32(10, 53, 3, 11);
  const uint32_t       iab2_ip   = ipv4_u32(10, 53, 3, 12);
  const uint32_t       child3_ip = ipv4_u32(10, 53, 3, 13);

  ASSERT_TRUE(topo.register_donor_du(uint_to_cu_cp_du_index(0), int_to_gnb_du_id(0x11), 0x001U, {&donor_ip, 1}, true));
  ASSERT_TRUE(topo.register_iab_mt(
      uint_to_ue_index(1), uint_to_cu_cp_du_index(0), 0x002U, 0x001U, false, {&p_a_ip, 1}, {}, 1U));
  EXPECT_TRUE(topo.bind_child_iab_du(uint_to_cu_cp_du_index(1), int_to_gnb_du_id(0x22), 0x002U, {&p_a_ip, 1}).matched);
  ASSERT_TRUE(topo.register_iab_mt(
      uint_to_ue_index(2), uint_to_cu_cp_du_index(0), 0x004U, 0x001U, false, {&p_b_ip, 1}, {}, 1U));
  EXPECT_TRUE(topo.bind_child_iab_du(uint_to_cu_cp_du_index(2), int_to_gnb_du_id(0x44), 0x004U, {&p_b_ip, 1}).matched);

  // Register Hop-2 IAB2 (bap=0x003, ue=3) under Parent A (0x002), and Hop-3 child (bap=0x005, ue=4) under IAB2 (0x003).
  ASSERT_TRUE(topo.register_iab_mt(
      uint_to_ue_index(3), uint_to_cu_cp_du_index(1), 0x003U, 0x002U, true, {&iab2_ip, 1}, {}, 1U));
  EXPECT_TRUE(topo.bind_child_iab_du(uint_to_cu_cp_du_index(3), int_to_gnb_du_id(0x33), 0x003U, {&iab2_ip, 1}).matched);
  ASSERT_TRUE(topo.register_iab_mt(
      uint_to_ue_index(4), uint_to_cu_cp_du_index(3), 0x005U, 0x003U, false, {&child3_ip, 1}, {}, 1U));

  const iab_route_calculation_result before = iab_route_calculator::calculate(topo.snapshot(), 4U);
  EXPECT_TRUE(has_route_entry(before.node_plans.at(0x001U), 0x003U, 0U, 0x002U));
  EXPECT_TRUE(has_route_entry(before.node_plans.at(0x001U), 0x005U, 0U, 0x002U));

  // Migrate IAB2 (old_ue=3 -> new_ue=30) to Parent B (du=2, bap=0x004).
  ASSERT_TRUE(topo.migrate_iab_mt_parent(
      uint_to_ue_index(3), uint_to_ue_index(30), uint_to_cu_cp_du_index(2), 0x004U, 1U));

  // Removing old_ue=3 must now be a safe no-op that preserves 0x003, its DU, TNL IP, and child 0x005.
  EXPECT_FALSE(topo.on_ue_removed(uint_to_ue_index(3)));
  const iab_node_record* iab2 = topo.find_node(0x003U);
  ASSERT_NE(iab2, nullptr);
  EXPECT_EQ(iab2->mt_ue_index, uint_to_ue_index(30));
  EXPECT_EQ(iab2->parent_du_index, uint_to_cu_cp_du_index(2));
  EXPECT_EQ(iab2->parent_bap_address, 0x004U);
  EXPECT_EQ(iab2->du_index, uint_to_cu_cp_du_index(3));
  EXPECT_EQ(iab2->tnl_ipv4_addrs, (std::vector<uint32_t>{iab2_ip}));
  ASSERT_NE(topo.find_node(0x005U), nullptr);
  EXPECT_EQ(topo.find_bap_by_ue_index(uint_to_ue_index(30)), 0x003U);
  EXPECT_FALSE(topo.find_bap_by_ue_index(uint_to_ue_index(3)).has_value());

  const iab_route_calculation_result after = iab_route_calculator::calculate(topo.snapshot(), 4U);
  EXPECT_TRUE(has_route_entry(after.node_plans.at(0x001U), 0x003U, 0U, 0x004U));
  EXPECT_TRUE(has_route_entry(after.node_plans.at(0x001U), 0x005U, 0U, 0x004U));
  EXPECT_FALSE(has_route_entry(after.node_plans.at(0x001U), 0x003U, 0U, 0x002U));
  EXPECT_TRUE(has_transit_map_entry(after.node_plans.at(0x004U), 0x001U, 1U, 0x003U, 1U));
  EXPECT_TRUE(has_transit_map_entry(after.node_plans.at(0x003U), 0x004U, 1U, 0x005U, 1U));
}

TEST(cu_cp_iab_routing_test, live_intra_cu_inter_du_iab_mt_handover_migrates_parent_and_updates_routes)
{
  live_iab_routing_env                env;
  test_helpers::served_cell_item_info donor_cell;
  f1ap_message                        f1_resp;
  const size_t donor_slot =
      env.connect_du(int_to_gnb_du_id(0x11), donor_cell, /*bap_addr=*/0x001U, "10.53.3.1", f1_resp);

  auto ack_pending_proc32 = [&](size_t slot) {
    f1ap_message pdu;
    while (env.wait_f1ap_tx(slot, pdu, std::chrono::milliseconds{150})) {
      if (pdu.pdu.type().value == asn1::f1ap::f1ap_pdu_c::types_opts::init_msg &&
          pdu.pdu.init_msg().value.type().value == asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::bap_map_cfg) {
        env.dus[slot]->push_ul_pdu(make_bap_mapping_ack(pdu.pdu.init_msg().value.bap_map_cfg()->transaction_id));
      } else {
        break;
      }
    }
  };

  // Attach Parent A IAB-MT (bap=0x002) and connect Parent A DU.
  env.attach_iab_mt_stage1(donor_slot,
                           nr_cell_global_id_t{donor_cell.plmn_id, donor_cell.nci},
                           int_to_gnb_du_ue_f1ap_id(10),
                           to_rnti(0x4601),
                           uint_to_amf_ue_id(100),
                           ipv4_u32(10, 53, 3, 10));
  ack_pending_proc32(donor_slot);

  test_helpers::served_cell_item_info hop1a_cell;
  hop1a_cell.nci = nr_cell_identity::create(gnb_id_t{411, 22}, 1U).value();
  hop1a_cell.pci = 1;
  f1ap_message hop1a_resp;
  const size_t hop1a_slot =
      env.connect_du(int_to_gnb_du_id(0x22), hop1a_cell, /*bap_addr=*/0x002U, "10.53.3.10", hop1a_resp);
  ack_pending_proc32(hop1a_slot);

  // Attach Parent B IAB-MT (bap=0x003) and connect Parent B DU.
  env.attach_iab_mt_stage1(donor_slot,
                           nr_cell_global_id_t{donor_cell.plmn_id, donor_cell.nci},
                           int_to_gnb_du_ue_f1ap_id(11),
                           to_rnti(0x4602),
                           uint_to_amf_ue_id(101),
                           ipv4_u32(10, 53, 3, 11));
  ack_pending_proc32(donor_slot);

  test_helpers::served_cell_item_info hop1b_cell;
  hop1b_cell.nci = nr_cell_identity::create(gnb_id_t{411, 22}, 2U).value();
  hop1b_cell.pci = 2;
  f1ap_message hop1b_resp;
  const size_t hop1b_slot =
      env.connect_du(int_to_gnb_du_id(0x33), hop1b_cell, /*bap_addr=*/0x003U, "10.53.3.11", hop1b_resp);
  ack_pending_proc32(donor_slot);
  ack_pending_proc32(hop1a_slot);
  ack_pending_proc32(hop1b_slot);

  // Attach mobile IAB-MT (bap=0x004) under Parent A (0x002) with 0 DRBs (Proc 34 goes to Donor-DU).
  env.attach_iab_mt_stage1(hop1a_slot,
                           nr_cell_global_id_t{hop1a_cell.plmn_id, hop1a_cell.nci},
                           int_to_gnb_du_ue_f1ap_id(20),
                           to_rnti(0x4603),
                           uint_to_amf_ue_id(102),
                           ipv4_u32(10, 53, 3, 12),
                           donor_slot);
  ack_pending_proc32(donor_slot);
  ack_pending_proc32(hop1a_slot);
  ack_pending_proc32(hop1b_slot);

  iab_topology_manager* topo = env.cu_cp->get_iab_topology_manager();
  ASSERT_NE(topo, nullptr);
  ASSERT_NE(topo->find_node(0x004U), nullptr);
  EXPECT_EQ(topo->find_node(0x004U)->parent_bap_address, 0x002U);

  // Trigger intra-CU inter-DU handover of mobile IAB-MT (PCI 1 -> PCI 2).
  ASSERT_TRUE(env.cu_cp->get_mobility_command_handler().trigger_handover(
      hop1a_cell.pci, to_rnti(0x4603), hop1b_cell.pci, plmn_identity::test_value(), 7));

  // Source DU receives gNB-DU Configuration Query (UEContextModificationRequest with empty change set).
  f1ap_message src_pdu;
  ASSERT_TRUE(env.wait_f1ap_tx(hop1a_slot, src_pdu));
  ASSERT_EQ(src_pdu.pdu.init_msg().value.type().value,
            asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::ue_context_mod_request);
  {
    const auto& mod_req = src_pdu.pdu.init_msg().value.ue_context_mod_request();
    env.dus[hop1a_slot]->push_ul_pdu(test_helpers::generate_ue_context_modification_response(
        int_to_gnb_du_ue_f1ap_id(mod_req->gnb_du_ue_f1ap_id),
        int_to_gnb_cu_ue_f1ap_id(mod_req->gnb_cu_ue_f1ap_id),
        to_rnti(0x4603),
        {},
        {},
        generate_container_with_cell_group_config()));
  }

  // Target DU (Parent B) receives UEContextSetupRequest carrying BAP address 0x004 and BH-RLC channel 1.
  f1ap_message tgt_setup;
  ASSERT_TRUE(env.wait_f1ap_tx(hop1b_slot, tgt_setup));
  ASSERT_EQ(tgt_setup.pdu.init_msg().value.type().value,
            asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::ue_context_setup_request);
  const auto& asn_setup = tgt_setup.pdu.init_msg().value.ue_context_setup_request();
  EXPECT_TRUE(asn_setup->bh_chs_to_be_setup_list_present);
  ASSERT_EQ(asn_setup->bh_chs_to_be_setup_list.size(), 1U);

  const gnb_cu_ue_f1ap_id_t tgt_cu_id = int_to_gnb_cu_ue_f1ap_id(asn_setup->gnb_cu_ue_f1ap_id);
  const gnb_du_ue_f1ap_id_t tgt_du_id = int_to_gnb_du_ue_f1ap_id(30);
  const byte_buffer tgt_ho_cell_group_cfg =
      make_byte_buffer(
          "5c04c00604b0701f00811a0f020001273b8c02692f30004d25e24040008c8040a26418d6d8d76006e08040000101000083446a"
          "48d802692f1200000464e35b63224f80b0664abff0124e9106e28dc61b8e372c6fbf56c70eb00442c0680182c4602c02052100"
          "4930b2a0003fe00000000060dc210800078059402830000002068c080a28500071c48000133557c841c001040c2050c1c9c48a"
          "163068e1e408800044280004045a8000860428000c605a80010064280014065a800185e428001c5e5a80020084280024588240"
          "a1620a02c5882c0c1620c034588340e1620e03c0e8201003a090440e829024b92a4a1814388e8acf1379343e9041e2efc0c10e"
          "000000131ffacc46a9aae502c0000432ec0000000000000000002108ad5450047001004082000e21009c400e0208108001c420"
          "138401c081041000388402708038182042000710804e18070404104000e21009c300080000008218081018201c1a0001c71000"
          "000080100020180020240088029800008c40089c72018000")
          .value();
  env.dus[hop1b_slot]->push_ul_pdu(test_helpers::generate_ue_context_setup_response(
      tgt_cu_id, tgt_du_id, to_rnti(0x4604), tgt_ho_cell_group_cfg.copy()));

  // Source DU receives RRCReconfiguration HO Command containing bap-Config-r16 with donor_bap=0x001 (NOT target parent).
  ASSERT_TRUE(env.wait_f1ap_tx(hop1a_slot, src_pdu));
  ASSERT_EQ(src_pdu.pdu.init_msg().value.type().value,
            asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::ue_context_mod_request);
  {
    const auto&                   mod_req = src_pdu.pdu.init_msg().value.ue_context_mod_request();
    const byte_buffer             dl_dcch_bytes = test_helpers::extract_dl_dcch_msg(mod_req->rrc_container);
    asn1::cbit_ref                bref(dl_dcch_bytes);
    asn1::rrc_nr::dl_dcch_msg_s   dl_dcch;
    ASSERT_EQ(asn1::unpack(dl_dcch, bref), asn1::OCUDUASN_SUCCESS);
    const auto& rrc_recfg = dl_dcch.msg.c1().rrc_recfg();
    const auto& v1610     = rrc_recfg.crit_exts.rrc_recfg().non_crit_ext.non_crit_ext.non_crit_ext.non_crit_ext;
    ASSERT_TRUE(v1610.bap_cfg_r16_present);
    EXPECT_EQ(v1610.bap_cfg_r16.setup().bap_address_r16.to_number(), 0x004U);
    EXPECT_EQ(v1610.bap_cfg_r16.setup().default_ul_bap_routing_id_r16.bap_address_r16.to_number(), 0x001U);
    EXPECT_EQ(v1610.bap_cfg_r16.setup().default_ul_bap_routing_id_r16.bap_path_id_r16.to_number(), 0U);
    EXPECT_EQ(v1610.bap_cfg_r16.setup().default_ul_bh_rlc_ch_r16.to_number(), 1U);

    env.dus[hop1a_slot]->push_ul_pdu(test_helpers::generate_ue_context_modification_response(
        int_to_gnb_du_ue_f1ap_id(mod_req->gnb_du_ue_f1ap_id),
        int_to_gnb_cu_ue_f1ap_id(mod_req->gnb_cu_ue_f1ap_id),
        to_rnti(0x4603)));

    // Target DU receives RRCReconfigurationComplete from the IAB-MT (PDCP SN resets to 0, key derived per TS 33.501
    // §6.9.2.3.1 for hop1b_cell).
    security::security_context sec_ctxt;
    const byte_buffer          k_gnb =
        make_byte_buffer("fe0d9f168ecba3379d8d9a1830b8230a07f827ac3c35c8a2a8b2c80e1118dd66").value();
    std::copy(k_gnb.begin(), k_gnb.end(), sec_ctxt.k.begin());
    sec_ctxt.sel_algos = {true, security::integrity_algorithm::nia2, security::ciphering_algorithm::nea0};
    sec_ctxt.horizontal_key_derivation(hop1b_cell.pci, hop1b_cell.meas_timing_cfg.carrier_freq);
    const security::sec_128_key target_k_int = sec_ctxt.get_128_as_config(security::sec_domain::rrc).k_128_int.value();
    env.dus[hop1b_slot]->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
        tgt_du_id,
        tgt_cu_id,
        srb_id_t::srb1,
        generate_protected_ul_dcch_pdu(
            test_helpers::create_rrc_reconfiguration_complete(rrc_recfg.rrc_transaction_id), 0, target_k_int)));
  }

  // Target DU receives UEContextModificationRequest(rrc_recfg_complete_ind=true) and responds so handover completes.
  f1ap_message tgt_mod;
  ASSERT_TRUE(env.wait_f1ap_tx(hop1b_slot, tgt_mod));
  ASSERT_EQ(tgt_mod.pdu.init_msg().value.type().value,
            asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::ue_context_mod_request);
  env.dus[hop1b_slot]->push_ul_pdu(
      test_helpers::generate_ue_context_modification_response(tgt_du_id, tgt_cu_id, to_rnti(0x4604)));

  // Source DU receives UEContextReleaseCommand (possibly after a Proc 32 route update); complete release and verify
  // 0x004 remains migrated to parent 0x003.
  while (true) {
    ASSERT_TRUE(env.wait_f1ap_tx(hop1a_slot, src_pdu));
    if (src_pdu.pdu.type().value == asn1::f1ap::f1ap_pdu_c::types_opts::init_msg &&
        src_pdu.pdu.init_msg().value.type().value == asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::bap_map_cfg) {
      env.dus[hop1a_slot]->push_ul_pdu(make_bap_mapping_ack(src_pdu.pdu.init_msg().value.bap_map_cfg()->transaction_id));
      continue;
    }
    break;
  }
  ASSERT_EQ(src_pdu.pdu.init_msg().value.type().value,
            asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::ue_context_release_cmd);
  env.dus[hop1a_slot]->push_ul_pdu(test_helpers::generate_ue_context_release_complete(src_pdu));
  ack_pending_proc32(donor_slot);
  ack_pending_proc32(hop1a_slot);
  ack_pending_proc32(hop1b_slot);

  ASSERT_TRUE(env.tick_until(std::chrono::milliseconds{500}, [&]() {
    const auto* node = topo->find_node(0x004U);
    return node != nullptr && node->parent_bap_address == 0x003U;
  }));
  const iab_node_record* migrated = topo->find_node(0x004U);
  ASSERT_NE(migrated, nullptr);
  EXPECT_EQ(migrated->parent_bap_address, 0x003U);
}

TEST(cu_cp_iab_routing_test, live_zero_drb_iab_mt_rrc_reestablishment_succeeds_and_updates_routes)
{
  live_iab_routing_env                env;
  test_helpers::served_cell_item_info donor_cell;
  f1ap_message                        f1_resp;
  const size_t donor_slot =
      env.connect_du(int_to_gnb_du_id(0x11), donor_cell, /*bap_addr=*/0x001U, "10.53.3.1", f1_resp);

  const gnb_du_ue_f1ap_id_t old_du_id = int_to_gnb_du_ue_f1ap_id(10);
  const rnti_t              old_crnti = to_rnti(0x4601);
  env.attach_iab_mt_stage1(donor_slot,
                           nr_cell_global_id_t{donor_cell.plmn_id, donor_cell.nci},
                           old_du_id,
                           old_crnti,
                           uint_to_amf_ue_id(100),
                           ipv4_u32(10, 53, 3, 10));

  f1ap_message pdu;
  ASSERT_TRUE(env.wait_f1ap_tx(donor_slot, pdu));
  ASSERT_EQ(pdu.pdu.init_msg().value.type().value,
            asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::bap_map_cfg);
  env.dus[donor_slot]->push_ul_pdu(make_bap_mapping_ack(pdu.pdu.init_msg().value.bap_map_cfg()->transaction_id));

  iab_topology_manager* topo = env.cu_cp->get_iab_topology_manager();
  ASSERT_NE(topo, nullptr);
  const auto old_ue_idx = topo->find_node(0x002U)->mt_ue_index;

  // Send RRCReestablishmentRequest for the 0-DRB integrated IAB-MT.
  const gnb_du_ue_f1ap_id_t new_du_id = int_to_gnb_du_ue_f1ap_id(11);
  const rnti_t              new_crnti = to_rnti(0x4602);
  byte_buffer               rrc_container = test_helpers::pack_ul_ccch_msg(
      test_helpers::create_rrc_reestablishment_request(old_crnti, donor_cell.pci, "1111010001000010"));
  f1ap_message reest_init = test_helpers::generate_init_ul_rrc_message_transfer(
      new_du_id, new_crnti, donor_cell.plmn_id, {}, std::move(rrc_container));
  reest_init.pdu.init_msg().value.init_ul_rrc_msg_transfer()->nr_cgi =
      cgi_to_asn1(nr_cell_global_id_t{donor_cell.plmn_id, donor_cell.nci});
  env.dus[donor_slot]->push_ul_pdu(reest_init);

  // CU-CP accepts 0-DRB IAB-MT reestablishment and sends RRCReestablishment on SRB1 (NOT RRCSetup on SRB0).
  f1ap_message dl_rrc_msg;
  ASSERT_TRUE(env.wait_f1ap_tx(donor_slot, dl_rrc_msg));
  ASSERT_TRUE(test_helpers::is_valid_dl_rrc_message_transfer_with_msg4(dl_rrc_msg));
  const auto& asn_dl = *dl_rrc_msg.pdu.init_msg().value.dl_rrc_msg_transfer();
  EXPECT_EQ(asn_dl.srb_id, 1U);
  const gnb_cu_ue_f1ap_id_t new_cu_id = int_to_gnb_cu_ue_f1ap_id(asn_dl.gnb_cu_ue_f1ap_id);

  // Send RRCReestablishmentComplete and verify UEContextModificationRequest carries BAP + BH-RLC ch 1.
  byte_buffer reest_comp = test_helpers::pack_ul_dcch_msg(test_helpers::create_rrc_reestablishment_complete());
  ASSERT_TRUE(reest_comp.prepend(std::array<uint8_t, 2>{0x00U, 0x00U}));
  ASSERT_TRUE(reest_comp.append(std::array<uint8_t, 4>{0x85, 0xc1, 0x04, 0xf1}));
  env.dus[donor_slot]->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
      new_du_id, new_cu_id, srb_id_t::srb1, std::move(reest_comp)));

  f1ap_message mod_req_pdu;
  ASSERT_TRUE(env.wait_f1ap_tx(donor_slot, mod_req_pdu));
  ASSERT_EQ(mod_req_pdu.pdu.init_msg().value.type().value,
            asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::ue_context_mod_request);
  const auto& mod_req = mod_req_pdu.pdu.init_msg().value.ue_context_mod_request();
  EXPECT_TRUE(mod_req->bh_chs_to_be_setup_mod_list_present);
  ASSERT_EQ(mod_req->bh_chs_to_be_setup_mod_list.size(), 1U);

  env.dus[donor_slot]->push_ul_pdu(test_helpers::generate_ue_context_modification_response(
      new_du_id, new_cu_id, new_crnti, {}, {}, generate_container_with_cell_group_config()));

  // RRCReconfiguration carries bap-Config-r16 for BAP 0x002 -> Donor 0x001.
  f1ap_message recfg_pdu;
  ASSERT_TRUE(env.wait_f1ap_tx(donor_slot, recfg_pdu));
  ASSERT_TRUE(test_helpers::is_valid_dl_rrc_message_transfer(recfg_pdu));
  const byte_buffer           dl_dcch_bytes = test_helpers::extract_dl_dcch_msg(test_helpers::get_rrc_container(recfg_pdu));
  asn1::cbit_ref              bref(dl_dcch_bytes);
  asn1::rrc_nr::dl_dcch_msg_s dl_dcch;
  ASSERT_EQ(asn1::unpack(dl_dcch, bref), asn1::OCUDUASN_SUCCESS);
  const auto& rrc_recfg = dl_dcch.msg.c1().rrc_recfg();
  const auto& v1610     = rrc_recfg.crit_exts.rrc_recfg().non_crit_ext.non_crit_ext.non_crit_ext.non_crit_ext;
  ASSERT_TRUE(v1610.bap_cfg_r16_present);
  EXPECT_EQ(v1610.bap_cfg_r16.setup().bap_address_r16.to_number(), 0x002U);

  // Confirm new UE index is bound to 0x002 while old_ue_idx is decoupled safely.
  const iab_node_record* node = topo->find_node(0x002U);
  ASSERT_NE(node, nullptr);
  EXPECT_TRUE(node->mt_ue_index.has_value());
  EXPECT_NE(node->mt_ue_index, old_ue_idx);
}

// 3GPP TS 38.473 §8.14.1: Multi-hop IAB-MT-2 attaching to parent IAB-DU-1 (du=1) MUST send F1AP Proc 34
// (IABTNLAddressRequest) to Donor-DU (du=0), while BH-RLC setup (UEContextModificationRequest) targets parent IAB-DU-1.
TEST(cu_cp_iab_routing_test, multihop_iab_mt_routes_proc34_to_donor_du_not_parent_iab_du)
{
  live_iab_routing_env                env;
  test_helpers::served_cell_item_info donor_cell;
  f1ap_message                        f1_resp;
  const size_t donor_slot =
      env.connect_du(int_to_gnb_du_id(0x11), donor_cell, /*bap_addr=*/0x001U, "10.53.3.1", f1_resp);

  auto ack_pending_proc32 = [&](size_t slot) {
    f1ap_message pdu;
    while (env.wait_f1ap_tx(slot, pdu, std::chrono::milliseconds{150})) {
      if (pdu.pdu.type().value == asn1::f1ap::f1ap_pdu_c::types_opts::init_msg &&
          pdu.pdu.init_msg().value.type().value == asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::bap_map_cfg) {
        env.dus[slot]->push_ul_pdu(make_bap_mapping_ack(pdu.pdu.init_msg().value.bap_map_cfg()->transaction_id));
      } else {
        break;
      }
    }
  };

  // Attach IAB-MT-1 (0x002) on Donor-DU and connect Parent IAB-DU-1 (du=1, bap=0x002).
  env.attach_iab_mt_stage1(donor_slot,
                           nr_cell_global_id_t{donor_cell.plmn_id, donor_cell.nci},
                           int_to_gnb_du_ue_f1ap_id(10),
                           to_rnti(0x4601),
                           uint_to_amf_ue_id(100),
                           ipv4_u32(10, 53, 3, 10));
  ack_pending_proc32(donor_slot);

  test_helpers::served_cell_item_info hop1_cell;
  hop1_cell.nci = nr_cell_identity::create(gnb_id_t{411, 22}, 1U).value();
  hop1_cell.pci = 1;
  f1ap_message hop1_resp;
  const size_t hop1_slot =
      env.connect_du(int_to_gnb_du_id(0x22), hop1_cell, /*bap_addr=*/0x002U, "10.53.3.10", hop1_resp);
  ack_pending_proc32(donor_slot);
  ack_pending_proc32(hop1_slot);

  // Attach IAB-MT-2 on Parent IAB-DU-1 (hop1_slot): Proc 34 must land on donor_slot (du=0), NOT hop1_slot (du=1)!
  env.attach_iab_mt_stage1(hop1_slot,
                           nr_cell_global_id_t{hop1_cell.plmn_id, hop1_cell.nci},
                           int_to_gnb_du_ue_f1ap_id(20),
                           to_rnti(0x4602),
                           uint_to_amf_ue_id(101),
                           ipv4_u32(10, 53, 3, 11),
                           donor_slot);

  iab_topology_manager* topo = env.cu_cp->get_iab_topology_manager();
  ASSERT_NE(topo, nullptr);
  const iab_node_record* node2 = topo->find_node(0x003U);
  ASSERT_NE(node2, nullptr);
  EXPECT_EQ(node2->parent_bap_address, 0x002U);
  ASSERT_EQ(node2->tnl_ipv4_addrs.size(), 1U);
  EXPECT_EQ(node2->tnl_ipv4_addrs[0], ipv4_u32(10, 53, 3, 11));
}
