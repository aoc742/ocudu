// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "lib/cu_cp/cu_cp_impl.h"
#include "lib/cu_cp/iab/iab_route_calculator.h"
#include "lib/cu_cp/iab/iab_topology_manager.h"
#include "lib/f1ap/asn1_helpers.h"
#include "lib/rrc/ue/rrc_asn1_helpers.h"
#include "lib/xnap/procedures/xnap_snode_procedures.h"
#include "tests/test_doubles/e1ap/e1ap_cu_cp_test_messages.h"
#include "tests/test_doubles/f1ap/f1ap_test_message_validators.h"
#include "tests/test_doubles/f1ap/f1ap_test_messages.h"
#include "tests/test_doubles/rrc/rrc_test_message_validators.h"
#include "tests/test_doubles/rrc/rrc_test_messages.h"
#include "tests/unittests/cu_cp/test_doubles/mock_amf.h"
#include "tests/unittests/cu_cp/test_doubles/mock_cu_up.h"
#include "tests/unittests/cu_cp/test_doubles/mock_du.h"
#include "tests/unittests/cu_cp/test_doubles/mock_xnc_cu_cp.h"
#include "tests/unittests/cu_cp/test_helpers.h"
#include "tests/unittests/ngap/ngap_test_messages.h"
#include "tests/unittests/xnap/xnap_test_messages.h"
#include "ocudu/asn1/e1ap/common.h"
#include "ocudu/asn1/e1ap/e1ap_pdu_contents.h"
#include "ocudu/asn1/f1ap/common.h"
#include "ocudu/asn1/f1ap/f1ap_pdu_contents.h"
#include "ocudu/asn1/ngap/ngap_pdu_contents.h"
#include "ocudu/asn1/rrc_nr/dl_dcch_msg.h"
#include "ocudu/asn1/rrc_nr/ul_dcch_msg.h"
#include "ocudu/asn1/xnap/common.h"
#include "ocudu/asn1/xnap/xnap_pdu_contents.h"
#include "ocudu/cu_cp/cu_cp_configuration.h"
#include "ocudu/e1ap/common/e1ap_message.h"
#include "ocudu/f1ap/f1ap_message.h"
#include "ocudu/ngap/ngap_message.h"
#include "ocudu/security/integrity.h"
#include "ocudu/support/executors/task_worker.h"
#include "ocudu/xnap/xnap_message.h"
#include <gtest/gtest.h>
#include <thread>

using namespace ocudu;
using namespace ocucp;

namespace {

constexpr uint32_t ipv4_u32(uint8_t a, uint8_t b, uint8_t c, uint8_t d)
{
  return (static_cast<uint32_t>(a) << 24U) | (static_cast<uint32_t>(b) << 16U) | (static_cast<uint32_t>(c) << 8U) |
         static_cast<uint32_t>(d);
}

byte_buffer create_iab_rrc_setup_complete()
{
  asn1::rrc_nr::ul_dcch_msg_s msg = test_helpers::create_rrc_setup_complete();
  auto& setup_comp                = msg.msg.c1().rrc_setup_complete().crit_exts.rrc_setup_complete();
  setup_comp.non_crit_ext_present = true;
  setup_comp.non_crit_ext.iab_node_ind_r16_present = true;
  return test_helpers::pack_ul_dcch_msg(msg);
}

byte_buffer create_rrc_reconfig_complete_with_scg_resp(uint8_t tx_id, uint32_t pdcp_sn)
{
  asn1::rrc_nr::ul_dcch_msg_s ul_dcch{};
  auto& c1 = ul_dcch.msg.set_c1();
  auto& comp = c1.set_rrc_recfg_complete();
  comp.rrc_transaction_id = tx_id;
  auto& ies               = comp.crit_exts.set_rrc_recfg_complete();
  ies.non_crit_ext_present = true;
  ies.non_crit_ext.non_crit_ext_present = true;
  auto& v1560 = ies.non_crit_ext.non_crit_ext;
  v1560.scg_resp_present = true;
  v1560.scg_resp.set_nr_scg_resp() = byte_buffer::create({0x10, 0x20, 0x30}).value();
  return generate_protected_ul_dcch_pdu(ul_dcch, pdcp_sn);
}

byte_buffer create_ul_scg_failure_info(uint32_t pdcp_sn)
{
  asn1::rrc_nr::ul_dcch_msg_s ul_dcch{};
  auto& c1 = ul_dcch.msg.set_c1();
  auto& sf = c1.set_scg_fail_info();
  auto& ies = sf.crit_exts.set_scg_fail_info();
  ies.fail_report_scg_present = true;
  ies.fail_report_scg.fail_type = asn1::rrc_nr::fail_report_scg_s::fail_type_opts::t310_expiry;
  return generate_protected_ul_dcch_pdu(ul_dcch, pdcp_sn);
}

byte_buffer create_ul_mcg_failure_info_r16(uint32_t pdcp_sn)
{
  asn1::rrc_nr::ul_dcch_msg_s ul_dcch{};
  auto& c2 = ul_dcch.msg.set_msg_class_ext().set_c2();
  auto& mf = c2.set_mcg_fail_info_r16();
  auto& mf_ies = mf.crit_exts.set_mcg_fail_info_r16();
  mf_ies.fail_report_mcg_r16_present = true;
  mf_ies.fail_report_mcg_r16.fail_type_r16 =
      asn1::rrc_nr::fail_report_mcg_r16_s::fail_type_r16_opts::t310_expiry;
  return generate_protected_ul_dcch_pdu(ul_dcch, pdcp_sn);
}

f1ap_message make_iab_f1_setup_request(gnb_du_id_t                                du_id,
                                       const test_helpers::served_cell_item_info& cell,
                                       std::optional<uint16_t>                    bap_addr,
                                       std::optional<std::string>                 ipsec_tnl_ip)
{
  f1ap_message msg = test_helpers::generate_f1_setup_request(du_id, {cell});
  auto&        req = msg.pdu.init_msg().value.f1_setup_request();
  if (bap_addr.has_value()) {
    req->bap_address_present = true;
    req->bap_address.from_number(*bap_addr, 10);
  }
  if (ipsec_tnl_ip.has_value()) {
    f1ap_transport_up_layer_address_info tnl;
    tnl.ipsec_tnl_address                     = transport_layer_address::create_from_string(*ipsec_tnl_ip);
    req->transport_layer_address_info_present = true;
    req->transport_layer_address_info         = transport_layer_address_info_to_asn1({&tnl, 1});
  }
  return msg;
}

f1ap_message make_bap_mapping_ack(uint8_t tx_id)
{
  f1ap_message ack;
  ack.pdu.set_successful_outcome().load_info_obj(ASN1_F1AP_ID_BAP_MAP_CFG);
  ack.pdu.successful_outcome().value.bap_map_cfg_ack()->transaction_id = tx_id;
  return ack;
}

class live_nrdc_env
{
public:
  live_nrdc_env(gnb_id_t gnb_id, std::string ip_pool_prefix, pci_t peer_pci, nr_cell_global_id_t peer_cgi, bool ipsec_on = false) :
    timers(64), amf(create_mock_amf()), xnc(create_mock_xnc_cu_cp())
  {
    ocudulog::init();

    cfg.node.gnb_id                   = gnb_id;
    cfg.admission.max_nof_dus         = 8;
    cfg.admission.max_nof_cu_ups      = 4;
    cfg.admission.max_nof_ues         = 64;
    cfg.admission.max_nof_drbs_per_ue = 8;

    cfg.iab.enabled                  = true;
    cfg.iab.mobile_iab_enabled       = true;
    cfg.iab.nrdc_enabled             = true;
    cfg.iab.default_bap_address      = 0x001U;
    cfg.iab.scg_default_bap_address  = 0x00aU;
    cfg.iab.f1_ip_pool_prefix        = std::move(ip_pool_prefix);
    cfg.iab.scg_tnl_ip_prefix        = "10.53.4.";
    cfg.iab.scg_dscp_list            = {46};
    if (ipsec_on) {
      cfg.iab.ipsec_enabled       = true;
      cfg.iab.ipsec_dry_run       = true;
      cfg.iab.ipsec_f1c_bind_addr = "10.53.1.10";
      cfg.iab.ipsec_cu_up_addr    = "10.53.1.11";
      cfg.iab.ipsec_psk_hex       = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    }

    const supported_tracking_area default_ta{
        7, {{plmn_identity::test_value(), {s_nssai_t{slice_service_type{1}, slice_differentiator{}}}}}};
    cfg.ngap.amfs.push_back(cu_cp_configuration::amf_configuration{
        {default_ta}, transport_layer_address::create_from_string("10.12.1.100")});

    cfg.xnap.peers.push_back(cu_cp_configuration::xnc_peer_configuration{
        .peer_addrs = {transport_layer_address::create_from_string("127.0.0.1")}});
    cfg.xnap.peer_to_gateway[uint_to_xnc_peer_index(0)] = uint_to_xnc_gateway_index(0);

    cfg.rrc.rrc_procedure_guard_time_ms = std::chrono::milliseconds{5000};
    cfg.f1ap.proc_timeout               = std::chrono::milliseconds{5000};
    cfg.e1ap.proc_timeout               = std::chrono::milliseconds{5000};
    cfg.ue.request_pdu_session_timeout  = std::chrono::seconds{40};

    cu_cp_dependencies deps{.n2_gws            = {amf.get()},
                            .ng_setup_notifier = nullptr,
                            .xnc_gws           = {xnc.get()},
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

    xnc->attach_cu_cp(cu_cp->get_xnc_handler());
    xnap_configuration peer_cfg{
        .procedure_timeout = std::chrono::milliseconds{5000},
        .reconnect_timer   = std::chrono::milliseconds{10000},
        .gnb_id            = peer_cgi.nci.gnb_id(22),
        .tai_support_list  = {default_ta},
        .guami_list        = {{.plmn = plmn_identity::test_value(), .amf_set_id = 1, .amf_pointer = 0, .amf_region_id = 2}},
    };
    xnc->enqueue_next_tx_pdu(generate_xn_setup_response_with_served_cell(peer_cfg, peer_pci, peer_cgi));

    cu_cp->start();

    ngap_message ng_req;
    report_fatal_error_if_not(amf->try_pop_rx_pdu(ng_req), "Expected NGSetupRequest");

    xnap_message xn_req;
    report_fatal_error_if_not(wait_xnap_tx(xn_req), "Expected XNSetupRequest");

    cu_up = create_mock_cu_up(cu_cp->get_e1_handler());
    cu_up->push_tx_pdu(generate_valid_cu_up_e1_setup_request());
    e1ap_message e1_pdu;
    report_fatal_error_if_not(wait_e1ap_tx(e1_pdu), "Expected E1SetupResponse");
  }

  ~live_nrdc_env()
  {
    if (cu_cp) {
      std::atomic<bool> stopped{false};
      std::thread       ticker([&]() {
        while (!stopped.load(std::memory_order_acquire)) {
          (void)exec.defer([this]() { timers.tick(); });
          std::this_thread::sleep_for(std::chrono::milliseconds{2});
        }
      });
      cu_cp->stop();
      stopped.store(true, std::memory_order_release);
      ticker.join();
    }
    dus.clear();
    cu_up.reset();
    xnc.reset();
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

  bool wait_ngap_tx(ngap_message& pdu, std::chrono::milliseconds timeout = std::chrono::milliseconds{2000})
  {
    return tick_until(timeout, [&]() { return amf->try_pop_rx_pdu(pdu); });
  }

  bool wait_xnap_tx(xnap_message& pdu, std::chrono::milliseconds timeout = std::chrono::milliseconds{2000})
  {
    return tick_until(timeout, [&]() {
      while (xnc->try_pop_rx_pdu(pdu)) {
        if (pdu.pdu.type().value == asn1::xnap::xnap_pdu_c::types_opts::init_msg &&
            pdu.pdu.init_msg().proc_code == ASN1_XNAP_ID_N_GRA_NNODE_CFG_UPD) {
          xnap_message upd_ack;
          upd_ack.pdu.set_successful_outcome().load_info_obj(ASN1_XNAP_ID_N_GRA_NNODE_CFG_UPD);
          xnc->push_tx_pdu(upd_ack);
          continue;
        }
        return true;
      }
      return false;
    });
  }

  bool wait_f1ap_tx(size_t du_slot, f1ap_message& pdu, std::chrono::milliseconds timeout = std::chrono::milliseconds{2000})
  {
    return tick_until(timeout, [&]() { return dus[du_slot]->try_pop_dl_pdu(pdu); });
  }

  bool wait_e1ap_tx(e1ap_message& pdu, std::chrono::milliseconds timeout = std::chrono::milliseconds{2000})
  {
    return tick_until(timeout, [&]() { return cu_up->try_pop_rx_pdu(pdu); });
  }

  void ack_all_proc32(size_t du_slot)
  {
    f1ap_message pdu;
    while (wait_f1ap_tx(du_slot, pdu, std::chrono::milliseconds{60})) {
      if (pdu.pdu.type().value == asn1::f1ap::f1ap_pdu_c::types_opts::init_msg &&
          pdu.pdu.init_msg().value.type().value == asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::bap_map_cfg) {
        dus[du_slot]->push_ul_pdu(make_bap_mapping_ack(pdu.pdu.init_msg().value.bap_map_cfg()->transaction_id));
      }
    }
  }

  bool wait_non_bap_f1ap_tx(size_t                    du_slot,
                            f1ap_message&             pdu,
                            std::chrono::milliseconds timeout = std::chrono::milliseconds{2000})
  {
    while (wait_f1ap_tx(du_slot, pdu, timeout)) {
      if (pdu.pdu.type().value == asn1::f1ap::f1ap_pdu_c::types_opts::init_msg &&
          pdu.pdu.init_msg().value.type().value == asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::bap_map_cfg) {
        dus[du_slot]->push_ul_pdu(make_bap_mapping_ack(pdu.pdu.init_msg().value.bap_map_cfg()->transaction_id));
        continue;
      }
      return true;
    }
    return false;
  }

  size_t connect_du(gnb_du_id_t                                du_id,
                    const test_helpers::served_cell_item_info& cell,
                    std::optional<uint16_t>                    bap_addr,
                    std::optional<std::string>                 ipsec_tnl_ip)
  {
    dus.push_back(create_mock_du({cu_cp->get_f1c_handler()}));
    const size_t slot = dus.size() - 1U;
    dus[slot]->push_ul_pdu(make_iab_f1_setup_request(du_id, cell, bap_addr, ipsec_tnl_ip));
    f1ap_message f1_resp;
    EXPECT_TRUE(wait_f1ap_tx(slot, f1_resp));
    EXPECT_EQ(f1_resp.pdu.type().value, asn1::f1ap::f1ap_pdu_c::types_opts::successful_outcome);
    return slot;
  }

  std::pair<cu_cp_ue_index_t, gnb_cu_ue_f1ap_id_t> attach_iab_mt(size_t                     du_slot,
                                                                 nr_cell_global_id_t        cell_cgi,
                                                                 gnb_du_ue_f1ap_id_t        du_ue_id,
                                                                 rnti_t                     crnti,
                                                                 amf_ue_id_t                amf_ue_id,
                                                                 uint32_t                   tnl_ip_u32,
                                                                 size_t                     proc34_du_slot)
  {
    f1ap_message init_ul = test_helpers::generate_init_ul_rrc_message_transfer(du_ue_id, crnti);
    init_ul.pdu.init_msg().value.init_ul_rrc_msg_transfer()->nr_cgi = cgi_to_asn1(cell_cgi);
    dus[du_slot]->push_ul_pdu(init_ul);

    f1ap_message f1_pdu;
    EXPECT_TRUE(wait_non_bap_f1ap_tx(du_slot, f1_pdu));
    const gnb_cu_ue_f1ap_id_t cu_ue_id =
        int_to_gnb_cu_ue_f1ap_id(f1_pdu.pdu.init_msg().value.dl_rrc_msg_transfer()->gnb_cu_ue_f1ap_id);
    dus[du_slot]->push_rrc_ul_dcch_message(du_ue_id, srb_id_t::srb1, create_iab_rrc_setup_complete());

    ngap_message ng_pdu;
    EXPECT_TRUE(wait_ngap_tx(ng_pdu));
    const ran_ue_id_t ran_ue_id = uint_to_ran_ue_id(ng_pdu.pdu.init_msg().value.init_ue_msg()->ran_ue_ngap_id);

    amf->push_tx_pdu(generate_downlink_nas_transport_message(amf_ue_id, ran_ue_id));
    EXPECT_TRUE(wait_non_bap_f1ap_tx(du_slot, f1_pdu));
    dus[du_slot]->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
        du_ue_id,
        cu_ue_id,
        srb_id_t::srb1,
        make_byte_buffer("00013a0abf002b96882dac46355c4f34464ddaf7b43fde37ae8000000000").value()));
    EXPECT_TRUE(wait_ngap_tx(ng_pdu));

    amf->push_tx_pdu(generate_downlink_nas_transport_message(amf_ue_id, ran_ue_id));
    EXPECT_TRUE(wait_non_bap_f1ap_tx(du_slot, f1_pdu));
    dus[du_slot]->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
        du_ue_id,
        cu_ue_id,
        srb_id_t::srb1,
        make_byte_buffer("00023a1cbf0243241cb5003f002f3b80048290a1b283800000f8b880103f0020bc800680807888787f800008192a3b4"
                         "c080080170170700c0080a980808000000000")
            .value()));
    EXPECT_TRUE(wait_ngap_tx(ng_pdu));

    ngap_message ics_req = generate_valid_initial_context_setup_request_message(amf_ue_id, ran_ue_id);
    auto&        asn_ics = ics_req.pdu.init_msg().value.init_context_setup_request();
    asn_ics->iab_authorized_present = true;
    asn_ics->iab_authorized         = asn1::ngap::iab_authorized_opts::authorized;
    amf->push_tx_pdu(ics_req);

    EXPECT_TRUE(wait_non_bap_f1ap_tx(du_slot, f1_pdu));
    dus[du_slot]->push_ul_pdu(test_helpers::generate_ue_context_setup_response(cu_ue_id, du_ue_id));
    dus[du_slot]->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
        du_ue_id, cu_ue_id, srb_id_t::srb1, make_byte_buffer("00032a00fd5ec7ff").value()));
    EXPECT_TRUE(wait_non_bap_f1ap_tx(du_slot, f1_pdu));
    auto cap_info = test_helpers::create_ue_capability_info(2, false);
    dus[du_slot]->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
        du_ue_id, cu_ue_id, srb_id_t::srb1, generate_protected_ul_dcch_pdu(cap_info, 4)));
    EXPECT_TRUE(wait_non_bap_f1ap_tx(du_slot, f1_pdu)); // Reg Accept

    f1ap_message proc34_pdu;
    EXPECT_TRUE(wait_non_bap_f1ap_tx(proc34_du_slot, proc34_pdu));
    {
      f1ap_message                  tnl_resp_pdu;
      f1ap_iab_tnl_address_response resp_data;
      resp_data.success = true;
      f1ap_iab_tnl_address addr{};
      addr.type      = f1ap_iab_tnl_address::addr_type::ipv4;
      addr.ipv4_addr = iab_topology_manager::u32_to_ipv4_bytes(tnl_ip_u32);
      resp_data.allocated_tnl_addresses.push_back(addr);
      tnl_resp_pdu.pdu.set_successful_outcome().load_info_obj(ASN1_F1AP_ID_IAB_TNL_ADDRESS_ALLOC);
      auto& asn_resp           = tnl_resp_pdu.pdu.successful_outcome().value.iab_tnl_address_resp();
      asn_resp->transaction_id = proc34_pdu.pdu.init_msg().value.iab_tnl_address_request()->transaction_id;
      fill_asn1_iab_tnl_address_response(*asn_resp, resp_data);
      dus[proc34_du_slot]->push_ul_pdu(tnl_resp_pdu);
    }

    EXPECT_TRUE(wait_non_bap_f1ap_tx(du_slot, f1_pdu)); // UEContextMod
    dus[du_slot]->push_ul_pdu(test_helpers::generate_ue_context_modification_response(
        du_ue_id, cu_ue_id, crnti, {}, {}, generate_container_with_cell_group_config()));
    EXPECT_TRUE(wait_non_bap_f1ap_tx(du_slot, f1_pdu)); // RRCReconf
    {
      const byte_buffer           dl_dcch_bytes = test_helpers::extract_dl_dcch_msg(test_helpers::get_rrc_container(f1_pdu));
      asn1::cbit_ref              bref(dl_dcch_bytes);
      asn1::rrc_nr::dl_dcch_msg_s dl_dcch;
      EXPECT_EQ(asn1::unpack(dl_dcch, bref), asn1::OCUDUASN_SUCCESS);
      dus[du_slot]->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
          du_ue_id,
          cu_ue_id,
          srb_id_t::srb1,
          generate_rrc_reconfiguration_complete_pdu(dl_dcch.msg.c1().rrc_recfg().rrc_transaction_id, 5)));
    }
    EXPECT_TRUE(wait_ngap_tx(ng_pdu));
    EXPECT_TRUE(wait_ngap_tx(ng_pdu));
    ack_all_proc32(proc34_du_slot);

    cu_cp_ue_index_t mt_ue = cu_cp_ue_index_t::invalid;
    if (auto* topo = cu_cp->get_iab_topology_manager()) {
      for (uint16_t b = 2; b < 32; ++b) {
        if (const auto* rec = topo->find_node(b); rec != nullptr && rec->mt_ue_index.has_value()) {
          if (std::find(rec->tnl_ipv4_addrs.begin(), rec->tnl_ipv4_addrs.end(), tnl_ip_u32) != rec->tnl_ipv4_addrs.end()) {
            mt_ue = *rec->mt_ue_index;
            break;
          }
        }
      }
    }
    return {mt_ue, cu_ue_id};
  }

  task_worker                           worker{"cu_cp_nrdc_w", 1024};
  task_worker_executor                  exec{worker};
  timer_manager                         timers;
  cu_cp_configuration                   cfg;
  std::unique_ptr<mock_amf>             amf;
  std::unique_ptr<mock_xnc_cu_cp>       xnc;
  std::unique_ptr<mock_cu_up>           cu_up;
  std::vector<std::unique_ptr<mock_du>> dus;
  std::unique_ptr<cu_cp_impl>           cu_cp;
};

} // namespace

TEST(cu_cp_iab_nrdc_test, default_security_flags_remain_strict_and_route_calculator_synthesizes_dual_parent)
{
  // Defaults MUST remain strictly false.
  const cu_cp_iab_config default_cfg{};
  EXPECT_FALSE(default_cfg.nrdc_enabled);
  EXPECT_FALSE(default_cfg.ipsec_enabled);
  EXPECT_FALSE(default_cfg.iab_allow_unauth_open5gs);

  iab_topology_manager topo(0x001U, "10.53.3.");
  topo.configure_nrdc(true, {46U});

  // Two Donor-DUs under one CU-CP (Donor-DU 1 = 0x001, Donor-DU 2 = 0x00a) MUST coexist.
  topo.register_donor_du(
      uint_to_cu_cp_du_index(0), int_to_gnb_du_id(1), 0x001U, std::array<uint32_t, 1>{ipv4_u32(10, 53, 3, 1)}, true);
  topo.register_donor_du(
      uint_to_cu_cp_du_index(1), int_to_gnb_du_id(10), 0x00aU, std::array<uint32_t, 1>{ipv4_u32(10, 53, 4, 1)}, true);
  ASSERT_NE(topo.find_node(0x001U), nullptr);
  ASSERT_NE(topo.find_node(0x00aU), nullptr);

  // Register IAB-MT (0x002) anchored to MCG Donor-DU 1, with SCG link to Donor-DU 2.
  topo.register_iab_mt(uint_to_ue_index(0),
                       uint_to_cu_cp_du_index(0),
                       0x002U,
                       0x001U,
                       false,
                       std::array<uint32_t, 1>{ipv4_u32(10, 53, 3, 10)},
                       {},
                       1U);
  topo.bind_child_iab_du(uint_to_cu_cp_du_index(2), int_to_gnb_du_id(2), 0x002U, {});
  EXPECT_TRUE(topo.register_iab_scg_link(
      0x002U, 0x00aU, uint_to_cu_cp_du_index(1), std::array<uint32_t, 1>{ipv4_u32(10, 53, 4, 10)}, 1U, 2U));

  const iab_route_calculation_result res = iab_route_calculator::calculate(topo.snapshot(), 4U);

  // Both MCG (0x001 -> 0x002, path_id=0 and backup path_id=1) and direct SCG (0x00a -> 0x002) paths exist.
  const auto p_mcg = res.paths_by_pair.find({0x001U, 0x002U});
  const auto p_scg = res.paths_by_pair.find({0x00aU, 0x002U});
  ASSERT_NE(p_mcg, res.paths_by_pair.end());
  ASSERT_NE(p_scg, res.paths_by_pair.end());
  EXPECT_GE(p_mcg->second.size(), 2U);
  EXPECT_EQ(p_scg->second[0].hops, (std::vector<uint16_t>{0x00aU, 0x002U}));

  const auto& donor_plan = res.node_plans.at(0x001U);
  const auto& scg_plan   = res.node_plans.at(0x00aU);
  const auto& mt_plan    = res.node_plans.at(0x002U);
  auto has_rw = [](const iab_node_routing_plan& p, uint16_t ibap, uint16_t ipid, uint16_t ebap, uint16_t epid) {
    return std::any_of(p.bap_hdr_rewriting_list.begin(), p.bap_hdr_rewriting_list.end(), [&](const auto& rw) {
      return rw.ingress_routing_id.bap_address == ibap && rw.ingress_routing_id.bap_path_id == ipid &&
             rw.egress_routing_id.bap_address == ebap && rw.egress_routing_id.bap_path_id == epid;
    });
  };
  EXPECT_TRUE(has_rw(donor_plan, 0x00aU, 0U, 0x001U, 0U));
  EXPECT_TRUE(has_rw(donor_plan, 0x00aU, 1U, 0x001U, 1U));
  EXPECT_TRUE(has_rw(scg_plan, 0x001U, 0U, 0x00aU, 0U));
  EXPECT_TRUE(has_rw(scg_plan, 0x001U, 1U, 0x00aU, 1U));
  EXPECT_TRUE(has_rw(scg_plan, 0x002U, 0U, 0x002U, 1U));
  bool found_dscp46_scg = false;
  for (const auto& ipm : donor_plan.ip_to_l2_traffic_map) {
    if (ipm.bh_info.bap_routing_id.has_value() && ipm.bh_info.bap_routing_id->bap_path_id == 1U &&
        std::find(ipm.dscp_list.begin(), ipm.dscp_list.end(), 46U) != ipm.dscp_list.end()) {
      found_dscp46_scg = true;
    }
  }
  EXPECT_TRUE(found_dscp46_scg);
  EXPECT_TRUE(std::any_of(mt_plan.ul_bh_non_up_traffic_map.begin(),
                          mt_plan.ul_bh_non_up_traffic_map.end(),
                          [](const auto& m) {
                            return m.bh_info.bap_routing_id.has_value() && m.bh_info.bap_routing_id->bap_path_id == 1U;
                          }));

  // Clearing SCG link tears down direct SCG radio leg while preserving MCG link.
  EXPECT_TRUE(topo.clear_iab_scg_link(0x002U));
  EXPECT_FALSE(topo.find_node(0x002U)->scg_parent_bap_address.has_value());
  const iab_route_calculation_result after_clr = iab_route_calculator::calculate(topo.snapshot(), 4U);
  const auto                         clr_mcg   = after_clr.paths_by_pair.find({0x001U, 0x002U});
  ASSERT_NE(clr_mcg, after_clr.paths_by_pair.end());
  EXPECT_EQ(clr_mcg->second.size(), 1U);
  if (auto clr_scg = after_clr.paths_by_pair.find({0x00aU, 0x002U}); clr_scg != after_clr.paths_by_pair.end()) {
    EXPECT_GT(clr_scg->second[0].hops.size(), 2U);
  }
}

TEST(cu_cp_iab_nrdc_test, intra_donor_dual_du_scg_addition_and_mcg_scg_failure_preserve_f1_and_ue)
{
  const gnb_id_t            local_gnb{411, 22};
  const nr_cell_global_id_t peer_cgi{plmn_identity::test_value(), nr_cell_identity::create(gnb_id_t{412, 22}, 1).value()};

  live_nrdc_env env(local_gnb, "10.53.3.", pci_t{9}, peer_cgi);

  test_helpers::served_cell_item_info donor1_cell{};
  donor1_cell.plmn_id = plmn_identity::test_value();
  donor1_cell.nci     = nr_cell_identity::create(local_gnb, 1).value();
  donor1_cell.pci     = pci_t{1};
  const size_t donor1_slot = env.connect_du(int_to_gnb_du_id(1), donor1_cell, 0x001U, std::string("10.53.3.1"));

  test_helpers::served_cell_item_info donor2_cell{};
  donor2_cell.plmn_id = plmn_identity::test_value();
  donor2_cell.nci     = nr_cell_identity::create(local_gnb, 2).value();
  donor2_cell.pci     = pci_t{2};
  const size_t donor2_slot = env.connect_du(int_to_gnb_du_id(10), donor2_cell, 0x00aU, std::string("10.53.4.1"));

  const gnb_du_ue_f1ap_id_t du_ue_id = int_to_gnb_du_ue_f1ap_id(10);
  const rnti_t              crnti    = to_rnti(0x4601);
  auto [mt_ue, cu_ue_id]             = env.attach_iab_mt(donor1_slot,
                                           nr_cell_global_id_t{donor1_cell.plmn_id, donor1_cell.nci},
                                           du_ue_id,
                                           crnti,
                                           uint_to_amf_ue_id(10),
                                           ipv4_u32(10, 53, 3, 10),
                                           donor1_slot);
  ASSERT_NE(mt_ue, cu_cp_ue_index_t::invalid);

  // Connect anchored child IAB-DU (0x002) and keep it active across NR-DC transitions.
  test_helpers::served_cell_item_info child_cell{};
  child_cell.plmn_id = plmn_identity::test_value();
  child_cell.nci     = nr_cell_identity::create(local_gnb, 3).value();
  child_cell.pci     = pci_t{3};
  env.connect_du(int_to_gnb_du_id(2), child_cell, 0x002U, std::string("10.53.3.10"));
  env.ack_all_proc32(donor1_slot);

  // Trigger Mode A intra-donor NR-DC SCG addition toward Donor-DU 2.
  ASSERT_TRUE(env.cu_cp->trigger_iab_nrdc_scg_addition(mt_ue, nr_cell_global_id_t{donor2_cell.plmn_id, donor2_cell.nci}));

  // Donor-DU 2 receives Proc 34 (IABTNLAddressRequest) for ip_scg.
  f1ap_message f1_pdu;
  ASSERT_TRUE(env.wait_non_bap_f1ap_tx(donor2_slot, f1_pdu));
  ASSERT_EQ(f1_pdu.pdu.init_msg().value.type().value,
            asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::iab_tnl_address_request);
  {
    f1ap_message                  tnl_resp_pdu;
    f1ap_iab_tnl_address_response resp_data;
    resp_data.success = true;
    resp_data.allocated_tnl_addresses.push_back(
        {.type = f1ap_iab_tnl_address::addr_type::ipv4,
         .ipv4_addr = iab_topology_manager::u32_to_ipv4_bytes(ipv4_u32(10, 53, 4, 10))});
    tnl_resp_pdu.pdu.set_successful_outcome().load_info_obj(ASN1_F1AP_ID_IAB_TNL_ADDRESS_ALLOC);
    auto& asn_resp           = tnl_resp_pdu.pdu.successful_outcome().value.iab_tnl_address_resp();
    asn_resp->transaction_id = f1_pdu.pdu.init_msg().value.iab_tnl_address_request()->transaction_id;
    fill_asn1_iab_tnl_address_response(*asn_resp, resp_data);
    env.dus[donor2_slot]->push_ul_pdu(tnl_resp_pdu);
  }

  // Donor-DU 2 receives UEContextSetupRequest for SCG SpCellConfig + SRB3 + BH-RLC.
  ASSERT_TRUE(env.wait_non_bap_f1ap_tx(donor2_slot, f1_pdu));
  ASSERT_TRUE(test_helpers::is_valid_ue_context_setup_request(f1_pdu));
  const auto& scg_setup_req = *f1_pdu.pdu.init_msg().value.ue_context_setup_request();
  ASSERT_TRUE(scg_setup_req.srbs_to_be_setup_list_present);
  bool req_has_srb3 = false;
  for (const auto& srb_it : scg_setup_req.srbs_to_be_setup_list) {
    if (srb_it->srbs_to_be_setup_item().srb_id == 3U) {
      req_has_srb3 = true;
    }
  }
  EXPECT_TRUE(req_has_srb3);
  EXPECT_TRUE(scg_setup_req.bh_chs_to_be_setup_list_present);
  EXPECT_TRUE(scg_setup_req.cu_to_du_rrc_info.ie_exts_present && scg_setup_req.cu_to_du_rrc_info.ie_exts.ho_prep_info_present);
  const gnb_cu_ue_f1ap_id_t scg_cu_id = int_to_gnb_cu_ue_f1ap_id(scg_setup_req.gnb_cu_ue_f1ap_id);
  env.dus[donor2_slot]->push_ul_pdu(test_helpers::generate_ue_context_setup_response(
      scg_cu_id, int_to_gnb_du_ue_f1ap_id(20), to_rnti(0x4602), generate_container_with_cell_group_config()));

  // Donor-DU 1 emits MN RRCReconfiguration with v1560 mrdc-SecondaryCellGroupConfig (nr-SCG) + radioBearerConfig2 + sk-Counter.
  ASSERT_TRUE(env.wait_non_bap_f1ap_tx(donor1_slot, f1_pdu));
  ASSERT_TRUE(test_helpers::is_valid_dl_rrc_message_transfer(f1_pdu));
  const byte_buffer           dl_dcch_bytes = test_helpers::extract_dl_dcch_msg(test_helpers::get_rrc_container(f1_pdu));
  asn1::cbit_ref              bref(dl_dcch_bytes);
  asn1::rrc_nr::dl_dcch_msg_s dl_dcch;
  ASSERT_EQ(asn1::unpack(dl_dcch, bref), asn1::OCUDUASN_SUCCESS);
  const auto& recfg = dl_dcch.msg.c1().rrc_recfg().crit_exts.rrc_recfg();
  ASSERT_TRUE(recfg.non_crit_ext_present);
  ASSERT_TRUE(recfg.non_crit_ext.non_crit_ext_present);
  ASSERT_TRUE(recfg.non_crit_ext.non_crit_ext.non_crit_ext_present);
  const auto& v1560 = recfg.non_crit_ext.non_crit_ext.non_crit_ext;
  EXPECT_TRUE(v1560.mrdc_secondary_cell_group_cfg_present);
  EXPECT_FALSE(v1560.radio_bearer_cfg2.empty());
  EXPECT_TRUE(v1560.sk_counter_present);
  {
    asn1::rrc_nr::rrc_recfg_s nr_scg_recfg{};
    asn1::cbit_ref            scg_bref(v1560.mrdc_secondary_cell_group_cfg.setup().mrdc_secondary_cell_group.nr_scg());
    ASSERT_EQ(asn1::unpack(nr_scg_recfg, scg_bref), asn1::OCUDUASN_SUCCESS);
    const auto& scg_ies = nr_scg_recfg.crit_exts.rrc_recfg();
    ASSERT_TRUE(scg_ies.non_crit_ext_present);
    asn1::rrc_nr::cell_group_cfg_s scg_cg{};
    asn1::cbit_ref                 cg_bref(scg_ies.non_crit_ext.master_cell_group);
    ASSERT_EQ(asn1::unpack(scg_cg, cg_bref), asn1::OCUDUASN_SUCCESS);
    EXPECT_EQ(scg_cg.cell_group_id, 1U);
    EXPECT_TRUE(scg_cg.sp_cell_cfg_present);
    EXPECT_TRUE(scg_cg.bap_address_r16_present);
    EXPECT_TRUE(scg_cg.f1c_transfer_path_nrdc_r17_present);
    for (const auto& bearer : scg_cg.rlc_bearer_to_add_mod_list) {
      EXPECT_NE(bearer.lc_ch_id, 1U);
    }
    ASSERT_TRUE(scg_ies.non_crit_ext.non_crit_ext_present && scg_ies.non_crit_ext.non_crit_ext.non_crit_ext_present &&
                scg_ies.non_crit_ext.non_crit_ext.non_crit_ext.non_crit_ext_present);
    const auto& scg_v1610 = scg_ies.non_crit_ext.non_crit_ext.non_crit_ext.non_crit_ext;
    ASSERT_TRUE(scg_v1610.iab_ip_address_cfg_list_r16_present);
    ASSERT_EQ(scg_v1610.iab_ip_address_cfg_list_r16.iab_ip_address_to_add_mod_list_r16.size(), 1U);
    EXPECT_GE(scg_v1610.iab_ip_address_cfg_list_r16.iab_ip_address_to_add_mod_list_r16[0].iab_ip_address_idx_r16, 3U);
  }
  EXPECT_FALSE(v1560.non_crit_ext_present && v1560.non_crit_ext.iab_ip_address_cfg_list_r16_present);

  // IAB-MT replies RRCReconfigurationComplete carrying scg-Response (nr-SCG-Response).
  env.dus[donor1_slot]->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
      du_ue_id,
      cu_ue_id,
      srb_id_t::srb1,
      create_rrc_reconfig_complete_with_scg_resp(dl_dcch.msg.c1().rrc_recfg().rrc_transaction_id, 6)));

  ASSERT_TRUE(env.tick_until(std::chrono::milliseconds{500}, [&]() {
    const auto* node = env.cu_cp->get_iab_topology_manager()->find_node(0x002U);
    return node != nullptr && node->scg_parent_bap_address == 0x00aU;
  }));

  // 1) UL MCGFailureInformation-r16 must deactivate MCG BH link and reroute via SCG without dropping UE or child IAB-DU F1.
  env.dus[donor1_slot]->push_ul_pdu(
      test_helpers::generate_ul_rrc_message_transfer(du_ue_id, cu_ue_id, srb_id_t::srb1, create_ul_mcg_failure_info_r16(7)));
  ASSERT_TRUE(env.tick_until(std::chrono::milliseconds{500}, [&]() {
    const auto res = iab_route_calculator::calculate(env.cu_cp->get_iab_topology_manager()->snapshot(), 4U);
    auto       it  = res.paths_by_pair.find({0x001U, 0x002U});
    return env.cu_cp->get_iab_topology_manager()->find_node(0x002U) != nullptr &&
           it != res.paths_by_pair.end() && !it->second.empty() &&
           it->second.front().hops == (std::vector<uint16_t>{0x001U, 0x00aU, 0x002U});
  }));

  // 1b) Legacy DU MAC-RLF (UEContextReleaseRequest radio_conn_with_ue_lost) must be suppressed while NR-DC SCG is active.
  env.dus[donor1_slot]->push_ul_pdu(test_helpers::generate_ue_context_release_request(cu_ue_id, du_ue_id));
  EXPECT_FALSE(env.tick_until(std::chrono::milliseconds{50}, []() { return false; }));
  EXPECT_NE(env.cu_cp->get_iab_topology_manager()->find_node(0x002U), nullptr);
  EXPECT_NE(env.cu_cp->get_iab_topology_manager()->find_node(0x002U)->du_index, std::nullopt);

  // 2) UL SCGFailureInformation deactivates SCG BH link while preserving MCG + IAB-DU.
  env.dus[donor1_slot]->push_ul_pdu(
      test_helpers::generate_ul_rrc_message_transfer(du_ue_id, cu_ue_id, srb_id_t::srb1, create_ul_scg_failure_info(8)));
  ASSERT_TRUE(env.tick_until(std::chrono::milliseconds{500}, [&]() {
    const auto res = iab_route_calculator::calculate(env.cu_cp->get_iab_topology_manager()->snapshot(), 4U);
    return env.cu_cp->get_iab_topology_manager()->find_node(0x002U) != nullptr &&
           res.paths_by_pair.count({0x00aU, 0x002U}) == 0U;
  }));
}

TEST(cu_cp_iab_nrdc_test, inter_donor_mn_sn_snode_addition_and_ipsec_proc28_proc24)
{
  const gnb_id_t            local_gnb{411, 22};
  const nr_cell_global_id_t peer_cgi{plmn_identity::test_value(), nr_cell_identity::create(gnb_id_t{412, 22}, 1).value()};

  live_nrdc_env env(local_gnb, "10.53.3.", pci_t{9}, peer_cgi, /*ipsec_on=*/true);

  test_helpers::served_cell_item_info donor1_cell{};
  donor1_cell.plmn_id = plmn_identity::test_value();
  donor1_cell.nci     = nr_cell_identity::create(local_gnb, 1).value();
  donor1_cell.pci     = pci_t{1};
  const size_t donor1_slot = env.connect_du(int_to_gnb_du_id(1), donor1_cell, 0x001U, std::string("10.53.3.1"));

  const gnb_du_ue_f1ap_id_t du_ue_id = int_to_gnb_du_ue_f1ap_id(10);
  const rnti_t              crnti    = to_rnti(0x4601);
  auto [mt_ue, cu_ue_id]             = env.attach_iab_mt(donor1_slot,
                                           nr_cell_global_id_t{donor1_cell.plmn_id, donor1_cell.nci},
                                           du_ue_id,
                                           crnti,
                                           uint_to_amf_ue_id(10),
                                           ipv4_u32(10, 53, 3, 10),
                                           donor1_slot);
  ASSERT_NE(mt_ue, cu_cp_ue_index_t::invalid);

  // Connect anchored child IAB-DU (0x002) so Stage-2 F1-U TNL updates (E1AP Proc 24) track both ip_mcg and ip_scg.
  test_helpers::served_cell_item_info child_cell{};
  child_cell.plmn_id = plmn_identity::test_value();
  child_cell.nci     = nr_cell_identity::create(local_gnb, 2).value();
  child_cell.pci     = pci_t{2};
  const size_t child_slot = env.connect_du(int_to_gnb_du_id(2), child_cell, 0x002U, std::string("10.53.3.10"));
  env.ack_all_proc32(donor1_slot);
  env.ack_all_proc32(child_slot);

  // Drain Stage-1 E1AP Proc 28/24 notifications before testing SCG Proc 28/24.
  {
    e1ap_message stage1_e1;
    while (env.wait_e1ap_tx(stage1_e1, std::chrono::milliseconds{100})) {
      if (stage1_e1.pdu.type().value == asn1::e1ap::e1ap_pdu_c::types_opts::init_msg &&
          stage1_e1.pdu.init_msg().proc_code == ASN1_E1AP_ID_I_AB_UP_TNL_ADDRESS_UPD) {
        e1ap_message e1_ack;
        e1_ack.pdu.set_successful_outcome().load_info_obj(ASN1_E1AP_ID_I_AB_UP_TNL_ADDRESS_UPD);
        e1_ack.pdu.successful_outcome().value.iab_up_tnl_address_upd_ack()->transaction_id =
            stage1_e1.pdu.init_msg().value.iab_up_tnl_address_upd()->transaction_id;
        env.cu_up->push_tx_pdu(e1_ack);
      }
    }
  }

  // Trigger Mode B inter-donor NR-DC SCG addition toward Xn-C peer.
  ASSERT_TRUE(env.cu_cp->trigger_iab_nrdc_scg_addition(mt_ue, peer_cgi, uint_to_xnc_peer_index(0)));

  // MN sends XnAP Proc 7 SNodeAdditionRequest.
  xnap_message xn_add_req;
  ASSERT_TRUE(env.wait_xnap_tx(xn_add_req));
  ASSERT_EQ(xn_add_req.pdu.init_msg().value.type().value,
            asn1::xnap::xnap_elem_procs_o::init_msg_c::types_opts::sn_ode_addition_request);

  xnap_snode_addition_request dec_req{};
  asn1_to_snode_addition_request(dec_req, *xn_add_req.pdu.init_msg().value.sn_ode_addition_request());
  EXPECT_TRUE(dec_req.iab_node_ind);
  EXPECT_TRUE(dec_req.f1_terminating_iab_donor_ind);
  EXPECT_TRUE(dec_req.requested_fast_mcg_recovery_via_srb3);

  // Respond with SN SNodeAdditionRequestAcknowledge.
  xnap_snode_addition_response sn_ack{};
  sn_ack.success                  = true;
  sn_ack.m_ng_ran_node_ue_xnap_id = dec_req.m_ng_ran_node_ue_xnap_id;
  sn_ack.s_ng_ran_node_ue_xnap_id = 555U;
  {
    rrc_reconfiguration_procedure_request sn_rrc{};
    rrc_iab_ip_addr_cfg_list              ips{};
    rrc_iab_ip_addr_cfg                   item{};
    item.ip_address_idx       = 3;
    item.usage                = rrc_iab_ip_addr_cfg::ip_usage_t::f1_c;
    item.donor_du_bap_address = 0x101U;
    item.ipv4_address         = iab_topology_manager::u32_to_ipv4_bytes(ipv4_u32(10, 53, 4, 20));
    ips.to_add_mod_list.push_back(item);
    sn_rrc.iab_ip_addr_cfg_list_r16 = std::move(ips);
    asn1::rrc_nr::rrc_recfg_s asn1_sn{};
    fill_asn1_rrc_reconfiguration_msg(asn1_sn, 0U, sn_rrc);
    sn_ack.sn_to_mn_container = pack_into_pdu(asn1_sn, "SN-to-MN-Ack");
  }
  xnap_message ack_msg{};
  snode_addition_response_to_asn1(ack_msg, dec_req, sn_ack);
  env.xnc->push_tx_pdu(ack_msg);

  // Expect E1AP Proc 28 (IABPSKNotification) on ip_scg provisioning before RRCReconfiguration.
  bool saw_proc28 = false;
  bool saw_proc24 = false;
  e1ap_message e1_pdu;
  while (env.wait_e1ap_tx(e1_pdu, std::chrono::milliseconds{300})) {
    if (e1_pdu.pdu.type().value == asn1::e1ap::e1ap_pdu_c::types_opts::init_msg) {
      if (e1_pdu.pdu.init_msg().proc_code == ASN1_E1AP_ID_I_ABPSK_NOTIF) {
        saw_proc28 = true;
      } else if (e1_pdu.pdu.init_msg().proc_code == ASN1_E1AP_ID_I_AB_UP_TNL_ADDRESS_UPD) {
        saw_proc24 = true;
        e1ap_message e1_ack;
        e1_ack.pdu.set_successful_outcome().load_info_obj(ASN1_E1AP_ID_I_AB_UP_TNL_ADDRESS_UPD);
        e1_ack.pdu.successful_outcome().value.iab_up_tnl_address_upd_ack()->transaction_id =
            e1_pdu.pdu.init_msg().value.iab_up_tnl_address_upd()->transaction_id;
        env.cu_up->push_tx_pdu(e1_ack);
      }
    }
  }
  EXPECT_TRUE(saw_proc28);

  // Complete MN RRCReconfiguration -> verifies XnAP Proc 8 SNodeReconfigurationComplete emitted.
  f1ap_message f1_pdu;
  bool         got_dl_rrc = false;
  while (env.wait_f1ap_tx(donor1_slot, f1_pdu)) {
    if (f1_pdu.pdu.init_msg().value.type().value == asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::bap_map_cfg) {
      env.dus[donor1_slot]->push_ul_pdu(make_bap_mapping_ack(f1_pdu.pdu.init_msg().value.bap_map_cfg()->transaction_id));
      continue;
    }
    if (test_helpers::is_valid_dl_rrc_message_transfer(f1_pdu)) {
      got_dl_rrc = true;
      break;
    }
  }
  ASSERT_TRUE(got_dl_rrc);
  const byte_buffer           dl_dcch_bytes = test_helpers::extract_dl_dcch_msg(test_helpers::get_rrc_container(f1_pdu));
  asn1::cbit_ref              bref(dl_dcch_bytes);
  asn1::rrc_nr::dl_dcch_msg_s dl_dcch;
  ASSERT_EQ(asn1::unpack(dl_dcch, bref), asn1::OCUDUASN_SUCCESS);
  env.dus[donor1_slot]->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
      du_ue_id,
      cu_ue_id,
      srb_id_t::srb1,
      create_rrc_reconfig_complete_with_scg_resp(dl_dcch.msg.c1().rrc_recfg().rrc_transaction_id, 6)));

  xnap_message xn_comp;
  ASSERT_TRUE(env.wait_xnap_tx(xn_comp));
  EXPECT_EQ(xn_comp.pdu.init_msg().value.type().value,
            asn1::xnap::xnap_elem_procs_o::init_msg_c::types_opts::sn_ode_recfg_complete);

  // After RRCReconfigurationComplete + register_iab_scg_link, CU-CP dispatches E1AP Proc 24 with ip_scg.
  while (env.wait_e1ap_tx(e1_pdu, std::chrono::milliseconds{300})) {
    if (e1_pdu.pdu.type().value == asn1::e1ap::e1ap_pdu_c::types_opts::init_msg &&
        e1_pdu.pdu.init_msg().proc_code == ASN1_E1AP_ID_I_AB_UP_TNL_ADDRESS_UPD) {
      saw_proc24 = true;
      e1ap_message e1_ack;
      e1_ack.pdu.set_successful_outcome().load_info_obj(ASN1_E1AP_ID_I_AB_UP_TNL_ADDRESS_UPD);
      e1_ack.pdu.successful_outcome().value.iab_up_tnl_address_upd_ack()->transaction_id =
          e1_pdu.pdu.init_msg().value.iab_up_tnl_address_upd()->transaction_id;
      env.cu_up->push_tx_pdu(e1_ack);
    }
  }
  EXPECT_TRUE(saw_proc24);
}

TEST(cu_cp_iab_nrdc_test, sn_snode_addition_allocates_ue_f1_spcell_srb3_and_forwards_mcg_failure_over_rrc_transfer)
{
  const gnb_id_t            sn_gnb{412, 22};
  const nr_cell_global_id_t mn_cgi{plmn_identity::test_value(), nr_cell_identity::create(gnb_id_t{411, 22}, 1).value()};

  live_nrdc_env env(sn_gnb, "10.53.4.", pci_t{1}, mn_cgi);

  test_helpers::served_cell_item_info donor2_cell{};
  donor2_cell.plmn_id = plmn_identity::test_value();
  donor2_cell.nci     = nr_cell_identity::create(sn_gnb, 1).value();
  donor2_cell.pci     = pci_t{2};
  const size_t donor2_slot = env.connect_du(int_to_gnb_du_id(10), donor2_cell, 0x00aU, std::string("10.53.4.1"));

  // Build XnAP SNodeAdditionRequest from MN (IAB-MT BAP=0x002, fast MCG recovery over SRB3).
  security::sec_key k_sn{};
  for (size_t i = 0; i < k_sn.size(); ++i) {
    k_sn[i] = static_cast<uint8_t>(0x10U + i);
  }
  xnap_snode_addition_request add_req{};
  add_req.ue_index                           = uint_to_ue_index(0);
  add_req.m_ng_ran_node_ue_xnap_id           = 77U;
  add_req.pcell_id                           = nr_cell_global_id_t{donor2_cell.plmn_id, donor2_cell.nci};
  add_req.s_ng_ra_nnode_security_key         = k_sn;
  add_req.supported_int_algos                = {1};
  add_req.supported_enc_algos                = {1};
  add_req.iab_node_ind                       = true;
  add_req.f1_terminating_iab_donor_ind       = true;
  add_req.requested_fast_mcg_recovery_via_srb3 = true;
  {
    rrc_reconfiguration_procedure_request mn_info{};
    rrc_bap_config                        bap{};
    bap.bap_address    = 0x002U;
    mn_info.bap_cfg_r16 = bap;
    asn1::rrc_nr::rrc_recfg_s asn1_mn{};
    fill_asn1_rrc_reconfiguration_msg(asn1_mn, 0U, mn_info);
    add_req.mn_to_sn_container = pack_into_pdu(asn1_mn, "MN-to-SN");
  }
  add_req.pdu_sessions_to_be_added.push_back({.pdu_session_id = 1});

  xnap_message xn_req_msg{};
  xn_req_msg.pdu.set_init_msg().load_info_obj(ASN1_XNAP_ID_S_NGRAN_NODE_ADDITION_PREP);
  snode_addition_request_to_asn1(*xn_req_msg.pdu.init_msg().value.sn_ode_addition_request(), add_req);
  env.xnc->push_tx_pdu(xn_req_msg);

  // 1) SN Donor-DU 2 receives Proc 34 (IABTNLAddressRequest) and Proc 32 (BAPMappingConfiguration).
  f1ap_message f1_pdu;
  ASSERT_TRUE(env.wait_non_bap_f1ap_tx(donor2_slot, f1_pdu));
  ASSERT_EQ(f1_pdu.pdu.init_msg().value.type().value,
            asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::iab_tnl_address_request);
  {
    f1ap_message                  tnl_resp_pdu;
    f1ap_iab_tnl_address_response resp_data;
    resp_data.success = true;
    resp_data.allocated_tnl_addresses.push_back(
        {.type      = f1ap_iab_tnl_address::addr_type::ipv4,
         .ipv4_addr = iab_topology_manager::u32_to_ipv4_bytes(ipv4_u32(10, 53, 4, 10))});
    tnl_resp_pdu.pdu.set_successful_outcome().load_info_obj(ASN1_F1AP_ID_IAB_TNL_ADDRESS_ALLOC);
    auto& asn_resp           = tnl_resp_pdu.pdu.successful_outcome().value.iab_tnl_address_resp();
    asn_resp->transaction_id = f1_pdu.pdu.init_msg().value.iab_tnl_address_request()->transaction_id;
    fill_asn1_iab_tnl_address_response(*asn_resp, resp_data);
    env.dus[donor2_slot]->push_ul_pdu(tnl_resp_pdu);
  }

  // 1b) Verify SN Donor-DU 2 receives symmetric BAP routes, Rel-17 rewrite & transit mappings (across split Proc 32 PDUs).
  ASSERT_TRUE(env.wait_f1ap_tx(donor2_slot, f1_pdu));
  ASSERT_EQ(f1_pdu.pdu.init_msg().value.type().value,
            asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::bap_map_cfg);
  {
    const auto& bap_cfg = *f1_pdu.pdu.init_msg().value.bap_map_cfg();
    EXPECT_TRUE(bap_cfg.bh_routing_info_added_list_present);
    EXPECT_TRUE(bap_cfg.bap_hdr_rewriting_added_list_present);
    bool has_dl_route_mt1 = false;
    bool has_ul_route_mn0 = false;
    bool has_ul_route_mn1 = false;
    bool has_rw_mt0       = false;
    bool has_rw_mn0       = false;
    bool has_rw_mn1       = false;
    for (const auto& container : bap_cfg.bh_routing_info_added_list) {
      const auto&    r   = container.value().bh_routing_info_added_list_item();
      const uint16_t dst = static_cast<uint16_t>(r.bap_routing_id.bap_address.to_number());
      const uint16_t pid = static_cast<uint16_t>(r.bap_routing_id.bap_path_id.to_number());
      const uint16_t nh  = static_cast<uint16_t>(r.next_hop_bap_address.to_number());
      if (dst == 0x002U && pid == 1U && nh == 0x002U) {
        has_dl_route_mt1 = true;
      } else if (dst == 0x001U && pid == 0U && nh == 0x001U) {
        has_ul_route_mn0 = true;
      } else if (dst == 0x001U && pid == 1U && nh == 0x001U) {
        has_ul_route_mn1 = true;
      }
    }
    for (const auto& container : bap_cfg.bap_hdr_rewriting_added_list) {
      const auto&    rw   = container.value().bap_hdr_rewriting_added_list_item();
      const uint16_t ibap = static_cast<uint16_t>(rw.ingress_bap_routing_id.bap_address.to_number());
      const uint16_t ipid = static_cast<uint16_t>(rw.ingress_bap_routing_id.bap_path_id.to_number());
      const uint16_t ebap = static_cast<uint16_t>(rw.egress_bap_routing_id.bap_address.to_number());
      const uint16_t epid = static_cast<uint16_t>(rw.egress_bap_routing_id.bap_path_id.to_number());
      if (ibap == 0x002U && ipid == 0U && ebap == 0x002U && epid == 1U) {
        has_rw_mt0 = true;
      } else if (ibap == 0x001U && ipid == 0U && ebap == 0x00aU && epid == 0U) {
        has_rw_mn0 = true;
      } else if (ibap == 0x001U && ipid == 1U && ebap == 0x00aU && epid == 1U) {
        has_rw_mn1 = true;
      }
    }
    EXPECT_TRUE(has_dl_route_mt1);
    EXPECT_TRUE(has_ul_route_mn0);
    EXPECT_TRUE(has_ul_route_mn1);
    EXPECT_TRUE(has_rw_mt0);
    EXPECT_TRUE(has_rw_mn0);
    EXPECT_TRUE(has_rw_mn1);

    f1ap_message bap_ack;
    bap_ack.pdu.set_successful_outcome().load_info_obj(ASN1_F1AP_ID_BAP_MAP_CFG);
    bap_ack.pdu.successful_outcome().value.bap_map_cfg_ack()->transaction_id = bap_cfg.transaction_id;
    env.dus[donor2_slot]->push_ul_pdu(bap_ack);
  }
  ASSERT_TRUE(env.wait_f1ap_tx(donor2_slot, f1_pdu));
  ASSERT_EQ(f1_pdu.pdu.init_msg().value.type().value,
            asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::bap_map_cfg);
  {
    const auto& bap_cfg = *f1_pdu.pdu.init_msg().value.bap_map_cfg();
    ASSERT_TRUE(bap_cfg.traffic_map_info_present);
    ASSERT_EQ(bap_cfg.traffic_map_info.type(),
              asn1::f1ap::traffic_map_info_c::types_opts::ba_player_bh_rlc_ch_map_info);
    const auto& items = bap_cfg.traffic_map_info.ba_player_bh_rlc_ch_map_info().ba_player_bh_rlc_ch_map_info_to_add;
    bool        has_dl_transit_mt = false;
    bool        has_ul_transit_mn = false;
    for (const auto& t : items) {
      if (t.next_hop_bap_address_present && t.next_hop_bap_address.to_number() == 0x002U) {
        has_dl_transit_mt = true;
      }
      if (t.next_hop_bap_address_present && t.next_hop_bap_address.to_number() == 0x001U) {
        has_ul_transit_mn = true;
      }
    }
    EXPECT_TRUE(has_dl_transit_mt);
    EXPECT_TRUE(has_ul_transit_mn);

    f1ap_message bap_ack;
    bap_ack.pdu.set_successful_outcome().load_info_obj(ASN1_F1AP_ID_BAP_MAP_CFG);
    bap_ack.pdu.successful_outcome().value.bap_map_cfg_ack()->transaction_id = bap_cfg.transaction_id;
    env.dus[donor2_slot]->push_ul_pdu(bap_ack);
  }

  // 2) SN Donor-DU 2 receives F1AP UEContextSetupRequest with SRB3, BH-RLC AM, BAP=0x002 & HoPrepInfo.
  ASSERT_TRUE(env.wait_non_bap_f1ap_tx(donor2_slot, f1_pdu));
  ASSERT_TRUE(test_helpers::is_valid_ue_context_setup_request(f1_pdu));
  const auto& sn_setup_req = *f1_pdu.pdu.init_msg().value.ue_context_setup_request();
  EXPECT_TRUE(sn_setup_req.cfg_bap_address_present);
  EXPECT_EQ(sn_setup_req.cfg_bap_address.to_number(), 0x002U);
  EXPECT_TRUE(sn_setup_req.bh_chs_to_be_setup_list_present);
  ASSERT_TRUE(sn_setup_req.srbs_to_be_setup_list_present);
  bool has_srb3_setup = false;
  for (const auto& srb_it : sn_setup_req.srbs_to_be_setup_list) {
    if (srb_it->srbs_to_be_setup_item().srb_id == 3U) {
      has_srb3_setup = true;
    }
  }
  EXPECT_TRUE(has_srb3_setup);
  EXPECT_TRUE(sn_setup_req.cu_to_du_rrc_info.ie_exts_present && sn_setup_req.cu_to_du_rrc_info.ie_exts.ho_prep_info_present);

  // Build realistic DU-to-CU CellGroupConfig containing SpCellConfig+ReconfigWithSync and LCID 1 & 3.
  byte_buffer du_cg_bytes;
  {
    asn1::rrc_nr::cell_group_cfg_s du_cg{};
    du_cg.cell_group_id                             = 0;
    du_cg.sp_cell_cfg_present                       = true;
    du_cg.sp_cell_cfg.recfg_with_sync_present       = true;
    du_cg.sp_cell_cfg.recfg_with_sync.new_ue_id     = 0x4610;
    asn1::rrc_nr::rlc_bearer_cfg_s b1{};
    b1.lc_ch_id = 1;
    b1.served_radio_bearer_present = true;
    b1.served_radio_bearer.set_srb_id() = 1;
    du_cg.rlc_bearer_to_add_mod_list.push_back(b1);
    asn1::rrc_nr::rlc_bearer_cfg_s b3{};
    b3.lc_ch_id = 3;
    b3.served_radio_bearer_present = true;
    b3.served_radio_bearer.set_srb_id() = 3;
    du_cg.rlc_bearer_to_add_mod_list.push_back(b3);
    du_cg_bytes = pack_into_pdu(du_cg, "DU-SCG-CG");
  }
  const gnb_cu_ue_f1ap_id_t sn_cu_f1ap_id = int_to_gnb_cu_ue_f1ap_id(sn_setup_req.gnb_cu_ue_f1ap_id);
  const gnb_du_ue_f1ap_id_t sn_du_f1ap_id = int_to_gnb_du_ue_f1ap_id(30);
  env.dus[donor2_slot]->push_ul_pdu(test_helpers::generate_ue_context_setup_response(
      sn_cu_f1ap_id, sn_du_f1ap_id, to_rnti(0x4610), std::move(du_cg_bytes)));

  // 3) SN emits XnAP SNodeAdditionRequestAcknowledge carrying real SpCellConfig + SRB3 (no duplicate SRB1).
  xnap_message xn_ack_msg;
  ASSERT_TRUE(env.wait_xnap_tx(xn_ack_msg));
  ASSERT_EQ(xn_ack_msg.pdu.type().value, asn1::xnap::xnap_pdu_c::types_opts::successful_outcome);
  ASSERT_EQ(xn_ack_msg.pdu.successful_outcome().value.type().value,
            asn1::xnap::xnap_elem_procs_o::successful_outcome_c::types_opts::sn_ode_addition_request_ack);

  xnap_snode_addition_response dec_ack{};
  asn1_to_snode_addition_response(dec_ack, *xn_ack_msg.pdu.successful_outcome().value.sn_ode_addition_request_ack());
  EXPECT_TRUE(dec_ack.success);
  EXPECT_EQ(dec_ack.m_ng_ran_node_ue_xnap_id, 77U);
  EXPECT_TRUE(dec_ack.available_fast_mcg_recovery_via_srb3);
  ASSERT_FALSE(dec_ack.sn_to_mn_container.empty());
  {
    asn1::rrc_nr::rrc_recfg_s sn_recfg{};
    asn1::cbit_ref            rrc_bref(dec_ack.sn_to_mn_container);
    ASSERT_EQ(asn1::unpack(sn_recfg, rrc_bref), asn1::OCUDUASN_SUCCESS);
    const auto& ies = sn_recfg.crit_exts.rrc_recfg();
    EXPECT_TRUE(ies.radio_bearer_cfg_present);
    ASSERT_TRUE(ies.non_crit_ext_present);
    asn1::rrc_nr::cell_group_cfg_s cg{};
    asn1::cbit_ref                 cg_bref(ies.non_crit_ext.master_cell_group);
    ASSERT_EQ(asn1::unpack(cg, cg_bref), asn1::OCUDUASN_SUCCESS);
    EXPECT_EQ(cg.cell_group_id, 1U);
    EXPECT_TRUE(cg.sp_cell_cfg_present);
    EXPECT_TRUE(cg.sp_cell_cfg.recfg_with_sync_present);
    EXPECT_TRUE(cg.bap_address_r16_present);
    EXPECT_TRUE(cg.bh_rlc_ch_to_add_mod_list_r16.is_present());
    EXPECT_TRUE(cg.f1c_transfer_path_nrdc_r17_present);
    bool found_srb3_bearer = false;
    for (const auto& b : cg.rlc_bearer_to_add_mod_list) {
      EXPECT_NE(b.lc_ch_id, 1U);
      if (b.lc_ch_id == 3U) {
        found_srb3_bearer = true;
      }
    }
    EXPECT_TRUE(found_srb3_bearer);
    ASSERT_TRUE(ies.non_crit_ext.non_crit_ext_present && ies.non_crit_ext.non_crit_ext.non_crit_ext_present &&
                ies.non_crit_ext.non_crit_ext.non_crit_ext.non_crit_ext_present);
    const auto& sn_v1610 = ies.non_crit_ext.non_crit_ext.non_crit_ext.non_crit_ext;
    ASSERT_TRUE(sn_v1610.iab_ip_address_cfg_list_r16_present);
    ASSERT_EQ(sn_v1610.iab_ip_address_cfg_list_r16.iab_ip_address_to_add_mod_list_r16.size(), 1U);
    EXPECT_GE(sn_v1610.iab_ip_address_cfg_list_r16.iab_ip_address_to_add_mod_list_r16[0].iab_ip_address_idx_r16, 3U);
  }

  // 4) Incoming XnAP SNodeReconfigurationComplete triggers UEContextModificationRequest(rrc_recfg_complete_ind) on Donor-DU 2.
  {
    xnap_snode_reconfig_complete comp{};
    comp.m_ng_ran_node_ue_xnap_id = 77U;
    comp.s_ng_ran_node_ue_xnap_id = dec_ack.s_ng_ran_node_ue_xnap_id;
    comp.cfg_successfully_applied = true;
    xnap_message comp_msg{};
    comp_msg.pdu.set_init_msg().load_info_obj(ASN1_XNAP_ID_S_NGRAN_NODE_RECFG_COMPLETION);
    snode_reconfig_complete_to_asn1(*comp_msg.pdu.init_msg().value.sn_ode_recfg_complete(), comp);
    env.xnc->push_tx_pdu(comp_msg);
  }
  ASSERT_TRUE(env.wait_non_bap_f1ap_tx(donor2_slot, f1_pdu));
  ASSERT_EQ(f1_pdu.pdu.init_msg().value.type().value,
            asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::ue_context_mod_request);
  EXPECT_TRUE(f1_pdu.pdu.init_msg().value.ue_context_mod_request()->rrc_recfg_complete_ind_present);
  {
    f1ap_message mod_resp;
    mod_resp.pdu.set_successful_outcome().load_info_obj(ASN1_F1AP_ID_UE_CONTEXT_MOD);
    auto& r               = mod_resp.pdu.successful_outcome().value.ue_context_mod_resp();
    r->gnb_cu_ue_f1ap_id = to_underlying(sn_cu_f1ap_id);
    r->gnb_du_ue_f1ap_id = to_underlying(sn_du_f1ap_id);
    env.dus[donor2_slot]->push_ul_pdu(mod_resp);
  }

  // 5) UL MCGFailureInformation-r16 on SRB3 (protected with K_SN) is forwarded to MN via XnAP Proc 15 RRCTransfer.
  {
    security::security_context sec_ctxt{};
    sec_ctxt.k                        = k_sn;
    sec_ctxt.supported_int_algos[1]   = true; // NIA2
    sec_ctxt.supported_enc_algos[1]   = true; // NEA2
    ASSERT_TRUE(sec_ctxt.select_algorithms({security::integrity_algorithm::nia2},
                                           {security::ciphering_algorithm::nea0}));
    sec_ctxt.generate_as_keys();
    const security::sec_128_key k_int = *sec_ctxt.get_128_as_config(security::sec_domain::rrc).k_128_int;

    asn1::rrc_nr::ul_dcch_msg_s ul_dcch{};
    auto& mf_ies = ul_dcch.msg.set_msg_class_ext().set_c2().set_mcg_fail_info_r16().crit_exts.set_mcg_fail_info_r16();
    mf_ies.fail_report_mcg_r16_present     = true;
    mf_ies.fail_report_mcg_r16.fail_type_r16 = asn1::rrc_nr::fail_report_mcg_r16_s::fail_type_r16_opts::t310_expiry;

    byte_buffer srb3_pdcp = byte_buffer::create({0x00, 0x00}).value();
    ASSERT_TRUE(srb3_pdcp.append(test_helpers::pack_ul_dcch_msg(ul_dcch)));
    security::sec_mac mac{};
    byte_buffer_view  srb3_view = srb3_pdcp;
    security::security_nia2(
        mac, k_int, 0U, srb_id_to_uint(srb_id_t::srb3) - 1, security::security_direction::uplink, srb3_view);
    ASSERT_TRUE(srb3_pdcp.append(mac));

    env.dus[donor2_slot]->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
        sn_du_f1ap_id, sn_cu_f1ap_id, srb_id_t::srb3, std::move(srb3_pdcp)));
  }
  xnap_message xn_rrc_xfer;
  ASSERT_TRUE(env.wait_xnap_tx(xn_rrc_xfer));
  ASSERT_EQ(xn_rrc_xfer.pdu.init_msg().value.type().value,
            asn1::xnap::xnap_elem_procs_o::init_msg_c::types_opts::rrc_transfer);
  const auto& xfer_ies = *xn_rrc_xfer.pdu.init_msg().value.rrc_transfer();
  EXPECT_EQ(xfer_ies.m_ng_ran_node_ue_xnap_id, 77U);
  EXPECT_EQ(xfer_ies.s_ng_ran_node_ue_xnap_id, dec_ack.s_ng_ran_node_ue_xnap_id);
  EXPECT_TRUE(xfer_ies.fast_mcg_recovery_rrc_transfer_sn_to_mn_present);

  // 6) Incoming XnAP SNodeReleaseRequest triggers F1AP UEContextReleaseCommand, BAP removal, Proc 34 IP release & ReleaseAck.
  {
    xnap_snode_release_request rel_req{};
    rel_req.m_ng_ran_node_ue_xnap_id = 77U;
    rel_req.s_ng_ran_node_ue_xnap_id = dec_ack.s_ng_ran_node_ue_xnap_id;
    rel_req.cause                    = xnap_cause_radio_network_t::unspecified;
    xnap_message rel_msg{};
    rel_msg.pdu.set_init_msg().load_info_obj(ASN1_XNAP_ID_M_NGRAN_NODEINITIATED_S_NGRAN_NODE_RELEASE);
    snode_release_request_to_asn1(*rel_msg.pdu.init_msg().value.sn_ode_release_request(), rel_req);
    env.xnc->push_tx_pdu(rel_msg);
  }
  ASSERT_TRUE(env.wait_non_bap_f1ap_tx(donor2_slot, f1_pdu));
  ASSERT_EQ(f1_pdu.pdu.init_msg().value.type().value,
            asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::ue_context_release_cmd);
  env.dus[donor2_slot]->push_ul_pdu(test_helpers::generate_ue_context_release_complete(sn_cu_f1ap_id, sn_du_f1ap_id));

  // Drain BAP route removal Proc 32 & answer Proc 34 ip_scg TNL release request.
  ASSERT_TRUE(env.wait_f1ap_tx(donor2_slot, f1_pdu));
  ASSERT_EQ(f1_pdu.pdu.init_msg().value.type().value,
            asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::bap_map_cfg);
  EXPECT_TRUE(f1_pdu.pdu.init_msg().value.bap_map_cfg()->bh_routing_info_remd_list_present);
  {
    f1ap_message bap_ack;
    bap_ack.pdu.set_successful_outcome().load_info_obj(ASN1_F1AP_ID_BAP_MAP_CFG);
    bap_ack.pdu.successful_outcome().value.bap_map_cfg_ack()->transaction_id =
        f1_pdu.pdu.init_msg().value.bap_map_cfg()->transaction_id;
    env.dus[donor2_slot]->push_ul_pdu(bap_ack);
  }
  ASSERT_TRUE(env.wait_non_bap_f1ap_tx(donor2_slot, f1_pdu));
  ASSERT_EQ(f1_pdu.pdu.init_msg().value.type().value,
            asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::iab_tnl_address_request);
  {
    f1ap_message                  tnl_rel_resp;
    f1ap_iab_tnl_address_response resp_data{};
    resp_data.success = true;
    tnl_rel_resp.pdu.set_successful_outcome().load_info_obj(ASN1_F1AP_ID_IAB_TNL_ADDRESS_ALLOC);
    auto& asn_resp           = tnl_rel_resp.pdu.successful_outcome().value.iab_tnl_address_resp();
    asn_resp->transaction_id = f1_pdu.pdu.init_msg().value.iab_tnl_address_request()->transaction_id;
    fill_asn1_iab_tnl_address_response(*asn_resp, resp_data);
    env.dus[donor2_slot]->push_ul_pdu(tnl_rel_resp);
  }

  xnap_message xn_rel_ack;
  ASSERT_TRUE(env.wait_xnap_tx(xn_rel_ack));
  ASSERT_EQ(xn_rel_ack.pdu.type().value, asn1::xnap::xnap_pdu_c::types_opts::successful_outcome);
  EXPECT_EQ(xn_rel_ack.pdu.successful_outcome().value.type().value,
            asn1::xnap::xnap_elem_procs_o::successful_outcome_c::types_opts::sn_ode_release_request_ack);
}

TEST(cu_cp_iab_nrdc_test, ts33501_a16_k_sn_derivation_known_answer_vector)
{
  security::sec_key k_gnb{};
  for (size_t i = 0; i < k_gnb.size(); ++i) {
    k_gnb[i] = static_cast<uint8_t>(i);
  }
  security::sec_key k_sn{};
  security::generate_k_sn(k_sn, k_gnb, /*sk_counter=*/1U);

  // Known-answer vector for HMAC-SHA256(key=00..1f, S={0x79, 0x00, 0x01, 0x00, 0x02}) per TS 33.501 Annex A.16.
  const security::sec_key expected = {
      0xa9, 0xe0, 0x2e, 0xe6, 0xa7, 0x0e, 0x01, 0x78, 0x18, 0xae, 0xaa, 0x0c, 0xcc, 0x32, 0xab, 0xca,
      0xba, 0x05, 0xd6, 0x5c, 0x91, 0x75, 0x5f, 0xda, 0x1e, 0x46, 0xbf, 0xf7, 0x5b, 0x84, 0x37, 0x3e,
  };
  EXPECT_EQ(k_sn, expected);
}
