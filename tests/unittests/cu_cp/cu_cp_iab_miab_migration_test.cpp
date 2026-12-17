// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "lib/cu_cp/cu_cp_impl.h"
#include "lib/cu_cp/iab/iab_topology_manager.h"
#include "lib/f1ap/asn1_helpers.h"
#include "lib/xnap/procedures/xnap_iab_transport_migration_procedure.h"
#include "tests/test_doubles/e1ap/e1ap_cu_cp_test_messages.h"
#include "tests/test_doubles/f1ap/f1ap_test_message_validators.h"
#include "tests/test_doubles/f1ap/f1ap_test_messages.h"
#include "tests/test_doubles/ngap/ngap_test_message_validators.h"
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
#include "ocudu/asn1/f1ap/f1ap_pdu_contents_ue.h"
#include "ocudu/asn1/ngap/ngap_pdu_contents.h"
#include "ocudu/asn1/rrc_nr/dl_dcch_msg.h"
#include "ocudu/asn1/rrc_nr/ul_dcch_msg.h"
#include "ocudu/asn1/xnap/common.h"
#include "ocudu/asn1/xnap/xnap_pdu_contents.h"
#include "ocudu/cu_cp/cu_cp_configuration.h"
#include "ocudu/e1ap/common/e1ap_message.h"
#include "ocudu/f1ap/f1ap_message.h"
#include "ocudu/ngap/ngap_message.h"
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

byte_buffer create_miab_rrc_setup_complete()
{
  asn1::rrc_nr::ul_dcch_msg_s msg = test_helpers::create_rrc_setup_complete();
  auto& setup_comp                = msg.msg.c1().rrc_setup_complete().crit_exts.rrc_setup_complete();
  setup_comp.non_crit_ext_present = true;
  auto& v1610                     = setup_comp.non_crit_ext;
  v1610.non_crit_ext_present      = true;
  v1610.non_crit_ext.non_crit_ext_present                                    = true;
  v1610.non_crit_ext.non_crit_ext.non_crit_ext_present                       = true;
  v1610.non_crit_ext.non_crit_ext.non_crit_ext.mobile_iab_node_ind_r18_present = true;
  return test_helpers::pack_ul_dcch_msg(msg);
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

class live_miab_xn_env
{
public:
  live_miab_xn_env(gnb_id_t                                            gnb_id,
                   std::string                                         ip_pool_prefix,
                   pci_t                                               peer_pci,
                   nr_cell_global_id_t                                 peer_cgi,
                   std::optional<std::pair<pci_t, nr_cell_global_id_t>> extra_peer_cell = std::nullopt) :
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
    cfg.iab.iab_allow_unauth_open5gs = false;
    cfg.iab.default_bap_address      = 0x001;
    cfg.iab.f1_ip_pool_prefix        = std::move(ip_pool_prefix);

    {
      cell_meas_config ncell_cfg;
      ncell_cfg.serving_cell_cfg.gnb_id_bit_length = gnb_id.bit_length;
      ncell_cfg.serving_cell_cfg.nci               = peer_cgi.nci;
      ncell_cfg.serving_cell_cfg.pci               = peer_pci;
      ncell_cfg.serving_cell_cfg.plmn              = peer_cgi.plmn_id;
      ncell_cfg.serving_cell_cfg.tac               = 7;
      ncell_cfg.serving_cell_cfg.ssb_arfcn         = 632628;
      ncell_cfg.serving_cell_cfg.band              = nr_band::n78;
      ncell_cfg.serving_cell_cfg.ssb_scs           = subcarrier_spacing::kHz30;
      ncell_cfg.serving_cell_cfg.ssb_mtc = rrc_ssb_mtc{{rrc_periodicity_and_offset::periodicity_t::sf20, 0}, 5};
      cfg.mobility.meas_mgr_config.cells.emplace(peer_cgi.nci, std::move(ncell_cfg));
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
    xnap_message xn_setup_resp = generate_xn_setup_response_with_served_cell(peer_cfg, peer_pci, peer_cgi);
    if (extra_peer_cell.has_value()) {
      auto& cells = xn_setup_resp.pdu.successful_outcome().value.xn_setup_resp()->list_of_served_cells_nr;
      if (cells.size() > 0) {
        auto extra_cell = cells[0];
        extra_cell.served_cell_info_nr.nr_pci = extra_peer_cell->first;
        extra_cell.served_cell_info_nr.cell_id.nr_ci.from_number(extra_peer_cell->second.nci.value());
        cells.push_back(std::move(extra_cell));
      }
    }
    xnc->enqueue_next_tx_pdu(xn_setup_resp);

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

  ~live_miab_xn_env()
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

  task_worker                           worker{"cu_cp_miab_w", 1024};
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

TEST(cu_cp_iab_miab_migration_test, default_config_strict_and_empty_pdu_session_ho_rejected_cleanly)
{
  const cu_cp_iab_config default_cfg{};
  EXPECT_FALSE(default_cfg.iab_allow_unauth_open5gs);

  const gnb_id_t            target_gnb{412, 22};
  const nr_cell_global_id_t target_cgi{plmn_identity::test_value(), nr_cell_identity::create(target_gnb, 1).value()};
  const gnb_id_t            src_gnb{411, 22};
  const nr_cell_global_id_t src_cgi{plmn_identity::test_value(), nr_cell_identity::create(src_gnb, 1).value()};

  live_miab_xn_env env(target_gnb, "10.53.4.", pci_t{1}, src_cgi);
  test_helpers::served_cell_item_info target_cell{};
  target_cell.plmn_id                             = target_cgi.plmn_id;
  target_cell.nci                                 = target_cgi.nci;
  target_cell.pci                                 = pci_t{2};
  env.connect_du(int_to_gnb_du_id(20), target_cell, 0x001U, std::string("10.53.4.1"));

  // Build Xn HandoverRequest with empty PDU session list (must fail cleanly without crashing).
  xnap_message empty_ho = generate_handover_request(uint_to_local_xnap_ue_id(7));
  auto&        ho_ies   = empty_ho.pdu.init_msg().value.ho_request();
  ho_ies->target_cell_global_id.nr().nr_ci.from_number(target_cgi.nci.value());
  ho_ies->ue_context_info_ho_request.pdu_session_res_to_be_setup_list.clear();
  ho_ies->iab_node_ind_present                  = true;
  ho_ies->iab_node_ind                          = asn1::xnap::iab_node_ind_opts::true_value;
  ho_ies->mobile_iab_authorization_status_present = true;
  ho_ies->mobile_iab_authorization_status         = asn1::xnap::mobile_iab_authorization_status_opts::authorized;

  env.xnc->push_tx_pdu(empty_ho);

  xnap_message ho_fail;
  ASSERT_TRUE(env.wait_xnap_tx(ho_fail));
  EXPECT_EQ(ho_fail.pdu.type().value, asn1::xnap::xnap_pdu_c::types_opts::unsuccessful_outcome);
  EXPECT_EQ(ho_fail.pdu.unsuccessful_outcome().value.type().value,
            asn1::xnap::xnap_elem_procs_o::unsuccessful_outcome_c::types_opts::ho_prep_fail);
}

TEST(cu_cp_iab_miab_migration_test, target_donor_cu2_handles_miab_ho_proc46_proc44_post_ho_rrc_and_proc45)
{
  const gnb_id_t            target_gnb{412, 22};
  const nr_cell_global_id_t target_cgi{plmn_identity::test_value(), nr_cell_identity::create(target_gnb, 1).value()};
  const gnb_id_t            src_gnb{411, 22};
  const nr_cell_global_id_t src_cgi{plmn_identity::test_value(), nr_cell_identity::create(src_gnb, 1).value()};

  live_miab_xn_env env(target_gnb, "10.53.4.", pci_t{1}, src_cgi);
  test_helpers::served_cell_item_info target_cell{};
  target_cell.plmn_id                             = target_cgi.plmn_id;
  target_cell.nci                                 = target_cgi.nci;
  target_cell.pci                                 = pci_t{2};
  const size_t donor2_slot = env.connect_du(int_to_gnb_du_id(20), target_cell, 0x001U, std::string("10.53.4.1"));

  // Inject mIAB HandoverRequest carrying 1 synthetic OAM PDU session (source UE XnAP ID = 42).
  xnap_message ho_req = generate_handover_request(uint_to_local_xnap_ue_id(42));
  auto&        ho_ies = ho_req.pdu.init_msg().value.ho_request();
  ho_ies->target_cell_global_id.nr().nr_ci.from_number(target_cgi.nci.value());
  ho_ies->iab_node_ind_present                  = true;
  ho_ies->iab_node_ind                          = asn1::xnap::iab_node_ind_opts::true_value;
  ho_ies->mobile_iab_authorization_status_present = true;
  ho_ies->mobile_iab_authorization_status         = asn1::xnap::mobile_iab_authorization_status_opts::authorized;
  env.xnc->push_tx_pdu(ho_req);

  e1ap_message e1_pdu;
  ASSERT_TRUE(env.wait_e1ap_tx(e1_pdu));
  ASSERT_EQ(e1_pdu.pdu.type().value, asn1::e1ap::e1ap_pdu_c::types_opts::init_msg);
  ASSERT_EQ(e1_pdu.pdu.init_msg().proc_code, ASN1_E1AP_ID_BEARER_CONTEXT_SETUP);
  const auto cu_cp_e1_id =
      int_to_gnb_cu_cp_ue_e1ap_id(e1_pdu.pdu.init_msg().value.bearer_context_setup_request()->gnb_cu_cp_ue_e1ap_id);
  env.cu_up->push_tx_pdu(generate_bearer_context_setup_response(
      cu_cp_e1_id, int_to_gnb_cu_up_ue_e1ap_id(1), {{uint_to_pdu_session_id(1), {{drb_id_t::drb1, uint_to_qos_flow_id(1)}}}}));

  // Target Donor-DU 2 receives UEContextSetupRequest carrying BAP address & BH-RLC channel.
  f1ap_message f1_pdu;
  ASSERT_TRUE(env.wait_f1ap_tx(donor2_slot, f1_pdu));
  ASSERT_TRUE(test_helpers::is_valid_ue_context_setup_request(f1_pdu));
  const auto& f1_setup = f1_pdu.pdu.init_msg().value.ue_context_setup_request();
  EXPECT_TRUE(f1_setup->bh_chs_to_be_setup_list_present);
  const gnb_cu_ue_f1ap_id_t cu_f1_id = int_to_gnb_cu_ue_f1ap_id(f1_setup->gnb_cu_ue_f1ap_id);
  const gnb_du_ue_f1ap_id_t du_f1_id = int_to_gnb_du_ue_f1ap_id(77);

  env.dus[donor2_slot]->push_ul_pdu(test_helpers::generate_ue_context_setup_response(
      cu_f1_id, du_f1_id, to_rnti(0x4605), generate_container_with_cell_group_config()));

  ASSERT_TRUE(env.wait_e1ap_tx(e1_pdu));
  ASSERT_EQ(e1_pdu.pdu.init_msg().proc_code, ASN1_E1AP_ID_BEARER_CONTEXT_MOD);
  env.cu_up->push_tx_pdu(
      generate_bearer_context_modification_response(cu_cp_e1_id, int_to_gnb_cu_up_ue_e1ap_id(1)));

  // Target CU-CP 2 returns HandoverRequestAck.
  xnap_message ho_ack;
  ASSERT_TRUE(env.wait_xnap_tx(ho_ack));
  ASSERT_EQ(ho_ack.pdu.type().value, asn1::xnap::xnap_pdu_c::types_opts::successful_outcome);
  ASSERT_EQ(ho_ack.pdu.successful_outcome().value.type().value,
            asn1::xnap::xnap_elem_procs_o::successful_outcome_c::types_opts::ho_request_ack);
  const uint64_t target_xnap_id =
      ho_ack.pdu.successful_outcome().value.ho_request_ack()->target_ng_ran_node_ue_xnap_id;

  // Complete handover execution (RRCReconfigurationComplete -> SNStatusTransfer -> BearerMod -> PathSwitchRequest -> BearerMod/UEContextMod -> UEContextRelease to CU-1).
  env.dus[donor2_slot]->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
      du_f1_id, cu_f1_id, srb_id_t::srb1, generate_rrc_reconfiguration_complete_pdu(0, 0)));
  env.xnc->push_tx_pdu(
      generate_sn_status_transfer(uint_to_local_xnap_ue_id(42), uint_to_peer_xnap_ue_id(target_xnap_id)));

  ASSERT_TRUE(env.wait_e1ap_tx(e1_pdu));
  ASSERT_EQ(e1_pdu.pdu.init_msg().proc_code, ASN1_E1AP_ID_BEARER_CONTEXT_MOD);
  env.cu_up->push_tx_pdu(
      generate_bearer_context_modification_response(cu_cp_e1_id, int_to_gnb_cu_up_ue_e1ap_id(1)));

  ngap_message ps_req;
  ASSERT_TRUE(env.wait_ngap_tx(ps_req));
  ASSERT_EQ(ps_req.pdu.init_msg().value.type().value,
            asn1::ngap::ngap_elem_procs_o::init_msg_c::types_opts::path_switch_request);
  const ran_ue_id_t ps_ran_id = uint_to_ran_ue_id(ps_req.pdu.init_msg().value.path_switch_request()->ran_ue_ngap_id);
  env.amf->push_tx_pdu(generate_path_switch_request_ack_with_ul_tunnel(
      uint_to_amf_ue_id(1),
      ps_ran_id,
      uint_to_pdu_session_id(1),
      transport_layer_address::create_from_string("127.0.1.1"),
      int_to_gtpu_teid(0x00000001)));

  ASSERT_TRUE(env.wait_e1ap_tx(e1_pdu));
  env.cu_up->push_tx_pdu(
      generate_bearer_context_modification_response(cu_cp_e1_id, int_to_gnb_cu_up_ue_e1ap_id(1)));
  ASSERT_TRUE(env.wait_f1ap_tx(donor2_slot, f1_pdu));
  env.dus[donor2_slot]->push_ul_pdu(
      test_helpers::generate_ue_context_modification_response(du_f1_id, cu_f1_id, to_rnti(0x4605)));

  xnap_message rel_msg;
  ASSERT_TRUE(env.wait_xnap_tx(rel_msg));
  EXPECT_EQ(rel_msg.pdu.init_msg().value.type().value,
            asn1::xnap::xnap_elem_procs_o::init_msg_c::types_opts::ue_context_release);

  // Proc 46 IABResourceCoordinationRequest -> Response.
  {
    xnap_message rc_msg;
    rc_msg.pdu.set_init_msg().load_info_obj(ASN1_XNAP_ID_I_AB_RES_COORDINATION);
    auto& rc_ies                                  = *rc_msg.pdu.init_msg().value.iab_res_coordination_request();
    rc_ies.f1_terminating_iab_donor_ue_xnap_id     = 42;
    rc_ies.non_f1_terminating_iab_donor_ue_xnap_id = target_xnap_id;
    env.xnc->push_tx_pdu(rc_msg);

    xnap_message rc_resp;
    ASSERT_TRUE(env.wait_xnap_tx(rc_resp));
    ASSERT_EQ(rc_resp.pdu.successful_outcome().value.type().value,
              asn1::xnap::xnap_elem_procs_o::successful_outcome_c::types_opts::iab_res_coordination_resp);
    EXPECT_GT(rc_resp.pdu.successful_outcome().value.iab_res_coordination_resp()->parent_node_cells_list.size(), 0U);
  }

  // Proc 44 IABTransportMigrationManagementRequest -> F1AP Proc 34 + Proc 32 non-F1 + post-HO RRC + Xn Response.
  {
    xnap_iab_transport_migration_management_request mm_req{};
    mm_req.f1_terminating_donor_ue_xnap_id     = 42;
    mm_req.non_f1_terminating_donor_ue_xnap_id = target_xnap_id;
    mm_req.miab_mt_bap_address                 = 0x002U;
    mm_req.tnl_address_request                 = xnap_iab_tnl_addr_req{.num_ipv4_all = 1};
    xnap_message mm_msg;
    mm_msg.pdu.set_init_msg().load_info_obj(ASN1_XNAP_ID_I_AB_TRANSPORT_MIGRATION_MANAGEMENT);
    iab_migration_mgmt_request_to_asn1(*mm_msg.pdu.init_msg().value.iab_transport_migration_management_request(), mm_req);
    env.xnc->push_tx_pdu(mm_msg);

    // Expect F1AP Proc 34 on Donor-DU 2.
    ASSERT_TRUE(env.wait_f1ap_tx(donor2_slot, f1_pdu));
    ASSERT_EQ(f1_pdu.pdu.init_msg().value.type().value,
              asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::iab_tnl_address_request);
    {
      f1ap_message                  tnl_resp_pdu;
      f1ap_iab_tnl_address_response resp_data;
      resp_data.success = true;
      f1ap_iab_tnl_address addr{};
      addr.type      = f1ap_iab_tnl_address::addr_type::ipv4;
      addr.ipv4_addr = iab_topology_manager::u32_to_ipv4_bytes(ipv4_u32(10, 53, 4, 10));
      addr.usage     = std::nullopt;
      resp_data.allocated_tnl_addresses.push_back(addr);
      tnl_resp_pdu.pdu.set_successful_outcome().load_info_obj(ASN1_F1AP_ID_IAB_TNL_ADDRESS_ALLOC);
      auto& asn_resp           = tnl_resp_pdu.pdu.successful_outcome().value.iab_tnl_address_resp();
      asn_resp->transaction_id = f1_pdu.pdu.init_msg().value.iab_tnl_address_request()->transaction_id;
      fill_asn1_iab_tnl_address_response(*asn_resp, resp_data);
      env.dus[donor2_slot]->push_ul_pdu(tnl_resp_pdu);
    }

    // Expect F1AP Proc 32 BAPMappingConfiguration with non_f1_terminating_topology_ind=true on Donor-DU 2.
    ASSERT_TRUE(env.wait_f1ap_tx(donor2_slot, f1_pdu));
    ASSERT_EQ(f1_pdu.pdu.init_msg().value.type().value,
              asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::bap_map_cfg);
    {
      const auto decoded_bap = asn1_to_bap_map_cfg_request(*f1_pdu.pdu.init_msg().value.bap_map_cfg());
      ASSERT_FALSE(decoded_bap.bh_routing_info_added_list.empty());
      EXPECT_TRUE(decoded_bap.bh_routing_info_added_list[0].non_f1_terminating_topology_ind);

      f1ap_message ack;
      ack.pdu.set_successful_outcome().load_info_obj(ASN1_F1AP_ID_BAP_MAP_CFG);
      ack.pdu.successful_outcome().value.bap_map_cfg_ack()->transaction_id =
          f1_pdu.pdu.init_msg().value.bap_map_cfg()->transaction_id;
      env.dus[donor2_slot]->push_ul_pdu(ack);
    }

    // Expect post-HO RRCReconfiguration carrying 10.53.4.10 IAB-IP-AddressConfigurationList-r16.
    ASSERT_TRUE(env.wait_f1ap_tx(donor2_slot, f1_pdu));
    ASSERT_TRUE(test_helpers::is_valid_dl_rrc_message_transfer(f1_pdu));
    const byte_buffer           dl_dcch_bytes = test_helpers::extract_dl_dcch_msg(test_helpers::get_rrc_container(f1_pdu));
    asn1::cbit_ref              bref(dl_dcch_bytes);
    asn1::rrc_nr::dl_dcch_msg_s dl_dcch;
    ASSERT_EQ(asn1::unpack(dl_dcch, bref), asn1::OCUDUASN_SUCCESS);
    const auto& rrc_recfg = dl_dcch.msg.c1().rrc_recfg();
    const auto& v1610     = rrc_recfg.crit_exts.rrc_recfg().non_crit_ext.non_crit_ext.non_crit_ext.non_crit_ext;
    ASSERT_TRUE(v1610.iab_ip_address_cfg_list_r16_present);
    ASSERT_EQ(v1610.iab_ip_address_cfg_list_r16.iab_ip_address_to_add_mod_list_r16.size(), 1U);
    EXPECT_FALSE(v1610.iab_ip_address_cfg_list_r16.iab_ip_address_to_add_mod_list_r16[0].iab_ip_usage_r16_present);
    env.dus[donor2_slot]->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
        du_f1_id, cu_f1_id, srb_id_t::srb1, generate_rrc_reconfiguration_complete_pdu(rrc_recfg.rrc_transaction_id, 1)));

    xnap_message mm_resp;
    ASSERT_TRUE(env.wait_xnap_tx(mm_resp));
    ASSERT_EQ(mm_resp.pdu.successful_outcome().value.type().value,
              asn1::xnap::xnap_elem_procs_o::successful_outcome_c::types_opts::iab_transport_migration_management_resp);
    xnap_iab_transport_migration_management_response dec_mm{};
    asn1_to_iab_migration_mgmt_response(
        dec_mm, *mm_resp.pdu.successful_outcome().value.iab_transport_migration_management_resp());
    ASSERT_EQ(dec_mm.allocated_tnl_addresses.size(), 1U);
    EXPECT_EQ(dec_mm.allocated_tnl_addresses[0].addr.to_string(), "10.53.4.10");
    EXPECT_EQ(dec_mm.allocated_tnl_addresses[0].usage, 3U);
  }

  // Negative auth via Proc 45: mobile_iab_authorization_status = false must release mIAB-MT.
  {
    xnap_iab_transport_migration_modification_request mod_req{};
    mod_req.f1_terminating_donor_ue_xnap_id     = 42;
    mod_req.non_f1_terminating_donor_ue_xnap_id = target_xnap_id;
    mod_req.mobile_iab_authorization_status    = false;
    xnap_message mod_msg;
    mod_msg.pdu.set_init_msg().load_info_obj(ASN1_XNAP_ID_I_AB_TRANSPORT_MIGRATION_MOD);
    iab_migration_mod_request_to_asn1(*mod_msg.pdu.init_msg().value.iab_transport_migration_mod_request(), mod_req);
    env.xnc->push_tx_pdu(mod_msg);

    xnap_message mod_resp;
    ASSERT_TRUE(env.wait_xnap_tx(mod_resp));
    EXPECT_EQ(mod_resp.pdu.successful_outcome().value.type().value,
              asn1::xnap::xnap_elem_procs_o::successful_outcome_c::types_opts::iab_transport_migration_mod_resp);

    // Negative auth sends NGAP UEContextReleaseRequest(mobile_iab_not_authorized); AMF commands full release.
    ngap_message rel_req;
    ASSERT_TRUE(env.wait_ngap_tx(rel_req));
    ASSERT_EQ(rel_req.pdu.init_msg().value.type().value,
              asn1::ngap::ngap_elem_procs_o::init_msg_c::types_opts::ue_context_release_request);
    EXPECT_EQ(rel_req.pdu.init_msg().value.ue_context_release_request()->cause.nas(),
              asn1::ngap::cause_nas_opts::mobile_iab_not_authorized);
    env.amf->push_tx_pdu(generate_valid_ue_context_release_command_with_ue_ngap_id_pair(uint_to_amf_ue_id(1), ps_ran_id));

    // Expect E1AP BearerContextReleaseCommand first, then F1AP UEContextReleaseCommand, then NGAP UEContextReleaseComplete.
    ASSERT_TRUE(env.wait_e1ap_tx(e1_pdu));
    ASSERT_EQ(e1_pdu.pdu.type().value, asn1::e1ap::e1ap_pdu_c::types_opts::init_msg);
    ASSERT_EQ(e1_pdu.pdu.init_msg().proc_code, ASN1_E1AP_ID_BEARER_CONTEXT_RELEASE);
    env.cu_up->push_tx_pdu(
        generate_bearer_context_release_complete(cu_cp_e1_id, int_to_gnb_cu_up_ue_e1ap_id(1)));

    ASSERT_TRUE(env.wait_f1ap_tx(donor2_slot, f1_pdu));
    EXPECT_TRUE(test_helpers::is_valid_ue_context_release_command(f1_pdu));
    env.dus[donor2_slot]->push_ul_pdu(test_helpers::generate_ue_context_release_complete(cu_f1_id, du_f1_id));
    ngap_message rel_comp;
    ASSERT_TRUE(env.wait_ngap_tx(rel_comp));
    EXPECT_EQ(rel_comp.pdu.successful_outcome().value.type().value,
              asn1::ngap::ngap_elem_procs_o::successful_outcome_c::types_opts::ue_context_release_complete);
  }
}

TEST(cu_cp_iab_miab_migration_test, source_donor_cu1_orchestrates_ts38_401_8_16_preserving_miab_du_anchor)
{
  const gnb_id_t            src_gnb{411, 22};
  const nr_cell_global_id_t src_cgi{plmn_identity::test_value(), nr_cell_identity::create(src_gnb, 1).value()};
  const gnb_id_t            target_gnb{412, 22};
  const nr_cell_global_id_t target_cgi{plmn_identity::test_value(), nr_cell_identity::create(target_gnb, 1).value()};
  const nr_cell_global_id_t target_colliding_cgi{plmn_identity::test_value(),
                                                   nr_cell_identity::create(target_gnb, 2).value()};

  live_miab_xn_env env(
      src_gnb, "10.53.3.", pci_t{3}, target_cgi, std::make_pair(pci_t{2}, target_colliding_cgi));

  test_helpers::served_cell_item_info donor1_cell{};
  donor1_cell.plmn_id                             = src_cgi.plmn_id;
  donor1_cell.nci                                 = src_cgi.nci;
  donor1_cell.pci                                 = pci_t{1};
  const size_t donor1_slot = env.connect_du(int_to_gnb_du_id(1), donor1_cell, 0x001U, std::string("10.53.3.1"));

  // Attach mIAB-MT via Donor-DU 1 (allocates bap=0x002 and IP=10.53.3.10).
  const gnb_du_ue_f1ap_id_t du_ue_id = int_to_gnb_du_ue_f1ap_id(0);
  const rnti_t              crnti    = to_rnti(0x4601);
  f1ap_message init_ul               = test_helpers::generate_init_ul_rrc_message_transfer(du_ue_id, crnti);
  init_ul.pdu.init_msg().value.init_ul_rrc_msg_transfer()->nr_cgi = cgi_to_asn1(src_cgi);
  env.dus[donor1_slot]->push_ul_pdu(init_ul);

  f1ap_message f1_pdu;
  ASSERT_TRUE(env.wait_f1ap_tx(donor1_slot, f1_pdu));
  const gnb_cu_ue_f1ap_id_t cu_ue_id =
      int_to_gnb_cu_ue_f1ap_id(f1_pdu.pdu.init_msg().value.dl_rrc_msg_transfer()->gnb_cu_ue_f1ap_id);
  env.dus[donor1_slot]->push_rrc_ul_dcch_message(du_ue_id, srb_id_t::srb1, create_miab_rrc_setup_complete());

  ngap_message ng_pdu;
  ASSERT_TRUE(env.wait_ngap_tx(ng_pdu));
  const ran_ue_id_t ran_ue_id = uint_to_ran_ue_id(ng_pdu.pdu.init_msg().value.init_ue_msg()->ran_ue_ngap_id);

  env.amf->push_tx_pdu(generate_downlink_nas_transport_message(uint_to_amf_ue_id(10), ran_ue_id));
  ASSERT_TRUE(env.wait_f1ap_tx(donor1_slot, f1_pdu));
  env.dus[donor1_slot]->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
      du_ue_id,
      cu_ue_id,
      srb_id_t::srb1,
      make_byte_buffer("00013a0abf002b96882dac46355c4f34464ddaf7b43fde37ae8000000000").value()));
  ASSERT_TRUE(env.wait_ngap_tx(ng_pdu));

  env.amf->push_tx_pdu(generate_downlink_nas_transport_message(uint_to_amf_ue_id(10), ran_ue_id));
  ASSERT_TRUE(env.wait_f1ap_tx(donor1_slot, f1_pdu));
  env.dus[donor1_slot]->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
      du_ue_id,
      cu_ue_id,
      srb_id_t::srb1,
      make_byte_buffer("00023a1cbf0243241cb5003f002f3b80048290a1b283800000f8b880103f0020bc800680807888787f800008192a3b4"
                       "c080080170170700c0080a980808000000000")
          .value()));
  ASSERT_TRUE(env.wait_ngap_tx(ng_pdu));

  ngap_message ics_req = generate_valid_initial_context_setup_request_message(uint_to_amf_ue_id(10), ran_ue_id);
  auto&        asn_ics = ics_req.pdu.init_msg().value.init_context_setup_request();
  asn_ics->iab_authorized_present        = true;
  asn_ics->iab_authorized                = asn1::ngap::iab_authorized_opts::authorized;
  asn_ics->mobile_iab_authorized_present = true;
  asn_ics->mobile_iab_authorized         = asn1::ngap::mobile_iab_authorized_opts::authorized;
  env.amf->push_tx_pdu(ics_req);

  ASSERT_TRUE(env.wait_f1ap_tx(donor1_slot, f1_pdu));
  env.dus[donor1_slot]->push_ul_pdu(test_helpers::generate_ue_context_setup_response(cu_ue_id, du_ue_id));
  env.dus[donor1_slot]->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
      du_ue_id, cu_ue_id, srb_id_t::srb1, make_byte_buffer("00032a00fd5ec7ff").value()));
  ASSERT_TRUE(env.wait_f1ap_tx(donor1_slot, f1_pdu));
  auto cap_info = test_helpers::create_ue_capability_info(2, false);
  env.dus[donor1_slot]->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
      du_ue_id, cu_ue_id, srb_id_t::srb1, generate_protected_ul_dcch_pdu(cap_info, 4)));
  ASSERT_TRUE(env.wait_f1ap_tx(donor1_slot, f1_pdu)); // Reg Accept
  ASSERT_TRUE(env.wait_f1ap_tx(donor1_slot, f1_pdu)); // Proc 34
  {
    f1ap_message                  tnl_resp_pdu;
    f1ap_iab_tnl_address_response resp_data;
    resp_data.success = true;
    f1ap_iab_tnl_address addr{};
    addr.type      = f1ap_iab_tnl_address::addr_type::ipv4;
    addr.ipv4_addr = iab_topology_manager::u32_to_ipv4_bytes(ipv4_u32(10, 53, 3, 10));
    addr.usage     = std::nullopt;
    resp_data.allocated_tnl_addresses.push_back(addr);
    tnl_resp_pdu.pdu.set_successful_outcome().load_info_obj(ASN1_F1AP_ID_IAB_TNL_ADDRESS_ALLOC);
    auto& asn_resp           = tnl_resp_pdu.pdu.successful_outcome().value.iab_tnl_address_resp();
    asn_resp->transaction_id = f1_pdu.pdu.init_msg().value.iab_tnl_address_request()->transaction_id;
    fill_asn1_iab_tnl_address_response(*asn_resp, resp_data);
    env.dus[donor1_slot]->push_ul_pdu(tnl_resp_pdu);
  }
  ASSERT_TRUE(env.wait_f1ap_tx(donor1_slot, f1_pdu)); // UEContextMod
  env.dus[donor1_slot]->push_ul_pdu(test_helpers::generate_ue_context_modification_response(
      du_ue_id, cu_ue_id, crnti, {}, {}, generate_container_with_cell_group_config()));
  ASSERT_TRUE(env.wait_f1ap_tx(donor1_slot, f1_pdu)); // RRCReconf
  {
    const byte_buffer           dl_dcch_bytes = test_helpers::extract_dl_dcch_msg(test_helpers::get_rrc_container(f1_pdu));
    asn1::cbit_ref              bref(dl_dcch_bytes);
    asn1::rrc_nr::dl_dcch_msg_s dl_dcch;
    ASSERT_EQ(asn1::unpack(dl_dcch, bref), asn1::OCUDUASN_SUCCESS);
    env.dus[donor1_slot]->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
        du_ue_id,
        cu_ue_id,
        srb_id_t::srb1,
        generate_rrc_reconfiguration_complete_pdu(dl_dcch.msg.c1().rrc_recfg().rrc_transaction_id, 5)));
  }
  ASSERT_TRUE(env.wait_ngap_tx(ng_pdu)); // ICS Resp
  ASSERT_TRUE(env.wait_ngap_tx(ng_pdu)); // Cap Info Ind
  while (env.wait_f1ap_tx(donor1_slot, f1_pdu, std::chrono::milliseconds{80})) {
    if (f1_pdu.pdu.init_msg().value.type().value == asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::bap_map_cfg) {
      f1ap_message ack;
      ack.pdu.set_successful_outcome().load_info_obj(ASN1_F1AP_ID_BAP_MAP_CFG);
      ack.pdu.successful_outcome().value.bap_map_cfg_ack()->transaction_id =
          f1_pdu.pdu.init_msg().value.bap_map_cfg()->transaction_id;
      env.dus[donor1_slot]->push_ul_pdu(ack);
    }
  }

  // Connect anchored mIAB-DU (bap=0x002, IP=10.53.3.10, PCI=2 colliding with target Donor-DU 2's PCI=2).
  test_helpers::served_cell_item_info miab_cell{};
  miab_cell.plmn_id                           = plmn_identity::test_value();
  miab_cell.nci                               = nr_cell_identity::create(src_gnb, 2).value();
  miab_cell.pci                               = pci_t{2};
  const size_t miab_du_slot = env.connect_du(int_to_gnb_du_id(2), miab_cell, 0x002U, std::string("10.53.3.10"));
  while (env.wait_f1ap_tx(miab_du_slot, f1_pdu, std::chrono::milliseconds{60})) {
    if (f1_pdu.pdu.init_msg().value.type().value == asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::bap_map_cfg) {
      f1ap_message ack;
      ack.pdu.set_successful_outcome().load_info_obj(ASN1_F1AP_ID_BAP_MAP_CFG);
      ack.pdu.successful_outcome().value.bap_map_cfg_ack()->transaction_id =
          f1_pdu.pdu.init_msg().value.bap_map_cfg()->transaction_id;
      env.dus[miab_du_slot]->push_ul_pdu(ack);
    }
  }
  while (env.wait_f1ap_tx(donor1_slot, f1_pdu, std::chrono::milliseconds{60})) {
    if (f1_pdu.pdu.init_msg().value.type().value == asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::bap_map_cfg) {
      f1ap_message ack;
      ack.pdu.set_successful_outcome().load_info_obj(ASN1_F1AP_ID_BAP_MAP_CFG);
      ack.pdu.successful_outcome().value.bap_map_cfg_ack()->transaction_id =
          f1_pdu.pdu.init_msg().value.bap_map_cfg()->transaction_id;
      env.dus[donor1_slot]->push_ul_pdu(ack);
    }
  }
  {
    e1ap_message init_e1;
    while (env.wait_e1ap_tx(init_e1, std::chrono::milliseconds{60})) {
      if (init_e1.pdu.type().value == asn1::e1ap::e1ap_pdu_c::types_opts::init_msg &&
          init_e1.pdu.init_msg().proc_code == ASN1_E1AP_ID_I_AB_UP_TNL_ADDRESS_UPD) {
        e1ap_message ack;
        ack.pdu.set_successful_outcome().load_info_obj(ASN1_E1AP_ID_I_AB_UP_TNL_ADDRESS_UPD);
        ack.pdu.successful_outcome().value.iab_up_tnl_address_upd_ack()->transaction_id =
            init_e1.pdu.init_msg().value.iab_up_tnl_address_upd()->transaction_id;
        env.cu_up->push_tx_pdu(ack);
      }
    }
  }

  // Trigger inter-CU Xn Handover for mIAB-MT toward target_cgi (pci=3).
  ASSERT_TRUE(env.cu_cp->get_mobility_command_handler().trigger_handover(
      donor1_cell.pci, crnti, pci_t{3}, plmn_identity::test_value(), 7));

  // Source CU-CP 1 queries Donor-DU 1 for current cellGroupConfig before emitting XnAP HandoverRequest.
  ASSERT_TRUE(env.wait_f1ap_tx(donor1_slot, f1_pdu));
  EXPECT_EQ(f1_pdu.pdu.init_msg().value.type().value,
            asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::ue_context_mod_request);
  env.dus[donor1_slot]->push_ul_pdu(test_helpers::generate_ue_context_modification_response(
      du_ue_id, cu_ue_id, crnti, {}, {}, generate_container_with_cell_group_config()));

  xnap_message xn_ho_req;
  ASSERT_TRUE(env.wait_xnap_tx(xn_ho_req));
  ASSERT_EQ(xn_ho_req.pdu.init_msg().value.type().value, asn1::xnap::xnap_elem_procs_o::init_msg_c::types::ho_request);
  const auto& xn_ho_ies = *xn_ho_req.pdu.init_msg().value.ho_request();
  EXPECT_TRUE(xn_ho_ies.iab_node_ind_present);
  EXPECT_GT(xn_ho_ies.ue_context_info_ho_request.pdu_session_res_to_be_setup_list.size(), 0U);
  const local_xnap_ue_id_t local_xn_id = uint_to_local_xnap_ue_id(xn_ho_ies.source_ng_ran_node_ue_xnap_id);
  const peer_xnap_ue_id_t  peer_xn_id  = uint_to_peer_xnap_ue_id(99);
  env.xnc->push_tx_pdu(generate_handover_request_ack(
      uint_to_local_xnap_ue_id(static_cast<uint64_t>(peer_xn_id)),
      uint_to_peer_xnap_ue_id(static_cast<uint64_t>(local_xn_id))));

  // Source CU-CP 1 forwards RRCReconfiguration (HandoverCommand) to Donor-DU 1 via UEContextModificationRequest.
  ASSERT_TRUE(env.wait_f1ap_tx(donor1_slot, f1_pdu));
  EXPECT_EQ(f1_pdu.pdu.init_msg().value.type().value,
            asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::ue_context_mod_request);
  env.dus[donor1_slot]->push_ul_pdu(test_helpers::generate_ue_context_modification_response(du_ue_id, cu_ue_id, crnti));

  xnap_message sn_status;
  ASSERT_TRUE(env.wait_xnap_tx(sn_status));
  EXPECT_EQ(sn_status.pdu.init_msg().value.type().value,
            asn1::xnap::xnap_elem_procs_o::init_msg_c::types::sn_status_transfer);

  // Target CU-2 sends UEContextRelease after PathSwitchRequestAck.
  env.xnc->push_tx_pdu(generate_ue_context_release(
      uint_to_local_xnap_ue_id(static_cast<uint64_t>(peer_xn_id)),
      uint_to_peer_xnap_ue_id(static_cast<uint64_t>(local_xn_id))));

  // Step 1: Donor-DU 1 radio leg is released while mIAB-DU remains anchored (also ACK any BAPMappingConfiguration update).
  bool saw_ue_rel_cmd = false;
  for (int attempt = 0; attempt < 4 && !saw_ue_rel_cmd; ++attempt) {
    ASSERT_TRUE(env.wait_f1ap_tx(donor1_slot, f1_pdu));
    if (f1_pdu.pdu.init_msg().value.type().value == asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::bap_map_cfg) {
      f1ap_message bap_ack;
      bap_ack.pdu.set_successful_outcome().load_info_obj(ASN1_F1AP_ID_BAP_MAP_CFG);
      bap_ack.pdu.successful_outcome().value.bap_map_cfg_ack()->transaction_id =
          f1_pdu.pdu.init_msg().value.bap_map_cfg()->transaction_id;
      env.dus[donor1_slot]->push_ul_pdu(bap_ack);
      continue;
    }
    EXPECT_TRUE(test_helpers::is_valid_ue_context_release_command(f1_pdu));
    env.dus[donor1_slot]->push_ul_pdu(test_helpers::generate_ue_context_release_complete(cu_ue_id, du_ue_id));
    saw_ue_rel_cmd = true;
  }
  ASSERT_TRUE(saw_ue_rel_cmd);

  // Step 2a: XnAP Proc 46 IABResourceCoordinationRequest -> reply.
  xnap_message rc_req;
  ASSERT_TRUE(env.wait_xnap_tx(rc_req));
  ASSERT_EQ(rc_req.pdu.init_msg().value.type().value,
            asn1::xnap::xnap_elem_procs_o::init_msg_c::types::iab_res_coordination_request);
  {
    xnap_message rc_resp;
    rc_resp.pdu.set_successful_outcome().load_info_obj(ASN1_XNAP_ID_I_AB_RES_COORDINATION);
    auto& ies                                  = *rc_resp.pdu.successful_outcome().value.iab_res_coordination_resp();
    ies.f1_terminating_iab_donor_ue_xnap_id     = static_cast<uint64_t>(local_xn_id);
    ies.non_f1_terminating_iab_donor_ue_xnap_id = static_cast<uint64_t>(peer_xn_id);
    env.xnc->push_tx_pdu(rc_resp);
  }

  // PCI=2 collision on mIAB-DU triggers GNB-CU Configuration Update deactivate (2 updates) -> reactivate with a
  // non-colliding PCI (1 update).
  unsigned             cu_cfg_upd_count = 0;
  std::optional<pci_t> resolved_pci;
  for (int k = 0; k < 3; ++k) {
    ASSERT_TRUE(env.wait_f1ap_tx(miab_du_slot, f1_pdu));
    if (f1_pdu.pdu.init_msg().value.type().value ==
        asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::gnb_cu_cfg_upd) {
      ++cu_cfg_upd_count;
      const auto& upd = *f1_pdu.pdu.init_msg().value.gnb_cu_cfg_upd();
      if (upd.cells_to_be_activ_list_present && upd.cells_to_be_activ_list.size() > 0) {
        const auto& act_item = upd.cells_to_be_activ_list[0]->cells_to_be_activ_list_item();
        if (act_item.nr_pci_present) {
          resolved_pci = static_cast<pci_t>(act_item.nr_pci);
        }
      }
      f1ap_message upd_ack;
      upd_ack.pdu.set_successful_outcome().load_info_obj(ASN1_F1AP_ID_GNB_CU_CFG_UPD);
      upd_ack.pdu.successful_outcome().value.gnb_cu_cfg_upd_ack()->transaction_id = upd.transaction_id;
      env.dus[miab_du_slot]->push_ul_pdu(upd_ack);
    }
  }
  EXPECT_EQ(cu_cfg_upd_count, 3U);
  ASSERT_TRUE(resolved_pci.has_value());
  EXPECT_NE(*resolved_pci, pci_t{2});
  EXPECT_NE(*resolved_pci, pci_t{3});

  // Step 2b: XnAP Proc 44 IABTransportMigrationManagementRequest -> respond with 10.53.4.10.
  xnap_message mm_req;
  ASSERT_TRUE(env.wait_xnap_tx(mm_req));
  ASSERT_EQ(mm_req.pdu.init_msg().value.type().value,
            asn1::xnap::xnap_elem_procs_o::init_msg_c::types::iab_transport_migration_management_request);
  {
    xnap_iab_transport_migration_management_request dec_req{};
    asn1_to_iab_migration_mgmt_request(
        dec_req, *mm_req.pdu.init_msg().value.iab_transport_migration_management_request());
    xnap_iab_transport_migration_management_response mm_resp_data{};
    mm_resp_data.success                            = true;
    mm_resp_data.f1_terminating_donor_ue_xnap_id     = static_cast<uint64_t>(local_xn_id);
    mm_resp_data.non_f1_terminating_donor_ue_xnap_id = static_cast<uint64_t>(peer_xn_id);
    mm_resp_data.allocated_tnl_addresses.push_back(
        {transport_layer_address::create_from_string("10.53.4.10"), 3, 0x005U});
    xnap_message mm_resp;
    iab_migration_mgmt_response_to_asn1(mm_resp, dec_req, mm_resp_data);
    env.xnc->push_tx_pdu(mm_resp);
  }

  // Step 3a: E1AP Proc 24 IAB-UPTNLAddressUpdate on cu-up-1.
  e1ap_message e1_pdu;
  ASSERT_TRUE(env.wait_e1ap_tx(e1_pdu));
  ASSERT_EQ(e1_pdu.pdu.init_msg().proc_code, ASN1_E1AP_ID_I_AB_UP_TNL_ADDRESS_UPD);
  {
    e1ap_message e1_ack;
    e1_ack.pdu.set_successful_outcome().load_info_obj(ASN1_E1AP_ID_I_AB_UP_TNL_ADDRESS_UPD);
    auto& ack           = e1_ack.pdu.successful_outcome().value.iab_up_tnl_address_upd_ack();
    ack->transaction_id = e1_pdu.pdu.init_msg().value.iab_up_tnl_address_upd()->transaction_id;
    env.cu_up->push_tx_pdu(e1_ack);
  }

  // Step 3b: XnAP Proc 45 IABTransportMigrationModificationRequest -> reply.
  xnap_message mod_req;
  ASSERT_TRUE(env.wait_xnap_tx(mod_req));
  ASSERT_EQ(mod_req.pdu.init_msg().value.type().value,
            asn1::xnap::xnap_elem_procs_o::init_msg_c::types::iab_transport_migration_mod_request);
  {
    xnap_message mod_resp;
    mod_resp.pdu.set_successful_outcome().load_info_obj(ASN1_XNAP_ID_I_AB_TRANSPORT_MIGRATION_MOD);
    auto& ies                                  = *mod_resp.pdu.successful_outcome().value.iab_transport_migration_mod_resp();
    ies.f1_terminating_iab_donor_ue_xnap_id     = static_cast<uint64_t>(local_xn_id);
    ies.non_f1_terminating_iab_donor_ue_xnap_id = static_cast<uint64_t>(peer_xn_id);
    env.xnc->push_tx_pdu(mod_resp);
  }

  // Step 3c: mIAB-DU performs controlled F1-C TNL rebind from migrated IP 10.53.4.10; buffered BAPMappingConfiguration
  // and F1AP Proc 90 MIABF1SetupTriggering flush on the new TNL association without tearing down mIAB-DU.
  env.dus[miab_du_slot].reset();
  env.tick_until(std::chrono::milliseconds{20}, []() { return false; });
  env.dus.push_back(create_mock_du({env.cu_cp->get_f1c_handler()}));
  const size_t rebound_miab_slot = env.dus.size() - 1U;
  env.dus[rebound_miab_slot]->push_ul_pdu(
      make_iab_f1_setup_request(int_to_gnb_du_id(2), miab_cell, 0x002U, std::string("10.53.4.10")));

  ASSERT_TRUE(env.wait_f1ap_tx(rebound_miab_slot, f1_pdu));
  ASSERT_EQ(f1_pdu.pdu.type().value, asn1::f1ap::f1ap_pdu_c::types_opts::successful_outcome);
  ASSERT_EQ(f1_pdu.pdu.successful_outcome().value.type().value,
            asn1::f1ap::f1ap_elem_procs_o::successful_outcome_c::types_opts::f1_setup_resp);

  bool saw_miab_f1_trigger = false;
  for (int i = 0; i < 4 && !saw_miab_f1_trigger; ++i) {
    ASSERT_TRUE(env.wait_f1ap_tx(rebound_miab_slot, f1_pdu));
    if (f1_pdu.pdu.init_msg().value.type().value == asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::bap_map_cfg) {
      f1ap_message bap_ack;
      bap_ack.pdu.set_successful_outcome().load_info_obj(ASN1_F1AP_ID_BAP_MAP_CFG);
      bap_ack.pdu.successful_outcome().value.bap_map_cfg_ack()->transaction_id =
          f1_pdu.pdu.init_msg().value.bap_map_cfg()->transaction_id;
      env.dus[rebound_miab_slot]->push_ul_pdu(bap_ack);
      continue;
    }
    if (f1_pdu.pdu.init_msg().value.type().value ==
        asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::miabf1_setup_trigger) {
      saw_miab_f1_trigger = true;
    }
  }
  EXPECT_TRUE(saw_miab_f1_trigger);
  env.tick_until(std::chrono::milliseconds{50}, []() { return false; });

  // Verify mIAB-DU topology node remained anchored with migrated IP 10.53.4.10.
  const auto* node = env.cu_cp->get_iab_topology_manager()->find_node(0x002U);
  ASSERT_NE(node, nullptr);
  ASSERT_TRUE(node->du_index.has_value());
  EXPECT_EQ(node->tnl_ipv4_addrs, (std::vector<uint32_t>{ipv4_u32(10, 53, 4, 10)}));
}

TEST(cu_cp_iab_miab_migration_test, controlled_f1c_tnl_migration_preserves_du_ue_buffers_pdus_and_rebinds)
{
  const gnb_id_t            src_gnb{411, 22};
  const nr_cell_global_id_t src_cgi{plmn_identity::test_value(), nr_cell_identity::create(src_gnb, 1).value()};
  const gnb_id_t            target_gnb{412, 22};
  const nr_cell_global_id_t target_cgi{plmn_identity::test_value(), nr_cell_identity::create(target_gnb, 1).value()};

  live_miab_xn_env env(src_gnb, "10.53.3.", pci_t{3}, target_cgi);

  test_helpers::served_cell_item_info donor1_cell{};
  donor1_cell.plmn_id      = src_cgi.plmn_id;
  donor1_cell.nci          = src_cgi.nci;
  donor1_cell.pci          = pci_t{1};
  const size_t donor1_slot = env.connect_du(int_to_gnb_du_id(1), donor1_cell, 0x001U, std::string("10.53.3.1"));

  // Attach mIAB-MT via Donor-DU 1 (allocates bap=0x002 and IP=10.53.3.10).
  const gnb_du_ue_f1ap_id_t du_ue_id = int_to_gnb_du_ue_f1ap_id(0);
  const rnti_t              crnti    = to_rnti(0x4601);
  f1ap_message              init_ul  = test_helpers::generate_init_ul_rrc_message_transfer(du_ue_id, crnti);
  init_ul.pdu.init_msg().value.init_ul_rrc_msg_transfer()->nr_cgi = cgi_to_asn1(src_cgi);
  env.dus[donor1_slot]->push_ul_pdu(init_ul);

  f1ap_message f1_pdu;
  ASSERT_TRUE(env.wait_f1ap_tx(donor1_slot, f1_pdu));
  const gnb_cu_ue_f1ap_id_t cu_ue_id =
      int_to_gnb_cu_ue_f1ap_id(f1_pdu.pdu.init_msg().value.dl_rrc_msg_transfer()->gnb_cu_ue_f1ap_id);
  env.dus[donor1_slot]->push_rrc_ul_dcch_message(du_ue_id, srb_id_t::srb1, create_miab_rrc_setup_complete());

  ngap_message ng_pdu;
  ASSERT_TRUE(env.wait_ngap_tx(ng_pdu));
  const ran_ue_id_t ran_ue_id = uint_to_ran_ue_id(ng_pdu.pdu.init_msg().value.init_ue_msg()->ran_ue_ngap_id);

  env.amf->push_tx_pdu(generate_downlink_nas_transport_message(uint_to_amf_ue_id(10), ran_ue_id));
  ASSERT_TRUE(env.wait_f1ap_tx(donor1_slot, f1_pdu));
  env.dus[donor1_slot]->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
      du_ue_id,
      cu_ue_id,
      srb_id_t::srb1,
      make_byte_buffer("00013a0abf002b96882dac46355c4f34464ddaf7b43fde37ae8000000000").value()));
  ASSERT_TRUE(env.wait_ngap_tx(ng_pdu));

  env.amf->push_tx_pdu(generate_downlink_nas_transport_message(uint_to_amf_ue_id(10), ran_ue_id));
  ASSERT_TRUE(env.wait_f1ap_tx(donor1_slot, f1_pdu));
  env.dus[donor1_slot]->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
      du_ue_id,
      cu_ue_id,
      srb_id_t::srb1,
      make_byte_buffer("00023a1cbf0243241cb5003f002f3b80048290a1b283800000f8b880103f0020bc800680807888787f800008192a3b4"
                       "c080080170170700c0080a980808000000000")
          .value()));
  ASSERT_TRUE(env.wait_ngap_tx(ng_pdu));

  ngap_message ics_req = generate_valid_initial_context_setup_request_message(uint_to_amf_ue_id(10), ran_ue_id);
  auto&        asn_ics = ics_req.pdu.init_msg().value.init_context_setup_request();
  asn_ics->iab_authorized_present        = true;
  asn_ics->iab_authorized                = asn1::ngap::iab_authorized_opts::authorized;
  asn_ics->mobile_iab_authorized_present = true;
  asn_ics->mobile_iab_authorized         = asn1::ngap::mobile_iab_authorized_opts::authorized;
  env.amf->push_tx_pdu(ics_req);

  ASSERT_TRUE(env.wait_f1ap_tx(donor1_slot, f1_pdu));
  env.dus[donor1_slot]->push_ul_pdu(test_helpers::generate_ue_context_setup_response(cu_ue_id, du_ue_id));
  env.dus[donor1_slot]->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
      du_ue_id, cu_ue_id, srb_id_t::srb1, make_byte_buffer("00032a00fd5ec7ff").value()));
  ASSERT_TRUE(env.wait_f1ap_tx(donor1_slot, f1_pdu));
  auto cap_info = test_helpers::create_ue_capability_info(2, false);
  env.dus[donor1_slot]->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
      du_ue_id, cu_ue_id, srb_id_t::srb1, generate_protected_ul_dcch_pdu(cap_info, 4)));
  ASSERT_TRUE(env.wait_f1ap_tx(donor1_slot, f1_pdu)); // Reg Accept
  ASSERT_TRUE(env.wait_f1ap_tx(donor1_slot, f1_pdu)); // Proc 34
  {
    f1ap_message                  tnl_resp_pdu;
    f1ap_iab_tnl_address_response resp_data;
    resp_data.success = true;
    f1ap_iab_tnl_address addr{};
    addr.type      = f1ap_iab_tnl_address::addr_type::ipv4;
    addr.ipv4_addr = iab_topology_manager::u32_to_ipv4_bytes(ipv4_u32(10, 53, 3, 10));
    addr.usage     = std::nullopt;
    resp_data.allocated_tnl_addresses.push_back(addr);
    tnl_resp_pdu.pdu.set_successful_outcome().load_info_obj(ASN1_F1AP_ID_IAB_TNL_ADDRESS_ALLOC);
    auto& asn_resp           = tnl_resp_pdu.pdu.successful_outcome().value.iab_tnl_address_resp();
    asn_resp->transaction_id = f1_pdu.pdu.init_msg().value.iab_tnl_address_request()->transaction_id;
    fill_asn1_iab_tnl_address_response(*asn_resp, resp_data);
    env.dus[donor1_slot]->push_ul_pdu(tnl_resp_pdu);
  }
  ASSERT_TRUE(env.wait_f1ap_tx(donor1_slot, f1_pdu)); // UEContextMod
  env.dus[donor1_slot]->push_ul_pdu(test_helpers::generate_ue_context_modification_response(
      du_ue_id, cu_ue_id, crnti, {}, {}, generate_container_with_cell_group_config()));
  ASSERT_TRUE(env.wait_f1ap_tx(donor1_slot, f1_pdu)); // RRCReconf
  {
    const byte_buffer           dl_dcch_bytes = test_helpers::extract_dl_dcch_msg(test_helpers::get_rrc_container(f1_pdu));
    asn1::cbit_ref              bref(dl_dcch_bytes);
    asn1::rrc_nr::dl_dcch_msg_s dl_dcch;
    ASSERT_EQ(asn1::unpack(dl_dcch, bref), asn1::OCUDUASN_SUCCESS);
    env.dus[donor1_slot]->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
        du_ue_id,
        cu_ue_id,
        srb_id_t::srb1,
        generate_rrc_reconfiguration_complete_pdu(dl_dcch.msg.c1().rrc_recfg().rrc_transaction_id, 5)));
  }
  ASSERT_TRUE(env.wait_ngap_tx(ng_pdu)); // ICS Resp
  ASSERT_TRUE(env.wait_ngap_tx(ng_pdu)); // Cap Info Ind
  while (env.wait_f1ap_tx(donor1_slot, f1_pdu, std::chrono::milliseconds{80})) {
    if (f1_pdu.pdu.init_msg().value.type().value == asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::bap_map_cfg) {
      f1ap_message ack;
      ack.pdu.set_successful_outcome().load_info_obj(ASN1_F1AP_ID_BAP_MAP_CFG);
      ack.pdu.successful_outcome().value.bap_map_cfg_ack()->transaction_id =
          f1_pdu.pdu.init_msg().value.bap_map_cfg()->transaction_id;
      env.dus[donor1_slot]->push_ul_pdu(ack);
    }
  }

  // Connect anchored mIAB-DU (bap=0x002, IP=10.53.3.10, PCI=20 non-colliding with Donor-DU 2's PCI=3).
  test_helpers::served_cell_item_info miab_cell{};
  miab_cell.plmn_id         = plmn_identity::test_value();
  miab_cell.nci             = nr_cell_identity::create(src_gnb, 2).value();
  miab_cell.pci             = pci_t{20};
  const size_t miab_du_slot = env.connect_du(int_to_gnb_du_id(2), miab_cell, 0x002U, std::string("10.53.3.10"));
  const auto   orig_miab_du_idx = env.cu_cp->get_iab_topology_manager()->find_node(0x002U)->du_index;
  ASSERT_TRUE(orig_miab_du_idx.has_value());

  while (env.wait_f1ap_tx(miab_du_slot, f1_pdu, std::chrono::milliseconds{60})) {
    if (f1_pdu.pdu.init_msg().value.type().value == asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::bap_map_cfg) {
      f1ap_message ack;
      ack.pdu.set_successful_outcome().load_info_obj(ASN1_F1AP_ID_BAP_MAP_CFG);
      ack.pdu.successful_outcome().value.bap_map_cfg_ack()->transaction_id =
          f1_pdu.pdu.init_msg().value.bap_map_cfg()->transaction_id;
      env.dus[miab_du_slot]->push_ul_pdu(ack);
    }
  }
  while (env.wait_f1ap_tx(donor1_slot, f1_pdu, std::chrono::milliseconds{60})) {
    if (f1_pdu.pdu.init_msg().value.type().value == asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::bap_map_cfg) {
      f1ap_message ack;
      ack.pdu.set_successful_outcome().load_info_obj(ASN1_F1AP_ID_BAP_MAP_CFG);
      ack.pdu.successful_outcome().value.bap_map_cfg_ack()->transaction_id =
          f1_pdu.pdu.init_msg().value.bap_map_cfg()->transaction_id;
      env.dus[donor1_slot]->push_ul_pdu(ack);
    }
  }
  {
    e1ap_message init_e1;
    while (env.wait_e1ap_tx(init_e1, std::chrono::milliseconds{60})) {
      if (init_e1.pdu.type().value == asn1::e1ap::e1ap_pdu_c::types_opts::init_msg &&
          init_e1.pdu.init_msg().proc_code == ASN1_E1AP_ID_I_AB_UP_TNL_ADDRESS_UPD) {
        e1ap_message ack;
        ack.pdu.set_successful_outcome().load_info_obj(ASN1_E1AP_ID_I_AB_UP_TNL_ADDRESS_UPD);
        ack.pdu.successful_outcome().value.iab_up_tnl_address_upd_ack()->transaction_id =
            init_e1.pdu.init_msg().value.iab_up_tnl_address_upd()->transaction_id;
        env.cu_up->push_tx_pdu(ack);
      }
    }
  }

  // Attach an Access-UE behind mIAB-DU (PCI=20) so we verify it survives F1-C TNL migration.
  const gnb_du_ue_f1ap_id_t acc_du_ue_id = int_to_gnb_du_ue_f1ap_id(1);
  const rnti_t              acc_crnti    = to_rnti(0x4602);
  f1ap_message              acc_init_ul  = test_helpers::generate_init_ul_rrc_message_transfer(acc_du_ue_id, acc_crnti);
  acc_init_ul.pdu.init_msg().value.init_ul_rrc_msg_transfer()->nr_cgi =
      cgi_to_asn1(nr_cell_global_id_t{miab_cell.plmn_id, miab_cell.nci});
  env.dus[miab_du_slot]->push_ul_pdu(acc_init_ul);

  ASSERT_TRUE(env.wait_f1ap_tx(miab_du_slot, f1_pdu));
  const gnb_cu_ue_f1ap_id_t acc_cu_ue_id =
      int_to_gnb_cu_ue_f1ap_id(f1_pdu.pdu.init_msg().value.dl_rrc_msg_transfer()->gnb_cu_ue_f1ap_id);
  env.dus[miab_du_slot]->push_rrc_ul_dcch_message(
      acc_du_ue_id, srb_id_t::srb1, test_helpers::pack_ul_dcch_msg(test_helpers::create_rrc_setup_complete()));
  ASSERT_TRUE(env.wait_ngap_tx(ng_pdu)); // Access-UE InitialUEMessage
  const ran_ue_id_t acc_ran_ue_id = uint_to_ran_ue_id(ng_pdu.pdu.init_msg().value.init_ue_msg()->ran_ue_ngap_id);

  // Trigger inter-CU Xn HO for mIAB-MT toward target_cgi (pci=3).
  ASSERT_TRUE(env.cu_cp->get_mobility_command_handler().trigger_handover(
      donor1_cell.pci, crnti, pci_t{3}, plmn_identity::test_value(), 7));
  ASSERT_TRUE(env.wait_f1ap_tx(donor1_slot, f1_pdu));
  env.dus[donor1_slot]->push_ul_pdu(test_helpers::generate_ue_context_modification_response(
      du_ue_id, cu_ue_id, crnti, {}, {}, generate_container_with_cell_group_config()));

  xnap_message xn_ho_req;
  ASSERT_TRUE(env.wait_xnap_tx(xn_ho_req));
  const auto& xn_ho_ies = *xn_ho_req.pdu.init_msg().value.ho_request();
  const local_xnap_ue_id_t local_xn_id = uint_to_local_xnap_ue_id(xn_ho_ies.source_ng_ran_node_ue_xnap_id);
  const peer_xnap_ue_id_t  peer_xn_id  = uint_to_peer_xnap_ue_id(99);
  env.xnc->push_tx_pdu(generate_handover_request_ack(
      uint_to_local_xnap_ue_id(static_cast<uint64_t>(peer_xn_id)),
      uint_to_peer_xnap_ue_id(static_cast<uint64_t>(local_xn_id))));

  ASSERT_TRUE(env.wait_f1ap_tx(donor1_slot, f1_pdu));
  env.dus[donor1_slot]->push_ul_pdu(test_helpers::generate_ue_context_modification_response(du_ue_id, cu_ue_id, crnti));

  xnap_message sn_status;
  ASSERT_TRUE(env.wait_xnap_tx(sn_status));

  // Target CU-2 sends UEContextRelease after PathSwitchRequestAck -> triggers iab_miab_migration_routine.
  env.xnc->push_tx_pdu(generate_ue_context_release(
      uint_to_local_xnap_ue_id(static_cast<uint64_t>(peer_xn_id)),
      uint_to_peer_xnap_ue_id(static_cast<uint64_t>(local_xn_id))));

  bool saw_ue_rel_cmd = false;
  for (int attempt = 0; attempt < 4 && !saw_ue_rel_cmd; ++attempt) {
    ASSERT_TRUE(env.wait_f1ap_tx(donor1_slot, f1_pdu));
    if (f1_pdu.pdu.init_msg().value.type().value == asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::bap_map_cfg) {
      f1ap_message bap_ack;
      bap_ack.pdu.set_successful_outcome().load_info_obj(ASN1_F1AP_ID_BAP_MAP_CFG);
      bap_ack.pdu.successful_outcome().value.bap_map_cfg_ack()->transaction_id =
          f1_pdu.pdu.init_msg().value.bap_map_cfg()->transaction_id;
      env.dus[donor1_slot]->push_ul_pdu(bap_ack);
      continue;
    }
    env.dus[donor1_slot]->push_ul_pdu(test_helpers::generate_ue_context_release_complete(cu_ue_id, du_ue_id));
    saw_ue_rel_cmd = true;
  }
  ASSERT_TRUE(saw_ue_rel_cmd);

  xnap_message rc_req;
  ASSERT_TRUE(env.wait_xnap_tx(rc_req));
  {
    xnap_message rc_resp;
    rc_resp.pdu.set_successful_outcome().load_info_obj(ASN1_XNAP_ID_I_AB_RES_COORDINATION);
    auto& ies                                  = *rc_resp.pdu.successful_outcome().value.iab_res_coordination_resp();
    ies.f1_terminating_iab_donor_ue_xnap_id     = static_cast<uint64_t>(local_xn_id);
    ies.non_f1_terminating_iab_donor_ue_xnap_id = static_cast<uint64_t>(peer_xn_id);
    env.xnc->push_tx_pdu(rc_resp);
  }

  xnap_message mm_req;
  ASSERT_TRUE(env.wait_xnap_tx(mm_req));
  {
    xnap_iab_transport_migration_management_request dec_req{};
    asn1_to_iab_migration_mgmt_request(
        dec_req, *mm_req.pdu.init_msg().value.iab_transport_migration_management_request());
    xnap_iab_transport_migration_management_response mm_resp_data{};
    mm_resp_data.success                            = true;
    mm_resp_data.f1_terminating_donor_ue_xnap_id     = static_cast<uint64_t>(local_xn_id);
    mm_resp_data.non_f1_terminating_donor_ue_xnap_id = static_cast<uint64_t>(peer_xn_id);
    mm_resp_data.allocated_tnl_addresses.push_back(
        {transport_layer_address::create_from_string("10.53.4.10"), 3, 0x101U});
    xnap_message mm_resp;
    iab_migration_mgmt_response_to_asn1(mm_resp, dec_req, mm_resp_data);
    env.xnc->push_tx_pdu(mm_resp);
  }

  // Wait for E1AP Proc 24, and DROP old mIAB-DU F1-C TNL connection BEFORE acking E1AP so MIABF1SetupTriggering is
  // emitted while mIAB-DU is disconnected and must be buffered until 10.53.4.10 reconnects!
  e1ap_message e1_pdu;
  ASSERT_TRUE(env.wait_e1ap_tx(e1_pdu));
  ASSERT_EQ(e1_pdu.pdu.init_msg().proc_code, ASN1_E1AP_ID_I_AB_UP_TNL_ADDRESS_UPD);

  env.dus[miab_du_slot].reset();
  env.tick_until(std::chrono::milliseconds{40}, []() { return false; });

  // mIAB-DU topology node must STILL exist (not removed on TNL drop) with ZERO NG/E1 Reset emitted!
  ASSERT_NE(env.cu_cp->get_iab_topology_manager()->find_node(0x002U), nullptr);
  EXPECT_FALSE(env.amf->try_pop_rx_pdu(ng_pdu));

  {
    e1ap_message e1_ack;
    e1_ack.pdu.set_successful_outcome().load_info_obj(ASN1_E1AP_ID_I_AB_UP_TNL_ADDRESS_UPD);
    auto& ack           = e1_ack.pdu.successful_outcome().value.iab_up_tnl_address_upd_ack();
    ack->transaction_id = e1_pdu.pdu.init_msg().value.iab_up_tnl_address_upd()->transaction_id;
    env.cu_up->push_tx_pdu(e1_ack);
  }

  xnap_message mod_req;
  ASSERT_TRUE(env.wait_xnap_tx(mod_req));
  {
    xnap_message mod_resp;
    mod_resp.pdu.set_successful_outcome().load_info_obj(ASN1_XNAP_ID_I_AB_TRANSPORT_MIGRATION_MOD);
    auto& ies                                  = *mod_resp.pdu.successful_outcome().value.iab_transport_migration_mod_resp();
    ies.f1_terminating_iab_donor_ue_xnap_id     = static_cast<uint64_t>(local_xn_id);
    ies.non_f1_terminating_iab_donor_ue_xnap_id = static_cast<uint64_t>(peer_xn_id);
    env.xnc->push_tx_pdu(mod_resp);
  }

  // Reconnect mIAB-DU from migrated IP 10.53.4.10 on a new F1-C TNL socket (placeholder connection).
  env.dus.push_back(create_mock_du({env.cu_cp->get_f1c_handler()}));
  const size_t new_miab_slot = env.dus.size() - 1U;
  env.dus[new_miab_slot]->push_ul_pdu(
      make_iab_f1_setup_request(int_to_gnb_du_id(2), miab_cell, 0x002U, std::string("10.53.4.10")));

  // 1) F1SetupResponse arrives first (keeping BAP=0x002, active cell, empty ul_bh_non_up_traffic_map).
  ASSERT_TRUE(env.wait_f1ap_tx(new_miab_slot, f1_pdu));
  ASSERT_EQ(f1_pdu.pdu.type().value, asn1::f1ap::f1ap_pdu_c::types_opts::successful_outcome);
  ASSERT_EQ(f1_pdu.pdu.successful_outcome().value.type().value,
            asn1::f1ap::f1ap_elem_procs_o::successful_outcome_c::types_opts::f1_setup_resp);
  EXPECT_TRUE(f1_pdu.pdu.successful_outcome().value.f1_setup_resp()->bap_address_present);
  EXPECT_FALSE(f1_pdu.pdu.successful_outcome().value.f1_setup_resp()->ul_bh_non_up_traffic_map_present);

  // 2) Buffered MIABF1SetupTriggering (Proc 90) flushes automatically on the new 10.53.4.10 connection!
  ASSERT_TRUE(env.wait_f1ap_tx(new_miab_slot, f1_pdu));
  EXPECT_EQ(f1_pdu.pdu.init_msg().value.type().value,
            asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::miabf1_setup_trigger);

  // 3) mIAB-DU responds with MIABF1SetupOutcomeNotification (Proc 91) on the rebound 10.53.4.10 connection.
  {
    f1ap_message                           outcome_pdu;
    f1ap_miab_f1_setup_outcome_notification outcome{};
    outcome.success                            = true;
    outcome.target_f1_terminating_donor_plmn   = plmn_identity::test_value();
    outcome.target_f1_terminating_donor_gnb_id = src_gnb;
    outcome.activated_cells_map_list.push_back({{miab_cell.plmn_id, miab_cell.nci}, {miab_cell.plmn_id, miab_cell.nci}});
    outcome_pdu.pdu.set_init_msg().load_info_obj(ASN1_F1AP_ID_MIABF1_SETUP_OUTCOME_NOTIF);
    auto& notif           = outcome_pdu.pdu.init_msg().value.miabf1_setup_outcome_notif();
    notif->transaction_id = 0;
    fill_asn1_miab_f1_setup_outcome_notif(*notif, outcome);
    env.dus[new_miab_slot]->push_ul_pdu(outcome_pdu);
  }

  // 4) Preserved Access-UE DL NAS routes over preserved du=1 -> rebound 10.53.4.10 connection cleanly!
  env.amf->push_tx_pdu(generate_downlink_nas_transport_message(uint_to_amf_ue_id(20), acc_ran_ue_id));
  ASSERT_TRUE(env.wait_f1ap_tx(new_miab_slot, f1_pdu));
  ASSERT_EQ(f1_pdu.pdu.type().value, asn1::f1ap::f1ap_pdu_c::types_opts::init_msg);
  ASSERT_EQ(f1_pdu.pdu.init_msg().value.type().value,
            asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::dl_rrc_msg_transfer);
  EXPECT_EQ(int_to_gnb_cu_ue_f1ap_id(f1_pdu.pdu.init_msg().value.dl_rrc_msg_transfer()->gnb_cu_ue_f1ap_id),
            acc_cu_ue_id);
  EXPECT_EQ(int_to_gnb_du_ue_f1ap_id(f1_pdu.pdu.init_msg().value.dl_rrc_msg_transfer()->gnb_du_ue_f1ap_id),
            acc_du_ue_id);

  const auto* node = env.cu_cp->get_iab_topology_manager()->find_node(0x002U);
  ASSERT_NE(node, nullptr);
  EXPECT_EQ(node->du_index, orig_miab_du_idx);
  EXPECT_EQ(node->tnl_ipv4_addrs, (std::vector<uint32_t>{ipv4_u32(10, 53, 4, 10)}));
}

TEST(cu_cp_iab_miab_migration_test, controlled_f1c_tnl_migration_grace_timer_cleans_up_if_du_never_reconnects)
{
  const gnb_id_t            src_gnb{411, 22};
  const nr_cell_global_id_t src_cgi{plmn_identity::test_value(), nr_cell_identity::create(src_gnb, 1).value()};
  const gnb_id_t            target_gnb{412, 22};
  const nr_cell_global_id_t target_cgi{plmn_identity::test_value(), nr_cell_identity::create(target_gnb, 1).value()};

  live_miab_xn_env env(src_gnb, "10.53.3.", pci_t{3}, target_cgi);

  test_helpers::served_cell_item_info donor1_cell{};
  donor1_cell.plmn_id      = src_cgi.plmn_id;
  donor1_cell.nci          = src_cgi.nci;
  donor1_cell.pci          = pci_t{1};
  const size_t donor1_slot = env.connect_du(int_to_gnb_du_id(1), donor1_cell, 0x001U, std::string("10.53.3.1"));

  const gnb_du_ue_f1ap_id_t du_ue_id = int_to_gnb_du_ue_f1ap_id(0);
  const rnti_t              crnti    = to_rnti(0x4601);
  f1ap_message              init_ul  = test_helpers::generate_init_ul_rrc_message_transfer(du_ue_id, crnti);
  init_ul.pdu.init_msg().value.init_ul_rrc_msg_transfer()->nr_cgi = cgi_to_asn1(src_cgi);
  env.dus[donor1_slot]->push_ul_pdu(init_ul);

  f1ap_message f1_pdu;
  ASSERT_TRUE(env.wait_f1ap_tx(donor1_slot, f1_pdu));
  const gnb_cu_ue_f1ap_id_t cu_ue_id =
      int_to_gnb_cu_ue_f1ap_id(f1_pdu.pdu.init_msg().value.dl_rrc_msg_transfer()->gnb_cu_ue_f1ap_id);
  env.dus[donor1_slot]->push_rrc_ul_dcch_message(du_ue_id, srb_id_t::srb1, create_miab_rrc_setup_complete());

  ngap_message ng_pdu;
  ASSERT_TRUE(env.wait_ngap_tx(ng_pdu));
  const ran_ue_id_t ran_ue_id = uint_to_ran_ue_id(ng_pdu.pdu.init_msg().value.init_ue_msg()->ran_ue_ngap_id);

  env.amf->push_tx_pdu(generate_downlink_nas_transport_message(uint_to_amf_ue_id(10), ran_ue_id));
  ASSERT_TRUE(env.wait_f1ap_tx(donor1_slot, f1_pdu));
  env.dus[donor1_slot]->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
      du_ue_id,
      cu_ue_id,
      srb_id_t::srb1,
      make_byte_buffer("00013a0abf002b96882dac46355c4f34464ddaf7b43fde37ae8000000000").value()));
  ASSERT_TRUE(env.wait_ngap_tx(ng_pdu));

  env.amf->push_tx_pdu(generate_downlink_nas_transport_message(uint_to_amf_ue_id(10), ran_ue_id));
  ASSERT_TRUE(env.wait_f1ap_tx(donor1_slot, f1_pdu));
  env.dus[donor1_slot]->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
      du_ue_id,
      cu_ue_id,
      srb_id_t::srb1,
      make_byte_buffer("00023a1cbf0243241cb5003f002f3b80048290a1b283800000f8b880103f0020bc800680807888787f800008192a3b4"
                       "c080080170170700c0080a980808000000000")
          .value()));
  ASSERT_TRUE(env.wait_ngap_tx(ng_pdu));

  ngap_message ics_req = generate_valid_initial_context_setup_request_message(uint_to_amf_ue_id(10), ran_ue_id);
  auto&        asn_ics = ics_req.pdu.init_msg().value.init_context_setup_request();
  asn_ics->iab_authorized_present        = true;
  asn_ics->iab_authorized                = asn1::ngap::iab_authorized_opts::authorized;
  asn_ics->mobile_iab_authorized_present = true;
  asn_ics->mobile_iab_authorized         = asn1::ngap::mobile_iab_authorized_opts::authorized;
  env.amf->push_tx_pdu(ics_req);

  ASSERT_TRUE(env.wait_f1ap_tx(donor1_slot, f1_pdu));
  env.dus[donor1_slot]->push_ul_pdu(test_helpers::generate_ue_context_setup_response(cu_ue_id, du_ue_id));
  env.dus[donor1_slot]->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
      du_ue_id, cu_ue_id, srb_id_t::srb1, make_byte_buffer("00032a00fd5ec7ff").value()));
  ASSERT_TRUE(env.wait_f1ap_tx(donor1_slot, f1_pdu));
  auto cap_info = test_helpers::create_ue_capability_info(2, false);
  env.dus[donor1_slot]->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
      du_ue_id, cu_ue_id, srb_id_t::srb1, generate_protected_ul_dcch_pdu(cap_info, 4)));
  ASSERT_TRUE(env.wait_f1ap_tx(donor1_slot, f1_pdu));
  ASSERT_TRUE(env.wait_f1ap_tx(donor1_slot, f1_pdu));
  {
    f1ap_message                  tnl_resp_pdu;
    f1ap_iab_tnl_address_response resp_data;
    resp_data.success = true;
    f1ap_iab_tnl_address addr{};
    addr.type      = f1ap_iab_tnl_address::addr_type::ipv4;
    addr.ipv4_addr = iab_topology_manager::u32_to_ipv4_bytes(ipv4_u32(10, 53, 3, 10));
    resp_data.allocated_tnl_addresses.push_back(addr);
    tnl_resp_pdu.pdu.set_successful_outcome().load_info_obj(ASN1_F1AP_ID_IAB_TNL_ADDRESS_ALLOC);
    auto& asn_resp           = tnl_resp_pdu.pdu.successful_outcome().value.iab_tnl_address_resp();
    asn_resp->transaction_id = f1_pdu.pdu.init_msg().value.iab_tnl_address_request()->transaction_id;
    fill_asn1_iab_tnl_address_response(*asn_resp, resp_data);
    env.dus[donor1_slot]->push_ul_pdu(tnl_resp_pdu);
  }
  ASSERT_TRUE(env.wait_f1ap_tx(donor1_slot, f1_pdu));
  env.dus[donor1_slot]->push_ul_pdu(test_helpers::generate_ue_context_modification_response(
      du_ue_id, cu_ue_id, crnti, {}, {}, generate_container_with_cell_group_config()));
  ASSERT_TRUE(env.wait_f1ap_tx(donor1_slot, f1_pdu));
  {
    const byte_buffer           dl_dcch_bytes = test_helpers::extract_dl_dcch_msg(test_helpers::get_rrc_container(f1_pdu));
    asn1::cbit_ref              bref(dl_dcch_bytes);
    asn1::rrc_nr::dl_dcch_msg_s dl_dcch;
    ASSERT_EQ(asn1::unpack(dl_dcch, bref), asn1::OCUDUASN_SUCCESS);
    env.dus[donor1_slot]->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
        du_ue_id,
        cu_ue_id,
        srb_id_t::srb1,
        generate_rrc_reconfiguration_complete_pdu(dl_dcch.msg.c1().rrc_recfg().rrc_transaction_id, 5)));
  }
  ASSERT_TRUE(env.wait_ngap_tx(ng_pdu));
  ASSERT_TRUE(env.wait_ngap_tx(ng_pdu));
  while (env.wait_f1ap_tx(donor1_slot, f1_pdu, std::chrono::milliseconds{80})) {
    if (f1_pdu.pdu.init_msg().value.type().value == asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::bap_map_cfg) {
      f1ap_message ack;
      ack.pdu.set_successful_outcome().load_info_obj(ASN1_F1AP_ID_BAP_MAP_CFG);
      ack.pdu.successful_outcome().value.bap_map_cfg_ack()->transaction_id =
          f1_pdu.pdu.init_msg().value.bap_map_cfg()->transaction_id;
      env.dus[donor1_slot]->push_ul_pdu(ack);
    }
  }

  test_helpers::served_cell_item_info miab_cell{};
  miab_cell.plmn_id         = plmn_identity::test_value();
  miab_cell.nci             = nr_cell_identity::create(src_gnb, 2).value();
  miab_cell.pci             = pci_t{20};
  const size_t miab_du_slot = env.connect_du(int_to_gnb_du_id(2), miab_cell, 0x002U, std::string("10.53.3.10"));
  while (env.wait_f1ap_tx(miab_du_slot, f1_pdu, std::chrono::milliseconds{60})) {
    if (f1_pdu.pdu.init_msg().value.type().value == asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::bap_map_cfg) {
      f1ap_message ack;
      ack.pdu.set_successful_outcome().load_info_obj(ASN1_F1AP_ID_BAP_MAP_CFG);
      ack.pdu.successful_outcome().value.bap_map_cfg_ack()->transaction_id =
          f1_pdu.pdu.init_msg().value.bap_map_cfg()->transaction_id;
      env.dus[miab_du_slot]->push_ul_pdu(ack);
    }
  }
  while (env.wait_f1ap_tx(donor1_slot, f1_pdu, std::chrono::milliseconds{60})) {
    if (f1_pdu.pdu.init_msg().value.type().value == asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::bap_map_cfg) {
      f1ap_message ack;
      ack.pdu.set_successful_outcome().load_info_obj(ASN1_F1AP_ID_BAP_MAP_CFG);
      ack.pdu.successful_outcome().value.bap_map_cfg_ack()->transaction_id =
          f1_pdu.pdu.init_msg().value.bap_map_cfg()->transaction_id;
      env.dus[donor1_slot]->push_ul_pdu(ack);
    }
  }
  {
    e1ap_message init_e1;
    while (env.wait_e1ap_tx(init_e1, std::chrono::milliseconds{60})) {
      if (init_e1.pdu.type().value == asn1::e1ap::e1ap_pdu_c::types_opts::init_msg &&
          init_e1.pdu.init_msg().proc_code == ASN1_E1AP_ID_I_AB_UP_TNL_ADDRESS_UPD) {
        e1ap_message ack;
        ack.pdu.set_successful_outcome().load_info_obj(ASN1_E1AP_ID_I_AB_UP_TNL_ADDRESS_UPD);
        ack.pdu.successful_outcome().value.iab_up_tnl_address_upd_ack()->transaction_id =
            init_e1.pdu.init_msg().value.iab_up_tnl_address_upd()->transaction_id;
        env.cu_up->push_tx_pdu(ack);
      }
    }
  }

  ASSERT_TRUE(env.cu_cp->get_mobility_command_handler().trigger_handover(
      donor1_cell.pci, crnti, pci_t{3}, plmn_identity::test_value(), 7));
  ASSERT_TRUE(env.wait_f1ap_tx(donor1_slot, f1_pdu));
  env.dus[donor1_slot]->push_ul_pdu(test_helpers::generate_ue_context_modification_response(
      du_ue_id, cu_ue_id, crnti, {}, {}, generate_container_with_cell_group_config()));
  xnap_message xn_ho_req;
  ASSERT_TRUE(env.wait_xnap_tx(xn_ho_req));
  const auto& xn_ho_ies = *xn_ho_req.pdu.init_msg().value.ho_request();
  const local_xnap_ue_id_t local_xn_id = uint_to_local_xnap_ue_id(xn_ho_ies.source_ng_ran_node_ue_xnap_id);
  const peer_xnap_ue_id_t  peer_xn_id  = uint_to_peer_xnap_ue_id(99);
  env.xnc->push_tx_pdu(generate_handover_request_ack(
      uint_to_local_xnap_ue_id(static_cast<uint64_t>(peer_xn_id)),
      uint_to_peer_xnap_ue_id(static_cast<uint64_t>(local_xn_id))));
  ASSERT_TRUE(env.wait_f1ap_tx(donor1_slot, f1_pdu));
  env.dus[donor1_slot]->push_ul_pdu(test_helpers::generate_ue_context_modification_response(du_ue_id, cu_ue_id, crnti));
  xnap_message sn_status;
  ASSERT_TRUE(env.wait_xnap_tx(sn_status));
  env.xnc->push_tx_pdu(generate_ue_context_release(
      uint_to_local_xnap_ue_id(static_cast<uint64_t>(peer_xn_id)),
      uint_to_peer_xnap_ue_id(static_cast<uint64_t>(local_xn_id))));

  bool saw_ue_rel_cmd = false;
  for (int attempt = 0; attempt < 4 && !saw_ue_rel_cmd; ++attempt) {
    ASSERT_TRUE(env.wait_f1ap_tx(donor1_slot, f1_pdu));
    if (f1_pdu.pdu.init_msg().value.type().value == asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::bap_map_cfg) {
      f1ap_message bap_ack;
      bap_ack.pdu.set_successful_outcome().load_info_obj(ASN1_F1AP_ID_BAP_MAP_CFG);
      bap_ack.pdu.successful_outcome().value.bap_map_cfg_ack()->transaction_id =
          f1_pdu.pdu.init_msg().value.bap_map_cfg()->transaction_id;
      env.dus[donor1_slot]->push_ul_pdu(bap_ack);
      continue;
    }
    env.dus[donor1_slot]->push_ul_pdu(test_helpers::generate_ue_context_release_complete(cu_ue_id, du_ue_id));
    saw_ue_rel_cmd = true;
  }
  ASSERT_TRUE(saw_ue_rel_cmd);

  xnap_message rc_req;
  ASSERT_TRUE(env.wait_xnap_tx(rc_req));
  {
    xnap_message rc_resp;
    rc_resp.pdu.set_successful_outcome().load_info_obj(ASN1_XNAP_ID_I_AB_RES_COORDINATION);
    auto& ies                                  = *rc_resp.pdu.successful_outcome().value.iab_res_coordination_resp();
    ies.f1_terminating_iab_donor_ue_xnap_id     = static_cast<uint64_t>(local_xn_id);
    ies.non_f1_terminating_iab_donor_ue_xnap_id = static_cast<uint64_t>(peer_xn_id);
    env.xnc->push_tx_pdu(rc_resp);
  }
  xnap_message mm_req;
  ASSERT_TRUE(env.wait_xnap_tx(mm_req));

  // Drop old mIAB-DU TNL connection without ever reconnecting and verify it is preserved during grace window,
  // then cleanly removed once the 10s migration grace timer expires.
  env.dus[miab_du_slot].reset();
  env.worker.push_task_blocking([&]() {
    for (int t = 0; t < 50; ++t) {
      env.timers.tick();
    }
  });
  const auto* suspended_node = env.cu_cp->get_iab_topology_manager()->find_node(0x002U);
  ASSERT_NE(suspended_node, nullptr);
  EXPECT_TRUE(suspended_node->du_index.has_value());

  env.worker.push_task_blocking([&]() {
    for (int t = 0; t < 10100; ++t) {
      env.timers.tick();
    }
  });
  EXPECT_TRUE(env.tick_until(std::chrono::milliseconds{200}, [&]() {
    const auto* n = env.cu_cp->get_iab_topology_manager()->find_node(0x002U);
    return n == nullptr || !n->du_index.has_value();
  }));
}
