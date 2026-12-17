// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "lib/cu_cp/du_processor/du_configuration_manager.h"
#include "lib/cu_cp/du_processor/du_processor_impl.h"
#include "lib/cu_cp/iab/iab_topology_manager.h"
#include "lib/e1ap/common/e1ap_asn1_helpers.h"
#include "lib/f1ap/asn1_helpers.h"
#include "tests/test_doubles/e1ap/e1ap_cu_cp_test_messages.h"
#include "tests/test_doubles/f1ap/f1ap_test_message_validators.h"
#include "tests/test_doubles/f1ap/f1ap_test_messages.h"
#include "tests/test_doubles/ngap/ngap_test_message_validators.h"
#include "tests/test_doubles/rrc/rrc_test_message_validators.h"
#include "tests/test_doubles/rrc/rrc_test_messages.h"
#include "tests/unittests/cu_cp/test_doubles/mock_amf.h"
#include "tests/unittests/cu_cp/test_doubles/mock_cu_up.h"
#include "tests/unittests/cu_cp/test_doubles/mock_du.h"
#include "tests/unittests/cu_cp/test_helpers.h"
#include "tests/unittests/f1ap/common/test_helpers.h"
#include "tests/unittests/ngap/ngap_test_messages.h"
#include "ocudu/asn1/e1ap/common.h"
#include "ocudu/asn1/e1ap/e1ap_pdu_contents.h"
#include "ocudu/asn1/f1ap/common.h"
#include "ocudu/asn1/f1ap/f1ap_pdu_contents.h"
#include "ocudu/asn1/f1ap/f1ap_pdu_contents_ue.h"
#include "ocudu/asn1/ngap/ngap_pdu_contents.h"
#include "ocudu/asn1/rrc_nr/dl_dcch_msg.h"
#include "ocudu/asn1/rrc_nr/dl_dcch_msg_ies.h"
#include "ocudu/asn1/rrc_nr/ul_dcch_msg.h"
#include "ocudu/cu_cp/cu_cp.h"
#include "ocudu/cu_cp/cu_cp_configuration.h"
#include "ocudu/cu_cp/cu_cp_factory.h"
#include "ocudu/e1ap/common/e1ap_message.h"
#include "ocudu/f1ap/f1ap_message.h"
#include "ocudu/ngap/ngap_message.h"
#include "ocudu/support/executors/task_worker.h"
#include "ocudu/support/io/transport_layer_address.h"
#include <arpa/inet.h>
#include <future>
#include <gtest/gtest.h>

using namespace ocudu;
using namespace ocucp;

namespace {

constexpr uint32_t ipv4_u32(uint8_t a, uint8_t b, uint8_t c, uint8_t d)
{
  return (static_cast<uint32_t>(a) << 24U) | (static_cast<uint32_t>(b) << 16U) | (static_cast<uint32_t>(c) << 8U) |
         static_cast<uint32_t>(d);
}

byte_buffer create_iab_rrc_setup_complete(bool is_mobile_iab)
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

enum class iab_test_meas_mode { periodic_only, event_a3, none };

class cu_cp_iab_f1_e1_test_env
{
public:
  explicit cu_cp_iab_f1_e1_test_env(iab_test_meas_mode meas_mode       = iab_test_meas_mode::periodic_only,
                                    bool               enable_ipsec    = false,
                                    std::string        f1c_bind_override = "10.53.1.10") :
    timers(64),
    amf_stub(create_mock_amf())
  {
    ocudulog::fetch_basic_logger("TEST").set_level(ocudulog::basic_levels::debug);
    ocudulog::fetch_basic_logger("CU-CP").set_level(ocudulog::basic_levels::debug);
    ocudulog::init();

    cu_cp_cfg.admission.max_nof_dus         = 4;
    cu_cp_cfg.admission.max_nof_cu_ups      = 4;
    cu_cp_cfg.admission.max_nof_ues         = 64;
    cu_cp_cfg.admission.max_nof_drbs_per_ue = 8;

    cu_cp_cfg.iab.enabled                  = true;
    cu_cp_cfg.iab.mobile_iab_enabled       = true;
    cu_cp_cfg.iab.iab_allow_unauth_open5gs = false;
    cu_cp_cfg.iab.default_bap_address      = 0x001;
    cu_cp_cfg.iab.f1_ip_pool_prefix        = "10.53.3.";
    if (enable_ipsec) {
      cu_cp_cfg.iab.ipsec_enabled       = true;
      cu_cp_cfg.iab.ipsec_backend       = "xfrm";
      cu_cp_cfg.iab.ipsec_psk_hex       = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
      cu_cp_cfg.iab.ipsec_f1c_bind_addr = std::move(f1c_bind_override);
      cu_cp_cfg.iab.ipsec_cu_up_addr    = "10.53.2.11";
      cu_cp_cfg.iab.ipsec_spi_base      = 0x10000u;
      cu_cp_cfg.iab.ipsec_dry_run       = true;
    }

    const supported_tracking_area default_ta{
        7, {{plmn_identity::test_value(), {s_nssai_t{slice_service_type{1}, slice_differentiator{}}}}}};
    cu_cp_cfg.ngap.amfs.push_back(cu_cp_configuration::amf_configuration{
        {default_ta}, transport_layer_address::create_from_string("10.12.1.100")});

    // Cell meas config for cell 0.
    cell_meas_manager_config meas_mng_cfg;
    if (meas_mode != iab_test_meas_mode::none) {
      nr_cell_identity nci0 = nr_cell_identity::create(cu_cp_cfg.node.gnb_id, 0).value();
      cell_meas_config cell_cfg;
      cell_cfg.periodic_report_cfg_id             = uint_to_report_cfg_id(1);
      cell_cfg.serving_cell_cfg.gnb_id_bit_length = cu_cp_cfg.node.gnb_id.bit_length;
      cell_cfg.serving_cell_cfg.nci               = nci0;
      if (meas_mode == iab_test_meas_mode::event_a3) {
        nr_cell_identity nci1 = nr_cell_identity::create(cu_cp_cfg.node.gnb_id, 1).value();
        cell_cfg.ncells.push_back({nci1, {uint_to_report_cfg_id(2)}});

        cell_meas_config ncell_cfg;
        ncell_cfg.periodic_report_cfg_id             = uint_to_report_cfg_id(1);
        ncell_cfg.serving_cell_cfg.gnb_id_bit_length = cu_cp_cfg.node.gnb_id.bit_length;
        ncell_cfg.serving_cell_cfg.nci               = nci1;
        ncell_cfg.serving_cell_cfg.pci               = 2;
        ncell_cfg.serving_cell_cfg.plmn              = plmn_identity::test_value();
        ncell_cfg.serving_cell_cfg.tac               = 7;
        ncell_cfg.serving_cell_cfg.ssb_arfcn         = 632628;
        ncell_cfg.serving_cell_cfg.band              = nr_band::n78;
        ncell_cfg.serving_cell_cfg.ssb_scs           = subcarrier_spacing::kHz30;
        ncell_cfg.serving_cell_cfg.ssb_mtc = rrc_ssb_mtc{{rrc_periodicity_and_offset::periodicity_t::sf20, 0}, 5};
        meas_mng_cfg.cells.emplace(nci1, ncell_cfg);

        rrc_event_trigger_cfg event_trigger_cfg = {};
        event_trigger_cfg.event_id.id           = rrc_event_id::event_id_t::a3;
        event_trigger_cfg.event_id.meas_trigger_quant_thres_or_offset.emplace().rsrp.emplace() = 6;
        event_trigger_cfg.event_id.hysteresis                                                = 0;
        event_trigger_cfg.event_id.time_to_trigger                                           = 100;
        event_trigger_cfg.event_id.use_allowed_cell_list                                     = false;
        event_trigger_cfg.rs_type                                                            = rrc_nr_rs_type::ssb;
        event_trigger_cfg.report_interv                                                      = 1024;
        event_trigger_cfg.report_amount                                                      = -1;
        event_trigger_cfg.report_quant_cell = {.rsrp = true, .rsrq = true, .sinr = true};
        event_trigger_cfg.max_report_cells  = 4;
        event_trigger_cfg.include_beam_meass = true;
        meas_mng_cfg.report_config_ids.emplace(uint_to_report_cfg_id(2), rrc_report_cfg_nr{event_trigger_cfg});
      }
      meas_mng_cfg.cells.emplace(nci0, cell_cfg);

      rrc_periodical_report_cfg periodical_cfg;
      periodical_cfg.rs_type               = rrc_nr_rs_type::ssb;
      periodical_cfg.report_interv         = 1024;
      periodical_cfg.report_amount         = -1;
      periodical_cfg.report_quant_cell     = {.rsrp = true, .rsrq = true, .sinr = true};
      periodical_cfg.max_report_cells      = 4;
      periodical_cfg.include_beam_meass    = true;
      periodical_cfg.use_allowed_cell_list = false;
      meas_mng_cfg.report_config_ids.emplace(uint_to_report_cfg_id(1), rrc_report_cfg_nr{periodical_cfg});
    }
    cu_cp_cfg.mobility.meas_mgr_config = meas_mng_cfg;

    cu_cp_cfg.rrc.rrc_procedure_guard_time_ms = std::chrono::milliseconds{10000};
    cu_cp_cfg.f1ap.proc_timeout               = std::chrono::milliseconds{10000};
    cu_cp_cfg.e1ap.proc_timeout               = std::chrono::milliseconds{10000};
    cu_cp_cfg.ue.request_pdu_session_timeout  = std::chrono::seconds{40};

    cu_cp_dependencies deps{
        .n2_gws            = {amf_stub.get()},
        .ng_setup_notifier = nullptr,
        .xnc_gws           = {},
        .cu_cp_executor    = exec,
        .timers            = timers,
        .metrics_notifier  = nullptr,
    };
    cu_cp_inst = create_cu_cp(cu_cp_cfg, deps);
  }

  ~cu_cp_iab_f1_e1_test_env()
  {
    if (cu_cp_inst) {
      cu_cp_inst->stop();
    }
    du_stub.reset();
    cu_up_stub.reset();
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

  bool wait_ngap_tx(ngap_message& pdu, std::chrono::milliseconds timeout = std::chrono::milliseconds{1000})
  {
    return tick_until(timeout, [&]() { return amf_stub->try_pop_rx_pdu(pdu); });
  }

  bool wait_f1ap_tx(f1ap_message& pdu, std::chrono::milliseconds timeout = std::chrono::milliseconds{1000})
  {
    return tick_until(timeout, [&]() { return du_stub->try_pop_dl_pdu(pdu); });
  }

  bool wait_e1ap_tx(e1ap_message& pdu, std::chrono::milliseconds timeout = std::chrono::milliseconds{1000})
  {
    return tick_until(timeout, [&]() { return cu_up_stub->try_pop_rx_pdu(pdu); });
  }

  void start_with_ng_and_f1_and_e1(bool iab_supported, bool mobile_iab_supported)
  {
    ngap_message ng_resp = generate_ng_setup_response(plmn_identity::test_value());
    auto&        asn1_ng = ng_resp.pdu.successful_outcome().value.ng_setup_resp();
    if (iab_supported) {
      asn1_ng->iab_supported_present = true;
      asn1_ng->iab_supported         = asn1::ngap::iab_supported_opts::true_value;
    }
    if (mobile_iab_supported) {
      asn1_ng->mobile_iab_supported_present = true;
      asn1_ng->mobile_iab_supported         = asn1::ngap::mobile_iab_supported_opts::true_value;
    }
    amf_stub->enqueue_next_tx_pdu(ng_resp);
    cu_cp_inst->start();

    ngap_message ngap_pdu;
    ASSERT_TRUE(amf_stub->try_pop_rx_pdu(ngap_pdu));
    ASSERT_TRUE(is_pdu_type(ngap_pdu, asn1::ngap::ngap_elem_procs_o::init_msg_c::types::ng_setup_request));

    du_stub = create_mock_du({cu_cp_inst->get_f1c_handler()});
    ASSERT_NE(du_stub, nullptr);
    du_stub->push_ul_pdu(test_helpers::generate_f1_setup_request());
    f1ap_message f1ap_pdu;
    ASSERT_TRUE(wait_f1ap_tx(f1ap_pdu));
    ASSERT_EQ(f1ap_pdu.pdu.type().value, asn1::f1ap::f1ap_pdu_c::types_opts::successful_outcome);

    cu_up_stub = create_mock_cu_up(cu_cp_inst->get_e1_handler());
    ASSERT_NE(cu_up_stub, nullptr);
    ASSERT_TRUE(cu_up_stub->request_cu_cp_connection());
    cu_up_stub->push_tx_pdu(generate_valid_cu_up_e1_setup_request());
    e1ap_message e1ap_pdu;
    ASSERT_TRUE(wait_e1ap_tx(e1ap_pdu));
  }

  void run_iab_stage1_attach(gnb_du_ue_f1ap_id_t du_ue_id,
                             rnti_t              crnti,
                             amf_ue_id_t         amf_ue_id,
                             bool                is_mobile_iab,
                             bool                du_allocates_tnl,
                             uint16_t            expected_bap_addr,
                             uint32_t            expected_ipv4_u32,
                             bool                expect_meas_cfg          = true,
                             bool                expect_event_a3          = false,
                             bool                expect_ipsec_e1_notif    = false)
  {
    // 1. RRC Setup + RRCSetupComplete with IAB / mobile-IAB indication.
    du_stub->push_ul_pdu(test_helpers::generate_init_ul_rrc_message_transfer(du_ue_id, crnti));
    f1ap_message f1ap_pdu;
    ASSERT_TRUE(wait_f1ap_tx(f1ap_pdu));
    ASSERT_TRUE(test_helpers::is_valid_dl_rrc_message_transfer_with_msg4(f1ap_pdu));
    const gnb_cu_ue_f1ap_id_t cu_ue_id =
        int_to_gnb_cu_ue_f1ap_id(f1ap_pdu.pdu.init_msg().value.dl_rrc_msg_transfer()->gnb_cu_ue_f1ap_id);

    du_stub->push_rrc_ul_dcch_message(du_ue_id, srb_id_t::srb1, create_iab_rrc_setup_complete(is_mobile_iab));

    ngap_message ngap_pdu;
    ASSERT_TRUE(wait_ngap_tx(ngap_pdu));
    ASSERT_TRUE(test_helpers::is_valid_init_ue_message(ngap_pdu));
    const ran_ue_id_t ran_ue_id = uint_to_ran_ue_id(ngap_pdu.pdu.init_msg().value.init_ue_msg()->ran_ue_ngap_id);

    // 2. NAS Auth + Security Mode.
    amf_stub->push_tx_pdu(generate_downlink_nas_transport_message(amf_ue_id, ran_ue_id));
    ASSERT_TRUE(wait_f1ap_tx(f1ap_pdu));
    ASSERT_TRUE(test_helpers::is_valid_dl_rrc_message_transfer(f1ap_pdu));

    du_stub->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
        du_ue_id,
        cu_ue_id,
        srb_id_t::srb1,
        make_byte_buffer("00013a0abf002b96882dac46355c4f34464ddaf7b43fde37ae8000000000").value()));
    ASSERT_TRUE(wait_ngap_tx(ngap_pdu));

    amf_stub->push_tx_pdu(generate_downlink_nas_transport_message(amf_ue_id, ran_ue_id));
    ASSERT_TRUE(wait_f1ap_tx(f1ap_pdu));
    ASSERT_TRUE(test_helpers::is_valid_dl_rrc_message_transfer(f1ap_pdu));

    du_stub->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
        du_ue_id,
        cu_ue_id,
        srb_id_t::srb1,
        make_byte_buffer("00023a1cbf0243241cb5003f002f3b80048290a1b283800000f8b880103f0020bc800680807888787f800008192a3b4"
                         "c080080170170700c0080a980808000000000")
            .value()));
    ASSERT_TRUE(wait_ngap_tx(ngap_pdu));

    // 3. InitialContextSetupRequest with IAB-Authorized (and Mobile-IAB-Authorized for mIAB) and no PDU session list.
    ngap_message ics_req = generate_valid_initial_context_setup_request_message(amf_ue_id, ran_ue_id);
    auto&        asn_ics = ics_req.pdu.init_msg().value.init_context_setup_request();
    asn_ics->iab_authorized_present = true;
    asn_ics->iab_authorized         = asn1::ngap::iab_authorized_opts::authorized;
    if (is_mobile_iab) {
      asn_ics->mobile_iab_authorized_present = true;
      asn_ics->mobile_iab_authorized         = asn1::ngap::mobile_iab_authorized_opts::authorized;
    }
    amf_stub->push_tx_pdu(ics_req);

    // 3a. UEContextSetupRequest (SecurityModeCommand).
    ASSERT_TRUE(wait_f1ap_tx(f1ap_pdu));
    ASSERT_TRUE(test_helpers::is_valid_ue_context_setup_request(f1ap_pdu));
    du_stub->push_ul_pdu(test_helpers::generate_ue_context_setup_response(cu_ue_id, du_ue_id));
    du_stub->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
        du_ue_id, cu_ue_id, srb_id_t::srb1, make_byte_buffer("00032a00fd5ec7ff").value()));

    // 3b. UECapabilityEnquiry -> UECapabilityInformation.
    ASSERT_TRUE(wait_f1ap_tx(f1ap_pdu));
    ASSERT_TRUE(test_helpers::is_valid_dl_rrc_message_transfer(f1ap_pdu));
    auto cap_info = test_helpers::create_ue_capability_info(2, false);
    du_stub->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
        du_ue_id, cu_ue_id, srb_id_t::srb1, generate_protected_ul_dcch_pdu(cap_info, 4)));

    // 3c. NAS Registration Accept.
    ASSERT_TRUE(wait_f1ap_tx(f1ap_pdu));
    ASSERT_TRUE(test_helpers::is_valid_dl_rrc_message_transfer(f1ap_pdu));

    // 4. Real du_processor_impl Stage-1 Orchestration begins:
    // Step A: F1AP proc 34 IABTNLAddressRequest.
    ASSERT_TRUE(wait_f1ap_tx(f1ap_pdu));
    ASSERT_EQ(f1ap_pdu.pdu.type().value, asn1::f1ap::f1ap_pdu_c::types_opts::init_msg);
    ASSERT_EQ(f1ap_pdu.pdu.init_msg().value.type().value,
              asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::iab_tnl_address_request);
    const uint8_t tnl_tx_id = f1ap_pdu.pdu.init_msg().value.iab_tnl_address_request()->transaction_id;

    if (du_allocates_tnl) {
      f1ap_message                  tnl_resp_pdu;
      f1ap_iab_tnl_address_response resp_data;
      resp_data.success = true;
      f1ap_iab_tnl_address addr;
      addr.type      = f1ap_iab_tnl_address::addr_type::ipv4;
      addr.ipv4_addr = {static_cast<uint8_t>((expected_ipv4_u32 >> 24U) & 0xffU),
                        static_cast<uint8_t>((expected_ipv4_u32 >> 16U) & 0xffU),
                        static_cast<uint8_t>((expected_ipv4_u32 >> 8U) & 0xffU),
                        static_cast<uint8_t>(expected_ipv4_u32 & 0xffU)};
      addr.usage = f1ap_iab_tnl_address_usage::f1_c;
      resp_data.allocated_tnl_addresses.push_back(addr);

      tnl_resp_pdu.pdu.set_successful_outcome().load_info_obj(ASN1_F1AP_ID_IAB_TNL_ADDRESS_ALLOC);
      auto& asn_resp           = tnl_resp_pdu.pdu.successful_outcome().value.iab_tnl_address_resp();
      asn_resp->transaction_id = tnl_tx_id;
      fill_asn1_iab_tnl_address_response(*asn_resp, resp_data);
      du_stub->push_ul_pdu(tnl_resp_pdu);
    } else {
      f1ap_message tnl_fail_pdu;
      tnl_fail_pdu.pdu.set_unsuccessful_outcome().load_info_obj(ASN1_F1AP_ID_IAB_TNL_ADDRESS_ALLOC);
      auto& asn_fail           = tnl_fail_pdu.pdu.unsuccessful_outcome().value.iab_tnl_address_fail();
      asn_fail->transaction_id = tnl_tx_id;
      asn_fail->cause.set_transport().value = asn1::f1ap::cause_transport_opts::transport_res_unavailable;
      du_stub->push_ul_pdu(tnl_fail_pdu);
    }

    // Step B: F1AP UEContextModificationRequest carrying bh_chs_to_be_setup_mod_list + BAP mapping.
    ASSERT_TRUE(wait_f1ap_tx(f1ap_pdu));
    ASSERT_EQ(f1ap_pdu.pdu.type().value, asn1::f1ap::f1ap_pdu_c::types_opts::init_msg);
    ASSERT_EQ(f1ap_pdu.pdu.init_msg().value.type().value,
              asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::ue_context_mod_request);
    const auto& mod_req_asn = f1ap_pdu.pdu.init_msg().value.ue_context_mod_request();
    ASSERT_TRUE(mod_req_asn->bh_chs_to_be_setup_mod_list_present);
    ASSERT_EQ(mod_req_asn->bh_chs_to_be_setup_mod_list.size(), 1U);
    const auto& bh_item = mod_req_asn->bh_chs_to_be_setup_mod_list[0]->bh_chs_to_be_setup_mod_item();
    EXPECT_EQ(bh_item.bh_rlc_ch_id.to_number(), 1U);
    ASSERT_TRUE(bh_item.traffic_map_info_present);
    ASSERT_EQ(bh_item.traffic_map_info.type().value,
              asn1::f1ap::traffic_map_info_c::types_opts::ba_player_bh_rlc_ch_map_info);
    const auto& add_map = bh_item.traffic_map_info.ba_player_bh_rlc_ch_map_info().ba_player_bh_rlc_ch_map_info_to_add;
    ASSERT_EQ(add_map.size(), 1U);
    ASSERT_TRUE(add_map[0].next_hop_bap_address_present);
    EXPECT_EQ(add_map[0].next_hop_bap_address.to_number(), expected_bap_addr);
    if (expect_meas_cfg) {
      EXPECT_TRUE(mod_req_asn->cu_to_du_rrc_info_present);
      EXPECT_GT(mod_req_asn->cu_to_du_rrc_info.meas_cfg.size(), 0U);
      EXPECT_TRUE(mod_req_asn->serving_cell_mo_present);
    } else if (mod_req_asn->cu_to_du_rrc_info_present) {
      EXPECT_EQ(mod_req_asn->cu_to_du_rrc_info.meas_cfg.size(), 0U);
    }

    byte_buffer du_cell_group = generate_container_with_cell_group_config();
    du_stub->push_ul_pdu(test_helpers::generate_ue_context_modification_response(
        du_ue_id, cu_ue_id, crnti, {}, {}, du_cell_group.copy()));

    if (expect_ipsec_e1_notif) {
      // E1AP Proc 28 IABPSKNotification must be dispatched BEFORE RRCReconfiguration reaches the DU/MT.
      e1ap_message e1_psk_msg;
      ASSERT_TRUE(wait_e1ap_tx(e1_psk_msg));
      ASSERT_EQ(e1_psk_msg.pdu.type().value, asn1::e1ap::e1ap_pdu_c::types_opts::init_msg);
      ASSERT_EQ(e1_psk_msg.pdu.init_msg().proc_code, ASN1_E1AP_ID_I_ABPSK_NOTIF);
      const auto& psk_notif = e1_psk_msg.pdu.init_msg().value.iabpsk_notif();
      ASSERT_EQ(psk_notif->iab_donor_cu_up_psk_info.size(), 1U);
      EXPECT_EQ(psk_notif->iab_donor_cu_up_psk_info[0].iab_donor_cu_up_psk.length(), 32U);
      EXPECT_EQ(psk_notif->iab_donor_cu_up_psk_info[0].iab_donor_cu_up_ip_address.to_number(), ipv4_u32(10, 53, 2, 11));
      EXPECT_EQ(psk_notif->iab_donor_cu_up_psk_info[0].iab_du_ip_address.to_number(), expected_ipv4_u32);
    }

    // Step C: F1AP DLRRCMessageTransfer carrying RRCReconfiguration with bap-Config-r16,
    // iab-IP-AddressConfigurationList-r16, and verbatim DU masterCellGroup.
    ASSERT_TRUE(wait_f1ap_tx(f1ap_pdu));
    ASSERT_TRUE(test_helpers::is_valid_dl_rrc_message_transfer(f1ap_pdu));
    const byte_buffer           dl_dcch_bytes = test_helpers::extract_dl_dcch_msg(test_helpers::get_rrc_container(f1ap_pdu));
    asn1::cbit_ref              bref(dl_dcch_bytes);
    asn1::rrc_nr::dl_dcch_msg_s dl_dcch;
    ASSERT_EQ(asn1::unpack(dl_dcch, bref), asn1::OCUDUASN_SUCCESS);
    ASSERT_EQ(dl_dcch.msg.type().value, asn1::rrc_nr::dl_dcch_msg_type_c::types_opts::c1);
    ASSERT_EQ(dl_dcch.msg.c1().type().value, asn1::rrc_nr::dl_dcch_msg_type_c::c1_c_::types_opts::rrc_recfg);
    const auto& rrc_recfg = dl_dcch.msg.c1().rrc_recfg();
    ASSERT_EQ(rrc_recfg.crit_exts.type().value, asn1::rrc_nr::rrc_recfg_s::crit_exts_c_::types_opts::rrc_recfg);
    const auto& ies = rrc_recfg.crit_exts.rrc_recfg();
    ASSERT_TRUE(ies.non_crit_ext_present);
    EXPECT_EQ(ies.non_crit_ext.master_cell_group.copy(), du_cell_group);

    EXPECT_EQ(ies.meas_cfg_present, expect_meas_cfg);
    if (expect_meas_cfg) {
      EXPECT_GT(ies.meas_cfg.meas_obj_to_add_mod_list.size(), 0U);
      EXPECT_GT(ies.meas_cfg.meas_id_to_add_mod_list.size(), 0U);
      EXPECT_GT(ies.meas_cfg.report_cfg_to_add_mod_list.size(), 0U);
      EXPECT_EQ(ies.meas_cfg.meas_obj_to_rem_list.size(), 0U);
      EXPECT_EQ(ies.meas_cfg.meas_id_to_rem_list.size(), 0U);
      EXPECT_EQ(ies.meas_cfg.report_cfg_to_rem_list.size(), 0U);
      if (expect_event_a3) {
        bool has_event_a3 = false;
        for (const auto& rep : ies.meas_cfg.report_cfg_to_add_mod_list) {
          if (rep.report_cfg.type().value == asn1::rrc_nr::report_cfg_to_add_mod_s::report_cfg_c_::types_opts::report_cfg_nr &&
              rep.report_cfg.report_cfg_nr().report_type.type().value ==
                  asn1::rrc_nr::report_cfg_nr_s::report_type_c_::types_opts::event_triggered &&
              rep.report_cfg.report_cfg_nr().report_type.event_triggered().event_id.type().value ==
                  asn1::rrc_nr::event_trigger_cfg_s::event_id_c_::types_opts::event_a3) {
            has_event_a3 = true;
            break;
          }
        }
        EXPECT_TRUE(has_event_a3);
      }
    }

    ASSERT_TRUE(ies.non_crit_ext.non_crit_ext_present);
    ASSERT_TRUE(ies.non_crit_ext.non_crit_ext.non_crit_ext_present);
    ASSERT_TRUE(ies.non_crit_ext.non_crit_ext.non_crit_ext.non_crit_ext_present);
    const auto& v1610 = ies.non_crit_ext.non_crit_ext.non_crit_ext.non_crit_ext;
    ASSERT_TRUE(v1610.bap_cfg_r16_present);
    ASSERT_EQ(v1610.bap_cfg_r16.type().value, asn1::setup_release_opts::setup);
    EXPECT_EQ(v1610.bap_cfg_r16.setup().bap_address_r16.to_number(), expected_bap_addr);
    EXPECT_EQ(v1610.bap_cfg_r16.setup().default_ul_bap_routing_id_r16.bap_address_r16.to_number(), 0x001U);
    EXPECT_EQ(v1610.bap_cfg_r16.setup().default_ul_bh_rlc_ch_r16.to_number(), 1U);

    ASSERT_TRUE(v1610.iab_ip_address_cfg_list_r16_present);
    const auto& ip_add_mod = v1610.iab_ip_address_cfg_list_r16.iab_ip_address_to_add_mod_list_r16;
    ASSERT_EQ(ip_add_mod.size(), 1U);
    EXPECT_EQ(ip_add_mod[0].iab_ip_address_r16.ip_v4_address_r16().to_number(), expected_ipv4_u32);

    // Send RRCReconfigurationComplete back.
    du_stub->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
        du_ue_id,
        cu_ue_id,
        srb_id_t::srb1,
        generate_rrc_reconfiguration_complete_pdu(rrc_recfg.rrc_transaction_id, 5)));

    // InitialContextSetupResponse arrives at AMF after Stage-1 finishes, followed by queued UERadioCapabilityInfoIndication.
    ASSERT_TRUE(wait_ngap_tx(ngap_pdu));
    ASSERT_TRUE(test_helpers::is_valid_initial_context_setup_response(ngap_pdu));
    ASSERT_TRUE(wait_ngap_tx(ngap_pdu));
    ASSERT_TRUE(test_helpers::is_valid_ue_radio_capability_info_indication(ngap_pdu));
  }

  task_worker                worker{"cu_cp_f1_e1_w", 1024};
  task_worker_executor       exec{worker};
  timer_manager              timers;
  std::unique_ptr<mock_amf>  amf_stub;
  std::unique_ptr<mock_du>   du_stub;
  std::unique_ptr<mock_cu_up> cu_up_stub;
  cu_cp_configuration        cu_cp_cfg;
  std::unique_ptr<cu_cp>     cu_cp_inst;
};

} // namespace

TEST(cu_cp_iab_f1_e1_test, stage1_iab_mt_full_f1ap_tnl_bh_rlc_and_rrc_reconfiguration)
{
  cu_cp_iab_f1_e1_test_env env;
  env.start_with_ng_and_f1_and_e1(/*iab_supported=*/true, /*mobile_iab_supported=*/true);

  env.run_iab_stage1_attach(int_to_gnb_du_ue_f1ap_id(10),
                            to_rnti(0x4601),
                            uint_to_amf_ue_id(100),
                            /*is_mobile_iab=*/false,
                            /*du_allocates_tnl=*/true,
                            /*expected_bap_addr=*/2U,
                            ipv4_u32(10, 53, 3, 10));
}

TEST(cu_cp_iab_f1_e1_test, stage1_mobile_iab_mt_distinct_bap_and_tnl_pool_fallback)
{
  cu_cp_iab_f1_e1_test_env env;
  env.start_with_ng_and_f1_and_e1(/*iab_supported=*/true, /*mobile_iab_supported=*/true);

  env.run_iab_stage1_attach(int_to_gnb_du_ue_f1ap_id(10),
                            to_rnti(0x4601),
                            uint_to_amf_ue_id(100),
                            /*is_mobile_iab=*/false,
                            /*du_allocates_tnl=*/true,
                            /*expected_bap_addr=*/2U,
                            ipv4_u32(10, 53, 3, 10));

  // Second attach (mobile-IAB-MT) with F1AP proc 34 failure exercises pool prefix fallback (10.53.3.<10+ue_idx>)
  // and dynamic distinct BAP allocation (3).
  env.run_iab_stage1_attach(int_to_gnb_du_ue_f1ap_id(11),
                            to_rnti(0x4602),
                            uint_to_amf_ue_id(101),
                            /*is_mobile_iab=*/true,
                            /*du_allocates_tnl=*/false,
                            /*expected_bap_addr=*/3U,
                            ipv4_u32(10, 53, 3, 11));
}

TEST(cu_cp_iab_f1_e1_test, stage1_iab_attach_keeps_e1_bearerless_and_e1_control_plane_healthy)
{
  cu_cp_iab_f1_e1_test_env env;
  env.start_with_ng_and_f1_and_e1(/*iab_supported=*/true, /*mobile_iab_supported=*/true);

  env.run_iab_stage1_attach(int_to_gnb_du_ue_f1ap_id(10),
                            to_rnti(0x4601),
                            uint_to_amf_ue_id(100),
                            /*is_mobile_iab=*/false,
                            /*du_allocates_tnl=*/true,
                            /*expected_bap_addr=*/2U,
                            ipv4_u32(10, 53, 3, 10));

  // No PDU session / DRB bearer context setup must be sent on E1 for Stage-1 IAB-MT.
  e1ap_message unexpected_e1;
  EXPECT_FALSE(env.cu_up_stub->try_pop_rx_pdu(unexpected_e1));

  // E1 control plane continues handling CU-UP procedures (E1ReleaseRequest -> Acknowledge) while IAB-MT is active.
  env.cu_up_stub->push_tx_pdu(generate_valid_e1_release_request());

  e1ap_message rel_ack;
  ASSERT_TRUE(env.wait_e1ap_tx(rel_ack));
  ASSERT_EQ(rel_ack.pdu.type().value, asn1::e1ap::e1ap_pdu_c::types_opts::successful_outcome);
  ASSERT_EQ(rel_ack.pdu.successful_outcome().value.type().value,
            asn1::e1ap::e1ap_elem_procs_o::successful_outcome_c::types_opts::e1_release_resp);
}

TEST(cu_cp_iab_f1_e1_test, stop_while_stage1_proc34_in_flight_does_not_deadlock)
{
  cu_cp_iab_f1_e1_test_env env;
  env.start_with_ng_and_f1_and_e1(/*iab_supported=*/true, /*mobile_iab_supported=*/true);

  const gnb_du_ue_f1ap_id_t du_ue_id  = int_to_gnb_du_ue_f1ap_id(12);
  const rnti_t              crnti     = to_rnti(0x4603);
  const amf_ue_id_t         amf_ue_id = uint_to_amf_ue_id(102);

  env.du_stub->push_ul_pdu(test_helpers::generate_init_ul_rrc_message_transfer(du_ue_id, crnti));
  f1ap_message f1ap_pdu;
  ASSERT_TRUE(env.wait_f1ap_tx(f1ap_pdu));
  ASSERT_TRUE(test_helpers::is_valid_dl_rrc_message_transfer_with_msg4(f1ap_pdu));
  const gnb_cu_ue_f1ap_id_t cu_ue_id =
      int_to_gnb_cu_ue_f1ap_id(f1ap_pdu.pdu.init_msg().value.dl_rrc_msg_transfer()->gnb_cu_ue_f1ap_id);

  env.du_stub->push_rrc_ul_dcch_message(du_ue_id, srb_id_t::srb1, create_iab_rrc_setup_complete(false));
  ngap_message ngap_pdu;
  ASSERT_TRUE(env.wait_ngap_tx(ngap_pdu));
  const ran_ue_id_t ran_ue_id = uint_to_ran_ue_id(ngap_pdu.pdu.init_msg().value.init_ue_msg()->ran_ue_ngap_id);

  env.amf_stub->push_tx_pdu(generate_downlink_nas_transport_message(amf_ue_id, ran_ue_id));
  ASSERT_TRUE(env.wait_f1ap_tx(f1ap_pdu));
  env.du_stub->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
      du_ue_id,
      cu_ue_id,
      srb_id_t::srb1,
      make_byte_buffer("00013a0abf002b96882dac46355c4f34464ddaf7b43fde37ae8000000000").value()));
  ASSERT_TRUE(env.wait_ngap_tx(ngap_pdu));

  env.amf_stub->push_tx_pdu(generate_downlink_nas_transport_message(amf_ue_id, ran_ue_id));
  ASSERT_TRUE(env.wait_f1ap_tx(f1ap_pdu));
  env.du_stub->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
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
  env.amf_stub->push_tx_pdu(ics_req);

  ASSERT_TRUE(env.wait_f1ap_tx(f1ap_pdu));
  env.du_stub->push_ul_pdu(test_helpers::generate_ue_context_setup_response(cu_ue_id, du_ue_id));
  env.du_stub->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
      du_ue_id, cu_ue_id, srb_id_t::srb1, make_byte_buffer("00032a00fd5ec7ff").value()));

  ASSERT_TRUE(env.wait_f1ap_tx(f1ap_pdu));
  auto cap_info = test_helpers::create_ue_capability_info(2, false);
  env.du_stub->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
      du_ue_id, cu_ue_id, srb_id_t::srb1, generate_protected_ul_dcch_pdu(cap_info, 4)));

  ASSERT_TRUE(env.wait_f1ap_tx(f1ap_pdu));
  ASSERT_TRUE(env.wait_f1ap_tx(f1ap_pdu));
  ASSERT_EQ(f1ap_pdu.pdu.type().value, asn1::f1ap::f1ap_pdu_c::types_opts::init_msg);
  ASSERT_EQ(f1ap_pdu.pdu.init_msg().value.type().value,
            asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::iab_tnl_address_request);

  // Leave F1AP proc 34 unanswered and verify cu_cp_inst->stop() finishes promptly without deadlock.
  std::future<void> stop_future = std::async(std::launch::async, [&]() {
    env.cu_cp_inst->stop();
    env.cu_cp_inst.reset();
  });
  EXPECT_EQ(stop_future.wait_for(std::chrono::seconds{2}), std::future_status::ready);
  if (stop_future.wait_for(std::chrono::seconds{0}) == std::future_status::ready) {
    stop_future.get();
  }
}

TEST(cu_cp_iab_f1_e1_test, child_du_f1_setup_triggers_e1ap_iab_up_tnl_address_update)
{
  cu_cp_iab_f1_e1_test_env env;
  env.start_with_ng_and_f1_and_e1(/*iab_supported=*/true, /*mobile_iab_supported=*/true);

  env.run_iab_stage1_attach(int_to_gnb_du_ue_f1ap_id(10),
                            to_rnti(0x4601),
                            uint_to_amf_ue_id(100),
                            /*is_mobile_iab=*/false,
                            /*du_allocates_tnl=*/true,
                            /*expected_bap_addr=*/2U,
                            ipv4_u32(10, 53, 3, 10));

  // Connect child IAB-DU 1 with matching BAP address 0x002 and TNL IP 10.53.3.10.
  std::unique_ptr<mock_du> child_du = create_mock_du({env.cu_cp_inst->get_f1c_handler()});
  ASSERT_NE(child_du, nullptr);

  test_helpers::served_cell_item_info cell_info;
  cell_info.plmn_id = plmn_identity::test_value();
  cell_info.nci     = nr_cell_identity::create(env.cu_cp_cfg.node.gnb_id, 1).value();
  cell_info.pci     = 2;
  cell_info.tac     = 7;

  f1ap_message setup_req = test_helpers::generate_f1_setup_request(int_to_gnb_du_id(1), {cell_info});
  auto&        req       = setup_req.pdu.init_msg().value.f1_setup_request();
  req->gnb_du_name_present = true;
  req->gnb_du_name.from_string("iab-du-1");
  req->bap_address_present = true;
  req->bap_address.from_number(2U);
  req->transport_layer_address_info_present = true;
  auto& tnl_item = req->transport_layer_address_info.transport_up_layer_address_info_to_add_list;
  tnl_item.resize(1);
  tnl_item[0].ip_sec_transport_layer_address.resize(32);
  tnl_item[0].ip_sec_transport_layer_address.from_number(ipv4_u32(10, 53, 3, 10));

  child_du->push_ul_pdu(setup_req);

  f1ap_message f1_setup_resp;
  bool         got_f1_resp = false;
  for (int i = 0; i < 1000; ++i) {
    if (child_du->try_pop_dl_pdu(f1_setup_resp)) {
      got_f1_resp = true;
      break;
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  ASSERT_TRUE(got_f1_resp);
  ASSERT_EQ(f1_setup_resp.pdu.type().value, asn1::f1ap::f1ap_pdu_c::types_opts::successful_outcome);
  ASSERT_EQ(f1_setup_resp.pdu.successful_outcome().proc_code, ASN1_F1AP_ID_F1_SETUP);

  // CU-CP must dispatch E1AP Proc 24 IAB-UPTNLAddressUpdate to connected CU-UP.
  e1ap_message e1_msg;
  bool         got_e1_upd = false;
  for (int i = 0; i < 1000; ++i) {
    if (env.cu_up_stub->try_pop_rx_pdu(e1_msg)) {
      if (e1_msg.pdu.type().value == asn1::e1ap::e1ap_pdu_c::types_opts::init_msg &&
          e1_msg.pdu.init_msg().proc_code == ASN1_E1AP_ID_I_AB_UP_TNL_ADDRESS_UPD) {
        got_e1_upd = true;
        break;
      }
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  ASSERT_TRUE(got_e1_upd);
  const auto& upd_req = e1_msg.pdu.init_msg().value.iab_up_tnl_address_upd();
  ASSERT_GT(upd_req->dl_up_tnl_address_to_upd_list.size(), 0U);
  EXPECT_EQ(upd_req->dl_up_tnl_address_to_upd_list[0].old_tnl_adress.to_number(), ipv4_u32(10, 53, 3, 10));
  EXPECT_EQ(upd_req->dl_up_tnl_address_to_upd_list[0].new_tnl_adress.to_number(), ipv4_u32(10, 53, 3, 10));

  // Reply with E1AP Proc 24 Acknowledge and verify clean shutdown.
  e1ap_message e1_ack;
  e1_ack.pdu.set_successful_outcome().load_info_obj(ASN1_E1AP_ID_I_AB_UP_TNL_ADDRESS_UPD);
  auto& ack           = e1_ack.pdu.successful_outcome().value.iab_up_tnl_address_upd_ack();
  ack->transaction_id = upd_req->transaction_id;
  env.cu_up_stub->push_tx_pdu(e1_ack);

  std::this_thread::sleep_for(std::chrono::milliseconds(20));
  child_du.reset();
}

TEST(cu_cp_iab_f1_e1_test, stage1_iab_mt_rrc_reconfig_includes_event_a3_meas_cfg)
{
  cu_cp_iab_f1_e1_test_env env(iab_test_meas_mode::event_a3);
  env.start_with_ng_and_f1_and_e1(/*iab_supported=*/true, /*mobile_iab_supported=*/true);

  env.run_iab_stage1_attach(int_to_gnb_du_ue_f1ap_id(10),
                            to_rnti(0x4601),
                            uint_to_amf_ue_id(100),
                            /*is_mobile_iab=*/true,
                            /*du_allocates_tnl=*/true,
                            /*expected_bap_addr=*/2U,
                            ipv4_u32(10, 53, 3, 10),
                            /*expect_meas_cfg=*/true,
                            /*expect_event_a3=*/true);
}

TEST(cu_cp_iab_f1_e1_test, stage1_iab_mt_rrc_reconfig_handles_unconfigured_meas_cfg)
{
  cu_cp_iab_f1_e1_test_env env(iab_test_meas_mode::none);
  env.start_with_ng_and_f1_and_e1(/*iab_supported=*/true, /*mobile_iab_supported=*/true);

  env.run_iab_stage1_attach(int_to_gnb_du_ue_f1ap_id(10),
                            to_rnti(0x4601),
                            uint_to_amf_ue_id(100),
                            /*is_mobile_iab=*/true,
                            /*du_allocates_tnl=*/true,
                            /*expected_bap_addr=*/2U,
                            ipv4_u32(10, 53, 3, 10),
                            /*expect_meas_cfg=*/false,
                            /*expect_event_a3=*/false);
}

TEST(cu_cp_iab_f1_e1_test, ipsec_enabled_dispatches_e1ap_proc28_iab_psk_notification_before_rrc_reconfiguration)
{
  cu_cp_iab_f1_e1_test_env env(iab_test_meas_mode::periodic_only, /*enable_ipsec=*/true);
  env.start_with_ng_and_f1_and_e1(/*iab_supported=*/true, /*mobile_iab_supported=*/true);

  env.run_iab_stage1_attach(int_to_gnb_du_ue_f1ap_id(10),
                            to_rnti(0x4601),
                            uint_to_amf_ue_id(100),
                            /*is_mobile_iab=*/false,
                            /*du_allocates_tnl=*/true,
                            /*expected_bap_addr=*/2U,
                            ipv4_u32(10, 53, 3, 10),
                            /*expect_meas_cfg=*/true,
                            /*expect_event_a3=*/false,
                            /*expect_ipsec_e1_notif=*/true);
}

TEST(cu_cp_iab_f1_e1_test, ipsec_enabled_with_invalid_bind_addr_aborts_before_rrc_reconfiguration)
{
  cu_cp_iab_f1_e1_test_env env(iab_test_meas_mode::periodic_only, /*enable_ipsec=*/true, "127.0.0.1");
  env.start_with_ng_and_f1_and_e1(/*iab_supported=*/true, /*mobile_iab_supported=*/true);

  const gnb_du_ue_f1ap_id_t du_ue_id  = int_to_gnb_du_ue_f1ap_id(11);
  const rnti_t              crnti     = to_rnti(0x4602);
  const amf_ue_id_t         amf_ue_id = uint_to_amf_ue_id(101);

  env.du_stub->push_ul_pdu(test_helpers::generate_init_ul_rrc_message_transfer(du_ue_id, crnti));
  f1ap_message f1ap_pdu;
  ASSERT_TRUE(env.wait_f1ap_tx(f1ap_pdu));
  const gnb_cu_ue_f1ap_id_t cu_ue_id =
      int_to_gnb_cu_ue_f1ap_id(f1ap_pdu.pdu.init_msg().value.dl_rrc_msg_transfer()->gnb_cu_ue_f1ap_id);

  env.du_stub->push_rrc_ul_dcch_message(du_ue_id, srb_id_t::srb1, create_iab_rrc_setup_complete(false));
  ngap_message ngap_pdu;
  ASSERT_TRUE(env.wait_ngap_tx(ngap_pdu));
  const ran_ue_id_t ran_ue_id = uint_to_ran_ue_id(ngap_pdu.pdu.init_msg().value.init_ue_msg()->ran_ue_ngap_id);

  env.amf_stub->push_tx_pdu(generate_downlink_nas_transport_message(amf_ue_id, ran_ue_id));
  ASSERT_TRUE(env.wait_f1ap_tx(f1ap_pdu));
  env.du_stub->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
      du_ue_id,
      cu_ue_id,
      srb_id_t::srb1,
      make_byte_buffer("00013a0abf002b96882dac46355c4f34464ddaf7b43fde37ae8000000000").value()));
  ASSERT_TRUE(env.wait_ngap_tx(ngap_pdu));

  env.amf_stub->push_tx_pdu(generate_downlink_nas_transport_message(amf_ue_id, ran_ue_id));
  ASSERT_TRUE(env.wait_f1ap_tx(f1ap_pdu));
  env.du_stub->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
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
  env.amf_stub->push_tx_pdu(ics_req);

  ASSERT_TRUE(env.wait_f1ap_tx(f1ap_pdu));
  env.du_stub->push_ul_pdu(test_helpers::generate_ue_context_setup_response(cu_ue_id, du_ue_id));
  env.du_stub->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
      du_ue_id, cu_ue_id, srb_id_t::srb1, make_byte_buffer("00032a00fd5ec7ff").value()));

  ASSERT_TRUE(env.wait_f1ap_tx(f1ap_pdu));
  auto cap_info = test_helpers::create_ue_capability_info(2, false);
  env.du_stub->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
      du_ue_id, cu_ue_id, srb_id_t::srb1, generate_protected_ul_dcch_pdu(cap_info, 4)));

  ASSERT_TRUE(env.wait_f1ap_tx(f1ap_pdu));
  ASSERT_TRUE(env.wait_f1ap_tx(f1ap_pdu));
  ASSERT_EQ(f1ap_pdu.pdu.type().value, asn1::f1ap::f1ap_pdu_c::types_opts::init_msg);
  ASSERT_EQ(f1ap_pdu.pdu.init_msg().value.type().value,
            asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::iab_tnl_address_request);

  f1ap_message tnl_resp_msg;
  tnl_resp_msg.pdu.set_successful_outcome().load_info_obj(ASN1_F1AP_ID_IAB_TNL_ADDRESS_ALLOC);
  auto& asn_resp           = tnl_resp_msg.pdu.successful_outcome().value.iab_tnl_address_resp();
  asn_resp->transaction_id = f1ap_pdu.pdu.init_msg().value.iab_tnl_address_request()->transaction_id;
  f1ap_iab_tnl_address_response resp_data{};
  resp_data.success = true;
  {
    f1ap_iab_tnl_address addr;
    addr.type      = f1ap_iab_tnl_address::addr_type::ipv4;
    addr.ipv4_addr = {10, 53, 3, 10};
    addr.usage     = f1ap_iab_tnl_address_usage::f1_c;
    resp_data.allocated_tnl_addresses.push_back(addr);
  }
  fill_asn1_iab_tnl_address_response(*asn_resp, resp_data);
  env.du_stub->push_ul_pdu(tnl_resp_msg);

  ASSERT_TRUE(env.wait_f1ap_tx(f1ap_pdu));
  ASSERT_EQ(f1ap_pdu.pdu.type().value, asn1::f1ap::f1ap_pdu_c::types_opts::init_msg);
  ASSERT_EQ(f1ap_pdu.pdu.init_msg().value.type().value,
            asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::ue_context_mod_request);
  env.du_stub->push_ul_pdu(test_helpers::generate_ue_context_modification_response(
      du_ue_id, cu_ue_id, crnti, {}, {}, generate_container_with_cell_group_config()));

  // Verify neither E1AP Proc 28 IABPSKNotification nor RRCReconfiguration DLRRCMessageTransfer is emitted.
  std::this_thread::sleep_for(std::chrono::milliseconds(50));
  e1ap_message e1_msg;
  while (env.cu_up_stub->try_pop_rx_pdu(e1_msg)) {
    if (e1_msg.pdu.type().value == asn1::e1ap::e1ap_pdu_c::types_opts::init_msg) {
      EXPECT_NE(e1_msg.pdu.init_msg().proc_code, ASN1_E1AP_ID_I_ABPSK_NOTIF);
    }
  }
  f1ap_message extra_f1;
  while (env.du_stub->try_pop_dl_pdu(extra_f1)) {
    if (extra_f1.pdu.type().value == asn1::f1ap::f1ap_pdu_c::types_opts::init_msg &&
        extra_f1.pdu.init_msg().value.type().value ==
            asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::dl_rrc_msg_transfer) {
      FAIL() << "Unexpected RRCReconfiguration DLRRCMessageTransfer sent after IPsec failure";
    }
  }
}

TEST(cu_cp_iab_f1_e1_test, du_processor_remove_ue_context_invokes_on_iab_ipsec_remove_for_non_du_node)
{
  timer_manager                       timers{16};
  task_worker                         worker{"du_proc_iab_rem_w", 256};
  task_worker_executor                exec{worker};
  fifo_async_task_scheduler           common_task_sched{16};
  cu_cp_configuration                 cfg;
  ue_manager_config                   ue_cfg{.gnb_id              = cfg.node.gnb_id,
                                             .max_nof_ues         = 16,
                                             .drb_config          = cfg.bearers.drb_config,
                                             .max_nof_drbs_per_ue = cfg.admission.max_nof_drbs_per_ue,
                                             .int_algo_pref_list  = cfg.security.int_algo_pref_list,
                                             .enc_algo_pref_list  = cfg.security.enc_algo_pref_list,
                                             .enable_rrc_metrics  = false,
                                             .ue                  = cfg.ue};
  ue_manager_dependencies             ue_deps{.timers = timers, .cu_cp_executor = exec, .logger = ocudulog::fetch_basic_logger("CU-CP")};
  ue_manager                          ue_mng{ue_cfg, ue_deps};
  dummy_du_processor_cu_cp_notifier   cu_cp_notifier{&ue_mng};
  dummy_du_connection_notifier        du_conn_notif;
  dummy_f1ap_pdu_notifier             f1ap_pdu_notifier;
  dummy_cu_cp_ref_time_report_notifier ref_time_notif;
  du_configuration_manager            du_cfg_mgr{cfg.node.gnb_id, {plmn_identity::test_value()}};
  gnb_cu_ue_f1ap_id_allocator         cu_ue_f1ap_id_alloc;

  du_processor_impl du_proc(
      du_processor_config{.du_index                       = uint_to_cu_cp_du_index(0),
                          .gnb_id                         = cfg.node.gnb_id,
                          .ran_node_name                  = cfg.node.ran_node_name,
                          .srb2_cfg                       = cfg.bearers.srb2_cfg,
                          .drb_config                     = cfg.bearers.drb_config,
                          .int_algo_pref_list             = cfg.security.int_algo_pref_list,
                          .enc_algo_pref_list             = cfg.security.enc_algo_pref_list,
                          .force_reestablishment_fallback = cfg.rrc.force_reestablishment_fallback,
                          .force_resume_fallback          = cfg.rrc.force_resume_fallback,
                          .rrc_procedure_guard_time_ms    = cfg.rrc.rrc_procedure_guard_time_ms,
                          .rrc_version                    = cfg.rrc.rrc_version,
                          .f1ap                           = cfg.f1ap},
      du_processor_dependencies{.cu_cp_executor           = exec,
                                .timers                   = timers,
                                .du_setup_notif           = du_conn_notif,
                                .du_cfg_hdlr              = du_cfg_mgr.create_du_handler(),
                                .cu_cp_notifier           = cu_cp_notifier,
                                .f1ap_pdu_notifier        = f1ap_pdu_notifier,
                                .common_task_sched        = common_task_sched,
                                .ue_mng                   = ue_mng,
                                .cu_ue_f1ap_id_alloc      = cu_ue_f1ap_id_alloc,
                                .ref_time_report_notifier = ref_time_notif,
                                .logger                   = ocudulog::fetch_basic_logger("CU-CP")});

  iab_topology_manager          topo_mng{0x001U, "10.53.3."};
  const std::array<uint32_t, 1> donor_ips{ipv4_u32(10, 53, 3, 1)};
  ASSERT_TRUE(topo_mng.register_donor_du(uint_to_cu_cp_du_index(0), int_to_gnb_du_id(0x11), 0x001U, donor_ips, true));

  const cu_cp_ue_index_t        mt1_ue = uint_to_ue_index(0);
  const std::array<uint32_t, 1> mt1_ips{ipv4_u32(10, 53, 3, 10)};
  ASSERT_TRUE(topo_mng.register_iab_mt(
      mt1_ue, uint_to_cu_cp_du_index(0), 0x002U, 0x001U, false, mt1_ips, span<const uint32_t>{}));

  const cu_cp_ue_index_t        mt2_ue = uint_to_ue_index(1);
  const std::array<uint32_t, 1> mt2_ips{ipv4_u32(10, 53, 3, 11)};
  ASSERT_TRUE(topo_mng.register_iab_mt(
      mt2_ue, uint_to_cu_cp_du_index(0), 0x003U, 0x001U, true, mt2_ips, span<const uint32_t>{}));
  // Anchor mt2's child DU so du_index is present and teardown preserves its anchored TNL IPsec tunnels.
  auto bind_res = topo_mng.bind_child_iab_du(uint_to_cu_cp_du_index(1), int_to_gnb_du_id(0x22), 0x003U, mt2_ips);
  ASSERT_TRUE(bind_res.matched);

  std::vector<std::vector<uint32_t>> removed_ips;
  unsigned                           dirty_calls = 0;
  du_proc.attach_iab_topology_manager(&topo_mng, [&]() { ++dirty_calls; });
  du_proc.attach_iab_ipsec_provisioner({}, [&](const std::vector<uint32_t>& ips) { removed_ips.push_back(ips); });

  // Case 1: Normal UE teardown (no du_index bound) must remove its IAB TNL IPsec tunnels before topology erasure.
  du_proc.get_du_processor_ue_removal_handler().remove_ue_context(mt1_ue);
  ASSERT_EQ(removed_ips.size(), 1U);
  ASSERT_EQ(removed_ips[0].size(), 1U);
  EXPECT_EQ(removed_ips[0][0], mt1_ips[0]);
  EXPECT_FALSE(topo_mng.find_bap_by_ue_index(mt1_ue).has_value());
  EXPECT_GE(dirty_calls, 1U);

  // Case 2: Anchored mIAB-DU (du_index present) must NOT remove its TNL IPsec tunnels on MT UE removal.
  du_proc.get_du_processor_ue_removal_handler().remove_ue_context(mt2_ue);
  EXPECT_EQ(removed_ips.size(), 1U);
  worker.stop();
}
