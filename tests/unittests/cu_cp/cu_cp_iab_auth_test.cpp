// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "lib/cu_cp/cu_cp_impl.h"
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
#include "tests/unittests/ngap/test_helpers.h"
#include "ocudu/asn1/f1ap/common.h"
#include "ocudu/asn1/f1ap/f1ap_pdu_contents.h"
#include "ocudu/asn1/f1ap/f1ap_pdu_contents_ue.h"
#include "ocudu/asn1/ngap/ngap_pdu_contents.h"
#include "ocudu/asn1/rrc_nr/dl_dcch_msg.h"
#include "ocudu/asn1/rrc_nr/dl_dcch_msg_ies.h"
#include "ocudu/asn1/rrc_nr/ul_dcch_msg.h"
#include "ocudu/asn1/rrc_nr/ul_dcch_msg_ies.h"
#include "ocudu/cu_cp/cu_cp_configuration.h"
#include "ocudu/cu_cp/cu_cp_configuration_helpers.h"
#include "ocudu/cu_cp/cu_cp_iab_stage1_handler.h"
#include "ocudu/ran/cause/ngap_cause.h"
#include "ocudu/ran/plmn_identity.h"
#include "ocudu/support/executors/task_worker.h"
#include <gtest/gtest.h>
#include <atomic>
#include <chrono>
#include <thread>

using namespace ocudu;
using namespace ocucp;

namespace {

class mock_iab_stage1_handler final : public cu_cp_iab_stage1_handler
{
public:
  async_task<bool> configure_iab_stage1_node(cu_cp_ue_index_t                  ue_index,
                                             bool                              is_mobile_iab,
                                             std::optional<rrc_iab_other_info> other_info) override
  {
    ++call_count;
    last_ue_index     = ue_index;
    last_is_mobile    = is_mobile_iab;
    last_other_info   = std::move(other_info);
    return launch_async([this](coro_context<async_task<bool>>& ctx) {
      CORO_BEGIN(ctx);
      CORO_RETURN(next_result);
    });
  }

  std::atomic<unsigned>             call_count{0};
  cu_cp_ue_index_t                  last_ue_index  = cu_cp_ue_index_t::invalid;
  bool                              last_is_mobile = false;
  std::optional<rrc_iab_other_info> last_other_info;
  bool                              next_result = true;
};

class cu_cp_iab_auth_fixture
{
public:
  struct iab_options {
    cu_cp_iab_config iab_cfg;
    bool             amf_iab_supported        = false;
    bool             amf_mobile_iab_supported = false;
    bool             register_mock_stage1     = true;
  };

  explicit cu_cp_iab_auth_fixture(const iab_options& opts) : worker("cu_cp_iab_worker", 1024), timers(64)
  {
    ocudulog::init();

    amf   = create_mock_amf();
    cu_up = nullptr;

    cfg.node.gnb_id                        = gnb_id_t{411, 22};
    cfg.admission.max_nof_dus              = 4;
    cfg.admission.max_nof_cu_ups           = 4;
    cfg.admission.max_nof_ues              = 64;
    cfg.admission.max_nof_drbs_per_ue      = 8;
    cfg.rrc.rrc_procedure_guard_time_ms    = std::chrono::milliseconds{5000};
    cfg.f1ap.proc_timeout                  = std::chrono::milliseconds{5000};
    cfg.e1ap.proc_timeout                  = std::chrono::milliseconds{5000};
    cfg.ue.request_pdu_session_timeout     = std::chrono::seconds{40};
    cfg.iab                                = opts.iab_cfg;

    supported_tracking_area ta;
    ta.tac = 7;
    ta.plmn_list.push_back(
        plmn_item{plmn_identity::test_value(), {s_nssai_t{slice_service_type{1}, slice_differentiator{}}}});
    cfg.ngap.amfs.push_back(cu_cp_configuration::amf_configuration{{ta}, transport_layer_address::create_from_string("10.12.1.100")});

    cu_cp_dependencies deps{.n2_gws            = {amf.get()},
                            .ng_setup_notifier = nullptr,
                            .xnc_gws           = {},
                            .cu_cp_executor    = exec,
                            .timers            = timers,
                            .metrics_notifier  = nullptr};

    cu_cp = std::make_unique<cu_cp_impl>(cfg, deps);

    ngap_message ng_resp = generate_ng_setup_response(plmn_identity::test_value());
    auto&        asn1_r  = ng_resp.pdu.successful_outcome().value.ng_setup_resp();
    if (opts.amf_iab_supported) {
      asn1_r->iab_supported_present = true;
      asn1_r->iab_supported         = asn1::ngap::iab_supported_opts::true_value;
    }
    if (opts.amf_mobile_iab_supported) {
      asn1_r->mobile_iab_supported_present = true;
      asn1_r->mobile_iab_supported         = asn1::ngap::mobile_iab_supported_opts::true_value;
    }
    amf->enqueue_next_tx_pdu(ng_resp);
    cu_cp->start();

    ngap_message ng_req;
    report_fatal_error_if_not(amf->try_pop_rx_pdu(ng_req), "Expected NGSetupRequest");

    du = create_mock_du({cu_cp->get_f1c_handler()});
    f1ap_message f1_req = test_helpers::generate_f1_setup_request(int_to_gnb_du_id(0x11), {test_helpers::served_cell_item_info{}});
    du->push_ul_pdu(f1_req);
    f1ap_message f1_resp;
    report_fatal_error_if_not(wait_for_f1ap_tx(f1_resp), "Expected F1SetupResponse");

    cu_up = create_mock_cu_up(cu_cp->get_e1_handler());
    cu_up->push_tx_pdu(generate_valid_cu_up_e1_setup_request());
    e1ap_message e1_pdu;
    report_fatal_error_if_not(wait_for_e1ap_tx(e1_pdu), "Expected E1SetupResponse");

    // Optionally override DU's Stage-1 IAB hook with mock_iab_stage1_handler (DU index 0).
    if (opts.register_mock_stage1) {
      static_cast<cu_cp_du_event_handler&>(*cu_cp).register_iab_stage1_handler(cu_cp_du_index_t::min, &stage1_handler);
    }
  }

  ~cu_cp_iab_auth_fixture()
  {
    if (cu_cp) {
      cu_cp->stop();
    }
    du.reset();
    cu_up.reset();
    worker.stop();
    ocudulog::flush();
  }

  void tick()
  {
    worker.push_task_blocking([this]() { timers.tick(); });
  }

  bool wait_for_f1ap_tx(f1ap_message& pdu, std::chrono::milliseconds timeout = std::chrono::milliseconds{2000})
  {
    auto start = std::chrono::steady_clock::now();
    while (!du->try_pop_dl_pdu(pdu)) {
      if (std::chrono::steady_clock::now() - start > timeout) {
        return false;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds{2});
      tick();
    }
    return true;
  }

  bool wait_for_e1ap_tx(e1ap_message& pdu, std::chrono::milliseconds timeout = std::chrono::milliseconds{2000})
  {
    auto start = std::chrono::steady_clock::now();
    while (!cu_up->try_pop_rx_pdu(pdu)) {
      if (std::chrono::steady_clock::now() - start > timeout) {
        return false;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds{2});
      tick();
    }
    return true;
  }

  bool wait_for_ngap_tx(ngap_message& pdu, std::chrono::milliseconds timeout = std::chrono::milliseconds{2000})
  {
    auto start = std::chrono::steady_clock::now();
    while (!amf->try_pop_rx_pdu(pdu)) {
      if (std::chrono::steady_clock::now() - start > timeout) {
        return false;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds{2});
      tick();
    }
    return true;
  }

  static byte_buffer make_rrc_setup_complete_pdu(bool iab_ind, bool mobile_iab_ind)
  {
    asn1::rrc_nr::ul_dcch_msg_s msg        = test_helpers::create_rrc_setup_complete();
    auto&                       setup_cmp  = msg.msg.c1().rrc_setup_complete().crit_exts.rrc_setup_complete();
    if (iab_ind || mobile_iab_ind) {
      setup_cmp.non_crit_ext_present                 = true;
      setup_cmp.non_crit_ext.iab_node_ind_r16_present = iab_ind;
      if (mobile_iab_ind) {
        setup_cmp.non_crit_ext.non_crit_ext_present                                              = true;
        setup_cmp.non_crit_ext.non_crit_ext.non_crit_ext_present                                 = true;
        setup_cmp.non_crit_ext.non_crit_ext.non_crit_ext.non_crit_ext_present                    = true;
        setup_cmp.non_crit_ext.non_crit_ext.non_crit_ext.non_crit_ext.mobile_iab_node_ind_r18_present = true;
      }
    }
    byte_buffer   buf;
    asn1::bit_ref bref(buf);
    report_fatal_error_if_not(asn1::pack(bref, msg) == asn1::OCUDUASN_SUCCESS, "Failed to pack RRCSetupComplete");
    return buf;
  }

  struct rrc_attached_ue {
    gnb_du_ue_f1ap_id_t du_ue_id;
    gnb_cu_ue_f1ap_id_t cu_ue_id;
    std::optional<ran_ue_id_t> ran_ue_id;
  };

  /// Sends Initial UL RRC Message Transfer, receives RRCSetup, injects RRCSetupComplete.
  /// Returns true if CU-CP transmitted NGAP InitialUEMessage to AMF (populating ran_ue_id); false if gated locally.
  bool run_rrc_setup(gnb_du_ue_f1ap_id_t du_ue_id,
                     rnti_t              crnti,
                     bool                iab_ind,
                     bool                mobile_iab_ind,
                     rrc_attached_ue&    out_ue)
  {
    out_ue.du_ue_id = du_ue_id;
    f1ap_message init_ul = test_helpers::generate_init_ul_rrc_message_transfer(du_ue_id, crnti, plmn_identity::test_value());
    du->push_ul_pdu(init_ul);

    f1ap_message dl_rrc;
    EXPECT_TRUE(wait_for_f1ap_tx(dl_rrc));
    EXPECT_TRUE(test_helpers::is_valid_dl_rrc_message_transfer_with_msg4(dl_rrc));
    out_ue.cu_ue_id = int_to_gnb_cu_ue_f1ap_id(dl_rrc.pdu.init_msg().value.dl_rrc_msg_transfer()->gnb_cu_ue_f1ap_id);

    du->push_rrc_ul_dcch_message(du_ue_id, srb_id_t::srb1, make_rrc_setup_complete_pdu(iab_ind, mobile_iab_ind));

    ngap_message init_ue_ngap;
    if (wait_for_ngap_tx(init_ue_ngap, std::chrono::milliseconds{250})) {
      EXPECT_TRUE(test_helpers::is_valid_init_ue_message(init_ue_ngap));
      out_ue.ran_ue_id = uint_to_ran_ue_id(init_ue_ngap.pdu.init_msg().value.init_ue_msg()->ran_ue_ngap_id);
      return true;
    }
    return false;
  }

  static byte_buffer make_protected_iab_other_info_pdu(uint8_t pdcp_count, unsigned f1_c_num, unsigned f1_u_num)
  {
    asn1::rrc_nr::ul_dcch_msg_s msg;
    auto&                       c2  = msg.msg.set_msg_class_ext().set_c2();
    auto&                       ies = c2.set_iab_other_info_r16().crit_exts.set_iab_other_info_r16();
    auto&                       req = ies.ip_info_type_r16.set_iab_ip_request_r16();
    req.iab_ip_v4_address_num_req_r16_present                           = true;
    req.iab_ip_v4_address_num_req_r16.f1_c_traffic_num_req_r16_present  = true;
    req.iab_ip_v4_address_num_req_r16.f1_c_traffic_num_req_r16          = f1_c_num;
    req.iab_ip_v4_address_num_req_r16.f1_u_traffic_num_req_r16_present  = true;
    req.iab_ip_v4_address_num_req_r16.f1_u_traffic_num_req_r16          = f1_u_num;
    return generate_protected_ul_dcch_pdu(msg, pdcp_count);
  }

  static ngap_message make_initial_context_setup_req(amf_ue_id_t         amf_ue_id,
                                                     ran_ue_id_t         ran_ue_id,
                                                     std::optional<bool> iab_auth,
                                                     std::optional<bool> mobile_iab_auth,
                                                     bool                include_ue_radio_cap = true)
  {
    ngap_message msg = generate_valid_initial_context_setup_request_message(amf_ue_id, ran_ue_id);
    auto&        req = msg.pdu.init_msg().value.init_context_setup_request();
    if (include_ue_radio_cap) {
      req->ue_radio_cap_present = true;
      req->ue_radio_cap.from_string(
          "02c0856c18033a047465a025f800082a00241260e000307838031bff001300098a00d00000001c058d006007a071e439f0000240400e"
          "03000000001001be00000000000002074000000000005038a12007000f00000004008010");
    }
    if (iab_auth.has_value()) {
      req->iab_authorized_present = true;
      req->iab_authorized =
          *iab_auth ? asn1::ngap::iab_authorized_opts::authorized : asn1::ngap::iab_authorized_opts::not_authorized;
    }
    if (mobile_iab_auth.has_value()) {
      req->mobile_iab_authorized_present = true;
      req->mobile_iab_authorized         = *mobile_iab_auth ? asn1::ngap::mobile_iab_authorized_opts::authorized
                                                          : asn1::ngap::mobile_iab_authorized_opts::not_authorized;
    }
    return msg;
  }

  void run_nas_auth(const rrc_attached_ue& ue, amf_ue_id_t amf_id)
  {
    f1ap_message f1_pdu;
    ngap_message ngap_pdu;

    // Exchange 1: Authentication Request / Response (SRB1 SN=1).
    amf->push_tx_pdu(ocucp::generate_downlink_nas_transport_message(amf_id, *ue.ran_ue_id));
    ASSERT_TRUE(wait_for_f1ap_tx(f1_pdu));
    du->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
        ue.du_ue_id,
        ue.cu_ue_id,
        srb_id_t::srb1,
        make_byte_buffer("00013a0abf002b96882dac46355c4f34464ddaf7b43fde37ae8000000000").value()));
    ASSERT_TRUE(wait_for_ngap_tx(ngap_pdu));

    // Exchange 2: NAS Security Mode Command / Complete (SRB1 SN=2).
    amf->push_tx_pdu(ocucp::generate_downlink_nas_transport_message(amf_id, *ue.ran_ue_id));
    ASSERT_TRUE(wait_for_f1ap_tx(f1_pdu));
    du->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
        ue.du_ue_id,
        ue.cu_ue_id,
        srb_id_t::srb1,
        make_byte_buffer(
            "00023a1cbf0243241cb5003f002f3b80048290a1b283800000f8b880103f0020bc800680807888787f800008192a3b4c08008017"
            "0170700c0080a980808000000000")
            .value()));
    ASSERT_TRUE(wait_for_ngap_tx(ngap_pdu));
  }

  void complete_smc_and_f1_ctxt_setup(const rrc_attached_ue& ue)
  {
    f1ap_message f1_pdu;
    ASSERT_TRUE(wait_for_f1ap_tx(f1_pdu));
    ASSERT_TRUE(test_helpers::is_valid_ue_context_setup_request(f1_pdu));
    du->push_ul_pdu(test_helpers::generate_ue_context_setup_response(ue.cu_ue_id, ue.du_ue_id));

    // SRB1 SN=3 SecurityModeComplete matching generate_valid_initial_context_setup_request_message K_gNB.
    du->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
        ue.du_ue_id, ue.cu_ue_id, srb_id_t::srb1, make_byte_buffer("00032a00fd5ec7ff").value()));

    // Pop the DL RRC Message Transfer (NAS Registration Accept from InitialContextSetupRequest).
    ASSERT_TRUE(wait_for_f1ap_tx(f1_pdu));
    ASSERT_TRUE(test_helpers::is_valid_dl_rrc_message_transfer(f1_pdu));
  }

  task_worker                    worker;
  task_worker_executor           exec{worker};
  timer_manager                  timers;
  cu_cp_configuration            cfg;
  std::unique_ptr<mock_amf>      amf;
  std::unique_ptr<mock_du>       du;
  std::unique_ptr<mock_cu_up>    cu_up;
  std::unique_ptr<cu_cp_impl>    cu_cp;
  mock_iab_stage1_handler        stage1_handler;
};

} // namespace

TEST(cu_cp_iab_auth_test, default_config_disables_unauth_open5gs_fallback)
{
  cu_cp_iab_config cfg;
  EXPECT_FALSE(cfg.enabled);
  EXPECT_FALSE(cfg.mobile_iab_enabled);
  EXPECT_FALSE(cfg.iab_allow_unauth_open5gs);
}

TEST(cu_cp_iab_auth_test, pre_send_ngap_gate_blocks_iab_when_disabled_or_amf_lacks_iab_supported)
{
  // Subcase 1: CU-CP iab.enabled = false -> rejected locally before InitialUEMessage.
  {
    cu_cp_iab_auth_fixture::iab_options opts;
    opts.iab_cfg.enabled    = false;
    opts.amf_iab_supported  = true;
    cu_cp_iab_auth_fixture env(opts);
    cu_cp_iab_auth_fixture::rrc_attached_ue ue;
    EXPECT_FALSE(env.run_rrc_setup(int_to_gnb_du_ue_f1ap_id(1), to_rnti(0x4601), true, false, ue));
    f1ap_message dl_f1;
    ASSERT_TRUE(env.wait_for_f1ap_tx(dl_f1));
  }

  // Subcase 2: Strict mode (iab_allow_unauth_open5gs=false) + AMF omitted IAB-Supported -> rejected before InitialUEMessage.
  {
    cu_cp_iab_auth_fixture::iab_options opts;
    opts.iab_cfg.enabled                  = true;
    opts.iab_cfg.iab_allow_unauth_open5gs = false;
    opts.amf_iab_supported                = false;
    cu_cp_iab_auth_fixture env(opts);
    cu_cp_iab_auth_fixture::rrc_attached_ue ue;
    EXPECT_FALSE(env.run_rrc_setup(int_to_gnb_du_ue_f1ap_id(2), to_rnti(0x4602), true, false, ue));
    f1ap_message dl_f1;
    ASSERT_TRUE(env.wait_for_f1ap_tx(dl_f1));
  }

  // Subcase 3: Mobile-IAB-MT rejected when mobile_iab_enabled=false OR AMF omits MobileIAB-Supported.
  {
    cu_cp_iab_auth_fixture::iab_options opts;
    opts.iab_cfg.enabled                  = true;
    opts.iab_cfg.mobile_iab_enabled       = true;
    opts.iab_cfg.iab_allow_unauth_open5gs = false;
    opts.amf_iab_supported                = true;
    opts.amf_mobile_iab_supported         = false;
    cu_cp_iab_auth_fixture env(opts);
    cu_cp_iab_auth_fixture::rrc_attached_ue ue;
    EXPECT_FALSE(env.run_rrc_setup(int_to_gnb_du_ue_f1ap_id(3), to_rnti(0x4603), true, true, ue));
    f1ap_message dl_f1;
    ASSERT_TRUE(env.wait_for_f1ap_tx(dl_f1));
  }
}

TEST(cu_cp_iab_auth_test, strict_mode_rejects_omitted_iab_authorized_before_security_mode_command)
{
  cu_cp_iab_auth_fixture::iab_options opts;
  opts.iab_cfg.enabled                  = true;
  opts.iab_cfg.iab_allow_unauth_open5gs = false;
  opts.amf_iab_supported                = true;
  cu_cp_iab_auth_fixture env(opts);

  cu_cp_iab_auth_fixture::rrc_attached_ue ue;
  ASSERT_TRUE(env.run_rrc_setup(int_to_gnb_du_ue_f1ap_id(10), to_rnti(0x4610), true, false, ue));

  // Send InitialContextSetupRequest omitting IAB-Authorized -> MUST reject with InitialContextSetupFailure
  // (cause = iab_not_authorized) BEFORE SecurityModeCommand.
  env.amf->push_tx_pdu(cu_cp_iab_auth_fixture::make_initial_context_setup_req(
      uint_to_amf_ue_id(1), *ue.ran_ue_id, std::nullopt, std::nullopt));

  ngap_message ngap_resp;
  ASSERT_TRUE(env.wait_for_ngap_tx(ngap_resp));
  ASSERT_EQ(ngap_resp.pdu.type(), asn1::ngap::ngap_pdu_c::types_opts::unsuccessful_outcome);
  ASSERT_EQ(ngap_resp.pdu.unsuccessful_outcome().value.type(),
            asn1::ngap::ngap_elem_procs_o::unsuccessful_outcome_c::types_opts::init_context_setup_fail);
  const auto& fail = ngap_resp.pdu.unsuccessful_outcome().value.init_context_setup_fail();
  ASSERT_EQ(fail->cause.type(), asn1::ngap::cause_c::types_opts::nas);
  EXPECT_EQ(fail->cause.nas(), asn1::ngap::cause_nas_opts::iab_not_authorized);
  EXPECT_EQ(env.stage1_handler.call_count.load(), 0U);

  ngap_message rel_req;
  ASSERT_TRUE(env.wait_for_ngap_tx(rel_req));
  ASSERT_EQ(rel_req.pdu.init_msg().value.type(),
            asn1::ngap::ngap_elem_procs_o::init_msg_c::types_opts::ue_context_release_request);
  EXPECT_EQ(rel_req.pdu.init_msg().value.ue_context_release_request()->cause.nas(),
            asn1::ngap::cause_nas_opts::iab_not_authorized);

  // Verify no F1AP UEContextSetupRequest (SecurityModeCommand) was sent to DU.
  f1ap_message dl_f1;
  if (env.du->try_pop_dl_pdu(dl_f1)) {
    EXPECT_FALSE(test_helpers::is_valid_ue_context_setup_request(dl_f1));
  }
}

TEST(cu_cp_iab_auth_test, explicit_not_authorized_rejects_even_when_open5gs_fallback_enabled)
{
  cu_cp_iab_auth_fixture::iab_options opts;
  opts.iab_cfg.enabled                  = true;
  opts.iab_cfg.mobile_iab_enabled       = true;
  opts.iab_cfg.iab_allow_unauth_open5gs = true;
  opts.amf_iab_supported                = false;
  opts.amf_mobile_iab_supported         = false;
  cu_cp_iab_auth_fixture env(opts);

  // Subcase 1: IAB-MT with IAB-Authorized = Not Authorized -> rejected with iab_not_authorized.
  {
    cu_cp_iab_auth_fixture::rrc_attached_ue ue;
    ASSERT_TRUE(env.run_rrc_setup(int_to_gnb_du_ue_f1ap_id(20), to_rnti(0x4620), true, false, ue));
    env.amf->push_tx_pdu(cu_cp_iab_auth_fixture::make_initial_context_setup_req(
        uint_to_amf_ue_id(20), *ue.ran_ue_id, false, std::nullopt));

    ngap_message ngap_resp;
    ASSERT_TRUE(env.wait_for_ngap_tx(ngap_resp));
    ASSERT_EQ(ngap_resp.pdu.unsuccessful_outcome().value.type(),
              asn1::ngap::ngap_elem_procs_o::unsuccessful_outcome_c::types_opts::init_context_setup_fail);
    const auto& fail = ngap_resp.pdu.unsuccessful_outcome().value.init_context_setup_fail();
    ASSERT_EQ(fail->cause.type(), asn1::ngap::cause_c::types_opts::nas);
    EXPECT_EQ(fail->cause.nas(), asn1::ngap::cause_nas_opts::iab_not_authorized);

    ngap_message rel_req;
    ASSERT_TRUE(env.wait_for_ngap_tx(rel_req));
    ASSERT_EQ(rel_req.pdu.init_msg().value.type(),
              asn1::ngap::ngap_elem_procs_o::init_msg_c::types_opts::ue_context_release_request);
    EXPECT_EQ(rel_req.pdu.init_msg().value.ue_context_release_request()->cause.nas(),
              asn1::ngap::cause_nas_opts::iab_not_authorized);
  }

  // Subcase 2: Mobile-IAB-MT with MobileIAB-Authorized = Not Authorized -> rejected with mobile_iab_not_authorized.
  {
    cu_cp_iab_auth_fixture::rrc_attached_ue ue;
    ASSERT_TRUE(env.run_rrc_setup(int_to_gnb_du_ue_f1ap_id(21), to_rnti(0x4621), true, true, ue));
    env.amf->push_tx_pdu(cu_cp_iab_auth_fixture::make_initial_context_setup_req(
        uint_to_amf_ue_id(21), *ue.ran_ue_id, true, false));

    ngap_message ngap_resp;
    ASSERT_TRUE(env.wait_for_ngap_tx(ngap_resp));
    ASSERT_EQ(ngap_resp.pdu.unsuccessful_outcome().value.type(),
              asn1::ngap::ngap_elem_procs_o::unsuccessful_outcome_c::types_opts::init_context_setup_fail);
    const auto& fail = ngap_resp.pdu.unsuccessful_outcome().value.init_context_setup_fail();
    ASSERT_EQ(fail->cause.type(), asn1::ngap::cause_c::types_opts::nas);
    EXPECT_EQ(fail->cause.nas(), asn1::ngap::cause_nas_opts::mobile_iab_not_authorized);

    ngap_message rel_req;
    ASSERT_TRUE(env.wait_for_ngap_tx(rel_req));
    ASSERT_EQ(rel_req.pdu.init_msg().value.type(),
              asn1::ngap::ngap_elem_procs_o::init_msg_c::types_opts::ue_context_release_request);
    EXPECT_EQ(rel_req.pdu.init_msg().value.ue_context_release_request()->cause.nas(),
              asn1::ngap::cause_nas_opts::mobile_iab_not_authorized);
  }
  EXPECT_EQ(env.stage1_handler.call_count.load(), 0U);
}

TEST(cu_cp_iab_auth_test, strict_authorized_iab_invokes_stage1_hook_once_idempotently)
{
  cu_cp_iab_auth_fixture::iab_options opts;
  opts.iab_cfg.enabled                  = true;
  opts.iab_cfg.mobile_iab_enabled       = true;
  opts.iab_cfg.iab_allow_unauth_open5gs = false;
  opts.amf_iab_supported                = true;
  opts.amf_mobile_iab_supported         = true;
  cu_cp_iab_auth_fixture env(opts);

  cu_cp_iab_auth_fixture::rrc_attached_ue ue;
  ASSERT_TRUE(env.run_rrc_setup(int_to_gnb_du_ue_f1ap_id(30), to_rnti(0x4630), true, true, ue));
  env.run_nas_auth(ue, uint_to_amf_ue_id(30));
  env.amf->push_tx_pdu(cu_cp_iab_auth_fixture::make_initial_context_setup_req(
      uint_to_amf_ue_id(30), *ue.ran_ue_id, true, true));

  env.complete_smc_and_f1_ctxt_setup(ue);

  ngap_message ngap_resp;
  ASSERT_TRUE(env.wait_for_ngap_tx(ngap_resp));
  ASSERT_EQ(ngap_resp.pdu.type(), asn1::ngap::ngap_pdu_c::types_opts::successful_outcome);
  ASSERT_EQ(ngap_resp.pdu.successful_outcome().value.type(),
            asn1::ngap::ngap_elem_procs_o::successful_outcome_c::types_opts::init_context_setup_resp);
  EXPECT_EQ(env.stage1_handler.call_count.load(), 1U);
  EXPECT_TRUE(env.stage1_handler.last_is_mobile);

  // Trigger handle_iab_other_info_received for the same UE -> MUST remain idempotent (call_count stays 1).
  rrc_iab_other_info info;
  info.is_ip_request         = true;
  info.ipv4_num_req_f1_c     = 1;
  env.cu_cp->handle_iab_other_info_received(env.stage1_handler.last_ue_index, info);
  for (int i = 0; i < 10; ++i) {
    env.tick();
    std::this_thread::sleep_for(std::chrono::milliseconds{2});
  }
  EXPECT_EQ(env.stage1_handler.call_count.load(), 1U);

  // Subsequent UEContextModificationRequest revoking MobileIAB-Authorized fails with mobile_iab_not_authorized.
  ngap_message mod_req = generate_valid_ue_context_modification_request_message(
      uint_to_amf_ue_id(30), *ue.ran_ue_id, {}, {}, {});
  mod_req.pdu.init_msg().value.ue_context_mod_request()->mobile_iab_authorized_present = true;
  mod_req.pdu.init_msg().value.ue_context_mod_request()->mobile_iab_authorized =
      asn1::ngap::mobile_iab_authorized_opts::not_authorized;
  env.amf->push_tx_pdu(mod_req);

  ngap_message mod_resp;
  ASSERT_TRUE(env.wait_for_ngap_tx(mod_resp));
  ASSERT_EQ(mod_resp.pdu.type(), asn1::ngap::ngap_pdu_c::types_opts::unsuccessful_outcome);
  ASSERT_EQ(mod_resp.pdu.unsuccessful_outcome().value.type(),
            asn1::ngap::ngap_elem_procs_o::unsuccessful_outcome_c::types_opts::ue_context_mod_fail);
  EXPECT_EQ(mod_resp.pdu.unsuccessful_outcome().value.ue_context_mod_fail()->cause.nas(),
            asn1::ngap::cause_nas_opts::mobile_iab_not_authorized);
}

TEST(cu_cp_iab_auth_test, lab_open5gs_fallback_and_legacy_ue_zero_regression)
{
  cu_cp_iab_auth_fixture::iab_options opts;
  opts.iab_cfg.enabled                  = true;
  opts.iab_cfg.iab_allow_unauth_open5gs = true;
  opts.amf_iab_supported                = false;
  cu_cp_iab_auth_fixture env(opts);

  // IAB-MT succeeds when Open5GS omits IAB-Supported and IAB-Authorized.
  {
    cu_cp_iab_auth_fixture::rrc_attached_ue ue;
    ASSERT_TRUE(env.run_rrc_setup(int_to_gnb_du_ue_f1ap_id(40), to_rnti(0x4640), true, false, ue));
    env.run_nas_auth(ue, uint_to_amf_ue_id(40));
    env.amf->push_tx_pdu(cu_cp_iab_auth_fixture::make_initial_context_setup_req(
        uint_to_amf_ue_id(40), *ue.ran_ue_id, std::nullopt, std::nullopt));
    env.complete_smc_and_f1_ctxt_setup(ue);

    ngap_message ngap_resp;
    ASSERT_TRUE(env.wait_for_ngap_tx(ngap_resp));
    ASSERT_EQ(ngap_resp.pdu.type(), asn1::ngap::ngap_pdu_c::types_opts::successful_outcome);
    EXPECT_EQ(env.stage1_handler.call_count.load(), 1U);
    EXPECT_FALSE(env.stage1_handler.last_is_mobile);
  }

  // Legacy Access UE is unaffected and never invokes Stage-1 hook.
  {
    cu_cp_iab_auth_fixture::rrc_attached_ue ue;
    ASSERT_TRUE(env.run_rrc_setup(int_to_gnb_du_ue_f1ap_id(41), to_rnti(0x4641), false, false, ue));
    env.run_nas_auth(ue, uint_to_amf_ue_id(41));
    env.amf->push_tx_pdu(cu_cp_iab_auth_fixture::make_initial_context_setup_req(
        uint_to_amf_ue_id(41), *ue.ran_ue_id, std::nullopt, std::nullopt));
    env.complete_smc_and_f1_ctxt_setup(ue);

    ngap_message ngap_resp;
    ASSERT_TRUE(env.wait_for_ngap_tx(ngap_resp));
    ASSERT_EQ(ngap_resp.pdu.type(), asn1::ngap::ngap_pdu_c::types_opts::successful_outcome);
    EXPECT_EQ(env.stage1_handler.call_count.load(), 1U);
  }
}

TEST(cu_cp_iab_auth_test, non_iab_ue_sending_iab_other_info_does_not_trigger_stage1_or_proc34)
{
  cu_cp_iab_auth_fixture::iab_options opts;
  opts.iab_cfg.enabled                  = true;
  opts.iab_cfg.mobile_iab_enabled       = true;
  opts.iab_cfg.iab_allow_unauth_open5gs = false;
  opts.amf_iab_supported                = true;
  opts.amf_mobile_iab_supported         = true;
  opts.register_mock_stage1             = false;
  cu_cp_iab_auth_fixture env(opts);

  cu_cp_iab_auth_fixture::rrc_attached_ue ue;
  ASSERT_TRUE(env.run_rrc_setup(int_to_gnb_du_ue_f1ap_id(50), to_rnti(0x4650), false, false, ue));
  env.run_nas_auth(ue, uint_to_amf_ue_id(50));
  env.amf->push_tx_pdu(cu_cp_iab_auth_fixture::make_initial_context_setup_req(
      uint_to_amf_ue_id(50), *ue.ran_ue_id, std::nullopt, std::nullopt));
  env.complete_smc_and_f1_ctxt_setup(ue);

  ngap_message ngap_resp;
  ASSERT_TRUE(env.wait_for_ngap_tx(ngap_resp));
  ASSERT_EQ(ngap_resp.pdu.type(), asn1::ngap::ngap_pdu_c::types_opts::successful_outcome);

  // Non-IAB UE sends RRC IABOtherInformation-r16 -> MUST NOT trigger F1AP Proc 34 or Stage-1.
  env.du->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
      ue.du_ue_id, ue.cu_ue_id, srb_id_t::srb1, cu_cp_iab_auth_fixture::make_protected_iab_other_info_pdu(4, 1, 1)));

  for (int i = 0; i < 20; ++i) {
    env.tick();
    std::this_thread::sleep_for(std::chrono::milliseconds{2});
    f1ap_message unexpected_f1;
    EXPECT_FALSE(env.du->try_pop_dl_pdu(unexpected_f1));
  }
}

TEST(cu_cp_iab_auth_test, iab_other_info_between_smc_and_ue_cap_runs_stage1_before_ics_response)
{
  cu_cp_iab_auth_fixture::iab_options opts;
  opts.iab_cfg.enabled                  = true;
  opts.iab_cfg.mobile_iab_enabled       = false;
  opts.iab_cfg.iab_allow_unauth_open5gs = false;
  opts.amf_iab_supported                = true;
  cu_cp_iab_auth_fixture env(opts);

  cu_cp_iab_auth_fixture::rrc_attached_ue ue;
  ASSERT_TRUE(env.run_rrc_setup(int_to_gnb_du_ue_f1ap_id(51), to_rnti(0x4651), true, false, ue));
  env.run_nas_auth(ue, uint_to_amf_ue_id(51));

  // InitialContextSetupRequest WITHOUT ue_radio_cap forces UECapabilityEnquiry suspension.
  env.amf->push_tx_pdu(cu_cp_iab_auth_fixture::make_initial_context_setup_req(
      uint_to_amf_ue_id(51), *ue.ran_ue_id, true, std::nullopt, /*include_ue_radio_cap=*/false));

  // UEContextSetupRequest (SMC) -> UEContextSetupResponse -> SecurityModeComplete (SN=3).
  f1ap_message f1_pdu;
  ASSERT_TRUE(env.wait_for_f1ap_tx(f1_pdu));
  ASSERT_TRUE(test_helpers::is_valid_ue_context_setup_request(f1_pdu));
  env.du->push_ul_pdu(test_helpers::generate_ue_context_setup_response(ue.cu_ue_id, ue.du_ue_id));
  env.du->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
      ue.du_ue_id, ue.cu_ue_id, srb_id_t::srb1, make_byte_buffer("00032a00fd5ec7ff").value()));

  // UECapabilityEnquiry arrives at DU.
  ASSERT_TRUE(env.wait_for_f1ap_tx(f1_pdu));
  ASSERT_TRUE(test_helpers::is_valid_dl_rrc_message_transfer(f1_pdu));

  // Inject IABOtherInformation-r16 BEFORE UECapabilityInformation -> MUST defer Stage-1 until after UECapabilityInfo.
  env.du->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
      ue.du_ue_id, ue.cu_ue_id, srb_id_t::srb1, cu_cp_iab_auth_fixture::make_protected_iab_other_info_pdu(4, 2, 1)));
  for (int i = 0; i < 15; ++i) {
    env.tick();
    std::this_thread::sleep_for(std::chrono::milliseconds{2});
    EXPECT_EQ(env.stage1_handler.call_count.load(), 0U);
    ngap_message unexpected_ngap;
    EXPECT_FALSE(env.amf->try_pop_rx_pdu(unexpected_ngap));
  }

  // Complete UECapabilityInformation (SN=5) -> NAS Registration Accept -> Stage-1 runs WITH fresh info -> ICS Response.
  auto cap_info = test_helpers::create_ue_capability_info(2, false);
  env.du->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
      ue.du_ue_id, ue.cu_ue_id, srb_id_t::srb1, generate_protected_ul_dcch_pdu(cap_info, 5)));

  ASSERT_TRUE(env.wait_for_f1ap_tx(f1_pdu));
  ASSERT_TRUE(test_helpers::is_valid_dl_rrc_message_transfer(f1_pdu));

  ngap_message ngap_resp;
  ASSERT_TRUE(env.wait_for_ngap_tx(ngap_resp));
  ASSERT_EQ(ngap_resp.pdu.type(), asn1::ngap::ngap_pdu_c::types_opts::successful_outcome);
  ASSERT_EQ(ngap_resp.pdu.successful_outcome().value.type(),
            asn1::ngap::ngap_elem_procs_o::successful_outcome_c::types_opts::init_context_setup_resp);

  EXPECT_EQ(env.stage1_handler.call_count.load(), 1U);
  ASSERT_TRUE(env.stage1_handler.last_other_info.has_value());
  EXPECT_TRUE(env.stage1_handler.last_other_info->is_ip_request);
  EXPECT_EQ(env.stage1_handler.last_other_info->ipv4_num_req_f1_c, 2U);
  EXPECT_EQ(env.stage1_handler.last_other_info->ipv4_num_req_f1_u, 1U);
}

TEST(cu_cp_iab_auth_test, custom_default_bap_address_and_f1_ip_pool_prefix_forwarded_to_du)
{
  cu_cp_iab_auth_fixture::iab_options opts;
  opts.iab_cfg.enabled                  = true;
  opts.iab_cfg.mobile_iab_enabled       = false;
  opts.iab_cfg.iab_allow_unauth_open5gs = false;
  opts.iab_cfg.default_bap_address      = 0x042U;
  opts.iab_cfg.f1_ip_pool_prefix        = "10.99.7.";
  opts.amf_iab_supported                = true;
  opts.register_mock_stage1             = false;
  cu_cp_iab_auth_fixture env(opts);

  cu_cp_iab_auth_fixture::rrc_attached_ue ue;
  ASSERT_TRUE(env.run_rrc_setup(int_to_gnb_du_ue_f1ap_id(52), to_rnti(0x4652), true, false, ue));
  env.run_nas_auth(ue, uint_to_amf_ue_id(52));
  env.amf->push_tx_pdu(cu_cp_iab_auth_fixture::make_initial_context_setup_req(
      uint_to_amf_ue_id(52), *ue.ran_ue_id, true, std::nullopt));
  env.complete_smc_and_f1_ctxt_setup(ue);

  // Real du_processor_impl Stage-1 sends F1AP Proc 34 IABTNLAddressRequest; reject it to exercise f1_ip_pool_prefix.
  f1ap_message f1_pdu;
  ASSERT_TRUE(env.wait_for_f1ap_tx(f1_pdu));
  ASSERT_EQ(f1_pdu.pdu.type().value, asn1::f1ap::f1ap_pdu_c::types_opts::init_msg);
  ASSERT_EQ(f1_pdu.pdu.init_msg().value.type().value,
            asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::iab_tnl_address_request);

  f1ap_message tnl_fail;
  tnl_fail.pdu.set_unsuccessful_outcome().load_info_obj(ASN1_F1AP_ID_IAB_TNL_ADDRESS_ALLOC);
  auto& asn_fail                         = tnl_fail.pdu.unsuccessful_outcome().value.iab_tnl_address_fail();
  asn_fail->transaction_id               = f1_pdu.pdu.init_msg().value.iab_tnl_address_request()->transaction_id;
  asn_fail->cause.set_transport().value  = asn1::f1ap::cause_transport_opts::transport_res_unavailable;
  env.du->push_ul_pdu(tnl_fail);

  // Reply to F1AP UEContextModificationRequest.
  ASSERT_TRUE(env.wait_for_f1ap_tx(f1_pdu));
  ASSERT_EQ(f1_pdu.pdu.init_msg().value.type().value,
            asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::ue_context_mod_request);
  env.du->push_ul_pdu(test_helpers::generate_ue_context_modification_response(
      ue.du_ue_id, ue.cu_ue_id, to_rnti(0x4652), {}, {}, generate_container_with_cell_group_config()));

  // Verify RRCReconfiguration carries custom default_bap_address (0x042) and f1_ip_pool_prefix ("10.99.7.10").
  ASSERT_TRUE(env.wait_for_f1ap_tx(f1_pdu));
  ASSERT_TRUE(test_helpers::is_valid_dl_rrc_message_transfer(f1_pdu));
  const byte_buffer           dl_dcch_bytes = test_helpers::extract_dl_dcch_msg(test_helpers::get_rrc_container(f1_pdu));
  asn1::cbit_ref              bref(dl_dcch_bytes);
  asn1::rrc_nr::dl_dcch_msg_s dl_dcch;
  ASSERT_EQ(asn1::unpack(dl_dcch, bref), asn1::OCUDUASN_SUCCESS);
  const auto& rrc_recfg = dl_dcch.msg.c1().rrc_recfg();
  const auto& v1610     = rrc_recfg.crit_exts.rrc_recfg().non_crit_ext.non_crit_ext.non_crit_ext.non_crit_ext;
  ASSERT_TRUE(v1610.bap_cfg_r16_present);
  EXPECT_EQ(v1610.bap_cfg_r16.setup().default_ul_bap_routing_id_r16.bap_address_r16.to_number(), 0x042U);
  ASSERT_TRUE(v1610.iab_ip_address_cfg_list_r16_present);
  ASSERT_EQ(v1610.iab_ip_address_cfg_list_r16.iab_ip_address_to_add_mod_list_r16.size(), 1U);
  const uint32_t expected_ip = (10U << 24U) | (99U << 16U) | (7U << 8U) | 10U;
  EXPECT_EQ(
      v1610.iab_ip_address_cfg_list_r16.iab_ip_address_to_add_mod_list_r16[0].iab_ip_address_r16.ip_v4_address_r16().to_number(),
      expected_ip);

  env.du->push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
      ue.du_ue_id, ue.cu_ue_id, srb_id_t::srb1, generate_rrc_reconfiguration_complete_pdu(rrc_recfg.rrc_transaction_id, 4)));

  ngap_message ngap_resp;
  ASSERT_TRUE(env.wait_for_ngap_tx(ngap_resp));
  ASSERT_EQ(ngap_resp.pdu.type(), asn1::ngap::ngap_pdu_c::types_opts::successful_outcome);
  ASSERT_EQ(ngap_resp.pdu.successful_outcome().value.type(),
            asn1::ngap::ngap_elem_procs_o::successful_outcome_c::types_opts::init_context_setup_resp);
}
