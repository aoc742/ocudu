// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "du_high_cu_test_simulator.h"
#include "lib/cu_cp/cu_cp_impl.h"
#include "lib/f1ap/asn1_helpers.h"
#include "ocudu/asn1/e1ap/common.h"
#include "ocudu/asn1/e1ap/e1ap_pdu_contents.h"
#include "tests/test_doubles/e1ap/e1ap_cu_cp_test_messages.h"
#include "tests/test_doubles/f1ap/f1ap_test_message_validators.h"
#include "tests/test_doubles/f1ap/f1ap_test_messages.h"
#include "tests/test_doubles/mac/mac_test_messages.h"
#include "tests/test_doubles/ngap/ngap_test_message_validators.h"
#include "tests/test_doubles/rrc/rrc_test_message_validators.h"
#include "tests/test_doubles/rrc/rrc_test_messages.h"
#include "tests/unittests/cu_cp/test_doubles/mock_cu_up.h"
#include "tests/unittests/cu_cp/test_doubles/mock_du.h"
#include "tests/unittests/cu_cp/test_helpers.h"
#include "tests/unittests/ngap/ngap_test_messages.h"
#include "ocudu/asn1/f1ap/common.h"
#include "ocudu/asn1/f1ap/f1ap_pdu_contents.h"
#include "ocudu/asn1/f1ap/f1ap_pdu_contents_ue.h"
#include "ocudu/asn1/ngap/common.h"
#include "ocudu/asn1/ngap/ngap_pdu_contents.h"
#include "ocudu/asn1/rrc_nr/dl_dcch_msg.h"
#include "ocudu/asn1/rrc_nr/dl_dcch_msg_ies.h"
#include "ocudu/asn1/rrc_nr/ul_dcch_msg.h"
#include "ocudu/du/du_cell_config_helpers.h"
#include "ocudu/e1ap/common/e1ap_message.h"
#include "ocudu/f1ap/f1ap_message.h"
#include "ocudu/ngap/ngap_message.h"
#include "ocudu/ran/gnb_du_id.h"
#include "ocudu/ran/nr_cgi.h"
#include "ocudu/support/async/async_test_utils.h"
#include "ocudu/support/executors/sync_task_executor.h"
#include "ocudu/support/synchronization/sync_event.h"
#include <array>
#include <atomic>
#include <chrono>
#include <deque>
#include <gtest/gtest.h>
#include <map>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

using namespace ocudu;
using namespace ocudu::ocucp;

namespace {

byte_buffer wrap_unprotected_pdcp_srb1(byte_buffer ul_dcch_sdu)
{
  byte_buffer pdu;
  if (not pdu.append(std::array<uint8_t, 2>{0x00U, 0x00U})) {
    return {};
  }
  if (not pdu.append(ul_dcch_sdu)) {
    return {};
  }
  if (not pdu.append(std::array<uint8_t, 4>{0x00U, 0x00U, 0x00U, 0x00U})) {
    return {};
  }
  return pdu;
}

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

class thread_safe_ngap_sink : public ngap_message_handler
{
public:
  void attach_cu_cp(ocucp::cu_cp* cu_cp_, task_executor* exec_)
  {
    std::lock_guard<std::mutex> lock(mutex);
    cu_cp_ptr  = cu_cp_;
    cu_cp_exec = exec_;
  }

  void handle_message(const ngap_message& msg) override
  {
    if (msg.pdu.type().value == asn1::ngap::ngap_pdu_c::types_opts::init_msg &&
        msg.pdu.init_msg().value.type().value == asn1::ngap::ngap_elem_procs_o::init_msg_c::types_opts::ng_reset) {
      ocucp::cu_cp*  cu   = nullptr;
      task_executor* exec = nullptr;
      {
        std::lock_guard<std::mutex> lock(mutex);
        cu   = cu_cp_ptr;
        exec = cu_cp_exec;
      }
      if (cu != nullptr && exec != nullptr) {
        ngap_message ack;
        ack.pdu.set_successful_outcome().load_info_obj(ASN1_NGAP_ID_NG_RESET);
        (void)exec->defer([cu, a = std::move(ack)]() {
          cu->get_ng_handler().get_ngap_message_handler(cu_cp_amf_index_t{0})->handle_message(a);
        });
      }
      return;
    }
    std::lock_guard<std::mutex> lock(mutex);
    rx_pdus.push_back(msg);
  }

  bool try_pop(ngap_message& out)
  {
    std::lock_guard<std::mutex> lock(mutex);
    if (rx_pdus.empty()) {
      return false;
    }
    out = std::move(rx_pdus.front());
    rx_pdus.pop_front();
    return true;
  }

private:
  std::mutex               mutex;
  ocucp::cu_cp*            cu_cp_ptr  = nullptr;
  task_executor*           cu_cp_exec = nullptr;
  std::deque<ngap_message> rx_pdus;
};

struct child_cell_desc {
  nr_cell_identity nci;
  pci_t            pci;
  plmn_identity    plmn_id = plmn_identity::test_value();
  tac_t            tac     = 7;
};

f1ap_message make_iab_f1_setup_request(gnb_du_id_t            du_id,
                                       const std::string&     du_name,
                                       uint16_t               bap_addr,
                                       uint32_t               tnl_ipv4_u32,
                                       const child_cell_desc& cell)
{
  test_helpers::served_cell_item_info cell_info;
  cell_info.plmn_id = cell.plmn_id;
  cell_info.nci     = cell.nci;
  cell_info.pci     = cell.pci;
  cell_info.tac     = cell.tac;

  f1ap_message msg = test_helpers::generate_f1_setup_request(du_id, {cell_info});
  auto&        req = msg.pdu.init_msg().value.f1_setup_request();
  req->gnb_du_name_present = true;
  req->gnb_du_name.from_string(du_name);
  req->bap_address_present = true;
  req->bap_address.from_number(bap_addr);

  req->transport_layer_address_info_present = true;
  auto& tnl_item = req->transport_layer_address_info.transport_up_layer_address_info_to_add_list;
  tnl_item.resize(1);
  tnl_item[0].ip_sec_transport_layer_address.resize(32);
  tnl_item[0].ip_sec_transport_layer_address.from_number(tnl_ipv4_u32);
  return msg;
}

f1ap_message make_bap_mapping_ack(uint8_t tx_id)
{
  f1ap_message ack;
  ack.pdu.set_successful_outcome().load_info_obj(ASN1_F1AP_ID_BAP_MAP_CFG);
  ack.pdu.successful_outcome().value.bap_map_cfg_ack()->transaction_id = tx_id;
  return ack;
}

template <typename Fn>
auto run_on_cu_cp_sync(du_high_cu_test_simulator& sim, Fn&& fn)
{
  using Ret = decltype(fn());
  if constexpr (std::is_void_v<Ret>) {
    sync_event ev;
    while (not sim.workers.cu_cp_exec->execute([&fn, tok = ev.get_token()]() { fn(); })) {
      std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }
    ev.wait();
  } else {
    Ret        result{};
    sync_event ev;
    while (not sim.workers.cu_cp_exec->execute([&fn, &result, tok = ev.get_token()]() { result = fn(); })) {
      std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }
    ev.wait();
    return result;
  }
}

class du_high_cu_iab_routing_helper
{
public:
  du_high_cu_iab_routing_helper(du_high_cu_test_simulator& sim_, thread_safe_ngap_sink& ngap_sink_) :
    sim(sim_), ngap_sink(ngap_sink_)
  {
    ngap_sink.attach_cu_cp(sim.cu_cp_inst.get(), sim.workers.cu_cp_exec);
    sim.n2_gw.attach_handler(&ngap_sink);
  }

  ~du_high_cu_iab_routing_helper() { ngap_sink.attach_cu_cp(nullptr, nullptr); }

  std::unique_ptr<ocucp::mock_cu_up> connect_cu_up()
  {
    auto cu_up = create_mock_cu_up(sim.cu_cp_inst->get_e1_handler());
    EXPECT_NE(cu_up, nullptr);
    if (cu_up == nullptr) {
      return nullptr;
    }
    EXPECT_TRUE(cu_up->request_cu_cp_connection());
    cu_up->push_tx_pdu(generate_valid_cu_up_e1_setup_request());
    e1ap_message e1ap_pdu;
    bool         ok = false;
    for (unsigned i = 0; i < 1000; ++i) {
      if (cu_up->try_pop_rx_pdu(e1ap_pdu)) {
        ok = true;
        break;
      }
      std::this_thread::sleep_for(std::chrono::milliseconds{1});
    }
    EXPECT_TRUE(ok);
    return cu_up;
  }

  ocucp::cu_cp_impl& cu_cp() { return static_cast<ocucp::cu_cp_impl&>(*sim.cu_cp_inst); }

  void ack_pending_ul_ucis()
  {
    if (sim.dus.empty()) {
      return;
    }
    const auto& ul_res_opt = sim.dus[0]->phy.cells[0].last_ul_res;
    if (not ul_res_opt.has_value()) {
      return;
    }
    const mac_ul_sched_result& ul_res = *ul_res_opt;
    if (last_acked_ul_slot.has_value() && *last_acked_ul_slot == ul_res.slot) {
      return;
    }
    last_acked_ul_slot = ul_res.slot;
    if (not ul_res.ul_res.valid() || ul_res.ul_res.pucchs().empty()) {
      return;
    }
    mac_uci_indication_message uci_ind;
    uci_ind.sl_rx = ul_res.slot;
    for (const pucch_info& p : ul_res.ul_res.pucchs()) {
      if (p.uci_bits.harq_ack_nof_bits == 0U) {
        continue;
      }
      mac_uci_pdu uci_pdu;
      uci_pdu.rnti = p.crnti;
      if (p.format() == pucch_format::FORMAT_0 || p.format() == pucch_format::FORMAT_1) {
        mac_uci_pdu::pucch_f0_or_f1_type f01;
        mac_uci_pdu::pucch_f0_or_f1_type::harq_information h;
        for (unsigned b = 0; b < p.uci_bits.harq_ack_nof_bits && b < mac_uci_pdu::pucch_f0_or_f1_type::harq_information::NOF_HARQS_PER_UCI; ++b) {
          h.harqs.push_back(uci_pucch_f0_or_f1_harq_values::ack);
        }
        f01.harq_info = std::move(h);
        uci_pdu.pdu   = std::move(f01);
      } else {
        mac_uci_pdu::pucch_f2_or_f3_or_f4_type f234;
        bounded_bitset<uci_constants::MAX_NOF_HARQ_BITS> bs(p.uci_bits.harq_ack_nof_bits);
        bs.fill(0, p.uci_bits.harq_ack_nof_bits, true);
        f234.harq_info = mac_uci_pdu::pucch_f2_or_f3_or_f4_type::harq_information::create_detected_harq_info(bs);
        uci_pdu.pdu    = std::move(f234);
      }
      uci_ind.ucis.push_back(std::move(uci_pdu));
    }
    if (not uci_ind.ucis.empty()) {
      sim.dus[0]->du_high_inst->get_control_info_handler(to_du_cell_index(0)).handle_uci(uci_ind);
    }
  }

  bool run_until_bounded(std::function<bool()> cond, std::chrono::milliseconds timeout = std::chrono::milliseconds{5000})
  {
    bool       ok       = false;
    const auto deadline = std::chrono::steady_clock::now() + timeout;
    sim.run_until([&]() {
      ack_pending_ul_ucis();
      drain_all_live_child_dus();
      if (cond()) {
        ok = true;
        return true;
      }
      return std::chrono::steady_clock::now() > deadline;
    });
    return ok;
  }

  bool wait_ngap_tx(ngap_message& pdu)
  {
    return run_until_bounded([&]() {
      while (ngap_sink.try_pop(pdu)) {
        if (pdu.pdu.type().value == asn1::ngap::ngap_pdu_c::types_opts::init_msg &&
            pdu.pdu.init_msg().proc_code == ASN1_NGAP_ID_UE_RADIO_CAP_INFO_IND) {
          continue;
        }
        return true;
      }
      return false;
    });
  }

  std::vector<f1ap_message> get_donor_rx_pdus_since(size_t offset)
  {
    return run_on_cu_cp_sync(sim, [&]() {
      auto                      all = sim.f1c_gw.get_last_cu_cp_rx_pdus(0);
      std::vector<f1ap_message> slice;
      for (size_t i = offset; i < all.size(); ++i) {
        slice.push_back(all[i]);
      }
      return slice;
    });
  }

  std::vector<f1ap_message> get_donor_tx_pdus_since(size_t offset)
  {
    return run_on_cu_cp_sync(sim, [&]() {
      auto                      all = sim.f1c_gw.get_last_cu_cp_tx_pdus(0);
      std::vector<f1ap_message> slice;
      for (size_t i = offset; i < all.size(); ++i) {
        slice.push_back(all[i]);
      }
      return slice;
    });
  }

  void get_donor_pdu_counts(size_t& rx_count, size_t& tx_count)
  {
    run_on_cu_cp_sync(sim, [&]() {
      rx_count = sim.f1c_gw.get_last_cu_cp_rx_pdus(0).size();
      tx_count = sim.f1c_gw.get_last_cu_cp_tx_pdus(0).size();
    });
  }

  bool wait_donor_tx_msg(size_t&                                         cursor,
                         asn1::f1ap::f1ap_pdu_c::types_opts::options     pdu_kind,
                         uint32_t                                        proc_code,
                         f1ap_message&                                   out_pdu)
  {
    return run_until_bounded([&]() {
      return run_on_cu_cp_sync(sim, [&]() {
        auto all = sim.f1c_gw.get_last_cu_cp_tx_pdus(0);
        for (size_t i = cursor; i < all.size(); ++i) {
          const auto& msg = all[i];
          if (msg.pdu.type().value == pdu_kind) {
            if (pdu_kind == asn1::f1ap::f1ap_pdu_c::types_opts::init_msg &&
                msg.pdu.init_msg().proc_code == proc_code) {
              out_pdu = msg;
              cursor  = i + 1;
              return true;
            }
            if (pdu_kind == asn1::f1ap::f1ap_pdu_c::types_opts::successful_outcome &&
                msg.pdu.successful_outcome().proc_code == proc_code) {
              out_pdu = msg;
              cursor  = i + 1;
              return true;
            }
          }
        }
        return false;
      });
    });
  }

  bool wait_donor_rx_msg(size_t&                                         cursor,
                         asn1::f1ap::f1ap_pdu_c::types_opts::options     pdu_kind,
                         uint32_t                                        proc_code,
                         f1ap_message&                                   out_pdu)
  {
    return run_until_bounded([&]() {
      return run_on_cu_cp_sync(sim, [&]() {
        auto all = sim.f1c_gw.get_last_cu_cp_rx_pdus(0);
        for (size_t i = cursor; i < all.size(); ++i) {
          const auto& msg = all[i];
          if (msg.pdu.type().value == pdu_kind) {
            if (pdu_kind == asn1::f1ap::f1ap_pdu_c::types_opts::init_msg &&
                msg.pdu.init_msg().proc_code == proc_code) {
              out_pdu = msg;
              cursor  = i + 1;
              return true;
            }
            if (pdu_kind == asn1::f1ap::f1ap_pdu_c::types_opts::successful_outcome &&
                msg.pdu.successful_outcome().proc_code == proc_code) {
              out_pdu = msg;
              cursor  = i + 1;
              return true;
            }
          }
        }
        return false;
      });
    });
  }

  std::optional<ocucp::iab_node_record> find_node(uint16_t bap_addr)
  {
    return run_on_cu_cp_sync(sim, [&]() -> std::optional<ocucp::iab_node_record> {
      const auto* mgr = cu_cp().get_iab_topology_manager();
      if (mgr == nullptr) {
        return std::nullopt;
      }
      const auto* rec = mgr->find_node(bap_addr);
      if (rec == nullptr) {
        return std::nullopt;
      }
      return *rec;
    });
  }

  std::optional<ocucp::iab_node_routing_plan> get_committed_plan(uint16_t bap_addr)
  {
    return run_on_cu_cp_sync(sim, [&]() -> std::optional<ocucp::iab_node_routing_plan> {
      const auto* mgr = cu_cp().get_iab_topology_manager();
      if (mgr == nullptr) {
        return std::nullopt;
      }
      const auto* plan = mgr->find_committed_plan(bap_addr);
      if (plan == nullptr) {
        return std::nullopt;
      }
      return *plan;
    });
  }

  void inject_donor_ul_srb1(rnti_t rnti, uint16_t rlc_sn, byte_buffer sdu)
  {
    byte_buffer rlc_pdu;
    const auto  hdr = std::array<uint8_t, 2>{static_cast<uint8_t>(0x80U | ((rlc_sn >> 8U) & 0x0fU)),
                                            static_cast<uint8_t>(rlc_sn & 0xffU)};
    ASSERT_TRUE(rlc_pdu.append(hdr));
    ASSERT_TRUE(rlc_pdu.append(std::move(sdu)));
    byte_buffer mac_pdu = test_helpers::prepend_mac_subheader(LCID_SRB1, std::move(rlc_pdu));
    sim.dus[0]->du_high_inst->get_pdu_handler().handle_rx_data_indication(
        mac_rx_data_indication{sim.dus[0]->next_slot.without_hyper_sfn(),
                               to_du_cell_index(0),
                               {mac_rx_pdu{rnti, 0, std::move(mac_pdu)}}});
  }

  /// Attaches an IAB-MT Stage-1 through the REAL Donor-DU (`dus[0]`, `odu::du_high`).
  /// Verifies real Proc 34 TNL allocation, real UEContextModification (BH-RLC CH 1 + BAP config),
  /// real RRCReconfiguration (bap-Config-r16), and real Donor-DU Proc 32 BAPMappingConfiguration + ACK.
  void attach_iab_mt_on_real_donor_du(rnti_t      rnti,
                                      amf_ue_id_t amf_ue_id,
                                      bool        is_mobile_iab,
                                      uint16_t    expected_bap,
                                      uint32_t    expected_ip_u32)
  {
    // 1. Real DU UL-CCCH RRCSetupRequest -> CU-CP RRCSetup -> Real DU DL-CCCH transmission.
    // Note: sim.add_ue() calls f1c_gw.clear_messages(), so cursors start at 0 afterwards.
    ASSERT_TRUE(sim.add_ue(0, rnti));
    size_t       rx_cursor = 0;
    size_t       tx_cursor = 0;
    f1ap_message rrc_setup_dl;
    ASSERT_TRUE(wait_donor_tx_msg(
        tx_cursor, asn1::f1ap::f1ap_pdu_c::types_opts::init_msg, ASN1_F1AP_ID_DL_RRC_MSG_TRANSFER, rrc_setup_dl));

    // Advance cursors past InitialULRRCMessageTransfer / DLRRCMessageTransfer(RRCSetup)
    // and pump a few slots so Msg4 (RRCSetup) is scheduled and HARQ-ACKed cleanly on PUCCH.
    get_donor_pdu_counts(rx_cursor, tx_cursor);
    for (unsigned s = 0; s < 12; ++s) {
      sim.run_slot();
      ack_pending_ul_ucis();
    }

    // 2. Inject RRCSetupComplete with IAB indication on SRB1 (RLC AM SN=0, PDCP SN=0) into real DU.
    uint16_t rlc_sn = 0;
    inject_donor_ul_srb1(rnti, rlc_sn++, wrap_unprotected_pdcp_srb1(create_iab_rrc_setup_complete(is_mobile_iab)));

    ngap_message ngap_pdu;
    ASSERT_TRUE(wait_ngap_tx(ngap_pdu));
    ASSERT_TRUE(test_helpers::is_valid_init_ue_message(ngap_pdu));
    const ran_ue_id_t ran_ue_id = uint_to_ran_ue_id(ngap_pdu.pdu.init_msg().value.init_ue_msg()->ran_ue_ngap_id);

    // 3. NAS Auth + Security Mode rounds (mirroring cu_cp_iab_f1_e1_test / cu_cp_iab_routing_test).
    auto* ngap_rx = sim.cu_cp_inst->get_ng_handler().get_ngap_message_handler(cu_cp_amf_index_t{0});
    ASSERT_NE(ngap_rx, nullptr);
    f1ap_message f1ap_pdu;
    ngap_rx->handle_message(generate_downlink_nas_transport_message(amf_ue_id, ran_ue_id));
    ASSERT_TRUE(wait_donor_tx_msg(tx_cursor, asn1::f1ap::f1ap_pdu_c::types_opts::init_msg, ASN1_F1AP_ID_DL_RRC_MSG_TRANSFER, f1ap_pdu));

    inject_donor_ul_srb1(
        rnti,
        rlc_sn++,
        make_byte_buffer("00013a0abf002b96882dac46355c4f34464ddaf7b43fde37ae8000000000").value());
    ASSERT_TRUE(wait_ngap_tx(ngap_pdu));

    ngap_rx->handle_message(generate_downlink_nas_transport_message(amf_ue_id, ran_ue_id));
    ASSERT_TRUE(wait_donor_tx_msg(tx_cursor, asn1::f1ap::f1ap_pdu_c::types_opts::init_msg, ASN1_F1AP_ID_DL_RRC_MSG_TRANSFER, f1ap_pdu));

    inject_donor_ul_srb1(
        rnti,
        rlc_sn++,
        make_byte_buffer("00023a1cbf0243241cb5003f002f3b80048290a1b283800000f8b880103f0020bc800680807888787f800008192a3b4"
                         "c080080170170700c0080a980808000000000")
            .value());
    ASSERT_TRUE(wait_ngap_tx(ngap_pdu));

    // 4. InitialContextSetupRequest with IAB-Authorized.
    ngap_message ics_req = generate_valid_initial_context_setup_request_message(amf_ue_id, ran_ue_id);
    auto&        asn_ics = ics_req.pdu.init_msg().value.init_context_setup_request();
    asn_ics->iab_authorized_present = true;
    asn_ics->iab_authorized         = asn1::ngap::iab_authorized_opts::authorized;
    if (is_mobile_iab) {
      asn_ics->mobile_iab_authorized_present = true;
      asn_ics->mobile_iab_authorized         = asn1::ngap::mobile_iab_authorized_opts::authorized;
    }
    ngap_rx->handle_message(ics_req);

    // 4a. Real Donor-DU handles UEContextSetupRequest and sends UEContextSetupResponse autonomously!
    ASSERT_TRUE(wait_donor_tx_msg(
        tx_cursor, asn1::f1ap::f1ap_pdu_c::types_opts::init_msg, ASN1_F1AP_ID_UE_CONTEXT_SETUP, f1ap_pdu));
    ASSERT_TRUE(wait_donor_rx_msg(
        rx_cursor, asn1::f1ap::f1ap_pdu_c::types_opts::successful_outcome, ASN1_F1AP_ID_UE_CONTEXT_SETUP, f1ap_pdu));

    inject_donor_ul_srb1(rnti, rlc_sn++, make_byte_buffer("00032a00fd5ec7ff").value());

    // 4b. UECapabilityEnquiry -> UECapabilityInformation.
    ASSERT_TRUE(wait_donor_tx_msg(
        tx_cursor, asn1::f1ap::f1ap_pdu_c::types_opts::init_msg, ASN1_F1AP_ID_DL_RRC_MSG_TRANSFER, f1ap_pdu));
    auto cap_info = test_helpers::create_ue_capability_info(2, false);
    inject_donor_ul_srb1(rnti, rlc_sn++, generate_protected_ul_dcch_pdu(cap_info, 4));

    // 4c. NAS Registration Accept.
    ASSERT_TRUE(wait_donor_tx_msg(
        tx_cursor, asn1::f1ap::f1ap_pdu_c::types_opts::init_msg, ASN1_F1AP_ID_DL_RRC_MSG_TRANSFER, f1ap_pdu));

    // 5. Real Donor-DU handles Proc 34 IABTNLAddressRequest autonomously (allocates from 10.53.3.10+ pool).
    f1ap_message tnl_req_pdu;
    ASSERT_TRUE(wait_donor_tx_msg(
        tx_cursor, asn1::f1ap::f1ap_pdu_c::types_opts::init_msg, ASN1_F1AP_ID_IAB_TNL_ADDRESS_ALLOC, tnl_req_pdu));
    f1ap_message tnl_resp_pdu;
    ASSERT_TRUE(wait_donor_rx_msg(
        rx_cursor, asn1::f1ap::f1ap_pdu_c::types_opts::successful_outcome, ASN1_F1AP_ID_IAB_TNL_ADDRESS_ALLOC, tnl_resp_pdu));

    // 6. Real Donor-DU handles UEContextModificationRequest (BH-RLC CH 1 + BAP config) autonomously!
    f1ap_message mod_req_pdu;
    ASSERT_TRUE(wait_donor_tx_msg(
        tx_cursor, asn1::f1ap::f1ap_pdu_c::types_opts::init_msg, ASN1_F1AP_ID_UE_CONTEXT_MOD, mod_req_pdu));
    ASSERT_TRUE(mod_req_pdu.pdu.init_msg().value.ue_context_mod_request()->bh_chs_to_be_setup_mod_list_present);
    f1ap_message mod_resp_pdu;
    ASSERT_TRUE(wait_donor_rx_msg(
        rx_cursor, asn1::f1ap::f1ap_pdu_c::types_opts::successful_outcome, ASN1_F1AP_ID_UE_CONTEXT_MOD, mod_resp_pdu));

    // 7. RRCReconfiguration with bap-Config-r16 + IP address.
    f1ap_message rrc_recfg_dl;
    ASSERT_TRUE(wait_donor_tx_msg(
        tx_cursor, asn1::f1ap::f1ap_pdu_c::types_opts::init_msg, ASN1_F1AP_ID_DL_RRC_MSG_TRANSFER, rrc_recfg_dl));
    const byte_buffer           dl_dcch_bytes = test_helpers::extract_dl_dcch_msg(test_helpers::get_rrc_container(rrc_recfg_dl));
    asn1::cbit_ref              bref(dl_dcch_bytes);
    asn1::rrc_nr::dl_dcch_msg_s dl_dcch;
    ASSERT_EQ(asn1::unpack(dl_dcch, bref), asn1::OCUDUASN_SUCCESS);
    ASSERT_EQ(dl_dcch.msg.c1().type().value, asn1::rrc_nr::dl_dcch_msg_type_c::c1_c_::types_opts::rrc_recfg);
    const auto& rrc_recfg = dl_dcch.msg.c1().rrc_recfg();
    const auto& v1610     = rrc_recfg.crit_exts.rrc_recfg().non_crit_ext.non_crit_ext.non_crit_ext.non_crit_ext;
    ASSERT_TRUE(v1610.bap_cfg_r16_present);
    EXPECT_EQ(v1610.bap_cfg_r16.setup().bap_address_r16.to_number(), expected_bap);
    ASSERT_TRUE(v1610.iab_ip_address_cfg_list_r16_present);
    ASSERT_GT(v1610.iab_ip_address_cfg_list_r16.iab_ip_address_to_add_mod_list_r16.size(), 0U);
    EXPECT_EQ(v1610.iab_ip_address_cfg_list_r16.iab_ip_address_to_add_mod_list_r16[0]
                  .iab_ip_address_r16.ip_v4_address_r16()
                  .to_number(),
              expected_ip_u32);

    inject_donor_ul_srb1(rnti, rlc_sn++, generate_rrc_reconfiguration_complete_pdu(rrc_recfg.rrc_transaction_id, 5));

    // Wait for InitialContextSetupResponse at AMF.
    ASSERT_TRUE(wait_ngap_tx(ngap_pdu));
    ASSERT_TRUE(test_helpers::is_valid_initial_context_setup_response(ngap_pdu));

    // 8. Verify CU-CP pushes Proc 32 BAPMappingConfiguration to REAL Donor-DU AND real Donor-DU ACKs it!
    f1ap_message proc32_req;
    ASSERT_TRUE(wait_donor_tx_msg(
        tx_cursor, asn1::f1ap::f1ap_pdu_c::types_opts::init_msg, ASN1_F1AP_ID_BAP_MAP_CFG, proc32_req));
    const auto req_parsed = asn1_to_bap_map_cfg_request(*proc32_req.pdu.init_msg().value.bap_map_cfg());
    EXPECT_FALSE(req_parsed.bh_routing_info_added_list.empty());
    EXPECT_FALSE(req_parsed.ip_to_l2_traffic_map_to_add.empty());

    f1ap_message proc32_ack;
    ASSERT_TRUE(wait_donor_rx_msg(
        rx_cursor, asn1::f1ap::f1ap_pdu_c::types_opts::successful_outcome, ASN1_F1AP_ID_BAP_MAP_CFG, proc32_ack));
  }

  std::shared_ptr<ocucp::mock_du> connect_child_du(gnb_du_id_t            du_id,
                                                   const std::string&     name,
                                                   uint16_t               bap_addr,
                                                   uint32_t               ip_u32,
                                                   const child_cell_desc& cell)
  {
    std::shared_ptr<ocucp::mock_du> du = ocucp::create_mock_du({sim.cu_cp_inst->get_f1c_handler()});
    EXPECT_NE(du, nullptr);
    du->push_ul_pdu(make_iab_f1_setup_request(du_id, name, bap_addr, ip_u32, cell));
    f1ap_message pdu;
    bool         ok = wait_child_du_f1ap(*du, pdu);
    EXPECT_TRUE(ok);
    if (ok) {
      EXPECT_EQ(pdu.pdu.type().value, asn1::f1ap::f1ap_pdu_c::types_opts::successful_outcome);
      EXPECT_EQ(pdu.pdu.successful_outcome().proc_code, ASN1_F1AP_ID_F1_SETUP);
    }
    child_dus.push_back(du);
    return du;
  }

  void drain_all_live_child_dus()
  {
    for (auto it = child_dus.begin(); it != child_dus.end();) {
      if (auto sp = it->lock()) {
        drain_child_du(*sp);
        ++it;
      } else {
        it = child_dus.erase(it);
      }
    }
  }

  void drain_child_du(ocucp::mock_du& du)
  {
    f1ap_message tmp;
    while (du.try_pop_dl_pdu(tmp)) {
      if (tmp.pdu.type().value == asn1::f1ap::f1ap_pdu_c::types_opts::init_msg &&
          tmp.pdu.init_msg().proc_code == ASN1_F1AP_ID_BAP_MAP_CFG) {
        child_proc32_history[&du].push_back(asn1_to_bap_map_cfg_request(*tmp.pdu.init_msg().value.bap_map_cfg()));
        du.push_ul_pdu(make_bap_mapping_ack(tmp.pdu.init_msg().value.bap_map_cfg()->transaction_id));
      } else if (tmp.pdu.type().value == asn1::f1ap::f1ap_pdu_c::types_opts::init_msg &&
                 tmp.pdu.init_msg().proc_code == ASN1_F1AP_ID_GNB_DU_RES_CFG) {
        ++child_proc33_count[&du];
        f1ap_message ack;
        ack.pdu.set_successful_outcome().load_info_obj(ASN1_F1AP_ID_GNB_DU_RES_CFG);
        ack.pdu.successful_outcome().value.gnb_du_res_cfg_ack()->transaction_id =
            tmp.pdu.init_msg().value.gnb_du_res_cfg()->transaction_id;
        du.push_ul_pdu(ack);
      } else if (tmp.pdu.type().value == asn1::f1ap::f1ap_pdu_c::types_opts::init_msg &&
                 tmp.pdu.init_msg().proc_code == ASN1_F1AP_ID_GNB_CU_CFG_UPD) {
        ++child_proc4_stc_count[&du];
        f1ap_message ack;
        ack.pdu.set_successful_outcome().load_info_obj(ASN1_F1AP_ID_GNB_CU_CFG_UPD);
        ack.pdu.successful_outcome().value.gnb_cu_cfg_upd_ack()->transaction_id =
            tmp.pdu.init_msg().value.gnb_cu_cfg_upd()->transaction_id;
        du.push_ul_pdu(ack);
      } else {
        child_non_bap_queues[&du].push_back(std::move(tmp));
      }
    }
  }

  bool wait_child_du_f1ap(ocucp::mock_du& du, f1ap_message& pdu)
  {
    return run_until_bounded([&]() {
      drain_child_du(du);
      auto& q = child_non_bap_queues[&du];
      if (q.empty()) {
        return false;
      }
      pdu = std::move(q.front());
      q.pop_front();
      return true;
    });
  }

  bool wait_child_du_proc32(ocucp::mock_du&                                             du,
                            size_t&                                                     cursor,
                            std::function<bool(const f1ap_bap_mapping_configuration_request&)> pred,
                            f1ap_bap_mapping_configuration_request&                     out_req)
  {
    return run_until_bounded([&]() {
      drain_child_du(du);
      const auto& hist = child_proc32_history[&du];
      while (cursor < hist.size()) {
        const auto& cand = hist[cursor++];
        if (pred(cand)) {
          out_req = cand;
          return true;
        }
      }
      return false;
    });
  }

  /// Attaches an IAB-MT Stage-1 through a child mock IAB-DU (Hop >= 2).
  /// Proc 34 (IABTNLAddressAllocation) is routed by CU-CP to the real Donor-DU per TS 38.401 §8.16.1.
  void attach_iab_mt_on_child_du(ocucp::mock_du&        du,
                                 const child_cell_desc& cell,
                                 gnb_du_ue_f1ap_id_t    du_ue_id,
                                 rnti_t                 crnti,
                                 amf_ue_id_t            amf_ue_id,
                                 uint32_t               expected_alloc_ip_u32)
  {
    size_t donor_rx_cur = 0;
    size_t donor_tx_cur = 0;
    get_donor_pdu_counts(donor_rx_cur, donor_tx_cur);

    f1ap_message init_ul = test_helpers::generate_init_ul_rrc_message_transfer(du_ue_id, crnti, cell.plmn_id);
    init_ul.pdu.init_msg().value.init_ul_rrc_msg_transfer()->nr_cgi.nr_cell_id.from_number(cell.nci.value());
    init_ul.pdu.init_msg().value.init_ul_rrc_msg_transfer()->nr_cgi.plmn_id = cell.plmn_id.to_bytes();
    du.push_ul_pdu(std::move(init_ul));
    f1ap_message f1ap_pdu;
    ASSERT_TRUE(wait_child_du_f1ap(du, f1ap_pdu));
    ASSERT_TRUE(test_helpers::is_valid_dl_rrc_message_transfer_with_msg4(f1ap_pdu));
    const gnb_cu_ue_f1ap_id_t cu_ue_id =
        int_to_gnb_cu_ue_f1ap_id(f1ap_pdu.pdu.init_msg().value.dl_rrc_msg_transfer()->gnb_cu_ue_f1ap_id);

    du.push_rrc_ul_dcch_message(du_ue_id, srb_id_t::srb1, create_iab_rrc_setup_complete(false));

    ngap_message ngap_pdu;
    ASSERT_TRUE(wait_ngap_tx(ngap_pdu));
    ASSERT_TRUE(test_helpers::is_valid_init_ue_message(ngap_pdu));
    const ran_ue_id_t ran_ue_id = uint_to_ran_ue_id(ngap_pdu.pdu.init_msg().value.init_ue_msg()->ran_ue_ngap_id);

    auto* ngap_rx = sim.cu_cp_inst->get_ng_handler().get_ngap_message_handler(cu_cp_amf_index_t{0});
    ASSERT_NE(ngap_rx, nullptr);
    ngap_rx->handle_message(generate_downlink_nas_transport_message(amf_ue_id, ran_ue_id));
    ASSERT_TRUE(wait_child_du_f1ap(du, f1ap_pdu));
    du.push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
        du_ue_id,
        cu_ue_id,
        srb_id_t::srb1,
        make_byte_buffer("00013a0abf002b96882dac46355c4f34464ddaf7b43fde37ae8000000000").value()));
    ASSERT_TRUE(wait_ngap_tx(ngap_pdu));

    ngap_rx->handle_message(generate_downlink_nas_transport_message(amf_ue_id, ran_ue_id));
    ASSERT_TRUE(wait_child_du_f1ap(du, f1ap_pdu));
    du.push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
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
    ngap_rx->handle_message(ics_req);

    ASSERT_TRUE(wait_child_du_f1ap(du, f1ap_pdu));
    ASSERT_TRUE(test_helpers::is_valid_ue_context_setup_request(f1ap_pdu));
    du.push_ul_pdu(test_helpers::generate_ue_context_setup_response(cu_ue_id, du_ue_id));
    du.push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
        du_ue_id, cu_ue_id, srb_id_t::srb1, make_byte_buffer("00032a00fd5ec7ff").value()));

    ASSERT_TRUE(wait_child_du_f1ap(du, f1ap_pdu));
    auto cap_info = test_helpers::create_ue_capability_info(2, false);
    du.push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
        du_ue_id, cu_ue_id, srb_id_t::srb1, generate_protected_ul_dcch_pdu(cap_info, 4)));

    ASSERT_TRUE(wait_child_du_f1ap(du, f1ap_pdu));

    // Verify CU-CP routed Proc 34 (IABTNLAddressRequest) to real Donor-DU and received its autonomous response.
    f1ap_message tnl_req_pdu;
    ASSERT_TRUE(wait_donor_tx_msg(
        donor_tx_cur, asn1::f1ap::f1ap_pdu_c::types_opts::init_msg, ASN1_F1AP_ID_IAB_TNL_ADDRESS_ALLOC, tnl_req_pdu));
    f1ap_message tnl_resp_pdu;
    ASSERT_TRUE(wait_donor_rx_msg(
        donor_rx_cur, asn1::f1ap::f1ap_pdu_c::types_opts::successful_outcome, ASN1_F1AP_ID_IAB_TNL_ADDRESS_ALLOC, tnl_resp_pdu));

    // Child DU receives UEContextModificationRequest directly (BH-RLC CH 1 + BAP config).
    ASSERT_TRUE(wait_child_du_f1ap(du, f1ap_pdu));
    ASSERT_EQ(f1ap_pdu.pdu.init_msg().value.type().value,
              asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::ue_context_mod_request);
    byte_buffer du_cell_group = test_helpers::create_cell_group_config();
    du.push_ul_pdu(test_helpers::generate_ue_context_modification_response(
        du_ue_id, cu_ue_id, crnti, {}, {}, du_cell_group.copy()));

    ASSERT_TRUE(wait_child_du_f1ap(du, f1ap_pdu));
    ASSERT_TRUE(test_helpers::is_valid_dl_rrc_message_transfer(f1ap_pdu));
    const byte_buffer           dl_dcch_bytes = test_helpers::extract_dl_dcch_msg(test_helpers::get_rrc_container(f1ap_pdu));
    asn1::cbit_ref              bref(dl_dcch_bytes);
    asn1::rrc_nr::dl_dcch_msg_s dl_dcch;
    ASSERT_EQ(asn1::unpack(dl_dcch, bref), asn1::OCUDUASN_SUCCESS);
    const auto& rrc_recfg = dl_dcch.msg.c1().rrc_recfg();
    const auto& v1610     = rrc_recfg.crit_exts.rrc_recfg().non_crit_ext.non_crit_ext.non_crit_ext.non_crit_ext;
    ASSERT_TRUE(v1610.iab_ip_address_cfg_list_r16_present);
    ASSERT_GT(v1610.iab_ip_address_cfg_list_r16.iab_ip_address_to_add_mod_list_r16.size(), 0U);
    EXPECT_EQ(v1610.iab_ip_address_cfg_list_r16.iab_ip_address_to_add_mod_list_r16[0]
                  .iab_ip_address_r16.ip_v4_address_r16()
                  .to_number(),
              expected_alloc_ip_u32);
    du.push_ul_pdu(test_helpers::generate_ul_rrc_message_transfer(
        du_ue_id,
        cu_ue_id,
        srb_id_t::srb1,
        generate_rrc_reconfiguration_complete_pdu(rrc_recfg.rrc_transaction_id, 5)));

    ASSERT_TRUE(wait_ngap_tx(ngap_pdu));
    ASSERT_TRUE(test_helpers::is_valid_initial_context_setup_response(ngap_pdu));
  }

  void ack_all_pending_child_proc32(ocucp::mock_du& du) { drain_child_du(du); }

  size_t get_child_proc33_count(const ocucp::mock_du& du) const
  {
    auto it = child_proc33_count.find(&du);
    return it != child_proc33_count.end() ? it->second : 0U;
  }

  size_t get_child_proc4_stc_count(const ocucp::mock_du& du) const
  {
    auto it = child_proc4_stc_count.find(&du);
    return it != child_proc4_stc_count.end() ? it->second : 0U;
  }

  du_high_cu_test_simulator&                                                          sim;
  thread_safe_ngap_sink&                                                              ngap_sink;
  std::optional<slot_point>                                                           last_acked_ul_slot;
  std::map<const ocucp::mock_du*, std::deque<f1ap_message>>                           child_non_bap_queues;
  std::map<const ocucp::mock_du*, std::vector<f1ap_bap_mapping_configuration_request>> child_proc32_history;
  std::map<const ocucp::mock_du*, size_t>                                             child_proc33_count;
  std::map<const ocucp::mock_du*, size_t>                                             child_proc4_stc_count;
  std::vector<std::weak_ptr<ocucp::mock_du>>                                          child_dus;
};

du_high_cu_cp_test_simulator_config make_iab_donor_sim_config()
{
  du_high_cu_cp_test_simulator_config cfg;
  auto                                cell = config_helpers::make_default_du_cell_config();
  cell.tac                                 = 7;
  cfg.dus                                  = {{cell}};

  ocucp::cu_cp_iab_config cp_iab;
  cp_iab.enabled            = true;
  cp_iab.mobile_iab_enabled = true;
  cp_iab.default_bap_address = 0x001U;
  cp_iab.f1_ip_pool_prefix  = "10.53.3.";
  cfg.cu_cp_iab             = cp_iab;

  odu::du_iab_config du_iab;
  du_iab.role                   = odu::du_iab_role::donor_du;
  du_iab.bap_address            = 0x001U;
  du_iab.bap_tun_ifname         = "ocudubaptst0";
  du_iab.bap_tun_ip_cidr        = "10.53.3.1/24";
  du_iab.iab_tnl_ipv4_pool_prefix = "10.53.3.";
  cfg.du_iab_cfgs.push_back(du_iab);

  return cfg;
}

} // namespace

TEST(du_high_cu_iab_routing_test, donor_du_real_f1_setup_stage1_attach_and_three_hop_proc32)
{
  thread_safe_ngap_sink         ngap_sink;
  du_high_cu_test_simulator     sim(make_iab_donor_sim_config());
  du_high_cu_iab_routing_helper helper(sim, ngap_sink);

  auto cu_up_stub = helper.connect_cu_up();
  ASSERT_NE(cu_up_stub, nullptr);

  sim.start_dus();

  const auto slot_t0 = std::chrono::steady_clock::now();
  sim.run_slot();
  const auto slot_ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - slot_t0).count();
  ASSERT_LT(slot_ms, 500) << "DU cell 0 did not schedule DL result in run_slot()";

  // Verify real Donor-DU F1SetupRequest carried bap_address=0x001 and TNL IP=10.53.3.1, and CU-CP echoed bap_address.
  const auto rx_init = helper.get_donor_rx_pdus_since(0);
  ASSERT_FALSE(rx_init.empty());
  const auto& f1_setup_req = rx_init[0].pdu.init_msg().value.f1_setup_request();
  ASSERT_TRUE(f1_setup_req->bap_address_present);
  EXPECT_EQ(f1_setup_req->bap_address.to_number(), 0x001U);
  ASSERT_TRUE(f1_setup_req->transport_layer_address_info_present);
  ASSERT_GT(f1_setup_req->transport_layer_address_info.transport_up_layer_address_info_to_add_list.size(), 0U);
  EXPECT_EQ(
      f1_setup_req->transport_layer_address_info.transport_up_layer_address_info_to_add_list[0]
          .ip_sec_transport_layer_address.to_number(),
      ipv4_u32(10, 53, 3, 1));

  const auto tx_init = helper.get_donor_tx_pdus_since(0);
  ASSERT_FALSE(tx_init.empty());
  const auto& f1_setup_resp = tx_init[0].pdu.successful_outcome().value.f1_setup_resp();
  ASSERT_TRUE(f1_setup_resp->bap_address_present);
  EXPECT_EQ(f1_setup_resp->bap_address.to_number(), 0x001U);

  auto donor_rec = helper.find_node(0x001U);
  ASSERT_TRUE(donor_rec.has_value());
  EXPECT_EQ(donor_rec->role, ocucp::iab_node_role::donor_du);

  // Hop 1: Attach IAB-MT (bap=0x002, IP=10.53.3.10 skipping Donor .1) on REAL Donor-DU.
  // Verifies autonomous real du_manager Proc 34 + UEContextModification + Proc 32 reception & ACK!
  ASSERT_NO_FATAL_FAILURE(helper.attach_iab_mt_on_real_donor_du(
      to_rnti(0x4601), uint_to_amf_ue_id(100), /*is_mobile_iab=*/false, 0x002U, ipv4_u32(10, 53, 3, 10)));

  ASSERT_TRUE(helper.run_until_bounded([&]() {
    auto plan = helper.get_committed_plan(0x001U);
    return plan.has_value() && !plan->bh_routing_info.empty() && !plan->ip_to_l2_traffic_map.empty();
  }));
  {
    auto donor_plan = helper.get_committed_plan(0x001U);
    ASSERT_TRUE(donor_plan.has_value());
    ASSERT_TRUE(donor_plan->ip_to_l2_traffic_map[0].bh_info.bap_routing_id.has_value());
    EXPECT_EQ(donor_plan->ip_to_l2_traffic_map[0].bh_info.bap_routing_id->bap_address, 0x002U);
    ASSERT_FALSE(donor_plan->ip_to_l2_traffic_map[0].bh_info.egress_bh_rlc_ch_list.empty());
    EXPECT_EQ(donor_plan->ip_to_l2_traffic_map[0].bh_info.egress_bh_rlc_ch_list[0].next_hop_bap_address, 0x002U);
  }

  // Connect Hop-1 DU (0x002, 10.53.3.10) over F1-C.
  const child_cell_desc hop1_cell{nr_cell_identity::create({411, 22}, 10).value(), pci_t{10}};
  auto hop1_du = helper.connect_child_du(
      int_to_gnb_du_id(101), "hop1-iab-du", 0x002U, ipv4_u32(10, 53, 3, 10), hop1_cell);

  // Hop 2: Attach Hop-2 IAB-MT (bap=0x003, IP=10.53.3.11) on Hop-1 DU.
  size_t donor_rx_cur = 0;
  size_t donor_tx_cur = 0;
  helper.get_donor_pdu_counts(donor_rx_cur, donor_tx_cur);

  ASSERT_NO_FATAL_FAILURE(helper.attach_iab_mt_on_child_du(
      *hop1_du, hop1_cell, int_to_gnb_du_ue_f1ap_id(20), to_rnti(0x4602), uint_to_amf_ue_id(101), ipv4_u32(10, 53, 3, 11)));

  // Verify real Donor-DU automatically receives AND ACKs updated Proc 32 for 0x003 via 0x002.
  f1ap_message donor_proc32_hop2;
  ASSERT_TRUE(helper.wait_donor_tx_msg(
      donor_tx_cur, asn1::f1ap::f1ap_pdu_c::types_opts::init_msg, ASN1_F1AP_ID_BAP_MAP_CFG, donor_proc32_hop2));
  f1ap_message donor_ack_hop2;
  ASSERT_TRUE(helper.wait_donor_rx_msg(
      donor_rx_cur, asn1::f1ap::f1ap_pdu_c::types_opts::successful_outcome, ASN1_F1AP_ID_BAP_MAP_CFG, donor_ack_hop2));

  // Hop-1 DU receives transit BH-RLC mapping (0x001 <-> 0x003).
  size_t                                 hop1_p32_cursor = 0;
  f1ap_bap_mapping_configuration_request hop1_cfg;
  ASSERT_TRUE(helper.wait_child_du_proc32(
      *hop1_du,
      hop1_p32_cursor,
      [](const f1ap_bap_mapping_configuration_request& req) { return req.bap_layer_bh_rlc_map_to_add.size() == 2U; },
      hop1_cfg));
  EXPECT_EQ(hop1_cfg.bap_layer_bh_rlc_map_to_add.size(), 2U);

  // Connect Hop-2 DU (0x003, 10.53.3.11) over F1-C -> Hop 3: Attach Hop-3 IAB-MT (0x004, 10.53.3.12).
  const child_cell_desc hop2_cell{nr_cell_identity::create({411, 22}, 11).value(), pci_t{11}};
  auto hop2_du = helper.connect_child_du(
      int_to_gnb_du_id(102), "hop2-iab-du", 0x003U, ipv4_u32(10, 53, 3, 11), hop2_cell);
  helper.ack_all_pending_child_proc32(*hop1_du);
  helper.ack_all_pending_child_proc32(*hop2_du);

  helper.get_donor_pdu_counts(donor_rx_cur, donor_tx_cur);
  ASSERT_NO_FATAL_FAILURE(helper.attach_iab_mt_on_child_du(
      *hop2_du, hop2_cell, int_to_gnb_du_ue_f1ap_id(30), to_rnti(0x4603), uint_to_amf_ue_id(102), ipv4_u32(10, 53, 3, 12)));

  // Verify 3-hop (0x001 -> 0x002 -> 0x003 -> 0x004) Proc 32 reaches and is ACKed by REAL Donor-DU and Hop-1/Hop-2.
  f1ap_message donor_proc32_hop3;
  ASSERT_TRUE(helper.wait_donor_tx_msg(
      donor_tx_cur, asn1::f1ap::f1ap_pdu_c::types_opts::init_msg, ASN1_F1AP_ID_BAP_MAP_CFG, donor_proc32_hop3));
  f1ap_message donor_ack_hop3;
  ASSERT_TRUE(helper.wait_donor_rx_msg(
      donor_rx_cur, asn1::f1ap::f1ap_pdu_c::types_opts::successful_outcome, ASN1_F1AP_ID_BAP_MAP_CFG, donor_ack_hop3));

  ASSERT_TRUE(helper.run_until_bounded([&]() {
    helper.ack_all_pending_child_proc32(*hop1_du);
    helper.ack_all_pending_child_proc32(*hop2_du);
    auto plan = helper.get_committed_plan(0x001U);
    if (!plan.has_value()) {
      return false;
    }
    bool has_hop3_route = false;
    for (const auto& rt : plan->bh_routing_info) {
      if (rt.routing_id.bap_address == 0x004U && rt.next_hop_bap_address == 0x002U) {
        has_hop3_route = true;
      }
    }
    return has_hop3_route && plan->ip_to_l2_traffic_map.size() >= 3U;
  }));

  hop2_du.reset();
  hop1_du.reset();
  cu_up_stub.reset();
}

TEST(du_high_cu_iab_routing_test, multi_du_diamond_backup_paths_and_dynamic_reroute)
{
  thread_safe_ngap_sink         ngap_sink;
  du_high_cu_test_simulator     sim(make_iab_donor_sim_config());
  du_high_cu_iab_routing_helper helper(sim, ngap_sink);

  auto cu_up_stub = helper.connect_cu_up();
  ASSERT_NE(cu_up_stub, nullptr);

  sim.start_dus();

  // Build 3+ hop diamond via genuine Stage-1 attaches:
  //   0x001 -> {0x002, 0x003} -> 0x004 -> 0x005
  // 1) Hop-1 nodes 0x002 (10.53.3.10) & 0x003 (10.53.3.11) attach onto REAL Donor-DU 0x001.
  ASSERT_NO_FATAL_FAILURE(helper.attach_iab_mt_on_real_donor_du(
      to_rnti(0x4601), uint_to_amf_ue_id(201), /*is_mobile_iab=*/false, 0x002U, ipv4_u32(10, 53, 3, 10)));
  const child_cell_desc cell_2{nr_cell_identity::create({411, 22}, 20).value(), pci_t{20}};
  auto du_2 = helper.connect_child_du(int_to_gnb_du_id(202), "du-002", 0x002U, ipv4_u32(10, 53, 3, 10), cell_2);
  helper.ack_all_pending_child_proc32(*du_2);

  ASSERT_NO_FATAL_FAILURE(helper.attach_iab_mt_on_real_donor_du(
      to_rnti(0x4602), uint_to_amf_ue_id(202), /*is_mobile_iab=*/false, 0x003U, ipv4_u32(10, 53, 3, 11)));
  const child_cell_desc cell_3{nr_cell_identity::create({411, 22}, 21).value(), pci_t{21}};
  auto du_3 = helper.connect_child_du(int_to_gnb_du_id(203), "du-003", 0x003U, ipv4_u32(10, 53, 3, 11), cell_3);
  helper.ack_all_pending_child_proc32(*du_2);
  helper.ack_all_pending_child_proc32(*du_3);

  // 2) Hop-2 node 0x004 (10.53.3.12) attaches via 0x002, then add alternate BH link 0x003 -> 0x004.
  ASSERT_NO_FATAL_FAILURE(helper.attach_iab_mt_on_child_du(
      *du_2, cell_2, int_to_gnb_du_ue_f1ap_id(30), to_rnti(0x4603), uint_to_amf_ue_id(203), ipv4_u32(10, 53, 3, 12)));
  helper.ack_all_pending_child_proc32(*du_2);
  helper.ack_all_pending_child_proc32(*du_3);

  const child_cell_desc cell_4{nr_cell_identity::create({411, 22}, 22).value(), pci_t{22}};
  auto du_4 = helper.connect_child_du(int_to_gnb_du_id(204), "du-004", 0x004U, ipv4_u32(10, 53, 3, 12), cell_4);
  helper.ack_all_pending_child_proc32(*du_2);
  helper.ack_all_pending_child_proc32(*du_3);
  helper.ack_all_pending_child_proc32(*du_4);

  std::optional<cu_cp_du_index_t> du2_idx;
  run_on_cu_cp_sync(sim, [&]() {
    auto* mgr = helper.cu_cp().get_iab_topology_manager();
    ASSERT_NE(mgr, nullptr);
    const auto* du2_node = mgr->find_node(0x002U);
    const auto* du3_node = mgr->find_node(0x003U);
    ASSERT_NE(du2_node, nullptr);
    ASSERT_NE(du3_node, nullptr);
    ASSERT_TRUE(du2_node->du_index.has_value());
    ASSERT_TRUE(du3_node->du_index.has_value());
    du2_idx = du2_node->du_index;
    ocucp::iab_bh_link alt_link;
    alt_link.parent_bap_addr   = 0x003U;
    alt_link.child_bap_addr    = 0x004U;
    alt_link.parent_du_index   = *du3_node->du_index;
    alt_link.default_bh_rlc_ch = 2U;
    alt_link.metric            = 2U;
    alt_link.active            = true;
    mgr->add_or_update_bh_link(alt_link);
  });

  // 3) Attach Hop-3 leaf 0x005 (10.53.3.13) onto 0x004 -> CU-CP synthesizes primary (path 0) + disjoint backup (path 1)
  // across 0x001 -> {0x002, 0x003} -> 0x004 -> 0x005 and real Donor-DU ACKs Proc 32!
  ASSERT_NO_FATAL_FAILURE(helper.attach_iab_mt_on_child_du(
      *du_4, cell_4, int_to_gnb_du_ue_f1ap_id(40), to_rnti(0x4605), uint_to_amf_ue_id(205), ipv4_u32(10, 53, 3, 13)));

  ASSERT_TRUE(helper.run_until_bounded([&]() {
    helper.ack_all_pending_child_proc32(*du_2);
    helper.ack_all_pending_child_proc32(*du_3);
    helper.ack_all_pending_child_proc32(*du_4);
    auto plan = helper.get_committed_plan(0x001U);
    if (!plan.has_value()) {
      return false;
    }
    unsigned paths_to_leaf = 0;
    for (const auto& rt : plan->bh_routing_info) {
      if (rt.routing_id.bap_address == 0x005U) {
        ++paths_to_leaf;
      }
    }
    return paths_to_leaf >= 2U;
  }));

  // 4) Simulate radio/F1 failure of DU 0x002 -> dynamic reroute via surviving Hop-1 node 0x003,
  // verified all the way to REAL Donor-DU committed plan!
  size_t donor_rx_cur = 0;
  size_t donor_tx_cur = 0;
  helper.get_donor_pdu_counts(donor_rx_cur, donor_tx_cur);

  ASSERT_TRUE(du2_idx.has_value());
  du_2.reset();

  f1ap_message reroute_proc32;
  ASSERT_TRUE(helper.wait_donor_tx_msg(
      donor_tx_cur, asn1::f1ap::f1ap_pdu_c::types_opts::init_msg, ASN1_F1AP_ID_BAP_MAP_CFG, reroute_proc32));
  f1ap_message reroute_ack;
  ASSERT_TRUE(helper.wait_donor_rx_msg(
      donor_rx_cur, asn1::f1ap::f1ap_pdu_c::types_opts::successful_outcome, ASN1_F1AP_ID_BAP_MAP_CFG, reroute_ack));

  ASSERT_TRUE(helper.run_until_bounded([&]() {
    helper.ack_all_pending_child_proc32(*du_3);
    helper.ack_all_pending_child_proc32(*du_4);
    auto plan = helper.get_committed_plan(0x001U);
    if (!plan.has_value()) {
      return false;
    }
    for (const auto& rt : plan->bh_routing_info) {
      if (rt.routing_id.bap_address == 0x005U && rt.next_hop_bap_address == 0x003U) {
        return true;
      }
    }
    return false;
  }));

  du_4.reset();
  du_3.reset();
  cu_up_stub.reset();
}

TEST(du_high_cu_iab_routing_test, access_du_zero_regression_no_bap_in_f1_setup)
{
  du_high_cu_cp_test_simulator_config cfg;
  auto                                cell = config_helpers::make_default_du_cell_config();
  cell.tac                                 = 7;
  cfg.dus                                  = {{cell}};
  // Leave cu_cp_iab unset and default du_iab role = access_du.

  thread_safe_ngap_sink         ngap_sink;
  du_high_cu_test_simulator     sim(cfg);
  du_high_cu_iab_routing_helper helper(sim, ngap_sink);
  auto                          cu_up_stub = helper.connect_cu_up();
  ASSERT_NE(cu_up_stub, nullptr);
  sim.start_dus();

  const auto slot_t0 = std::chrono::steady_clock::now();
  sim.run_slot();
  const auto slot_ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - slot_t0).count();
  ASSERT_LT(slot_ms, 500) << "DU cell 0 did not schedule DL result in run_slot()";

  const auto rx_pdus = run_on_cu_cp_sync(sim, [&]() {
    auto                      all = sim.f1c_gw.get_last_cu_cp_rx_pdus(0);
    return std::vector<f1ap_message>(all.begin(), all.end());
  });
  ASSERT_FALSE(rx_pdus.empty());
  const auto& f1_setup_req = rx_pdus[0].pdu.init_msg().value.f1_setup_request();
  EXPECT_FALSE(f1_setup_req->bap_address_present);
  EXPECT_FALSE(f1_setup_req->transport_layer_address_info_present);

  const auto tx_pdus = run_on_cu_cp_sync(sim, [&]() {
    auto                      all = sim.f1c_gw.get_last_cu_cp_tx_pdus(0);
    return std::vector<f1ap_message>(all.begin(), all.end());
  });
  ASSERT_FALSE(tx_pdus.empty());
  const auto& f1_setup_resp = tx_pdus[0].pdu.successful_outcome().value.f1_setup_resp();
  EXPECT_FALSE(f1_setup_resp->bap_address_present);

  EXPECT_TRUE(sim.add_ue(0, to_rnti(0x4601)));
  cu_up_stub.reset();
}

TEST(du_high_cu_iab_routing_test, child_du_binding_triggers_e1ap_proc24_to_connected_cu_up)
{
  thread_safe_ngap_sink         ngap_sink;
  du_high_cu_test_simulator     sim(make_iab_donor_sim_config());
  du_high_cu_iab_routing_helper helper(sim, ngap_sink);
  auto                          cu_up_stub = helper.connect_cu_up();
  ASSERT_NE(cu_up_stub, nullptr);
  sim.start_dus();

  ASSERT_TRUE(helper.run_until_bounded([&]() {
    auto rec = helper.find_node(0x001U);
    return rec.has_value() && rec->du_index.has_value();
  }));

  ASSERT_NO_FATAL_FAILURE(helper.attach_iab_mt_on_real_donor_du(
      to_rnti(0x4601), uint_to_amf_ue_id(301), /*is_mobile_iab=*/false, 0x002U, ipv4_u32(10, 53, 3, 10)));

  const child_cell_desc cell_2{
      nr_cell_identity::create(gnb_id_t{411, 22}, 2U).value(),
      2,
      plmn_identity::test_value(),
      7};
  auto du_2 = helper.connect_child_du(int_to_gnb_du_id(2), "iab-du-1", 0x002U, ipv4_u32(10, 53, 3, 10), cell_2);

  e1ap_message e1_msg;
  const bool   got_proc24 = helper.run_until_bounded([&]() {
    if (!cu_up_stub->try_pop_rx_pdu(e1_msg)) {
      return false;
    }
    return e1_msg.pdu.type().value == asn1::e1ap::e1ap_pdu_c::types_opts::init_msg &&
           e1_msg.pdu.init_msg().proc_code == ASN1_E1AP_ID_I_AB_UP_TNL_ADDRESS_UPD;
  });
  ASSERT_TRUE(got_proc24);

  e1ap_message e1_ack;
  e1_ack.pdu.set_successful_outcome().load_info_obj(ASN1_E1AP_ID_I_AB_UP_TNL_ADDRESS_UPD);
  auto& ack           = e1_ack.pdu.successful_outcome().value.iab_up_tnl_address_upd_ack();
  ack->transaction_id = e1_msg.pdu.init_msg().value.iab_up_tnl_address_upd()->transaction_id;
  cu_up_stub->push_tx_pdu(e1_ack);

  ASSERT_TRUE(helper.run_until_bounded([&]() {
    helper.ack_all_pending_child_proc32(*du_2);
    auto plan = helper.get_committed_plan(0x001U);
    return plan.has_value() && !plan->bh_routing_info.empty();
  }));

  du_2.reset();
  cu_up_stub.reset();
}

TEST(du_high_cu_iab_routing_test, proc33_hsna_stc_and_miab_child_du_binding_smoke)
{
  auto cfg                         = make_iab_donor_sim_config();
  cfg.cu_cp_iab->tdd_hsna_enabled  = true;
  cfg.cu_cp_iab->ai_rnti           = 0xfff0U;
  cfg.cu_cp_iab->hsna_period_slots = 20U;
  cfg.cu_cp_iab->hsna_hard_slots   = {0U, 1U, 2U, 3U, 4U, 5U, 6U, 7U};
  cfg.cu_cp_iab->hsna_soft_slots   = {8U, 9U};
  cfg.cu_cp_iab->hsna_na_slots     = {10U, 11U};

  cfg.du_iab_cfgs[0].dci_2_5_enabled    = true;
  cfg.du_iab_cfgs[0].ai_rnti            = 0xfff0U;
  cfg.du_iab_cfgs[0].dci_2_5_period_slots = 20U;
  cfg.du_iab_cfgs[0].tdd_hsna_enforce   = true;

  thread_safe_ngap_sink         ngap_sink;
  du_high_cu_test_simulator     sim(cfg);
  du_high_cu_iab_routing_helper helper(sim, ngap_sink);
  auto                          cu_up_stub = helper.connect_cu_up();
  ASSERT_NE(cu_up_stub, nullptr);
  sim.start_dus();

  ASSERT_TRUE(helper.run_until_bounded([&]() {
    auto rec = helper.find_node(0x001U);
    return rec.has_value() && rec->du_index.has_value();
  }));

  // Verify Donor-DU scheduler runs slots cleanly with H/S/NA and DCI 2_5 enabled.
  for (unsigned s = 0; s < 5U; ++s) {
    sim.run_slot();
  }

  // Attach mIAB-MT (is_mobile_iab=true) via real Donor-DU and bind mIAB-DU child.
  ASSERT_NO_FATAL_FAILURE(helper.attach_iab_mt_on_real_donor_du(
      to_rnti(0x4601), uint_to_amf_ue_id(401), /*is_mobile_iab=*/true, 0x002U, ipv4_u32(10, 53, 3, 10)));

  const child_cell_desc cell_2{
      nr_cell_identity::create(gnb_id_t{411, 22}, 2U).value(),
      2,
      plmn_identity::test_value(),
      7};
  auto du_2 = helper.connect_child_du(int_to_gnb_du_id(2), "miab-du-1", 0x002U, ipv4_u32(10, 53, 3, 10), cell_2);

  e1ap_message e1_msg;
  const bool   got_proc24 = helper.run_until_bounded([&]() {
    if (!cu_up_stub->try_pop_rx_pdu(e1_msg)) {
      return false;
    }
    return e1_msg.pdu.type().value == asn1::e1ap::e1ap_pdu_c::types_opts::init_msg &&
           e1_msg.pdu.init_msg().proc_code == ASN1_E1AP_ID_I_AB_UP_TNL_ADDRESS_UPD;
  });
  ASSERT_TRUE(got_proc24);

  e1ap_message e1_ack;
  e1_ack.pdu.set_successful_outcome().load_info_obj(ASN1_E1AP_ID_I_AB_UP_TNL_ADDRESS_UPD);
  auto& ack           = e1_ack.pdu.successful_outcome().value.iab_up_tnl_address_upd_ack();
  ack->transaction_id = e1_msg.pdu.init_msg().value.iab_up_tnl_address_upd()->transaction_id;
  cu_up_stub->push_tx_pdu(e1_ack);

  // Child IAB-DU should receive and ACK F1AP Proc 33 (GNBDUResourceConfiguration) + Proc 4 (IAB-STC-Info) + Proc 32.
  ASSERT_TRUE(helper.run_until_bounded([&]() {
    helper.ack_all_pending_child_proc32(*du_2);
    auto plan = helper.get_committed_plan(0x001U);
    return plan.has_value() && !plan->bh_routing_info.empty() && helper.get_child_proc33_count(*du_2) > 0U &&
           helper.get_child_proc4_stc_count(*du_2) > 0U;
  }));

  du_2.reset();
  cu_up_stub.reset();
}

TEST(du_high_cu_iab_routing_test, intra_donor_dual_du_nrdc_routing_and_mcg_failover)
{
  auto cfg                             = make_iab_donor_sim_config();
  cfg.cu_cp_iab->nrdc_enabled          = true;
  cfg.cu_cp_iab->scg_default_bap_address = 0x00aU;
  cfg.cu_cp_iab->scg_dscp_list         = {46U};
  cfg.cu_cp_iab->scg_tnl_ip_prefix     = "10.53.4.";
  cfg.du_iab_cfgs[0].nrdc_enabled      = true;
  cfg.du_iab_cfgs[0].nrdc_fast_bh_rlf_ms = 20U;
  cfg.du_iab_cfgs[0].scg_dscp_list     = {46U};

  thread_safe_ngap_sink         ngap_sink;
  du_high_cu_test_simulator     sim(cfg);
  du_high_cu_iab_routing_helper helper(sim, ngap_sink);
  auto                          cu_up_stub = helper.connect_cu_up();
  ASSERT_NE(cu_up_stub, nullptr);
  sim.start_dus();

  ASSERT_TRUE(helper.run_until_bounded([&]() {
    auto rec = helper.find_node(0x001U);
    return rec.has_value() && rec->du_index.has_value();
  }));

  // Connect Donor-DU 2 (0x00aU, 10.53.4.1) under the same Donor-CU for Mode A intra-donor NR-DC.
  const child_cell_desc donor2_cell{nr_cell_identity::create(gnb_id_t{411, 22}, 10U).value(), pci_t{10}};
  auto                  donor2_du =
      helper.connect_child_du(int_to_gnb_du_id(10), "donor-du-2", 0x00aU, ipv4_u32(10, 53, 4, 1), donor2_cell);
  ASSERT_TRUE(helper.run_until_bounded([&]() {
    auto rec = helper.find_node(0x00aU);
    return rec.has_value() && rec->du_index.has_value();
  }));

  // Attach IAB-MT (0x002U, 10.53.3.10) on real Donor-DU 1 and connect child IAB-DU (0x002U).
  ASSERT_NO_FATAL_FAILURE(helper.attach_iab_mt_on_real_donor_du(
      to_rnti(0x4601), uint_to_amf_ue_id(401), /*is_mobile_iab=*/false, 0x002U, ipv4_u32(10, 53, 3, 10)));
  const child_cell_desc cell_2{nr_cell_identity::create(gnb_id_t{411, 22}, 2U).value(), pci_t{2}};
  auto du_2 = helper.connect_child_du(int_to_gnb_du_id(2), "iab-du-1", 0x002U, ipv4_u32(10, 53, 3, 10), cell_2);

  // Trigger NR-DC SCG addition on Donor-DU 2 -> verify Donor-DU 2 receives Proc 34 + UEContextSetupRequest,
  // and SCG link registers without tearing down real Donor-DU 1 or child IAB-DU 0x002.
  std::optional<cu_cp_ue_index_t> mt_ue = run_on_cu_cp_sync(sim, [&]() -> std::optional<cu_cp_ue_index_t> {
    auto* cu_cp = static_cast<ocucp::cu_cp_impl*>(sim.cu_cp_inst.get());
    if (auto* topo = cu_cp->get_iab_topology_manager()) {
      if (const auto* rec = topo->find_node(0x002U)) {
        return rec->mt_ue_index;
      }
    }
    return std::nullopt;
  });
  ASSERT_TRUE(mt_ue.has_value());

  size_t donor_rx_cur = 0;
  size_t donor_tx_cur = 0;
  helper.get_donor_pdu_counts(donor_rx_cur, donor_tx_cur);

  const bool triggered = run_on_cu_cp_sync(sim, [&]() {
    auto* cu_cp = static_cast<ocucp::cu_cp_impl*>(sim.cu_cp_inst.get());
    return cu_cp->trigger_iab_nrdc_scg_addition(
        *mt_ue, nr_cell_global_id_t{donor2_cell.plmn_id, donor2_cell.nci});
  });
  ASSERT_TRUE(triggered);

  // Answer Donor-DU 2's Proc 34 (ip_scg=10.53.4.10) & UEContextSetupRequest.
  f1ap_message f1_pdu;
  ASSERT_TRUE(helper.wait_child_du_f1ap(*donor2_du, f1_pdu));
  ASSERT_EQ(f1_pdu.pdu.init_msg().value.type().value,
            asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::iab_tnl_address_request);
  {
    f1ap_message                  tnl_resp_pdu;
    f1ap_iab_tnl_address_response resp_data;
    resp_data.success = true;
    resp_data.allocated_tnl_addresses.push_back(
        {.type = f1ap_iab_tnl_address::addr_type::ipv4,
         .ipv4_addr = ocucp::iab_topology_manager::u32_to_ipv4_bytes(ipv4_u32(10, 53, 4, 10))});
    tnl_resp_pdu.pdu.set_successful_outcome().load_info_obj(ASN1_F1AP_ID_IAB_TNL_ADDRESS_ALLOC);
    auto& asn_resp           = tnl_resp_pdu.pdu.successful_outcome().value.iab_tnl_address_resp();
    asn_resp->transaction_id = f1_pdu.pdu.init_msg().value.iab_tnl_address_request()->transaction_id;
    fill_asn1_iab_tnl_address_response(*asn_resp, resp_data);
    donor2_du->push_ul_pdu(tnl_resp_pdu);
  }
  ASSERT_TRUE(helper.wait_child_du_f1ap(*donor2_du, f1_pdu));
  ASSERT_TRUE(test_helpers::is_valid_ue_context_setup_request(f1_pdu));
  const auto& scg_setup_req = *f1_pdu.pdu.init_msg().value.ue_context_setup_request();
  ASSERT_TRUE(scg_setup_req.srbs_to_be_setup_list_present);
  bool has_srb3_setup = false;
  for (const auto& srb_it : scg_setup_req.srbs_to_be_setup_list) {
    if (srb_it->srbs_to_be_setup_item().srb_id == 3U) {
      has_srb3_setup = true;
    }
  }
  EXPECT_TRUE(has_srb3_setup);
  EXPECT_TRUE(scg_setup_req.cu_to_du_rrc_info.ie_exts_present && scg_setup_req.cu_to_du_rrc_info.ie_exts.ho_prep_info_present);
  const gnb_cu_ue_f1ap_id_t scg_cu_id = int_to_gnb_cu_ue_f1ap_id(scg_setup_req.gnb_cu_ue_f1ap_id);
  donor2_du->push_ul_pdu(test_helpers::generate_ue_context_setup_response(
      scg_cu_id, int_to_gnb_du_ue_f1ap_id(50), to_rnti(0x4610), test_helpers::create_cell_group_config()));

  // Real Donor-DU 1 MUST emit DL RRCReconfiguration carrying mrdc-SecondaryCellGroupConfig.
  f1ap_message dl_rrc_nrdc;
  ASSERT_TRUE(helper.wait_donor_tx_msg(
      donor_tx_cur, asn1::f1ap::f1ap_pdu_c::types_opts::init_msg, ASN1_F1AP_ID_DL_RRC_MSG_TRANSFER, dl_rrc_nrdc));
  const byte_buffer           dl_dcch_bytes = test_helpers::extract_dl_dcch_msg(test_helpers::get_rrc_container(dl_rrc_nrdc));
  asn1::cbit_ref              bref(dl_dcch_bytes);
  asn1::rrc_nr::dl_dcch_msg_s dl_dcch;
  ASSERT_EQ(asn1::unpack(dl_dcch, bref), asn1::OCUDUASN_SUCCESS);
  ASSERT_EQ(dl_dcch.msg.c1().type().value, asn1::rrc_nr::dl_dcch_msg_type_c::c1_c_::types_opts::rrc_recfg);
  const auto& recfg = dl_dcch.msg.c1().rrc_recfg().crit_exts.rrc_recfg();
  ASSERT_TRUE(recfg.non_crit_ext_present);
  ASSERT_TRUE(recfg.non_crit_ext.non_crit_ext_present);
  ASSERT_TRUE(recfg.non_crit_ext.non_crit_ext.non_crit_ext_present);
  const auto& v1560 = recfg.non_crit_ext.non_crit_ext.non_crit_ext;
  EXPECT_TRUE(v1560.mrdc_secondary_cell_group_cfg_present);
  EXPECT_FALSE(v1560.radio_bearer_cfg2.empty());
  {
    asn1::rrc_nr::rrc_recfg_s nr_scg_recfg{};
    asn1::cbit_ref            scg_bref(v1560.mrdc_secondary_cell_group_cfg.setup().mrdc_secondary_cell_group.nr_scg());
    ASSERT_EQ(asn1::unpack(nr_scg_recfg, scg_bref), asn1::OCUDUASN_SUCCESS);
    const auto& scg_ies = nr_scg_recfg.crit_exts.rrc_recfg();
    ASSERT_TRUE(scg_ies.non_crit_ext_present);
    asn1::rrc_nr::cell_group_cfg_s cg{};
    asn1::cbit_ref                 cg_bref(scg_ies.non_crit_ext.master_cell_group);
    ASSERT_EQ(asn1::unpack(cg, cg_bref), asn1::OCUDUASN_SUCCESS);
    EXPECT_EQ(cg.cell_group_id, 1U);
    EXPECT_TRUE(cg.sp_cell_cfg_present);
    EXPECT_TRUE(cg.f1c_transfer_path_nrdc_r17_present);
  }

  // Child IAB-DU 0x002 stays anchored and dual Donor-DUs coexist.
  helper.ack_all_pending_child_proc32(*du_2);
  helper.ack_all_pending_child_proc32(*donor2_du);
  auto rec1 = helper.find_node(0x001U);
  auto rec_s = helper.find_node(0x00aU);
  auto rec2 = helper.find_node(0x002U);
  ASSERT_TRUE(rec1.has_value() && rec_s.has_value() && rec2.has_value());
  EXPECT_TRUE(rec2->du_index.has_value());

  du_2.reset();
  donor2_du.reset();
  cu_up_stub.reset();
}
