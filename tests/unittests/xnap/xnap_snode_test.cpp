// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "lib/xnap/procedures/xnap_snode_procedures.h"
#include "tests/unittests/xnap/xnap_test_helpers.h"
#include "tests/unittests/xnap/xnap_test_messages.h"
#include "ocudu/asn1/xnap/common.h"
#include "ocudu/asn1/xnap/xnap_pdu_contents.h"
#include "ocudu/support/async/async_test_utils.h"
#include <gtest/gtest.h>

using namespace ocudu;
using namespace ocucp;

namespace {

TEST(xnap_snode_asn1_test, procs_7_8_9_11_15_40_42_wire_roundtrips)
{
  auto pack_unpack = [](const xnap_message& tx_msg, xnap_message& rx_msg) {
    byte_buffer   buf{byte_buffer::fallback_allocation_tag{}};
    asn1::bit_ref bref(buf);
    ASSERT_EQ(asn1::pack(bref, tx_msg.pdu), asn1::OCUDUASN_SUCCESS);
    asn1::cbit_ref cbref(buf);
    ASSERT_EQ(asn1::unpack(rx_msg.pdu, cbref), asn1::OCUDUASN_SUCCESS);
  };

  // Proc 7: SNodeAdditionRequest + Ack + Reject (with exact s_ng_ra_nnode_security_key 256-bit IE).
  {
    const nr_cell_global_id_t   pcell_cgi{plmn_identity::test_value(), nr_cell_identity::create({411, 22}, 2).value()};
    xnap_snode_addition_request req{};
    req.m_ng_ran_node_ue_xnap_id           = 0x1234U;
    req.pcell_id                           = pcell_cgi;
    req.iab_node_ind                       = true;
    req.f1_terminating_iab_donor_ind       = true;
    req.requested_fast_mcg_recovery_via_srb3 = true;
    for (size_t i = 0; i < req.s_ng_ra_nnode_security_key.size(); ++i) {
      req.s_ng_ra_nnode_security_key[i] = static_cast<uint8_t>(0xA0U + i);
    }
    req.mn_to_sn_container = byte_buffer::create({0x01, 0x02, 0x03, 0x04}).value();
    req.pdu_sessions_to_be_added.push_back(xnap_snode_pdu_session_item{.pdu_session_id = 1});

    xnap_message tx{};
    tx.pdu.set_init_msg();
    tx.pdu.init_msg().load_info_obj(ASN1_XNAP_ID_S_NGRAN_NODE_ADDITION_PREP);
    snode_addition_request_to_asn1(*tx.pdu.init_msg().value.sn_ode_addition_request(), req);

    xnap_message rx{};
    pack_unpack(tx, rx);

    xnap_snode_addition_request dec_req{};
    asn1_to_snode_addition_request(dec_req, *rx.pdu.init_msg().value.sn_ode_addition_request());
    EXPECT_EQ(dec_req.m_ng_ran_node_ue_xnap_id, 0x1234U);
    ASSERT_TRUE(dec_req.pcell_id.has_value());
    EXPECT_EQ(*dec_req.pcell_id, pcell_cgi);
    EXPECT_EQ(dec_req.s_ng_ra_nnode_security_key, req.s_ng_ra_nnode_security_key);
    EXPECT_TRUE(dec_req.iab_node_ind);
    EXPECT_TRUE(dec_req.f1_terminating_iab_donor_ind);
    EXPECT_TRUE(dec_req.requested_fast_mcg_recovery_via_srb3);
    EXPECT_EQ(dec_req.mn_to_sn_container, req.mn_to_sn_container);
    ASSERT_EQ(dec_req.pdu_sessions_to_be_added.size(), 1U);
    EXPECT_EQ(dec_req.pdu_sessions_to_be_added[0].pdu_session_id, 1U);

    xnap_snode_addition_response ack{};
    ack.success                  = true;
    ack.m_ng_ran_node_ue_xnap_id = 0x1234U;
    ack.s_ng_ran_node_ue_xnap_id = 0x5678U;
    ack.sn_to_mn_container       = byte_buffer::create({0x10, 0x20, 0x30}).value();
    ack.admitted_pdu_session_ids.push_back(1);

    xnap_message tx_ack{};
    snode_addition_response_to_asn1(tx_ack, req, ack);
    xnap_message rx_ack{};
    pack_unpack(tx_ack, rx_ack);

    xnap_snode_addition_response dec_ack{};
    asn1_to_snode_addition_response(dec_ack, *rx_ack.pdu.successful_outcome().value.sn_ode_addition_request_ack());
    EXPECT_TRUE(dec_ack.success);
    EXPECT_EQ(dec_ack.m_ng_ran_node_ue_xnap_id, 0x1234U);
    EXPECT_EQ(dec_ack.s_ng_ran_node_ue_xnap_id, 0x5678U);
    EXPECT_EQ(dec_ack.sn_to_mn_container, ack.sn_to_mn_container);
    EXPECT_EQ(dec_ack.admitted_pdu_session_ids, (std::vector<uint16_t>{1}));

    xnap_snode_addition_response rej{};
    rej.success                  = false;
    rej.m_ng_ran_node_ue_xnap_id = 0x1234U;
    rej.cause                    = xnap_cause_radio_network_t::unspecified;
    xnap_message tx_rej{};
    snode_addition_response_to_asn1(tx_rej, req, rej);
    xnap_message rx_rej{};
    pack_unpack(tx_rej, rx_rej);
    EXPECT_EQ(rx_rej.pdu.type().value, asn1::xnap::xnap_pdu_c::types_opts::unsuccessful_outcome);
  }

  // Proc 8: SNodeReconfigurationComplete.
  {
    xnap_snode_reconfig_complete msg{};
    msg.m_ng_ran_node_ue_xnap_id = 0x1234U;
    msg.s_ng_ran_node_ue_xnap_id = 0x5678U;
    msg.cfg_successfully_applied = true;
    msg.mn_to_sn_container       = byte_buffer::create({0xAA, 0xBB}).value();

    xnap_message tx{};
    tx.pdu.set_init_msg();
    tx.pdu.init_msg().load_info_obj(ASN1_XNAP_ID_S_NGRAN_NODE_RECFG_COMPLETION);
    snode_reconfig_complete_to_asn1(*tx.pdu.init_msg().value.sn_ode_recfg_complete(), msg);

    xnap_message rx{};
    pack_unpack(tx, rx);

    xnap_snode_reconfig_complete dec{};
    asn1_to_snode_reconfig_complete(dec, *rx.pdu.init_msg().value.sn_ode_recfg_complete());
    EXPECT_EQ(dec.m_ng_ran_node_ue_xnap_id, 0x1234U);
    EXPECT_EQ(dec.s_ng_ran_node_ue_xnap_id, 0x5678U);
    EXPECT_TRUE(dec.cfg_successfully_applied);
    EXPECT_EQ(dec.mn_to_sn_container, msg.mn_to_sn_container);
  }

  // Proc 9: SNodeModificationRequest & Ack.
  {
    xnap_snode_modification_request req{};
    req.m_ng_ran_node_ue_xnap_id = 0x1234U;
    req.s_ng_ran_node_ue_xnap_id = 0x5678U;
    req.mn_to_sn_container       = byte_buffer::create({0x55, 0x66}).value();

    xnap_message tx{};
    tx.pdu.set_init_msg();
    tx.pdu.init_msg().load_info_obj(ASN1_XNAP_ID_M_NGRAN_NODEINITIATED_S_NGRAN_NODE_MOD_PREP);
    snode_modification_request_to_asn1(*tx.pdu.init_msg().value.sn_ode_mod_request(), req);

    xnap_message rx{};
    pack_unpack(tx, rx);

    xnap_snode_modification_request dec{};
    asn1_to_snode_modification_request(dec, *rx.pdu.init_msg().value.sn_ode_mod_request());
    EXPECT_EQ(dec.m_ng_ran_node_ue_xnap_id, 0x1234U);
    EXPECT_EQ(dec.s_ng_ran_node_ue_xnap_id, 0x5678U);
    EXPECT_EQ(dec.mn_to_sn_container, req.mn_to_sn_container);

    xnap_snode_modification_response ack{};
    ack.success                  = true;
    ack.m_ng_ran_node_ue_xnap_id = 0x1234U;
    ack.s_ng_ran_node_ue_xnap_id = 0x5678U;
    ack.sn_to_mn_container       = byte_buffer::create({0x77}).value();
    xnap_message tx_ack{};
    snode_modification_response_to_asn1(tx_ack, req, ack);
    xnap_message rx_ack{};
    pack_unpack(tx_ack, rx_ack);
    xnap_snode_modification_response dec_ack{};
    asn1_to_snode_modification_response(dec_ack, *rx_ack.pdu.successful_outcome().value.sn_ode_mod_request_ack());
    EXPECT_TRUE(dec_ack.success);
    EXPECT_EQ(dec_ack.sn_to_mn_container, ack.sn_to_mn_container);
  }

  // Proc 11: SNodeReleaseRequest & Ack.
  {
    xnap_snode_release_request req{};
    req.m_ng_ran_node_ue_xnap_id = 0x1234U;
    req.s_ng_ran_node_ue_xnap_id = 0x5678U;
    req.cause                    = xnap_cause_radio_network_t::unspecified;

    xnap_message tx{};
    tx.pdu.set_init_msg();
    tx.pdu.init_msg().load_info_obj(ASN1_XNAP_ID_M_NGRAN_NODEINITIATED_S_NGRAN_NODE_RELEASE);
    snode_release_request_to_asn1(*tx.pdu.init_msg().value.sn_ode_release_request(), req);
    xnap_message rx{};
    pack_unpack(tx, rx);
    xnap_snode_release_request dec{};
    asn1_to_snode_release_request(dec, *rx.pdu.init_msg().value.sn_ode_release_request());
    EXPECT_EQ(dec.m_ng_ran_node_ue_xnap_id, 0x1234U);
    EXPECT_EQ(dec.s_ng_ran_node_ue_xnap_id, std::optional<uint64_t>{0x5678U});

    xnap_snode_release_response ack{};
    ack.success                  = true;
    ack.m_ng_ran_node_ue_xnap_id = 0x1234U;
    ack.s_ng_ran_node_ue_xnap_id = 0x5678U;
    xnap_message tx_ack{};
    snode_release_response_to_asn1(tx_ack, req, ack);
    xnap_message rx_ack{};
    pack_unpack(tx_ack, rx_ack);
    xnap_snode_release_response dec_ack{};
    asn1_to_snode_release_response(dec_ack, *rx_ack.pdu.successful_outcome().value.sn_ode_release_request_ack());
    EXPECT_TRUE(dec_ack.success);
  }

  // Proc 15: RRCTransfer (fast MCG recovery SN->MN and MN->SN).
  for (bool sn_to_mn : {true, false}) {
    xnap_rrc_transfer_msg msg{};
    msg.m_ng_ran_node_ue_xnap_id = 0x1234U;
    msg.s_ng_ran_node_ue_xnap_id = 0x5678U;
    msg.sn_to_mn                 = sn_to_mn;
    msg.rrc_container            = byte_buffer::create({0xDE, 0xAD, 0xBE, 0xEF}).value();

    xnap_message tx{};
    tx.pdu.set_init_msg();
    tx.pdu.init_msg().load_info_obj(ASN1_XNAP_ID_RRC_TRANSFER);
    rrc_transfer_to_asn1(*tx.pdu.init_msg().value.rrc_transfer(), msg);
    xnap_message rx{};
    pack_unpack(tx, rx);

    xnap_rrc_transfer_msg dec{};
    asn1_to_rrc_transfer(dec, *rx.pdu.init_msg().value.rrc_transfer());
    EXPECT_EQ(dec.m_ng_ran_node_ue_xnap_id, 0x1234U);
    EXPECT_EQ(dec.s_ng_ran_node_ue_xnap_id, 0x5678U);
    EXPECT_EQ(dec.sn_to_mn, sn_to_mn);
    EXPECT_EQ(dec.rrc_container, msg.rrc_container);
  }

  // Proc 40 & Proc 42: ScgFailureInformationReport & ScgFailureTransfer.
  {
    xnap_scg_failure_info_report rep{};
    rep.m_ng_ran_node_ue_xnap_id  = 0x1234U;
    rep.s_ng_ran_node_ue_xnap_id  = 0x5678U;
    rep.scg_fail_report_container = byte_buffer::create({0x01, 0x09}).value();
    xnap_message tx{};
    tx.pdu.set_init_msg();
    tx.pdu.init_msg().load_info_obj(ASN1_XNAP_ID_SCG_FAIL_INFO_REPORT);
    scg_failure_info_report_to_asn1(*tx.pdu.init_msg().value.scg_fail_info_report(), rep);
    xnap_message rx{};
    pack_unpack(tx, rx);
    xnap_scg_failure_info_report dec{};
    asn1_to_scg_failure_info_report(dec, *rx.pdu.init_msg().value.scg_fail_info_report());
    EXPECT_EQ(dec.m_ng_ran_node_ue_xnap_id, 0x1234U);
    EXPECT_EQ(dec.s_ng_ran_node_ue_xnap_id, 0x5678U);
    EXPECT_EQ(dec.scg_fail_report_container, rep.scg_fail_report_container);

    xnap_scg_failure_transfer trf{};
    trf.m_ng_ran_node_ue_xnap_id = 0x1234U;
    trf.s_ng_ran_node_ue_xnap_id = 0x5678U;
    xnap_message tx2{};
    tx2.pdu.set_init_msg();
    tx2.pdu.init_msg().load_info_obj(ASN1_XNAP_ID_SCG_FAIL_TRANSFER);
    scg_failure_transfer_to_asn1(*tx2.pdu.init_msg().value.scg_fail_transfer(), trf);
    xnap_message rx2{};
    pack_unpack(tx2, rx2);
    xnap_scg_failure_transfer dec2{};
    asn1_to_scg_failure_transfer(dec2, *rx2.pdu.init_msg().value.scg_fail_transfer());
    EXPECT_EQ(dec2.m_ng_ran_node_ue_xnap_id, 0x1234U);
    EXPECT_EQ(dec2.s_ng_ran_node_ue_xnap_id, 0x5678U);
  }
}

class xnap_snode_proc_test : public xnap_test
{
};

TEST_F(xnap_snode_proc_test, mn_to_sn_snode_addition_and_rrc_transfer_fast_mcg_recovery)
{
  const nr_cell_global_id_t peer_cgi{peer_plmn, nr_cell_identity::create(peer_gnb_id, 1).value()};
  std::array<cu_cp_served_cell_info, 1> peer_cells{generate_served_cell_info(pci_t{2}, peer_cgi, peer_tac)};
  ASSERT_TRUE(run_xn_setup(xnap_peer_cfg, peer_cells));

  const cu_cp_ue_index_t ue_idx = create_ue(to_rnti(0x4601));
  ASSERT_NE(ue_idx, cu_cp_ue_index_t::invalid);

  xnap_snode_addition_request add_req{};
  add_req.ue_index                           = ue_idx;
  add_req.m_ng_ran_node_ue_xnap_id           = 77U;
  add_req.pcell_id                           = peer_cgi;
  add_req.iab_node_ind                       = true;
  add_req.f1_terminating_iab_donor_ind       = true;
  add_req.requested_fast_mcg_recovery_via_srb3 = true;
  add_req.mn_to_sn_container                 = byte_buffer::create({0xAA, 0xBB}).value();

  async_task<xnap_snode_addition_response>         t = xnap->handle_snode_addition_request(add_req);
  lazy_task_launcher<xnap_snode_addition_response> launcher(t);
  EXPECT_FALSE(launcher.ready());
  EXPECT_EQ(get_last_message().pdu.init_msg().value.type().value,
            asn1::xnap::xnap_elem_procs_o::init_msg_c::types_opts::sn_ode_addition_request);

  // Inject SNodeAdditionRequestAcknowledge from peer SN.
  xnap_snode_addition_response sn_ack{};
  sn_ack.success                  = true;
  sn_ack.m_ng_ran_node_ue_xnap_id = 77U;
  sn_ack.s_ng_ran_node_ue_xnap_id = 88U;
  sn_ack.sn_to_mn_container       = byte_buffer::create({0xCC, 0xDD}).value();
  xnap_message ack_pdu{};
  snode_addition_response_to_asn1(ack_pdu, add_req, sn_ack);
  xnap->handle_message(ack_pdu);

  ASSERT_TRUE(launcher.ready());
  EXPECT_TRUE(launcher.result->success);
  EXPECT_EQ(launcher.result->s_ng_ran_node_ue_xnap_id, 88U);
  EXPECT_EQ(launcher.result->sn_to_mn_container, sn_ack.sn_to_mn_container);

  // Send Proc 8 SNodeReconfigurationComplete.
  xnap_snode_reconfig_complete comp{};
  comp.m_ng_ran_node_ue_xnap_id = 77U;
  comp.s_ng_ran_node_ue_xnap_id = 88U;
  comp.cfg_successfully_applied = true;
  xnap->handle_snode_reconfig_complete_required(comp);
  EXPECT_EQ(get_last_message().pdu.init_msg().value.type().value,
            asn1::xnap::xnap_elem_procs_o::init_msg_c::types_opts::sn_ode_recfg_complete);

  // Send Proc 15 RRCTransfer (MN -> SN fast MCG recovery DL RRC container).
  xnap_rrc_transfer_msg rrc_trf{};
  rrc_trf.m_ng_ran_node_ue_xnap_id = 77U;
  rrc_trf.s_ng_ran_node_ue_xnap_id = 88U;
  rrc_trf.sn_to_mn                 = false;
  rrc_trf.rrc_container            = byte_buffer::create({0x01, 0x02}).value();
  xnap->handle_rrc_transfer_required(rrc_trf);
  EXPECT_EQ(get_last_message().pdu.init_msg().value.type().value,
            asn1::xnap::xnap_elem_procs_o::init_msg_c::types_opts::rrc_transfer);

  // Inject Proc 15 RRCTransfer (SN -> MN UL MCGFailureInformation-r16) and verify reception without throwing.
  xnap_rrc_transfer_msg ul_trf{};
  ul_trf.m_ng_ran_node_ue_xnap_id = 77U;
  ul_trf.s_ng_ran_node_ue_xnap_id = 88U;
  ul_trf.sn_to_mn                 = true;
  ul_trf.rrc_container            = byte_buffer::create({0x99, 0x88}).value();
  xnap_message ul_trf_pdu{};
  ul_trf_pdu.pdu.set_init_msg();
  ul_trf_pdu.pdu.init_msg().load_info_obj(ASN1_XNAP_ID_RRC_TRANSFER);
  rrc_transfer_to_asn1(*ul_trf_pdu.pdu.init_msg().value.rrc_transfer(), ul_trf);
  xnap->handle_message(ul_trf_pdu);
}

} // namespace
