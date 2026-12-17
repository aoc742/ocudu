// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "lib/xnap/procedures/xn_handover_asn1_helpers.h"
#include "lib/xnap/procedures/xnap_iab_transport_migration_procedure.h"
#include "tests/unittests/rrc/rrc_ue_test_helpers.h"
#include "tests/unittests/xnap/xnap_test_helpers.h"
#include "tests/unittests/xnap/xnap_test_messages.h"
#include "ocudu/asn1/xnap/common.h"
#include "ocudu/asn1/xnap/xnap.h"
#include "ocudu/asn1/xnap/xnap_pdu_contents.h"
#include "ocudu/ran/nr_cgi.h"
#include "ocudu/support/async/async_test_utils.h"
#include <gtest/gtest.h>

using namespace ocudu;
using namespace ocucp;

TEST(xnap_iab_migration_asn1_test, proc44_45_46_roundtrips_and_handover_miab_ies)
{
  const nr_cell_global_id_t cgi_boundary{plmn_identity::test_value(), nr_cell_identity::create({411, 22}, 2).value()};
  const nr_cell_global_id_t cgi_parent{plmn_identity::test_value(), nr_cell_identity::create({412, 22}, 1).value()};

  // Proc 46 IABResourceCoordinationRequest & Response roundtrip.
  {
    xnap_iab_resource_coordination_request req{};
    req.f1_terminating_donor_ue_xnap_id     = 11;
    req.non_f1_terminating_donor_ue_xnap_id = 22;
    xnap_iab_cell_info bcell{};
    bcell.nr_cgi = cgi_boundary;
    f1ap_iab_du_cell_resource_cfg hsna{};
    hsna.nr_cgi                 = cgi_boundary;
    hsna.subcarrier_spacing_khz = 30;
    hsna.hsna_tx_periodicity    = f1ap_hsna_tx_periodicity::ms10;
    hsna.hsna_slot_cfg_list.push_back(
        f1ap_hsna_slot_cfg{f1ap_hsna_resource_type::hard, f1ap_hsna_resource_type::soft, f1ap_hsna_resource_type::not_available});
    bcell.hsna_cfg = hsna;
    req.boundary_node_cells.push_back(bcell);

    asn1::xnap::iab_res_coordination_request_ies_container asn1_req{};
    iab_res_coord_request_to_asn1(asn1_req, req);
    xnap_iab_resource_coordination_request dec_req{};
    asn1_to_iab_res_coord_request(dec_req, asn1_req);

    EXPECT_EQ(dec_req.f1_terminating_donor_ue_xnap_id, 11U);
    EXPECT_EQ(dec_req.non_f1_terminating_donor_ue_xnap_id, 22U);
    ASSERT_EQ(dec_req.boundary_node_cells.size(), 1U);
    EXPECT_EQ(dec_req.boundary_node_cells[0].nr_cgi, cgi_boundary);
    ASSERT_TRUE(dec_req.boundary_node_cells[0].hsna_cfg.has_value());
    EXPECT_EQ(dec_req.boundary_node_cells[0].hsna_cfg->hsna_slot_cfg_list.size(), 1U);

    xnap_iab_resource_coordination_response resp{};
    resp.success                            = true;
    resp.f1_terminating_donor_ue_xnap_id     = 11;
    resp.non_f1_terminating_donor_ue_xnap_id = 22;
    xnap_iab_cell_info pcell{};
    pcell.nr_cgi = cgi_parent;
    resp.parent_node_cells.push_back(pcell);

    asn1::xnap::iab_res_coordination_resp_ies_container asn1_resp{};
    iab_res_coord_response_to_asn1(asn1_resp, resp);
    xnap_iab_resource_coordination_response dec_resp{};
    asn1_to_iab_res_coord_response(dec_resp, asn1_resp);

    EXPECT_TRUE(dec_resp.success);
    ASSERT_EQ(dec_resp.parent_node_cells.size(), 1U);
    EXPECT_EQ(dec_resp.parent_node_cells[0].nr_cgi, cgi_parent);
  }

  // Proc 44 IABTransportMigrationManagementRequest & Response roundtrip.
  {
    xnap_iab_transport_migration_management_request req{};
    req.f1_terminating_donor_ue_xnap_id     = 101;
    req.non_f1_terminating_donor_ue_xnap_id = 202;
    req.miab_mt_bap_address                 = 0x002U;
    req.tnl_address_request                 = xnap_iab_tnl_addr_req{.num_ipv4_all = 1};
    xnap_iab_traffic_item t{};
    t.traffic_idx         = 1;
    t.profile.non_up_type = 0;
    t.f1_term_bh_info_list.push_back(
        {.bh_info_idx = 1, .dl_tnl_address = transport_layer_address::create_from_string("10.53.3.10")});
    req.traffic_to_be_added.push_back(std::move(t));

    asn1::xnap::iab_transport_migration_management_request_ies_container asn1_req{};
    iab_migration_mgmt_request_to_asn1(asn1_req, req);
    xnap_iab_transport_migration_management_request dec_req{};
    asn1_to_iab_migration_mgmt_request(dec_req, asn1_req);

    EXPECT_EQ(dec_req.f1_terminating_donor_ue_xnap_id, 101U);
    EXPECT_EQ(dec_req.non_f1_terminating_donor_ue_xnap_id, 202U);
    ASSERT_TRUE(dec_req.miab_mt_bap_address.has_value());
    EXPECT_EQ(*dec_req.miab_mt_bap_address, 0x002U);
    ASSERT_TRUE(dec_req.tnl_address_request.has_value());
    EXPECT_EQ(dec_req.tnl_address_request->num_ipv4_all, 1U);
    ASSERT_EQ(dec_req.traffic_to_be_added.size(), 1U);

    xnap_iab_transport_migration_management_response resp{};
    resp.success                            = true;
    resp.f1_terminating_donor_ue_xnap_id     = 101;
    resp.non_f1_terminating_donor_ue_xnap_id = 202;
    resp.allocated_tnl_addresses.push_back(xnap_iab_tnl_addr_item{
        .addr                           = transport_layer_address::create_from_string("10.53.4.10"),
        .usage                          = 3,
        .associated_donor_du_bap_address = 0x005U,
    });
    xnap_message wire_resp{};
    iab_migration_mgmt_response_to_asn1(wire_resp, req, resp);
    xnap_iab_transport_migration_management_response dec_resp{};
    asn1_to_iab_migration_mgmt_response(
        dec_resp, *wire_resp.pdu.successful_outcome().value.iab_transport_migration_management_resp());

    EXPECT_TRUE(dec_resp.success);
    ASSERT_EQ(dec_resp.allocated_tnl_addresses.size(), 1U);
    EXPECT_EQ(dec_resp.allocated_tnl_addresses[0].addr.to_string(), "10.53.4.10");
    EXPECT_EQ(dec_resp.allocated_tnl_addresses[0].associated_donor_du_bap_address, 0x005U);
  }

  // Proc 45 IABTransportMigrationModificationRequest & Response roundtrip.
  {
    xnap_iab_transport_migration_modification_request req{};
    req.f1_terminating_donor_ue_xnap_id     = 101;
    req.non_f1_terminating_donor_ue_xnap_id = 202;
    req.tnl_addresses_to_be_added.push_back({transport_layer_address::create_from_string("10.53.4.10"), 3, 0x005U});
    req.tnl_addresses_to_be_released.push_back(transport_layer_address::create_from_string("10.53.3.10"));
    req.iab_authorization_status        = true;
    req.mobile_iab_authorization_status = false;

    asn1::xnap::iab_transport_migration_mod_request_ies_container asn1_req{};
    iab_migration_mod_request_to_asn1(asn1_req, req);
    xnap_iab_transport_migration_modification_request dec_req{};
    asn1_to_iab_migration_mod_request(dec_req, asn1_req);

    EXPECT_EQ(dec_req.f1_terminating_donor_ue_xnap_id, 101U);
    EXPECT_EQ(dec_req.non_f1_terminating_donor_ue_xnap_id, 202U);
    EXPECT_EQ(dec_req.tnl_addresses_to_be_added.size(), 1U);
    EXPECT_EQ(dec_req.tnl_addresses_to_be_released.size(), 1U);
    EXPECT_EQ(dec_req.iab_authorization_status, std::optional<bool>{true});
    EXPECT_EQ(dec_req.mobile_iab_authorization_status, std::optional<bool>{false});

    xnap_iab_transport_migration_modification_response resp{};
    resp.success                            = true;
    resp.f1_terminating_donor_ue_xnap_id     = 101;
    resp.non_f1_terminating_donor_ue_xnap_id = 202;
    resp.traffic_modified_ids.push_back(1);
    resp.traffic_released_ids.push_back(2);

    asn1::xnap::iab_transport_migration_mod_resp_ies_container asn1_resp{};
    iab_migration_mod_response_to_asn1(asn1_resp, resp);
    xnap_iab_transport_migration_modification_response dec_resp{};
    asn1_to_iab_migration_mod_response(dec_resp, asn1_resp);

    EXPECT_TRUE(dec_resp.success);
    EXPECT_EQ(dec_resp.traffic_modified_ids, (std::vector<uint16_t>{1}));
    EXPECT_EQ(dec_resp.traffic_released_ids, (std::vector<uint16_t>{2}));
  }

  // HandoverRequest ASN.1 mIAB IEs roundtrip.
  {
    xnap_message ho_msg = generate_handover_request(uint_to_local_xnap_ue_id(77));
    auto&        c      = *ho_msg.pdu.init_msg().value.ho_request();
    c.iab_node_ind_present                 = true;
    c.iab_node_ind                         = asn1::xnap::iab_node_ind_opts::true_value;
    c.mobile_iab_authorization_status_present = true;
    c.mobile_iab_authorization_status         = asn1::xnap::mobile_iab_authorization_status_opts::authorized;

    xnap_handover_request decoded{};
    ASSERT_TRUE(asn1_to_handover_request(decoded, ho_msg.pdu.init_msg().value.ho_request()));
    EXPECT_TRUE(decoded.iab_node_indication);
    EXPECT_EQ(decoded.mobile_iab_authorization_status, std::optional<bool>{true});
  }
}

TEST(xnap_iab_migration_asn1_test, proc44_45_46_wire_pack_unpack_roundtrips)
{
  auto pack_unpack = [](const xnap_message& tx_msg, xnap_message& rx_msg) {
    byte_buffer   buf{byte_buffer::fallback_allocation_tag{}};
    asn1::bit_ref bref(buf);
    ASSERT_EQ(asn1::pack(bref, tx_msg.pdu), asn1::OCUDUASN_SUCCESS);
    asn1::cbit_ref cbref(buf);
    ASSERT_EQ(asn1::unpack(rx_msg.pdu, cbref), asn1::OCUDUASN_SUCCESS);
  };

  // Proc 44 IABTransportMigrationManagementRequest with IPv4 TNL request and empty addrs_to_remove.
  {
    xnap_iab_transport_migration_management_request req{};
    req.f1_terminating_donor_ue_xnap_id     = 101;
    req.non_f1_terminating_donor_ue_xnap_id = 202;
    req.miab_mt_bap_address                 = 0x002U;
    req.tnl_address_request                 = xnap_iab_tnl_addr_req{.num_ipv4_all = 1};
    xnap_iab_traffic_item f1c{};
    f1c.traffic_idx         = 1;
    f1c.profile.non_up_type = 0;
    f1c.f1_term_bh_info_list.push_back(
        {.bh_info_idx = 1, .dl_tnl_address = transport_layer_address::create_from_string("10.53.3.10")});
    req.traffic_to_be_added.push_back(std::move(f1c));

    xnap_iab_traffic_item mod{};
    mod.traffic_idx         = 2;
    mod.profile.non_up_type = 1;
    mod.f1_term_bh_info_list.push_back(
        {.bh_info_idx = 2, .dl_tnl_address = transport_layer_address::create_from_string("10.53.4.10")});
    req.traffic_to_be_modified.push_back(std::move(mod));

    xnap_message tx{};
    tx.pdu.set_init_msg();
    tx.pdu.init_msg().load_info_obj(ASN1_XNAP_ID_I_AB_TRANSPORT_MIGRATION_MANAGEMENT);
    iab_migration_mgmt_request_to_asn1(*tx.pdu.init_msg().value.iab_transport_migration_management_request(), req);

    xnap_message rx{};
    pack_unpack(tx, rx);

    xnap_iab_transport_migration_management_request dec{};
    asn1_to_iab_migration_mgmt_request(dec, *rx.pdu.init_msg().value.iab_transport_migration_management_request());
    ASSERT_TRUE(dec.tnl_address_request.has_value());
    EXPECT_EQ(dec.tnl_address_request->num_ipv4_all, 1U);
    EXPECT_TRUE(dec.tnl_address_request->addrs_to_remove.empty());
    ASSERT_EQ(dec.traffic_to_be_added.size(), 1U);
    EXPECT_EQ(dec.traffic_to_be_added[0].traffic_idx, 1U);
    EXPECT_EQ(dec.traffic_to_be_added[0].profile.non_up_type, std::optional<uint8_t>{0});
    ASSERT_EQ(dec.traffic_to_be_added[0].f1_term_bh_info_list.size(), 1U);
    EXPECT_EQ(dec.traffic_to_be_added[0].f1_term_bh_info_list[0].bh_info_idx, 1U);
    EXPECT_EQ(dec.traffic_to_be_added[0].f1_term_bh_info_list[0].dl_tnl_address.to_string(), "10.53.3.10");
    ASSERT_EQ(dec.traffic_to_be_modified.size(), 1U);
    EXPECT_EQ(dec.traffic_to_be_modified[0].traffic_idx, 2U);
    EXPECT_EQ(dec.traffic_to_be_modified[0].profile.non_up_type, std::optional<uint8_t>{1});
    ASSERT_EQ(dec.traffic_to_be_modified[0].f1_term_bh_info_list.size(), 1U);
    EXPECT_EQ(dec.traffic_to_be_modified[0].f1_term_bh_info_list[0].bh_info_idx, 2U);
    EXPECT_EQ(dec.traffic_to_be_modified[0].f1_term_bh_info_list[0].dl_tnl_address.to_string(), "10.53.4.10");

    // Also test non-empty addrs_to_remove.
    req.tnl_address_request->addrs_to_remove.push_back(transport_layer_address::create_from_string("10.53.3.10"));
    xnap_message tx_rem{};
    tx_rem.pdu.set_init_msg();
    tx_rem.pdu.init_msg().load_info_obj(ASN1_XNAP_ID_I_AB_TRANSPORT_MIGRATION_MANAGEMENT);
    iab_migration_mgmt_request_to_asn1(*tx_rem.pdu.init_msg().value.iab_transport_migration_management_request(), req);
    xnap_message rx_rem{};
    pack_unpack(tx_rem, rx_rem);
    xnap_iab_transport_migration_management_request dec_rem{};
    asn1_to_iab_migration_mgmt_request(dec_rem,
                                       *rx_rem.pdu.init_msg().value.iab_transport_migration_management_request());
    ASSERT_TRUE(dec_rem.tnl_address_request.has_value());
    ASSERT_EQ(dec_rem.tnl_address_request->addrs_to_remove.size(), 1U);
    EXPECT_EQ(dec_rem.tnl_address_request->addrs_to_remove[0].to_string(), "10.53.3.10");

    // ManagementResponse pack+unpack.
    xnap_iab_transport_migration_management_response resp{};
    resp.success                            = true;
    resp.f1_terminating_donor_ue_xnap_id     = 101;
    resp.non_f1_terminating_donor_ue_xnap_id = 202;
    resp.allocated_tnl_addresses.push_back(xnap_iab_tnl_addr_item{
        .addr                           = transport_layer_address::create_from_string("10.53.4.10"),
        .usage                          = 3,
        .associated_donor_du_bap_address = 0x101U,
    });
    xnap_iab_traffic_added_item added{};
    added.traffic_idx = 1;
    added.non_f1_term_bh_info_list.push_back({
        .bh_info_idx               = 1,
        .dl_ingress_bap_routing_id = xnap_iab_bap_routing_id{0x002U, 0U},
        .dl_ingress_bh_rlc_ch_id   = 1,
        .dl_priorhop_bap_address   = 0x101U,
    });
    resp.traffic_added.push_back(std::move(added));

    xnap_message tx_resp{};
    iab_migration_mgmt_response_to_asn1(tx_resp, req, resp);
    xnap_message rx_resp{};
    pack_unpack(tx_resp, rx_resp);
    xnap_iab_transport_migration_management_response dec_resp{};
    asn1_to_iab_migration_mgmt_response(
        dec_resp, *rx_resp.pdu.successful_outcome().value.iab_transport_migration_management_resp());
    ASSERT_EQ(dec_resp.allocated_tnl_addresses.size(), 1U);
    EXPECT_EQ(dec_resp.allocated_tnl_addresses[0].addr.to_string(), "10.53.4.10");
  }

  // Proc 45 ModificationRequest & Response pack+unpack.
  {
    xnap_iab_transport_migration_modification_request req{};
    req.f1_terminating_donor_ue_xnap_id     = 101;
    req.non_f1_terminating_donor_ue_xnap_id = 202;
    req.tnl_addresses_to_be_added.push_back({transport_layer_address::create_from_string("10.53.4.10"), 3, 0x101U});
    req.tnl_addresses_to_be_released.push_back(transport_layer_address::create_from_string("10.53.3.10"));
    req.mobile_iab_authorization_status = true;

    xnap_message tx{};
    tx.pdu.set_init_msg();
    tx.pdu.init_msg().load_info_obj(ASN1_XNAP_ID_I_AB_TRANSPORT_MIGRATION_MOD);
    iab_migration_mod_request_to_asn1(*tx.pdu.init_msg().value.iab_transport_migration_mod_request(), req);
    xnap_message rx{};
    pack_unpack(tx, rx);

    xnap_iab_transport_migration_modification_request dec{};
    asn1_to_iab_migration_mod_request(dec, *rx.pdu.init_msg().value.iab_transport_migration_mod_request());
    ASSERT_EQ(dec.tnl_addresses_to_be_added.size(), 1U);
    ASSERT_EQ(dec.tnl_addresses_to_be_released.size(), 1U);
    EXPECT_EQ(dec.mobile_iab_authorization_status, std::optional<bool>{true});
  }

  // Proc 46 IABResourceCoordinationRequest & Response pack+unpack.
  {
    const nr_cell_global_id_t cgi{plmn_identity::test_value(), nr_cell_identity::create({411, 22}, 2).value()};
    xnap_iab_resource_coordination_request req{};
    req.f1_terminating_donor_ue_xnap_id     = 11;
    req.non_f1_terminating_donor_ue_xnap_id = 22;
    req.boundary_node_cells.push_back(xnap_iab_cell_info{.nr_cgi = cgi});

    xnap_message tx{};
    tx.pdu.set_init_msg();
    tx.pdu.init_msg().load_info_obj(ASN1_XNAP_ID_I_AB_RES_COORDINATION);
    iab_res_coord_request_to_asn1(*tx.pdu.init_msg().value.iab_res_coordination_request(), req);
    xnap_message rx{};
    pack_unpack(tx, rx);
    xnap_iab_resource_coordination_request dec{};
    asn1_to_iab_res_coord_request(dec, *rx.pdu.init_msg().value.iab_res_coordination_request());
    ASSERT_EQ(dec.boundary_node_cells.size(), 1U);
    EXPECT_EQ(dec.boundary_node_cells[0].nr_cgi, cgi);
  }
}

class xnap_iab_migration_proc_test : public xnap_test
{
};

TEST_F(xnap_iab_migration_proc_test, retained_miab_xnap_ids_survive_ue_release_and_drive_procs_46_44_45)
{
  const nr_cell_global_id_t peer_cgi{peer_plmn, nr_cell_identity::create(peer_gnb_id, 1).value()};
  std::array<cu_cp_served_cell_info, 1> peer_cells{generate_served_cell_info(pci_t{2}, peer_cgi, peer_tac)};
  ASSERT_TRUE(run_xn_setup(xnap_peer_cfg, peer_cells));
  EXPECT_EQ(xnap->get_peer_served_cells().size(), 1U);
  EXPECT_EQ(xnap->get_peer_served_cells()[0].nr_pci, pci_t{2});

  const cu_cp_ue_index_t ue_idx = create_ue(to_rnti(0x4601));
  ASSERT_NE(ue_idx, cu_cp_ue_index_t::invalid);

  security::security_context sec_ctxt{};
  xnap_handover_request      ho_req{};
  ho_req.ue_index                                           = ue_idx;
  ho_req.nr_cgi                                             = peer_cgi;
  ho_req.guami                                              = {.plmn = peer_plmn, .amf_set_id = 1, .amf_pointer = 0, .amf_region_id = 2};
  ho_req.iab_node_indication                                = true;
  ho_req.mobile_iab_authorization_status                    = true;
  ho_req.ue_context_info_ho_request.amf_ue_id               = 1;
  ho_req.ue_context_info_ho_request.amf_addr                = transport_layer_address::create_from_string("127.0.0.1");
  ho_req.ue_context_info_ho_request.security_context        = sec_ctxt;
  cu_cp_pdu_session_res_setup_item psi_item{};
  psi_item.pdu_session_id = pdu_session_id_t::min;
  psi_item.s_nssai        = s_nssai_t{slice_service_type{1}, slice_differentiator{}};
  psi_item.ul_ngu_up_tnl_info =
      up_transport_layer_info{transport_layer_address::create_from_string("127.0.0.1"), int_to_gtpu_teid(1)};
  psi_item.pdu_session_type = pdu_session_type_t::ipv4;
  qos_flow_setup_request_item qfi_item{};
  qfi_item.qos_flow_id = qos_flow_id_t::min;
  qfi_item.qos_flow_level_qos_params.qos_desc = non_dyn_5qi_descriptor{};
  psi_item.qos_flow_setup_request_items.emplace(qos_flow_id_t::min, qfi_item);
  ho_req.ue_context_info_ho_request.pdu_session_res_to_be_setup_list.emplace(psi_item.pdu_session_id, psi_item);

  async_task<xnap_handover_preparation_response>         ho_task = xnap->handle_handover_request_required(ho_req);
  lazy_task_launcher<xnap_handover_preparation_response> ho_launcher(ho_task);
  ctrl_worker.run_pending_tasks();

  auto sent = pop_sent_messages();
  ASSERT_FALSE(sent.empty());
  const auto& ho_sent = sent.back();
  ASSERT_EQ(ho_sent.pdu.init_msg().value.type().value, asn1::xnap::xnap_elem_procs_o::init_msg_c::types::ho_request);
  const local_xnap_ue_id_t local_id =
      uint_to_local_xnap_ue_id(ho_sent.pdu.init_msg().value.ho_request()->source_ng_ran_node_ue_xnap_id);
  const peer_xnap_ue_id_t peer_id = uint_to_peer_xnap_ue_id(88);

  xnap->handle_message(generate_handover_request_ack(uint_to_local_xnap_ue_id(to_underlying(peer_id)),
                                                   uint_to_peer_xnap_ue_id(to_underlying(local_id))));
  ctrl_worker.run_pending_tasks();
  ASSERT_TRUE(ho_task.ready());
  EXPECT_TRUE(ho_task.get().success);
  EXPECT_EQ(ho_task.get().local_xnap_ue_id, local_id);
  EXPECT_EQ(ho_task.get().peer_xnap_ue_id, peer_id);

  // Release mIAB UE over Xn; retained XnAP UE IDs must survive for Procs 46, 44, 45.
  xnap->handle_message(generate_ue_context_release(uint_to_local_xnap_ue_id(to_underlying(peer_id)),
                                                   uint_to_peer_xnap_ue_id(to_underlying(local_id))));
  ctrl_worker.run_pending_tasks();

  // Proc 46 IABResourceCoordination
  {
    xnap_iab_resource_coordination_request rc_req{};
    rc_req.ue_index                           = ue_idx;
    rc_req.f1_terminating_donor_ue_xnap_id     = static_cast<uint64_t>(local_id);
    rc_req.non_f1_terminating_donor_ue_xnap_id = static_cast<uint64_t>(peer_id);
    async_task<xnap_iab_resource_coordination_response>         rc_task = xnap->handle_iab_resource_coordination(rc_req);
    lazy_task_launcher<xnap_iab_resource_coordination_response> rc_launcher(rc_task);
    ctrl_worker.run_pending_tasks();

    auto msgs = pop_sent_messages();
    ASSERT_EQ(msgs.size(), 1U);
    ASSERT_EQ(msgs[0].pdu.init_msg().value.type().value,
              asn1::xnap::xnap_elem_procs_o::init_msg_c::types::iab_res_coordination_request);

    xnap_message reply{};
    reply.pdu.set_successful_outcome().load_info_obj(ASN1_XNAP_ID_I_AB_RES_COORDINATION);
    auto& ies                                  = *reply.pdu.successful_outcome().value.iab_res_coordination_resp();
    ies.f1_terminating_iab_donor_ue_xnap_id     = static_cast<uint64_t>(local_id);
    ies.non_f1_terminating_iab_donor_ue_xnap_id = static_cast<uint64_t>(peer_id);
    xnap->handle_message(reply);
    ctrl_worker.run_pending_tasks();
    ASSERT_TRUE(rc_task.ready());
    EXPECT_TRUE(rc_task.get().success);
  }

  // Proc 44 IABTransportMigrationManagement
  {
    xnap_iab_transport_migration_management_request mm_req{};
    mm_req.ue_index                           = ue_idx;
    mm_req.f1_terminating_donor_ue_xnap_id     = static_cast<uint64_t>(local_id);
    mm_req.non_f1_terminating_donor_ue_xnap_id = static_cast<uint64_t>(peer_id);
    mm_req.tnl_address_request                = xnap_iab_tnl_addr_req{.num_ipv4_all = 1};
    async_task<xnap_iab_transport_migration_management_response>         mm_task =
        xnap->handle_iab_transport_migration_management(mm_req);
    lazy_task_launcher<xnap_iab_transport_migration_management_response> mm_launcher(mm_task);
    ctrl_worker.run_pending_tasks();

    auto msgs = pop_sent_messages();
    ASSERT_EQ(msgs.size(), 1U);
    ASSERT_EQ(msgs[0].pdu.init_msg().value.type().value,
              asn1::xnap::xnap_elem_procs_o::init_msg_c::types::iab_transport_migration_management_request);

    xnap_iab_transport_migration_management_response resp{};
    resp.success                            = true;
    resp.f1_terminating_donor_ue_xnap_id     = static_cast<uint64_t>(local_id);
    resp.non_f1_terminating_donor_ue_xnap_id = static_cast<uint64_t>(peer_id);
    resp.allocated_tnl_addresses.push_back({transport_layer_address::create_from_string("10.53.4.10"), 3, 0x005U});
    xnap_message reply{};
    iab_migration_mgmt_response_to_asn1(reply, mm_req, resp);
    xnap->handle_message(reply);
    ctrl_worker.run_pending_tasks();
    ASSERT_TRUE(mm_task.ready());
    EXPECT_TRUE(mm_task.get().success);
    ASSERT_EQ(mm_task.get().allocated_tnl_addresses.size(), 1U);
    EXPECT_EQ(mm_task.get().allocated_tnl_addresses[0].addr.to_string(), "10.53.4.10");
  }

  // Proc 45 IABTransportMigrationModification
  {
    xnap_iab_transport_migration_modification_request mod_req{};
    mod_req.ue_index                           = ue_idx;
    mod_req.f1_terminating_donor_ue_xnap_id     = static_cast<uint64_t>(local_id);
    mod_req.non_f1_terminating_donor_ue_xnap_id = static_cast<uint64_t>(peer_id);
    mod_req.mobile_iab_authorization_status    = true;
    async_task<xnap_iab_transport_migration_modification_response>         mod_task =
        xnap->handle_iab_transport_migration_modification(mod_req);
    lazy_task_launcher<xnap_iab_transport_migration_modification_response> mod_launcher(mod_task);
    ctrl_worker.run_pending_tasks();

    auto msgs = pop_sent_messages();
    ASSERT_EQ(msgs.size(), 1U);
    ASSERT_EQ(msgs[0].pdu.init_msg().value.type().value,
              asn1::xnap::xnap_elem_procs_o::init_msg_c::types::iab_transport_migration_mod_request);

    xnap_message reply{};
    reply.pdu.set_successful_outcome().load_info_obj(ASN1_XNAP_ID_I_AB_TRANSPORT_MIGRATION_MOD);
    auto& ies                                  = *reply.pdu.successful_outcome().value.iab_transport_migration_mod_resp();
    ies.f1_terminating_iab_donor_ue_xnap_id     = static_cast<uint64_t>(local_id);
    ies.non_f1_terminating_iab_donor_ue_xnap_id = static_cast<uint64_t>(peer_id);
    xnap->handle_message(reply);
    ctrl_worker.run_pending_tasks();
    ASSERT_TRUE(mod_task.ready());
    EXPECT_TRUE(mod_task.get().success);
  }
}
