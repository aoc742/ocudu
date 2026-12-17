// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "lib/f1ap/asn1_helpers.h"
#include "lib/f1ap/f1ap_asn1_packer.h"
#include "test_helpers.h"
#include "tests/test_doubles/f1ap/f1ap_test_messages.h"
#include "tests/unittests/gateways/test_helpers.h"
#include "ocudu/asn1/f1ap/common.h"
#include "ocudu/asn1/f1ap/f1ap_pdu_contents.h"
#include <gtest/gtest.h>

using namespace ocudu;

/// Fixture class for F1AP ASN1 packer
class f1ap_asn1_packer_test : public ::testing::Test
{
protected:
  void SetUp() override
  {
    ocudulog::fetch_basic_logger("TEST").set_level(ocudulog::basic_levels::debug);
    ocudulog::fetch_basic_logger("F1AP-ASN1-PCK").set_level(ocudulog::basic_levels::debug);
    ocudulog::init();

    gw     = std::make_unique<dummy_network_gateway_data_handler>();
    f1ap   = std::make_unique<dummy_f1ap_message_handler>();
    packer = std::make_unique<ocudu::f1ap_asn1_packer>(*gw, *f1ap);
  }

  void TearDown() override
  {
    // flush logger after each test
    ocudulog::flush();
  }

  std::unique_ptr<dummy_network_gateway_data_handler> gw;
  std::unique_ptr<dummy_f1ap_message_handler>         f1ap;
  std::unique_ptr<ocudu::f1ap_asn1_packer>            packer;
  ocudulog::basic_logger&                             test_logger = ocudulog::fetch_basic_logger("TEST");
};

/// Test successful packing and unpacking
TEST_F(f1ap_asn1_packer_test, when_packing_successful_then_unpacking_successful)
{
  // Action 1: Create valid f1ap message
  f1ap_message f1_setup_request = test_helpers::generate_f1_setup_request();

  // Action 2: Pack message and forward to gateway
  packer->handle_message(f1_setup_request);

  // Action 3: Unpack message and forward to f1ap
  packer->handle_packed_pdu(std::move(gw->last_pdu));

  // Assert that the originally created message is equal to the unpacked message
  ASSERT_EQ(f1ap->last_msg.pdu.type(), f1_setup_request.pdu.type());
}

/// Test unsuccessful packing
TEST_F(f1ap_asn1_packer_test, when_packing_unsuccessful_then_message_not_forwarded)
{
  // Action 1: Generate, pack and forward valid message to bring gw into known state
  f1ap_message f1_setup_request = test_helpers::generate_f1_setup_request();
  packer->handle_message(f1_setup_request);
  // store size of valid pdu
  int valid_pdu_size = gw->last_pdu.length();

  // Action 2: Create invalid f1ap message
  f1ap_message f1ap_msg                       = test_helpers::generate_f1_setup_request();
  auto&        setup_req                      = f1ap_msg.pdu.init_msg().value.f1_setup_request();
  setup_req->gnb_du_served_cells_list_present = true;
  setup_req->gnb_du_served_cells_list.clear();

  // Action 3: Pack message and forward to gateway
  packer->handle_message(f1ap_msg);

  // check that msg was not forwarded to gw
  ASSERT_EQ(gw->last_pdu.length(), valid_pdu_size);
}

TEST_F(f1ap_asn1_packer_test, when_iab_procedures_packed_then_unpacking_succeeds)
{
  // Proc 32: BAPMappingConfiguration
  {
    f1ap_message                           msg;
    f1ap_bap_mapping_configuration_request req;
    req.bh_routing_info_added_list.push_back(
        {.routing_id = {.bap_address = 0x002, .bap_path_id = 0x001}, .next_hop_bap_address = 0x001});
    msg.pdu.set_init_msg().load_info_obj(ASN1_F1AP_ID_BAP_MAP_CFG);
    msg.pdu.init_msg().value.bap_map_cfg()->transaction_id = 1;
    fill_asn1_bap_map_cfg_request(*msg.pdu.init_msg().value.bap_map_cfg(), req);
    packer->handle_message(msg);
    packer->handle_packed_pdu(std::move(gw->last_pdu));
    ASSERT_EQ(f1ap->last_msg.pdu.type().value, asn1::f1ap::f1ap_pdu_c::types::init_msg);
    EXPECT_EQ(f1ap->last_msg.pdu.init_msg().value.type().value,
              asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::bap_map_cfg);
  }

  // Proc 34: IABTNLAddressAllocation
  {
    f1ap_message                 msg;
    f1ap_iab_tnl_address_request req;
    req.ipv4_addresses_requested = f1ap_iab_tnl_addresses_requested{.all_traffic = 1};
    msg.pdu.set_init_msg().load_info_obj(ASN1_F1AP_ID_IAB_TNL_ADDRESS_ALLOC);
    msg.pdu.init_msg().value.iab_tnl_address_request()->transaction_id = 2;
    fill_asn1_iab_tnl_address_request(*msg.pdu.init_msg().value.iab_tnl_address_request(), req);
    packer->handle_message(msg);
    packer->handle_packed_pdu(std::move(gw->last_pdu));
    ASSERT_EQ(f1ap->last_msg.pdu.type().value, asn1::f1ap::f1ap_pdu_c::types::init_msg);
    EXPECT_EQ(f1ap->last_msg.pdu.init_msg().value.type().value,
              asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::iab_tnl_address_request);
  }

  // Proc 35: IABUPConfigurationUpdate
  {
    f1ap_message                             msg;
    f1ap_iab_up_configuration_update_request req;
    req.ul_up_tnl_address_to_update_list.push_back(
        {.old_ip_address = transport_layer_address::create_from_string("10.53.3.10"),
         .new_ip_address = transport_layer_address::create_from_string("10.53.3.11")});
    msg.pdu.set_init_msg().load_info_obj(ASN1_F1AP_ID_IAB_UP_CFG_UPD);
    msg.pdu.init_msg().value.iab_up_cfg_upd_request()->transaction_id = 3;
    fill_asn1_iab_up_cfg_upd_request(*msg.pdu.init_msg().value.iab_up_cfg_upd_request(), req);
    packer->handle_message(msg);
    packer->handle_packed_pdu(std::move(gw->last_pdu));
    ASSERT_EQ(f1ap->last_msg.pdu.type().value, asn1::f1ap::f1ap_pdu_c::types::init_msg);
    EXPECT_EQ(f1ap->last_msg.pdu.init_msg().value.type().value,
              asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::iab_up_cfg_upd_request);
  }

  // Proc 90: MIABF1SetupTriggering
  {
    f1ap_message                  msg;
    f1ap_miab_f1_setup_triggering trig;
    trig.target_plmn           = plmn_identity::test_value();
    trig.target_gnb_id         = {0x123, 22};
    trig.target_gnb_ip_address = transport_layer_address::create_from_string("10.53.1.10");
    msg.pdu.set_init_msg().load_info_obj(ASN1_F1AP_ID_MIABF1_SETUP_TRIGGER);
    fill_asn1_miab_f1_setup_trigger(*msg.pdu.init_msg().value.miabf1_setup_trigger(), trig);
    packer->handle_message(msg);
    packer->handle_packed_pdu(std::move(gw->last_pdu));
    ASSERT_EQ(f1ap->last_msg.pdu.type().value, asn1::f1ap::f1ap_pdu_c::types::init_msg);
    EXPECT_EQ(f1ap->last_msg.pdu.init_msg().value.type().value,
              asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::miabf1_setup_trigger);
  }

  // Proc 91: MIABF1SetupOutcomeNotification
  {
    f1ap_message                            msg;
    f1ap_miab_f1_setup_outcome_notification notif;
    notif.success = true;
    msg.pdu.set_init_msg().load_info_obj(ASN1_F1AP_ID_MIABF1_SETUP_OUTCOME_NOTIF);
    fill_asn1_miab_f1_setup_outcome_notif(*msg.pdu.init_msg().value.miabf1_setup_outcome_notif(), notif);
    packer->handle_message(msg);
    packer->handle_packed_pdu(std::move(gw->last_pdu));
    ASSERT_EQ(f1ap->last_msg.pdu.type().value, asn1::f1ap::f1ap_pdu_c::types::init_msg);
    EXPECT_EQ(f1ap->last_msg.pdu.init_msg().value.type().value,
              asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::miabf1_setup_outcome_notif);
  }

  // Proc 33: GNBDUResourceConfiguration (IAB H/S/NA TDD slot configuration)
  {
    f1ap_message                         msg;
    f1ap_gnb_du_resource_config_request  req;
    f1ap_iab_du_cell_resource_cfg        cell;
    cell.nr_cgi = nr_cell_global_id_t{plmn_identity::test_value(), nr_cell_identity::create({0x101, 22}, 1).value()};
    cell.subcarrier_spacing_khz = 30;
    cell.hsna_tx_periodicity    = f1ap_hsna_tx_periodicity::ms10;
    cell.hsna_slot_cfg_list.push_back(
        {.dl = f1ap_hsna_resource_type::hard, .ul = f1ap_hsna_resource_type::not_available, .flexible = f1ap_hsna_resource_type::soft});
    cell.hsna_slot_cfg_list.push_back(
        {.dl = f1ap_hsna_resource_type::soft, .ul = f1ap_hsna_resource_type::hard, .flexible = f1ap_hsna_resource_type::not_available});
    req.cells_to_be_updated_list.push_back(cell);

    msg.pdu.set_init_msg().load_info_obj(ASN1_F1AP_ID_GNB_DU_RES_CFG);
    msg.pdu.init_msg().value.gnb_du_res_cfg()->transaction_id = 4;
    fill_asn1_gnb_du_res_cfg(*msg.pdu.init_msg().value.gnb_du_res_cfg(), req);
    packer->handle_message(msg);
    packer->handle_packed_pdu(std::move(gw->last_pdu));
    ASSERT_EQ(f1ap->last_msg.pdu.type().value, asn1::f1ap::f1ap_pdu_c::types::init_msg);
    ASSERT_EQ(f1ap->last_msg.pdu.init_msg().value.type().value,
              asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::gnb_du_res_cfg);
    const auto decoded = asn1_to_gnb_du_res_cfg(*f1ap->last_msg.pdu.init_msg().value.gnb_du_res_cfg());
    ASSERT_EQ(decoded.cells_to_be_updated_list.size(), 1U);
    EXPECT_EQ(decoded.cells_to_be_updated_list[0].subcarrier_spacing_khz, 30U);
    EXPECT_EQ(decoded.cells_to_be_updated_list[0].hsna_tx_periodicity, f1ap_hsna_tx_periodicity::ms10);
    ASSERT_EQ(decoded.cells_to_be_updated_list[0].hsna_slot_cfg_list.size(), 2U);
    EXPECT_EQ(decoded.cells_to_be_updated_list[0].hsna_slot_cfg_list[0].dl, f1ap_hsna_resource_type::hard);
    EXPECT_EQ(decoded.cells_to_be_updated_list[0].hsna_slot_cfg_list[1].ul, f1ap_hsna_resource_type::hard);
  }

  // Proc 4: GNB-CU Configuration Update (IAB STC Info & Cells-to-be-Barred)
  {
    f1ap_message msg;
    msg.pdu.set_init_msg().load_info_obj(ASN1_F1AP_ID_GNB_CU_CFG_UPD);
    auto& upd                     = *msg.pdu.init_msg().value.gnb_cu_cfg_upd();
    upd.transaction_id            = 5;
    upd.cells_to_be_activ_list_present = true;
    asn1::protocol_ie_single_container_s<asn1::f1ap::cells_to_be_activ_list_item_ies_o> act_cont;
    auto& act                                                = act_cont->cells_to_be_activ_list_item();
    act.nr_cgi                                               = cgi_to_asn1(
        nr_cell_global_id_t{plmn_identity::test_value(), nr_cell_identity::create({0x102, 22}, 2).value()});
    act.nr_pci_present                                       = true;
    act.nr_pci                                               = 22;
    act.ie_exts_present                                      = true;
    act.ie_exts.iab_info_iab_donor_cu_present                = true;
    act.ie_exts.iab_info_iab_donor_cu.iab_stc_info_present   = true;
    f1ap_iab_stc_info stc;
    stc.items.push_back({.ssb_freq_info              = 632628,
                         .ssb_subcarrier_spacing_khz = 30,
                         .ssb_tx_periodicity_sf      = 20,
                         .ssb_tx_timing_offset       = 0,
                         .ssb_tx_bitmap              = 0x8,
                         .ssb_tx_bitmap_len          = 4});
    act.ie_exts.iab_info_iab_donor_cu.iab_stc_info = iab_stc_info_to_asn1(stc);
    upd.cells_to_be_activ_list.push_back(act_cont);

    upd.cells_to_be_barred_list_present = true;
    asn1::protocol_ie_single_container_s<asn1::f1ap::cells_to_be_barred_item_ies_o> bar_cont;
    auto& bar                           = bar_cont->cells_to_be_barred_item();
    bar.nr_cgi                          = act.nr_cgi;
    bar.cell_barred.value               = asn1::f1ap::cell_barred_opts::barred;
    bar.ie_exts_present                 = true;
    bar.ie_exts.iab_barred_present      = true;
    bar.ie_exts.iab_barred.value        = asn1::f1ap::iab_barred_opts::barred;
    upd.cells_to_be_barred_list.push_back(bar_cont);

    packer->handle_message(msg);
    packer->handle_packed_pdu(std::move(gw->last_pdu));
    ASSERT_EQ(f1ap->last_msg.pdu.type().value, asn1::f1ap::f1ap_pdu_c::types::init_msg);
    ASSERT_EQ(f1ap->last_msg.pdu.init_msg().value.type().value,
              asn1::f1ap::f1ap_elem_procs_o::init_msg_c::types_opts::gnb_cu_cfg_upd);
    const auto& dec_upd = *f1ap->last_msg.pdu.init_msg().value.gnb_cu_cfg_upd();
    ASSERT_TRUE(dec_upd.cells_to_be_activ_list_present);
    ASSERT_EQ(dec_upd.cells_to_be_activ_list.size(), 1U);
    const auto& dec_act = dec_upd.cells_to_be_activ_list[0]->cells_to_be_activ_list_item();
    ASSERT_TRUE(dec_act.ie_exts_present && dec_act.ie_exts.iab_info_iab_donor_cu_present &&
                dec_act.ie_exts.iab_info_iab_donor_cu.iab_stc_info_present);
    const auto dec_stc = asn1_to_iab_stc_info(dec_act.ie_exts.iab_info_iab_donor_cu.iab_stc_info);
    ASSERT_EQ(dec_stc.items.size(), 1U);
    EXPECT_EQ(dec_stc.items[0].ssb_freq_info, 632628U);
    EXPECT_EQ(dec_stc.items[0].ssb_tx_bitmap, 0x8U);
    ASSERT_TRUE(dec_upd.cells_to_be_barred_list_present);
    ASSERT_EQ(dec_upd.cells_to_be_barred_list.size(), 1U);
  }
}

// TODO: test unsuccessful unpacking
