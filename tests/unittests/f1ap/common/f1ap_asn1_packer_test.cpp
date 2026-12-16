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
}

// TODO: test unsuccessful unpacking
