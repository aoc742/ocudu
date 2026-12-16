// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "lib/e1ap/common/e1ap_asn1_helpers.h"
#include "lib/e1ap/common/e1ap_asn1_packer.h"
#include "test_helpers.h"
#include "tests/test_doubles/e1ap/e1ap_cu_cp_test_messages.h"
#include "tests/unittests/gateways/test_helpers.h"
#include "ocudu/adt/format.h"
#include "ocudu/asn1/e1ap/common.h"
#include <gtest/gtest.h>

using namespace ocudu;
using namespace ocucp;

/// Fixture class for E1AP ASN1 packer
class e1ap_asn1_packer_test : public ::testing::Test
{
protected:
  void SetUp() override
  {
    ocudulog::fetch_basic_logger("TEST").set_level(ocudulog::basic_levels::debug);
    ocudulog::fetch_basic_logger("E1AP-ASN1-PCK").set_level(ocudulog::basic_levels::debug);
    ocudulog::init();

    gw     = std::make_unique<dummy_network_gateway_data_handler>();
    e1ap   = std::make_unique<dummy_e1ap_message_handler>();
    packer = std::make_unique<ocudu::e1ap_asn1_packer>(*gw, *e1ap);
  }

  void TearDown() override
  {
    // flush logger after each test
    ocudulog::flush();
  }

  std::unique_ptr<dummy_network_gateway_data_handler> gw;
  std::unique_ptr<dummy_e1ap_message_handler>         e1ap;
  std::unique_ptr<ocudu::e1ap_asn1_packer>            packer;
  ocudulog::basic_logger&                             test_logger = ocudulog::fetch_basic_logger("TEST");
};

/// Test successful packing and unpacking
TEST_F(e1ap_asn1_packer_test, when_packing_successful_then_unpacking_successful)
{
  // Action 1: Create valid e1ap message
  e1ap_message e1_setup_request = generate_valid_cu_up_e1_setup_request();

  // Action 2: Pack message and forward to gateway
  packer->handle_message(e1_setup_request);

  // Action 3: Unpack message and forward to e1
  packer->handle_packed_pdu(std::move(gw->last_pdu));

  // Assert that the originally created message is equal to the unpacked message
  ASSERT_EQ(e1ap->last_msg.pdu.type(), e1_setup_request.pdu.type());
}

/// Test unsuccessful packing
TEST_F(e1ap_asn1_packer_test, when_packing_unsuccessful_then_message_not_forwarded)
{
  // Action 1: Generate, pack and forward valid message to bring gw into known state
  e1ap_message e1_setup_request = generate_valid_cu_up_e1_setup_request();
  packer->handle_message(e1_setup_request);
  // store size of valid pdu
  int valid_pdu_size = gw->last_pdu.length();

  // Action 2: Create invalid e1ap message
  e1ap_message e1ap_msg = generate_cu_up_e1_setup_request_base();

  // Action 3: Pack message and forward to gateway
  packer->handle_message(e1ap_msg);

  // check that msg was not forwarded to gw
  ASSERT_EQ(gw->last_pdu.length(), valid_pdu_size);
}

TEST_F(e1ap_asn1_packer_test, iab_up_tnl_address_update_and_qos_map_info_roundtrip)
{
  // Pack & unpack IAB-UPTNLAddressUpdate.
  e1ap_message msg;
  msg.pdu.set_init_msg().load_info_obj(ASN1_E1AP_ID_I_AB_UP_TNL_ADDRESS_UPD);
  auto& upd           = msg.pdu.init_msg().value.iab_up_tnl_address_upd();
  upd->transaction_id = 3;
  e1ap_iab_up_tnl_address_update_request req;
  req.dl_up_tnl_address_to_update_list.push_back(
      {.old_ip_address = transport_layer_address::create_from_string("10.53.2.11"),
       .new_ip_address = transport_layer_address::create_from_string("10.53.3.10")});
  fill_asn1_iab_up_tnl_address_update_request(*upd, req);

  packer->handle_message(msg);
  packer->handle_packed_pdu(std::move(gw->last_pdu));
  ASSERT_EQ(e1ap->last_msg.pdu.type().value, asn1::e1ap::e1ap_pdu_c::types_opts::init_msg);
  ASSERT_EQ(e1ap->last_msg.pdu.init_msg().value.type().value,
            asn1::e1ap::e1ap_elem_procs_o::init_msg_c::types_opts::iab_up_tnl_address_upd);
  auto decoded_req = asn1_to_e1ap_iab_up_tnl_address_update_request(
      *e1ap->last_msg.pdu.init_msg().value.iab_up_tnl_address_upd());
  ASSERT_EQ(decoded_req.dl_up_tnl_address_to_update_list.size(), 1U);
  EXPECT_EQ(decoded_req.dl_up_tnl_address_to_update_list[0].old_ip_address,
            transport_layer_address::create_from_string("10.53.2.11"));
  EXPECT_EQ(decoded_req.dl_up_tnl_address_to_update_list[0].new_ip_address,
            transport_layer_address::create_from_string("10.53.3.10"));

  // QoS-Mapping-Information (DSCP + IPv6 flow label) converter roundtrip.
  e1ap_up_params_item item;
  item.up_tnl_info     = {transport_layer_address::create_from_string("10.53.2.12"), int_to_gtpu_teid(0x11)};
  item.cell_group_id   = 0;
  item.dscp            = 46;
  item.ipv6_flow_label = 0xabcde;
  auto asn1_item       = details::e1ap_up_param_to_asn1(item, 0);
  auto decoded_item    = details::e1ap_asn1_to_up_params_item(asn1_item);
  EXPECT_EQ(decoded_item.dscp, 46U);
  EXPECT_EQ(decoded_item.ipv6_flow_label, 0xabcdeU);
}
