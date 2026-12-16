// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "../common/test_helpers.h"
#include "e1ap_cu_cp_test_helpers.h"
#include "lib/e1ap/common/e1ap_asn1_helpers.h"
#include "ocudu/adt/format.h"
#include "ocudu/asn1/e1ap/common.h"
#include "ocudu/ran/cu_cp_types.h"
#include "ocudu/support/async/async_test_utils.h"
#include <gtest/gtest.h>

using namespace ocudu;
using namespace ocucp;
using namespace asn1::e1ap;

//////////////////////////////////////////////////////////////////////////////////////
/* Handling of unsupported messages                                                 */
//////////////////////////////////////////////////////////////////////////////////////

TEST_F(e1ap_cu_cp_test, when_unsupported_init_msg_received_then_message_ignored)
{
  // Set last message of PDU notifier to successful outcome
  e1ap_pdu_notifier.last_e1ap_msg.pdu.set_init_msg();

  // Generate unupported E1AP PDU
  e1ap_message unsupported_msg = {};
  unsupported_msg.pdu.set_init_msg();

  e1ap->handle_message(unsupported_msg);

  // Check that PDU has not been forwarded (last PDU is still init_msg)
  ASSERT_EQ(e1ap_pdu_notifier.last_e1ap_msg.pdu.type(), asn1::e1ap::e1ap_pdu_c::types_opts::options::init_msg);
}

TEST_F(e1ap_cu_cp_test, when_unsupported_successful_outcome_received_then_message_ignored)
{
  // Set last message of PDU notifier to init_msg
  e1ap_pdu_notifier.last_e1ap_msg.pdu.set_init_msg();

  // Generate unupported E1AP PDU
  e1ap_message unsupported_msg = {};
  unsupported_msg.pdu.set_successful_outcome();

  e1ap->handle_message(unsupported_msg);

  // Check that PDU has not been forwarded (last PDU is still init_msg)
  ASSERT_EQ(e1ap_pdu_notifier.last_e1ap_msg.pdu.type(), asn1::e1ap::e1ap_pdu_c::types_opts::options::init_msg);
}

TEST_F(e1ap_cu_cp_test, when_unsupported_unsuccessful_outcome_received_then_message_ignored)
{
  // Set last message of PDU notifier to init_msg
  e1ap_pdu_notifier.last_e1ap_msg.pdu.set_init_msg();

  // Generate unupported E1AP PDU
  e1ap_message unsupported_msg = {};
  unsupported_msg.pdu.set_unsuccessful_outcome();

  e1ap->handle_message(unsupported_msg);

  // Check that PDU has not been forwarded (last PDU is still init_msg)
  ASSERT_EQ(e1ap_pdu_notifier.last_e1ap_msg.pdu.type(), asn1::e1ap::e1ap_pdu_c::types_opts::options::init_msg);
}

//////////////////////////////////////////////////////////////////////////////////////
/* Bearer Context Release Request                                                   */
//////////////////////////////////////////////////////////////////////////////////////

TEST_F(e1ap_cu_cp_test, when_valid_bearer_context_release_request_received_then_message_is_forwarded_to_cu_cp)
{
  // Test Preamble.
  auto& ue = create_ue();

  // Generate Bearer Context Release Request.
  e1ap_message bearer_context_release_request =
      generate_bearer_context_release_request(ue.cu_cp_ue_e1ap_id.value(), ue.cu_up_ue_e1ap_id.value());

  e1ap->handle_message(bearer_context_release_request);

  // Check that PDU has been forwarded to CU-CP
  ASSERT_TRUE(cu_cp_notifier.last_release_request.ue_index == ue.ue_index);
}

//////////////////////////////////////////////////////////////////////////////////////
/* Inactivity Notification                                                          */
//////////////////////////////////////////////////////////////////////////////////////

TEST_F(e1ap_cu_cp_test, when_valid_inactivity_message_received_then_message_is_forwarded_to_cu_cp)
{
  // Test Preamble.
  auto& ue = create_ue();

  // Generate Bearer Context Inactivity Notification with UE activity level
  e1ap_message inactivity_notification = generate_bearer_context_inactivity_notification_with_ue_level(
      ue.cu_cp_ue_e1ap_id.value(), ue.cu_up_ue_e1ap_id.value());

  e1ap->handle_message(inactivity_notification);

  // Check that PDU has been forwarded to CU-CP
  ASSERT_TRUE(cu_cp_notifier.last_msg.ue_inactive);
}

TEST_F(e1ap_cu_cp_test, when_invalid_inactivity_message_received_then_message_is_not_forwarded_to_cu_cp)
{
  // Test Preamble.
  auto& ue = create_ue();

  // Generate Invalid Bearer Context Inactivity Notification
  e1ap_message inactivity_notification =
      generate_invalid_bearer_context_inactivity_notification(ue.cu_cp_ue_e1ap_id.value(), ue.cu_up_ue_e1ap_id.value());

  e1ap->handle_message(inactivity_notification);

  // Check that PDU has not been forwarded to CU-CP
  ASSERT_FALSE(cu_cp_notifier.last_msg.ue_inactive);
}

TEST_F(e1ap_cu_cp_test, when_iab_up_tnl_address_update_ack_received_then_procedure_succeeds)
{
  e1ap_iab_up_tnl_address_update_request req;
  req.dl_up_tnl_address_to_update_list.push_back(
      {.old_ip_address = transport_layer_address::create_from_string("10.53.2.11"),
       .new_ip_address = transport_layer_address::create_from_string("10.53.3.10")});

  auto                                                   t = e1ap->handle_iab_up_tnl_address_update(req);
  lazy_task_launcher<e1ap_iab_up_tnl_address_update_response> t_launcher(t);

  ASSERT_FALSE(t.ready());
  ASSERT_EQ(e1ap_pdu_notifier.last_e1ap_msg.pdu.type().value, asn1::e1ap::e1ap_pdu_c::types_opts::init_msg);
  ASSERT_EQ(e1ap_pdu_notifier.last_e1ap_msg.pdu.init_msg().value.type().value,
            asn1::e1ap::e1ap_elem_procs_o::init_msg_c::types_opts::iab_up_tnl_address_upd);

  const uint16_t tid = e1ap_pdu_notifier.last_e1ap_msg.pdu.init_msg().value.iab_up_tnl_address_upd()->transaction_id;

  e1ap_message ack_msg;
  ack_msg.pdu.set_successful_outcome().load_info_obj(ASN1_E1AP_ID_I_AB_UP_TNL_ADDRESS_UPD);
  auto& ack           = ack_msg.pdu.successful_outcome().value.iab_up_tnl_address_upd_ack();
  ack->transaction_id = tid;
  e1ap_iab_up_tnl_address_update_response expected;
  expected.success = true;
  expected.ul_up_tnl_address_to_update_list.push_back(
      {.old_ip_address = transport_layer_address::create_from_string("10.53.2.12"),
       .new_ip_address = transport_layer_address::create_from_string("10.53.3.11")});
  fill_asn1_iab_up_tnl_address_update_ack(*ack, expected);

  e1ap->handle_message(ack_msg);
  ASSERT_TRUE(t.ready());
  EXPECT_TRUE(t.get().success);
  ASSERT_EQ(t.get().ul_up_tnl_address_to_update_list.size(), 1U);
  EXPECT_EQ(t.get().ul_up_tnl_address_to_update_list[0].new_ip_address,
            transport_layer_address::create_from_string("10.53.3.11"));
}

TEST_F(e1ap_cu_cp_test, when_iab_psk_notification_sent_then_pdu_is_encoded)
{
  e1ap_iab_psk_notification notif;
  notif.psk_info_list.push_back({.iab_donor_cu_up_psk        = byte_buffer::create({0xaa, 0xbb, 0xcc, 0xdd}).value(),
                                 .iab_donor_cu_up_ip_address = transport_layer_address::create_from_string("10.53.2.11"),
                                 .iab_du_ip_address          = transport_layer_address::create_from_string("10.53.3.10")});
  e1ap->handle_iab_psk_notification(notif);

  ASSERT_EQ(e1ap_pdu_notifier.last_e1ap_msg.pdu.type().value, asn1::e1ap::e1ap_pdu_c::types_opts::init_msg);
  ASSERT_EQ(e1ap_pdu_notifier.last_e1ap_msg.pdu.init_msg().value.type().value,
            asn1::e1ap::e1ap_elem_procs_o::init_msg_c::types_opts::iabpsk_notif);
  const auto& psk_msg = e1ap_pdu_notifier.last_e1ap_msg.pdu.init_msg().value.iabpsk_notif();
  ASSERT_EQ(psk_msg->iab_donor_cu_up_psk_info.size(), 1U);
}
