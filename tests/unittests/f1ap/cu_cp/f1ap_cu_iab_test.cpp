// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "f1ap_cu_test_helpers.h"
#include "lib/f1ap/asn1_helpers.h"
#include "ocudu/asn1/f1ap/common.h"
#include "ocudu/asn1/f1ap/f1ap_pdu_contents.h"
#include "ocudu/support/async/async_test_utils.h"
#include <gtest/gtest.h>

using namespace ocudu;
using namespace ocucp;
using namespace asn1::f1ap;

class f1ap_cu_iab_test : public f1ap_cu_test
{
protected:
  f1ap_cu_iab_test() : f1ap_cu_test(f1ap_configuration{.proc_timeout = std::chrono::milliseconds{100}}) {}
};

TEST_F(f1ap_cu_iab_test, when_iab_tnl_address_allocation_succeeds_then_addresses_are_returned)
{
  f1ap_iab_tnl_address_request req;
  req.ipv4_addresses_requested = f1ap_iab_tnl_addresses_requested{.all_traffic = 1};

  async_task<f1ap_iab_tnl_address_response>         t = f1ap->handle_iab_tnl_address_allocation(req);
  lazy_task_launcher<f1ap_iab_tnl_address_response> t_launcher(t);

  ASSERT_FALSE(t.ready());
  ASSERT_EQ(this->f1ap_pdu_notifier.last_f1ap_msg.pdu.type().value, f1ap_pdu_c::types::init_msg);
  ASSERT_EQ(this->f1ap_pdu_notifier.last_f1ap_msg.pdu.init_msg().value.type().value,
            f1ap_elem_procs_o::init_msg_c::types_opts::iab_tnl_address_request);

  const uint16_t tid =
      this->f1ap_pdu_notifier.last_f1ap_msg.pdu.init_msg().value.iab_tnl_address_request()->transaction_id;

  f1ap_message resp_msg;
  resp_msg.pdu.set_successful_outcome().load_info_obj(ASN1_F1AP_ID_IAB_TNL_ADDRESS_ALLOC);
  auto& resp           = resp_msg.pdu.successful_outcome().value.iab_tnl_address_resp();
  resp->transaction_id = tid;
  f1ap_iab_tnl_address_response expected_resp;
  expected_resp.success = true;
  expected_resp.allocated_tnl_addresses.push_back(
      f1ap_iab_tnl_address{.type      = f1ap_iab_tnl_address::addr_type::ipv4,
                           .ipv4_addr = {10, 53, 3, 10},
                           .usage     = f1ap_iab_tnl_address_usage::f1_c});
  fill_asn1_iab_tnl_address_response(*resp, expected_resp);

  this->f1ap->handle_message(resp_msg);
  ASSERT_TRUE(t.ready());
  EXPECT_TRUE(t.get().success);
  ASSERT_EQ(t.get().allocated_tnl_addresses.size(), 1U);
  EXPECT_EQ(t.get().allocated_tnl_addresses[0].ipv4_addr, (std::array<uint8_t, 4>{10, 53, 3, 10}));
}

TEST_F(f1ap_cu_iab_test, when_bap_mapping_configuration_ack_received_then_procedure_succeeds)
{
  f1ap_bap_mapping_configuration_request req;
  req.bh_routing_info_added_list.push_back(
      {.routing_id = {.bap_address = 0x002, .bap_path_id = 0x001}, .next_hop_bap_address = 0x001});

  async_task<f1ap_bap_mapping_configuration_response>         t = f1ap->handle_bap_mapping_configuration(req);
  lazy_task_launcher<f1ap_bap_mapping_configuration_response> t_launcher(t);

  ASSERT_FALSE(t.ready());
  ASSERT_EQ(this->f1ap_pdu_notifier.last_f1ap_msg.pdu.type().value, f1ap_pdu_c::types::init_msg);
  ASSERT_EQ(this->f1ap_pdu_notifier.last_f1ap_msg.pdu.init_msg().value.type().value,
            f1ap_elem_procs_o::init_msg_c::types_opts::bap_map_cfg);

  const uint16_t tid = this->f1ap_pdu_notifier.last_f1ap_msg.pdu.init_msg().value.bap_map_cfg()->transaction_id;

  f1ap_message ack_msg;
  ack_msg.pdu.set_successful_outcome().load_info_obj(ASN1_F1AP_ID_BAP_MAP_CFG);
  auto& ack           = ack_msg.pdu.successful_outcome().value.bap_map_cfg_ack();
  ack->transaction_id = tid;
  this->f1ap->handle_message(ack_msg);

  ASSERT_TRUE(t.ready());
  EXPECT_TRUE(t.get().success);
}

TEST_F(f1ap_cu_iab_test, when_iab_up_cfg_upd_response_received_then_procedure_succeeds)
{
  f1ap_iab_up_configuration_update_request req;
  req.ul_up_tnl_address_to_update_list.push_back(
      {.old_ip_address = transport_layer_address::create_from_string("10.53.3.10"),
       .new_ip_address = transport_layer_address::create_from_string("10.53.3.11")});

  async_task<f1ap_iab_up_configuration_update_response>         t = f1ap->handle_iab_up_configuration_update(req);
  lazy_task_launcher<f1ap_iab_up_configuration_update_response> t_launcher(t);

  ASSERT_FALSE(t.ready());
  ASSERT_EQ(this->f1ap_pdu_notifier.last_f1ap_msg.pdu.init_msg().value.type().value,
            f1ap_elem_procs_o::init_msg_c::types_opts::iab_up_cfg_upd_request);

  const uint16_t tid =
      this->f1ap_pdu_notifier.last_f1ap_msg.pdu.init_msg().value.iab_up_cfg_upd_request()->transaction_id;

  f1ap_message resp_msg;
  resp_msg.pdu.set_successful_outcome().load_info_obj(ASN1_F1AP_ID_IAB_UP_CFG_UPD);
  auto& resp           = resp_msg.pdu.successful_outcome().value.iab_up_cfg_upd_resp();
  resp->transaction_id = tid;
  this->f1ap->handle_message(resp_msg);

  ASSERT_TRUE(t.ready());
  EXPECT_TRUE(t.get().success);
}

TEST_F(f1ap_cu_iab_test, when_miab_f1_setup_triggering_and_outcome_sent_then_messages_are_encoded)
{
  f1ap_miab_f1_setup_triggering trig;
  trig.target_plmn           = plmn_identity::test_value();
  trig.target_gnb_id         = {0x1234, 22};
  trig.target_gnb_ip_address = transport_layer_address::create_from_string("10.53.1.10");

  f1ap->handle_miab_f1_setup_triggering(trig);
  ASSERT_EQ(this->f1ap_pdu_notifier.last_f1ap_msg.pdu.type().value, f1ap_pdu_c::types::init_msg);
  ASSERT_EQ(this->f1ap_pdu_notifier.last_f1ap_msg.pdu.init_msg().value.type().value,
            f1ap_elem_procs_o::init_msg_c::types_opts::miabf1_setup_trigger);

  f1ap_miab_f1_setup_outcome_notification notif;
  notif.success = true;
  f1ap->handle_miab_f1_setup_outcome_notification(notif);
  ASSERT_EQ(this->f1ap_pdu_notifier.last_f1ap_msg.pdu.type().value, f1ap_pdu_c::types::init_msg);
  ASSERT_EQ(this->f1ap_pdu_notifier.last_f1ap_msg.pdu.init_msg().value.type().value,
            f1ap_elem_procs_o::init_msg_c::types_opts::miabf1_setup_outcome_notif);
}

TEST_F(f1ap_cu_iab_test, when_gnb_cu_config_update_has_iab_barring_then_ie_exts_are_encoded)
{
  f1ap_gnb_cu_configuration_update req = create_gnb_cu_configuration_update();
  f1ap_cell_to_bar                 bar;
  bar.cgi               = nr_cell_global_id_t{plmn_identity::test_value(), nr_cell_identity::create(5).value()};
  bar.barred            = false;
  bar.iab_barred        = true;
  bar.mobile_iab_barred = false;
  req.cells_to_be_barred_list.push_back(bar);

  async_task<f1ap_gnb_cu_configuration_update_response>         t = f1ap->handle_gnb_cu_configuration_update(req);
  lazy_task_launcher<f1ap_gnb_cu_configuration_update_response> t_launcher(t);

  ASSERT_EQ(this->f1ap_pdu_notifier.last_f1ap_msg.pdu.init_msg().value.type().value,
            f1ap_elem_procs_o::init_msg_c::types_opts::gnb_cu_cfg_upd);
  const auto& asn1_req = this->f1ap_pdu_notifier.last_f1ap_msg.pdu.init_msg().value.gnb_cu_cfg_upd();
  ASSERT_TRUE(asn1_req->cells_to_be_barred_list_present);
  ASSERT_EQ(asn1_req->cells_to_be_barred_list.size(), 1U);
  const auto& item = asn1_req->cells_to_be_barred_list[0]->cells_to_be_barred_item();
  ASSERT_TRUE(item.ie_exts_present);
  ASSERT_TRUE(item.ie_exts.iab_barred_present);
  EXPECT_EQ(item.ie_exts.iab_barred.value, iab_barred_opts::barred);
  ASSERT_TRUE(item.ie_exts.mobile_iab_barred_present);
  EXPECT_EQ(item.ie_exts.mobile_iab_barred.value, mobile_iab_barred_opts::not_barred);
}

TEST_F(f1ap_cu_iab_test, when_du_initiates_iab_tnl_up_cfg_and_miab_outcome_then_forwarded_to_du_processor_notifier)
{
  // 1. DU-initiated Proc 34 IABTNLAddressRequest -> delegates to du_processor_notifier.
  this->du_processor_notifier.next_iab_tnl_address_response = {
      .success                 = true,
      .allocated_tnl_addresses = {{.type      = f1ap_iab_tnl_address::addr_type::ipv4,
                                   .ipv4_addr = {10, 53, 3, 55},
                                   .usage     = f1ap_iab_tnl_address_usage::f1_c}}};
  f1ap_message                 tnl_req_msg;
  f1ap_iab_tnl_address_request tnl_req;
  tnl_req.ipv4_addresses_requested = f1ap_iab_tnl_addresses_requested{.f1_c = 1};
  tnl_req_msg.pdu.set_init_msg().load_info_obj(ASN1_F1AP_ID_IAB_TNL_ADDRESS_ALLOC);
  tnl_req_msg.pdu.init_msg().value.iab_tnl_address_request()->transaction_id = 11;
  fill_asn1_iab_tnl_address_request(*tnl_req_msg.pdu.init_msg().value.iab_tnl_address_request(), tnl_req);
  this->f1ap->handle_message(tnl_req_msg);

  ASSERT_TRUE(this->du_processor_notifier.last_iab_tnl_address_request.has_value());
  ASSERT_EQ(this->f1ap_pdu_notifier.last_f1ap_msg.pdu.type().value, f1ap_pdu_c::types::successful_outcome);
  ASSERT_EQ(this->f1ap_pdu_notifier.last_f1ap_msg.pdu.successful_outcome().value.type().value,
            f1ap_elem_procs_o::successful_outcome_c::types_opts::iab_tnl_address_resp);
  const auto parsed_tnl =
      asn1_to_iab_tnl_address_response(*this->f1ap_pdu_notifier.last_f1ap_msg.pdu.successful_outcome().value.iab_tnl_address_resp());
  ASSERT_EQ(parsed_tnl.allocated_tnl_addresses.size(), 1U);
  EXPECT_EQ(parsed_tnl.allocated_tnl_addresses[0].ipv4_addr, (std::array<uint8_t, 4>{10, 53, 3, 55}));

  // 2. DU-initiated Proc 35 IABUPConfigurationUpdate -> delegates to du_processor_notifier.
  this->du_processor_notifier.next_iab_up_cfg_upd_response = {.success = true};
  f1ap_message                             up_req_msg;
  f1ap_iab_up_configuration_update_request up_req;
  up_req.ul_up_tnl_address_to_update_list.push_back(
      {.old_ip_address = transport_layer_address::create_from_string("10.53.3.1"),
       .new_ip_address = transport_layer_address::create_from_string("10.53.3.2")});
  up_req_msg.pdu.set_init_msg().load_info_obj(ASN1_F1AP_ID_IAB_UP_CFG_UPD);
  up_req_msg.pdu.init_msg().value.iab_up_cfg_upd_request()->transaction_id = 12;
  fill_asn1_iab_up_cfg_upd_request(*up_req_msg.pdu.init_msg().value.iab_up_cfg_upd_request(), up_req);
  this->f1ap->handle_message(up_req_msg);

  ASSERT_TRUE(this->du_processor_notifier.last_iab_up_cfg_upd_request.has_value());
  ASSERT_EQ(this->f1ap_pdu_notifier.last_f1ap_msg.pdu.type().value, f1ap_pdu_c::types::successful_outcome);
  ASSERT_EQ(this->f1ap_pdu_notifier.last_f1ap_msg.pdu.successful_outcome().value.type().value,
            f1ap_elem_procs_o::successful_outcome_c::types_opts::iab_up_cfg_upd_resp);

  // 3. DU-initiated Proc 91 MIABF1SetupOutcomeNotification -> delegates to du_processor_notifier.
  f1ap_message                            notif_msg;
  f1ap_miab_f1_setup_outcome_notification notif;
  notif.success = true;
  notif_msg.pdu.set_init_msg().load_info_obj(ASN1_F1AP_ID_MIABF1_SETUP_OUTCOME_NOTIF);
  fill_asn1_miab_f1_setup_outcome_notif(*notif_msg.pdu.init_msg().value.miabf1_setup_outcome_notif(), notif);
  this->f1ap->handle_message(notif_msg);

  ASSERT_TRUE(this->du_processor_notifier.last_miab_f1_setup_outcome_notif.has_value());
  EXPECT_TRUE(this->du_processor_notifier.last_miab_f1_setup_outcome_notif->success);
}
