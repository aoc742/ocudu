// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "f1ap_du_test_helpers.h"
#include "lib/f1ap/asn1_helpers.h"
#include "tests/test_doubles/f1ap/f1ap_test_messages.h"
#include "ocudu/asn1/f1ap/common.h"
#include "ocudu/asn1/f1ap/f1ap_pdu_contents.h"
#include "ocudu/asn1/f1ap/f1ap_pdu_contents_ue.h"
#include "ocudu/du/du_cell_config_helpers.h"
#include <gtest/gtest.h>

using namespace ocudu;
using namespace odu;

class f1ap_du_iab_test : public f1ap_du_test
{
protected:
  f1ap_du_iab_test()
  {
    run_f1_setup_procedure();
    this->f1c_gw.clear_tx_pdus();
  }
};

TEST_F(f1ap_du_iab_test, when_cu_sends_iab_tnl_address_request_then_du_replies_with_response)
{
  this->f1ap_du_cfg_handler.next_iab_tnl_addr_response.success = true;
  this->f1ap_du_cfg_handler.next_iab_tnl_addr_response.allocated_tnl_addresses.push_back(
      f1ap_iab_tnl_address{.type      = f1ap_iab_tnl_address::addr_type::ipv4,
                           .ipv4_addr = {10, 53, 3, 10},
                           .usage     = f1ap_iab_tnl_address_usage::f1_c});

  f1ap_message msg;
  msg.pdu.set_init_msg().load_info_obj(ASN1_F1AP_ID_IAB_TNL_ADDRESS_ALLOC);
  auto& req           = msg.pdu.init_msg().value.iab_tnl_address_request();
  req->transaction_id = 7;
  f1ap_iab_tnl_address_request domain_req;
  domain_req.ipv4_addresses_requested = f1ap_iab_tnl_addresses_requested{.all_traffic = 1};
  fill_asn1_iab_tnl_address_request(*req, domain_req);

  this->f1ap->handle_message(msg);

  ASSERT_TRUE(this->f1ap_du_cfg_handler.last_iab_tnl_addr_request.has_value());
  ASSERT_EQ(this->f1c_gw.last_tx_pdu().pdu.type().value, asn1::f1ap::f1ap_pdu_c::types::successful_outcome);
  ASSERT_EQ(this->f1c_gw.last_tx_pdu().pdu.successful_outcome().value.type().value,
            asn1::f1ap::f1ap_elem_procs_o::successful_outcome_c::types_opts::iab_tnl_address_resp);
  const auto& resp = this->f1c_gw.last_tx_pdu().pdu.successful_outcome().value.iab_tnl_address_resp();
  EXPECT_EQ(resp->transaction_id, 7U);
}

TEST_F(f1ap_du_iab_test, when_gnb_cu_config_update_contains_iab_barring_then_du_receives_flags)
{
  f1ap_message msg;
  msg.pdu.set_init_msg().load_info_obj(ASN1_F1AP_ID_GNB_CU_CFG_UPD);
  auto& req                              = msg.pdu.init_msg().value.gnb_cu_cfg_upd();
  req->transaction_id                    = 11;
  req->cells_to_be_barred_list_present   = true;
  req->cells_to_be_barred_list.resize(1);
  req->cells_to_be_barred_list[0].load_info_obj(ASN1_F1AP_ID_CELLS_TO_BE_BARRED_ITEM);
  auto& item = req->cells_to_be_barred_list[0]->cells_to_be_barred_item();
  item.nr_cgi = cgi_to_asn1(nr_cell_global_id_t{plmn_identity::test_value(), nr_cell_identity::create(0).value()});
  item.cell_barred                       = asn1::f1ap::cell_barred_opts::not_barred;
  item.ie_exts_present                   = true;
  item.ie_exts.iab_barred_present        = true;
  item.ie_exts.iab_barred                = asn1::f1ap::iab_barred_opts::barred;
  item.ie_exts.mobile_iab_barred_present = true;
  item.ie_exts.mobile_iab_barred         = asn1::f1ap::mobile_iab_barred_opts::barred;

  this->f1ap->handle_message(msg);

  ASSERT_TRUE(this->f1ap_du_cfg_handler.last_cu_upd_req.has_value());
  ASSERT_EQ(this->f1ap_du_cfg_handler.last_cu_upd_req->cells_to_bar.size(), 1U);
  const auto& bar = this->f1ap_du_cfg_handler.last_cu_upd_req->cells_to_bar[0];
  EXPECT_FALSE(bar.barred);
  ASSERT_TRUE(bar.iab_barred.has_value());
  EXPECT_TRUE(*bar.iab_barred);
  ASSERT_TRUE(bar.mobile_iab_barred.has_value());
  EXPECT_TRUE(*bar.mobile_iab_barred);
}

TEST_F(f1ap_du_iab_test, when_ue_context_modification_has_bh_chs_and_bap_address_then_du_receives_and_responds)
{
  ue_test_context* ue = run_f1ap_ue_create(to_du_ue_index(0));
  ASSERT_NE(ue, nullptr);
  f1ap_message setup_msg = test_helpers::generate_ue_context_setup_request(
      gnb_cu_ue_f1ap_id_t{0}, gnb_du_ue_f1ap_id_t{0}, 1, {}, config_helpers::make_default_du_cell_config().nr_cgi);
  run_ue_context_setup_procedure(to_du_ue_index(0), setup_msg);
  this->f1c_gw.clear_tx_pdus();

  f1ap_bh_ch_setupmod setup_ch;
  setup_ch.bh_rlc_ch_id = 1;
  this->f1ap_du_cfg_handler.next_ue_context_update_response.result = true;
  this->f1ap_du_cfg_handler.next_ue_context_update_response.bh_chs_setup.push_back(setup_ch);

  f1ap_message mod_msg = test_helpers::generate_ue_context_modification_request(ue->gnb_du_ue_f1ap_id.value(),
                                                                                ue->gnb_cu_ue_f1ap_id.value());
  auto&        req     = *mod_msg.pdu.init_msg().value.ue_context_mod_request();

  f1ap_bh_ch_to_setup bh_ch;
  bh_ch.bh_rlc_ch_id                       = 1;
  bh_ch.mode                               = rlc_mode::am;
  bh_ch.bap_layer_bh_rlc_map_to_add.push_back({.mapping_info_idx = 0, .next_hop_bap_address = 0x005});
  req.bh_chs_to_be_setup_mod_list_present = true;
  req.bh_chs_to_be_setup_mod_list = make_bh_chs_to_be_setup_mod_list(span<const f1ap_bh_ch_to_setup>(&bh_ch, 1));

  this->f1ap->handle_message(mod_msg);

  ASSERT_TRUE(this->f1ap_du_cfg_handler.last_ue_context_update_req.has_value());
  ASSERT_EQ(this->f1ap_du_cfg_handler.last_ue_context_update_req->bh_chs_to_setup.size(), 1U);
  EXPECT_EQ(this->f1ap_du_cfg_handler.last_ue_context_update_req->bh_chs_to_setup[0].bh_rlc_ch_id, 1U);
  ASSERT_TRUE(this->f1ap_du_cfg_handler.last_ue_context_update_req->cfg_bap_address.has_value());
  EXPECT_EQ(*this->f1ap_du_cfg_handler.last_ue_context_update_req->cfg_bap_address, 0x005);

  ASSERT_EQ(this->f1c_gw.last_tx_pdu().pdu.type().value, asn1::f1ap::f1ap_pdu_c::types::successful_outcome);
  const auto& resp = this->f1c_gw.last_tx_pdu().pdu.successful_outcome().value.ue_context_mod_resp();
  ASSERT_TRUE(resp->bh_chs_setup_mod_list_present);
  ASSERT_EQ(resp->bh_chs_setup_mod_list.size(), 1U);
}
