// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/adt/byte_buffer.h"
#include "ocudu/ran/cause/e1ap_cause.h"
#include "ocudu/support/io/transport_layer_address.h"
#include <optional>
#include <vector>

namespace ocudu {

/// Old/New UP TNL address update pair used in IAB-UPTNLAddressUpdate (TS 37.483 / TS 38.463 proc 24).
struct e1ap_up_tnl_address_update_item {
  transport_layer_address old_ip_address;
  transport_layer_address new_ip_address;
};

/// E1AP IAB-UPTNLAddressUpdate Request (CU-CP -> CU-UP, proc 24).
struct e1ap_iab_up_tnl_address_update_request {
  std::vector<e1ap_up_tnl_address_update_item> dl_up_tnl_address_to_update_list;
};

/// E1AP IAB-UPTNLAddressUpdate Response / Failure (CU-UP -> CU-CP, proc 24).
struct e1ap_iab_up_tnl_address_update_response {
  bool                                         success = false;
  std::vector<e1ap_up_tnl_address_update_item> ul_up_tnl_address_to_update_list;
  std::optional<e1ap_cause_t>                  cause;
};

/// IAB-Donor-CU-UPPSKInfo item inside IABPSKNotification (proc 28).
struct e1ap_iab_donor_cu_up_psk_info_item {
  byte_buffer             iab_donor_cu_up_psk;
  transport_layer_address iab_donor_cu_up_ip_address;
  transport_layer_address iab_du_ip_address;

  e1ap_iab_donor_cu_up_psk_info_item copy() const
  {
    return {iab_donor_cu_up_psk.copy(), iab_donor_cu_up_ip_address, iab_du_ip_address};
  }
};

/// E1AP IABPSKNotification (CU-CP -> CU-UP, proc 28, Class 2).
struct e1ap_iab_psk_notification {
  std::vector<e1ap_iab_donor_cu_up_psk_info_item> psk_info_list;

  e1ap_iab_psk_notification copy() const
  {
    e1ap_iab_psk_notification out;
    out.psk_info_list.reserve(psk_info_list.size());
    for (const auto& item : psk_info_list) {
      out.psk_info_list.push_back(item.copy());
    }
    return out;
  }
};

} // namespace ocudu
