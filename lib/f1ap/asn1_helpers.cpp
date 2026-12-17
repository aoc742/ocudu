// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "asn1_helpers.h"
#include "ocudu/adt/format.h"
#include "ocudu/asn1/f1ap/common.h"
#include "ocudu/asn1/f1ap/f1ap_ies.h"
#include "ocudu/ran/qos/five_qi_qos_mapping.h"
#include "ocudu/ran/resource_allocation/sliv.h"
#include "ocudu/ran/srs/srs_configuration.h"
#include "fmt/format.h"

using namespace ocudu;
using namespace asn1::f1ap;

f1ap_cause_t ocudu::asn1_to_cause(asn1::f1ap::cause_c asn1_cause)
{
  f1ap_cause_t cause;

  switch (asn1_cause.type()) {
    case asn1::f1ap::cause_c::types_opts::radio_network:
      cause = static_cast<f1ap_cause_radio_network_t>(asn1_cause.radio_network().value);
      break;
    case asn1::f1ap::cause_c::types_opts::transport:
      cause = static_cast<f1ap_cause_transport_t>(asn1_cause.transport().value);
      break;
    case asn1::f1ap::cause_c::types_opts::protocol:
      cause = static_cast<cause_protocol_t>(asn1_cause.protocol().value);
      break;
    case asn1::f1ap::cause_c::types_opts::misc:
      cause = static_cast<cause_misc_t>(asn1_cause.misc().value);
      break;
    default:
      // The ASN.1 defines no Cause extension. Use the unspecified cause for an unknown extension.
      cause = cause_misc_t::unspecified;
  }

  return cause;
}

/// \brief Convert \c f1ap_cause_t type to F1AP cause.
/// \param cause The f1ap_cause_t type.
/// \return The F1AP cause.
asn1::f1ap::cause_c ocudu::cause_to_asn1(f1ap_cause_t cause)
{
  asn1::f1ap::cause_c asn1_cause;

  if (const auto* result = std::get_if<f1ap_cause_radio_network_t>(&cause)) {
    asn1_cause.set_radio_network() = static_cast<asn1::f1ap::cause_radio_network_opts::options>(*result);
    return asn1_cause;
  }
  if (const auto* result = std::get_if<f1ap_cause_transport_t>(&cause)) {
    asn1_cause.set_transport() = static_cast<asn1::f1ap::cause_transport_opts::options>(*result);
    return asn1_cause;
  }
  if (const auto* result = std::get_if<cause_protocol_t>(&cause)) {
    asn1_cause.set_protocol() = static_cast<asn1::f1ap::cause_protocol_opts::options>(*result);
    return asn1_cause;
  }
  if (const auto* result = std::get_if<cause_misc_t>(&cause)) {
    asn1_cause.set_misc() = static_cast<asn1::f1ap::cause_misc_opts::options>(*result);
    return asn1_cause;
  }

  report_fatal_error("Cannot convert cause to F1AP type: {}", cause);
  return asn1_cause;
}

expected<nr_cell_global_id_t> ocudu::cgi_from_asn1(const asn1::f1ap::nr_cgi_s& asn1_cgi)
{
  auto plmn = plmn_identity::from_bytes(asn1_cgi.plmn_id.to_bytes());
  if (not plmn.has_value()) {
    return make_unexpected(plmn.error());
  }
  auto nci = nr_cell_identity::create(asn1_cgi.nr_cell_id.to_number());
  if (not nci.has_value()) {
    return make_unexpected(nci.error());
  }
  return nr_cell_global_id_t{plmn.value(), nci.value()};
}

asn1::f1ap::nr_cgi_s ocudu::cgi_to_asn1(const nr_cell_global_id_t& cgi)
{
  asn1::f1ap::nr_cgi_s asn1_nr_cgi;
  asn1_nr_cgi.nr_cell_id.from_number(cgi.nci.value());
  asn1_nr_cgi.plmn_id = cgi.plmn_id.to_bytes();
  return asn1_nr_cgi;
}

expected<nr_cell_identity> ocudu::nr_cell_id_from_asn1(asn1::f1ap::nr_cgi_s& f1ap_cgi)
{
  return nr_cell_identity::create(f1ap_cgi.nr_cell_id.to_number());
}

static pdcp_sn_size pdcp_sn_size_from_f1ap_asn1(const pdcp_sn_len_e& asn1_pdcp_sn_size)
{
  switch (asn1_pdcp_sn_size) {
    case pdcp_sn_len_opts::twelve_bits:
      return pdcp_sn_size::size12bits;
    case pdcp_sn_len_opts::eighteen_bits:
      return pdcp_sn_size::size18bits;
    default:
      return pdcp_sn_size::invalid;
  }
}

static pdcp_sn_len_e pdcp_sn_size_to_f1ap_asn1(pdcp_sn_size sn_size)
{
  switch (sn_size) {
    case pdcp_sn_size::size12bits:
      return asn1::f1ap::pdcp_sn_len_opts::twelve_bits;
    case pdcp_sn_size::size18bits:
      return asn1::f1ap::pdcp_sn_len_opts::eighteen_bits;
    default:
      return asn1::f1ap::pdcp_sn_len_opts::nulltype;
  }
}

// Helper function to fill asn1 DRBs-SetupMod and DRBs-Modified types.
template <typename ASN1Type>
static void fill_drb_setup_mod_common(ASN1Type& asn1obj, const f1ap_drb_setupmod& drb)
{
  asn1obj.drb_id       = to_underlying(drb.drb_id);
  asn1obj.lcid_present = drb.lcid.has_value();
  if (asn1obj.lcid_present) {
    asn1obj.lcid = drb.lcid.value();
  }
  asn1obj.dl_up_tnl_info_to_be_setup_list.resize(drb.dluptnl_info_list.size());
  for (unsigned j = 0; j != drb.dluptnl_info_list.size(); ++j) {
    up_transport_layer_info_to_asn1(asn1obj.dl_up_tnl_info_to_be_setup_list[j].dl_up_tnl_info,
                                    drb.dluptnl_info_list[j]);
  }
}

static std::vector<up_transport_layer_info>
make_ul_up_tnl_info_list(const asn1::f1ap::ul_up_tnl_info_to_be_setup_list_l& asn1_list)
{
  std::vector<up_transport_layer_info> uluptnl_info_list;
  uluptnl_info_list.reserve(asn1_list.size());
  for (const auto& tnl_info : asn1_list) {
    uluptnl_info_list.push_back(asn1_to_up_transport_layer_info(tnl_info.ul_up_tnl_info));
  }
  return uluptnl_info_list;
}

static std::vector<up_transport_layer_info>
make_dl_up_tnl_info_list(const asn1::f1ap::dl_up_tnl_info_to_be_setup_list_l& asn1_list)
{
  std::vector<up_transport_layer_info> uptnl_info_list;
  uptnl_info_list.reserve(asn1_list.size());
  for (const auto& tnl_info : asn1_list) {
    uptnl_info_list.push_back(asn1_to_up_transport_layer_info(tnl_info.dl_up_tnl_info));
  }
  return uptnl_info_list;
}

static ul_up_tnl_info_to_be_setup_list_l make_asn1_ul_up_tnl_info_list(span<const up_transport_layer_info> list)
{
  asn1::f1ap::ul_up_tnl_info_to_be_setup_list_l ret;
  ret.resize(list.size());
  for (unsigned i = 0; i != list.size(); ++i) {
    up_transport_layer_info_to_asn1(ret[i].ul_up_tnl_info, list[i]);
  }
  return ret;
}

static rlc_mode get_rlc_mode(const asn1::f1ap::rlc_mode_e& asn1type)
{
  switch (asn1type) {
    case asn1::f1ap::rlc_mode_opts::rlc_am:
      return rlc_mode::am;
    case asn1::f1ap::rlc_mode_opts::rlc_um_bidirectional:
      return rlc_mode::um_bidir;
    case asn1::f1ap::rlc_mode_opts::rlc_um_unidirectional_ul:
      return rlc_mode::um_unidir_ul;
    case asn1::f1ap::rlc_mode_opts::rlc_um_unidirectional_dl:
      return rlc_mode::um_unidir_dl;
    default:
      break;
  }
  report_fatal_error("Invalid RLC mode");
}

/// \brief Convert \c rlc_mode to F1AP ASN.1.
/// \param rlc_mod The common type RLC mode.
/// \return The ASN.1 RLC mode.
static rlc_mode_e rlc_mode_to_f1ap_asn1(const rlc_mode& mode)
{
  rlc_mode_e asn1type;
  switch (mode) {
    case rlc_mode::am:
      return rlc_mode_opts::rlc_am;
    case rlc_mode::um_bidir:
      return rlc_mode_opts::rlc_um_bidirectional;
    case rlc_mode::um_unidir_ul:
      return rlc_mode_opts::rlc_um_unidirectional_ul;
    case rlc_mode::um_unidir_dl:
      return rlc_mode_opts::rlc_um_unidirectional_dl;
    default:
      break;
  }
  return asn1type;
}

static f1ap_drb_info drb_info_from_f1ap_asn1(const asn1::f1ap::qos_info_c& asn1_qos)
{
  f1ap_drb_info out;

  // TODO: Handle Dynamic 5QI.
  const drb_info_s& asn1_drb_info = asn1_qos.choice_ext().value().drb_info();
  // Convert non-dynamic 5QI descriptor.
  const non_dyn_5qi_descriptor_s& asn1_non_dyn_5qi = asn1_drb_info.drb_qos.qos_characteristics.non_dyn_5qi();
  out.drb_qos.qos_desc                             = non_dyn_5qi_descriptor{};
  non_dyn_5qi_descriptor& nondyn_5qi               = out.drb_qos.qos_desc.get_nondyn_5qi();
  nondyn_5qi.five_qi                               = uint_to_five_qi(asn1_non_dyn_5qi.five_qi);
  out.drb_qos.alloc_retention_prio.prio_level_arp  = asn1_drb_info.drb_qos.ngran_alloc_retention_prio.prio_level;
  out.s_nssai.sst                                  = slice_service_type{(uint8_t)asn1_drb_info.snssai.sst.to_number()};
  if (asn1_drb_info.snssai.sd_present) {
    out.s_nssai.sd = slice_differentiator::create(asn1_drb_info.snssai.sd.to_number()).value();
  }

  // Note: As per TS 38.473, 9.3.1.45, "This IE shall be present for GBR QoS Flows only and is ignored otherwise."
  if (is_gbr_five_qi(nondyn_5qi.five_qi) and asn1_drb_info.drb_qos.gbr_qos_flow_info_present) {
    auto& gbr     = out.drb_qos.gbr_qos_info.emplace();
    gbr.max_br_dl = asn1_drb_info.drb_qos.gbr_qos_flow_info.max_flow_bit_rate_dl;
    gbr.max_br_ul = asn1_drb_info.drb_qos.gbr_qos_flow_info.max_flow_bit_rate_ul;
    gbr.gbr_dl    = asn1_drb_info.drb_qos.gbr_qos_flow_info.guaranteed_flow_bit_rate_dl;
    gbr.gbr_ul    = asn1_drb_info.drb_qos.gbr_qos_flow_info.guaranteed_flow_bit_rate_ul;
    if (asn1_drb_info.drb_qos.gbr_qos_flow_info.max_packet_loss_rate_dl_present) {
      gbr.max_packet_loss_rate_dl.emplace(asn1_drb_info.drb_qos.gbr_qos_flow_info.max_packet_loss_rate_dl);
    }
    if (asn1_drb_info.drb_qos.gbr_qos_flow_info.max_packet_loss_rate_ul_present) {
      gbr.max_packet_loss_rate_ul.emplace(asn1_drb_info.drb_qos.gbr_qos_flow_info.max_packet_loss_rate_ul);
    }
  }

  return out;
}

/// \brief Convert \c qos_characteristics_t to F1AP ASN.1.
/// \param qos_characteristics The common type QoS characteristics.
/// \return The ASN.1 QoS characteristics.
static asn1::f1ap::qos_characteristics_c qos_characteristics_to_f1ap_asn1(const qos_characteristics& qos_desc)
{
  asn1::f1ap::qos_characteristics_c asn1_qos_characteristics;

  if (qos_desc.is_dyn_5qi()) {
    auto&                     asn1_dyn_5qi      = asn1_qos_characteristics.set_dyn_5qi();
    const dyn_5qi_descriptor& dyn_5qi           = qos_desc.get_dyn_5qi();
    asn1_dyn_5qi.qos_prio_level                 = dyn_5qi.qos_prio_level.value();
    asn1_dyn_5qi.packet_delay_budget            = dyn_5qi.packet_delay_budget;
    asn1_dyn_5qi.packet_error_rate.per_scalar   = dyn_5qi.per.scalar;
    asn1_dyn_5qi.packet_error_rate.per_exponent = dyn_5qi.per.exponent;

    if (dyn_5qi.five_qi.has_value()) {
      asn1_dyn_5qi.five_qi_present = true;
      asn1_dyn_5qi.five_qi         = to_underlying(dyn_5qi.five_qi.value());
    }

    if (dyn_5qi.is_delay_critical.has_value()) {
      asn1_dyn_5qi.delay_crit_present = true;
      asn1_dyn_5qi.delay_crit.value   = dyn_5qi.is_delay_critical.value()
                                            ? asn1::f1ap::dyn_5qi_descriptor_s::delay_crit_opts::delay_crit
                                            : asn1::f1ap::dyn_5qi_descriptor_s::delay_crit_opts::non_delay_crit;
    }

    if (dyn_5qi.averaging_win.has_value()) {
      asn1_dyn_5qi.averaging_win_present = true;
      asn1_dyn_5qi.averaging_win         = dyn_5qi.averaging_win.value();
    }

    if (dyn_5qi.max_data_burst_volume.has_value()) {
      asn1_dyn_5qi.max_data_burst_volume_present = true;
      asn1_dyn_5qi.max_data_burst_volume         = dyn_5qi.max_data_burst_volume.value();
    }

  } else {
    auto&                         asn1_non_dyn_5qi = asn1_qos_characteristics.set_non_dyn_5qi();
    const non_dyn_5qi_descriptor& non_dyn_5qi      = qos_desc.get_nondyn_5qi();

    asn1_non_dyn_5qi.five_qi = to_underlying(non_dyn_5qi.five_qi);

    if (non_dyn_5qi.qos_prio_level.has_value()) {
      asn1_non_dyn_5qi.qos_prio_level_present = true;
      asn1_non_dyn_5qi.qos_prio_level         = non_dyn_5qi.qos_prio_level.value().value();
    }

    if (non_dyn_5qi.averaging_win.has_value()) {
      asn1_non_dyn_5qi.averaging_win_present = true;
      asn1_non_dyn_5qi.averaging_win         = non_dyn_5qi.averaging_win.value();
    }

    if (non_dyn_5qi.max_data_burst_volume.has_value()) {
      asn1_non_dyn_5qi.max_data_burst_volume_present = true;
      asn1_non_dyn_5qi.max_data_burst_volume         = non_dyn_5qi.max_data_burst_volume.value();
    }
  }

  return asn1_qos_characteristics;
}

static gbr_qos_flow_info_s gbr_qos_info_to_f1ap_asn1(const gbr_qos_flow_information& gbr_qos_info)
{
  gbr_qos_flow_info_s asn1_gbr_qos_info;
  asn1_gbr_qos_info.max_flow_bit_rate_dl        = gbr_qos_info.max_br_dl;
  asn1_gbr_qos_info.max_flow_bit_rate_ul        = gbr_qos_info.max_br_ul;
  asn1_gbr_qos_info.guaranteed_flow_bit_rate_dl = gbr_qos_info.gbr_dl;
  asn1_gbr_qos_info.guaranteed_flow_bit_rate_ul = gbr_qos_info.gbr_ul;

  if (gbr_qos_info.max_packet_loss_rate_dl.has_value()) {
    asn1_gbr_qos_info.max_packet_loss_rate_dl_present = true;
    asn1_gbr_qos_info.max_packet_loss_rate_dl         = gbr_qos_info.max_packet_loss_rate_dl.value();
  }

  if (gbr_qos_info.max_packet_loss_rate_ul.has_value()) {
    asn1_gbr_qos_info.max_packet_loss_rate_ul_present = true;
    asn1_gbr_qos_info.max_packet_loss_rate_ul         = gbr_qos_info.max_packet_loss_rate_ul.value();
  }

  return asn1_gbr_qos_info;
}

static qos_flow_level_qos_params_s
qos_flow_level_qos_params_to_f1ap_asn1(const qos_flow_level_qos_parameters& qos_params)
{
  qos_flow_level_qos_params_s asn1_qos_params;

  // Fill QoS characteristics.
  asn1_qos_params.qos_characteristics = qos_characteristics_to_f1ap_asn1(qos_params.qos_desc);

  // Fill alloc and retention prio.
  asn1_qos_params.ngran_alloc_retention_prio.prio_level = qos_params.alloc_retention_prio.prio_level_arp.value();
  asn1_qos_params.ngran_alloc_retention_prio.pre_emption_cap.value =
      qos_params.alloc_retention_prio.may_trigger_preemption
          ? asn1::f1ap::pre_emption_cap_opts::may_trigger_pre_emption
          : asn1::f1ap::pre_emption_cap_opts::shall_not_trigger_pre_emption;
  asn1_qos_params.ngran_alloc_retention_prio.pre_emption_vulnerability.value =
      qos_params.alloc_retention_prio.is_preemptable ? asn1::f1ap::pre_emption_vulnerability_opts::pre_emptable
                                                     : asn1::f1ap::pre_emption_vulnerability_opts::not_pre_emptable;

  // Fill GBR QoS info.
  if (qos_params.gbr_qos_info.has_value()) {
    asn1_qos_params.gbr_qos_flow_info_present = true;
    asn1_qos_params.gbr_qos_flow_info         = gbr_qos_info_to_f1ap_asn1(qos_params.gbr_qos_info.value());
  }

  // Fill reflective QoS attribute.
  if (qos_params.reflective_qos_attribute_subject_to) {
    asn1_qos_params.reflective_qos_attribute_present = true;
    asn1_qos_params.reflective_qos_attribute.value =
        asn1::f1ap::qos_flow_level_qos_params_s::reflective_qos_attribute_opts::subject_to;
  }

  return asn1_qos_params;
}

/// \brief Convert QoS info to F1AP ASN.1.
/// \param[in] qos_info The common type QoS info.
/// \return The ASN.1 QoS info.
static qos_info_c qos_info_to_f1ap_asn1(const f1ap_drb_info& drb_info)
{
  qos_info_c asn1type;
  asn1type.set_choice_ext();
  auto& choice_ext = asn1type.choice_ext();
  choice_ext.load_info_obj(ASN1_F1AP_ID_DRB_INFO);
  auto& asn1_drb_info = choice_ext.value().drb_info();

  // Fill QoS flow level qos params.
  asn1_drb_info.drb_qos = qos_flow_level_qos_params_to_f1ap_asn1(drb_info.drb_qos);

  // Fill S-NSSAI.
  asn1_drb_info.snssai.sst.from_number(drb_info.s_nssai.sst.value());
  if (drb_info.s_nssai.sd.is_set()) {
    asn1_drb_info.snssai.sd_present = true;
    asn1_drb_info.snssai.sd.from_number(drb_info.s_nssai.sd.value());
  }

  // Fill notif ctrl.
  if (drb_info.notif_ctrl.has_value()) {
    asn1_drb_info.notif_ctrl_present = true;
    asn1_drb_info.notif_ctrl         = drb_info.notif_ctrl.value() == ocudu::drb_notification_control::active
                                           ? notif_ctrl_opts::options::active
                                           : notif_ctrl_opts::options::not_active;
  }

  // Fill flows mapped to DRB list.
  for (const auto& qos_flow : drb_info.flows_mapped_to_drb_list) {
    asn1::f1ap::flows_mapped_to_drb_item_s asn1_flow;
    asn1_flow.qos_flow_id               = to_underlying(qos_flow.qos_flow_id);
    asn1_flow.qos_flow_level_qos_params = qos_flow_level_qos_params_to_f1ap_asn1(qos_flow.qos_flow_level_qos_params);

    asn1_drb_info.flows_mapped_to_drb_list.push_back(asn1_flow);
  }

  return asn1type;
}

f1ap_srb_to_setup ocudu::make_srb_to_setup(const asn1::f1ap::srbs_to_be_setup_item_s& asn1_type)
{
  f1ap_srb_to_setup srb_obj;
  srb_obj.srb_id = int_to_srb_id(asn1_type.srb_id);
  return srb_obj;
}

srbs_to_be_setup_list_l ocudu::make_srb_to_setup_list(span<const f1ap_srb_to_setup> srbs)
{
  srbs_to_be_setup_list_l asn1_type(srbs.size());
  for (unsigned i = 0; i != srbs.size(); ++i) {
    asn1_type[i].load_info_obj(ASN1_F1AP_ID_SRBS_TO_BE_SETUP_ITEM);
    asn1_type[i].value().srbs_to_be_setup_item().srb_id = srb_id_to_uint(srbs[i].srb_id);
  }
  return asn1_type;
}

srbs_to_be_setup_mod_list_l ocudu::make_srb_to_setupmod_list(span<const f1ap_srb_to_setup> srbs)
{
  srbs_to_be_setup_mod_list_l asn1_type(srbs.size());
  for (unsigned i = 0; i != srbs.size(); ++i) {
    asn1_type[i].load_info_obj(ASN1_F1AP_ID_SRBS_TO_BE_SETUP_MOD_ITEM);
    asn1_type[i].value().srbs_to_be_setup_mod_item().srb_id = srb_id_to_uint(srbs[i].srb_id);
  }
  return asn1_type;
}

srbs_setup_list_l ocudu::make_srb_setup_list(span<const srb_id_t> srbs)
{
  srbs_setup_list_l asn1_list(srbs.size());
  for (unsigned i = 0; i != srbs.size(); ++i) {
    asn1_list[i].load_info_obj(ASN1_F1AP_ID_SRBS_SETUP_ITEM);
    asn1_list[i].value().srbs_setup_item().srb_id = srb_id_to_uint(srbs[i]);
    asn1_list[i].value().srbs_setup_item().lcid   = srb_id_to_lcid(srbs[i]);
  }
  return asn1_list;
}

srbs_setup_mod_list_l ocudu::make_srb_setupmod_list(span<const srb_id_t> srbs)
{
  srbs_setup_mod_list_l asn1_list(srbs.size());
  for (unsigned i = 0; i != srbs.size(); ++i) {
    asn1_list[i].load_info_obj(ASN1_F1AP_ID_SRBS_SETUP_MOD_ITEM);
    asn1_list[i].value().srbs_setup_mod_item().srb_id = srb_id_to_uint(srbs[i]);
    asn1_list[i].value().srbs_setup_mod_item().lcid   = srb_id_to_lcid(srbs[i]);
  }
  return asn1_list;
}

template <typename T, typename ASN1Type>
void fill_common_srb_failed_to_setupmod(T& srb_item, const ASN1Type& asn1_type)
{
  srb_item.srb_id = int_to_srb_id(asn1_type.srb_id);
  if (asn1_type.cause_present) {
    srb_item.cause = asn1_to_cause(asn1_type.cause);
  }
}

f1ap_srb_failed_to_setup ocudu::make_srb_failed_to_setupmod(const srbs_failed_to_be_setup_item_s& asn1_type)
{
  f1ap_srb_failed_to_setup srb_item;
  fill_common_srb_failed_to_setupmod(srb_item, asn1_type);
  return srb_item;
}

f1ap_srb_failed_to_setup ocudu::make_srb_failed_to_setupmod(const srbs_failed_to_be_setup_mod_item_s& asn1_type)
{
  f1ap_srb_failed_to_setup srb_item;
  fill_common_srb_failed_to_setupmod(srb_item, asn1_type);
  return srb_item;
}

// Helper method common to DRBs-toBeSetup-Item and DRBs-toBeSetupMod-Item.
template <typename T, typename ASN1Type>
static void fill_drb_setup_common_fields(T& drb_obj, const ASN1Type& asn1_type)
{
  drb_obj.drb_id            = uint_to_drb_id(asn1_type.drb_id);
  drb_obj.mode              = get_rlc_mode(asn1_type.rlc_mode);
  drb_obj.uluptnl_info_list = make_ul_up_tnl_info_list(asn1_type.ul_up_tnl_info_to_be_setup_list);
  drb_obj.qos_info          = drb_info_from_f1ap_asn1(asn1_type.qos_info);
}

f1ap_drb_to_setup ocudu::make_drb_to_setup(const asn1::f1ap::drbs_to_be_setup_item_s& drb_item)
{
  f1ap_drb_to_setup drb_obj;
  fill_drb_setup_common_fields(drb_obj, drb_item);
  if (drb_item.ie_exts_present) {
    drb_obj.pdcp_sn_len = pdcp_sn_size_from_f1ap_asn1(drb_item.ie_exts.dl_pdcp_sn_len);
  }
  return drb_obj;
}

f1ap_drb_to_setup ocudu::make_drb_to_setup(const asn1::f1ap::drbs_to_be_setup_mod_item_s& drb_item)
{
  f1ap_drb_to_setup drb_obj;
  fill_drb_setup_common_fields(drb_obj, drb_item);
  if (drb_item.ie_exts_present) {
    if (drb_item.ie_exts.dl_pdcp_sn_len_present) {
      drb_obj.pdcp_sn_len = pdcp_sn_size_from_f1ap_asn1(drb_item.ie_exts.dl_pdcp_sn_len);
    }
  }
  return drb_obj;
}

f1ap_drb_to_modify ocudu::make_drb_to_modify(const asn1::f1ap::drbs_to_be_modified_item_s& drb_item)
{
  f1ap_drb_to_modify drb_obj;
  drb_obj.drb_id            = uint_to_drb_id(drb_item.drb_id);
  drb_obj.uluptnl_info_list = make_ul_up_tnl_info_list(drb_item.ul_up_tnl_info_to_be_setup_list);
  return drb_obj;
}

drbs_to_be_setup_item_s ocudu::make_drb_to_setup(const f1ap_drb_to_setup& drb_item)
{
  drbs_to_be_setup_item_s asn1type;
  asn1type.drb_id                          = to_underlying(drb_item.drb_id);
  asn1type.qos_info                        = qos_info_to_f1ap_asn1(drb_item.qos_info);
  asn1type.ul_up_tnl_info_to_be_setup_list = make_asn1_ul_up_tnl_info_list(drb_item.uluptnl_info_list);
  asn1type.rlc_mode                        = rlc_mode_to_f1ap_asn1(drb_item.mode);
  asn1type.ie_exts_present                 = true;
  asn1type.ie_exts.dl_pdcp_sn_len          = pdcp_sn_size_to_f1ap_asn1(drb_item.pdcp_sn_len);
  return asn1type;
}

drbs_to_be_setup_mod_item_s ocudu::make_drb_to_setupmod(const f1ap_drb_to_setup& drb_item)
{
  drbs_to_be_setup_mod_item_s asn1type;
  asn1type.drb_id                          = to_underlying(drb_item.drb_id);
  asn1type.qos_info                        = qos_info_to_f1ap_asn1(drb_item.qos_info);
  asn1type.ul_up_tnl_info_to_be_setup_list = make_asn1_ul_up_tnl_info_list(drb_item.uluptnl_info_list);
  asn1type.rlc_mode                        = rlc_mode_to_f1ap_asn1(drb_item.mode);
  asn1type.ie_exts_present                 = true;
  asn1type.ie_exts.dl_pdcp_sn_len_present  = true;
  asn1type.ie_exts.dl_pdcp_sn_len          = pdcp_sn_size_to_f1ap_asn1(drb_item.pdcp_sn_len);
  return asn1type;
}

drbs_to_be_modified_item_s ocudu::make_drb_to_mod(const f1ap_drb_to_modify& drb_item)
{
  drbs_to_be_modified_item_s asn1type;
  asn1type.drb_id                          = to_underlying(drb_item.drb_id);
  asn1type.ul_up_tnl_info_to_be_setup_list = make_asn1_ul_up_tnl_info_list(drb_item.uluptnl_info_list);
  return asn1type;
}

drbs_to_be_setup_list_l ocudu::make_drb_to_setup_list(span<const f1ap_drb_to_setup> drb_list)
{
  drbs_to_be_setup_list_l asn1_list(drb_list.size());
  for (unsigned i = 0; i != drb_list.size(); ++i) {
    asn1_list[i].load_info_obj(ASN1_F1AP_ID_DRBS_TO_BE_SETUP_ITEM);
    asn1_list[i]->drbs_to_be_setup_item() = make_drb_to_setup(drb_list[i]);
  }
  return asn1_list;
}

drbs_to_be_setup_mod_list_l ocudu::make_drb_to_setupmod_list(span<const f1ap_drb_to_setup> drb_list)
{
  drbs_to_be_setup_mod_list_l asn1_list(drb_list.size());
  for (unsigned i = 0; i != drb_list.size(); ++i) {
    asn1_list[i].load_info_obj(ASN1_F1AP_ID_DRBS_TO_BE_SETUP_MOD_ITEM);
    asn1_list[i]->drbs_to_be_setup_mod_item() = make_drb_to_setupmod(drb_list[i]);
  }
  return asn1_list;
}

drbs_to_be_modified_list_l ocudu::make_drb_to_modify_list(span<const f1ap_drb_to_modify> drb_list)
{
  drbs_to_be_modified_list_l asn1_list(drb_list.size());
  for (unsigned i = 0; i != drb_list.size(); ++i) {
    asn1_list[i].load_info_obj(ASN1_F1AP_ID_DRBS_TO_BE_MODIFIED_ITEM);
    asn1_list[i]->drbs_to_be_modified_item() = make_drb_to_mod(drb_list[i]);
  }
  return asn1_list;
}

asn1::f1ap::drbs_setup_list_l ocudu::make_drbs_setup_list(span<const f1ap_drb_setupmod> drbs)
{
  asn1::f1ap::drbs_setup_list_l list(drbs.size());
  for (unsigned i = 0; i != drbs.size(); ++i) {
    list[i].load_info_obj(ASN1_F1AP_ID_DRBS_SETUP_ITEM);
    fill_drb_setup_mod_common(list[i]->drbs_setup_item(), drbs[i]);
  }
  return list;
}

asn1::f1ap::drbs_setup_mod_list_l ocudu::make_drbs_setup_mod_list(span<const f1ap_drb_setupmod> drbs)
{
  asn1::f1ap::drbs_setup_mod_list_l list(drbs.size());
  for (unsigned i = 0; i != drbs.size(); ++i) {
    list[i].load_info_obj(ASN1_F1AP_ID_DRBS_SETUP_MOD_ITEM);
    fill_drb_setup_mod_common(list[i]->drbs_setup_mod_item(), drbs[i]);
  }
  return list;
}

asn1::f1ap::drbs_modified_list_l ocudu::make_drbs_modified_list(span<const f1ap_drb_setupmod> drbs)
{
  asn1::f1ap::drbs_modified_list_l list(drbs.size());
  for (unsigned i = 0; i != drbs.size(); ++i) {
    list[i].load_info_obj(ASN1_F1AP_ID_DRBS_MODIFIED_ITEM);
    fill_drb_setup_mod_common(list[i]->drbs_modified_item(), drbs[i]);
    if (drbs[i].rlc_reestablished) {
      list[i]->drbs_modified_item().ie_exts_present                    = true;
      list[i]->drbs_modified_item().ie_exts.rlc_status_present         = true;
      list[i]->drbs_modified_item().ie_exts.rlc_status.reest_ind.value = asn1::f1ap::reest_ind_opts::reestablished;
    }
  }
  return list;
}

template <typename T, typename ASN1Type>
void fill_common_drb_setup(T& out, const ASN1Type& asn1type)
{
  out.drb_id = uint_to_drb_id(asn1type.drb_id);
  if (asn1type.lcid_present) {
    out.lcid = uint_to_lcid(asn1type.lcid);
  }
  out.dluptnl_info_list = make_dl_up_tnl_info_list(asn1type.dl_up_tnl_info_to_be_setup_list);
}

f1ap_drb_setupmod ocudu::make_drb_setupmod(const asn1::f1ap::drbs_setup_item_s& drb)
{
  f1ap_drb_setupmod drb_obj;
  fill_common_drb_setup(drb_obj, drb);
  return drb_obj;
}

f1ap_drb_setupmod ocudu::make_drb_setupmod(const asn1::f1ap::drbs_setup_mod_item_s& drb)
{
  f1ap_drb_setupmod drb_obj;
  fill_common_drb_setup(drb_obj, drb);
  return drb_obj;
}

f1ap_drb_setupmod ocudu::make_drb_setupmod(const asn1::f1ap::drbs_modified_item_s& drb)
{
  f1ap_drb_setupmod drb_obj;
  fill_common_drb_setup(drb_obj, drb);
  return drb_obj;
}

template <typename ASN1Type>
void fill_drb_failed_item(ASN1Type& asn1obj, const f1ap_drb_failed_to_setupmod& drb_obj)
{
  asn1obj.drb_id        = to_underlying(drb_obj.drb_id);
  asn1obj.cause_present = drb_obj.cause.has_value();
  if (asn1obj.cause_present) {
    asn1obj.cause = cause_to_asn1(drb_obj.cause.value());
  }
}

asn1::f1ap::drbs_failed_to_be_setup_list_l
ocudu::make_drbs_failed_to_be_setup_list(span<const f1ap_drb_failed_to_setupmod> failed_drbs)
{
  asn1::f1ap::drbs_failed_to_be_setup_list_l list(failed_drbs.size());
  for (unsigned i = 0; i != failed_drbs.size(); ++i) {
    list[i].load_info_obj(ASN1_F1AP_ID_DRBS_FAILED_TO_BE_SETUP_ITEM);
    fill_drb_failed_item(list[i]->drbs_failed_to_be_setup_item(), failed_drbs[i]);
  }
  return list;
}

asn1::f1ap::drbs_failed_to_be_setup_mod_list_l
ocudu::make_drbs_failed_to_be_setup_mod_list(span<const f1ap_drb_failed_to_setupmod> failed_drbs)
{
  asn1::f1ap::drbs_failed_to_be_setup_mod_list_l list(failed_drbs.size());
  for (unsigned i = 0; i != failed_drbs.size(); ++i) {
    list[i].load_info_obj(ASN1_F1AP_ID_DRBS_FAILED_TO_BE_SETUP_MOD_ITEM);
    fill_drb_failed_item(list[i]->drbs_failed_to_be_setup_mod_item(), failed_drbs[i]);
  }
  return list;
}

asn1::f1ap::drbs_failed_to_be_modified_list_l
ocudu::make_drbs_failed_to_be_modified_list(span<const f1ap_drb_failed_to_setupmod> failed_drbs)
{
  asn1::f1ap::drbs_failed_to_be_modified_list_l list(failed_drbs.size());
  for (unsigned i = 0; i != failed_drbs.size(); ++i) {
    list[i].load_info_obj(ASN1_F1AP_ID_DRBS_FAILED_TO_BE_MODIFIED_ITEM);
    fill_drb_failed_item(list[i]->drbs_failed_to_be_modified_item(), failed_drbs[i]);
  }
  return list;
}

asn1::f1ap::serving_cell_mo_encoded_in_cgc_list_l
ocudu::make_serving_cell_mo_encoded_in_cgc_list(span<const uint8_t> serving_cell_mos)
{
  asn1::f1ap::serving_cell_mo_encoded_in_cgc_list_l list(serving_cell_mos.size());
  for (unsigned i = 0; i != serving_cell_mos.size(); ++i) {
    list[i].serving_cell_mo = serving_cell_mos[i];
  }
  return list;
}

template <typename T, typename ASN1Type>
static void fill_failed_drb(T& drb_item, const ASN1Type& asn1_type)
{
  drb_item.drb_id = uint_to_drb_id(asn1_type.drb_id);
  if (asn1_type.cause_present) {
    drb_item.cause = asn1_to_cause(asn1_type.cause);
  }
}

f1ap_drb_failed_to_setupmod
ocudu::make_drb_failed_to_setupmod(const asn1::f1ap::drbs_failed_to_be_setup_item_s& asn1_type)
{
  f1ap_drb_failed_to_setupmod drb_item;
  fill_failed_drb(drb_item, asn1_type);
  return drb_item;
}
f1ap_drb_failed_to_setupmod
ocudu::make_drb_failed_to_setupmod(const asn1::f1ap::drbs_failed_to_be_setup_mod_item_s& asn1_type)
{
  f1ap_drb_failed_to_setupmod drb_item;
  fill_failed_drb(drb_item, asn1_type);
  return drb_item;
}
f1ap_drb_failed_to_setupmod
ocudu::make_drb_failed_to_setupmod(const asn1::f1ap::drbs_failed_to_be_modified_item_s& asn1_type)
{
  f1ap_drb_failed_to_setupmod drb_item;
  fill_failed_drb(drb_item, asn1_type);
  return drb_item;
}

static asn1::f1ap::access_point_position_s access_point_position_to_asn1(const ng_ran_access_point_position_t& position)
{
  asn1::f1ap::access_point_position_s asn1_position;

  asn1_position.latitude_sign.value = position.latitude_sign == latitude_sign_t::north
                                          ? asn1::f1ap::access_point_position_s::latitude_sign_opts::options::north
                                          : asn1::f1ap::access_point_position_s::latitude_sign_opts::options::south;
  asn1_position.latitude            = position.latitude;
  asn1_position.longitude           = position.longitude;
  asn1_position.direction_of_altitude.value =
      position.direction_of_altitude == direction_of_altitude_t::height
          ? asn1::f1ap::access_point_position_s::direction_of_altitude_opts::options::height
          : asn1::f1ap::access_point_position_s::direction_of_altitude_opts::options::depth;
  asn1_position.altitude                  = position.altitude;
  asn1_position.uncertainty_semi_major    = position.uncertainty_semi_major;
  asn1_position.uncertainty_semi_minor    = position.uncertainty_semi_minor;
  asn1_position.orientation_of_major_axis = position.orientation_of_major_axis;
  asn1_position.uncertainty_altitude      = position.uncertainty_altitude;
  asn1_position.confidence                = position.confidence;

  return asn1_position;
}

static asn1::f1ap::ngran_high_accuracy_access_point_position_s
ha_access_point_position_to_asn1(const ng_ran_high_accuracy_access_point_position_t& position)
{
  asn1::f1ap::ngran_high_accuracy_access_point_position_s asn1_position;

  asn1_position.latitude                  = position.latitude;
  asn1_position.longitude                 = position.longitude;
  asn1_position.altitude                  = position.altitude;
  asn1_position.uncertainty_semi_major    = position.uncertainty_semi_major;
  asn1_position.uncertainty_semi_minor    = position.uncertainty_semi_minor;
  asn1_position.orientation_of_major_axis = position.orientation_of_major_axis;
  asn1_position.horizontal_confidence     = position.horizontal_confidence;
  asn1_position.uncertainty_altitude      = position.uncertainty_altitude;
  asn1_position.vertical_confidence       = position.vertical_confidence;

  return asn1_position;
}

static asn1::f1ap::dl_prs_muting_pattern_c muting_pattern_to_asn1(const dl_prs_muting_pattern_t& muting_pattern)
{
  asn1::f1ap::dl_prs_muting_pattern_c asn1_pattern;

  switch (muting_pattern.length) {
    case 2:
      asn1_pattern.set_two().from_number(muting_pattern.value);
      break;
    case 4:
      asn1_pattern.set_four().from_number(muting_pattern.value);
      break;
    case 6:
      asn1_pattern.set_six().from_number(muting_pattern.value);
      break;
    case 8:
      asn1_pattern.set_eight().from_number(muting_pattern.value);
      break;
    case 16:
      asn1_pattern.set_sixteen().from_number(muting_pattern.value);
      break;
    default:
      asn1_pattern.set_thirty_two().from_number(muting_pattern.value);
      break;
  }

  return asn1_pattern;
}

static asn1::f1ap::prs_cfg_s prs_cfg_to_asn1(const prs_cfg_t& prs_cfg)
{
  asn1::f1ap::prs_cfg_s asn1_prs_cfg;

  asn1_prs_cfg.prs_res_set_list.resize(prs_cfg.prs_res_set_list.size());
  for (unsigned i = 0, e = prs_cfg.prs_res_set_list.size(); i != e; ++i) {
    const prs_resource_set_item_t& res_set      = prs_cfg.prs_res_set_list[i];
    prs_res_set_item_s&            asn1_res_set = asn1_prs_cfg.prs_res_set_list[i];

    asn1_res_set.prs_res_set_id = res_set.prs_res_set_id;
    asn1::number_to_enum(asn1_res_set.subcarrier_spacing, scs_to_khz(res_set.scs));
    asn1_res_set.pr_sbw    = res_set.prs_bw;
    asn1_res_set.start_prb = res_set.start_prb;
    asn1_res_set.point_a   = res_set.point_a;
    asn1::number_to_enum(asn1_res_set.comb_size, res_set.comb_size);
    asn1_res_set.cp_type.value = res_set.cp_type == cyclic_prefix::NORMAL
                                     ? prs_res_set_item_s::cp_type_opts::options::normal
                                     : prs_res_set_item_s::cp_type_opts::options::extended;
    asn1::number_to_enum(asn1_res_set.res_set_periodicity, res_set.res_set_periodicity);
    asn1_res_set.res_set_slot_offset = res_set.res_set_slot_offset;
    asn1::number_to_enum(asn1_res_set.res_repeat_factor, res_set.res_repeat_factor);
    asn1::number_to_enum(asn1_res_set.res_time_gap, res_set.res_time_gap);
    asn1::number_to_enum(asn1_res_set.res_numof_symbols, res_set.res_numof_symbols);

    if (res_set.prs_muting.has_value()) {
      asn1_res_set.prs_muting_present = true;
      const prs_muting_t& muting      = res_set.prs_muting.value();
      if (muting.prs_muting_option1.has_value()) {
        asn1_res_set.prs_muting.prs_muting_option1_present = true;
        asn1_res_set.prs_muting.prs_muting_option1.muting_pattern =
            muting_pattern_to_asn1(muting.prs_muting_option1->muting_pattern);
        asn1::number_to_enum(asn1_res_set.prs_muting.prs_muting_option1.muting_bit_repeat_factor,
                             muting.prs_muting_option1->muting_bit_repeat_factor);
      }
      if (muting.prs_muting_option2.has_value()) {
        asn1_res_set.prs_muting.prs_muting_option2_present = true;
        asn1_res_set.prs_muting.prs_muting_option2.muting_pattern =
            muting_pattern_to_asn1(muting.prs_muting_option2->muting_pattern);
      }
    }
    asn1_res_set.prs_res_tx_pwr = res_set.prs_res_tx_pwr;

    asn1_res_set.prs_res_list.resize(res_set.prs_res_list.size());
    for (unsigned j = 0, nof_res = res_set.prs_res_list.size(); j != nof_res; ++j) {
      const prs_res_item_t& res      = res_set.prs_res_list[j];
      prs_res_item_s&       asn1_res = asn1_res_set.prs_res_list[j];

      asn1_res.prs_res_id        = res.prs_res_id;
      asn1_res.seq_id            = res.seq_id;
      asn1_res.re_offset         = res.re_offset;
      asn1_res.res_slot_offset   = res.res_slot_offset;
      asn1_res.res_symbol_offset = res.res_symbol_offset;

      if (res.qcl_info.has_value()) {
        asn1_res.qcl_info_present = true;
        if (std::holds_alternative<ssb_t>(res.qcl_info.value())) {
          const ssb_t& qcl_ssb                          = std::get<ssb_t>(res.qcl_info.value());
          asn1_res.qcl_info.set_qcl_source_ssb().pci_nr = qcl_ssb.pci_nr;
          if (qcl_ssb.ssb_idx.has_value()) {
            asn1_res.qcl_info.qcl_source_ssb().ssb_idx_present = true;
            asn1_res.qcl_info.qcl_source_ssb().ssb_idx         = qcl_ssb.ssb_idx.value();
          }
        } else {
          const prs_resource_qcl_source_prs_t& qcl_prs = std::get<prs_resource_qcl_source_prs_t>(res.qcl_info.value());
          asn1_res.qcl_info.set_qcl_source_prs().qcl_source_prs_res_set_id = qcl_prs.qcl_source_prs_res_set_id;
          if (qcl_prs.qcl_source_prs_res_id.has_value()) {
            asn1_res.qcl_info.qcl_source_prs().qcl_source_prs_res_id_present = true;
            asn1_res.qcl_info.qcl_source_prs().qcl_source_prs_res_id         = qcl_prs.qcl_source_prs_res_id.value();
          }
        }
      }
    }
  }

  return asn1_prs_cfg;
}

/// Convert the LCS to GCS Translation to ASN.1, as per TS 38.473 section 9.3.1.241.
static lcs_to_gcs_translation_s lcs_to_gcs_translation_to_asn1(const lcs_to_gcs_translation_t& translation)
{
  lcs_to_gcs_translation_s asn1out;
  asn1out.alpha = translation.alpha;
  asn1out.beta  = translation.beta;
  asn1out.gamma = translation.gamma;
  return asn1out;
}

asn1::f1ap::ul_ao_a_s ocudu::ul_aoa_to_asn1(const odu::pos_meas_result_ul_aoa& aoa)
{
  ul_ao_a_s asn1out;
  asn1out.azimuth_ao_a = aoa.azimuth_aoa;
  if (aoa.zenith_aoa.has_value()) {
    asn1out.zenith_ao_a_present = true;
    asn1out.zenith_ao_a         = aoa.zenith_aoa.value();
  }
  if (aoa.lcs_to_gcs_translation.has_value()) {
    asn1out.lcs_to_gcs_translation_present = true;
    asn1out.lcs_to_gcs_translation         = lcs_to_gcs_translation_to_asn1(aoa.lcs_to_gcs_translation.value());
  }
  return asn1out;
}

asn1::f1ap::zo_a_info_s ocudu::zoa_to_asn1(const odu::pos_meas_result_zoa& zoa)
{
  zo_a_info_s asn1out;
  asn1out.zenith_ao_a = zoa.zenith_aoa;
  if (zoa.lcs_to_gcs_translation.has_value()) {
    asn1out.lcs_to_gcs_translation_present = true;
    asn1out.lcs_to_gcs_translation         = lcs_to_gcs_translation_to_asn1(zoa.lcs_to_gcs_translation.value());
  }
  return asn1out;
}

asn1::f1ap::geographical_coordinates_s ocudu::geographical_coordinates_to_asn1(const geographical_coordinates_t& geo)
{
  geographical_coordinates_s asn1out;

  const auto& direct = std::get<trp_position_direct_t>(geo.trp_position_definition_type);

  trp_position_direct_s& asn1_direct = asn1out.trp_position_definition_type.set_direct();
  if (std::holds_alternative<ng_ran_access_point_position_t>(direct.accuracy)) {
    asn1_direct.accuracy.set_trp_position() =
        access_point_position_to_asn1(std::get<ng_ran_access_point_position_t>(direct.accuracy));
  } else {
    asn1_direct.accuracy.set_trph_aposition() =
        ha_access_point_position_to_asn1(std::get<ng_ran_high_accuracy_access_point_position_t>(direct.accuracy));
  }

  return asn1out;
}

asn1::f1ap::trp_info_s ocudu::trp_info_to_asn1(const odu::du_trp_info& trp)
{
  trp_info_s asn1out;

  asn1out.trp_id = to_underlying(trp.trp_id);
  if (trp.pci.has_value()) {
    trp_info_type_resp_item_c item;
    item.set_pci_nr() = trp.pci.value();
    asn1out.trp_info_type_resp_list.push_back(item);
  }
  if (trp.cgi.has_value()) {
    trp_info_type_resp_item_c item;
    item.set_ng_ran_cgi().nr_cell_id.from_number(trp.cgi.value().nci.value());
    item.ng_ran_cgi().plmn_id = trp.cgi.value().plmn_id.to_bytes();
    asn1out.trp_info_type_resp_list.push_back(item);
  }
  if (trp.arfcn.has_value()) {
    trp_info_type_resp_item_c item;
    item.set_nr_arfcn() = trp.arfcn.value().value();
    asn1out.trp_info_type_resp_list.push_back(item);
  }
  if (trp.prs_cfg.has_value()) {
    trp_info_type_resp_item_c item;
    item.set_prs_cfg() = prs_cfg_to_asn1(trp.prs_cfg.value());
    asn1out.trp_info_type_resp_list.push_back(item);
  }
  if (trp.geo_coords.has_value()) {
    trp_info_type_resp_item_c item;
    item.set_geographical_coordinates() = ocudu::geographical_coordinates_to_asn1(trp.geo_coords.value());
    asn1out.trp_info_type_resp_list.push_back(item);
  }

  return asn1out;
}

static srs_config::srs_resource from_asn1(const srs_res_s& asn1cfg)
{
  srs_config::srs_resource out{};

  out.id.ue_res_id = static_cast<srs_config::srs_res_id>(asn1cfg.srs_res_id);
  out.nof_ports    = static_cast<srs_config::srs_resource::nof_srs_ports>(asn1cfg.nrof_srs_ports.to_number());
  if (asn1cfg.tx_comb.type().value == tx_comb_c::types_opts::n2) {
    const auto& n2                   = asn1cfg.tx_comb.n2();
    out.tx_comb.size                 = tx_comb_size::n2;
    out.tx_comb.tx_comb_offset       = n2.comb_offset_n2;
    out.tx_comb.tx_comb_cyclic_shift = n2.cyclic_shift_n2;
  } else {
    const auto& n4                   = asn1cfg.tx_comb.n4();
    out.tx_comb.size                 = tx_comb_size::n4;
    out.tx_comb.tx_comb_offset       = n4.comb_offset_n4;
    out.tx_comb.tx_comb_cyclic_shift = n4.cyclic_shift_n4;
  }
  out.res_mapping.start_pos   = asn1cfg.start_position;
  out.res_mapping.nof_symb    = static_cast<srs_nof_symbols>(asn1cfg.nrof_symbols.to_number());
  out.res_mapping.rept_factor = static_cast<srs_nof_symbols>(asn1cfg.repeat_factor.to_number());
  out.freq_domain_pos         = asn1cfg.freq_domain_position;
  out.freq_domain_shift       = asn1cfg.freq_domain_shift;
  out.freq_hop.c_srs          = asn1cfg.c_srs;
  out.freq_hop.b_srs          = asn1cfg.b_srs;
  out.freq_hop.b_hop          = asn1cfg.b_hop;
  switch (asn1cfg.group_or_seq_hop) {
    case srs_res_s::group_or_seq_hop_opts::neither:
      out.grp_or_seq_hop = srs_group_or_sequence_hopping::neither;
      break;
    case srs_res_s::group_or_seq_hop_opts::group_hop:
      out.grp_or_seq_hop = srs_group_or_sequence_hopping::group_hopping;
      break;
    case srs_res_s::group_or_seq_hop_opts::seq_hop:
      out.grp_or_seq_hop = srs_group_or_sequence_hopping::sequence_hopping;
      break;
    default:
      report_fatal_error("Invalid grp or seq hop={}", fmt::underlying(asn1cfg.group_or_seq_hop.value));
  }
  switch (asn1cfg.res_type.type().value) {
    case res_type_c::types_opts::aperiodic: {
      out.res_type = srs_resource_type::aperiodic;
    } break;
    case res_type_c::types_opts::semi_persistent: {
      out.res_type = srs_resource_type::semi_persistent;
      out.periodicity_and_offset.emplace();
      out.periodicity_and_offset.value().period =
          static_cast<srs_periodicity>(asn1cfg.res_type.semi_persistent().periodicity.to_number());
      out.periodicity_and_offset.value().offset = asn1cfg.res_type.semi_persistent().offset;
    } break;
    case res_type_c::types_opts::periodic: {
      out.res_type = srs_resource_type::periodic;
      out.periodicity_and_offset.emplace();
      out.periodicity_and_offset.value().period =
          static_cast<srs_periodicity>(asn1cfg.res_type.periodic().periodicity.to_number());
      out.periodicity_and_offset.value().offset = asn1cfg.res_type.periodic().offset;
    } break;
    default:
      ocudu_assertion_failure("Invalid resource type={}", asn1cfg.res_type.type().to_string());
  }
  out.sequence_id = asn1cfg.seq_id;

  return out;
}

static srs_config::srs_resource_set from_asn1(const srs_res_set_s& asn1cfg)
{
  srs_config::srs_resource_set out{};

  out.id = static_cast<srs_config::srs_res_set_id>(asn1cfg.srs_res_set_id);
  for (const auto& res_id : asn1cfg.srs_res_id_list) {
    out.srs_res_id_list.push_back(static_cast<srs_config::srs_res_id>(res_id));
  }
  switch (asn1cfg.res_set_type.type().value) {
    case res_set_type_c::types_opts::periodic:
      out.res_type.emplace<srs_config::srs_resource_set::periodic_resource_type>();
      break;
    case res_set_type_c::types_opts::aperiodic: {
      auto& aperiodic = out.res_type.emplace<srs_config::srs_resource_set::aperiodic_resource_type>();
      aperiodic.aperiodic_srs_res_trigger = asn1cfg.res_set_type.aperiodic().srs_res_trigger_list;
      aperiodic.slot_offset               = asn1cfg.res_set_type.aperiodic().slotoffset;
    } break;
    case res_set_type_c::types_opts::semi_persistent:
      out.res_type.emplace<srs_config::srs_resource_set::semi_persistent_resource_type>();
      break;
    default:
      report_fatal_error("Invalid resource set type");
  }

  return out;
}

static srs_config from_asn1(const srs_cfg_s& asn1cfg)
{
  srs_config outcfg;
  outcfg.srs_res_list.resize(asn1cfg.srs_res_list.size());
  for (unsigned i = 0, ie = outcfg.srs_res_list.size(); i != ie; ++i) {
    outcfg.srs_res_list[i] = from_asn1(asn1cfg.srs_res_list[i]);
  }
  outcfg.srs_res_set_list.resize(asn1cfg.srs_res_set_list.size());
  for (unsigned i = 0, ie = outcfg.srs_res_set_list.size(); i != ie; ++i) {
    outcfg.srs_res_set_list[i] = from_asn1(asn1cfg.srs_res_set_list[i]);
  }
  return outcfg;
}

std::vector<odu::srs_carrier> ocudu::from_asn1(const asn1::f1ap::srs_configuration_s& asn1cfg)
{
  std::vector<odu::srs_carrier> out;

  out.resize(asn1cfg.srs_carrier_list.size());
  for (unsigned i = 0, e = out.size(); i != e; ++i) {
    const auto& asn1item              = asn1cfg.srs_carrier_list[i];
    auto&       outitem               = out[i];
    outitem.point_a                   = asn1item.point_a;
    outitem.freq_shift_7p5khz_present = asn1item.active_ul_bwp.shift7dot5k_hz_present;
    outitem.ul_ch_bw_per_scs_list.resize(asn1item.ul_ch_bw_per_scs_list.size());
    for (unsigned j = 0, je = outitem.ul_ch_bw_per_scs_list.size(); j != je; ++j) {
      const auto& asn1bw      = asn1item.ul_ch_bw_per_scs_list[j];
      auto&       outbw       = outitem.ul_ch_bw_per_scs_list[j];
      outbw.offset_to_carrier = asn1bw.offset_to_carrier;
      outbw.scs               = static_cast<subcarrier_spacing>(asn1bw.subcarrier_spacing.value);
      outbw.carrier_bandwidth = asn1bw.carrier_bw;
    }
    // UL BWP Cfg
    outitem.ul_bwp_cfg.cp  = asn1item.active_ul_bwp.cp.value == active_ul_bwp_s::cp_opts::normal
                                 ? cyclic_prefix::NORMAL
                                 : cyclic_prefix::EXTENDED;
    outitem.ul_bwp_cfg.scs = static_cast<subcarrier_spacing>(asn1item.active_ul_bwp.subcarrier_spacing.value);
    unsigned start_rb;
    unsigned len_rb;
    sliv_to_s_and_l(MAX_NOF_PRBS, asn1item.active_ul_bwp.location_and_bw, start_rb, len_rb);
    outitem.ul_bwp_cfg.crbs = {start_rb, start_rb + len_rb};
    // SRSConfig
    outitem.srs_cfg = ::from_asn1(asn1item.active_ul_bwp.srs_cfg);
    // PCI
    if (asn1item.pci_present) {
      out[i].pci = asn1item.pci;
    }
  }

  return out;
}

// ============================================================================
// Rel-18 IAB F1AP Helpers
// ============================================================================

asn1::f1ap::iab_tnl_address_c ocudu::iab_tnl_address_to_asn1(const f1ap_iab_tnl_address& addr)
{
  iab_tnl_address_c out;
  switch (addr.type) {
    case f1ap_iab_tnl_address::addr_type::ipv4: {
      auto& bs = out.set_ip_v4_address();
      bs.resize(32);
      std::reverse_copy(addr.ipv4_addr.begin(), addr.ipv4_addr.end(), bs.data());
    } break;
    case f1ap_iab_tnl_address::addr_type::ipv6: {
      auto& bs = out.set_ip_v6_address();
      bs.resize(128);
      std::reverse_copy(addr.ipv6_addr.begin(), addr.ipv6_addr.end(), bs.data());
    } break;
    case f1ap_iab_tnl_address::addr_type::ipv6_prefix: {
      auto& bs = out.set_ip_v6_prefix();
      bs.resize(64);
      std::reverse_copy(addr.ipv6_prefix.begin(), addr.ipv6_prefix.end(), bs.data());
    } break;
  }
  return out;
}

f1ap_iab_tnl_address ocudu::asn1_to_iab_tnl_address(const asn1::f1ap::iab_tnl_address_c& asn1_addr)
{
  f1ap_iab_tnl_address out;
  switch (asn1_addr.type().value) {
    case iab_tnl_address_c::types_opts::ip_v4_address: {
      out.type      = f1ap_iab_tnl_address::addr_type::ipv4;
      const auto& b = asn1_addr.ip_v4_address();
      if (b.nof_octets() == out.ipv4_addr.size()) {
        std::reverse_copy(b.data(), b.data() + out.ipv4_addr.size(), out.ipv4_addr.begin());
      }
    } break;
    case iab_tnl_address_c::types_opts::ip_v6_address: {
      out.type      = f1ap_iab_tnl_address::addr_type::ipv6;
      const auto& b = asn1_addr.ip_v6_address();
      if (b.nof_octets() == out.ipv6_addr.size()) {
        std::reverse_copy(b.data(), b.data() + out.ipv6_addr.size(), out.ipv6_addr.begin());
      }
    } break;
    case iab_tnl_address_c::types_opts::ip_v6_prefix: {
      out.type      = f1ap_iab_tnl_address::addr_type::ipv6_prefix;
      const auto& b = asn1_addr.ip_v6_prefix();
      if (b.nof_octets() == out.ipv6_prefix.size()) {
        std::reverse_copy(b.data(), b.data() + out.ipv6_prefix.size(), out.ipv6_prefix.begin());
      }
    } break;
    default:
      break;
  }
  return out;
}

asn1::f1ap::iab_tnl_address_usage_e ocudu::iab_tnl_address_usage_to_asn1(f1ap_iab_tnl_address_usage usage)
{
  switch (usage) {
    case f1ap_iab_tnl_address_usage::f1_c:
      return iab_tnl_address_usage_opts::f1_c;
    case f1ap_iab_tnl_address_usage::f1_u:
      return iab_tnl_address_usage_opts::f1_u;
    case f1ap_iab_tnl_address_usage::non_f1:
      return iab_tnl_address_usage_opts::non_f1;
  }
  return iab_tnl_address_usage_opts::f1_c;
}

f1ap_iab_tnl_address_usage ocudu::asn1_to_iab_tnl_address_usage(const asn1::f1ap::iab_tnl_address_usage_e& usage)
{
  switch (usage.value) {
    case iab_tnl_address_usage_opts::f1_c:
      return f1ap_iab_tnl_address_usage::f1_c;
    case iab_tnl_address_usage_opts::f1_u:
      return f1ap_iab_tnl_address_usage::f1_u;
    case iab_tnl_address_usage_opts::non_f1:
      return f1ap_iab_tnl_address_usage::non_f1;
    default:
      return f1ap_iab_tnl_address_usage::f1_c;
  }
}

asn1::f1ap::iab_tnl_addresses_requested_s
ocudu::iab_tnl_addresses_requested_to_asn1(const f1ap_iab_tnl_addresses_requested& req)
{
  iab_tnl_addresses_requested_s out;
  if (req.all_traffic.has_value()) {
    out.tnl_addresses_or_prefixes_requested_all_traffic_present = true;
    out.tnl_addresses_or_prefixes_requested_all_traffic         = *req.all_traffic;
  }
  if (req.f1_c.has_value()) {
    out.tnl_addresses_or_prefixes_requested_f1_c_present = true;
    out.tnl_addresses_or_prefixes_requested_f1_c         = *req.f1_c;
  }
  if (req.f1_u.has_value()) {
    out.tnl_addresses_or_prefixes_requested_f1_u_present = true;
    out.tnl_addresses_or_prefixes_requested_f1_u         = *req.f1_u;
  }
  if (req.non_f1.has_value()) {
    out.tnl_addresses_or_prefixes_requested_no_nf1_present = true;
    out.tnl_addresses_or_prefixes_requested_no_nf1         = *req.non_f1;
  }
  return out;
}

f1ap_iab_tnl_addresses_requested
ocudu::asn1_to_iab_tnl_addresses_requested(const asn1::f1ap::iab_tnl_addresses_requested_s& asn1_req)
{
  f1ap_iab_tnl_addresses_requested out;
  if (asn1_req.tnl_addresses_or_prefixes_requested_all_traffic_present) {
    out.all_traffic = asn1_req.tnl_addresses_or_prefixes_requested_all_traffic;
  }
  if (asn1_req.tnl_addresses_or_prefixes_requested_f1_c_present) {
    out.f1_c = asn1_req.tnl_addresses_or_prefixes_requested_f1_c;
  }
  if (asn1_req.tnl_addresses_or_prefixes_requested_f1_u_present) {
    out.f1_u = asn1_req.tnl_addresses_or_prefixes_requested_f1_u;
  }
  if (asn1_req.tnl_addresses_or_prefixes_requested_no_nf1_present) {
    out.non_f1 = asn1_req.tnl_addresses_or_prefixes_requested_no_nf1;
  }
  return out;
}

asn1::f1ap::bh_info_s ocudu::bh_info_to_asn1(const f1ap_bh_info& info)
{
  bh_info_s out;
  if (info.bap_routing_id.has_value()) {
    out.ba_prouting_id_present = true;
    out.ba_prouting_id.bap_address.from_number(info.bap_routing_id->bap_address, 10);
    out.ba_prouting_id.bap_path_id.from_number(info.bap_routing_id->bap_path_id, 10);
  }
  for (const auto& ch : info.egress_bh_rlc_ch_list) {
    egress_bh_rlc_ch_item_s item;
    item.next_hop_bap_address.from_number(ch.next_hop_bap_address, 10);
    item.bh_rlc_ch_id.from_number(ch.bh_rlc_ch_id, 16);
    out.egress_bh_rlc_ch_list.push_back(item);
  }
  if (info.non_f1_terminating_topology_ind) {
    out.ie_exts_present                                = true;
    out.ie_exts.non_f1terminating_topology_ind_present = true;
    out.ie_exts.non_f1terminating_topology_ind.value   = non_f1terminating_topology_ind_opts::true_value;
  }
  return out;
}

f1ap_bh_info ocudu::asn1_to_bh_info(const asn1::f1ap::bh_info_s& asn1_info)
{
  f1ap_bh_info out;
  if (asn1_info.ba_prouting_id_present) {
    out.bap_routing_id = f1ap_bap_routing_id{static_cast<uint16_t>(asn1_info.ba_prouting_id.bap_address.to_number()),
                                             static_cast<uint16_t>(asn1_info.ba_prouting_id.bap_path_id.to_number())};
  }
  for (const auto& ch : asn1_info.egress_bh_rlc_ch_list) {
    out.egress_bh_rlc_ch_list.push_back(f1ap_egress_bh_rlc_ch_item{
        static_cast<uint16_t>(ch.next_hop_bap_address.to_number()),
        static_cast<uint16_t>(ch.bh_rlc_ch_id.to_number()),
    });
  }
  if (asn1_info.ie_exts_present and asn1_info.ie_exts.non_f1terminating_topology_ind_present) {
    out.non_f1_terminating_topology_ind =
        (asn1_info.ie_exts.non_f1terminating_topology_ind.value == non_f1terminating_topology_ind_opts::true_value);
  }
  return out;
}

asn1::f1ap::transport_layer_address_info_s
ocudu::transport_layer_address_info_to_asn1(span<const f1ap_transport_up_layer_address_info> add_list,
                                            span<const f1ap_transport_up_layer_address_info> rem_list)
{
  transport_layer_address_info_s out;
  for (const auto& entry : add_list) {
    transport_up_layer_address_info_to_add_item_s item;
    tla_to_asn1_bitstring(item.ip_sec_transport_layer_address, entry.ipsec_tnl_address);
    for (const auto& gtp_addr : entry.gtp_tnl_addresses) {
      gtp_tla_item_s gtp_item;
      tla_to_asn1_bitstring(gtp_item.gtp_transport_layer_address, gtp_addr);
      item.gtp_transport_layer_address_to_add.push_back(gtp_item);
    }
    out.transport_up_layer_address_info_to_add_list.push_back(item);
  }
  for (const auto& entry : rem_list) {
    transport_up_layer_address_info_to_rem_item_s item;
    tla_to_asn1_bitstring(item.ip_sec_transport_layer_address, entry.ipsec_tnl_address);
    for (const auto& gtp_addr : entry.gtp_tnl_addresses) {
      gtp_tla_item_s gtp_item;
      tla_to_asn1_bitstring(gtp_item.gtp_transport_layer_address, gtp_addr);
      item.gtp_transport_layer_address_to_rem.push_back(gtp_item);
    }
    out.transport_up_layer_address_info_to_rem_list.push_back(item);
  }
  return out;
}

std::vector<f1ap_transport_up_layer_address_info>
ocudu::asn1_to_transport_layer_address_info(const asn1::f1ap::transport_layer_address_info_s& asn1_info)
{
  std::vector<f1ap_transport_up_layer_address_info> out;
  for (const auto& item : asn1_info.transport_up_layer_address_info_to_add_list) {
    f1ap_transport_up_layer_address_info entry;
    entry.ipsec_tnl_address = tla_from_asn1_bitstring(item.ip_sec_transport_layer_address);
    for (const auto& gtp : item.gtp_transport_layer_address_to_add) {
      entry.gtp_tnl_addresses.push_back(tla_from_asn1_bitstring(gtp.gtp_transport_layer_address));
    }
    out.push_back(std::move(entry));
  }
  return out;
}

asn1::f1ap::ul_bh_non_up_traffic_map_s
ocudu::ul_bh_non_up_traffic_map_to_asn1(span<const f1ap_ul_bh_non_up_traffic_map_item> items)
{
  ul_bh_non_up_traffic_map_s out;
  for (const auto& entry : items) {
    ul_bh_non_up_traffic_map_item_s item;
    switch (entry.non_up_traffic_type) {
      case f1ap_non_up_traffic_type::ue_associated:
        item.non_up_traffic_type.value = non_up_traffic_type_opts::ue_associated;
        break;
      case f1ap_non_up_traffic_type::non_ue_associated:
        item.non_up_traffic_type.value = non_up_traffic_type_opts::non_ue_associated;
        break;
      case f1ap_non_up_traffic_type::non_f1:
        item.non_up_traffic_type.value = non_up_traffic_type_opts::non_f1;
        break;
      case f1ap_non_up_traffic_type::bap_ctrl_pdu:
        item.non_up_traffic_type.value = non_up_traffic_type_opts::bap_ctrl_pdu;
        break;
    }
    item.bh_info = bh_info_to_asn1(entry.bh_info);
    out.ul_bh_non_up_traffic_map_list.push_back(item);
  }
  return out;
}

std::vector<f1ap_ul_bh_non_up_traffic_map_item>
ocudu::asn1_to_ul_bh_non_up_traffic_map(const asn1::f1ap::ul_bh_non_up_traffic_map_s& asn1_map)
{
  std::vector<f1ap_ul_bh_non_up_traffic_map_item> out;
  for (const auto& item : asn1_map.ul_bh_non_up_traffic_map_list) {
    f1ap_ul_bh_non_up_traffic_map_item entry;
    switch (item.non_up_traffic_type.value) {
      case non_up_traffic_type_opts::ue_associated:
        entry.non_up_traffic_type = f1ap_non_up_traffic_type::ue_associated;
        break;
      case non_up_traffic_type_opts::non_ue_associated:
        entry.non_up_traffic_type = f1ap_non_up_traffic_type::non_ue_associated;
        break;
      case non_up_traffic_type_opts::non_f1:
        entry.non_up_traffic_type = f1ap_non_up_traffic_type::non_f1;
        break;
      case non_up_traffic_type_opts::bap_ctrl_pdu:
        entry.non_up_traffic_type = f1ap_non_up_traffic_type::bap_ctrl_pdu;
        break;
      default:
        break;
    }
    entry.bh_info = asn1_to_bh_info(item.bh_info);
    out.push_back(std::move(entry));
  }
  return out;
}

asn1::f1ap::global_gnb_id_s ocudu::global_gnb_id_to_asn1(const plmn_identity& plmn, const gnb_id_t& gnb_id)
{
  global_gnb_id_s out;
  out.plmn_id = plmn.to_bytes();
  out.gnb_id.set_gnb_id().from_number(gnb_id.id, gnb_id.bit_length);
  return out;
}

bool ocudu::asn1_to_global_gnb_id(const asn1::f1ap::global_gnb_id_s& asn1_id, plmn_identity& plmn, gnb_id_t& gnb_id)
{
  auto parsed_plmn = plmn_identity::from_bytes(asn1_id.plmn_id.to_bytes());
  if (not parsed_plmn.has_value()) {
    return false;
  }
  if (asn1_id.gnb_id.type() != gnb_id_c::types_opts::gnb_id) {
    return false;
  }
  plmn              = parsed_plmn.value();
  gnb_id.id         = static_cast<uint32_t>(asn1_id.gnb_id.gnb_id().to_number());
  gnb_id.bit_length = static_cast<uint8_t>(asn1_id.gnb_id.gnb_id().length());
  return true;
}

static qos_flow_level_qos_parameters
qos_flow_level_qos_params_from_f1ap_asn1(const qos_flow_level_qos_params_s& asn1_qos)
{
  qos_flow_level_qos_parameters out{};
  if (asn1_qos.qos_characteristics.type() == qos_characteristics_c::types_opts::non_dyn_5qi) {
    const auto& nd     = asn1_qos.qos_characteristics.non_dyn_5qi();
    out.qos_desc       = non_dyn_5qi_descriptor{};
    auto&       nondyn = out.qos_desc.get_nondyn_5qi();
    nondyn.five_qi     = uint_to_five_qi(nd.five_qi);
    if (nd.qos_prio_level_present) {
      nondyn.qos_prio_level = qos_prio_level_t{nd.qos_prio_level};
    }
    if (nd.averaging_win_present) {
      nondyn.averaging_win = nd.averaging_win;
    }
    if (nd.max_data_burst_volume_present) {
      nondyn.max_data_burst_volume = nd.max_data_burst_volume;
    }
  } else if (asn1_qos.qos_characteristics.type() == qos_characteristics_c::types_opts::dyn_5qi) {
    const auto& d           = asn1_qos.qos_characteristics.dyn_5qi();
    out.qos_desc            = dyn_5qi_descriptor{};
    auto&       dyn         = out.qos_desc.get_dyn_5qi();
    dyn.qos_prio_level      = qos_prio_level_t{d.qos_prio_level};
    dyn.packet_delay_budget = d.packet_delay_budget;
    dyn.per.scalar          = d.packet_error_rate.per_scalar;
    dyn.per.exponent        = d.packet_error_rate.per_exponent;
    if (d.five_qi_present) {
      dyn.five_qi = uint_to_five_qi(d.five_qi);
    }
  }
  out.alloc_retention_prio.prio_level_arp = arp_prio_level_t{asn1_qos.ngran_alloc_retention_prio.prio_level};
  out.alloc_retention_prio.may_trigger_preemption =
      asn1_qos.ngran_alloc_retention_prio.pre_emption_cap.value == pre_emption_cap_opts::may_trigger_pre_emption;
  out.alloc_retention_prio.is_preemptable =
      asn1_qos.ngran_alloc_retention_prio.pre_emption_vulnerability.value ==
      pre_emption_vulnerability_opts::pre_emptable;
  if (asn1_qos.gbr_qos_flow_info_present) {
    auto& gbr     = out.gbr_qos_info.emplace();
    gbr.max_br_dl = asn1_qos.gbr_qos_flow_info.max_flow_bit_rate_dl;
    gbr.max_br_ul = asn1_qos.gbr_qos_flow_info.max_flow_bit_rate_ul;
    gbr.gbr_dl    = asn1_qos.gbr_qos_flow_info.guaranteed_flow_bit_rate_dl;
    gbr.gbr_ul    = asn1_qos.gbr_qos_flow_info.guaranteed_flow_bit_rate_ul;
  }
  out.reflective_qos_attribute_subject_to = asn1_qos.reflective_qos_attribute_present;
  return out;
}

static std::vector<f1ap_bap_layer_bh_rlc_ch_mapping_item>
asn1_to_bap_layer_bh_rlc_map(const traffic_map_info_c& map_info)
{
  std::vector<f1ap_bap_layer_bh_rlc_ch_mapping_item> out;
  if (map_info.type() != traffic_map_info_c::types_opts::ba_player_bh_rlc_ch_map_info) {
    return out;
  }
  for (const auto& item : map_info.ba_player_bh_rlc_ch_map_info().ba_player_bh_rlc_ch_map_info_to_add) {
    f1ap_bap_layer_bh_rlc_ch_mapping_item mapped;
    mapped.mapping_info_idx = static_cast<uint32_t>(item.map_info_idx.to_number());
    if (item.prior_hop_bap_address_present) {
      mapped.prior_hop_bap_address = static_cast<uint16_t>(item.prior_hop_bap_address.to_number());
    }
    if (item.ingressb_h_rlc_ch_id_present) {
      mapped.ingress_bh_rlc_ch_id = static_cast<uint16_t>(item.ingressb_h_rlc_ch_id.to_number());
    }
    if (item.next_hop_bap_address_present) {
      mapped.next_hop_bap_address = static_cast<uint16_t>(item.next_hop_bap_address.to_number());
    }
    if (item.egressb_h_rlc_ch_id_present) {
      mapped.egress_bh_rlc_ch_id = static_cast<uint16_t>(item.egressb_h_rlc_ch_id.to_number());
    }
    out.push_back(mapped);
  }
  return out;
}

static traffic_map_info_c
bap_layer_bh_rlc_map_to_asn1(span<const f1ap_bap_layer_bh_rlc_ch_mapping_item> items, span<const uint32_t> rem_list = {})
{
  traffic_map_info_c out;
  auto&              bap_map = out.set_ba_player_bh_rlc_ch_map_info();
  for (const auto& entry : items) {
    ba_player_bh_rlc_ch_map_info_item_s item;
    item.map_info_idx.from_number(entry.mapping_info_idx, 26);
    if (entry.prior_hop_bap_address.has_value()) {
      item.prior_hop_bap_address_present = true;
      item.prior_hop_bap_address.from_number(*entry.prior_hop_bap_address, 10);
    }
    if (entry.ingress_bh_rlc_ch_id.has_value()) {
      item.ingressb_h_rlc_ch_id_present = true;
      item.ingressb_h_rlc_ch_id.from_number(*entry.ingress_bh_rlc_ch_id, 16);
    }
    if (entry.next_hop_bap_address.has_value()) {
      item.next_hop_bap_address_present = true;
      item.next_hop_bap_address.from_number(*entry.next_hop_bap_address, 10);
    }
    if (entry.egress_bh_rlc_ch_id.has_value()) {
      item.egressb_h_rlc_ch_id_present = true;
      item.egressb_h_rlc_ch_id.from_number(*entry.egress_bh_rlc_ch_id, 16);
    }
    bap_map.ba_player_bh_rlc_ch_map_info_to_add.push_back(item);
  }
  for (uint32_t rem_idx : rem_list) {
    asn1::fixed_bitstring<26, false, true> bs;
    bs.from_number(rem_idx, 26);
    bap_map.ba_player_bh_rlc_ch_map_info_to_rem.push_back(bs);
  }
  return out;
}

template <typename T, typename ASN1Type>
static void fill_bh_ch_setup_common(T& out, const ASN1Type& in)
{
  out.bh_rlc_ch_id = static_cast<uint16_t>(in.bh_rlc_ch_id.to_number());
  out.mode         = get_rlc_mode(in.rlc_mode);
  if (in.bh_qos_info.type() == bh_qos_info_c::types_opts::bh_rlc_ch_qos) {
    out.bh_rlc_ch_qos = qos_flow_level_qos_params_from_f1ap_asn1(in.bh_qos_info.bh_rlc_ch_qos());
  } else if (in.bh_qos_info.type() == bh_qos_info_c::types_opts::cp_traffic_type) {
    out.cp_traffic_type = in.bh_qos_info.cp_traffic_type();
  }
  if (in.bap_ctrl_pdu_ch_present) {
    out.bap_ctrl_pdu_ch = (in.bap_ctrl_pdu_ch.value == bap_ctrl_pdu_ch_opts::true_value);
  }
  if (in.traffic_map_info_present) {
    out.bap_layer_bh_rlc_map_to_add = asn1_to_bap_layer_bh_rlc_map(in.traffic_map_info);
  }
}

template <typename ASN1Type>
static void fill_asn1_bh_qos_info(ASN1Type&                                          asn1_qos,
                                  const std::optional<qos_flow_level_qos_parameters>& qos,
                                  const std::optional<uint8_t>&                      cp_type)
{
  if (cp_type.has_value()) {
    asn1_qos.set_cp_traffic_type() = *cp_type;
  } else if (qos.has_value()) {
    asn1_qos.set_bh_rlc_ch_qos() = qos_flow_level_qos_params_to_f1ap_asn1(*qos);
  } else {
    asn1_qos.set_cp_traffic_type() = 0;
  }
}

f1ap_bh_ch_to_setup ocudu::make_bh_ch_to_setup(const asn1::f1ap::bh_chs_to_be_setup_item_s& item)
{
  f1ap_bh_ch_to_setup out;
  fill_bh_ch_setup_common(out, item);
  return out;
}

f1ap_bh_ch_to_setup ocudu::make_bh_ch_to_setup(const asn1::f1ap::bh_chs_to_be_setup_mod_item_s& item)
{
  f1ap_bh_ch_to_setup out;
  fill_bh_ch_setup_common(out, item);
  return out;
}

f1ap_bh_ch_to_modify ocudu::make_bh_ch_to_modify(const asn1::f1ap::bh_chs_to_be_modified_item_s& item)
{
  f1ap_bh_ch_to_modify out;
  out.bh_rlc_ch_id = static_cast<uint16_t>(item.bh_rlc_ch_id.to_number());
  if (item.rlc_mode_present) {
    out.mode = get_rlc_mode(item.rlc_mode);
  }
  if (item.bh_qos_info.type() == bh_qos_info_c::types_opts::bh_rlc_ch_qos) {
    out.bh_rlc_ch_qos = qos_flow_level_qos_params_from_f1ap_asn1(item.bh_qos_info.bh_rlc_ch_qos());
  } else if (item.bh_qos_info.type() == bh_qos_info_c::types_opts::cp_traffic_type) {
    out.cp_traffic_type = item.bh_qos_info.cp_traffic_type();
  }
  if (item.bap_ctrl_pdu_ch_present) {
    out.bap_ctrl_pdu_ch = (item.bap_ctrl_pdu_ch.value == bap_ctrl_pdu_ch_opts::true_value);
  }
  if (item.traffic_map_info_present) {
    out.bap_layer_bh_rlc_map_to_add = asn1_to_bap_layer_bh_rlc_map(item.traffic_map_info);
  }
  return out;
}

asn1::f1ap::bh_chs_to_be_setup_list_l ocudu::make_bh_chs_to_be_setup_list(span<const f1ap_bh_ch_to_setup> list)
{
  bh_chs_to_be_setup_list_l asn1_list(list.size());
  for (unsigned i = 0; i != list.size(); ++i) {
    asn1_list[i].load_info_obj(ASN1_F1AP_ID_BH_CHS_TO_BE_SETUP_ITEM);
    auto& item = asn1_list[i].value().bh_chs_to_be_setup_item();
    item.bh_rlc_ch_id.from_number(list[i].bh_rlc_ch_id, 16);
    fill_asn1_bh_qos_info(item.bh_qos_info, list[i].bh_rlc_ch_qos, list[i].cp_traffic_type);
    item.rlc_mode = rlc_mode_to_f1ap_asn1(list[i].mode);
    if (list[i].bap_ctrl_pdu_ch) {
      item.bap_ctrl_pdu_ch_present = true;
      item.bap_ctrl_pdu_ch.value   = bap_ctrl_pdu_ch_opts::true_value;
    }
    if (not list[i].bap_layer_bh_rlc_map_to_add.empty()) {
      item.traffic_map_info_present = true;
      item.traffic_map_info         = bap_layer_bh_rlc_map_to_asn1(list[i].bap_layer_bh_rlc_map_to_add);
    }
  }
  return asn1_list;
}

asn1::f1ap::bh_chs_to_be_setup_mod_list_l ocudu::make_bh_chs_to_be_setup_mod_list(span<const f1ap_bh_ch_to_setup> list)
{
  bh_chs_to_be_setup_mod_list_l asn1_list(list.size());
  for (unsigned i = 0; i != list.size(); ++i) {
    asn1_list[i].load_info_obj(ASN1_F1AP_ID_BH_CHS_TO_BE_SETUP_MOD_ITEM);
    auto& item = asn1_list[i].value().bh_chs_to_be_setup_mod_item();
    item.bh_rlc_ch_id.from_number(list[i].bh_rlc_ch_id, 16);
    fill_asn1_bh_qos_info(item.bh_qos_info, list[i].bh_rlc_ch_qos, list[i].cp_traffic_type);
    item.rlc_mode = rlc_mode_to_f1ap_asn1(list[i].mode);
    if (list[i].bap_ctrl_pdu_ch) {
      item.bap_ctrl_pdu_ch_present = true;
      item.bap_ctrl_pdu_ch.value   = bap_ctrl_pdu_ch_opts::true_value;
    }
    if (not list[i].bap_layer_bh_rlc_map_to_add.empty()) {
      item.traffic_map_info_present = true;
      item.traffic_map_info         = bap_layer_bh_rlc_map_to_asn1(list[i].bap_layer_bh_rlc_map_to_add);
    }
  }
  return asn1_list;
}

asn1::f1ap::bh_chs_to_be_modified_list_l ocudu::make_bh_chs_to_be_modified_list(span<const f1ap_bh_ch_to_modify> list)
{
  bh_chs_to_be_modified_list_l asn1_list(list.size());
  for (unsigned i = 0; i != list.size(); ++i) {
    asn1_list[i].load_info_obj(ASN1_F1AP_ID_BH_CHS_TO_BE_MODIFIED_ITEM);
    auto& item = asn1_list[i].value().bh_chs_to_be_modified_item();
    item.bh_rlc_ch_id.from_number(list[i].bh_rlc_ch_id, 16);
    fill_asn1_bh_qos_info(item.bh_qos_info, list[i].bh_rlc_ch_qos, list[i].cp_traffic_type);
    if (list[i].mode.has_value()) {
      item.rlc_mode_present = true;
      item.rlc_mode         = rlc_mode_to_f1ap_asn1(*list[i].mode);
    }
    if (list[i].bap_ctrl_pdu_ch.has_value()) {
      item.bap_ctrl_pdu_ch_present = true;
      item.bap_ctrl_pdu_ch.value =
          *list[i].bap_ctrl_pdu_ch ? bap_ctrl_pdu_ch_opts::true_value : bap_ctrl_pdu_ch_opts::nulltype;
    }
    if (not list[i].bap_layer_bh_rlc_map_to_add.empty()) {
      item.traffic_map_info_present = true;
      item.traffic_map_info         = bap_layer_bh_rlc_map_to_asn1(list[i].bap_layer_bh_rlc_map_to_add);
    }
  }
  return asn1_list;
}

asn1::f1ap::bh_chs_to_be_released_list_l ocudu::make_bh_chs_to_be_released_list(span<const uint16_t> list)
{
  bh_chs_to_be_released_list_l asn1_list(list.size());
  for (unsigned i = 0; i != list.size(); ++i) {
    asn1_list[i].load_info_obj(ASN1_F1AP_ID_BH_CHS_TO_BE_RELEASED_ITEM);
    asn1_list[i].value().bh_chs_to_be_released_item().bh_rlc_ch_id.from_number(list[i], 16);
  }
  return asn1_list;
}

asn1::f1ap::bh_chs_setup_list_l ocudu::make_bh_chs_setup_list(span<const f1ap_bh_ch_setupmod> list)
{
  bh_chs_setup_list_l asn1_list(list.size());
  for (unsigned i = 0; i != list.size(); ++i) {
    asn1_list[i].load_info_obj(ASN1_F1AP_ID_BH_CHS_SETUP_ITEM);
    asn1_list[i].value().bh_chs_setup_item().bh_rlc_ch_id.from_number(list[i].bh_rlc_ch_id, 16);
  }
  return asn1_list;
}

asn1::f1ap::bh_chs_setup_mod_list_l ocudu::make_bh_chs_setup_mod_list(span<const f1ap_bh_ch_setupmod> list)
{
  bh_chs_setup_mod_list_l asn1_list(list.size());
  for (unsigned i = 0; i != list.size(); ++i) {
    asn1_list[i].load_info_obj(ASN1_F1AP_ID_BH_CHS_SETUP_MOD_ITEM);
    asn1_list[i].value().bh_chs_setup_mod_item().bh_rlc_ch_id.from_number(list[i].bh_rlc_ch_id, 16);
  }
  return asn1_list;
}

asn1::f1ap::bh_chs_modified_list_l ocudu::make_bh_chs_modified_list(span<const f1ap_bh_ch_setupmod> list)
{
  bh_chs_modified_list_l asn1_list(list.size());
  for (unsigned i = 0; i != list.size(); ++i) {
    asn1_list[i].load_info_obj(ASN1_F1AP_ID_BH_CHS_MODIFIED_ITEM);
    asn1_list[i].value().bh_chs_modified_item().bh_rlc_ch_id.from_number(list[i].bh_rlc_ch_id, 16);
  }
  return asn1_list;
}

asn1::f1ap::bh_chs_failed_to_be_setup_list_l
ocudu::make_bh_chs_failed_to_be_setup_list(span<const f1ap_bh_ch_failed_to_setupmod> list)
{
  bh_chs_failed_to_be_setup_list_l asn1_list(list.size());
  for (unsigned i = 0; i != list.size(); ++i) {
    asn1_list[i].load_info_obj(ASN1_F1AP_ID_BH_CHS_FAILED_TO_BE_SETUP_ITEM);
    auto& item = asn1_list[i].value().bh_chs_failed_to_be_setup_item();
    item.bh_rlc_ch_id.from_number(list[i].bh_rlc_ch_id, 16);
    if (list[i].cause.has_value()) {
      item.cause_present = true;
      item.cause         = cause_to_asn1(*list[i].cause);
    }
  }
  return asn1_list;
}

asn1::f1ap::bh_chs_failed_to_be_setup_mod_list_l
ocudu::make_bh_chs_failed_to_be_setup_mod_list(span<const f1ap_bh_ch_failed_to_setupmod> list)
{
  bh_chs_failed_to_be_setup_mod_list_l asn1_list(list.size());
  for (unsigned i = 0; i != list.size(); ++i) {
    asn1_list[i].load_info_obj(ASN1_F1AP_ID_BH_CHS_FAILED_TO_BE_SETUP_MOD_ITEM);
    auto& item = asn1_list[i].value().bh_chs_failed_to_be_setup_mod_item();
    item.bh_rlc_ch_id.from_number(list[i].bh_rlc_ch_id, 16);
    if (list[i].cause.has_value()) {
      item.cause_present = true;
      item.cause         = cause_to_asn1(*list[i].cause);
    }
  }
  return asn1_list;
}

asn1::f1ap::bh_chs_failed_to_be_modified_list_l
ocudu::make_bh_chs_failed_to_be_modified_list(span<const f1ap_bh_ch_failed_to_setupmod> list)
{
  bh_chs_failed_to_be_modified_list_l asn1_list(list.size());
  for (unsigned i = 0; i != list.size(); ++i) {
    asn1_list[i].load_info_obj(ASN1_F1AP_ID_BH_CHS_FAILED_TO_BE_MODIFIED_ITEM);
    auto& item = asn1_list[i].value().bh_chs_failed_to_be_modified_item();
    item.bh_rlc_ch_id.from_number(list[i].bh_rlc_ch_id, 16);
    if (list[i].cause.has_value()) {
      item.cause_present = true;
      item.cause         = cause_to_asn1(*list[i].cause);
    }
  }
  return asn1_list;
}

f1ap_bh_ch_setupmod ocudu::make_bh_ch_setupmod(const asn1::f1ap::bh_chs_setup_item_s& item)
{
  return {static_cast<uint16_t>(item.bh_rlc_ch_id.to_number())};
}

f1ap_bh_ch_setupmod ocudu::make_bh_ch_setupmod(const asn1::f1ap::bh_chs_setup_mod_item_s& item)
{
  return {static_cast<uint16_t>(item.bh_rlc_ch_id.to_number())};
}

f1ap_bh_ch_setupmod ocudu::make_bh_ch_setupmod(const asn1::f1ap::bh_chs_modified_item_s& item)
{
  return {static_cast<uint16_t>(item.bh_rlc_ch_id.to_number())};
}

f1ap_bh_ch_failed_to_setupmod
ocudu::make_bh_ch_failed_to_setupmod(const asn1::f1ap::bh_chs_failed_to_be_setup_item_s& item)
{
  f1ap_bh_ch_failed_to_setupmod out{static_cast<uint16_t>(item.bh_rlc_ch_id.to_number()), std::nullopt};
  if (item.cause_present) {
    out.cause = asn1_to_cause(item.cause);
  }
  return out;
}

f1ap_bh_ch_failed_to_setupmod
ocudu::make_bh_ch_failed_to_setupmod(const asn1::f1ap::bh_chs_failed_to_be_setup_mod_item_s& item)
{
  f1ap_bh_ch_failed_to_setupmod out{static_cast<uint16_t>(item.bh_rlc_ch_id.to_number()), std::nullopt};
  if (item.cause_present) {
    out.cause = asn1_to_cause(item.cause);
  }
  return out;
}

f1ap_bh_ch_failed_to_setupmod
ocudu::make_bh_ch_failed_to_setupmod(const asn1::f1ap::bh_chs_failed_to_be_modified_item_s& item)
{
  f1ap_bh_ch_failed_to_setupmod out{static_cast<uint16_t>(item.bh_rlc_ch_id.to_number()), std::nullopt};
  if (item.cause_present) {
    out.cause = asn1_to_cause(item.cause);
  }
  return out;
}

void ocudu::fill_asn1_iab_tnl_address_request(asn1::f1ap::iab_tnl_address_request_ies_container& out,
                                              const f1ap_iab_tnl_address_request&                in)
{
  if (in.ipv4_addresses_requested.has_value()) {
    out.ia_bv4_addresses_requested_present = true;
    out.ia_bv4_addresses_requested.ia_bv4_addresses_requested =
        iab_tnl_addresses_requested_to_asn1(*in.ipv4_addresses_requested);
  }
  if (in.ipv6_addresses_requested.has_value()) {
    out.iab_ip_v6_request_type_present = true;
    out.iab_ip_v6_request_type.set_ip_v6_address() =
        iab_tnl_addresses_requested_to_asn1(*in.ipv6_addresses_requested);
  } else if (in.ipv6_prefixes_requested.has_value()) {
    out.iab_ip_v6_request_type_present = true;
    out.iab_ip_v6_request_type.set_ip_v6_prefix() =
        iab_tnl_addresses_requested_to_asn1(*in.ipv6_prefixes_requested);
  }
  if (not in.tnl_addresses_to_remove.empty()) {
    out.iab_tnl_addresses_to_rem_list_present = true;
    out.iab_tnl_addresses_to_rem_list.resize(in.tnl_addresses_to_remove.size());
    for (unsigned i = 0; i != in.tnl_addresses_to_remove.size(); ++i) {
      out.iab_tnl_addresses_to_rem_list[i].load_info_obj(ASN1_F1AP_ID_IAB_TNL_ADDRESSES_TO_REM_ITEM);
      out.iab_tnl_addresses_to_rem_list[i].value().iab_tnl_addresses_to_rem_item().iab_tnl_address =
          iab_tnl_address_to_asn1(in.tnl_addresses_to_remove[i]);
    }
  }
  if (not in.tnl_addresses_exception.empty()) {
    out.iab_tnl_addresses_exception_present = true;
    for (const auto& addr : in.tnl_addresses_exception) {
      iab_tnl_address_item_s item;
      item.iab_tnl_address = iab_tnl_address_to_asn1(addr);
      out.iab_tnl_addresses_exception.iab_tnl_address_list.push_back(item);
    }
  }
}

f1ap_iab_tnl_address_request
ocudu::asn1_to_iab_tnl_address_request(const asn1::f1ap::iab_tnl_address_request_ies_container& in)
{
  f1ap_iab_tnl_address_request out;
  if (in.ia_bv4_addresses_requested_present) {
    out.ipv4_addresses_requested =
        asn1_to_iab_tnl_addresses_requested(in.ia_bv4_addresses_requested.ia_bv4_addresses_requested);
  }
  if (in.iab_ip_v6_request_type_present) {
    if (in.iab_ip_v6_request_type.type() == iab_ip_v6_request_type_c::types_opts::ip_v6_address) {
      out.ipv6_addresses_requested = asn1_to_iab_tnl_addresses_requested(in.iab_ip_v6_request_type.ip_v6_address());
    } else if (in.iab_ip_v6_request_type.type() == iab_ip_v6_request_type_c::types_opts::ip_v6_prefix) {
      out.ipv6_prefixes_requested = asn1_to_iab_tnl_addresses_requested(in.iab_ip_v6_request_type.ip_v6_prefix());
    }
  }
  if (in.iab_tnl_addresses_to_rem_list_present) {
    for (const auto& item : in.iab_tnl_addresses_to_rem_list) {
      out.tnl_addresses_to_remove.push_back(
          asn1_to_iab_tnl_address(item.value().iab_tnl_addresses_to_rem_item().iab_tnl_address));
    }
  }
  if (in.iab_tnl_addresses_exception_present) {
    for (const auto& item : in.iab_tnl_addresses_exception.iab_tnl_address_list) {
      out.tnl_addresses_exception.push_back(asn1_to_iab_tnl_address(item.iab_tnl_address));
    }
  }
  return out;
}

void ocudu::fill_asn1_iab_tnl_address_response(asn1::f1ap::iab_tnl_address_resp_ies_container& out,
                                               const f1ap_iab_tnl_address_response&             in)
{
  out.iab_allocated_tnl_address_list.resize(in.allocated_tnl_addresses.size());
  for (unsigned i = 0; i != in.allocated_tnl_addresses.size(); ++i) {
    out.iab_allocated_tnl_address_list[i].load_info_obj(ASN1_F1AP_ID_IAB_ALLOCATED_TNL_ADDRESS_ITEM);
    auto& item           = out.iab_allocated_tnl_address_list[i].value().iab_allocated_tnl_address_item();
    item.iab_tnl_address = iab_tnl_address_to_asn1(in.allocated_tnl_addresses[i]);
    if (in.allocated_tnl_addresses[i].usage.has_value()) {
      item.iab_tnl_address_usage_present = true;
      item.iab_tnl_address_usage         = iab_tnl_address_usage_to_asn1(*in.allocated_tnl_addresses[i].usage);
    }
  }
}

f1ap_iab_tnl_address_response
ocudu::asn1_to_iab_tnl_address_response(const asn1::f1ap::iab_tnl_address_resp_ies_container& in)
{
  f1ap_iab_tnl_address_response out;
  out.success = true;
  for (const auto& container : in.iab_allocated_tnl_address_list) {
    const auto& item = container.value().iab_allocated_tnl_address_item();
    auto        addr = asn1_to_iab_tnl_address(item.iab_tnl_address);
    if (item.iab_tnl_address_usage_present) {
      addr.usage = asn1_to_iab_tnl_address_usage(item.iab_tnl_address_usage);
    }
    out.allocated_tnl_addresses.push_back(addr);
  }
  return out;
}

void ocudu::fill_asn1_bap_map_cfg_request(asn1::f1ap::bap_map_cfg_ies_container&        out,
                                          const f1ap_bap_mapping_configuration_request& in)
{
  if (not in.bh_routing_info_added_list.empty()) {
    out.bh_routing_info_added_list_present = true;
    out.bh_routing_info_added_list.resize(in.bh_routing_info_added_list.size());
    for (unsigned i = 0; i != in.bh_routing_info_added_list.size(); ++i) {
      out.bh_routing_info_added_list[i].load_info_obj(ASN1_F1AP_ID_BH_ROUTING_INFO_ADDED_LIST_ITEM);
      auto& item = out.bh_routing_info_added_list[i].value().bh_routing_info_added_list_item();
      item.bap_routing_id.bap_address.from_number(in.bh_routing_info_added_list[i].routing_id.bap_address, 10);
      item.bap_routing_id.bap_path_id.from_number(in.bh_routing_info_added_list[i].routing_id.bap_path_id, 10);
      item.next_hop_bap_address.from_number(in.bh_routing_info_added_list[i].next_hop_bap_address, 10);
      if (in.bh_routing_info_added_list[i].non_f1_terminating_topology_ind) {
        item.ie_exts_present                                = true;
        item.ie_exts.non_f1terminating_topology_ind_present = true;
        item.ie_exts.non_f1terminating_topology_ind.value   = non_f1terminating_topology_ind_opts::true_value;
      }
    }
  }
  if (not in.bh_routing_info_removed_list.empty()) {
    out.bh_routing_info_remd_list_present = true;
    out.bh_routing_info_remd_list.resize(in.bh_routing_info_removed_list.size());
    for (unsigned i = 0; i != in.bh_routing_info_removed_list.size(); ++i) {
      out.bh_routing_info_remd_list[i].load_info_obj(ASN1_F1AP_ID_BH_ROUTING_INFO_REMD_LIST_ITEM);
      auto& item = out.bh_routing_info_remd_list[i].value().bh_routing_info_remd_list_item();
      item.bap_routing_id.bap_address.from_number(in.bh_routing_info_removed_list[i].bap_address, 10);
      item.bap_routing_id.bap_path_id.from_number(in.bh_routing_info_removed_list[i].bap_path_id, 10);
    }
  }
  if (not in.ip_to_l2_traffic_map_to_add.empty() or not in.ip_to_l2_traffic_map_to_rem.empty()) {
    out.traffic_map_info_present = true;
    auto& ip2l2                  = out.traffic_map_info.set_ip_tolayer2_traffic_map_info();
    for (const auto& entry : in.ip_to_l2_traffic_map_to_add) {
      ip_tolayer2_traffic_map_info_item_s item;
      item.map_info_idx.from_number(entry.mapping_info_idx, 26);
      item.ip_hdr_info.dest_iab_tnl_address = iab_tnl_address_to_asn1(entry.dest_iab_tnl_address);
      if (not entry.dscp_list.empty()) {
        item.ip_hdr_info.ds_info_list_present = true;
        for (uint8_t dscp : entry.dscp_list) {
          asn1::fixed_bitstring<6, false, true> bs;
          bs.from_number(dscp, 6);
          item.ip_hdr_info.ds_info_list.push_back(bs);
        }
      }
      if (entry.ipv6_flow_label.has_value()) {
        item.ip_hdr_info.ip_v6_flow_label_present = true;
        item.ip_hdr_info.ip_v6_flow_label.from_number(*entry.ipv6_flow_label, 20);
      }
      item.bh_info = bh_info_to_asn1(entry.bh_info);
      ip2l2.ip_tolayer2_traffic_map_info_to_add.push_back(item);
    }
    for (uint32_t rem_idx : in.ip_to_l2_traffic_map_to_rem) {
      asn1::fixed_bitstring<26, false, true> bs;
      bs.from_number(rem_idx, 26);
      ip2l2.ip_tolayer2_traffic_map_info_to_rem.push_back(bs);
    }
  } else if (not in.bap_layer_bh_rlc_map_to_add.empty() or not in.bap_layer_bh_rlc_map_to_rem.empty()) {
    out.traffic_map_info_present = true;
    out.traffic_map_info =
        bap_layer_bh_rlc_map_to_asn1(in.bap_layer_bh_rlc_map_to_add, in.bap_layer_bh_rlc_map_to_rem);
  }
  if (in.buffer_size_thresh.has_value()) {
    out.buffer_size_thresh_present = true;
    out.buffer_size_thresh         = *in.buffer_size_thresh;
  }
  if (in.rerouting_enable_ind) {
    out.re_routing_enable_ind_present = true;
    out.re_routing_enable_ind.value   = re_routing_enable_ind_opts::true_value;
  }
  if (not in.bap_hdr_rewriting_added_list.empty()) {
    out.bap_hdr_rewriting_added_list_present = true;
    out.bap_hdr_rewriting_added_list.resize(in.bap_hdr_rewriting_added_list.size());
    for (unsigned i = 0; i != in.bap_hdr_rewriting_added_list.size(); ++i) {
      out.bap_hdr_rewriting_added_list[i].load_info_obj(ASN1_F1AP_ID_BAP_HDR_REWRITING_ADDED_LIST_ITEM);
      auto& item = out.bap_hdr_rewriting_added_list[i].value().bap_hdr_rewriting_added_list_item();
      item.ingress_bap_routing_id.bap_address.from_number(
          in.bap_hdr_rewriting_added_list[i].ingress_routing_id.bap_address, 10);
      item.ingress_bap_routing_id.bap_path_id.from_number(
          in.bap_hdr_rewriting_added_list[i].ingress_routing_id.bap_path_id, 10);
      item.egress_bap_routing_id.bap_address.from_number(
          in.bap_hdr_rewriting_added_list[i].egress_routing_id.bap_address, 10);
      item.egress_bap_routing_id.bap_path_id.from_number(
          in.bap_hdr_rewriting_added_list[i].egress_routing_id.bap_path_id, 10);
      if (in.bap_hdr_rewriting_added_list[i].non_f1_terminating_topology_ind) {
        item.non_f1terminating_topology_ind_present = true;
        item.non_f1terminating_topology_ind.value   = non_f1terminating_topology_ind_opts::true_value;
      }
    }
  }
  if (not in.bap_hdr_rewriting_removed_list.empty()) {
    out.bap_hdr_rewriting_remd_list_present = true;
    out.bap_hdr_rewriting_remd_list.resize(in.bap_hdr_rewriting_removed_list.size());
    for (unsigned i = 0; i != in.bap_hdr_rewriting_removed_list.size(); ++i) {
      out.bap_hdr_rewriting_remd_list[i].load_info_obj(ASN1_F1AP_ID_BAP_HDR_REWRITING_REMD_LIST_ITEM);
      auto& item = out.bap_hdr_rewriting_remd_list[i].value().bap_hdr_rewriting_remd_list_item();
      item.ingress_bap_routing_id.bap_address.from_number(in.bap_hdr_rewriting_removed_list[i].bap_address, 10);
      item.ingress_bap_routing_id.bap_path_id.from_number(in.bap_hdr_rewriting_removed_list[i].bap_path_id, 10);
    }
  }
}

f1ap_bap_mapping_configuration_request
ocudu::asn1_to_bap_map_cfg_request(const asn1::f1ap::bap_map_cfg_ies_container& in)
{
  f1ap_bap_mapping_configuration_request out;
  if (in.bh_routing_info_added_list_present) {
    for (const auto& container : in.bh_routing_info_added_list) {
      const auto&                     item = container.value().bh_routing_info_added_list_item();
      f1ap_bh_routing_info_added_item entry;
      entry.routing_id.bap_address = static_cast<uint16_t>(item.bap_routing_id.bap_address.to_number());
      entry.routing_id.bap_path_id = static_cast<uint16_t>(item.bap_routing_id.bap_path_id.to_number());
      entry.next_hop_bap_address   = static_cast<uint16_t>(item.next_hop_bap_address.to_number());
      if (item.ie_exts_present and item.ie_exts.non_f1terminating_topology_ind_present) {
        entry.non_f1_terminating_topology_ind =
            (item.ie_exts.non_f1terminating_topology_ind.value == non_f1terminating_topology_ind_opts::true_value);
      }
      out.bh_routing_info_added_list.push_back(entry);
    }
  }
  if (in.bh_routing_info_remd_list_present) {
    for (const auto& container : in.bh_routing_info_remd_list) {
      const auto& item = container.value().bh_routing_info_remd_list_item();
      out.bh_routing_info_removed_list.push_back(
          {static_cast<uint16_t>(item.bap_routing_id.bap_address.to_number()),
           static_cast<uint16_t>(item.bap_routing_id.bap_path_id.to_number())});
    }
  }
  if (in.traffic_map_info_present) {
    if (in.traffic_map_info.type() == traffic_map_info_c::types_opts::ip_tolayer2_traffic_map_info) {
      const auto& ip2l2 = in.traffic_map_info.ip_tolayer2_traffic_map_info();
      for (const auto& item : ip2l2.ip_tolayer2_traffic_map_info_to_add) {
        f1ap_ip_to_layer2_traffic_mapping_item entry;
        entry.mapping_info_idx     = static_cast<uint32_t>(item.map_info_idx.to_number());
        entry.dest_iab_tnl_address = asn1_to_iab_tnl_address(item.ip_hdr_info.dest_iab_tnl_address);
        if (item.ip_hdr_info.ds_info_list_present) {
          for (const auto& dscp_bs : item.ip_hdr_info.ds_info_list) {
            entry.dscp_list.push_back(static_cast<uint8_t>(dscp_bs.to_number()));
          }
        }
        if (item.ip_hdr_info.ip_v6_flow_label_present) {
          entry.ipv6_flow_label = static_cast<uint32_t>(item.ip_hdr_info.ip_v6_flow_label.to_number());
        }
        entry.bh_info = asn1_to_bh_info(item.bh_info);
        out.ip_to_l2_traffic_map_to_add.push_back(std::move(entry));
      }
      for (const auto& rem_bs : ip2l2.ip_tolayer2_traffic_map_info_to_rem) {
        out.ip_to_l2_traffic_map_to_rem.push_back(static_cast<uint32_t>(rem_bs.to_number()));
      }
    } else if (in.traffic_map_info.type() == traffic_map_info_c::types_opts::ba_player_bh_rlc_ch_map_info) {
      out.bap_layer_bh_rlc_map_to_add = asn1_to_bap_layer_bh_rlc_map(in.traffic_map_info);
      for (const auto& rem_bs :
           in.traffic_map_info.ba_player_bh_rlc_ch_map_info().ba_player_bh_rlc_ch_map_info_to_rem) {
        out.bap_layer_bh_rlc_map_to_rem.push_back(static_cast<uint32_t>(rem_bs.to_number()));
      }
    }
  }
  if (in.buffer_size_thresh_present) {
    out.buffer_size_thresh = in.buffer_size_thresh;
  }
  if (in.re_routing_enable_ind_present) {
    out.rerouting_enable_ind = (in.re_routing_enable_ind.value == re_routing_enable_ind_opts::true_value);
  }
  if (in.bap_hdr_rewriting_added_list_present) {
    for (const auto& container : in.bap_hdr_rewriting_added_list) {
      const auto&                       item = container.value().bap_hdr_rewriting_added_list_item();
      f1ap_bap_hdr_rewriting_added_item entry;
      entry.ingress_routing_id.bap_address = static_cast<uint16_t>(item.ingress_bap_routing_id.bap_address.to_number());
      entry.ingress_routing_id.bap_path_id = static_cast<uint16_t>(item.ingress_bap_routing_id.bap_path_id.to_number());
      entry.egress_routing_id.bap_address  = static_cast<uint16_t>(item.egress_bap_routing_id.bap_address.to_number());
      entry.egress_routing_id.bap_path_id  = static_cast<uint16_t>(item.egress_bap_routing_id.bap_path_id.to_number());
      if (item.non_f1terminating_topology_ind_present) {
        entry.non_f1_terminating_topology_ind =
            (item.non_f1terminating_topology_ind.value == non_f1terminating_topology_ind_opts::true_value);
      }
      out.bap_hdr_rewriting_added_list.push_back(entry);
    }
  }
  if (in.bap_hdr_rewriting_remd_list_present) {
    for (const auto& container : in.bap_hdr_rewriting_remd_list) {
      const auto& item = container.value().bap_hdr_rewriting_remd_list_item();
      out.bap_hdr_rewriting_removed_list.push_back(
          {static_cast<uint16_t>(item.ingress_bap_routing_id.bap_address.to_number()),
           static_cast<uint16_t>(item.ingress_bap_routing_id.bap_path_id.to_number())});
    }
  }
  return out;
}

void ocudu::fill_asn1_iab_up_cfg_upd_request(asn1::f1ap::iab_up_cfg_upd_request_ies_container& out,
                                             const f1ap_iab_up_configuration_update_request&   in)
{
  if (not in.ul_up_tnl_info_to_update_list.empty()) {
    out.ul_up_tnl_info_to_upd_list_present = true;
    out.ul_up_tnl_info_to_upd_list.resize(in.ul_up_tnl_info_to_update_list.size());
    for (unsigned i = 0; i != in.ul_up_tnl_info_to_update_list.size(); ++i) {
      out.ul_up_tnl_info_to_upd_list[i].load_info_obj(ASN1_F1AP_ID_UL_UP_TNL_INFO_TO_UPD_LIST_ITEM);
      auto& item = out.ul_up_tnl_info_to_upd_list[i].value().ul_up_tnl_info_to_upd_list_item();
      up_transport_layer_info_to_asn1(item.ul_up_tnl_info, in.ul_up_tnl_info_to_update_list[i].ul_up_tnl_info);
      if (in.ul_up_tnl_info_to_update_list[i].new_ul_up_tnl_info.has_value()) {
        item.new_ul_up_tnl_info_present = true;
        up_transport_layer_info_to_asn1(item.new_ul_up_tnl_info,
                                        *in.ul_up_tnl_info_to_update_list[i].new_ul_up_tnl_info);
      }
      item.bh_info = bh_info_to_asn1(in.ul_up_tnl_info_to_update_list[i].bh_info);
    }
  }
  if (not in.ul_up_tnl_address_to_update_list.empty()) {
    out.ul_up_tnl_address_to_upd_list_present = true;
    out.ul_up_tnl_address_to_upd_list.resize(in.ul_up_tnl_address_to_update_list.size());
    for (unsigned i = 0; i != in.ul_up_tnl_address_to_update_list.size(); ++i) {
      out.ul_up_tnl_address_to_upd_list[i].load_info_obj(ASN1_F1AP_ID_UL_UP_TNL_ADDRESS_TO_UPD_LIST_ITEM);
      auto& item = out.ul_up_tnl_address_to_upd_list[i].value().ul_up_tnl_address_to_upd_list_item();
      tla_to_asn1_bitstring(item.old_ip_adress, in.ul_up_tnl_address_to_update_list[i].old_ip_address);
      tla_to_asn1_bitstring(item.new_ip_adress, in.ul_up_tnl_address_to_update_list[i].new_ip_address);
    }
  }
}

f1ap_iab_up_configuration_update_request
ocudu::asn1_to_iab_up_cfg_upd_request(const asn1::f1ap::iab_up_cfg_upd_request_ies_container& in)
{
  f1ap_iab_up_configuration_update_request out;
  if (in.ul_up_tnl_info_to_upd_list_present) {
    for (const auto& container : in.ul_up_tnl_info_to_upd_list) {
      const auto&                        item = container.value().ul_up_tnl_info_to_upd_list_item();
      f1ap_ul_up_tnl_info_to_update_item entry;
      entry.ul_up_tnl_info = asn1_to_up_transport_layer_info(item.ul_up_tnl_info);
      if (item.new_ul_up_tnl_info_present) {
        entry.new_ul_up_tnl_info = asn1_to_up_transport_layer_info(item.new_ul_up_tnl_info);
      }
      entry.bh_info = asn1_to_bh_info(item.bh_info);
      out.ul_up_tnl_info_to_update_list.push_back(std::move(entry));
    }
  }
  if (in.ul_up_tnl_address_to_upd_list_present) {
    for (const auto& container : in.ul_up_tnl_address_to_upd_list) {
      const auto& item = container.value().ul_up_tnl_address_to_upd_list_item();
      out.ul_up_tnl_address_to_update_list.push_back(
          {tla_from_asn1_bitstring(item.old_ip_adress), tla_from_asn1_bitstring(item.new_ip_adress)});
    }
  }
  return out;
}

void ocudu::fill_asn1_iab_up_cfg_upd_response(asn1::f1ap::iab_up_cfg_upd_resp_ies_container& out,
                                              const f1ap_iab_up_configuration_update_response& in)
{
  if (not in.dl_up_tnl_address_to_update_list.empty()) {
    out.dl_up_tnl_address_to_upd_list_present = true;
    out.dl_up_tnl_address_to_upd_list.resize(in.dl_up_tnl_address_to_update_list.size());
    for (unsigned i = 0; i != in.dl_up_tnl_address_to_update_list.size(); ++i) {
      out.dl_up_tnl_address_to_upd_list[i].load_info_obj(ASN1_F1AP_ID_DL_UP_TNL_ADDRESS_TO_UPD_LIST_ITEM);
      auto& item = out.dl_up_tnl_address_to_upd_list[i].value().dl_up_tnl_address_to_upd_list_item();
      tla_to_asn1_bitstring(item.old_ip_adress, in.dl_up_tnl_address_to_update_list[i].old_ip_address);
      tla_to_asn1_bitstring(item.new_ip_adress, in.dl_up_tnl_address_to_update_list[i].new_ip_address);
    }
  }
}

f1ap_iab_up_configuration_update_response
ocudu::asn1_to_iab_up_cfg_upd_response(const asn1::f1ap::iab_up_cfg_upd_resp_ies_container& in)
{
  f1ap_iab_up_configuration_update_response out;
  out.success = true;
  if (in.dl_up_tnl_address_to_upd_list_present) {
    for (const auto& container : in.dl_up_tnl_address_to_upd_list) {
      const auto& item = container.value().dl_up_tnl_address_to_upd_list_item();
      out.dl_up_tnl_address_to_update_list.push_back(
          {tla_from_asn1_bitstring(item.old_ip_adress), tla_from_asn1_bitstring(item.new_ip_adress)});
    }
  }
  return out;
}

void ocudu::fill_asn1_miab_f1_setup_trigger(asn1::f1ap::miabf1_setup_trigger_ies_container& out,
                                            const f1ap_miab_f1_setup_triggering&            in)
{
  out.target_gnb_id = global_gnb_id_to_asn1(in.target_plmn, in.target_gnb_id);
  if (in.target_gnb_ip_address.has_value()) {
    out.target_gnb_ip_address_present = true;
    tla_to_asn1_bitstring(out.target_gnb_ip_address, *in.target_gnb_ip_address);
  }
  if (in.target_se_gw_ip_address.has_value()) {
    out.target_se_gw_ip_address_present = true;
    tla_to_asn1_bitstring(out.target_se_gw_ip_address, *in.target_se_gw_ip_address);
  }
}

f1ap_miab_f1_setup_triggering
ocudu::asn1_to_miab_f1_setup_trigger(const asn1::f1ap::miabf1_setup_trigger_ies_container& in)
{
  f1ap_miab_f1_setup_triggering out;
  asn1_to_global_gnb_id(in.target_gnb_id, out.target_plmn, out.target_gnb_id);
  if (in.target_gnb_ip_address_present) {
    out.target_gnb_ip_address = tla_from_asn1_bitstring(in.target_gnb_ip_address);
  }
  if (in.target_se_gw_ip_address_present) {
    out.target_se_gw_ip_address = tla_from_asn1_bitstring(in.target_se_gw_ip_address);
  }
  return out;
}

void ocudu::fill_asn1_miab_f1_setup_outcome_notif(asn1::f1ap::miabf1_setup_outcome_notif_ies_container& out,
                                                  const f1ap_miab_f1_setup_outcome_notification&       in)
{
  out.f1_setup_outcome.value = in.success ? f1_setup_outcome_opts::success : f1_setup_outcome_opts::fail;
  if (not in.activated_cells_map_list.empty()) {
    out.activ_cells_map_list_present = true;
    out.activ_cells_map_list.resize(in.activated_cells_map_list.size());
    for (unsigned i = 0; i != in.activated_cells_map_list.size(); ++i) {
      out.activ_cells_map_list[i].load_info_obj(ASN1_F1AP_ID_ACTIV_CELLS_MAP_LIST_ITEM);
      auto& item                   = out.activ_cells_map_list[i].value().activ_cells_map_list_item();
      item.nr_cgi_for_target_lc_du = cgi_to_asn1(in.activated_cells_map_list[i].nr_cgi_for_target_du);
      item.nr_cgi_for_source_lc_du = cgi_to_asn1(in.activated_cells_map_list[i].nr_cgi_for_source_du);
    }
  }
  if (in.target_f1_terminating_donor_plmn.has_value() and in.target_f1_terminating_donor_gnb_id.has_value()) {
    out.target_f1_terminating_donor_gnb_id_present = true;
    out.target_f1_terminating_donor_gnb_id =
        global_gnb_id_to_asn1(*in.target_f1_terminating_donor_plmn, *in.target_f1_terminating_donor_gnb_id);
  }
}

f1ap_miab_f1_setup_outcome_notification
ocudu::asn1_to_miab_f1_setup_outcome_notif(const asn1::f1ap::miabf1_setup_outcome_notif_ies_container& in)
{
  f1ap_miab_f1_setup_outcome_notification out;
  out.success = (in.f1_setup_outcome.value == f1_setup_outcome_opts::success);
  if (in.activ_cells_map_list_present) {
    for (const auto& container : in.activ_cells_map_list) {
      const auto& item   = container.value().activ_cells_map_list_item();
      auto        target = cgi_from_asn1(item.nr_cgi_for_target_lc_du);
      auto        source = cgi_from_asn1(item.nr_cgi_for_source_lc_du);
      if (target.has_value() and source.has_value()) {
        out.activated_cells_map_list.push_back({target.value(), source.value()});
      }
    }
  }
  if (in.target_f1_terminating_donor_gnb_id_present) {
    plmn_identity plmn = plmn_identity::test_value();
    gnb_id_t      gnb_id{};
    if (asn1_to_global_gnb_id(in.target_f1_terminating_donor_gnb_id, plmn, gnb_id)) {
      out.target_f1_terminating_donor_plmn   = plmn;
      out.target_f1_terminating_donor_gnb_id = gnb_id;
    }
  }
  return out;
}

namespace {

template <typename EnumT>
EnumT hsna_res_to_asn1(f1ap_hsna_resource_type t)
{
  EnumT e;
  switch (t) {
    case f1ap_hsna_resource_type::hard:
      e.value = EnumT::options::hard;
      break;
    case f1ap_hsna_resource_type::soft:
      e.value = EnumT::options::soft;
      break;
    case f1ap_hsna_resource_type::not_available:
      e.value = EnumT::options::notavailable;
      break;
  }
  return e;
}

template <typename EnumT>
f1ap_hsna_resource_type asn1_to_hsna_res(const EnumT& e)
{
  switch (e.value) {
    case EnumT::options::soft:
      return f1ap_hsna_resource_type::soft;
    case EnumT::options::notavailable:
      return f1ap_hsna_resource_type::not_available;
    case EnumT::options::hard:
    default:
      return f1ap_hsna_resource_type::hard;
  }
}

h_sn_a_tx_periodicity_opts::options hsna_period_to_asn1(f1ap_hsna_tx_periodicity p)
{
  switch (p) {
    case f1ap_hsna_tx_periodicity::ms0p5:
      return h_sn_a_tx_periodicity_opts::ms0p5;
    case f1ap_hsna_tx_periodicity::ms0p625:
      return h_sn_a_tx_periodicity_opts::ms0p625;
    case f1ap_hsna_tx_periodicity::ms1:
      return h_sn_a_tx_periodicity_opts::ms1;
    case f1ap_hsna_tx_periodicity::ms1p25:
      return h_sn_a_tx_periodicity_opts::ms1p25;
    case f1ap_hsna_tx_periodicity::ms2:
      return h_sn_a_tx_periodicity_opts::ms2;
    case f1ap_hsna_tx_periodicity::ms2p5:
      return h_sn_a_tx_periodicity_opts::ms2p5;
    case f1ap_hsna_tx_periodicity::ms5:
      return h_sn_a_tx_periodicity_opts::ms5;
    case f1ap_hsna_tx_periodicity::ms10:
      return h_sn_a_tx_periodicity_opts::ms10;
    case f1ap_hsna_tx_periodicity::ms20:
      return h_sn_a_tx_periodicity_opts::ms20;
    case f1ap_hsna_tx_periodicity::ms40:
      return h_sn_a_tx_periodicity_opts::ms40;
    case f1ap_hsna_tx_periodicity::ms80:
      return h_sn_a_tx_periodicity_opts::ms80;
    case f1ap_hsna_tx_periodicity::ms160:
      return h_sn_a_tx_periodicity_opts::ms160;
  }
  return h_sn_a_tx_periodicity_opts::ms10;
}

f1ap_hsna_tx_periodicity asn1_to_hsna_period(h_sn_a_tx_periodicity_opts::options p)
{
  switch (p) {
    case h_sn_a_tx_periodicity_opts::ms0p5:
      return f1ap_hsna_tx_periodicity::ms0p5;
    case h_sn_a_tx_periodicity_opts::ms0p625:
      return f1ap_hsna_tx_periodicity::ms0p625;
    case h_sn_a_tx_periodicity_opts::ms1:
      return f1ap_hsna_tx_periodicity::ms1;
    case h_sn_a_tx_periodicity_opts::ms1p25:
      return f1ap_hsna_tx_periodicity::ms1p25;
    case h_sn_a_tx_periodicity_opts::ms2:
      return f1ap_hsna_tx_periodicity::ms2;
    case h_sn_a_tx_periodicity_opts::ms2p5:
      return f1ap_hsna_tx_periodicity::ms2p5;
    case h_sn_a_tx_periodicity_opts::ms5:
      return f1ap_hsna_tx_periodicity::ms5;
    case h_sn_a_tx_periodicity_opts::ms20:
      return f1ap_hsna_tx_periodicity::ms20;
    case h_sn_a_tx_periodicity_opts::ms40:
      return f1ap_hsna_tx_periodicity::ms40;
    case h_sn_a_tx_periodicity_opts::ms80:
      return f1ap_hsna_tx_periodicity::ms80;
    case h_sn_a_tx_periodicity_opts::ms160:
      return f1ap_hsna_tx_periodicity::ms160;
    case h_sn_a_tx_periodicity_opts::ms10:
    default:
      return f1ap_hsna_tx_periodicity::ms10;
  }
}

} // namespace

void ocudu::fill_asn1_gnb_du_res_cfg(asn1::f1ap::gnb_du_res_cfg_ies_container& out,
                                     const f1ap_gnb_du_resource_config_request& in)
{
  if (not in.cells_to_be_updated_list.empty()) {
    out.activ_cells_to_be_upd_list_present = true;
    out.activ_cells_to_be_upd_list.resize(in.cells_to_be_updated_list.size());
    for (unsigned i = 0; i != in.cells_to_be_updated_list.size(); ++i) {
      const auto& src = in.cells_to_be_updated_list[i];
      auto&       dst = out.activ_cells_to_be_upd_list[i];
      dst.nr_cgi      = cgi_to_asn1(src.nr_cgi);
      auto& tdd       = dst.iab_du_cell_res_cfg_mode_info.set_tdd().gnb_du_cell_resourc_cfg_tdd;
      asn1::number_to_enum(tdd.subcarrier_spacing, src.subcarrier_spacing_khz);
      tdd.hsn_a_tx_periodicity.value = hsna_period_to_asn1(src.hsna_tx_periodicity);
      tdd.hs_nsa_slot_cfg_list.resize(src.hsna_slot_cfg_list.size());
      for (unsigned j = 0; j != src.hsna_slot_cfg_list.size(); ++j) {
        const auto& s_in  = src.hsna_slot_cfg_list[j];
        auto&       s_out = tdd.hs_nsa_slot_cfg_list[j];
        if (s_in.dl.has_value()) {
          s_out.hsn_a_dl_present = true;
          s_out.hsn_a_dl         = hsna_res_to_asn1<h_sn_a_dl_e>(*s_in.dl);
        }
        if (s_in.ul.has_value()) {
          s_out.hsn_a_ul_present = true;
          s_out.hsn_a_ul         = hsna_res_to_asn1<h_sn_a_ul_e>(*s_in.ul);
        }
        if (s_in.flexible.has_value()) {
          s_out.hsn_a_flex_present = true;
          s_out.hsn_a_flex         = hsna_res_to_asn1<h_sn_a_flex_e>(*s_in.flexible);
        }
      }
    }
  }
}

f1ap_gnb_du_resource_config_request
ocudu::asn1_to_gnb_du_res_cfg(const asn1::f1ap::gnb_du_res_cfg_ies_container& in)
{
  f1ap_gnb_du_resource_config_request out;
  if (in.activ_cells_to_be_upd_list_present) {
    for (const auto& item : in.activ_cells_to_be_upd_list) {
      f1ap_iab_du_cell_resource_cfg cell_cfg;
      if (auto cgi = cgi_from_asn1(item.nr_cgi); cgi.has_value()) {
        cell_cfg.nr_cgi = cgi.value();
      }
      if (item.iab_du_cell_res_cfg_mode_info.type() == iab_du_cell_res_cfg_mode_info_c::types_opts::tdd) {
        const auto& tdd                 = item.iab_du_cell_res_cfg_mode_info.tdd().gnb_du_cell_resourc_cfg_tdd;
        cell_cfg.subcarrier_spacing_khz = tdd.subcarrier_spacing.to_number();
        cell_cfg.hsna_tx_periodicity    = asn1_to_hsna_period(tdd.hsn_a_tx_periodicity.value);
        for (const auto& slot : tdd.hs_nsa_slot_cfg_list) {
          f1ap_hsna_slot_cfg sc{};
          if (slot.hsn_a_dl_present) {
            sc.dl = asn1_to_hsna_res(slot.hsn_a_dl);
          }
          if (slot.hsn_a_ul_present) {
            sc.ul = asn1_to_hsna_res(slot.hsn_a_ul);
          }
          if (slot.hsn_a_flex_present) {
            sc.flexible = asn1_to_hsna_res(slot.hsn_a_flex);
          }
          cell_cfg.hsna_slot_cfg_list.push_back(sc);
        }
      }
      out.cells_to_be_updated_list.push_back(std::move(cell_cfg));
    }
  }
  return out;
}

asn1::f1ap::iab_stc_info_s ocudu::iab_stc_info_to_asn1(const f1ap_iab_stc_info& in)
{
  iab_stc_info_s out;
  out.iab_stc_info_list.resize(in.items.size());
  for (unsigned i = 0; i != in.items.size(); ++i) {
    const auto& src            = in.items[i];
    auto&       dst            = out.iab_stc_info_list[i];
    dst.ssb_freq_info          = src.ssb_freq_info;
    asn1::number_to_enum(dst.ssb_subcarrier_spacing, static_cast<uint8_t>(src.ssb_subcarrier_spacing_khz));
    asn1::number_to_enum(dst.ssb_tx_periodicity, src.ssb_tx_periodicity_sf);
    dst.ssb_tx_timing_offset   = src.ssb_tx_timing_offset;
    if (src.ssb_tx_bitmap_len <= 4U) {
      dst.ssb_tx_bitmap.set_short_bitmap().from_number(src.ssb_tx_bitmap);
    } else if (src.ssb_tx_bitmap_len <= 8U) {
      dst.ssb_tx_bitmap.set_medium_bitmap().from_number(src.ssb_tx_bitmap);
    } else {
      dst.ssb_tx_bitmap.set_long_bitmap().from_number(src.ssb_tx_bitmap);
    }
  }
  return out;
}

f1ap_iab_stc_info ocudu::asn1_to_iab_stc_info(const asn1::f1ap::iab_stc_info_s& in)
{
  f1ap_iab_stc_info out;
  for (const auto& item : in.iab_stc_info_list) {
    f1ap_iab_stc_info_item dst{};
    dst.ssb_freq_info              = item.ssb_freq_info;
    dst.ssb_subcarrier_spacing_khz = item.ssb_subcarrier_spacing.to_number();
    dst.ssb_tx_periodicity_sf      = item.ssb_tx_periodicity.to_number();
    dst.ssb_tx_timing_offset       = item.ssb_tx_timing_offset;
    switch (item.ssb_tx_bitmap.type().value) {
      case ssb_tx_bitmap_c::types_opts::short_bitmap:
        dst.ssb_tx_bitmap_len = 4;
        dst.ssb_tx_bitmap     = item.ssb_tx_bitmap.short_bitmap().to_number();
        break;
      case ssb_tx_bitmap_c::types_opts::medium_bitmap:
        dst.ssb_tx_bitmap_len = 8;
        dst.ssb_tx_bitmap     = item.ssb_tx_bitmap.medium_bitmap().to_number();
        break;
      case ssb_tx_bitmap_c::types_opts::long_bitmap:
        dst.ssb_tx_bitmap_len = 64;
        dst.ssb_tx_bitmap     = item.ssb_tx_bitmap.long_bitmap().to_number();
        break;
      default:
        break;
    }
    out.items.push_back(dst);
  }
  return out;
}
