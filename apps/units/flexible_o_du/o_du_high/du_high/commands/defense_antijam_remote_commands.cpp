// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "defense_antijam_remote_commands.h"
#include "nlohmann/json.hpp"
#include "ocudu/adt/expected.h"
#include "ocudu/ran/arfcn.h"
#include "ocudu/ran/resource_block.h"
#include <limits>
#include <vector>

using namespace ocudu;

namespace {

constexpr uint64_t MAX_INT64_AS_UINT64 = static_cast<uint64_t>(std::numeric_limits<int64_t>::max());

error_type<std::string> parse_cell_index(du_cell_index_t& out, const nlohmann::json& json)
{
  out     = to_du_cell_index(0);
  auto it = json.find("cell_index");
  if (it == json.end()) {
    return {};
  }
  if (not it->is_number_integer()) {
    return make_unexpected<std::string>("'cell_index' value type must be an integer");
  }
  if (it->is_number_unsigned() and it->get<uint64_t>() > MAX_INT64_AS_UINT64) {
    return make_unexpected<std::string>("'cell_index' value out of range");
  }
  const int64_t val = it->get<int64_t>();
  if (val < 0 or val >= static_cast<int64_t>(MAX_NOF_DU_CELLS)) {
    return make_unexpected(
        fmt::format("'cell_index' value {} out of range [0, {})", val, static_cast<unsigned>(MAX_NOF_DU_CELLS)));
  }
  out = to_du_cell_index(static_cast<unsigned>(val));
  return {};
}

error_type<std::string> parse_prb_list(crb_bitmap& out, const nlohmann::json& arr, std::string_view field_name)
{
  if (not arr.is_array()) {
    return make_unexpected(fmt::format("'{}' value type must be an array of PRB indices", field_name));
  }
  out.resize(MAX_NOF_PRBS);
  out.reset();
  for (const auto& elem : arr) {
    if (not elem.is_number_integer()) {
      return make_unexpected(fmt::format("'{}' entries must be integers", field_name));
    }
    if (elem.is_number_unsigned() and elem.get<uint64_t>() > MAX_INT64_AS_UINT64) {
      return make_unexpected(fmt::format("'{}' entry out of range [0, {})", field_name, MAX_NOF_PRBS));
    }
    const int64_t prb = elem.get<int64_t>();
    if (prb < 0 or prb >= static_cast<int64_t>(MAX_NOF_PRBS)) {
      return make_unexpected(fmt::format("'{}' PRB index {} out of range [0, {})", field_name, prb, MAX_NOF_PRBS));
    }
    out.set(static_cast<size_t>(prb));
  }
  return {};
}

nlohmann::json bitmap_to_json_array(const crb_bitmap& bm)
{
  nlohmann::json arr = nlohmann::json::array();
  bm.for_each(0, bm.size(), [&arr](size_t prb) { arr.push_back(static_cast<unsigned>(prb)); });
  return arr;
}

} // namespace

expected<nlohmann::json, std::string> antijam_notch_set_remote_command::execute(const nlohmann::json& json)
{
  if (not json.is_object()) {
    return make_unexpected<std::string>("Command payload must be a JSON object");
  }

  antijam_notch_command cmd;
  if (auto res = parse_cell_index(cmd.cell_index, json); not res.has_value()) {
    return make_unexpected(res.error());
  }

  const auto ul_it   = json.find("ul_prbs");
  const auto dl_it   = json.find("dl_prbs");
  const auto mode_it = json.find("mode");

  if (mode_it == json.end() and ul_it == json.end() and dl_it == json.end()) {
    return make_unexpected<std::string>("At least one of 'mode', 'ul_prbs', or 'dl_prbs' must be provided");
  }

  if (mode_it != json.end()) {
    if (not mode_it->is_string()) {
      return make_unexpected<std::string>("'mode' value type must be a string ('manual', 'auto', or 'disabled')");
    }
    const std::string& mode_str = mode_it->get_ref<const std::string&>();
    if (mode_str == "manual") {
      cmd.mode = antijam_mode::manual;
    } else if (mode_str == "auto") {
      cmd.mode = antijam_mode::auto_detect;
    } else if (mode_str == "disabled") {
      cmd.mode = antijam_mode::disabled;
    } else {
      return make_unexpected(
          fmt::format("Invalid 'mode' value '{}'; expected 'manual', 'auto', or 'disabled'", mode_str));
    }
  } else {
    cmd.mode = antijam_mode::manual;
  }

  if (ul_it != json.end()) {
    if (auto res = parse_prb_list(cmd.ul_notch_mask, *ul_it, "ul_prbs"); not res.has_value()) {
      return make_unexpected(res.error());
    }
  }
  if (dl_it != json.end()) {
    if (auto res = parse_prb_list(cmd.dl_notch_mask, *dl_it, "dl_prbs"); not res.has_value()) {
      return make_unexpected(res.error());
    }
  }

  handler.handle_antijam_notch_command(cmd);

  nlohmann::json resp;
  resp["cell_index"]       = fmt::underlying(cmd.cell_index);
  resp["mode"]             = std::string(to_string(cmd.mode));
  resp["ul_notched_count"] = cmd.ul_notch_mask.count();
  resp["dl_notched_count"] = cmd.dl_notch_mask.count();
  return resp;
}

expected<nlohmann::json, std::string> antijam_status_remote_command::execute(const nlohmann::json& json)
{
  if (not json.is_null() and not json.is_object()) {
    return make_unexpected<std::string>("Command payload must be a JSON object or empty");
  }

  du_cell_index_t cell_index = to_du_cell_index(0);
  if (json.is_object()) {
    if (auto res = parse_cell_index(cell_index, json); not res.has_value()) {
      return make_unexpected(res.error());
    }
  }

  const antijam_status status = handler.get_antijam_status(cell_index);

  std::string escape_state = "idle";
  if (status.escape_in_cooldown) {
    escape_state = "cooldown";
  } else if (status.has_active_escape_channel) {
    escape_state = "retuned";
  }

  nlohmann::json esc;
  esc["state"]                  = escape_state;
  esc["wideband_persist_slots"] = status.wideband_persist_slots;
  esc["total_retunes"]          = status.total_escape_retunes;
  if (status.has_active_escape_channel) {
    esc["active_dl_arfcn"]       = status.active_escape_channel.dl_arfcn.value();
    esc["active_ul_arfcn"]       = status.active_escape_channel.ul_arfcn.value();
    esc["active_center_freq_hz"] = status.active_escape_channel.center_freq_hz;
    esc["active_bandwidth_mhz"]  = status.active_escape_channel.bandwidth_mhz;
  } else {
    esc["active_dl_arfcn"]       = nullptr;
    esc["active_ul_arfcn"]       = nullptr;
    esc["active_center_freq_hz"] = nullptr;
    esc["active_bandwidth_mhz"]  = nullptr;
  }

  nlohmann::json resp;
  resp["cell_index"]               = fmt::underlying(cell_index);
  resp["jammer_state"]             = std::string(to_string(status.state));
  resp["mode"]                     = std::string(to_string(status.mode));
  resp["active_ul_notched_prbs"]   = bitmap_to_json_array(status.active_ul_notch_mask);
  resp["active_dl_notched_prbs"]   = bitmap_to_json_array(status.active_dl_notch_mask);
  resp["protected_common_prbs"]    = bitmap_to_json_array(status.protected_common_mask);
  resp["common_resource_jammed"]   = status.common_resource_jammed;
  resp["baseline_noise_floor_dbm"] = status.mean_baseline_noise_dbm;
  resp["jammed_prb_ratio"]         = status.jammed_prb_ratio;
  resp["total_jam_events"]         = status.total_jam_events;
  resp["escape_channel"]           = std::move(esc);
  return resp;
}

expected<nlohmann::json, std::string> antijam_escape_trigger_remote_command::execute(const nlohmann::json& json)
{
  if (not json.is_null() and not json.is_object()) {
    return make_unexpected<std::string>("Command payload must be a JSON object or empty");
  }

  antijam_escape_command cmd;
  if (json.is_object()) {
    if (auto res = parse_cell_index(cmd.cell_index, json); not res.has_value()) {
      return make_unexpected(res.error());
    }

    const auto arfcn_it = json.find("target_dl_arfcn");
    if (arfcn_it != json.end() and not arfcn_it->is_null()) {
      if (not arfcn_it->is_number_integer()) {
        return make_unexpected<std::string>("'target_dl_arfcn' value type must be an integer");
      }
      if (arfcn_it->is_number_unsigned() and arfcn_it->get<uint64_t>() > MAX_INT64_AS_UINT64) {
        return make_unexpected<std::string>("'target_dl_arfcn' value out of range");
      }
      const int64_t raw_arfcn = arfcn_it->get<int64_t>();
      if (raw_arfcn < static_cast<int64_t>(arfcn_t::min()) or raw_arfcn > static_cast<int64_t>(arfcn_t::max())) {
        return make_unexpected(
            fmt::format("'target_dl_arfcn' value {} out of range [{}, {}]", raw_arfcn, arfcn_t::min(), arfcn_t::max()));
      }
      cmd.target_dl_arfcn = arfcn_t{static_cast<uint32_t>(raw_arfcn)};
    }

    const auto force_it = json.find("force");
    if (force_it != json.end()) {
      if (not force_it->is_boolean()) {
        return make_unexpected<std::string>("'force' value type must be a boolean");
      }
      cmd.force = force_it->get<bool>();
    }
  }

  auto res = handler.trigger_antijam_escape(cmd);
  if (not res.has_value()) {
    return make_unexpected(res.error());
  }

  const escape_channel_entry& selected = res.value();
  nlohmann::json              resp;
  resp["cell_index"]     = fmt::underlying(cmd.cell_index);
  resp["dl_arfcn"]       = selected.dl_arfcn.value();
  resp["ul_arfcn"]       = selected.ul_arfcn.value();
  resp["center_freq_hz"] = selected.center_freq_hz;
  resp["bandwidth_mhz"]  = selected.bandwidth_mhz;
  resp["priority"]       = selected.priority;
  return resp;
}

namespace {

nlohmann::json icic_status_to_json(const icic_prb_status& st)
{
  nlohmann::json resp;
  resp["cell_index"]               = fmt::underlying(st.cell_index);
  resp["icic_active"]              = st.active_dl_icic_mask.any() or st.active_ul_icic_mask.any();
  resp["nof_dl_prbs"]              = st.nof_dl_prbs;
  resp["nof_ul_prbs"]              = st.nof_ul_prbs;
  resp["active_dl_icic_masked_prbs"] = bitmap_to_json_array(st.active_dl_icic_mask);
  resp["active_ul_icic_masked_prbs"] = bitmap_to_json_array(st.active_ul_icic_mask);
  resp["dl_masked_count"]          = st.active_dl_icic_mask.count();
  resp["ul_masked_count"]          = st.active_ul_icic_mask.count();
  resp["jammer_state"]             = std::string(to_string(st.antijam.state));
  resp["jammed_prb_ratio"]         = st.antijam.jammed_prb_ratio;
  resp["baseline_noise_floor_dbm"] = st.antijam.mean_baseline_noise_dbm;
  return resp;
}

} // namespace

expected<nlohmann::json, std::string> icic_mask_set_remote_command::execute(const nlohmann::json& json)
{
  if (not json.is_object()) {
    return make_unexpected<std::string>("Command payload must be a JSON object");
  }

  icic_prb_mask_command cmd;
  if (auto res = parse_cell_index(cmd.cell_index, json); not res.has_value()) {
    return make_unexpected(res.error());
  }

  const auto clear_it = json.find("clear");
  const auto dl_it    = json.find("dl_masked_prbs");
  const auto ul_it    = json.find("ul_masked_prbs");

  if (clear_it != json.end()) {
    if (not clear_it->is_boolean()) {
      return make_unexpected<std::string>("'clear' value type must be a boolean");
    }
    cmd.clear = clear_it->get<bool>();
  }

  if (not cmd.clear and dl_it == json.end() and ul_it == json.end()) {
    return make_unexpected<std::string>("At least one of 'clear', 'dl_masked_prbs', or 'ul_masked_prbs' must be set");
  }

  if (dl_it != json.end() and not dl_it->is_null()) {
    crb_bitmap bm;
    if (auto res = parse_prb_list(bm, *dl_it, "dl_masked_prbs"); not res.has_value()) {
      return make_unexpected(res.error());
    }
    cmd.dl_masked_prbs = std::move(bm);
  }

  if (ul_it != json.end() and not ul_it->is_null()) {
    crb_bitmap bm;
    if (auto res = parse_prb_list(bm, *ul_it, "ul_masked_prbs"); not res.has_value()) {
      return make_unexpected(res.error());
    }
    cmd.ul_masked_prbs = std::move(bm);
  }

  auto res = handler.handle_icic_mask_command(cmd);
  if (not res.has_value()) {
    return make_unexpected(res.error());
  }
  return icic_status_to_json(res.value());
}

expected<nlohmann::json, std::string> icic_status_remote_command::execute(const nlohmann::json& json)
{
  if (not json.is_null() and not json.is_object()) {
    return make_unexpected<std::string>("Command payload must be a JSON object or empty");
  }

  du_cell_index_t cell_index = to_du_cell_index(0);
  if (json.is_object()) {
    if (auto res = parse_cell_index(cell_index, json); not res.has_value()) {
      return make_unexpected(res.error());
    }
  }

  return icic_status_to_json(handler.get_icic_status(cell_index));
}
