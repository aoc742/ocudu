// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "mobile_rf_remote_commands.h"
#include "nlohmann/json.hpp"
#include "ocudu/adt/expected.h"
#include "ocudu/ran/arfcn.h"
#include <cmath>
#include <limits>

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

error_type<std::string> parse_arfcn_field(arfcn_t& out, const nlohmann::json& val, std::string_view field_name)
{
  if (not val.is_number_integer()) {
    return make_unexpected(fmt::format("'{}' value type must be an integer", field_name));
  }
  if (val.is_number_unsigned() and val.get<uint64_t>() > MAX_INT64_AS_UINT64) {
    return make_unexpected(fmt::format("'{}' value out of range", field_name));
  }
  const int64_t raw = val.get<int64_t>();
  if (raw < static_cast<int64_t>(arfcn_t::min()) or raw > static_cast<int64_t>(arfcn_t::max())) {
    return make_unexpected(
        fmt::format("'{}' value {} out of range [{}, {}]", field_name, raw, arfcn_t::min(), arfcn_t::max()));
  }
  out = arfcn_t{static_cast<uint32_t>(raw)};
  return {};
}

error_type<std::string>
parse_uint_range(uint64_t& out, const nlohmann::json& val, uint64_t min_val, uint64_t max_val, std::string_view name)
{
  if (not val.is_number_integer()) {
    return make_unexpected(fmt::format("'{}' value type must be an integer", name));
  }
  if (val.is_number_unsigned()) {
    const uint64_t raw = val.get<uint64_t>();
    if (raw < min_val or raw > max_val) {
      return make_unexpected(fmt::format("'{}' value {} out of range [{}, {}]", name, raw, min_val, max_val));
    }
    out = raw;
    return {};
  }
  const int64_t raw = val.get<int64_t>();
  if (raw < 0 or static_cast<uint64_t>(raw) < min_val or static_cast<uint64_t>(raw) > max_val) {
    return make_unexpected(fmt::format("'{}' value {} out of range [{}, {}]", name, raw, min_val, max_val));
  }
  out = static_cast<uint64_t>(raw);
  return {};
}

nlohmann::json status_to_json(const sync_hop_status& status)
{
  nlohmann::json resp;
  resp["cell_index"]            = fmt::underlying(status.cell_index);
  resp["state"]                 = std::string(to_string(status.state));
  resp["has_slot_clock"]        = status.has_slot_clock;
  resp["current_sfn"]           = status.current_sfn;
  resp["current_slot"]          = status.current_slot;
  resp["hop_sequence_id"]       = status.hop_sequence_id;
  resp["active_dl_arfcn"]       = status.active_dl_arfcn.value();
  resp["active_ul_arfcn"]       = status.active_ul_arfcn.value();
  resp["active_center_freq_hz"] = status.active_center_freq_hz;
  resp["target_dl_arfcn"]       = status.target_dl_arfcn.value();
  resp["target_ul_arfcn"]       = status.target_ul_arfcn.value();
  resp["target_center_freq_hz"] = status.target_center_freq_hz;
  resp["execute_sfn"]           = status.execute_sfn;
  resp["execute_slot"]          = status.execute_slot;
  resp["slots_remaining"]       = status.slots_remaining;
  resp["in_cooldown"]           = status.in_cooldown;
  resp["total_hops_completed"]  = status.total_hops_completed;
  resp["total_hops_aborted"]    = status.total_hops_aborted;
  resp["total_rollbacks"]       = status.total_rollbacks;
  resp["last_error"]            = status.last_error;
  return resp;
}

} // namespace

expected<nlohmann::json, std::string> sync_hop_schedule_remote_command::execute(const nlohmann::json& json)
{
  if (not json.is_object()) {
    return make_unexpected<std::string>("Command payload must be a JSON object");
  }

  du_cell_index_t cell_index = to_du_cell_index(0);
  if (auto res = parse_cell_index(cell_index, json); not res.has_value()) {
    return make_unexpected(res.error());
  }

  const auto dl_it = json.find("target_dl_arfcn");
  if (dl_it == json.end()) {
    return make_unexpected<std::string>("Missing required field 'target_dl_arfcn'");
  }
  const auto seq_it = json.find("hop_sequence_id");
  if (seq_it == json.end()) {
    return make_unexpected<std::string>("Missing required field 'hop_sequence_id'");
  }

  sync_hop_request req;
  if (auto res = parse_arfcn_field(req.target_dl_arfcn, *dl_it, "target_dl_arfcn"); not res.has_value()) {
    return make_unexpected(res.error());
  }

  uint64_t seq_val = 0;
  if (auto res = parse_uint_range(seq_val, *seq_it, 0U, std::numeric_limits<uint32_t>::max(), "hop_sequence_id");
      not res.has_value()) {
    return make_unexpected(res.error());
  }
  req.hop_sequence_id = static_cast<uint32_t>(seq_val);

  if (const auto ul_it = json.find("target_ul_arfcn"); ul_it != json.end() and not ul_it->is_null()) {
    if (auto res = parse_arfcn_field(req.target_ul_arfcn, *ul_it, "target_ul_arfcn"); not res.has_value()) {
      return make_unexpected(res.error());
    }
  }

  if (const auto freq_it = json.find("target_center_freq_hz"); freq_it != json.end() and not freq_it->is_null()) {
    if (not freq_it->is_number()) {
      return make_unexpected<std::string>("'target_center_freq_hz' value type must be a number");
    }
    const double freq_hz = freq_it->get<double>();
    if (not std::isfinite(freq_hz) or freq_hz < 0.0) {
      return make_unexpected<std::string>("'target_center_freq_hz' must be a finite non-negative number");
    }
    req.target_center_freq_hz = freq_hz;
  }

  if (const auto lead_it = json.find("lead_frames"); lead_it != json.end() and not lead_it->is_null()) {
    uint64_t lead_val = 0;
    if (auto res = parse_uint_range(lead_val, *lead_it, 1U, NOF_SFNS - 1U, "lead_frames"); not res.has_value()) {
      return make_unexpected(res.error());
    }
    req.lead_frames = static_cast<uint16_t>(lead_val);
  }

  if (const auto slot_it = json.find("execute_slot_offset"); slot_it != json.end() and not slot_it->is_null()) {
    uint64_t slot_val = 0;
    if (auto res = parse_uint_range(slot_val, *slot_it, 0U, 159U, "execute_slot_offset"); not res.has_value()) {
      return make_unexpected(res.error());
    }
    req.execute_slot_offset = static_cast<uint16_t>(slot_val);
  }

  if (const auto auth_it = json.find("auth_tag"); auth_it != json.end() and not auth_it->is_null()) {
    if (not auth_it->is_string()) {
      return make_unexpected<std::string>("'auth_tag' value type must be a string");
    }
    req.auth_tag = auth_it->get<std::string>();
  }

  if (const auto force_it = json.find("force"); force_it != json.end()) {
    if (not force_it->is_boolean()) {
      return make_unexpected<std::string>("'force' value type must be a boolean");
    }
    req.force = force_it->get<bool>();
  }

  auto res = handler.schedule_sync_hop(cell_index, req);
  if (not res.has_value()) {
    return make_unexpected(res.error());
  }
  return status_to_json(res.value());
}

expected<nlohmann::json, std::string> sync_hop_status_remote_command::execute(const nlohmann::json& json)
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

  return status_to_json(handler.get_sync_hop_status(cell_index));
}
