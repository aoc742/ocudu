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

namespace {

nlohmann::json son_plan_to_json(const defense::son_rf_plan& plan, uint64_t replan_count)
{
  nlohmann::json j;
  j["dl_arfcn"]                 = plan.dl_arfcn.value();
  j["pci"]                      = plan.pci;
  j["prach_root_seq_idx"]       = plan.prach_root_seq_idx;
  j["recommended_tx_power_dbm"] = plan.recommended_tx_power_dbm;
  j["collision_score"]          = plan.collision_score;
  j["replan_count"]             = replan_count;
  j["reason"]                   = plan.reason;
  j["collisions"]               = {
      {"exact_pci", plan.collisions.exact_pci_collision},
      {"pci_mod3", plan.collisions.pci_mod3_collision},
      {"pci_mod6", plan.collisions.pci_mod6_collision},
      {"pci_mod30", plan.collisions.pci_mod30_collision},
      {"prach_overlap", plan.collisions.prach_root_overlap},
      {"co_channel_friendly", plan.collisions.co_channel_friendly_interference},
  };
  return j;
}

} // namespace

tactical_son_runtime& tactical_son_runtime::instance()
{
  static tactical_son_runtime inst;
  return inst;
}

tactical_son_runtime::tactical_son_runtime(defense::tactical_son_config cfg) : planner(std::move(cfg)) {}

void tactical_son_runtime::configure(defense::tactical_son_config cfg, const defense::son_rf_plan& initial_plan)
{
  std::lock_guard<std::mutex> lock(mtx);
  planner.reconfigure(std::move(cfg));
  planner.set_active_plan(initial_plan);
  enabled = true;
}

size_t tactical_son_runtime::observe_neighbor(const defense::neighbor_cell_observation& obs)
{
  std::lock_guard<std::mutex> lock(mtx);
  planner.observe_neighbor(obs);
  planner.prune_expired();
  return planner.observations().size();
}

expected<defense::son_rf_plan, std::string> tactical_son_runtime::compute_plan(bool force)
{
  std::lock_guard<std::mutex> lock(mtx);
  return planner.compute_plan(defense::tactical_son_planner::clock_t::now(), force);
}

bool tactical_son_runtime::is_enabled() const
{
  std::lock_guard<std::mutex> lock(mtx);
  return enabled;
}

nlohmann::json tactical_son_runtime::get_status_json() const
{
  std::lock_guard<std::mutex> lock(mtx);
  nlohmann::json              resp;
  resp["enabled"]           = enabled;
  resp["replan_count"]      = planner.replan_count();
  resp["in_cooldown"]       = planner.is_in_cooldown();
  resp["observation_count"] = planner.observations().size();
  if (planner.active_plan().has_value()) {
    resp["active_plan"] = son_plan_to_json(*planner.active_plan(), planner.replan_count());
  } else {
    resp["active_plan"] = nullptr;
  }
  nlohmann::json obs_arr = nlohmann::json::array();
  for (const auto& obs : planner.observations()) {
    obs_arr.push_back({
        {"pci", obs.pci},
        {"dl_arfcn", obs.dl_arfcn.value()},
        {"rsrp_dbm", obs.rsrp_dbm},
        {"prach_root_seq_idx", obs.prach_root_seq_idx},
        {"is_friendly_blue", obs.is_friendly_blue},
    });
  }
  resp["observations"] = std::move(obs_arr);
  return resp;
}

expected<nlohmann::json, std::string> son_observe_neighbor_remote_command::execute(const nlohmann::json& json)
{
  if (not json.is_object()) {
    return make_unexpected<std::string>("Command payload must be a JSON object");
  }
  const auto pci_it   = json.find("pci");
  const auto arfcn_it = json.find("dl_arfcn");
  const auto rsrp_it  = json.find("rsrp_dbm");
  if (pci_it == json.end() or arfcn_it == json.end() or rsrp_it == json.end()) {
    return make_unexpected<std::string>("Fields 'pci', 'dl_arfcn', and 'rsrp_dbm' are required");
  }

  uint64_t pci_val = 0;
  if (auto res = parse_uint_range(pci_val, *pci_it, 0U, MAX_PCI, "pci"); not res.has_value()) {
    return make_unexpected(res.error());
  }
  arfcn_t dl_arfcn{0};
  if (auto res = parse_arfcn_field(dl_arfcn, *arfcn_it, "dl_arfcn"); not res.has_value()) {
    return make_unexpected(res.error());
  }
  if (rsrp_it->is_boolean() or not rsrp_it->is_number()) {
    return make_unexpected<std::string>("'rsrp_dbm' must be a number");
  }
  const double rsrp_val = rsrp_it->get<double>();
  if (not std::isfinite(rsrp_val) or rsrp_val < -160.0 or rsrp_val > 0.0) {
    return make_unexpected<std::string>("'rsrp_dbm' must be finite and within [-160, 0]");
  }

  defense::neighbor_cell_observation obs;
  obs.pci         = static_cast<pci_t>(pci_val);
  obs.dl_arfcn    = dl_arfcn;
  obs.rsrp_dbm    = static_cast<float>(rsrp_val);
  obs.observed_at = defense::tactical_son_planner::clock_t::now();

  if (auto prach_it = json.find("prach_root_seq_idx"); prach_it != json.end() and not prach_it->is_null()) {
    uint64_t prach_val = 0;
    if (auto res = parse_uint_range(prach_val, *prach_it, 0U, 837U, "prach_root_seq_idx"); not res.has_value()) {
      return make_unexpected(res.error());
    }
    obs.prach_root_seq_idx = static_cast<uint16_t>(prach_val);
  }
  if (auto blue_it = json.find("is_friendly_blue"); blue_it != json.end() and not blue_it->is_null()) {
    if (not blue_it->is_boolean()) {
      return make_unexpected<std::string>("'is_friendly_blue' must be a boolean");
    }
    obs.is_friendly_blue = blue_it->get<bool>();
  }

  const size_t count = runtime.observe_neighbor(obs);
  nlohmann::json resp;
  resp["observed_count"] = count;
  resp["pci"]            = obs.pci;
  resp["dl_arfcn"]       = obs.dl_arfcn.value();
  resp["rsrp_dbm"]       = obs.rsrp_dbm;
  return resp;
}

expected<nlohmann::json, std::string> son_plan_remote_command::execute(const nlohmann::json& json)
{
  if (not json.is_null() and not json.is_object()) {
    return make_unexpected<std::string>("Command payload must be a JSON object or empty");
  }
  bool force = false;
  if (json.is_object()) {
    if (auto fit = json.find("force"); fit != json.end()) {
      if (not fit->is_boolean()) {
        return make_unexpected<std::string>("'force' must be a boolean");
      }
      force = fit->get<bool>();
    }
  }
  auto res = runtime.compute_plan(force);
  if (not res.has_value()) {
    return make_unexpected(res.error());
  }
  const auto status = runtime.get_status_json();
  return son_plan_to_json(res.value(), status.value("replan_count", uint64_t{0}));
}

expected<nlohmann::json, std::string> son_status_remote_command::execute(const nlohmann::json& json)
{
  if (not json.is_null() and not json.is_object()) {
    return make_unexpected<std::string>("Command payload must be a JSON object or empty");
  }
  return runtime.get_status_json();
}
