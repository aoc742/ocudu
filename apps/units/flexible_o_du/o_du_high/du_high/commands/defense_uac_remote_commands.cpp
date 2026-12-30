// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "apps/units/flexible_o_du/o_du_high/du_high/commands/defense_uac_remote_commands.h"
#include "nlohmann/json.hpp"
#include "ocudu/adt/format.h"
#include "ocudu/ran/nr_cgi.h"
#include "ocudu/ran/plmn_identity.h"
#include "ocudu/ran/sib/uac_barring_config.h"

using namespace ocudu;

namespace {

expected<uint8_t, std::string> parse_access_identity_mask(const nlohmann::json& val)
{
  if (val.is_number_integer()) {
    const int64_t raw = val.get<int64_t>();
    if (raw < 0 || raw > static_cast<int64_t>(UAC_AI_MASK_VALID_BITS)) {
      return make_unexpected(
          fmt::format("'uac_barring_for_access_identity' integer {} out of range [0..127]", raw));
    }
    return static_cast<uint8_t>(raw);
  }
  if (val.is_string()) {
    const std::string& bits = val.get_ref<const std::string&>();
    if (bits.size() != 7U) {
      return make_unexpected(
          fmt::format("'uac_barring_for_access_identity' bitstring '{}' must have length 7", bits));
    }
    uint8_t mask = 0;
    for (size_t i = 0; i != 7U; ++i) {
      if (bits[i] == '1') {
        mask |= static_cast<uint8_t>(1U << (6U - i));
      } else if (bits[i] != '0') {
        return make_unexpected(
            fmt::format("'uac_barring_for_access_identity' bitstring '{}' contains invalid character", bits));
      }
    }
    return mask;
  }
  return make_unexpected("'uac_barring_for_access_identity' must be an integer [0..127] or 7-character bitstring");
}

expected<uac_barring_info_set_config, std::string> parse_info_set(const nlohmann::json& obj)
{
  if (!obj.is_object()) {
    return make_unexpected("Each UAC info_sets entry must be a JSON object");
  }

  uac_barring_info_set_config set_cfg;
  if (auto it = obj.find("uac_barring_factor"); it != obj.end()) {
    if (!it->is_string()) {
      return make_unexpected("'uac_barring_factor' must be a string (e.g. 'p00', 'p50', 'p95')");
    }
    auto parsed = parse_uac_barring_factor(it->get_ref<const std::string&>());
    if (!parsed.has_value()) {
      return make_unexpected(fmt::format("Invalid 'uac_barring_factor' value '{}'", it->get<std::string>()));
    }
    set_cfg.uac_barring_factor = *parsed;
  }

  if (auto it = obj.find("uac_barring_time_s"); it != obj.end()) {
    if (!it->is_number_integer()) {
      return make_unexpected("'uac_barring_time_s' must be an integer");
    }
    const int64_t raw_time = it->get<int64_t>();
    if (raw_time < 0 || raw_time > 512 || !is_valid_uac_barring_time_s(static_cast<uint16_t>(raw_time))) {
      return make_unexpected(
          fmt::format("Invalid 'uac_barring_time_s'={}, expected one of {{4, 8, 16, 32, 64, 128, 256, 512}}",
                      raw_time));
    }
    set_cfg.uac_barring_time_s = static_cast<uint16_t>(raw_time);
  }

  if (auto it = obj.find("uac_barring_for_access_identity"); it != obj.end()) {
    auto mask = parse_access_identity_mask(*it);
    if (!mask.has_value()) {
      return make_unexpected(mask.error());
    }
    set_cfg.uac_barring_for_access_identity = *mask;
  }

  return set_cfg;
}

expected<uac_barring_config, std::string> parse_uac_barring_payload(const nlohmann::json& obj)
{
  auto enabled_it = obj.find("enabled");
  if (enabled_it == obj.end()) {
    return make_unexpected("'enabled' field is missing and mandatory");
  }
  if (!enabled_it->is_boolean()) {
    return make_unexpected("'enabled' field must be a boolean");
  }

  uac_barring_config cfg;
  cfg.enabled = enabled_it->get<bool>();
  if (!cfg.enabled) {
    return cfg;
  }

  // Parse default set parameters if present at top level.
  auto top_set = parse_info_set(obj);
  if (!top_set.has_value()) {
    return make_unexpected(top_set.error());
  }
  cfg.uac_barring_factor              = top_set->uac_barring_factor;
  cfg.uac_barring_time_s              = top_set->uac_barring_time_s;
  cfg.uac_barring_for_access_identity = top_set->uac_barring_for_access_identity;

  if (auto sets_it = obj.find("info_sets"); sets_it != obj.end()) {
    if (!sets_it->is_array()) {
      return make_unexpected("'info_sets' must be an array");
    }
    for (const auto& entry : *sets_it) {
      auto parsed_set = parse_info_set(entry);
      if (!parsed_set.has_value()) {
        return make_unexpected(parsed_set.error());
      }
      cfg.info_sets.push_back(*parsed_set);
    }
  }

  if (auto cats_it = obj.find("per_cat_list"); cats_it != obj.end()) {
    if (!cats_it->is_array()) {
      return make_unexpected("'per_cat_list' must be an array");
    }
    for (const auto& entry : *cats_it) {
      uac_barring_per_cat_config cat_cfg;
      if (entry.is_number_integer()) {
        const int64_t cat_id = entry.get<int64_t>();
        if (cat_id < 1 || cat_id > static_cast<int64_t>(MAX_NOF_UAC_BARRING_CATEGORIES)) {
          return make_unexpected(fmt::format("Invalid access_category={} in 'per_cat_list'", cat_id));
        }
        cat_cfg.access_category            = static_cast<uint8_t>(cat_id);
        cat_cfg.uac_barring_info_set_index = 1U;
      } else if (entry.is_object()) {
        auto ac_it = entry.find("access_category");
        if (ac_it == entry.end() || !ac_it->is_number_integer()) {
          return make_unexpected("Each 'per_cat_list' object must include integer 'access_category'");
        }
        const int64_t cat_id = ac_it->get<int64_t>();
        if (cat_id < 1 || cat_id > static_cast<int64_t>(MAX_NOF_UAC_BARRING_CATEGORIES)) {
          return make_unexpected(fmt::format("Invalid access_category={} in 'per_cat_list'", cat_id));
        }
        cat_cfg.access_category = static_cast<uint8_t>(cat_id);

        if (auto idx_it = entry.find("uac_barring_info_set_index"); idx_it != entry.end()) {
          if (!idx_it->is_number_integer()) {
            return make_unexpected("'uac_barring_info_set_index' must be an integer");
          }
          const int64_t idx = idx_it->get<int64_t>();
          if (idx < 1 || idx > static_cast<int64_t>(MAX_NOF_UAC_BARRING_INFO_SETS)) {
            return make_unexpected(fmt::format("Invalid uac_barring_info_set_index={}", idx));
          }
          cat_cfg.uac_barring_info_set_index = static_cast<uint8_t>(idx);
        }
      } else {
        return make_unexpected("Each 'per_cat_list' entry must be an integer or object");
      }
      cfg.per_cat_list.push_back(cat_cfg);
    }
  }

  if (auto valid = validate_uac_barring_config(cfg); !valid.has_value()) {
    return make_unexpected(valid.error());
  }

  return cfg;
}

expected<nr_cell_global_id_t, std::string> parse_cell_cgi(const nlohmann::json& cell)
{
  auto plmn_it = cell.find("plmn");
  if (plmn_it == cell.end() || !plmn_it->is_string()) {
    return make_unexpected("'plmn' string field is missing or invalid");
  }
  auto nci_it = cell.find("nci");
  if (nci_it == cell.end() || !nci_it->is_number_unsigned()) {
    return make_unexpected("'nci' unsigned integer field is missing or invalid");
  }
  auto plmn = plmn_identity::parse(plmn_it->get_ref<const std::string&>());
  if (!plmn.has_value()) {
    return make_unexpected("Invalid PLMN identity value");
  }
  auto nci = nr_cell_identity::create(nci_it->get<uint64_t>());
  if (!nci.has_value()) {
    return make_unexpected("Invalid NR cell identity value");
  }
  nr_cell_global_id_t cgi;
  cgi.plmn_id = *plmn;
  cgi.nci     = *nci;
  return cgi;
}

} // namespace

expected<nlohmann::json, std::string> uac_barring_remote_command::execute(const nlohmann::json& json)
{
  if (!json.is_object()) {
    return make_unexpected("Command payload must be a JSON object");
  }

  odu::du_param_config_request req;

  if (auto cells_it = json.find("cells"); cells_it != json.end()) {
    if (!cells_it->is_array() || cells_it->empty()) {
      return make_unexpected("'cells' must be a non-empty array");
    }
    for (const auto& cell : *cells_it) {
      if (!cell.is_object()) {
        return make_unexpected("Each entry in 'cells' must be a JSON object");
      }
      auto cgi = parse_cell_cgi(cell);
      if (!cgi.has_value()) {
        return make_unexpected(cgi.error());
      }
      auto uac_cfg = parse_uac_barring_payload(cell);
      if (!uac_cfg.has_value()) {
        return make_unexpected(uac_cfg.error());
      }
      odu::du_cell_param_config_request cell_req;
      cell_req.nr_cgi      = *cgi;
      cell_req.uac_barring = std::move(*uac_cfg);
      req.cells.push_back(std::move(cell_req));
    }
  } else {
    // Single-cell (if plmn+nci present) or broadcast to all active cells.
    auto uac_cfg = parse_uac_barring_payload(json);
    if (!uac_cfg.has_value()) {
      return make_unexpected(uac_cfg.error());
    }
    odu::du_cell_param_config_request cell_req;
    if (json.contains("plmn") || json.contains("nci")) {
      auto cgi = parse_cell_cgi(json);
      if (!cgi.has_value()) {
        return make_unexpected(cgi.error());
      }
      cell_req.nr_cgi = *cgi;
    }
    cell_req.uac_barring = std::move(*uac_cfg);
    req.cells.push_back(std::move(cell_req));
  }

  if (configurator.handle_sync_operator_config(req).success) {
    return nlohmann::json{{"status", "ok"}, {"cells_updated", req.cells.size()}};
  }

  return make_unexpected("UAC barring update command failed to be applied by the DU");
}
