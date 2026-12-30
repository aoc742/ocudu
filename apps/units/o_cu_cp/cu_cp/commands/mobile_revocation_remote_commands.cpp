// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "apps/units/o_cu_cp/cu_cp/commands/mobile_revocation_remote_commands.h"
#include "nlohmann/json.hpp"
#include "fmt/format.h"

using namespace ocudu;

namespace {

expected<security::revocation_entry, std::string> parse_revocation_entry_json(const nlohmann::json& obj)
{
  if (!obj.is_object()) {
    return make_unexpected(std::string("Revocation entry must be a JSON object"));
  }

  const auto id_type_it = obj.find("id_type");
  if (id_type_it == obj.end() || !id_type_it->is_string()) {
    return make_unexpected(std::string("'id_type' is mandatory and must be a string"));
  }
  const auto parsed_type = security::parse_revocation_id_type(id_type_it->get_ref<const std::string&>());
  if (!parsed_type.has_value()) {
    return make_unexpected(fmt::format(
        "Invalid 'id_type' '{}'; expected one of: imsi, supi, gnb_du_id, cert_fingerprint",
        id_type_it->get_ref<const std::string&>()));
  }

  const auto id_it = obj.find("identifier");
  if (id_it == obj.end() || !id_it->is_string() || id_it->get_ref<const std::string&>().empty()) {
    return make_unexpected(std::string("'identifier' is mandatory and must be a non-empty string"));
  }

  const auto ts_it = obj.find("issued_ts_ms");
  if (ts_it == obj.end() || !ts_it->is_number_integer()) {
    return make_unexpected(std::string("'issued_ts_ms' is mandatory and must be an integer"));
  }
  const int64_t issued_ts_ms = ts_it->get<int64_t>();
  if (issued_ts_ms < 0) {
    return make_unexpected(std::string("'issued_ts_ms' must be non-negative"));
  }

  std::string reason;
  if (const auto reason_it = obj.find("reason"); reason_it != obj.end()) {
    if (!reason_it->is_string()) {
      return make_unexpected(std::string("'reason' must be a string"));
    }
    reason = reason_it->get<std::string>();
  }

  const auto sig_it = obj.find("signature");
  if (sig_it == obj.end() || !sig_it->is_string()) {
    return make_unexpected(std::string("'signature' is mandatory and must be a hex string"));
  }

  security::revocation_entry entry;
  entry.id_type       = *parsed_type;
  entry.identifier    = id_it->get<std::string>();
  entry.issued_ts_ms  = issued_ts_ms;
  entry.reason        = std::move(reason);
  entry.signature_hex = sig_it->get<std::string>();
  return entry;
}

} // namespace

nlohmann::json ocudu::revocation_entry_to_json(const security::revocation_entry& entry)
{
  return nlohmann::json{
      {"id_type", std::string(security::to_string(entry.id_type))},
      {"identifier", entry.identifier},
      {"issued_ts_ms", entry.issued_ts_ms},
      {"reason", entry.reason},
      {"signature", entry.signature_hex},
  };
}

expected<nlohmann::json, std::string> revoke_node_remote_command::execute(const nlohmann::json& json)
{
  if (!json.is_object()) {
    return make_unexpected(std::string("revoke_node payload must be a JSON object"));
  }

  std::string action = "revoke";
  if (const auto action_it = json.find("action"); action_it != json.end()) {
    if (!action_it->is_string()) {
      return make_unexpected(std::string("'action' must be a string ('revoke' or 'unban')"));
    }
    action = action_it->get<std::string>();
    if (action != "revoke" && action != "unban") {
      return make_unexpected(fmt::format("Invalid 'action' '{}'; expected 'revoke' or 'unban'", action));
    }
  }

  auto entry = parse_revocation_entry_json(json);
  if (!entry.has_value()) {
    return make_unexpected(entry.error());
  }

  const expected<bool, std::string> res =
      (action == "revoke") ? manager.apply_revocation(*entry) : manager.apply_unban(*entry);
  if (!res.has_value()) {
    return make_unexpected(res.error());
  }

  return nlohmann::json{
      {"status", action == "revoke" ? "revoked" : "unbanned"},
      {"changed", *res},
      {"id_type", std::string(security::to_string(entry->id_type))},
      {"identifier", entry->identifier},
      {"issued_ts_ms", entry->issued_ts_ms},
      {"reason", entry->reason},
      {"active_revocations", manager.active_count()},
  };
}

expected<nlohmann::json, std::string> revocation_list_remote_command::execute(const nlohmann::json& json)
{
  if (!json.is_null() && !json.is_object()) {
    return make_unexpected(std::string("revocation_list payload must be a JSON object or null"));
  }

  std::optional<security::revocation_merge_result> merge_summary;
  if (json.is_object()) {
    if (const auto merge_it = json.find("merge_entries"); merge_it != json.end()) {
      if (!merge_it->is_array()) {
        return make_unexpected(std::string("'merge_entries' must be a JSON array"));
      }
      std::vector<security::revocation_entry> remote_entries;
      remote_entries.reserve(merge_it->size());
      size_t parse_rejected = 0;
      for (const auto& item : *merge_it) {
        auto parsed = parse_revocation_entry_json(item);
        if (!parsed.has_value()) {
          ++parse_rejected;
          continue;
        }
        remote_entries.push_back(std::move(*parsed));
      }
      auto res = manager.merge_entries(remote_entries);
      res.rejected += parse_rejected;
      merge_summary = res;
    }
  }

  nlohmann::json entries_json = nlohmann::json::array();
  for (const auto& entry : manager.export_entries()) {
    entries_json.push_back(revocation_entry_to_json(entry));
  }

  nlohmann::json response{
      {"active_count", entries_json.size()},
      {"signing_key_configured", manager.has_signing_key()},
      {"entries", std::move(entries_json)},
  };

  if (merge_summary.has_value()) {
    response["merge_result"] = nlohmann::json{
        {"added", merge_summary->added},
        {"updated", merge_summary->updated},
        {"ignored", merge_summary->ignored},
        {"rejected", merge_summary->rejected},
    };
  }
  return response;
}
