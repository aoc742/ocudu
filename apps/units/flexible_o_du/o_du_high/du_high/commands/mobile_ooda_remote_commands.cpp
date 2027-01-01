// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "apps/units/flexible_o_du/o_du_high/du_high/commands/mobile_ooda_remote_commands.h"
#include "apps/units/flexible_o_du/o_du_high/du_high/commands/mobile_rf_remote_commands.h"
#include "ocudu/ocudulog/ocudulog.h"
#include "nlohmann/json.hpp"
#include "fmt/format.h"
#include <limits>

using namespace ocudu;

namespace {

std::optional<uint64_t> parse_non_negative_uint(const nlohmann::json& val, uint64_t max_val)
{
  if (val.is_number_unsigned()) {
    const uint64_t v = val.get<uint64_t>();
    return v <= max_val ? std::optional<uint64_t>(v) : std::nullopt;
  }
  if (val.is_number_integer()) {
    const int64_t v = val.get<int64_t>();
    if (v < 0 || static_cast<uint64_t>(v) > max_val) {
      return std::nullopt;
    }
    return static_cast<uint64_t>(v);
  }
  return std::nullopt;
}

nlohmann::json ooda_action_event_to_json(const ooda_action_event& ev)
{
  return nlohmann::json{
      {"sequence_id", ev.sequence_id},
      {"action", std::string(to_string(ev.action))},
      {"reason", ev.trigger_reason},
      {"target", ev.target_detail},
      {"timestamp_unix_ms", ev.unix_timestamp_ms},
      {"audit_json", ev.audit_json},
  };
}

nlohmann::json sl_pool_to_json(const defense::sl_resource_pool_config& p)
{
  return nlohmann::json{
      {"pool_id", p.pool_id},
      {"subchannel_size_prbs", p.subchannel_size_prbs},
      {"num_subchannels", p.num_subchannels},
      {"scs_khz", scs_to_khz(p.scs)},
      {"max_tx_power_dbm", p.max_tx_power_dbm},
      {"sync_ref_priority", std::string(defense::to_string(p.sync_ref_priority))},
      {"mode_2_fallback_enabled", p.mode_2_fallback_enabled},
  };
}

nlohmann::json u2n_relay_to_json(const defense::u2n_relay_candidate& r)
{
  return nlohmann::json{
      {"ue_id", r.ue_id},
      {"relay_rsrp_dbm", r.relay_rsrp_dbm},
      {"battery_pct", r.battery_pct},
      {"connected_remote_ues", r.connected_remote_ues},
      {"authorized", r.authorized},
  };
}

} // namespace

nlohmann::json ocudu::ooda_status_to_json(const ooda_status_snapshot& status)
{
  nlohmann::json events_json = nlohmann::json::array();
  for (const auto& ev : status.recent_audit_events) {
    events_json.push_back(ooda_action_event_to_json(ev));
  }

  return nlohmann::json{
      {"policy",
       {
           {"enabled", status.policy.enabled},
           {"auto_escape_on_wideband", status.policy.auto_escape_on_wideband},
           {"auto_pnt_ota_on_holdover_pct", status.policy.auto_pnt_ota_on_holdover_pct},
           {"auto_emcon_on_critical_threat", status.policy.auto_emcon_on_critical_threat},
           {"auto_son_on_pci_collision", status.policy.auto_son_on_pci_collision},
           {"action_cooldown_ms", status.policy.action_cooldown.count()},
           {"critical_threat_emcon_mode", std::string(to_string(status.policy.critical_threat_emcon_mode))},
           {"wideband_escape_min_slots", status.policy.wideband_escape_min_slots},
       }},
      {"evaluations_total", status.evaluations_total},
      {"actions_dispatched_total", status.actions_dispatched_total},
      {"actions_suppressed_cooldown", status.actions_suppressed_cooldown},
      {"escape_triggers", status.escape_triggers},
      {"pnt_switches", status.pnt_switches},
      {"emcon_transitions", status.emcon_transitions},
      {"son_replans", status.son_replans},
      {"last_action", status.last_action.has_value() ? ooda_action_event_to_json(*status.last_action) : nlohmann::json(nullptr)},
      {"recent_audit_events", std::move(events_json)},
  };
}

nlohmann::json ocudu::sidelink_status_to_json(const defense::sidelink_status_snapshot& status)
{
  nlohmann::json pools_json = nlohmann::json::array();
  for (const auto& p : status.configured_pools) {
    pools_json.push_back(sl_pool_to_json(p));
  }

  nlohmann::json candidates_json = nlohmann::json::array();
  for (const auto& r : status.relay_candidates) {
    candidates_json.push_back(u2n_relay_to_json(r));
  }

  nlohmann::json selected_json = nlohmann::json::array();
  for (const auto& r : status.selected_relays) {
    selected_json.push_back(u2n_relay_to_json(r));
  }

  return nlohmann::json{
      {"active_mode", std::string(defense::to_string(status.active_mode))},
      {"mode_2_fallback_active", status.mode_2_fallback_active},
      {"emcon_silent", status.emcon_silent},
      {"backhaul_isolated", status.backhaul_isolated},
      {"active_pool_id", status.active_pool_id.has_value() ? nlohmann::json(*status.active_pool_id) : nlohmann::json(nullptr)},
      {"configured_pools", std::move(pools_json)},
      {"relay_candidates", std::move(candidates_json)},
      {"selected_relays", std::move(selected_json)},
      {"handoff_count", status.handoff_count},
      {"last_handoff_reason", status.last_handoff_reason},
      {"last_broadcast_json", status.last_broadcast_json},
  };
}

void ocudu::register_mobile_ooda_commands(
    scheduler_antijam_handler*                                  antijam_ctrl,
    defense::timing_sync_supervisor*                            pnt_supervisor,
    defense_emcon_handler*                                      emcon_handler,
    std::vector<std::unique_ptr<app_services::remote_command>>& remote_cmds)
{
  auto& ooda_engine   = defense_ooda_engine::instance();
  auto& sidelink_ctrl = defense::sidelink_relay_controller::instance();

  ooda_action_callbacks cbs;
  if (antijam_ctrl != nullptr) {
    cbs.on_trigger_escape = [antijam_ctrl](const ooda_action_event&) {
      antijam_escape_command cmd;
      cmd.cell_index = to_du_cell_index(0);
      (void)antijam_ctrl->trigger_antijam_escape(cmd);
    };
  }
  if (pnt_supervisor != nullptr) {
    cbs.on_switch_pnt_source = [pnt_supervisor](defense::timing_sync_source target, const ooda_action_event&) {
      (void)pnt_supervisor->set_source_override(target, false);
    };
  }
  cbs.on_set_emcon = [emcon_handler, &sidelink_ctrl](emcon_mode mode, const ooda_action_event&) {
    if (emcon_handler != nullptr) {
      (void)emcon_handler->set_emcon_mode(mode);
    }
    (void)sidelink_ctrl.on_emcon_mode_changed(mode);
  };
  cbs.on_replan_son = [](const ooda_action_event&) {
    if (tactical_son_runtime::instance().is_enabled()) {
      (void)tactical_son_runtime::instance().compute_plan(false);
    }
  };
  cbs.on_audit_event = [](std::string_view audit_json, const ooda_action_event&) {
    auto& logger = ocudulog::fetch_basic_logger("DU-MNG");
    logger.info("TAK/SIEM audit event: {}", audit_json);
  };
  ooda_engine.set_callbacks(std::move(cbs));

  remote_cmds.push_back(std::make_unique<ooda_policy_set_remote_command>(ooda_engine));
  remote_cmds.push_back(std::make_unique<ooda_status_remote_command>(ooda_engine));
}

void ocudu::register_mobile_sidelink_commands(
    std::vector<std::unique_ptr<app_services::remote_command>>& remote_cmds)
{
  auto& sidelink_ctrl = defense::sidelink_relay_controller::instance();
  remote_cmds.push_back(std::make_unique<sidelink_pool_set_remote_command>(sidelink_ctrl));
  remote_cmds.push_back(std::make_unique<sidelink_status_remote_command>(sidelink_ctrl));
}

void ocudu::register_mobile_ooda_and_sidelink_commands(
    scheduler_antijam_handler*                                  antijam_ctrl,
    defense::timing_sync_supervisor*                            pnt_supervisor,
    defense_emcon_handler*                                      emcon_handler,
    std::vector<std::unique_ptr<app_services::remote_command>>& remote_cmds)
{
  register_mobile_ooda_commands(antijam_ctrl, pnt_supervisor, emcon_handler, remote_cmds);
  register_mobile_sidelink_commands(remote_cmds);
}

expected<nlohmann::json, std::string> ooda_policy_set_remote_command::execute(const nlohmann::json& json)
{
  if (!json.is_object()) {
    return make_unexpected(std::string("ooda_policy_set payload must be a JSON object"));
  }

  ooda_policy_config cfg = engine.get_policy();

  if (const auto it = json.find("enabled"); it != json.end()) {
    if (!it->is_boolean()) {
      return make_unexpected(std::string("'enabled' must be a boolean"));
    }
    cfg.enabled = it->get<bool>();
  }

  if (const auto it = json.find("auto_escape_on_wideband"); it != json.end()) {
    if (!it->is_boolean()) {
      return make_unexpected(std::string("'auto_escape_on_wideband' must be a boolean"));
    }
    cfg.auto_escape_on_wideband = it->get<bool>();
  }

  if (const auto it = json.find("auto_pnt_ota_on_holdover_pct"); it != json.end()) {
    if (!it->is_number()) {
      return make_unexpected(std::string("'auto_pnt_ota_on_holdover_pct' must be a number in [0.0, 100.0]"));
    }
    cfg.auto_pnt_ota_on_holdover_pct = it->get<double>();
  }

  if (const auto it = json.find("auto_emcon_on_critical_threat"); it != json.end()) {
    if (!it->is_boolean()) {
      return make_unexpected(std::string("'auto_emcon_on_critical_threat' must be a boolean"));
    }
    cfg.auto_emcon_on_critical_threat = it->get<bool>();
  }

  if (const auto it = json.find("auto_son_on_pci_collision"); it != json.end()) {
    if (!it->is_boolean()) {
      return make_unexpected(std::string("'auto_son_on_pci_collision' must be a boolean"));
    }
    cfg.auto_son_on_pci_collision = it->get<bool>();
  }

  if (const auto it = json.find("action_cooldown_ms"); it != json.end()) {
    if (!it->is_number_integer()) {
      return make_unexpected(std::string("'action_cooldown_ms' must be a non-negative integer"));
    }
    const int64_t ms = it->get<int64_t>();
    if (ms < 0) {
      return make_unexpected(std::string("'action_cooldown_ms' must be non-negative"));
    }
    cfg.action_cooldown = std::chrono::milliseconds{ms};
  }

  if (const auto it = json.find("critical_threat_emcon_mode"); it != json.end()) {
    if (!it->is_string()) {
      return make_unexpected(std::string("'critical_threat_emcon_mode' must be a string"));
    }
    const auto parsed = parse_emcon_mode(it->get_ref<const std::string&>());
    if (!parsed.has_value()) {
      return make_unexpected(fmt::format(
          "Invalid 'critical_threat_emcon_mode' '{}'; expected active, tx_minimal_beacon, or rx_only_silent",
          it->get_ref<const std::string&>()));
    }
    cfg.critical_threat_emcon_mode = *parsed;
  }

  if (const auto it = json.find("wideband_escape_min_slots"); it != json.end()) {
    const auto parsed = parse_non_negative_uint(*it, std::numeric_limits<unsigned>::max());
    if (!parsed.has_value()) {
      return make_unexpected(std::string("'wideband_escape_min_slots' must be a non-negative integer"));
    }
    cfg.wideband_escape_min_slots = static_cast<unsigned>(*parsed);
  }

  if (auto res = engine.set_policy(cfg); !res.has_value()) {
    return make_unexpected(res.error());
  }

  return ooda_status_to_json(engine.get_status());
}

expected<nlohmann::json, std::string> ooda_status_remote_command::execute(const nlohmann::json& json)
{
  if (!json.is_null() && !json.is_object()) {
    return make_unexpected(std::string("ooda_status payload must be a JSON object or null"));
  }
  return ooda_status_to_json(engine.get_status());
}

expected<nlohmann::json, std::string> sidelink_pool_set_remote_command::execute(const nlohmann::json& json)
{
  if (!json.is_object()) {
    return make_unexpected(std::string("sidelink_pool_set payload must be a JSON object"));
  }

  bool any_action = false;

  // Configure PC5 resource pool if pool_id is supplied.
  if (const auto pool_id_it = json.find("pool_id"); pool_id_it != json.end()) {
    if (!pool_id_it->is_number_integer()) {
      return make_unexpected(std::string("'pool_id' must be an integer in [1, 16]"));
    }
    const int64_t pool_id_val = pool_id_it->get<int64_t>();
    if (pool_id_val < 0 || pool_id_val > std::numeric_limits<uint8_t>::max()) {
      return make_unexpected(fmt::format("'pool_id' {} is out of range", pool_id_val));
    }

    defense::sl_resource_pool_config cfg;
    cfg.pool_id = static_cast<uint8_t>(pool_id_val);

    if (const auto it = json.find("subchannel_size_prbs"); it != json.end()) {
      const auto parsed = parse_non_negative_uint(*it, std::numeric_limits<uint16_t>::max());
      if (!parsed.has_value()) {
        return make_unexpected(std::string("'subchannel_size_prbs' must be a non-negative integer"));
      }
      cfg.subchannel_size_prbs = static_cast<uint16_t>(*parsed);
    }

    if (const auto it = json.find("num_subchannels"); it != json.end()) {
      const auto parsed = parse_non_negative_uint(*it, std::numeric_limits<uint8_t>::max());
      if (!parsed.has_value()) {
        return make_unexpected(std::string("'num_subchannels' must be a non-negative integer"));
      }
      cfg.num_subchannels = static_cast<uint8_t>(*parsed);
    }

    if (const auto it = json.find("scs_khz"); it != json.end()) {
      const auto parsed = parse_non_negative_uint(*it, std::numeric_limits<unsigned>::max());
      if (!parsed.has_value()) {
        return make_unexpected(std::string("'scs_khz' must be a non-negative integer (15, 30, 60, or 120)"));
      }
      cfg.scs = khz_to_scs(static_cast<unsigned>(*parsed));
    }

    if (const auto it = json.find("max_tx_power_dbm"); it != json.end()) {
      if (!it->is_number_integer()) {
        return make_unexpected(std::string("'max_tx_power_dbm' must be an integer in [-30, 33]"));
      }
      const int64_t val = it->get<int64_t>();
      if (val < std::numeric_limits<int8_t>::min() || val > std::numeric_limits<int8_t>::max()) {
        return make_unexpected(fmt::format("'max_tx_power_dbm' {} is out of range", val));
      }
      cfg.max_tx_power_dbm = static_cast<int8_t>(val);
    }

    if (const auto it = json.find("sync_ref_priority"); it != json.end()) {
      if (!it->is_string()) {
        return make_unexpected(std::string("'sync_ref_priority' must be a string (gnb_enb, gnss, or sync_ref_ue)"));
      }
      const auto parsed = defense::parse_sl_sync_ref_priority(it->get_ref<const std::string&>());
      if (!parsed.has_value()) {
        return make_unexpected(fmt::format(
            "Invalid 'sync_ref_priority' '{}'; expected gnb_enb, gnss, or sync_ref_ue",
            it->get_ref<const std::string&>()));
      }
      cfg.sync_ref_priority = *parsed;
    }

    if (const auto it = json.find("mode_2_fallback_enabled"); it != json.end()) {
      if (!it->is_boolean()) {
        return make_unexpected(std::string("'mode_2_fallback_enabled' must be a boolean"));
      }
      cfg.mode_2_fallback_enabled = it->get<bool>();
    }

    if (auto res = controller.configure_pool(cfg); !res.has_value()) {
      return make_unexpected(res.error());
    }
    any_action = true;
  }

  // Optionally upsert U2N relay candidate records.
  if (const auto relays_it = json.find("relay_candidates"); relays_it != json.end()) {
    if (!relays_it->is_array()) {
      return make_unexpected(std::string("'relay_candidates' must be a JSON array"));
    }
    for (const auto& item : *relays_it) {
      if (!item.is_object()) {
        return make_unexpected(std::string("Each entry in 'relay_candidates' must be a JSON object"));
      }
      const auto ue_it = item.find("ue_id");
      if (ue_it == item.end() || !ue_it->is_string() || ue_it->get_ref<const std::string&>().empty()) {
        return make_unexpected(std::string("Relay candidate 'ue_id' is mandatory and must be a non-empty string"));
      }
      defense::u2n_relay_candidate cand;
      cand.ue_id = ue_it->get<std::string>();

      if (const auto it = item.find("relay_rsrp_dbm"); it != item.end()) {
        if (!it->is_number()) {
          return make_unexpected(std::string("Relay candidate 'relay_rsrp_dbm' must be a number"));
        }
        cand.relay_rsrp_dbm = it->get<float>();
      }
      if (const auto it = item.find("battery_pct"); it != item.end()) {
        const auto parsed = parse_non_negative_uint(*it, 100U);
        if (!parsed.has_value()) {
          return make_unexpected(std::string("Relay candidate 'battery_pct' must be an integer in [0, 100]"));
        }
        cand.battery_pct = static_cast<uint8_t>(*parsed);
      }
      if (const auto it = item.find("connected_remote_ues"); it != item.end()) {
        const auto parsed = parse_non_negative_uint(*it, std::numeric_limits<uint16_t>::max());
        if (!parsed.has_value()) {
          return make_unexpected(std::string("Relay candidate 'connected_remote_ues' must be a non-negative integer"));
        }
        cand.connected_remote_ues = static_cast<uint16_t>(*parsed);
      }
      if (const auto it = item.find("authorized"); it != item.end()) {
        if (!it->is_boolean()) {
          return make_unexpected(std::string("Relay candidate 'authorized' must be a boolean"));
        }
        cand.authorized = it->get<bool>();
      }

      if (auto res = controller.update_relay_candidate(cand); !res.has_value()) {
        return make_unexpected(res.error());
      }
    }
    any_action = true;
  }

  // Optionally notify EMCON mode or backhaul isolation transitions.
  if (const auto emcon_it = json.find("emcon_mode"); emcon_it != json.end()) {
    if (!emcon_it->is_string()) {
      return make_unexpected(std::string("'emcon_mode' must be a string"));
    }
    const auto parsed = parse_emcon_mode(emcon_it->get_ref<const std::string&>());
    if (!parsed.has_value()) {
      return make_unexpected(fmt::format("Invalid 'emcon_mode' '{}'", emcon_it->get_ref<const std::string&>()));
    }
    (void)controller.on_emcon_mode_changed(*parsed);
    any_action = true;
  }

  if (const auto bh_it = json.find("backhaul_isolated"); bh_it != json.end()) {
    if (!bh_it->is_boolean()) {
      return make_unexpected(std::string("'backhaul_isolated' must be a boolean"));
    }
    (void)controller.on_backhaul_state_changed(bh_it->get<bool>());
    any_action = true;
  }

  if (!any_action) {
    return make_unexpected(
        std::string("sidelink_pool_set requires at least one of: pool_id, relay_candidates, emcon_mode, backhaul_isolated"));
  }

  return sidelink_status_to_json(controller.get_status());
}

expected<nlohmann::json, std::string> sidelink_status_remote_command::execute(const nlohmann::json& json)
{
  if (!json.is_null() && !json.is_object()) {
    return make_unexpected(std::string("sidelink_status payload must be a JSON object or null"));
  }
  return sidelink_status_to_json(controller.get_status());
}
