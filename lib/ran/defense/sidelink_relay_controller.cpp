// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "ocudu/ran/defense/sidelink_relay_controller.h"
#include "ocudu/ocudulog/ocudulog.h"
#include "fmt/format.h"
#include <algorithm>
#include <cmath>

using namespace ocudu;
using namespace ocudu::defense;

namespace {

std::string json_escape(std::string_view input)
{
  std::string out;
  out.reserve(input.size() + 8U);
  for (char c : input) {
    switch (c) {
      case '"':
        out += "\\\"";
        break;
      case '\\':
        out += "\\\\";
        break;
      case '\n':
        out += "\\n";
        break;
      case '\r':
        out += "\\r";
        break;
      case '\t':
        out += "\\t";
        break;
      default:
        if (static_cast<unsigned char>(c) < 0x20U) {
          out += fmt::format("\\u{:04x}", static_cast<unsigned>(static_cast<unsigned char>(c)));
        } else {
          out.push_back(c);
        }
        break;
    }
  }
  return out;
}

bool is_valid_sl_scs(subcarrier_spacing scs) noexcept
{
  switch (scs) {
    case subcarrier_spacing::kHz15:
    case subcarrier_spacing::kHz30:
    case subcarrier_spacing::kHz60:
    case subcarrier_spacing::kHz120:
      return true;
    default:
      return false;
  }
}

} // namespace

sidelink_relay_controller& sidelink_relay_controller::instance()
{
  static sidelink_relay_controller singleton;
  return singleton;
}

sidelink_relay_controller::sidelink_relay_controller(const u2n_relay_selection_policy& policy_) : policy(policy_) {}

expected<void, std::string> sidelink_relay_controller::validate_pool_config(const sl_resource_pool_config& cfg)
{
  if (cfg.pool_id < sidelink_relay_limits::min_pool_id || cfg.pool_id > sidelink_relay_limits::max_pool_id) {
    return make_unexpected(fmt::format("Invalid PC5 pool_id {} (expected {}..{} per TS 38.331)",
                                       cfg.pool_id,
                                       sidelink_relay_limits::min_pool_id,
                                       sidelink_relay_limits::max_pool_id));
  }
  if (!is_valid_sl_subchannel_size(cfg.subchannel_size_prbs)) {
    return make_unexpected(fmt::format("Invalid PC5 subchannel_size_prbs {} (expected one of 10, 12, 15, 20, 25, 50, "
                                       "75, 100 per TS 38.331 Section 6.3.5)",
                                       cfg.subchannel_size_prbs));
  }
  if (cfg.num_subchannels == 0U || cfg.num_subchannels > sidelink_relay_limits::max_num_subchannels) {
    return make_unexpected(fmt::format("Invalid PC5 num_subchannels {} (expected 1..{} per TS 38.331)",
                                       cfg.num_subchannels,
                                       sidelink_relay_limits::max_num_subchannels));
  }
  const unsigned total_prbs = static_cast<unsigned>(cfg.subchannel_size_prbs) * cfg.num_subchannels;
  if (total_prbs > MAX_NOF_PRBS) {
    return make_unexpected(fmt::format("PC5 pool total PRBs ({} x {} = {}) exceeds NR carrier limit ({})",
                                       cfg.subchannel_size_prbs,
                                       cfg.num_subchannels,
                                       total_prbs,
                                       MAX_NOF_PRBS));
  }
  if (!is_valid_sl_scs(cfg.scs)) {
    return make_unexpected(
        fmt::format("Invalid PC5 subcarrier spacing '{}' (expected 15kHz, 30kHz, 60kHz, or 120kHz per TS 38.211)",
                    ocudu::to_string(cfg.scs)));
  }
  if (cfg.max_tx_power_dbm < sidelink_relay_limits::min_tx_power_dbm ||
      cfg.max_tx_power_dbm > sidelink_relay_limits::max_tx_power_dbm) {
    return make_unexpected(fmt::format("Invalid PC5 max_tx_power_dbm {} (expected {}..{} dBm per TS 38.331)",
                                       cfg.max_tx_power_dbm,
                                       sidelink_relay_limits::min_tx_power_dbm,
                                       sidelink_relay_limits::max_tx_power_dbm));
  }
  return {};
}

expected<void, std::string> sidelink_relay_controller::configure_pool(const sl_resource_pool_config& cfg)
{
  if (auto valid = validate_pool_config(cfg); !valid.has_value()) {
    return make_unexpected(valid.error());
  }

  std::lock_guard<std::mutex> lock(mtx);
  pools[cfg.pool_id] = cfg;
  if (!active_pool_id.has_value()) {
    active_pool_id = cfg.pool_id;
  }
  return {};
}

bool sidelink_relay_controller::remove_pool(uint8_t pool_id)
{
  std::lock_guard<std::mutex> lock(mtx);
  const bool                  removed = pools.erase(pool_id) > 0U;
  if (removed && active_pool_id.has_value() && *active_pool_id == pool_id) {
    active_pool_id.reset();
    if (!pools.empty()) {
      active_pool_id = pools.begin()->first;
    }
  }
  return removed;
}

void sidelink_relay_controller::set_selection_policy(const u2n_relay_selection_policy& policy_)
{
  std::lock_guard<std::mutex> lock(mtx);
  policy = policy_;
}

expected<void, std::string> sidelink_relay_controller::update_relay_candidate(const u2n_relay_candidate& candidate)
{
  if (candidate.ue_id.empty()) {
    return make_unexpected(std::string("U2N relay candidate ue_id must be non-empty"));
  }
  if (candidate.battery_pct > 100U) {
    return make_unexpected(fmt::format("Invalid U2N relay battery_pct {} (expected 0..100)", candidate.battery_pct));
  }
  if (!std::isfinite(candidate.relay_rsrp_dbm)) {
    return make_unexpected(std::string("U2N relay relay_rsrp_dbm must be finite"));
  }

  std::lock_guard<std::mutex> lock(mtx);
  candidates[candidate.ue_id] = candidate;
  if (mode_2_fallback_active) {
    selected_relays = select_top_relays_locked(policy.max_selected_relays);
  }
  return {};
}

bool sidelink_relay_controller::remove_relay_candidate(std::string_view ue_id)
{
  std::lock_guard<std::mutex> lock(mtx);
  const bool                  removed = candidates.erase(std::string(ue_id)) > 0U;
  if (removed && mode_2_fallback_active) {
    selected_relays = select_top_relays_locked(policy.max_selected_relays);
  }
  return removed;
}

double sidelink_relay_controller::score_candidate_locked(const u2n_relay_candidate& c) const noexcept
{
  const double rsrp_norm = std::clamp((static_cast<double>(c.relay_rsrp_dbm) - (-120.0)) / 60.0, 0.0, 1.0);
  const double batt_norm = std::clamp(static_cast<double>(c.battery_pct) / 100.0, 0.0, 1.0);
  const double load_cap =
      policy.max_remote_ues_per_relay > 0U ? static_cast<double>(policy.max_remote_ues_per_relay) : 1.0;
  const double headroom_norm = std::clamp(1.0 - (static_cast<double>(c.connected_remote_ues) / load_cap), 0.0, 1.0);
  return 0.50 * rsrp_norm + 0.30 * batt_norm + 0.20 * headroom_norm;
}

std::vector<u2n_relay_candidate> sidelink_relay_controller::select_top_relays_locked(size_t max_count) const
{
  struct ranked_candidate {
    double              score = 0.0;
    u2n_relay_candidate candidate;
  };

  std::vector<ranked_candidate> eligible;
  eligible.reserve(candidates.size());
  for (const auto& [id, cand] : candidates) {
    if (!cand.authorized) {
      continue;
    }
    if (cand.battery_pct < policy.min_battery_pct) {
      continue;
    }
    if (cand.relay_rsrp_dbm < policy.min_rsrp_dbm) {
      continue;
    }
    if (cand.connected_remote_ues >= policy.max_remote_ues_per_relay) {
      continue;
    }
    eligible.push_back(ranked_candidate{score_candidate_locked(cand), cand});
  }

  std::sort(eligible.begin(), eligible.end(), [](const ranked_candidate& lhs, const ranked_candidate& rhs) {
    if (std::abs(lhs.score - rhs.score) > 1e-9) {
      return lhs.score > rhs.score;
    }
    if (lhs.candidate.relay_rsrp_dbm != rhs.candidate.relay_rsrp_dbm) {
      return lhs.candidate.relay_rsrp_dbm > rhs.candidate.relay_rsrp_dbm;
    }
    if (lhs.candidate.battery_pct != rhs.candidate.battery_pct) {
      return lhs.candidate.battery_pct > rhs.candidate.battery_pct;
    }
    if (lhs.candidate.connected_remote_ues != rhs.candidate.connected_remote_ues) {
      return lhs.candidate.connected_remote_ues < rhs.candidate.connected_remote_ues;
    }
    return lhs.candidate.ue_id < rhs.candidate.ue_id;
  });

  const size_t                     count = std::min(max_count, eligible.size());
  std::vector<u2n_relay_candidate> out;
  out.reserve(count);
  for (size_t i = 0; i < count; ++i) {
    out.push_back(eligible[i].candidate);
  }
  return out;
}

std::optional<u2n_relay_candidate> sidelink_relay_controller::select_best_relay() const
{
  std::lock_guard<std::mutex> lock(mtx);
  auto                        top = select_top_relays_locked(1U);
  if (top.empty()) {
    return std::nullopt;
  }
  return top.front();
}

std::vector<u2n_relay_candidate> sidelink_relay_controller::select_top_relays(size_t max_count) const
{
  std::lock_guard<std::mutex> lock(mtx);
  return select_top_relays_locked(max_count);
}

std::optional<sl_resource_pool_config> sidelink_relay_controller::select_fallback_pool_locked() const
{
  for (const auto& [pool_id, pool] : pools) {
    if (pool.mode_2_fallback_enabled) {
      return pool;
    }
  }
  return std::nullopt;
}

std::optional<sl_resource_pool_config> sidelink_relay_controller::select_mode1_pool_locked() const
{
  if (pools.empty()) {
    return std::nullopt;
  }
  return pools.begin()->second;
}

std::string sidelink_relay_controller::build_broadcast_json(const sidelink_handoff_payload& payload)
{
  std::string pool_json = "null";
  if (payload.active_pool.has_value()) {
    const auto& p = *payload.active_pool;
    pool_json     = fmt::format(
        "{{\"pool_id\":{},\"subchannel_size_prbs\":{},\"num_subchannels\":{},\"scs_khz\":{},"
            "\"max_tx_power_dbm\":{},\"sync_ref_priority\":\"{}\",\"mode_2_fallback_enabled\":{}}}",
        p.pool_id,
        p.subchannel_size_prbs,
        p.num_subchannels,
        scs_to_khz(p.scs),
        p.max_tx_power_dbm,
        json_escape(defense::to_string(p.sync_ref_priority)),
        p.mode_2_fallback_enabled ? "true" : "false");
  }

  std::string relays_json = "[";
  for (size_t i = 0; i < payload.selected_relays.size(); ++i) {
    if (i > 0U) {
      relays_json += ",";
    }
    const auto& r = payload.selected_relays[i];
    relays_json += fmt::format(
        "{{\"ue_id\":\"{}\",\"relay_rsrp_dbm\":{:.2f},\"battery_pct\":{},\"connected_remote_ues\":{},"
        "\"authorized\":{}}}",
        json_escape(r.ue_id),
        r.relay_rsrp_dbm,
        r.battery_pct,
        r.connected_remote_ues,
        r.authorized ? "true" : "false");
  }
  relays_json += "]";

  return fmt::format(
      "{{\"event_type\":\"sidelink_pc5_handoff\",\"sl_mode\":\"{}\",\"mode_2_active\":{},\"trigger_reason\":\"{}\","
      "\"effective_sync_priority\":\"{}\",\"resource_pool\":{},\"u2n_relays\":{}}}",
      payload.mode_2_active ? "mode_2_autonomous" : "mode_1_scheduled",
      payload.mode_2_active ? "true" : "false",
      json_escape(payload.trigger_reason),
      json_escape(defense::to_string(payload.effective_sync_priority)),
      pool_json,
      relays_json);
}

sidelink_handoff_payload sidelink_relay_controller::recompute_handoff_locked(std::string trigger_reason)
{
  const bool need_off_network = emcon_silent || backhaul_isolated;

  sidelink_handoff_payload payload;
  payload.trigger_reason = std::move(trigger_reason);

  if (need_off_network) {
    auto fallback_pool = select_fallback_pool_locked();
    if (fallback_pool.has_value()) {
      const bool newly_activated = !mode_2_fallback_active;
      active_mode                = sl_resource_allocation_mode::mode_2_autonomous;
      mode_2_fallback_active     = true;
      active_pool_id             = fallback_pool->pool_id;
      selected_relays            = select_top_relays_locked(policy.max_selected_relays);
      if (newly_activated) {
        ++handoff_count;
      }

      payload.mode_2_active = true;
      payload.active_pool   = fallback_pool;
      payload.selected_relays = selected_relays;
      // Avoid gNB timing reference while gNB RF is silent; preserve GNSS or fall back to SyncRef UE.
      if (fallback_pool->sync_ref_priority == sl_sync_ref_priority::gnss) {
        payload.effective_sync_priority = sl_sync_ref_priority::gnss;
      } else {
        payload.effective_sync_priority = sl_sync_ref_priority::sync_ref_ue;
      }
    } else {
      active_mode                     = sl_resource_allocation_mode::mode_1_scheduled;
      mode_2_fallback_active          = false;
      selected_relays.clear();
      payload.mode_2_active           = false;
      payload.effective_sync_priority = sl_sync_ref_priority::sync_ref_ue;
      payload.trigger_reason += "_no_fallback_pool_configured";
    }
  } else {
    active_mode            = sl_resource_allocation_mode::mode_1_scheduled;
    mode_2_fallback_active = false;
    auto primary_pool      = select_mode1_pool_locked();
    active_pool_id         = primary_pool.has_value() ? std::optional<uint8_t>(primary_pool->pool_id) : std::nullopt;
    selected_relays        = select_top_relays_locked(policy.max_selected_relays);

    payload.mode_2_active           = false;
    payload.active_pool             = primary_pool;
    payload.selected_relays         = selected_relays;
    payload.effective_sync_priority = primary_pool.has_value() ? primary_pool->sync_ref_priority
                                                               : sl_sync_ref_priority::gnb_enb;
  }

  payload.broadcast_json = build_broadcast_json(payload);
  last_handoff_reason    = payload.trigger_reason;
  last_broadcast_json    = payload.broadcast_json;
  return payload;
}

sidelink_handoff_payload sidelink_relay_controller::on_emcon_mode_changed(emcon_mode mode)
{
  sidelink_handoff_payload payload;
  handoff_cb_t             cb_copy;
  {
    std::lock_guard<std::mutex> lock(mtx);
    emcon_silent = (mode == emcon_mode::rx_only_silent);
    std::string reason =
        emcon_silent ? "emcon_rx_only_silent" : (backhaul_isolated ? "backhaul_isolated" : "emcon_recovery");
    payload = recompute_handoff_locked(std::move(reason));
    cb_copy = handoff_cb;
  }

  auto& logger = ocudulog::fetch_basic_logger("DU-MNG");
  logger.info("PC5 Sidelink handoff transition: {}", payload.broadcast_json);
  if (cb_copy) {
    cb_copy(payload);
  }
  return payload;
}

sidelink_handoff_payload sidelink_relay_controller::on_backhaul_state_changed(bool isolated)
{
  sidelink_handoff_payload payload;
  handoff_cb_t             cb_copy;
  {
    std::lock_guard<std::mutex> lock(mtx);
    backhaul_isolated = isolated;
    std::string reason =
        isolated ? "backhaul_isolated" : (emcon_silent ? "emcon_rx_only_silent" : "backhaul_recovered");
    payload = recompute_handoff_locked(std::move(reason));
    cb_copy = handoff_cb;
  }

  auto& logger = ocudulog::fetch_basic_logger("DU-MNG");
  logger.info("PC5 Sidelink backhaul transition: {}", payload.broadcast_json);
  if (cb_copy) {
    cb_copy(payload);
  }
  return payload;
}

void sidelink_relay_controller::set_handoff_callback(handoff_cb_t cb)
{
  std::lock_guard<std::mutex> lock(mtx);
  handoff_cb = std::move(cb);
}

sidelink_status_snapshot sidelink_relay_controller::get_status() const
{
  std::lock_guard<std::mutex> lock(mtx);
  sidelink_status_snapshot    snap;
  snap.active_mode            = active_mode;
  snap.mode_2_fallback_active = mode_2_fallback_active;
  snap.emcon_silent           = emcon_silent;
  snap.backhaul_isolated      = backhaul_isolated;
  snap.active_pool_id         = active_pool_id;
  snap.handoff_count          = handoff_count;
  snap.last_handoff_reason    = last_handoff_reason;
  snap.last_broadcast_json    = last_broadcast_json;

  snap.configured_pools.reserve(pools.size());
  for (const auto& [id, p] : pools) {
    snap.configured_pools.push_back(p);
  }
  snap.relay_candidates.reserve(candidates.size());
  for (const auto& [id, c] : candidates) {
    snap.relay_candidates.push_back(c);
  }
  snap.selected_relays = select_top_relays_locked(policy.max_selected_relays);
  return snap;
}

void sidelink_relay_controller::reset()
{
  std::lock_guard<std::mutex> lock(mtx);
  pools.clear();
  candidates.clear();
  active_mode            = sl_resource_allocation_mode::mode_1_scheduled;
  mode_2_fallback_active = false;
  emcon_silent           = false;
  backhaul_isolated      = false;
  active_pool_id.reset();
  selected_relays.clear();
  handoff_count = 0U;
  last_handoff_reason.clear();
  last_broadcast_json.clear();
}
