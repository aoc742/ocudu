// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "apps/units/flexible_o_du/o_du_high/du_high/commands/mobile_rf_remote_commands.h"
#include "lib/scheduler/antijam/synchronized_freq_hop_coordinator.h"
#include "nlohmann/json.hpp"
#include "test_utils/scheduler_test_simulator.h"
#include "tests/ocudu_test_requirements.h"
#include "tests/test_doubles/scheduler/scheduler_config_helper.h"
#include "ocudu/ran/band_helper.h"
#include "ocudu/ru/ru_controller.h"
#include <chrono>
#include <gtest/gtest.h>
#include <vector>

using namespace ocudu;

namespace {

/// Mock RU center frequency controller recording TX/RX retune calls and supporting failure injection.
class mock_ru_center_freq_ctrl final : public ru_center_frequency_controller
{
public:
  struct call_record {
    unsigned sector_id = 0;
    double   freq_hz   = 0.0;
    bool     is_tx     = true;
  };

  bool                     fail_on_target_hz = false;
  double                   failing_freq_hz   = 0.0;
  std::vector<call_record> calls;
  double                   last_tx_hz = 0.0;
  double                   last_rx_hz = 0.0;

  bool set_tx_center_frequency(unsigned sector_id, double center_freq_Hz) override
  {
    calls.push_back(call_record{sector_id, center_freq_Hz, true});
    if (fail_on_target_hz and std::abs(center_freq_Hz - failing_freq_hz) < 1.0) {
      return false;
    }
    last_tx_hz = center_freq_Hz;
    return true;
  }

  bool set_rx_center_frequency(unsigned sector_id, double center_freq_Hz) override
  {
    calls.push_back(call_record{sector_id, center_freq_Hz, false});
    if (fail_on_target_hz and std::abs(center_freq_Hz - failing_freq_hz) < 1.0) {
      return false;
    }
    last_rx_hz = center_freq_Hz;
    return true;
  }
};

/// Adapter exposing a standalone synchronized_freq_hop_coordinator through scheduler_sync_hop_handler.
class standalone_sync_hop_handler final : public scheduler_sync_hop_handler
{
public:
  explicit standalone_sync_hop_handler(synchronized_freq_hop_coordinator& coord_) : coord(coord_) {}

  expected<sync_hop_status, std::string> schedule_sync_hop(du_cell_index_t         cell_index,
                                                           const sync_hop_request& req) override
  {
    if (cell_index != to_du_cell_index(0)) {
      return make_unexpected<std::string>("Cell index does not exist");
    }
    return coord.schedule_hop(req);
  }

  sync_hop_status get_sync_hop_status(du_cell_index_t cell_index) const override
  {
    if (cell_index != to_du_cell_index(0)) {
      sync_hop_status empty;
      empty.cell_index = cell_index;
      return empty;
    }
    return coord.get_status();
  }

  expected<sync_hop_status, std::string> abort_sync_hop(du_cell_index_t  cell_index,
                                                        std::string_view reason = "operator_abort") override
  {
    if (cell_index != to_du_cell_index(0)) {
      return make_unexpected<std::string>("Cell index does not exist");
    }
    return coord.abort_hop(reason);
  }

private:
  synchronized_freq_hop_coordinator& coord;
};

} // namespace

TEST(mobile_sync_hop_test, mob_rf_002_announce_countdown_and_exact_slot_execution)
{
  OCUDU_TEST_REQUIREMENTS("MOB-RF-002");

  sync_hop_config cfg;
  cfg.initial_dl_arfcn = arfcn_t{632628};
  cfg.initial_ul_arfcn = arfcn_t{632628};
  cfg.min_lead_frames  = 8U;
  cfg.cooldown         = std::chrono::milliseconds{1000};
  cfg.cooldown_slots   = 100U;

  synchronized_freq_hop_coordinator coord(cfg, to_du_cell_index(0));

  std::vector<sync_hop_state>      transitions;
  std::optional<sync_hop_announcement> announced;
  std::optional<slot_point>        executed_at_slot;
  slot_point                       sl(subcarrier_spacing::kHz30, 100, 0);

  coord.set_state_change_callback([&](sync_hop_state st) { transitions.push_back(st); });
  coord.set_on_hop_announced_callback([&](const sync_hop_announcement& ann) { announced = ann; });
  coord.set_retune_callback([&](arfcn_t dl, arfcn_t ul, double freq_hz) {
    executed_at_slot = sl;
    EXPECT_EQ(dl, arfcn_t{636000});
    EXPECT_EQ(ul, arfcn_t{636000});
    EXPECT_NEAR(freq_hz, band_helper::nr_arfcn_to_freq(arfcn_t{636000}), 1.0);
    return true;
  });

  const auto t0 = synchronized_freq_hop_coordinator::clock_t::now();
  EXPECT_EQ(coord.on_slot(sl, t0), sync_hop_state::idle);

  sync_hop_request req;
  req.target_dl_arfcn = arfcn_t{636000};
  req.lead_frames     = 64U;
  req.hop_sequence_id = 1U;

  const auto sched = coord.schedule_hop(req, t0);
  ASSERT_TRUE(sched.has_value()) << sched.error();
  EXPECT_EQ(sched->state, sync_hop_state::announced);
  EXPECT_EQ(sched->execute_sfn, 164U);
  EXPECT_EQ(sched->execute_slot, 0U);
  EXPECT_EQ(sched->slots_remaining, 64U * 20U);

  ASSERT_TRUE(announced.has_value());
  EXPECT_EQ(announced->hop_sequence_id, 1U);
  EXPECT_EQ(announced->announce_sfn, 100U);
  EXPECT_EQ(announced->execute_sfn, 164U);
  EXPECT_EQ(announced->execute_slot, 0U);
  EXPECT_EQ(announced->lead_frames, 64U);

  // Advance up to one slot before the exact target SFN/slot boundary: retune must NOT fire early.
  const unsigned total_slots = 64U * 20U;
  for (unsigned i = 1U; i < total_slots; ++i) {
    ++sl;
    EXPECT_EQ(coord.on_slot(sl, t0), sync_hop_state::announced);
    EXPECT_FALSE(executed_at_slot.has_value());
  }
  EXPECT_EQ(coord.get_status(t0).slots_remaining, 1U);

  // Advance to the exact target boundary SFN 164, slot 0: retune fires atomically.
  ++sl;
  ASSERT_EQ(sl.sfn(), 164U);
  ASSERT_EQ(sl.slot_index(), 0U);
  EXPECT_EQ(coord.on_slot(sl, t0 + std::chrono::milliseconds{640}), sync_hop_state::completed);

  ASSERT_TRUE(executed_at_slot.has_value());
  EXPECT_EQ(*executed_at_slot, slot_point(subcarrier_spacing::kHz30, 164, 0));

  const sync_hop_status done = coord.get_status(t0 + std::chrono::milliseconds{640});
  EXPECT_EQ(done.state, sync_hop_state::completed);
  EXPECT_EQ(done.active_dl_arfcn, arfcn_t{636000});
  EXPECT_EQ(done.total_hops_completed, 1U);
  EXPECT_EQ(done.total_hops_aborted, 0U);
  EXPECT_EQ(done.total_rollbacks, 0U);

  ASSERT_EQ(transitions.size(), 3U);
  EXPECT_EQ(transitions[0], sync_hop_state::announced);
  EXPECT_EQ(transitions[1], sync_hop_state::executing);
  EXPECT_EQ(transitions[2], sync_hop_state::completed);
}

TEST(mobile_sync_hop_test, mob_rf_002_sfn_1024_wraparound_execution)
{
  OCUDU_TEST_REQUIREMENTS("MOB-RF-002");

  sync_hop_config cfg;
  cfg.initial_dl_arfcn = arfcn_t{632628};
  synchronized_freq_hop_coordinator coord(cfg);

  slot_point                sl(subcarrier_spacing::kHz30, 1000, 5);
  std::optional<slot_point> executed_at;
  coord.set_retune_callback([&](arfcn_t, arfcn_t, double) {
    executed_at = sl;
    return true;
  });

  const auto t0 = synchronized_freq_hop_coordinator::clock_t::now();
  coord.on_slot(sl, t0);

  // (1000 + 64) % 1024 = 40; target boundary is SFN 40, slot 0 across wraparound 1023 -> 0.
  sync_hop_request req;
  req.target_dl_arfcn = arfcn_t{638000};
  req.lead_frames     = 64U;
  req.hop_sequence_id = 10U;

  const auto sched = coord.schedule_hop(req, t0);
  ASSERT_TRUE(sched.has_value()) << sched.error();
  EXPECT_EQ(sched->execute_sfn, 40U);
  EXPECT_EQ(sched->execute_slot, 0U);
  // 24 frames * 20 - 5 + 40 * 20 = 1275 slots.
  EXPECT_EQ(sched->slots_remaining, 1275U);

  bool wrapped_through_zero = false;
  for (unsigned step = 0U; step != 1275U; ++step) {
    ++sl;
    if (sl.sfn() == 0U and sl.slot_index() == 0U) {
      wrapped_through_zero = true;
    }
    const sync_hop_state st = coord.on_slot(sl, t0);
    if (step + 1U < 1275U) {
      EXPECT_EQ(st, sync_hop_state::announced);
    } else {
      EXPECT_EQ(st, sync_hop_state::completed);
    }
  }

  EXPECT_TRUE(wrapped_through_zero);
  ASSERT_TRUE(executed_at.has_value());
  EXPECT_EQ(executed_at->sfn(), 40U);
  EXPECT_EQ(executed_at->slot_index(), 0U);
}

TEST(mobile_sync_hop_test, mob_rf_002_ru_retune_failure_rolls_back_safely)
{
  OCUDU_TEST_REQUIREMENTS("MOB-RF-002");

  const double init_freq_hz   = band_helper::nr_arfcn_to_freq(arfcn_t{632628});
  const double target_freq_hz = band_helper::nr_arfcn_to_freq(arfcn_t{640000});

  sync_hop_config cfg;
  cfg.initial_dl_arfcn       = arfcn_t{632628};
  cfg.initial_ul_arfcn       = arfcn_t{632628};
  cfg.initial_center_freq_hz = init_freq_hz;
  cfg.min_lead_frames        = 4U;

  synchronized_freq_hop_coordinator coord(cfg);
  mock_ru_center_freq_ctrl          ru_ctrl;
  ru_ctrl.fail_on_target_hz = true;
  ru_ctrl.failing_freq_hz   = target_freq_hz;
  coord.bind_ru_center_frequency_controller(&ru_ctrl, 0U);

  slot_point sl(subcarrier_spacing::kHz30, 50, 0);
  const auto t0 = synchronized_freq_hop_coordinator::clock_t::now();
  coord.on_slot(sl, t0);

  sync_hop_request req;
  req.target_dl_arfcn = arfcn_t{640000};
  req.lead_frames     = 4U;
  req.hop_sequence_id = 1U;
  ASSERT_TRUE(coord.schedule_hop(req, t0).has_value());

  for (unsigned i = 0U; i != 4U * 20U; ++i) {
    ++sl;
    coord.on_slot(sl, t0);
  }

  const sync_hop_status st = coord.get_status(t0);
  EXPECT_EQ(st.state, sync_hop_state::aborted);
  EXPECT_EQ(st.active_dl_arfcn, arfcn_t{632628});
  EXPECT_NEAR(st.active_center_freq_hz, init_freq_hz, 1.0);
  EXPECT_EQ(st.total_hops_completed, 0U);
  EXPECT_EQ(st.total_hops_aborted, 1U);
  EXPECT_EQ(st.total_rollbacks, 1U);
  EXPECT_FALSE(st.last_error.empty());

  // Verify RU controller received the failed target retune AND the automatic rollback back to initial frequency.
  ASSERT_GE(ru_ctrl.calls.size(), 3U);
  EXPECT_NEAR(ru_ctrl.last_tx_hz, init_freq_hz, 1.0);
  EXPECT_NEAR(ru_ctrl.last_rx_hz, init_freq_hz, 1.0);
}

TEST(mobile_sync_hop_test, mob_rf_002_anti_flap_cooldown_and_force_override)
{
  OCUDU_TEST_REQUIREMENTS("MOB-RF-002");

  sync_hop_config cfg;
  cfg.initial_dl_arfcn = arfcn_t{632628};
  cfg.min_lead_frames  = 2U;
  cfg.cooldown         = std::chrono::milliseconds{2000};
  cfg.cooldown_slots   = 40U;

  synchronized_freq_hop_coordinator coord(cfg);
  slot_point                        sl(subcarrier_spacing::kHz30, 10, 0);
  const auto                        t0 = synchronized_freq_hop_coordinator::clock_t::now();
  coord.on_slot(sl, t0);

  sync_hop_request req1{.target_dl_arfcn = arfcn_t{634000}, .lead_frames = 2U, .hop_sequence_id = 1U};
  ASSERT_TRUE(coord.schedule_hop(req1, t0).has_value());
  for (unsigned i = 0U; i != 40U; ++i) {
    ++sl;
    coord.on_slot(sl, t0 + std::chrono::milliseconds{20});
  }
  EXPECT_EQ(coord.get_status(t0 + std::chrono::milliseconds{20}).state, sync_hop_state::completed);
  EXPECT_TRUE(coord.is_in_cooldown(t0 + std::chrono::milliseconds{500}));

  // Blocked while within slot and wall-clock cooldown.
  sync_hop_request req2{.target_dl_arfcn = arfcn_t{636000}, .lead_frames = 2U, .hop_sequence_id = 2U};
  EXPECT_FALSE(coord.schedule_hop(req2, t0 + std::chrono::milliseconds{500}).has_value());

  // Advance 40 slots, still blocked by wall-clock cooldown at t0 + 1000 ms.
  for (unsigned i = 0U; i != 40U; ++i) {
    ++sl;
    coord.on_slot(sl, t0 + std::chrono::milliseconds{1000});
  }
  EXPECT_TRUE(coord.is_in_cooldown(t0 + std::chrono::milliseconds{1000}));
  EXPECT_FALSE(coord.schedule_hop(req2, t0 + std::chrono::milliseconds{1000}).has_value());

  // Force flag overrides cooldown immediately.
  req2.force = true;
  EXPECT_TRUE(coord.schedule_hop(req2, t0 + std::chrono::milliseconds{1000}).has_value());

  // Complete forced hop, then wait out both slot and wall-clock cooldown.
  for (unsigned i = 0U; i != 40U; ++i) {
    ++sl;
    coord.on_slot(sl, t0 + std::chrono::milliseconds{1050});
  }
  for (unsigned i = 0U; i != 40U; ++i) {
    ++sl;
    coord.on_slot(sl, t0 + std::chrono::milliseconds{3500});
  }
  EXPECT_FALSE(coord.is_in_cooldown(t0 + std::chrono::milliseconds{3500}));

  sync_hop_request req3{.target_dl_arfcn = arfcn_t{638000}, .lead_frames = 2U, .hop_sequence_id = 3U};
  EXPECT_TRUE(coord.schedule_hop(req3, t0 + std::chrono::milliseconds{3500}).has_value());
}

TEST(mobile_sync_hop_test, mob_rf_002_authentication_replay_missed_slot_and_abort_guards)
{
  OCUDU_TEST_REQUIREMENTS("MOB-RF-002");

  sync_hop_config cfg;
  cfg.min_lead_frames               = 8U;
  cfg.max_lead_frames               = 128U;
  cfg.require_monotonic_sequence_id = true;
  cfg.expected_auth_tag             = "tactical-hmac-v1";

  synchronized_freq_hop_coordinator coord(cfg);
  const auto                        t0 = synchronized_freq_hop_coordinator::clock_t::now();

  // Rejected before slot clock is initialized.
  sync_hop_request req{
      .target_dl_arfcn = arfcn_t{636000}, .lead_frames = 16U, .hop_sequence_id = 5U, .auth_tag = "tactical-hmac-v1"};
  EXPECT_FALSE(coord.schedule_hop(req, t0).has_value());

  slot_point sl(subcarrier_spacing::kHz30, 200, 0);
  coord.on_slot(sl, t0);

  // Wrong auth tag rejected.
  req.auth_tag = "invalid-tag";
  EXPECT_FALSE(coord.schedule_hop(req, t0).has_value());

  // Out-of-range lead frames rejected.
  req.auth_tag    = "tactical-hmac-v1";
  req.lead_frames = 2U;
  EXPECT_FALSE(coord.schedule_hop(req, t0).has_value());
  req.lead_frames = 300U;
  EXPECT_FALSE(coord.schedule_hop(req, t0).has_value());

  // Valid hop scheduled, then aborted before execution.
  req.lead_frames = 16U;
  ASSERT_TRUE(coord.schedule_hop(req, t0).has_value());
  // Overlapping second hop rejected while announced.
  sync_hop_request overlap = req;
  overlap.hop_sequence_id  = 6U;
  EXPECT_FALSE(coord.schedule_hop(overlap, t0).has_value());

  const auto aborted = coord.abort_hop("jammer_cleared");
  ASSERT_TRUE(aborted.has_value());
  EXPECT_EQ(aborted->state, sync_hop_state::aborted);
  EXPECT_EQ(aborted->last_error, "jammer_cleared");

  // Replayed sequence ID <= 5 rejected.
  EXPECT_FALSE(coord.schedule_hop(req, t0).has_value());

  // Schedule sequence 6 and jump slot past target boundary -> aborts safely instead of retuning late.
  bool retune_called = false;
  coord.set_retune_callback([&](arfcn_t, arfcn_t, double) {
    retune_called = true;
    return true;
  });
  req.hop_sequence_id = 6U;
  ASSERT_TRUE(coord.schedule_hop(req, t0).has_value());
  EXPECT_EQ(coord.on_slot(slot_point(subcarrier_spacing::kHz30, 217, 0), t0), sync_hop_state::aborted);
  EXPECT_FALSE(retune_called);
  EXPECT_EQ(coord.get_status(t0).total_hops_aborted, 2U);
}

TEST(mobile_sync_hop_test, mob_rf_002_remote_commands_schedule_status_and_validation)
{
  OCUDU_TEST_REQUIREMENTS("MOB-RF-002");

  sync_hop_config cfg;
  cfg.initial_dl_arfcn = arfcn_t{632628};
  cfg.min_lead_frames  = 8U;
  synchronized_freq_hop_coordinator coord(cfg);
  standalone_sync_hop_handler       handler(coord);

  sync_hop_schedule_remote_command sched_cmd(handler);
  sync_hop_status_remote_command   status_cmd(handler);
  EXPECT_EQ(sched_cmd.get_name(), "sync_hop_schedule");
  EXPECT_EQ(status_cmd.get_name(), "sync_hop_status");

  slot_point sl(subcarrier_spacing::kHz30, 300, 0);
  coord.on_slot(sl);

  // Negative validation checks.
  EXPECT_FALSE(sched_cmd.execute(nlohmann::json::array()).has_value());
  EXPECT_FALSE(sched_cmd.execute(nlohmann::json::object()).has_value());
  EXPECT_FALSE(sched_cmd.execute(nlohmann::json{{"target_dl_arfcn", 636000}}).has_value());
  EXPECT_FALSE(
      sched_cmd.execute(nlohmann::json{{"target_dl_arfcn", -1}, {"hop_sequence_id", 1}}).has_value());
  EXPECT_FALSE(
      sched_cmd.execute(nlohmann::json{{"cell_index", 999}, {"target_dl_arfcn", 636000}, {"hop_sequence_id", 1}})
          .has_value());
  EXPECT_FALSE(status_cmd.execute(nlohmann::json::array()).has_value());

  // Valid schedule remote command.
  const nlohmann::json req_json = {
      {"cell_index", 0},
      {"target_dl_arfcn", 636000},
      {"target_ul_arfcn", 636000},
      {"lead_frames", 16},
      {"hop_sequence_id", 1},
      {"execute_slot_offset", 0},
  };
  const auto sched_resp = sched_cmd.execute(req_json);
  ASSERT_TRUE(sched_resp.has_value()) << sched_resp.error();
  EXPECT_EQ((*sched_resp)["state"], "announced");
  EXPECT_EQ((*sched_resp)["execute_sfn"], 316);
  EXPECT_EQ((*sched_resp)["execute_slot"], 0);
  EXPECT_EQ((*sched_resp)["slots_remaining"], 320);

  // Advance halfway and query sync_hop_status.
  for (unsigned i = 0U; i != 160U; ++i) {
    ++sl;
    coord.on_slot(sl);
  }
  const auto mid_status = status_cmd.execute(nlohmann::json{{"cell_index", 0}});
  ASSERT_TRUE(mid_status.has_value()) << mid_status.error();
  EXPECT_EQ((*mid_status)["state"], "announced");
  EXPECT_EQ((*mid_status)["slots_remaining"], 160);

  // Finish countdown to SFN 316 slot 0.
  for (unsigned i = 0U; i != 160U; ++i) {
    ++sl;
    coord.on_slot(sl);
  }
  const auto done_status = status_cmd.execute(nullptr);
  ASSERT_TRUE(done_status.has_value()) << done_status.error();
  EXPECT_EQ((*done_status)["state"], "completed");
  EXPECT_EQ((*done_status)["active_dl_arfcn"], 636000);
  EXPECT_EQ((*done_status)["total_hops_completed"], 1);
}

TEST(mobile_sync_hop_test, mob_rf_002_scheduler_impl_end_to_end_slot_hop)
{
  OCUDU_TEST_REQUIREMENTS("MOB-RF-002");

  scheduler_test_simulator sim(scheduler_test_sim_config{.max_scs = subcarrier_spacing::kHz15});
  auto                     cell_req = sched_config_helper::make_default_sched_cell_configuration_request();
  sim.add_cell(cell_req);

  // Run one slot to initialize the cell slot clock inside cell_scheduler/antijam_controller.
  sim.run_slot();

  sync_hop_schedule_remote_command sched_cmd(*sim.sched);
  sync_hop_status_remote_command   status_cmd(*sim.sched);

  const auto init_st = status_cmd.execute(nlohmann::json{{"cell_index", 0}});
  ASSERT_TRUE(init_st.has_value()) << init_st.error();
  EXPECT_EQ((*init_st)["state"], "idle");
  EXPECT_TRUE((*init_st)["has_slot_clock"].get<bool>());

  const auto sched_resp = sched_cmd.execute(nlohmann::json{
      {"cell_index", 0},
      {"target_dl_arfcn", 636000},
      {"lead_frames", 10},
      {"hop_sequence_id", 1},
  });
  ASSERT_TRUE(sched_resp.has_value()) << sched_resp.error();
  EXPECT_EQ((*sched_resp)["state"], "announced");
  const unsigned slots_to_run = (*sched_resp)["slots_remaining"].get<unsigned>();
  ASSERT_GT(slots_to_run, 0U);

  for (unsigned i = 0U; i != slots_to_run; ++i) {
    sim.run_slot();
  }

  const auto final_st = status_cmd.execute(nlohmann::json{{"cell_index", 0}});
  ASSERT_TRUE(final_st.has_value()) << final_st.error();
  EXPECT_EQ((*final_st)["state"], "completed");
  EXPECT_EQ((*final_st)["active_dl_arfcn"], 636000);
  EXPECT_EQ((*final_st)["total_hops_completed"], 1);
}
