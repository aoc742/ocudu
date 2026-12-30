// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "apps/services/remote_control/remote_command_dispatcher.h"
#include "apps/services/watchdog/defense_health_remote_command.h"
#include "apps/services/watchdog/defense_watchdog.h"
#include "apps/services/watchdog/defense_watchdog_appconfig.h"
#include "apps/services/watchdog/defense_watchdog_appconfig_cli11_schema.h"
#include "apps/services/watchdog/defense_watchdog_appconfig_yaml_writer.h"
#include <chrono>
#include <cstring>
#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <string>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#include <vector>

using namespace ocudu;
using namespace app_services;

namespace {

class defense_watchdog_test : public ::testing::Test
{
protected:
  defense_watchdog_config make_default_cfg()
  {
    defense_watchdog_config cfg;
    cfg.node_id                               = "tactical-du-01";
    cfg.late_tx_window                        = std::chrono::milliseconds(1000);
    cfg.degraded_late_tx_deadlines_per_period = 3;
    cfg.max_late_tx_deadlines_per_period      = 10;
    cfg.degraded_executor_stall               = std::chrono::milliseconds(500);
    cfg.max_executor_stall                    = std::chrono::milliseconds(2000);
    cfg.escalation_hysteresis_count           = 1;
    cfg.recovery_hysteresis_count             = 3;
    return cfg;
  }

  std::chrono::steady_clock::time_point steady_now{std::chrono::seconds(1000)};
  std::chrono::system_clock::time_point sys_now{std::chrono::milliseconds(1735531200000LL)};
};

} // namespace

TEST_F(defense_watchdog_test, late_tx_deadlines_transition_and_hysteresis_recovery)
{
  std::vector<nlohmann::json> alarms;
  defense_watchdog            wd(
      make_default_cfg(),
      [&](std::string_view json_str) { alarms.push_back(nlohmann::json::parse(json_str)); },
      [&]() { return steady_now; },
      [&]() { return sys_now; });

  EXPECT_EQ(wd.evaluate(), watchdog_health_state::healthy);
  EXPECT_TRUE(alarms.empty());

  // 3 late TX deadlines -> degraded.
  wd.record_late_tx_deadline(3);
  EXPECT_EQ(wd.evaluate(), watchdog_health_state::degraded);
  ASSERT_EQ(alarms.size(), 1U);
  EXPECT_EQ(alarms.back()["event"], "watchdog_alarm");
  EXPECT_EQ(alarms.back()["severity"], "warning");
  EXPECT_EQ(alarms.back()["component"], "late_tx");
  EXPECT_EQ(alarms.back()["state"], "active");

  // 7 more within window (total 10) -> critical.
  wd.record_late_tx_deadline(7);
  EXPECT_EQ(wd.evaluate(), watchdog_health_state::critical);
  ASSERT_EQ(alarms.size(), 2U);
  EXPECT_EQ(alarms.back()["severity"], "critical");
  EXPECT_EQ(alarms.back()["component"], "late_tx");

  // Advance past late_tx_window; recovery hysteresis requires 3 consecutive healthy evaluations.
  steady_now += std::chrono::milliseconds(1200);
  EXPECT_EQ(wd.evaluate(), watchdog_health_state::critical);
  EXPECT_EQ(wd.evaluate(), watchdog_health_state::critical);
  EXPECT_EQ(wd.evaluate(), watchdog_health_state::healthy);

  ASSERT_EQ(alarms.size(), 3U);
  EXPECT_EQ(alarms.back()["severity"], "info");
  EXPECT_EQ(alarms.back()["component"], "late_tx");
  EXPECT_EQ(alarms.back()["state"], "cleared");

  const watchdog_health_snapshot snap = wd.get_snapshot();
  EXPECT_EQ(snap.aggregate_state, watchdog_health_state::healthy);
  EXPECT_TRUE(snap.active_alarms.empty());
  EXPECT_EQ(snap.total_late_tx_deadlines, 10U);
  EXPECT_EQ(snap.late_tx_in_window, 0U);
}

TEST_F(defense_watchdog_test, link_health_transitions_and_recovery_hook_invocation)
{
  std::vector<nlohmann::json> alarms;
  std::vector<std::string>    recovered_components;

  defense_watchdog wd(
      make_default_cfg(),
      [&](std::string_view json_str) { alarms.push_back(nlohmann::json::parse(json_str)); },
      [&]() { return steady_now; },
      [&]() { return sys_now; });

  wd.register_recovery_hook("f1_du", [&](std::string_view comp, std::string_view) {
    recovered_components.emplace_back(comp);
  });

  wd.report_link_state(watchdog_link_id::n2_amf, watchdog_link_status::up);
  wd.report_link_state(watchdog_link_id::e1_cu_up, watchdog_link_status::up);
  wd.report_link_state(watchdog_link_id::f1_du, watchdog_link_status::up);
  wd.report_link_state(watchdog_link_id::ofh_ru, watchdog_link_status::up);
  EXPECT_EQ(wd.evaluate(), watchdog_health_state::healthy);

  // Degraded OFH RU link -> aggregate degraded.
  wd.report_link_state(watchdog_link_id::ofh_ru, watchdog_link_status::degraded, "PTP sync jitter high");
  EXPECT_EQ(wd.evaluate(), watchdog_health_state::degraded);
  EXPECT_TRUE(recovered_components.empty());

  // F1 DU link down -> aggregate critical and triggers recovery callback once.
  wd.report_link_state(watchdog_link_id::f1_du, watchdog_link_status::down, "SCTP association lost");
  EXPECT_EQ(wd.evaluate(), watchdog_health_state::critical);
  ASSERT_EQ(recovered_components.size(), 1U);
  EXPECT_EQ(recovered_components[0], "f1_du");

  // Re-evaluating while still down does not re-trigger recovery.
  EXPECT_EQ(wd.evaluate(), watchdog_health_state::critical);
  EXPECT_EQ(recovered_components.size(), 1U);

  // Recover both links; hysteresis clears after 3 evaluations.
  wd.report_link_state(watchdog_link_id::f1_du, watchdog_link_status::up, "SCTP restored");
  wd.report_link_state(watchdog_link_id::ofh_ru, watchdog_link_status::up, "PTP locked");
  wd.evaluate();
  wd.evaluate();
  EXPECT_EQ(wd.evaluate(), watchdog_health_state::healthy);

  const watchdog_health_snapshot snap = wd.get_snapshot();
  EXPECT_EQ(snap.total_recovery_invocations, 1U);
  EXPECT_TRUE(snap.active_alarms.empty());
}

TEST_F(defense_watchdog_test, executor_stall_detection_and_recovery)
{
  std::vector<nlohmann::json> alarms;
  defense_watchdog            wd(
      make_default_cfg(),
      [&](std::string_view json_str) { alarms.push_back(nlohmann::json::parse(json_str)); },
      [&]() { return steady_now; },
      [&]() { return sys_now; });

  wd.record_executor_heartbeat("phy_ul");
  EXPECT_EQ(wd.evaluate(), watchdog_health_state::healthy);

  // Stall 600ms -> degraded.
  steady_now += std::chrono::milliseconds(600);
  EXPECT_EQ(wd.evaluate(), watchdog_health_state::degraded);

  // Stall 2100ms total -> critical.
  steady_now += std::chrono::milliseconds(1500);
  EXPECT_EQ(wd.evaluate(), watchdog_health_state::critical);

  // Heartbeat resumes; clears after 3 consecutive healthy evaluations.
  wd.record_executor_heartbeat("phy_ul");
  wd.evaluate();
  wd.evaluate();
  EXPECT_EQ(wd.evaluate(), watchdog_health_state::healthy);
}

TEST_F(defense_watchdog_test, systemd_notify_formatting_and_datagram_delivery)
{
  const std::string sock_path = "/tmp/ocudu_defense_watchdog_test_" + std::to_string(::getpid()) + ".sock";
  ::unlink(sock_path.c_str());

  const int rx_fd = ::socket(AF_UNIX, SOCK_DGRAM, 0);
  ASSERT_GE(rx_fd, 0);

  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  std::strncpy(addr.sun_path, sock_path.c_str(), sizeof(addr.sun_path) - 1U);
  ASSERT_EQ(::bind(rx_fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)), 0);

  defense_watchdog_config cfg = make_default_cfg();
  cfg.enable_systemd_notify   = true;
  cfg.systemd_notify_socket   = sock_path;

  defense_watchdog wd(cfg, nullptr, [&]() { return steady_now; }, [&]() { return sys_now; });
  EXPECT_EQ(wd.evaluate(), watchdog_health_state::healthy);

  char          buf[512]{};
  const ssize_t n_healthy = ::recv(rx_fd, buf, sizeof(buf) - 1U, MSG_DONTWAIT);
  ASSERT_GT(n_healthy, 0);
  const std::string healthy_msg(buf, static_cast<std::size_t>(n_healthy));
  EXPECT_NE(healthy_msg.find("WATCHDOG=1\n"), std::string::npos);
  EXPECT_NE(healthy_msg.find("STATUS=tactical-du-01 state=healthy"), std::string::npos);

  // Transition to critical: WATCHDOG=1 keepalive is withheld while STATUS reports critical.
  wd.report_link_state(watchdog_link_id::n2_amf, watchdog_link_status::down, "N2 AMF down");
  EXPECT_EQ(wd.evaluate(), watchdog_health_state::critical);

  std::memset(buf, 0, sizeof(buf));
  const ssize_t n_crit = ::recv(rx_fd, buf, sizeof(buf) - 1U, MSG_DONTWAIT);
  ASSERT_GT(n_crit, 0);
  const std::string crit_msg(buf, static_cast<std::size_t>(n_crit));
  EXPECT_EQ(crit_msg.find("WATCHDOG=1"), std::string::npos);
  EXPECT_NE(crit_msg.find("STATUS=tactical-du-01 state=critical active_alarms=1"), std::string::npos);

  ::close(rx_fd);
  ::unlink(sock_path.c_str());
}

TEST_F(defense_watchdog_test, defense_health_remote_command_returns_snapshot_with_rbac_viewer)
{
  defense_watchdog wd(make_default_cfg(), nullptr, [&]() { return steady_now; }, [&]() { return sys_now; });
  wd.record_executor_heartbeat("main");
  wd.report_link_state(watchdog_link_id::n2_amf, watchdog_link_status::up);
  wd.report_link_state(watchdog_link_id::f1_du, watchdog_link_status::down, "F1 link timeout");
  steady_now += std::chrono::milliseconds(250);

  remote_control_security_config sec;
  sec.auth_enabled = true;
  sec.credentials  = {
      {"tak-monitor", remote_control_role::viewer, "viewer-secret-tok", ""},
  };

  remote_command_dispatcher dispatcher(sec);
  dispatcher.add_command(std::make_unique<defense_health_remote_command>(wd));

  // Unauthenticated request denied.
  EXPECT_TRUE(nlohmann::json::parse(dispatcher.handle_request(R"({"cmd":"defense_health"})")).contains("error"));

  // Authenticated viewer request with refresh=true evaluates probes and returns complete JSON snapshot.
  const nlohmann::json req = {
      {"cmd", "defense_health"},
      {"auth_token", "viewer-secret-tok"},
      {"refresh", true},
  };
  const nlohmann::json resp = nlohmann::json::parse(dispatcher.handle_request(req.dump()));
  ASSERT_FALSE(resp.contains("error")) << resp.dump();
  EXPECT_EQ(resp["cmd"], "defense_health");

  const auto& result = resp["result"];
  EXPECT_EQ(result["node_id"], "tactical-du-01");
  EXPECT_EQ(result["state"], "critical");
  EXPECT_EQ(result["uptime_ms"], 250);
  EXPECT_EQ(result["components"]["links"]["n2_amf"]["status"], "up");
  EXPECT_EQ(result["components"]["links"]["f1_du"]["status"], "down");
  EXPECT_EQ(result["components"]["links"]["f1_du"]["state"], "critical");
  ASSERT_EQ(result["active_alarms"].size(), 1U);
  EXPECT_EQ(result["active_alarms"][0]["component"], "f1_du");
  EXPECT_EQ(result["active_alarms"][0]["severity"], "critical");
  EXPECT_EQ(result["counters"]["evaluations"], 1U);
  EXPECT_EQ(result["counters"]["alarms_raised"], 1U);
}

TEST_F(defense_watchdog_test, cli11_schema_and_yaml_writer_toggle_roundtrip)
{
  defense_watchdog_appconfig cfg;
  EXPECT_FALSE(cfg.enabled);

  CLI::App app{"watchdog_test"};
  configure_cli11_with_defense_watchdog_appconfig_schema(app, cfg);
  app.parse("watchdog --enabled true --node_id convoy-alpha-du --late_tx_window_ms 2000 "
            "--max_late_tx_deadlines_per_period 30 --enable_systemd_notify true");

  EXPECT_TRUE(cfg.enabled);
  EXPECT_EQ(cfg.node_id, "convoy-alpha-du");
  EXPECT_EQ(cfg.late_tx_window_ms, 2000U);
  EXPECT_EQ(cfg.max_late_tx_deadlines_per_period, 30U);
  EXPECT_TRUE(cfg.enable_systemd_notify);

  const defense_watchdog_config runtime_cfg = cfg.to_watchdog_config();
  EXPECT_EQ(runtime_cfg.node_id, "convoy-alpha-du");
  EXPECT_EQ(runtime_cfg.late_tx_window.count(), 2000);
  EXPECT_EQ(runtime_cfg.max_late_tx_deadlines_per_period, 30U);

  YAML::Node root;
  fill_defense_watchdog_config_in_yaml_schema(root, cfg);
  EXPECT_TRUE(root["watchdog"]["enabled"].as<bool>());
  EXPECT_EQ(root["watchdog"]["node_id"].as<std::string>(), "convoy-alpha-du");
  EXPECT_EQ(root["watchdog"]["late_tx_window_ms"].as<unsigned>(), 2000U);
}
