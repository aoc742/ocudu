// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "apps/units/flexible_o_du/o_du_high/du_high/commands/defense_emcon_remote_commands.h"
#include "lib/mac/mac_sched/rlf_detector.h"
#include "lib/phy/lower/lower_phy_baseband_processor.h"
#include "lib/ru/sdr/lower_phy/lower_phy_sector.h"
#include "lib/ru/sdr/ru_controller_sdr_impl.h"
#include "lib/scheduler/common_scheduling/sib1_scheduler.h"
#include "lib/scheduler/common_scheduling/ssb_scheduler.h"
#include "lib/scheduler/config/cell_configuration.h"
#include "lib/scheduler/defense/emcon_controller.h"
#include "lib/scheduler/pdcch_scheduling/pdcch_resource_allocator_impl.h"
#include "lib/scheduler/support/pucch_power_controller.h"
#include "lib/scheduler/support/pusch_power_controller.h"
#include "tests/test_doubles/scheduler/cell_config_builder_profiles.h"
#include "tests/test_doubles/scheduler/scheduler_config_helper.h"
#include "tests/unittests/gateways/baseband/baseband_gateway_test_doubles.h"
#include "tests/unittests/scheduler/test_utils/config_generators.h"
#include "tests/unittests/scheduler/test_utils/sched_custom_test_bench.h"
#include "task_executor_test_doubles.h"
#include "ocudu/ocudulog/ocudulog.h"
#include "ocudu/phy/lower/lower_phy.h"
#include "ocudu/phy/lower/lower_phy_controller.h"
#include "ocudu/phy/lower/lower_phy_timing_notifier.h"
#include "ocudu/ran/power_control/tpc_mapping.h"
#include "ocudu/ru/rf_frontend_blanking.h"
#include "ocudu/ru/ru_controller.h"
#include "ocudu/scheduler/config/scheduler_expert_config_factory.h"
#include "ocudu/scheduler/scheduler_factory.h"
#include "ocudu/support/executors/manual_task_worker.h"
#include <atomic>
#include <chrono>
#include <gtest/gtest.h>
#include <map>
#include <nlohmann/json.hpp>
#include <set>
#include <thread>
#include <vector>

using namespace ocudu;

namespace {

// ---------------------------------------------------------------------------
// Test doubles for DEF-EW-001 (Lower PHY, RF blanking, RU EMCON, RLF) & DEF-EW-003 (RU Gain)
// ---------------------------------------------------------------------------

class recording_ru_emcon_controller final : public ru_emcon_controller
{
public:
  bool set_emcon_tx_mute(bool mute) override
  {
    muted.store(mute, std::memory_order_release);
    mute_calls.push_back(mute);
    return true;
  }

  bool     is_emcon_tx_muted() const override { return muted.load(std::memory_order_acquire); }
  uint64_t get_emcon_muted_tx_slots() const override { return muted_slots; }

  std::atomic<bool> muted{false};
  uint64_t          muted_slots = 0;
  std::vector<bool> mute_calls;
};

class recording_ru_gain_controller final : public ru_gain_controller
{
public:
  bool set_tx_gain(unsigned port_id, double gain_dB) override
  {
    tx_gains[port_id] = gain_dB;
    ++set_tx_gain_calls;
    return true;
  }

  bool set_rx_gain(unsigned port_id, double gain_dB) override
  {
    rx_gains[port_id] = gain_dB;
    return true;
  }

  std::map<unsigned, double> tx_gains;
  std::map<unsigned, double> rx_gains;
  unsigned                   set_tx_gain_calls = 0;
};

class active_dl_processor_double final : public downlink_processor_baseband
{
public:
  explicit active_dl_processor_double(unsigned nof_ports_, unsigned nof_samples_per_slot_) :
    pool(8, nof_ports_, nof_samples_per_slot_)
  {
  }

  processing_result process(baseband_gateway_timestamp timestamp) override
  {
    ++process_calls;
    timestamps.push_back(timestamp);
    processing_result res;
    res.buffer = pool.get();
    ocudu_assert(res.buffer, "Buffer pool exhausted");
    res.metadata.is_empty = false;
    res.metadata.ts       = timestamp;
    for (unsigned ch = 0; ch != res.buffer->get_nof_channels(); ++ch) {
      span<ci16_t> samples = res.buffer->get_writer().get_channel_buffer(ch);
      std::fill(samples.begin(), samples.end(), ci16_t{1234, -567});
    }
    return res;
  }

  baseband_gateway_buffer_pool            pool;
  unsigned                                process_calls = 0;
  std::vector<baseband_gateway_timestamp> timestamps;
};

class counting_ul_processor_double final : public uplink_processor_baseband
{
public:
  void process(baseband_gateway_buffer_ptr buffer, baseband_gateway_timestamp timestamp) override
  {
    (void)buffer;
    ++process_calls;
    timestamps.push_back(timestamp);
  }

  unsigned                                process_calls = 0;
  std::vector<baseband_gateway_timestamp> timestamps;
};

class recording_rf_blanking_controller final : public rf_frontend_blanking_controller
{
public:
  bool set_duplex_mode(rf_duplex_mode mode) noexcept override
  {
    current.store(mode, std::memory_order_release);
    return true;
  }

  rf_duplex_mode current_mode() const noexcept override { return current.load(std::memory_order_acquire); }

  bool on_symbol_state(slot_point slot, uint8_t symbol_idx, rf_duplex_mode mode) noexcept override
  {
    history.push_back(mode);
    return rf_frontend_blanking_controller::on_symbol_state(slot, symbol_idx, mode);
  }

  std::atomic<rf_duplex_mode> current{rf_duplex_mode::guard_blanked};
  std::vector<rf_duplex_mode> history;
};

class dummy_lower_phy_controller final : public lower_phy_controller
{
public:
  void     start(baseband_gateway_timestamp, baseband_gateway_timestamp) override {}
  void     request_stop() override {}
  void     wait_stop() override {}
  void     set_emcon_tx_mute(bool mute) override { muted = mute; }
  bool     is_emcon_tx_muted() const override { return muted; }
  uint64_t get_emcon_muted_tx_slots() const override { return muted_slots; }

  bool     muted       = false;
  uint64_t muted_slots = 0;
};

class dummy_lower_phy final : public lower_phy
{
public:
  lower_phy_controller&                get_controller() override { return ctrl; }
  lower_phy_uplink_request_handler&    get_uplink_request_handler() override { ocudu_terminate("unused"); }
  lower_phy_downlink_handler&          get_downlink_handler() override { ocudu_terminate("unused"); }
  lower_phy_cfo_controller&            get_tx_cfo_control() override { ocudu_terminate("unused"); }
  lower_phy_cfo_controller&            get_rx_cfo_control() override { ocudu_terminate("unused"); }
  lower_phy_center_freq_controller&    get_tx_center_freq_control() override { ocudu_terminate("unused"); }
  lower_phy_center_freq_controller&    get_rx_center_freq_control() override { ocudu_terminate("unused"); }
  lower_phy_tx_time_offset_controller& get_tx_time_offset_control() override { ocudu_terminate("unused"); }

  dummy_lower_phy_controller ctrl;
};

class dummy_timing_notifier final : public lower_phy_timing_notifier
{
public:
  void on_tti_boundary(const lower_phy_timing_context&) override {}
  void on_ul_half_slot_boundary(const lower_phy_timing_context&) override {}
  void on_ul_full_slot_boundary(const lower_phy_timing_context&) override {}
};

class counting_rlf_notifier final : public mac_ue_radio_link_notifier
{
public:
  void on_rlf_detected(mac_rlf_cause) override { ++rlf_count; }
  void on_crnti_ce_received() override { ++crnti_count; }

  unsigned rlf_count   = 0;
  unsigned crnti_count = 0;
};

class dummy_sched_config_notifier final : public sched_configuration_notifier
{
public:
  void on_ue_config_complete(du_ue_index_t, bool) override { ++ue_cfg_complete; }
  void on_ue_deletion_completed(du_ue_index_t) override { ++ue_del_complete; }

  unsigned ue_cfg_complete = 0;
  unsigned ue_del_complete = 0;
};

/// Helper building a standard TDD n78 20 MHz 30 kHz cell configuration for SSB/SIB1 LPI tests.
sched_cell_configuration_request_message make_tdd_cell_cfg(ssb_periodicity ssb_period, uint64_t ssb_bitmap_val)
{
  cell_config_builder_params params{};
  params.scs_common               = subcarrier_spacing::kHz30;
  params.dl_carrier.carrier_bw    = bs_channel_bandwidth::MHz20;
  params.dl_carrier.arfcn_f_ref   = 632628;
  params.dl_carrier.band          = nr_band::n78;
  sched_cell_configuration_request_message msg =
      sched_config_helper::make_default_sched_cell_configuration_request(params);
  msg.ran.ssb_cfg.ssb_period = ssb_period;
  msg.ran.ssb_cfg.ssb_beams  = ssb_beam_mapping(ssb_bitmap_t(ssb_bitmap_val, 8U));
  return msg;
}

} // namespace

// ===========================================================================
// DEF-EW-001: Instant EMCON — Zero-Emission RF Silence & Resume with Holdover
// ===========================================================================

TEST(DefenseEmconLpiTest, DefEw001_EmconControllerTransitionsAndHoldover)
{
  emcon_controller             ctrl;
  recording_ru_emcon_controller ru_emcon;
  ctrl.attach_ru_controllers(&ru_emcon, nullptr, 50.0, 2);

  // Deterministic monotonic clock starting at t = 100 s.
  constexpr uint64_t t0_ns = 100ULL * 1000000000ULL;
  ctrl.set_test_clock_ns(t0_ns);

  // Initial state is active and unmuted.
  EXPECT_EQ(ctrl.get_emcon_mode(), emcon_mode::active);
  EXPECT_FALSE(ctrl.is_rx_only_silent());
  EXPECT_FALSE(ctrl.is_holdover_active());
  EXPECT_FALSE(ru_emcon.is_emcon_tx_muted());

  // Invalid negative or excessive holdover is rejected without changing state.
  EXPECT_FALSE(ctrl.set_emcon_mode(emcon_mode::rx_only_silent, std::chrono::milliseconds{-1}));
  EXPECT_FALSE(ctrl.set_emcon_mode(emcon_mode::rx_only_silent, std::chrono::milliseconds{4000000}));
  EXPECT_EQ(ctrl.get_emcon_mode(), emcon_mode::active);

  // Enter rx_only_silent with 30 s holdover.
  ASSERT_TRUE(ctrl.set_emcon_mode(emcon_mode::rx_only_silent, std::chrono::milliseconds{30000}));
  EXPECT_EQ(ctrl.get_emcon_mode(), emcon_mode::rx_only_silent);
  EXPECT_TRUE(ctrl.is_rx_only_silent());
  EXPECT_TRUE(ru_emcon.is_emcon_tx_muted());
  EXPECT_EQ(ctrl.get_last_transition_ns(), t0_ns);

  // At t0 + 10 s: holdover is active, not expired.
  ctrl.set_test_clock_ns(t0_ns + 10ULL * 1000000000ULL);
  auto st = ctrl.get_status();
  EXPECT_TRUE(st.tx_muted);
  EXPECT_EQ(st.mode_transitions, 1U);
  EXPECT_EQ(st.holdover_configured, std::chrono::milliseconds{30000});
  EXPECT_EQ(st.holdover_elapsed, std::chrono::milliseconds{10000});
  EXPECT_TRUE(st.holdover_active);
  EXPECT_FALSE(st.holdover_expired);

  // At t0 + 30 s: holdover has expired.
  ctrl.set_test_clock_ns(t0_ns + 30ULL * 1000000000ULL);
  st = ctrl.get_status();
  EXPECT_FALSE(st.holdover_active);
  EXPECT_TRUE(st.holdover_expired);

  // Transition to tx_minimal_beacon unmutes RF TX and clears holdover timer.
  ASSERT_TRUE(ctrl.set_emcon_mode(emcon_mode::tx_minimal_beacon));
  EXPECT_FALSE(ctrl.is_rx_only_silent());
  EXPECT_TRUE(ctrl.is_minimal_beacon());
  EXPECT_FALSE(ru_emcon.is_emcon_tx_muted());
  EXPECT_FALSE(ctrl.is_holdover_active());

  // Resume active posture.
  ASSERT_TRUE(ctrl.set_emcon_mode(emcon_mode::active));
  EXPECT_EQ(ctrl.get_emcon_mode(), emcon_mode::active);
  EXPECT_EQ(ctrl.get_status().mode_transitions, 3U);
}

TEST(DefenseEmconLpiTest, DefEw001_LowerPhyBasebandProcessorZeroEmissionTxMute)
{
  const subcarrier_spacing scs                  = subcarrier_spacing::kHz30;
  const sampling_rate      srate                = sampling_rate::from_MHz(23.04);
  const unsigned           nof_samples_per_slot = srate.to_kHz() / pow2(to_numerology_value(scs));
  const unsigned           nof_ports            = 2;

  baseband_gateway_spy                    bb_gateway;
  manual_task_worker_always_enqueue_tasks rx_exec(1);
  manual_task_worker_always_enqueue_tasks tx_exec(1);
  manual_task_worker_always_enqueue_tasks ul_exec(16);
  active_dl_processor_double              dl_bb(nof_ports, nof_samples_per_slot);
  counting_ul_processor_double            ul_bb;
  recording_rf_blanking_controller        blanking;

  lower_phy_baseband_processor_configuration cfg = {
      .srate                  = srate,
      .scs                    = scs,
      .nof_tx_ports           = nof_ports,
      .nof_rx_ports           = 1,
      .tx_time_offset         = 0,
      .rx_to_tx_max_delay     = 2 * nof_samples_per_slot,
      .rx_buffer_size         = nof_samples_per_slot,
      .nof_rx_buffers         = 24,
      .system_time_throttling = 0.0f,
      .stop_nof_slots         = 2};

  lower_phy_baseband_processor_dependencies deps = {
      .rx_task_executor = rx_exec,
      .tx_task_executor = tx_exec,
      .ul_task_executor = ul_exec,
      .receiver         = bb_gateway.get_receiver(),
      .transmitter      = bb_gateway.get_transmitter(),
      .ul_bb_proc       = ul_bb,
      .dl_bb_proc       = dl_bb};

  lower_phy_baseband_processor bb_proc(cfg, deps);
  bb_proc.set_rf_frontend_blanking_controller(&blanking);

  const baseband_gateway_timestamp init_time = 100000ULL;
  bb_gateway.set_receiver_current_timestamp(init_time);
  bb_proc.start(init_time, init_time);

  auto pump_slots = [&](unsigned count) {
    for (unsigned i = 0; i != count; ++i) {
      ASSERT_TRUE(rx_exec.try_run_next());
      ul_exec.run_pending_tasks();
      ASSERT_TRUE(tx_exec.try_run_next());
    }
  };

  // Phase 1: Normal active operation (4 slots) -> non-zero IQ, is_empty == false, tx_active.
  pump_slots(4);
  ASSERT_EQ(bb_gateway.get_transmit_entries().size(), 4U);
  for (unsigned i = 0; i != 4; ++i) {
    const auto& tx = bb_gateway.get_transmit_entries()[i];
    EXPECT_FALSE(tx.metadata.is_empty);
    EXPECT_EQ(tx.data.get_channel_buffer(0)[0], (ci16_t{1234, -567}));
  }
  EXPECT_EQ(blanking.current_mode(), rf_duplex_mode::tx_active);
  EXPECT_EQ(bb_proc.get_emcon_muted_tx_slots(), 0U);
  const unsigned ul_before_mute = ul_bb.process_calls;
  const unsigned dl_before_mute = dl_bb.process_calls;

  // Phase 2: Engage EMCON TX mute (6 slots) -> ALL IQ samples zeroed, is_empty == true, rx_active.
  bb_proc.set_emcon_tx_mute(true);
  EXPECT_TRUE(bb_proc.is_emcon_tx_muted());
  pump_slots(6);

  ASSERT_EQ(bb_gateway.get_transmit_entries().size(), 10U);
  for (unsigned i = 4; i != 10; ++i) {
    const auto& tx = bb_gateway.get_transmit_entries()[i];
    EXPECT_TRUE(tx.metadata.is_empty) << "Muted TX slot " << i << " must be marked is_empty";
    for (unsigned ch = 0; ch != tx.data.get_nof_channels(); ++ch) {
      span<const ci16_t> samples = tx.data.get_channel_buffer(ch);
      for (const ci16_t s : samples) {
        ASSERT_EQ(s, (ci16_t{0, 0})) << "Non-zero RF emission detected during EMCON TX mute";
      }
    }
  }
  EXPECT_EQ(blanking.current_mode(), rf_duplex_mode::rx_active);
  EXPECT_EQ(bb_proc.get_emcon_muted_tx_slots(), 6U);
  // Verify UL passive sensing and DL baseband slot timing cadence continued uninterrupted during silence.
  EXPECT_EQ(ul_bb.process_calls, ul_before_mute + 6U);
  EXPECT_EQ(dl_bb.process_calls, dl_before_mute + 6U);

  // Phase 3: Disengage EMCON TX mute (4 slots) -> normal TX and tx_active resume immediately.
  bb_proc.set_emcon_tx_mute(false);
  EXPECT_FALSE(bb_proc.is_emcon_tx_muted());
  pump_slots(4);

  ASSERT_EQ(bb_gateway.get_transmit_entries().size(), 14U);
  for (unsigned i = 10; i != 14; ++i) {
    const auto& tx = bb_gateway.get_transmit_entries()[i];
    EXPECT_FALSE(tx.metadata.is_empty);
    EXPECT_EQ(tx.data.get_channel_buffer(0)[0], (ci16_t{1234, -567}));
  }
  EXPECT_EQ(blanking.current_mode(), rf_duplex_mode::tx_active);
  EXPECT_EQ(bb_proc.get_emcon_muted_tx_slots(), 6U);

  // Cleanly stop baseband processor.
  std::atomic<bool> stop_started{false};
  std::thread       stopper([&]() {
    stop_started = true;
    bb_proc.stop();
  });
  while (!stop_started.load()) {
    std::this_thread::sleep_for(std::chrono::milliseconds(1));
  }
  bool rx_ran = false;
  bool tx_ran = false;
  do {
    rx_ran = rx_exec.try_run_next();
    tx_ran = tx_exec.try_run_next();
    ul_exec.run_pending_tasks();
    std::this_thread::yield();
  } while (rx_ran || tx_ran);
  stopper.join();
}

TEST(DefenseEmconLpiTest, DefEw001_RuEmconControllerForwardsToAllSectors)
{
  // Empty controller rejects mute requests safely.
  ru_emcon_controller_sdr_impl empty_ctrl;
  EXPECT_FALSE(empty_ctrl.set_emcon_tx_mute(true));
  EXPECT_FALSE(empty_ctrl.is_emcon_tx_muted());
  EXPECT_EQ(empty_ctrl.get_emcon_muted_tx_slots(), 0U);

  // Multi-sector forwarding across 2 sectors.
  dummy_timing_notifier timing_notif;
  lower_phy_sector      sector0(&timing_notif);
  lower_phy_sector      sector1(&timing_notif);
  auto                  phy0     = std::make_unique<dummy_lower_phy>();
  auto                  phy1     = std::make_unique<dummy_lower_phy>();
  auto*                 phy0_raw = phy0.get();
  auto*                 phy1_raw = phy1.get();
  phy0_raw->ctrl.muted_slots     = 11;
  phy1_raw->ctrl.muted_slots     = 19;
  sector0.set_lower_phy(std::move(phy0));
  sector1.set_lower_phy(std::move(phy1));

  ru_emcon_controller_sdr_impl ru_ctrl({&sector0, &sector1});
  ASSERT_TRUE(ru_ctrl.set_emcon_tx_mute(true));
  EXPECT_TRUE(phy0_raw->ctrl.is_emcon_tx_muted());
  EXPECT_TRUE(phy1_raw->ctrl.is_emcon_tx_muted());
  EXPECT_TRUE(ru_ctrl.is_emcon_tx_muted());
  EXPECT_EQ(ru_ctrl.get_emcon_muted_tx_slots(), 30U);

  ASSERT_TRUE(ru_ctrl.set_emcon_tx_mute(false));
  EXPECT_FALSE(phy0_raw->ctrl.is_emcon_tx_muted());
  EXPECT_FALSE(phy1_raw->ctrl.is_emcon_tx_muted());
  EXPECT_FALSE(ru_ctrl.is_emcon_tx_muted());
}

TEST(DefenseEmconLpiTest, DefEw001_SchedulerSilenceAndResumePreservesUeContexts)
{
  dummy_sched_config_notifier notif;
  scheduler_expert_config     exp_cfg = config_helpers::make_default_scheduler_expert_config();
  exp_cfg.si.sib1_retx_period         = sib1_rtx_periodicity::ms20;
  auto                        sched   = create_scheduler(scheduler_config{exp_cfg, notif});
  ASSERT_NE(sched, nullptr);
  defense_emcon_handler* emcon = sched->get_emcon_handler();
  ASSERT_NE(emcon, nullptr);

  // MSB-first 8-bit ssb-PositionsInBurst: 0x80 enables SSB index 0 (DL slot 0 in TDD n78).
  auto cell_req = make_tdd_cell_cfg(ssb_periodicity::ms20, 0x80U);
  ASSERT_TRUE(sched->handle_cell_configuration_request(cell_req));
  sched->handle_cell_activation_request(to_du_cell_index(0));

  // Attach an active UE with dedicated DRB configuration and DL traffic.
  auto ue_req = sched_config_helper::create_default_sched_ue_creation_request(cell_req.ran, {LCID_MIN_DRB});
  ue_req.ue_index           = to_du_ue_index(0);
  ue_req.crnti              = to_rnti(0x4601);
  ue_req.starts_in_fallback = false;
  sched->handle_ue_creation_request(ue_req);

  slot_point_extended sl(subcarrier_spacing::kHz30, 0);
  // Process one slot so UE creation event is applied before confirming config applied.
  ASSERT_TRUE(sched->slot_indication(sl++, to_du_cell_index(0)).success());
  sched->handle_ue_config_applied(ue_req.ue_index);
  auto                push_dl_bs = [&]() {
    sched->handle_dl_buffer_state_indication(
        dl_buffer_state_indication_message{ue_req.ue_index, LCID_MIN_DRB, 4096U, sl.without_hyper_sfn()});
  };

  // Phase 1: Active mode -> SSB, SIB1, and UE DL grants are scheduled.
  unsigned active_ssbs      = 0;
  unsigned active_sib1s     = 0;
  unsigned active_ue_grants = 0;
  for (unsigned i = 0; i != 80; ++i) {
    if (i == 5 || i == 25) {
      push_dl_bs();
    }
    const auto res = sched->slot_indication(sl, to_du_cell_index(0));
    ASSERT_TRUE(res.success());
    active_ssbs += res.dl().ssb_info().size();
    active_sib1s += res.dl().sibs().size();
    active_ue_grants += res.dl().ue_grants().size();
    ++sl;
  }
  EXPECT_GT(active_ssbs, 0U);
  EXPECT_GT(active_sib1s, 0U);
  EXPECT_GT(active_ue_grants, 0U);

  // Also verify RLF detector pauses KO counting during active EMCON holdover.
  manual_task_worker    ctrl_exec(16);
  mac_expert_config     mac_cfg{.configs = {mac_expert_config::mac_expert_cell_config{.max_consecutive_dl_kos = 5,
                                                                                      .max_consecutive_ul_kos = 5,
                                                                                      .max_consecutive_csi_dtx = 5}}};
  rlf_detector          rlf(mac_cfg, ctrl_exec);
  counting_rlf_notifier rlf_notif;
  rlf.set_emcon_handler(emcon);
  rlf.add_ue(ue_req.ue_index, rlf_notif, false);

  // Phase 2: Engage EMCON rx_only_silent with 30 s holdover -> ZERO DL grants for 120 slots.
  ASSERT_TRUE(emcon->set_emcon_mode(emcon_mode::rx_only_silent, std::chrono::milliseconds{30000}));
  for (unsigned i = 0; i != 120; ++i) {
    // Feed consecutive HARQ/CRC KOs while silent; holdover must prevent RLF teardown.
    rlf.handle_ack(ue_req.ue_index, to_du_cell_index(0), false);
    rlf.handle_crc(ue_req.ue_index, to_du_cell_index(0), false);
    ctrl_exec.run_pending_tasks();

    const auto res = sched->slot_indication(sl, to_du_cell_index(0));
    ASSERT_TRUE(res.success());
    EXPECT_TRUE(res.dl().ssb_info().empty()) << "SSB leaked during EMCON silence at slot " << sl.count();
    EXPECT_TRUE(res.dl().sibs().empty()) << "SIB1 leaked during EMCON silence at slot " << sl.count();
    EXPECT_TRUE(res.dl().dl_pdcchs().empty()) << "DL PDCCH leaked during EMCON silence at slot " << sl.count();
    EXPECT_TRUE(res.dl().ul_pdcchs().empty()) << "UL PDCCH leaked during EMCON silence at slot " << sl.count();
    EXPECT_TRUE(res.dl().ue_grants().empty()) << "UE PDSCH leaked during EMCON silence at slot " << sl.count();
    EXPECT_TRUE(res.dl().csi_rs().empty()) << "CSI-RS leaked during EMCON silence at slot " << sl.count();
    EXPECT_TRUE(res.dl().rar_grants().empty()) << "RAR leaked during EMCON silence at slot " << sl.count();
    EXPECT_TRUE(res.dl().paging_grants().empty()) << "Paging leaked during EMCON silence at slot " << sl.count();
    ++sl;
  }
  EXPECT_EQ(rlf_notif.rlf_count, 0U) << "RLF must not trigger during active EMCON holdover";

  const auto silent_status = emcon->get_status();
  EXPECT_EQ(silent_status.suppressed_slots, 120U);
  EXPECT_GT(silent_status.suppressed_ssbs, 0U);
  EXPECT_GT(silent_status.suppressed_sib1s, 0U);

  // Phase 3: Resume active posture -> SSB, SIB1, and preserved UE DL grants resume cleanly with 0 UE drops.
  ASSERT_TRUE(emcon->set_emcon_mode(emcon_mode::active));
  unsigned resumed_ssbs      = 0;
  unsigned resumed_sib1s     = 0;
  unsigned resumed_ue_grants = 0;
  for (unsigned i = 0; i != 80; ++i) {
    if (i == 2 || i == 20) {
      push_dl_bs();
    }
    const auto res = sched->slot_indication(sl, to_du_cell_index(0));
    ASSERT_TRUE(res.success());
    resumed_ssbs += res.dl().ssb_info().size();
    resumed_sib1s += res.dl().sibs().size();
    resumed_ue_grants += res.dl().ue_grants().size();
    ++sl;
  }
  EXPECT_GT(resumed_ssbs, 0U);
  EXPECT_GT(resumed_sib1s, 0U);
  EXPECT_GT(resumed_ue_grants, 0U);
  EXPECT_EQ(notif.ue_del_complete, 0U);
}

// ===========================================================================
// DEF-EW-002: LPI/LPD Reduced-Duty-Cycle SSB, On-Demand SIB1 & Beam Masking
// ===========================================================================

TEST(DefenseEmconLpiTest, DefEw002_LpiSsbDutyCycleReductionAndBeamMask)
{
  // Cell configured with 20 ms SSB period and 4 active beams (MSB-first bits 0..3 -> 0xF0 for L_max=8).
  auto                                    msg          = make_tdd_cell_cfg(ssb_periodicity::ms20, 0xF0U);
  scheduler_expert_config                 exp_cfg      = config_helpers::make_default_scheduler_expert_config();
  test_helpers::test_sched_config_manager cfg_mng(exp_cfg);
  const cell_configuration*               cell_cfg_ptr = cfg_mng.add_cell(msg);
  ASSERT_NE(cell_cfg_ptr, nullptr);
  const cell_configuration& cell_cfg = *cell_cfg_ptr;
  emcon_controller          emcon;
  ssb_scheduler             ssb_sched(cell_cfg, &emcon);
  cell_resource_allocator   res_grid(cell_cfg);

  // Helper to scan exactly 160 ms (320 slots at 30 kHz SCS) using schedule_ssb per slot.
  auto scan_160ms = [&]() {
    res_grid.stop();
    unsigned          total_ssbs = 0;
    std::set<uint8_t> beam_ids;
    slot_point        sl(subcarrier_spacing::kHz30, 0);
    for (unsigned i = 0; i != 320; ++i) {
      res_grid.slot_indication(sl);
      ssb_sched.schedule_ssb(res_grid[0]);
      const auto ssb_list = res_grid[0].result_reader().dl().ssb_info();
      total_ssbs += ssb_list.size();
      for (const auto& ssb : ssb_list) {
        beam_ids.insert(ssb.ssb_index);
      }
      ++sl;
    }
    return std::make_pair(total_ssbs, beam_ids);
  };

  // Baseline: 20 ms period, 4 beams -> 8 bursts x 4 beams = 32 SSBs per 160 ms.
  auto [base_cnt, base_beams] = scan_160ms();
  EXPECT_EQ(base_cnt, 32U);
  EXPECT_EQ(base_beams, (std::set<uint8_t>{0, 1, 2, 3}));

  // LPI periodicity override 20 ms -> 160 ms (8x duty-cycle reduction): 1 burst x 4 beams = 4 SSBs.
  lpi_broadcast_config lpi_cfg;
  lpi_cfg.ssb_period_override = std::chrono::milliseconds{160};
  ASSERT_TRUE(emcon.apply_lpi_config(lpi_cfg));
  auto [lpi_cnt, lpi_beams] = scan_160ms();
  EXPECT_EQ(lpi_cnt, 4U);
  EXPECT_EQ(lpi_beams, (std::set<uint8_t>{0, 1, 2, 3}));

  // Tactical beam mask restricting transmission to beam 0 only (mask = 0x1) -> 1 SSB per 160 ms (32x reduction).
  lpi_cfg                     = {};
  lpi_cfg.ssb_beam_mask       = 0x1ULL;
  ASSERT_TRUE(emcon.apply_lpi_config(lpi_cfg));
  auto [beam0_cnt, beam0_set] = scan_160ms();
  EXPECT_EQ(beam0_cnt, 1U);
  EXPECT_EQ(beam0_set, (std::set<uint8_t>{0}));

  // Tactical beam mask restricting transmission to beams 0 and 2 (mask = 0x5) -> 2 SSBs per 160 ms.
  lpi_cfg               = {};
  lpi_cfg.ssb_beam_mask = 0x5ULL;
  ASSERT_TRUE(emcon.apply_lpi_config(lpi_cfg));
  auto [beam02_cnt, beam02_set] = scan_160ms();
  EXPECT_EQ(beam02_cnt, 2U);
  EXPECT_EQ(beam02_set, (std::set<uint8_t>{0, 2}));

  // Zero beam mask -> 0 SSBs transmitted.
  lpi_cfg               = {};
  lpi_cfg.ssb_beam_mask = 0ULL;
  ASSERT_TRUE(emcon.apply_lpi_config(lpi_cfg));
  auto [zero_cnt, zero_set] = scan_160ms();
  EXPECT_EQ(zero_cnt, 0U);
  EXPECT_TRUE(zero_set.empty());

  // Clear overrides -> normal 20 ms / 4-beam sweep restored.
  lpi_cfg                           = {};
  lpi_cfg.clear_ssb_period_override = true;
  lpi_cfg.ssb_beam_mask             = ~uint64_t{0};
  ASSERT_TRUE(emcon.apply_lpi_config(lpi_cfg));
  auto [restored_cnt, restored_beams] = scan_160ms();
  EXPECT_EQ(restored_cnt, 32U);
  EXPECT_EQ(restored_beams, (std::set<uint8_t>{0, 1, 2, 3}));
}

TEST(DefenseEmconLpiTest, DefEw002_LpiSib1PeriodOverrideAndOnDemandGating)
{
  // MSB-first 8-bit ssb-PositionsInBurst: 0x80 enables SSB index 0.
  auto                                    msg          = make_tdd_cell_cfg(ssb_periodicity::ms20, 0x80U);
  scheduler_expert_config                 exp_cfg      = config_helpers::make_default_scheduler_expert_config();
  exp_cfg.si.sib1_retx_period                          = sib1_rtx_periodicity::ms20;
  test_helpers::test_sched_config_manager cfg_mng(exp_cfg);
  const cell_configuration*               cell_cfg_ptr = cfg_mng.add_cell(msg);
  ASSERT_NE(cell_cfg_ptr, nullptr);
  const cell_configuration&     cell_cfg = *cell_cfg_ptr;
  pdcch_resource_allocator_impl pdcch_alloc(cell_cfg);
  emcon_controller              emcon;
  sib1_scheduler                sib1_sched(cell_cfg, pdcch_alloc, units::bytes{100});
  sib1_sched.set_emcon_controller(&emcon);
  cell_resource_allocator res_grid(cell_cfg);

  auto scan_160ms_sib1 = [&]() {
    res_grid.stop();
    pdcch_alloc.stop();
    unsigned   sib1_count = 0;
    slot_point sl(subcarrier_spacing::kHz30, 0);
    for (unsigned i = 0; i != 320; ++i) {
      res_grid.slot_indication(sl);
      pdcch_alloc.slot_indication(sl);
      sib1_sched.run_slot(res_grid[0]);
      sib1_count += res_grid[0].result_reader().dl().sibs().size();
      ++sl;
    }
    return sib1_count;
  };

  // Baseline: 20 ms SIB1 retx period -> 8 SIB1 transmissions per 160 ms.
  EXPECT_EQ(scan_160ms_sib1(), 8U);

  // LPI SIB1 period override to 160 ms -> 1 SIB1 transmission per 160 ms.
  lpi_broadcast_config lpi_cfg;
  lpi_cfg.sib1_rtx_period_override = std::chrono::milliseconds{160};
  ASSERT_TRUE(emcon.apply_lpi_config(lpi_cfg));
  EXPECT_EQ(scan_160ms_sib1(), 1U);

  // Enter tx_minimal_beacon + on_demand_sib1_only -> 0 periodic SIB1 transmissions, suppressed counter increments.
  ASSERT_TRUE(emcon.set_emcon_mode(emcon_mode::tx_minimal_beacon));
  lpi_cfg                         = {};
  lpi_cfg.on_demand_sib1_only     = true;
  ASSERT_TRUE(emcon.apply_lpi_config(lpi_cfg));
  EXPECT_EQ(scan_160ms_sib1(), 0U);
  EXPECT_EQ(emcon.get_status().suppressed_sib1s, 1U);

  // Trigger a single on-demand SIB1 transmission -> exactly 1 SIB1 is scheduled over the next 160 ms.
  sib1_sched.trigger_on_demand_sib1();
  EXPECT_EQ(scan_160ms_sib1(), 1U);
  // Subsequent window without trigger remains suppressed.
  EXPECT_EQ(scan_160ms_sib1(), 0U);
}

// ===========================================================================
// DEF-EW-003: Stealth TX Power Control & Runtime Power Backoff
// ===========================================================================

class DefenseStealthPowerTest : public ::testing::Test, public sched_basic_custom_test_bench
{
protected:
  DefenseStealthPowerTest() :
    sched_basic_custom_test_bench(
        []() {
          scheduler_expert_config exp_cfg                     = config_helpers::make_default_scheduler_expert_config();
          exp_cfg.ue.ul_power_ctrl.enable_pusch_cl_pw_control = true;
          exp_cfg.ue.ul_power_ctrl.enable_pucch_cl_pw_control = true;
          exp_cfg.ue.ul_power_ctrl.target_pusch_sinr          = 15.0f;
          exp_cfg.ue.ul_power_ctrl.pucch_f0_sinr_target_dB    = 10.0f;
          exp_cfg.ue.ul_power_ctrl.pucch_f2_sinr_target_dB    = 10.0f;
          return exp_cfg;
        }(),
        cell_config_builder_params{.scs_common = subcarrier_spacing::kHz30,
                                   .dl_carrier = {.carrier_bw = bs_channel_bandwidth::MHz20, .arfcn_f_ref = 520000U}})
  {
    add_ue(cfg_mng.get_default_ue_config_request());
  }

  static cell_ph_report make_phr(int ph_db)
  {
    return cell_ph_report{.serv_cell_id = SERVING_PCELL_IDX,
                          .ph_type      = ph_field_type_t::type1,
                          .ph           = {ph_db, ph_db + 1},
                          .p_cmax       = p_cmax_dbm_range{22, 23}};
  }
};

TEST_F(DefenseStealthPowerTest, DefEw003_PuschStealthPowerBackoffAndCap)
{
  auto* test_ue = ues.find(to_du_ue_index(0));
  ASSERT_NE(test_ue, nullptr);
  auto& ch_state   = test_ue->get_pcell().channel_state_manager();
  auto& pusch_ctrl = test_ue->get_pcell().get_pusch_power_controller();

  slot_point sl(subcarrier_spacing::kHz30, 0);
  // Seed initial TPC state and valid PHR/SINR history.
  EXPECT_EQ(pusch_ctrl.compute_tpc_command(sl), 1U);
  pusch_ctrl.update_pusch_pw_ctrl_state(sl + 4, 10U);
  pusch_ctrl.handle_phr(make_phr(25), sl + 4, test_ue->crnti);
  for (unsigned i = 0; i != 10; ++i) {
    ch_state.update_pusch_snr(15.0f);
  }

  // Advance past prohibit window (40 ms = 80 slots at 30 kHz SCS).
  sl += 100;
  // Without stealth backoff, SINR = 15 dB matches target 15 dB -> TPC = 1 (0 dB hold).
  EXPECT_EQ(pusch_ctrl.compute_tpc_command(sl), 1U);
  EXPECT_EQ(pusch_ctrl.get_latest_f_cl_pw_control(), 0);

  // Apply 6 dB stealth UL SINR backoff -> effective target drops to 9 dB -> controller commands -1 dB (TPC = 0).
  pusch_ctrl.set_stealth_power_backoff_db(6.0f);
  EXPECT_FLOAT_EQ(pusch_ctrl.get_stealth_power_backoff_db(), 6.0f);
  sl += 100;
  EXPECT_EQ(pusch_ctrl.compute_tpc_command(sl), 0U);
  EXPECT_EQ(pusch_ctrl.get_latest_f_cl_pw_control(), -1);

  // Clear backoff and drive SINR very low (5 dB) -> without cap, f_cl rises via TPC = 3 (+3 dB).
  pusch_ctrl.set_stealth_power_backoff_db(0.0f);
  for (unsigned i = 0; i != 20; ++i) {
    ch_state.update_pusch_snr(5.0f);
  }
  sl += 100;
  EXPECT_EQ(pusch_ctrl.compute_tpc_command(sl), 3U);
  EXPECT_EQ(pusch_ctrl.get_latest_f_cl_pw_control(), 2);
  sl += 100;
  EXPECT_EQ(pusch_ctrl.compute_tpc_command(sl), 3U);
  EXPECT_EQ(pusch_ctrl.get_latest_f_cl_pw_control(), 5);

  // Engage stealth cap at 2 dB while f_cl is 5 dB -> controller steps down via TPC = 0 until f_cl <= 2 dB.
  pusch_ctrl.set_stealth_power_cap_db(2.0f);
  for (int expected_f = 4; expected_f >= 2; --expected_f) {
    sl += 100;
    EXPECT_EQ(pusch_ctrl.compute_tpc_command(sl), 0U);
    EXPECT_EQ(pusch_ctrl.get_latest_f_cl_pw_control(), expected_f);
  }
  // Once at cap = 2 dB, even with very low SINR (5 dB), controller holds at 0 dB (TPC = 1) and never exceeds cap!
  sl += 100;
  EXPECT_EQ(pusch_ctrl.compute_tpc_command(sl), 1U);
  EXPECT_EQ(pusch_ctrl.get_latest_f_cl_pw_control(), 2);

  // Negative/NaN edge cases are sanitized.
  pusch_ctrl.set_stealth_power_backoff_db(-5.0f);
  EXPECT_FLOAT_EQ(pusch_ctrl.get_stealth_power_backoff_db(), 0.0f);
  pusch_ctrl.set_stealth_power_backoff_db(std::numeric_limits<float>::quiet_NaN());
  EXPECT_FLOAT_EQ(pusch_ctrl.get_stealth_power_backoff_db(), 0.0f);
}

TEST_F(DefenseStealthPowerTest, DefEw003_PucchStealthPowerBackoffAndCap)
{
  auto* test_ue = ues.find(to_du_ue_index(0));
  ASSERT_NE(test_ue, nullptr);
  auto& pucch_ctrl = test_ue->get_pcell().get_pucch_power_controller();

  slot_point     sl(subcarrier_spacing::kHz30, 0);
  pucch_uci_bits uci_bits{};
  uci_bits.harq_ack_nof_bits = 1;

  // Initialize PUCCH closed-loop state.
  EXPECT_EQ(pucch_ctrl.compute_tpc_command(sl), 1U);
  // Push Format 0 SINR matching target (10 dB adjusted for 2-symbol delta_tf = 0 dB).
  for (unsigned i = 0; i != 10; ++i) {
    pucch_ctrl.update_pucch_pw_ctrl_state(sl + i, pucch_format::FORMAT_0, 1, 2, uci_bits, false);
    pucch_ctrl.update_pucch_sinr_f0_f1(sl + i, 10.0f);
    pucch_ctrl.update_pucch_pw_ctrl_state(sl + i, pucch_format::FORMAT_2, 1, 2, uci_bits, false);
    pucch_ctrl.update_pucch_sinr_f2_f3_f4(sl + i, 10.0f, true, false);
  }

  // Apply 6 dB stealth UL SINR backoff -> effective target drops to 4 dB -> TPC = 0 (-1 dB).
  pucch_ctrl.set_stealth_power_backoff_db(6.0f);
  sl += 100;
  EXPECT_EQ(pucch_ctrl.compute_tpc_command(sl), 0U);
  EXPECT_EQ(pucch_ctrl.get_latest_g_cl_pw_control(), -1);

  // Clear backoff and feed very low SINR (-5 dB) on both Format 0 and Format 2 so g_cl increases up to +5 dB.
  pucch_ctrl.set_stealth_power_backoff_db(0.0f);
  for (unsigned i = 0; i != 10; ++i) {
    pucch_ctrl.update_pucch_pw_ctrl_state(sl + i, pucch_format::FORMAT_0, 1, 2, uci_bits, false);
    pucch_ctrl.update_pucch_sinr_f0_f1(sl + i, -5.0f);
    pucch_ctrl.update_pucch_pw_ctrl_state(sl + i, pucch_format::FORMAT_2, 1, 2, uci_bits, false);
    pucch_ctrl.update_pucch_sinr_f2_f3_f4(sl + i, -5.0f, true, false);
  }
  sl += 100;
  EXPECT_EQ(pucch_ctrl.compute_tpc_command(sl), 3U);
  EXPECT_EQ(pucch_ctrl.get_latest_g_cl_pw_control(), 2);
  sl += 100;
  EXPECT_EQ(pucch_ctrl.compute_tpc_command(sl), 3U);
  EXPECT_EQ(pucch_ctrl.get_latest_g_cl_pw_control(), 5);

  // Engage stealth cap at 2 dB -> steps down to 2 dB and holds without exceeding cap.
  pucch_ctrl.set_stealth_power_cap_db(2.0f);
  for (int expected_g = 4; expected_g >= 2; --expected_g) {
    sl += 100;
    EXPECT_EQ(pucch_ctrl.compute_tpc_command(sl), 0U);
    EXPECT_EQ(pucch_ctrl.get_latest_g_cl_pw_control(), expected_g);
  }
  sl += 100;
  EXPECT_EQ(pucch_ctrl.compute_tpc_command(sl), 1U);
  EXPECT_EQ(pucch_ctrl.get_latest_g_cl_pw_control(), 2);
}

TEST(DefenseEmconLpiTest, DefEw003_RuGainControllerCoordinatedDlStealthBackoff)
{
  emcon_controller             emcon;
  recording_ru_gain_controller gain_ctrl;
  emcon.attach_ru_controllers(nullptr, &gain_ctrl, 50.0, 2);

  stealth_power_config cfg;
  cfg.dl_tx_backoff_db   = 12.0f;
  cfg.ul_sinr_backoff_db = 6.0f;
  cfg.ul_power_cap_db    = 0.0f;
  ASSERT_TRUE(emcon.apply_stealth_power_config(cfg));

  ASSERT_EQ(gain_ctrl.tx_gains.size(), 2U);
  EXPECT_DOUBLE_EQ(gain_ctrl.tx_gains[0], 38.0);
  EXPECT_DOUBLE_EQ(gain_ctrl.tx_gains[1], 38.0);
  EXPECT_FLOAT_EQ(emcon.get_dl_tx_backoff_db(), 12.0f);
  EXPECT_FLOAT_EQ(emcon.get_ul_sinr_backoff_db(), 6.0f);
  ASSERT_TRUE(emcon.get_ul_power_cap_db().has_value());
  EXPECT_FLOAT_EQ(*emcon.get_ul_power_cap_db(), 0.0f);

  // Restore nominal DL TX power (0 dB backoff) and clear UL power cap.
  cfg                    = {};
  cfg.dl_tx_backoff_db   = 0.0f;
  cfg.clear_ul_power_cap = true;
  ASSERT_TRUE(emcon.apply_stealth_power_config(cfg));
  EXPECT_DOUBLE_EQ(gain_ctrl.tx_gains[0], 50.0);
  EXPECT_DOUBLE_EQ(gain_ctrl.tx_gains[1], 50.0);
  EXPECT_FALSE(emcon.get_ul_power_cap_db().has_value());
}

// ===========================================================================
// DEF-EW-004: Runtime Defense Remote Commands for EMCON / LPI / Stealth
// ===========================================================================

TEST(DefenseEmconLpiTest, DefEw004_RemoteCommandsValidTransitionsAndTelemetry)
{
  emcon_controller              emcon;
  recording_ru_emcon_controller ru_emcon;
  recording_ru_gain_controller  ru_gain;
  emcon.attach_ru_controllers(&ru_emcon, &ru_gain, 50.0, 1);

  constexpr uint64_t t0_ns = 500ULL * 1000000000ULL;
  emcon.set_test_clock_ns(t0_ns);

  emcon_set_remote_command         cmd_emcon_set(emcon);
  emcon_status_remote_command      cmd_emcon_status(emcon);
  lpi_set_remote_command           cmd_lpi_set(emcon);
  stealth_power_set_remote_command cmd_stealth_set(emcon);

  EXPECT_EQ(cmd_emcon_set.get_name(), "emcon_set");
  EXPECT_EQ(cmd_emcon_status.get_name(), "emcon_status");
  EXPECT_EQ(cmd_lpi_set.get_name(), "lpi_set");
  EXPECT_EQ(cmd_stealth_set.get_name(), "stealth_power_set");

  // 1. Enter EMCON rx_only_silent with 30000 ms holdover.
  auto res = cmd_emcon_set.execute({{"mode", "rx_only_silent"}, {"holdover_ms", 30000}});
  ASSERT_TRUE(res.has_value()) << res.error();
  EXPECT_EQ((*res)["mode"], "rx_only_silent");
  EXPECT_EQ((*res)["tx_muted"], true);
  EXPECT_EQ((*res)["holdover_ms"], 30000);
  EXPECT_TRUE(ru_emcon.is_emcon_tx_muted());

  // Simulate 5000 ms elapsed + suppressed slots/SSBs.
  emcon.set_test_clock_ns(t0_ns + 5ULL * 1000000000ULL);
  emcon.record_suppressed_slot();
  emcon.record_suppressed_slot();
  emcon.record_suppressed_ssb(3);
  emcon.record_suppressed_sib1(1);

  // 2. Query emcon_status.
  res = cmd_emcon_status.execute(nlohmann::json::object());
  ASSERT_TRUE(res.has_value()) << res.error();
  EXPECT_EQ((*res)["mode"], "rx_only_silent");
  EXPECT_EQ((*res)["suppressed_slots"], 2U);
  EXPECT_EQ((*res)["suppressed_ssbs"], 3U);
  EXPECT_EQ((*res)["suppressed_sib1s"], 1U);
  EXPECT_EQ((*res)["holdover_elapsed_ms"], 5000);
  EXPECT_EQ((*res)["holdover_active"], true);
  EXPECT_EQ((*res)["holdover_expired"], false);

  // 3. Configure LPI/LPD broadcast parameters.
  res = cmd_lpi_set.execute(
      {{"ssb_period_ms", 160}, {"ssb_beam_mask", 1}, {"sib1_period_ms", 160}, {"on_demand_sib1_only", true}});
  ASSERT_TRUE(res.has_value()) << res.error();
  EXPECT_EQ((*res)["lpi_ssb_period_ms"], 160);
  EXPECT_EQ((*res)["lpi_ssb_beam_mask"], 1);
  EXPECT_EQ((*res)["lpi_sib1_period_ms"], 160);
  EXPECT_EQ((*res)["on_demand_sib1_only"], true);

  // Clear LPI overrides via null.
  res = cmd_lpi_set.execute({{"ssb_period_ms", nullptr}, {"sib1_period_ms", nullptr}});
  ASSERT_TRUE(res.has_value()) << res.error();
  EXPECT_TRUE((*res)["lpi_ssb_period_ms"].is_null());
  EXPECT_TRUE((*res)["lpi_sib1_period_ms"].is_null());

  // 4. Configure stealth power backoff & UL cap.
  res = cmd_stealth_set.execute({{"tx_backoff_db", 12.0}, {"ul_sinr_backoff_db", 6.0}, {"ul_power_cap_db", 0.0}});
  ASSERT_TRUE(res.has_value()) << res.error();
  EXPECT_NEAR((*res)["dl_tx_backoff_db"].get<double>(), 12.0, 1e-4);
  EXPECT_NEAR((*res)["ul_sinr_backoff_db"].get<double>(), 6.0, 1e-4);
  EXPECT_NEAR((*res)["ul_power_cap_db"].get<double>(), 0.0, 1e-4);
  EXPECT_DOUBLE_EQ(ru_gain.tx_gains[0], 38.0);

  // Clear UL power cap via null.
  res = cmd_stealth_set.execute({{"ul_power_cap_db", nullptr}});
  ASSERT_TRUE(res.has_value()) << res.error();
  EXPECT_TRUE((*res)["ul_power_cap_db"].is_null());

  // 5. Return to active mode.
  res = cmd_emcon_set.execute({{"mode", "active"}});
  ASSERT_TRUE(res.has_value()) << res.error();
  EXPECT_EQ((*res)["mode"], "active");
  EXPECT_EQ((*res)["tx_muted"], false);
  EXPECT_FALSE(ru_emcon.is_emcon_tx_muted());
}

TEST(DefenseEmconLpiTest, DefEw004_RemoteCommandsRejectMalformedInputs)
{
  emcon_controller                 emcon;
  emcon_set_remote_command         cmd_emcon_set(emcon);
  emcon_status_remote_command      cmd_emcon_status(emcon);
  lpi_set_remote_command           cmd_lpi_set(emcon);
  stealth_power_set_remote_command cmd_stealth_set(emcon);

  // emcon_set negative cases.
  EXPECT_FALSE(cmd_emcon_set.execute(nlohmann::json::array()).has_value());
  EXPECT_FALSE(cmd_emcon_set.execute(nlohmann::json::object()).has_value());
  EXPECT_FALSE(cmd_emcon_set.execute({{"mode", 123}}).has_value());
  EXPECT_FALSE(cmd_emcon_set.execute({{"mode", "unknown_mode"}}).has_value());
  EXPECT_FALSE(cmd_emcon_set.execute({{"mode", "rx_only_silent"}, {"holdover_ms", -10}}).has_value());
  EXPECT_FALSE(cmd_emcon_set.execute({{"mode", "rx_only_silent"}, {"holdover_ms", 9999999}}).has_value());
  EXPECT_FALSE(cmd_emcon_set.execute({{"mode", "rx_only_silent"}, {"holdover_ms", true}}).has_value());
  EXPECT_FALSE(cmd_emcon_set.execute({{"mode", "rx_only_silent"}, {"holdover_ms", 12.5}}).has_value());
  // State must remain unchanged after rejected commands.
  EXPECT_EQ(emcon.get_emcon_mode(), emcon_mode::active);

  // emcon_status rejects non-object / non-null.
  EXPECT_FALSE(cmd_emcon_status.execute(nlohmann::json::array()).has_value());
  EXPECT_FALSE(cmd_emcon_status.execute("invalid").has_value());

  // lpi_set negative cases.
  EXPECT_FALSE(cmd_lpi_set.execute(nlohmann::json::array()).has_value());
  EXPECT_FALSE(cmd_lpi_set.execute(nlohmann::json::object()).has_value());
  EXPECT_FALSE(cmd_lpi_set.execute({{"ssb_period_ms", 15}}).has_value());
  EXPECT_FALSE(cmd_lpi_set.execute({{"ssb_period_ms", 320}}).has_value());
  EXPECT_FALSE(cmd_lpi_set.execute({{"ssb_period_ms", true}}).has_value());
  EXPECT_FALSE(cmd_lpi_set.execute({{"ssb_beam_mask", -1}}).has_value());
  EXPECT_FALSE(cmd_lpi_set.execute({{"ssb_beam_mask", true}}).has_value());
  EXPECT_FALSE(cmd_lpi_set.execute({{"sib1_period_ms", 50}}).has_value());
  EXPECT_FALSE(cmd_lpi_set.execute({{"on_demand_sib1_only", "yes"}}).has_value());

  // stealth_power_set negative cases.
  EXPECT_FALSE(cmd_stealth_set.execute(nlohmann::json::array()).has_value());
  EXPECT_FALSE(cmd_stealth_set.execute(nlohmann::json::object()).has_value());
  EXPECT_FALSE(cmd_stealth_set.execute({{"tx_backoff_db", -1.0}}).has_value());
  EXPECT_FALSE(cmd_stealth_set.execute({{"tx_backoff_db", 75.0}}).has_value());
  EXPECT_FALSE(cmd_stealth_set.execute({{"tx_backoff_db", false}}).has_value());
  EXPECT_FALSE(cmd_stealth_set.execute({{"ul_sinr_backoff_db", -0.5}}).has_value());
  EXPECT_FALSE(cmd_stealth_set.execute({{"ul_sinr_backoff_db", 40.0}}).has_value());
  EXPECT_FALSE(cmd_stealth_set.execute({{"ul_power_cap_db", -50.0}}).has_value());
  EXPECT_FALSE(cmd_stealth_set.execute({{"ul_power_cap_db", 50.0}}).has_value());
  EXPECT_FALSE(cmd_stealth_set.execute({{"ul_power_cap_db", "max"}}).has_value());

  // Confirm no rejected call mutated stealth power parameters.
  EXPECT_FLOAT_EQ(emcon.get_dl_tx_backoff_db(), 0.0f);
  EXPECT_FLOAT_EQ(emcon.get_ul_sinr_backoff_db(), 0.0f);
  EXPECT_FALSE(emcon.get_ul_power_cap_db().has_value());
}
