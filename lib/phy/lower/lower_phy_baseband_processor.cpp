// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "lower_phy_baseband_processor.h"
#include "ocudu/adt/format.h"
#include "ocudu/adt/interval.h"
#include "ocudu/instrumentation/traces/ru_traces.h"
#include "ocudu/ocudulog/ocudulog.h"
#include "ocudu/ran/slot_point_extended.h"

using namespace ocudu;

lower_phy_baseband_processor::lower_phy_baseband_processor(const lower_phy_baseband_processor_configuration& config,
                                                           const lower_phy_baseband_processor_dependencies&  deps) :
  logger(ocudulog::fetch_basic_logger("PHY")),
  srate(config.srate),
  scs_numerology(to_numerology_value(config.scs)),
  slot_nof_samples(config.srate.to_kHz() / pow2(scs_numerology)),
  nof_samples_in_all_hyper_frames(config.srate.to_kHz() * NOF_HYPER_SFNS * NOF_SFNS * NOF_SUBFRAMES_PER_FRAME),
  rx_buffer_size(config.rx_buffer_size),
  slot_duration(1000 / pow2(to_numerology_value(config.scs))),
  system_time_throttling_ratio(config.system_time_throttling),
  rx_executor(deps.rx_task_executor),
  tx_executor(deps.tx_task_executor),
  uplink_executor(deps.ul_task_executor),
  receiver(deps.receiver),
  transmitter(deps.transmitter),
  uplink_processor(deps.ul_bb_proc),
  downlink_processor(deps.dl_bb_proc),
  rx_buffers(config.nof_rx_buffers, config.nof_rx_ports, config.rx_buffer_size),
  discard_buffer(config.nof_rx_ports, config.rx_buffer_size),
  tx_time_offset(config.tx_time_offset),
  rx_to_tx_max_delay(config.rx_to_tx_max_delay),
  tx_state(config.stop_nof_slots),
  rx_state(config.stop_nof_slots)
{
  static constexpr interval<float> system_time_throttling_range(0, 20);

  ocudu_assert(rx_buffer_size, "Invalid buffer size.");
  ocudu_assert(system_time_throttling_range.contains(config.system_time_throttling),
               "System time throttling (i.e., {}) is out of the range {}.",
               config.system_time_throttling,
               system_time_throttling_range);
  ocudu_assert(config.nof_rx_ports != 0, "Invalid number of receive ports.");
  ocudu_assert(config.nof_tx_ports != 0, "Invalid number of transmit ports.");
}

void lower_phy_baseband_processor::start(baseband_gateway_timestamp init_time, baseband_gateway_timestamp sfn0_ref_time)
{
  // If it is required to start with system frame number 0, then set a time offset to start an SFN earlier.
  start_time_sfn0 = sfn0_ref_time;
  applied_sfn0_fine_offset_samples.store(0, std::memory_order_relaxed);
  dl_non_empty_streak = 0;
  last_rx_timestamp   = init_time;

  rx_state.start();
  report_fatal_error_if_not(rx_executor.defer([this]() { ul_process(); }), "Failed to execute initial uplink task.");

  tx_state.start();
  const baseband_gateway_timestamp start_tx_ts = init_time + rx_to_tx_max_delay;
  report_fatal_error_if_not(
      tx_executor.defer([this, start_tx_ts]() { dl_process(start_tx_ts, start_tx_ts); }),
      "Failed to execute initial downlink task.");
}

void lower_phy_baseband_processor::request_stop()
{
  rx_state.request_stop();
  tx_state.request_stop();
}

void lower_phy_baseband_processor::wait_stop()
{
  rx_state.wait_stop();
  tx_state.wait_stop();
  if (rf_frontend_blanking_controller* blanking = rf_blanking_ctrl.load(std::memory_order_acquire);
      blanking != nullptr) {
    blanking->on_symbol_state(slot_point{}, 0, rf_duplex_mode::guard_blanked);
  }
  logger.info("Lower PHY baseband summary: late_tx_deadlines={} tx_slot_count={} ul_late_packets={} applied_sfn0_fine_offset_samples={}",
              late_tx_deadlines.load(std::memory_order_relaxed),
              tx_slot_count.load(std::memory_order_relaxed),
              ul_late_packets.load(std::memory_order_relaxed),
              applied_sfn0_fine_offset_samples.load(std::memory_order_relaxed));
}

void lower_phy_baseband_processor::dl_process(baseband_gateway_timestamp bb_timestamp,
                                              baseband_gateway_timestamp rf_tx_timestamp)
{
  // Check if it is running, notify stop and return without enqueueing more tasks.
  if (!tx_state.on_process()) {
    return;
  }

  // Throttling mechanism to keep a maximum latency of one millisecond in the transmit buffer based on the latest
  // received timestamp.
  {
    // Calculate maximum waiting time to avoid deadlock.
    std::chrono::microseconds timeout_duration = 2 * slot_duration;
    // Maximum time point to wait for.
    std::chrono::time_point<std::chrono::steady_clock> wait_until_tp =
        std::chrono::steady_clock::now() + timeout_duration;
    // Wait until one of these conditions is met:
    // - The reception timestamp reaches the desired value;
    // - The system time reaches the maximum waiting time; or
    // - The lower PHY was stopped.
    while ((rf_tx_timestamp > (last_rx_timestamp.load(std::memory_order_acquire) + rx_to_tx_max_delay)) &&
           (std::chrono::steady_clock::now() < wait_until_tp)) {
      std::this_thread::sleep_for(std::chrono::microseconds(10));
    }
    if (rf_tx_timestamp > (last_rx_timestamp.load(std::memory_order_acquire) + rx_to_tx_max_delay)) {
      late_tx_deadlines.fetch_add(1, std::memory_order_relaxed);
    }
  }

  // Throttling mechanism to slow down the baseband processing.
  if ((system_time_throttling_ratio > 0.0) && (last_tx_time.has_value()) && (last_tx_buffer_size != 0)) {
    // Get current time and calculate the elapsed time since the last call.
    std::chrono::time_point<std::chrono::steady_clock> now     = std::chrono::steady_clock::now();
    std::chrono::nanoseconds                           elapsed = now - *last_tx_time;

    // Calculate the number of samples from the previous transmission to the next one and convert it seconds.
    float expected_elapsed_s = static_cast<double>(last_tx_buffer_size) / srate.to_Hz<float>();

    // Calculate the minimum elapsed time required to satisfy the throttling time.
    std::chrono::nanoseconds minimum_elapsed(
        static_cast<uint64_t>(expected_elapsed_s * 1e9 * system_time_throttling_ratio));

    if (elapsed < minimum_elapsed) {
      std::this_thread::sleep_until(*last_tx_time + minimum_elapsed);
    }
  }
  last_tx_time.emplace(std::chrono::steady_clock::now());

  // Process downlink buffer on slot-aligned baseband grid timestamp so PBCH/PDSCH slots are never truncated.
  downlink_processor_baseband::processing_result result =
      downlink_processor.process(apply_timestamp_sfn0_ref(bb_timestamp, /*fine_off=*/0));
  ocudu_assert(result.buffer, "The buffer must be valid.");

  // Enforce zero-emission EMCON TX mute while preserving downlink TTI cadence and uplink receive processing.
  if (OCUDU_UNLIKELY(emcon_tx_muted.load(std::memory_order_acquire))) {
    baseband_gateway_buffer_writer& writer = result.buffer->get_writer();
    for (unsigned ch = 0, nof_ch = writer.get_nof_channels(); ch != nof_ch; ++ch) {
      span<ci16_t> samples = writer.get_channel_buffer(ch);
      std::fill(samples.begin(), samples.end(), ci16_t{0, 0});
    }
    result.metadata.is_empty = true;
    emcon_muted_tx_slots.fetch_add(1U, std::memory_order_relaxed);
  }

  const unsigned bb_nof_samples = result.buffer->get_nof_samples();
  if (result.metadata.is_empty) {
    dl_non_empty_streak = 0;
  } else {
    ++dl_non_empty_streak;
  }

  // Apply SFN0 fine offset safely at the causal RF stream boundary:
  // - Advance (fine_delta > 0): trim samples only from an all-zero empty/UL slot so RF TX never moves backward.
  // - Delay  (fine_delta < 0): step rf_tx_timestamp forward (preferring empty/UL slots; ZMQ align pads zeros cleanly).
  const int64_t target_fine_off = sfn0_fine_offset_samples.load(std::memory_order_relaxed);
  const int64_t applied_off     = applied_sfn0_fine_offset_samples.load(std::memory_order_relaxed);
  const int64_t fine_delta      = target_fine_off - applied_off;
  if (fine_delta > 0 && (result.metadata.is_empty || dl_non_empty_streak >= 10) && bb_nof_samples > 1) {
    const unsigned trim =
        static_cast<unsigned>(std::min<int64_t>(fine_delta, static_cast<int64_t>(bb_nof_samples) - 1));
    result.buffer->resize(bb_nof_samples - trim);
    applied_sfn0_fine_offset_samples.store(applied_off + static_cast<int64_t>(trim), std::memory_order_release);
  } else if (fine_delta < 0 && (result.metadata.is_empty || dl_non_empty_streak >= 10)) {
    const int64_t pad = -fine_delta;
    rf_tx_timestamp += static_cast<uint64_t>(pad);
    applied_sfn0_fine_offset_samples.store(target_fine_off, std::memory_order_release);
  }

  if (rf_frontend_blanking_controller* blanking = rf_blanking_ctrl.load(std::memory_order_acquire);
      blanking != nullptr && slot_nof_samples > 0) {
    const uint64_t slots_per_hyper_frame = slot_point(scs_numerology, 0).nof_slots_per_hyper_system_frame();
    const uint64_t rel_sample            = apply_timestamp_sfn0_ref(bb_timestamp, 0);
    const slot_point dl_slot(scs_numerology,
                             static_cast<uint32_t>((rel_sample / slot_nof_samples) % slots_per_hyper_frame));
    blanking->on_symbol_state(
        dl_slot, 0, result.metadata.is_empty ? rf_duplex_mode::rx_active : rf_duplex_mode::tx_active);
  }

  // Set causal RF transmission timestamp.
  result.metadata.ts = rf_tx_timestamp + tx_time_offset;

  // Enqueue transmission.
  trace_point tx_tp = ru_tracer.now();

  // Transmit buffer.
  transmitter.transmit(result.buffer->get_reader(), result.metadata);
  tx_slot_count.fetch_add(1, std::memory_order_relaxed);

  ru_tracer << trace_event("transmit_baseband", tx_tp);

  // Update last buffer size.
  const unsigned rf_sent_samples = result.buffer->get_nof_samples();
  last_tx_buffer_size            = rf_sent_samples;

  // Enqueue DL process task keeping baseband slot grid locked to full slots while RF timestamp tracks sent samples.
  report_fatal_error_if_not(
      tx_executor.defer([this,
                         new_bb_timestamp = bb_timestamp + bb_nof_samples,
                         new_rf_timestamp = rf_tx_timestamp + rf_sent_samples]() {
        dl_process(new_bb_timestamp, new_rf_timestamp);
      }),
      "Failed to execute downlink processing task");
}

void lower_phy_baseband_processor::ul_process()
{
  // Check if it is running, notify stop and return without enqueueing more tasks.
  if (!rx_state.on_process()) {
    return;
  }

  // Get receive buffer.
  baseband_gateway_buffer_ptr rx_buffer = rx_buffers.get();
  if (!rx_buffer) {
    ul_late_packets.fetch_add(1, std::memory_order_relaxed);
    logger.warning("Insufficient number of receive buffers in the baseband processor (i.e., {}). Discarding...",
                   rx_buffers.capacity());

    // Receive baseband.
    baseband_gateway_receiver::metadata rx_metadata = receiver.receive(discard_buffer.get_writer());

    // Update last timestamp.
    last_rx_timestamp.store(rx_metadata.ts + discard_buffer.get_nof_samples(), std::memory_order_release);

    // Enqueue next iteration if it is running.
    report_fatal_error_if_not(rx_executor.defer([this]() { ul_process(); }), "Failed to execute receive task.");
    return;
  }

  // Receive baseband.
  trace_point                         tp          = ru_tracer.now();
  baseband_gateway_receiver::metadata rx_metadata = receiver.receive(rx_buffer->get_writer());
  ru_tracer << trace_event("receive_baseband", tp);

  // Update last timestamp.
  last_rx_timestamp.store(rx_metadata.ts + rx_buffer->get_nof_samples(), std::memory_order_release);

  // Queue uplink buffer processing.
  bool success = uplink_executor.defer([this, ul_buffer = std::move(rx_buffer), rx_metadata]() mutable {
    trace_point ul_tp = ru_tracer.now();

    // Process UL using the currently active SFN0 fine offset so UL FFT tracks DL RF SFN0 shift.
    const int64_t applied_off = applied_sfn0_fine_offset_samples.load(std::memory_order_acquire);
    uplink_processor.process(std::move(ul_buffer), apply_timestamp_sfn0_ref(rx_metadata.ts, applied_off));

    ru_tracer << trace_event("uplink_baseband", ul_tp);
  });

  if (!success) {
    ul_late_packets.fetch_add(1, std::memory_order_relaxed);
    logger.warning("Failed to execute uplink processing task. Dropping baseband buffer processing...");
  }

  // Enqueue next iteration if it is running.
  report_fatal_error_if_not(rx_executor.defer([this]() { ul_process(); }), "Failed to execute receive task.");
}
