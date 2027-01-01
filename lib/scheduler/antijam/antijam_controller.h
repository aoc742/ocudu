// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "../cell/resource_grid.h"
#include "../config/cell_configuration.h"
#include "../ue_context/ue_cell_repository.h"
#include "escape_channel_controller.h"
#include "synchronized_freq_hop_coordinator.h"
#include "ul_interference_monitor.h"
#include "ocudu/adt/mpmc_queue.h"
#include "ocudu/ocudulog/ocudulog.h"
#include "ocudu/scheduler/defense_antijam.h"
#include "ocudu/scheduler/scheduler_feedback_handler.h"
#include <array>
#include <atomic>
#include <mutex>

namespace ocudu {

/// Coordinates real-time UL interference detection, dynamic PRB notching, EW link adaptation, and escape-channel
/// agility for a single serving cell.
class antijam_controller
{
public:
  explicit antijam_controller(const cell_configuration& cell_cfg_, const antijam_config& cfg_ = {});

  /// Updates the anti-jam configuration at runtime.
  void reconfigure(const antijam_config& cfg_);

  /// Registers a retune callback invoked when an escape channel is selected.
  void set_retune_callback(escape_channel_controller::retune_callback_t cb);

  /// Binds an RU center frequency controller to execute escape-channel retunes.
  void bind_ru_center_frequency_controller(ru_center_frequency_controller* ctrl, unsigned sector_id = 0U);

  /// Enqueues an operator PRB notching command to take effect on the next slot boundary.
  void handle_notch_command(const antijam_notch_command& cmd);

  /// Enqueues a data-plane ICIC PRB avoidance mask command (UE PDSCH/PUSCH only) for the next slot boundary.
  expected<icic_prb_status, std::string> handle_icic_mask_command(const icic_prb_mask_command& cmd);

  /// Returns a lock-free telemetry snapshot of the data-plane ICIC PRB mask state.
  icic_prb_status get_icic_status() const;

  /// Enqueues per-PRB UL power observations in dBm from any thread for lock-free slot-thread ingestion.
  void enqueue_ul_prb_power(slot_point sl_rx, span<const float> prb_power_dbm);

  /// Enqueues a UL CRC indication from any thread for lock-free slot-thread correlation with PUSCH history.
  void enqueue_crc_indication(const ul_crc_indication& crc_ind);

  /// Feeds per-PRB UL power or RSSI observations in dBm directly to the interference monitor on the slot thread.
  void on_ul_prb_power(slot_point sl_rx, span<const float> prb_power_dbm);

  /// Feeds a PUSCH CRC outcome for the given scheduled CRB interval to the interference monitor.
  void on_pusch_crc(slot_point           sl_rx,
                    crb_interval         grant_crbs,
                    bool                 tb_crc_success,
                    std::optional<float> ul_sinr_db   = std::nullopt,
                    std::optional<float> ul_rsrp_dbfs = std::nullopt);

  /// Executes slot-boundary anti-jam notching, EW link adaptation propagation, and escape-channel checks.
  void run_slot(slot_point sl_tx, cell_resource_allocator& res_grid, ue_cell_repository& ue_cell_db);

  /// Triggers an escape-channel frequency retune on demand.
  expected<escape_channel_entry, std::string> trigger_escape(const antijam_escape_command& cmd);

  /// Schedules a coordinated SFN-boundary synchronized frequency hop.
  expected<sync_hop_status, std::string> schedule_sync_hop(const sync_hop_request& req);

  /// Returns a thread-safe telemetry snapshot of the synchronized frequency hop state.
  sync_hop_status get_sync_hop_status() const;

  /// Aborts a pending announced synchronized frequency hop before execution.
  expected<sync_hop_status, std::string> abort_sync_hop(std::string_view reason = "operator_abort");

  /// Registers the UE broadcast/SIB/RRC announcement callback for synchronized hops.
  void set_sync_hop_announce_callback(synchronized_freq_hop_coordinator::announce_callback_t cb);

  /// Registers a custom RU frequency retune callback for synchronized hops.
  void set_sync_hop_retune_callback(synchronized_freq_hop_coordinator::retune_callback_t cb);

  /// Returns a lock-free telemetry snapshot of the cell anti-jam state.
  antijam_status get_status() const;

  /// Returns the protected DL common resource mask (SSB and CORESET#0 CRBs).
  const crb_bitmap& protected_common_dl_mask() const { return protected_common_mask; }

  /// Resets runtime tracking state on cell deactivation.
  void stop();

private:
  struct pending_notch_state {
    antijam_mode mode = antijam_mode::auto_detect;
    crb_bitmap   ul_mask;
    crb_bitmap   dl_mask;
  };

  struct pending_icic_state {
    crb_bitmap dl_mask;
    crb_bitmap ul_mask;
  };

  struct queued_prb_power_report {
    slot_point                      sl_rx;
    uint16_t                        nof_prbs = 0;
    std::array<float, MAX_NOF_PRBS> power_dbm{};
  };

  void       drain_queued_observations(const cell_resource_allocator& res_grid);
  crb_bitmap compute_protected_common_mask(const cell_configuration& cfg) const;
  crb_bitmap clamp_mask(const crb_bitmap& in, unsigned max_prbs) const;
  void       compute_effective_masks(crb_bitmap& eff_ul, crb_bitmap& eff_dl, bool& common_jammed) const;
  void       publish_status(const crb_bitmap& eff_ul,
                            const crb_bitmap& eff_dl,
                            bool              common_jammed,
                            unsigned          wb_persist_slots,
                            bool              escape_cooldown,
                            uint64_t          escape_retunes,
                            const std::optional<escape_channel_entry>& active_esc);

  const cell_configuration& cell_cfg;
  ocudulog::basic_logger&   logger;
  antijam_config            cfg;

  /// Protected DL CRBs covering SSB and CORESET#0.
  crb_bitmap protected_common_mask;

  /// Real-time per-PRB UL interference monitor.
  ul_interference_monitor monitor;

  /// Escape-channel agility controller guarded by escape_mutex for remote triggers.
  mutable std::mutex        escape_mutex;
  escape_channel_controller escape_ctrl;

  /// Coordinated SFN-boundary synchronized bubble frequency hop coordinator.
  synchronized_freq_hop_coordinator sync_hop_ctrl;

  /// Active operating mode and manual masks owned by the slot thread.
  antijam_mode active_mode;
  crb_bitmap   manual_ul_mask;
  crb_bitmap   manual_dl_mask;

  /// Last masks applied to the cell resource allocator ring.
  bool       masks_initialized = false;
  crb_bitmap applied_ul_mask;
  crb_bitmap applied_dl_mask;
  bool       icic_masks_initialized = false;
  crb_bitmap applied_ul_icic_mask;
  crb_bitmap applied_dl_icic_mask;

  /// Last jammer state and UE count propagated to UE link adaptation controllers.
  jammer_state last_la_state    = jammer_state::clean;
  antijam_mode last_la_mode     = antijam_mode::auto_detect;
  size_t       last_la_ue_count = 0U;
  bool         la_active        = false;
  bool         common_jam_warned = false;

  /// Lock-free mailbox for operator notch commands from remote-control threads.
  mutable std::atomic<uint64_t> notch_mailbox_seq{0};
  pending_notch_state           notch_mailbox{};
  std::atomic<uint64_t>         pending_notch_version{0};
  uint64_t                      applied_notch_version = 0;

  /// Lock-free mailbox for data-plane ICIC PRB masks from remote-control threads.
  mutable std::mutex            icic_cmd_mutex;
  mutable std::atomic<uint64_t> icic_mailbox_seq{0};
  pending_icic_state            icic_mailbox{};
  std::atomic<uint64_t>         pending_icic_version{0};
  uint64_t                      applied_icic_version = 0;

  /// Lock-free queues for cross-thread per-PRB power reports and UL CRC indications.
  concurrent_queue<queued_prb_power_report, concurrent_queue_policy::lockfree_mpmc> queued_power_reports;
  concurrent_queue<ul_crc_indication, concurrent_queue_policy::lockfree_mpmc>       queued_crc_inds;

  /// Lock-free seqlock-protected status snapshot for remote telemetry reads.
  mutable std::atomic<uint64_t> status_seq{0};
  antijam_status                published_status{};
};

} // namespace ocudu
