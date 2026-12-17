// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/adt/span.h"
#include "ocudu/iab/iab_mt_du_ipc.h"
#include "ocudu/ocudulog/logger.h"
#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <thread>

namespace ocudu {
namespace odu {

/// Client for the colocated IAB-MT <-> IAB-DU shared-memory and UDS control bus.
class du_iab_ipc_client
{
public:
  using rx_pdu_callback_t = std::function<void(uint16_t             prior_hop_bap,
                                               uint16_t             ingress_ch,
                                               uint16_t             next_hop_bap,
                                               uint16_t             egress_ch,
                                               uint16_t             flags,
                                               span<const uint8_t>  pdu)>;
  using bh_rlf_callback_t = std::function<void(const iab_ipc_bh_rlf_event_t&)>;
  using timing_sync_callback_t = std::function<void(const iab_ipc_timing_sync_t&)>;
  using hsna_cfg_callback_t    = std::function<void(const iab_ipc_tdd_hsna_cfg_t&)>;
  using mt_update_callback_t   = std::function<void(const iab_ipc_mt_ready_t&)>;

  du_iab_ipc_client(std::string uds_path, ocudulog::basic_logger& logger);
  ~du_iab_ipc_client();

  du_iab_ipc_client(const du_iab_ipc_client&)            = delete;
  du_iab_ipc_client& operator=(const du_iab_ipc_client&) = delete;

  /// Connects to the IAB-MT UDS server, awaits IAB_IPC_MSG_MT_READY + eventfds, and maps the SHM region.
  bool connect_and_wait_mt_ready(std::chrono::milliseconds      timeout,
                                 const std::function<bool()>&   keep_running,
                                 iab_ipc_mt_ready_t&            out_ready);

  /// Sends IAB_IPC_MSG_DU_READY to the IAB-MT UDS server.
  bool send_du_ready(uint64_t gnb_du_id, uint16_t du_bap_address, uint16_t status = 0);

  /// Sends IAB_IPC_MSG_PRE_BSR_TRIGGER over the UDS control socket.
  bool send_pre_bsr_trigger(const iab_ipc_pre_bsr_trigger_t& trigger);

  /// Sends IAB_IPC_MSG_PARENT_ROUTE_CFG over the UDS control socket.
  bool send_parent_route_cfg(const iab_ipc_parent_route_cfg_t& cfg);

  /// Sends IAB_IPC_MSG_BAP_ROUTE_CFG (downstream child/subtree route add/update/remove) over the UDS control socket.
  bool send_bap_route_cfg(const iab_ipc_bap_route_cfg_t& cfg);

  /// Zero-malloc lock-free push of an upstream transit BAP PDU into the DU -> MT SHM ring.
  bool push_du_to_mt(uint16_t            prior_hop,
                     uint16_t            next_hop,
                     uint16_t            ingress_ch,
                     uint16_t            egress_ch,
                     uint16_t            flags,
                     span<const uint8_t> pdu);

  /// Callback registration (thread-safe).
  void set_rx_pdu_callback(rx_pdu_callback_t cb);
  void set_bh_rlf_callback(bh_rlf_callback_t cb);
  void set_timing_sync_callback(timing_sync_callback_t cb);
  void set_hsna_cfg_callback(hsna_cfg_callback_t cb);
  void set_mt_update_callback(mt_update_callback_t cb);

  /// Stops RX worker thread, detaches SHM cleanly, and closes all FDs.
  void stop();

  bool is_connected() const { return shm_attached_.load(std::memory_order_acquire); }

  std::optional<iab_ipc_mt_ready_t> cached_mt_ready() const;

  uint64_t du_to_mt_dropped_full() const;
  uint64_t mt_to_du_dropped_full() const;

private:
  void rx_loop();
  void drain_mt_to_du_ring(const rx_pdu_callback_t& cb);
  void handle_uds_message(const iab_ipc_hdr_t& hdr, span<const uint8_t> payload);
  bool send_uds_msg(uint16_t msg_type, const void* payload, uint32_t payload_len);
  void detach_and_close_fds();

  std::string             uds_path_;
  ocudulog::basic_logger& logger_;

  int               uds_fd_       = -1;
  int               shm_fd_       = -1;
  int               mt_to_du_efd_ = -1;
  int               du_to_mt_efd_ = -1;
  int               stop_efd_     = -1;
  int               wake_efd_     = -1;
  iab_shm_region_t* shm_region_   = nullptr;

  std::atomic<bool>     shm_attached_{false};
  std::atomic<bool>     running_{false};
  std::atomic<uint32_t> active_pushers_{0};
  std::atomic<uint32_t> tx_seq_{1};

  std::mutex        uds_tx_mutex_;
  std::mutex        tx_ring_mutex_;
  mutable std::mutex                 cb_mutex_;
  std::optional<iab_ipc_mt_ready_t>  last_mt_ready_;
  std::atomic<bool>                  has_rx_pdu_cb_{false};

  rx_pdu_callback_t      rx_pdu_cb_;
  bh_rlf_callback_t      bh_rlf_cb_;
  timing_sync_callback_t timing_sync_cb_;
  hsna_cfg_callback_t    hsna_cfg_cb_;
  mt_update_callback_t   mt_update_cb_;

  std::thread rx_thread_;
};

} // namespace odu
} // namespace ocudu
