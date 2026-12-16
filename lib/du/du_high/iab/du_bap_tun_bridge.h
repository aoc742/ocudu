// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/adt/byte_buffer.h"
#include "ocudu/adt/span.h"
#include "ocudu/adt/unique_function.h"
#include "ocudu/bap/bap_entity.h"
#include "ocudu/ocudulog/logger.h"
#include <atomic>
#include <memory>
#include <string>

namespace ocudu {
namespace odu {

/// Abstract TUN I/O seam for Donor-DU IP<->BAP adaptation (allows deterministic loopback in unit tests).
class du_bap_tun_io
{
public:
  virtual ~du_bap_tun_io() = default;

  /// Writes an IPv4/IPv6 packet toward the Linux kernel TUN interface. Returns bytes written or < 0 on error.
  virtual int write_packet(span<const uint8_t> pkt) = 0;

  /// Starts asynchronous reading of outgoing IP packets from the Linux kernel TUN interface.
  virtual void start_reader(unique_function<void(byte_buffer)> on_rx_ip_pkt) = 0;

  /// Stops the reader thread and closes underlying descriptors (must be idempotent).
  virtual void stop() = 0;
};

/// Creates a Linux /dev/net/tun TUN I/O instance configured with IP/CIDR and MTU 1500.
/// Returns nullptr (logging a warning without crashing) if /dev/net/tun or CAP_NET_ADMIN is unavailable.
std::unique_ptr<du_bap_tun_io>
create_linux_tun_io(const std::string& ifname, const std::string& ip_cidr, ocudulog::basic_logger& logger);

/// Bridges Linux TUN IP packets <-> Donor-DU bap_entity.
class du_bap_tun_bridge final : public bap_rx_sdu_notifier
{
public:
  du_bap_tun_bridge(std::unique_ptr<du_bap_tun_io> tun_io_, bap_entity& bap_, ocudulog::basic_logger& logger_);
  ~du_bap_tun_bridge() override;

  du_bap_tun_bridge(const du_bap_tun_bridge&)            = delete;
  du_bap_tun_bridge& operator=(const du_bap_tun_bridge&) = delete;

  /// Starts reading IP packets from TUN and forwarding them into bap_entity::handle_tx_sdu.
  bool start();

  /// Stops the TUN reader and drops further TX/RX forwarding (safe and idempotent).
  void stop();

  bool is_active() const noexcept { return started.load(std::memory_order_acquire) && !stopped.load(std::memory_order_acquire); }

  /// bap_rx_sdu_notifier: delivers decapsulated UL IP packets from BAP to the TUN interface.
  void on_new_sdu(byte_buffer sdu) override;

  uint64_t dl_packets_from_tun() const noexcept { return dl_tun_rx_pkts.load(std::memory_order_relaxed); }
  uint64_t ul_packets_to_tun() const noexcept { return ul_tun_tx_pkts.load(std::memory_order_relaxed); }
  uint64_t ul_dropped_invalid() const noexcept { return ul_invalid_pkts.load(std::memory_order_relaxed); }

private:
  void handle_tun_rx(byte_buffer pkt);

  std::unique_ptr<du_bap_tun_io> tun_io;
  bap_entity&                    bap;
  ocudulog::basic_logger&        logger;
  std::atomic<bool>              started{false};
  std::atomic<bool>              stopped{false};
  std::atomic<uint64_t>          dl_tun_rx_pkts{0};
  std::atomic<uint64_t>          ul_tun_tx_pkts{0};
  std::atomic<uint64_t>          ul_invalid_pkts{0};
};

} // namespace odu
} // namespace ocudu
