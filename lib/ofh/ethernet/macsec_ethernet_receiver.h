// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI

#pragma once

#include "ethernet_rx_buffer_pool.h"
#include "macsec_protector.h"
#include "ocudu/ocudulog/logger.h"
#include "ocudu/ofh/ethernet/ethernet_controller.h"
#include "ocudu/ofh/ethernet/ethernet_frame_notifier.h"
#include "ocudu/ofh/ethernet/ethernet_receiver.h"
#include "ocudu/support/units.h"
#include <memory>

namespace ocudu::ether {

/// Ethernet receiver decorator that authenticates, anti-replay checks, and decrypts inbound IEEE 802.1AE
/// AES-256-GCM MACsec OFH frames using a pre-allocated buffer pool.
class macsec_ethernet_receiver final : public receiver, public receiver_operation_controller, public frame_notifier
{
public:
  macsec_ethernet_receiver(std::unique_ptr<receiver> inner_rx_,
                           const macsec_config&      cfg,
                           units::bytes              mtu_size,
                           ocudulog::basic_logger&   logger_);

  // receiver interface.
  receiver_operation_controller& get_operation_controller() override { return *this; }
  receiver_metrics_collector*    get_metrics_collector() override;

  // receiver_operation_controller interface.
  void start(frame_notifier& notifier) override;
  void stop() override;

  // frame_notifier interface (receives raw protected frames from inner_rx).
  void on_new_frame(unique_rx_buffer buffer) override;

  /// Returns the underlying MACsec protector for key rotation and counter queries.
  macsec_protector& get_protector() noexcept { return protector; }

private:
  std::unique_ptr<receiver> inner_rx;
  macsec_protector          protector;
  ocudulog::basic_logger&   logger;
  ethernet_rx_buffer_pool   rx_pool;
  frame_notifier*           upstream_notifier = nullptr;
};

} // namespace ocudu::ether
