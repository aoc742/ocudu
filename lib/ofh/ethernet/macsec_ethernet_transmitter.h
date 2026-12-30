// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI

#pragma once

#include "macsec_protector.h"
#include "ocudu/ocudulog/logger.h"
#include "ocudu/ofh/ethernet/ethernet_transmitter.h"
#include "ocudu/support/units.h"
#include <memory>
#include <vector>

namespace ocudu::ether {

/// Ethernet transmitter decorator that applies IEEE 802.1AE AES-256-GCM MACsec protection to outbound OFH frames
/// using pre-allocated buffers.
class macsec_ethernet_transmitter final : public transmitter
{
public:
  /// [Implementation-defined] Maximum number of frames protected in a single pre-allocated TX batch.
  static constexpr size_t MAX_TX_BATCH = 64;

  macsec_ethernet_transmitter(std::unique_ptr<transmitter> inner_tx_,
                              const macsec_config&         cfg,
                              units::bytes                 mtu_size,
                              ocudulog::basic_logger&      logger_);

  // See interface for documentation.
  void send(span<span<const uint8_t>> frames) override;

  // See interface for documentation.
  transmitter_metrics_collector* get_metrics_collector() override;

  /// Returns the underlying MACsec protector for key rotation and counter queries.
  macsec_protector& get_protector() noexcept { return protector; }

private:
  std::unique_ptr<transmitter>      inner_tx;
  macsec_protector                  protector;
  ocudulog::basic_logger&           logger;
  std::vector<std::vector<uint8_t>> tx_buffers;
  std::vector<span<const uint8_t>>  tx_spans;
};

} // namespace ocudu::ether
