// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI

#include "macsec_ethernet_receiver.h"
#include "ocudu/support/ocudu_assert.h"
#include <algorithm>

using namespace ocudu;
using namespace ocudu::ether;

macsec_ethernet_receiver::macsec_ethernet_receiver(std::unique_ptr<receiver> inner_rx_,
                                                   const macsec_config&      cfg,
                                                   units::bytes              mtu_size,
                                                   ocudulog::basic_logger&   logger_) :
  inner_rx(std::move(inner_rx_)),
  protector(cfg),
  logger(logger_),
  rx_pool(std::max<unsigned>(mtu_size.value(), 1500u))
{
  ocudu_assert(inner_rx != nullptr, "Invalid inner Ethernet receiver");
}

receiver_metrics_collector* macsec_ethernet_receiver::get_metrics_collector()
{
  return inner_rx->get_metrics_collector();
}

void macsec_ethernet_receiver::start(frame_notifier& notifier)
{
  upstream_notifier = &notifier;
  inner_rx->get_operation_controller().start(*this);
}

void macsec_ethernet_receiver::stop()
{
  inner_rx->get_operation_controller().stop();
  upstream_notifier = nullptr;
}

void macsec_ethernet_receiver::on_new_frame(unique_rx_buffer buffer)
{
  if (upstream_notifier == nullptr) {
    return;
  }

  std::optional<ethernet_rx_buffer_impl> plain_buf = rx_pool.reserve();
  if (!plain_buf.has_value()) {
    logger.warning("MACsec RX buffer pool exhausted; dropping inbound OFH frame");
    return;
  }

  const span<const uint8_t> protected_data = buffer.data();
  auto                      res            = protector.unprotect(protected_data, plain_buf->storage());
  if (!res.has_value()) {
    logger.debug("MACsec RX dropped inbound OFH frame of {} bytes (status={})",
                 protected_data.size(),
                 static_cast<unsigned>(res.error()));
    return;
  }

  plain_buf->resize(static_cast<unsigned>(*res));
  upstream_notifier->on_new_frame(unique_rx_buffer(std::move(*plain_buf)));
}
