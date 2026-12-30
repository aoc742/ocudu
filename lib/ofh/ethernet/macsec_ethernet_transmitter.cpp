// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI

#include "macsec_ethernet_transmitter.h"
#include "ocudu/support/ocudu_assert.h"
#include <algorithm>

using namespace ocudu;
using namespace ocudu::ether;

macsec_ethernet_transmitter::macsec_ethernet_transmitter(std::unique_ptr<transmitter> inner_tx_,
                                                         const macsec_config&         cfg,
                                                         units::bytes                 mtu_size,
                                                         ocudulog::basic_logger&      logger_) :
  inner_tx(std::move(inner_tx_)), protector(cfg), logger(logger_), tx_buffers(MAX_TX_BATCH), tx_spans(MAX_TX_BATCH)
{
  ocudu_assert(inner_tx != nullptr, "Invalid inner Ethernet transmitter");
  const size_t buf_cap = static_cast<size_t>(mtu_size.value()) + MACSEC_OVERHEAD_BYTES;
  for (auto& buf : tx_buffers) {
    buf.resize(buf_cap);
  }
}

void macsec_ethernet_transmitter::send(span<span<const uint8_t>> frames)
{
  size_t offset = 0;
  while (offset < frames.size()) {
    const size_t chunk_len = std::min(frames.size() - offset, MAX_TX_BATCH);
    size_t       out_count = 0;

    for (size_t i = 0; i < chunk_len; ++i) {
      const span<const uint8_t> plain = frames[offset + i];
      auto                      res   = protector.protect(plain, tx_buffers[out_count]);
      if (!res.has_value()) {
        logger.warning("MACsec TX dropped OFH frame of {} bytes (status={})",
                       plain.size(),
                       static_cast<unsigned>(res.error()));
        continue;
      }
      tx_spans[out_count] = span<const uint8_t>(tx_buffers[out_count].data(), *res);
      ++out_count;
    }

    if (out_count > 0) {
      inner_tx->send(span<span<const uint8_t>>(tx_spans.data(), out_count));
    }
    offset += chunk_len;
  }
}

transmitter_metrics_collector* macsec_ethernet_transmitter::get_metrics_collector()
{
  return inner_tx->get_metrics_collector();
}
