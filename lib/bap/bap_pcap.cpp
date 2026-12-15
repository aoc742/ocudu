// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "ocudu/bap/bap_pcap.h"
#include "ocudu/support/executors/task_executor.h"

using namespace ocudu;

bap_pcap::bap_pcap(std::unique_ptr<dlt_pcap> pcap_) :
  pcap(pcap_ != nullptr ? std::move(pcap_) : create_null_dlt_pcap())
{
}

bap_pcap bap_pcap::create(const std::string& filename, task_executor& backend_exec)
{
  return bap_pcap{create_bap_pcap(filename, backend_exec)};
}

bap_pcap bap_pcap::create_null()
{
  return bap_pcap{create_null_dlt_pcap()};
}

bool bap_pcap::is_write_enabled() const noexcept
{
  return pcap != nullptr && pcap->is_write_enabled();
}

void bap_pcap::push_pdu(const byte_buffer& pdu) const
{
  if (is_write_enabled()) {
    if (auto copy = pdu.deep_copy(); copy.has_value()) {
      pcap->push_pdu(std::move(copy.value()));
    }
  }
}

void bap_pcap::push_pdu(span<const uint8_t> pdu) const
{
  if (is_write_enabled()) {
    pcap->push_pdu(pdu);
  }
}

void bap_pcap::flush()
{
  if (pcap != nullptr) {
    pcap->flush();
  }
}

void bap_pcap::close()
{
  if (pcap != nullptr) {
    pcap->close();
  }
}
