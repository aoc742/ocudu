// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/adt/byte_buffer.h"
#include "ocudu/adt/span.h"
#include "ocudu/pcap/dlt_pcap.h"
#include <memory>
#include <string>

namespace ocudu {

class task_executor;

/// \brief Lightweight helper for capturing BAP PDUs to a DLT EXPORT_PDU PCAP sink with zero copy when disabled.
class bap_pcap
{
public:
  explicit bap_pcap(std::unique_ptr<dlt_pcap> pcap_ = nullptr);

  /// Creates an enabled BAP PCAP sink writing EXPORT_PDU ("bap") records to filename.
  static bap_pcap create(const std::string& filename, task_executor& backend_exec);

  /// Creates a disabled (null) BAP PCAP sink.
  static bap_pcap create_null();

  bool is_write_enabled() const noexcept;

  /// Pushes a copy of pdu only if writing is enabled (zero copy when disabled).
  void push_pdu(const byte_buffer& pdu) const;

  /// Pushes a raw byte span if writing is enabled.
  void push_pdu(span<const uint8_t> pdu) const;

  void flush();
  void close();

  dlt_pcap*       raw() noexcept { return pcap.get(); }
  const dlt_pcap* raw() const noexcept { return pcap.get(); }

private:
  std::unique_ptr<dlt_pcap> pcap;
};

} // namespace ocudu
