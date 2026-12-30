// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI

#pragma once

#include "ocudu/adt/expected.h"
#include "ocudu/security/zeroize.h"
#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace ocudu::ether {

/// IEEE 802.1AE MACsec EtherType (Section 9.5).
constexpr uint16_t MACSEC_ETH_TYPE = 0x88E5;

/// [Implementation-defined] SecTAG header length in bytes (EtherType + TCI/AN + SL + 32-bit SCI id + 64-bit PN).
constexpr size_t MACSEC_SECTAG_SIZE = 16;

/// AES-256-GCM authentication tag (ICV) length in bytes (IEEE 802.1AE Section 14.5).
constexpr size_t MACSEC_ICV_SIZE = 16;

/// Total L2 per-frame byte overhead added by MACsec protection (SecTAG + ICV).
constexpr size_t MACSEC_OVERHEAD_BYTES = MACSEC_SECTAG_SIZE + MACSEC_ICV_SIZE;

/// Secure Association Key (SAK) length in bytes for AES-256-GCM (256 bits).
constexpr size_t MACSEC_SAK_LEN = 32;

/// [Implementation-defined] Maximum configurable anti-replay sliding window size in packets.
constexpr uint32_t MACSEC_MAX_REPLAY_WINDOW = 1024;

/// Configuration for Open Fronthaul L2 MACsec (AES-256-GCM) frame protection.
struct macsec_config {
  /// Enables IEEE 802.1AE-style L2 MACsec protection on the OFH link when true.
  bool enabled = false;
  /// 256-bit Secure Association Key (SAK) for AES-256-GCM.
  std::array<uint8_t, MACSEC_SAK_LEN> sak = {};
  /// 64-bit Secure Channel Identifier (SCI) binding the sender identity and port.
  uint64_t sci = 0;
  /// 2-bit Association Number (0..3) identifying the active SAK epoch.
  uint8_t association_number = 0;
  /// Anti-replay sliding window size in packets (default 64, range [1, 1024]).
  uint32_t replay_window_size = 64;
  /// Enforces confidentiality in addition to integrity protection when true.
  bool enforce_encryption = true;

  macsec_config()                                = default;
  macsec_config(const macsec_config&)            = default;
  macsec_config& operator=(const macsec_config&) = default;
  macsec_config(macsec_config&&) noexcept        = default;
  macsec_config& operator=(macsec_config&&) noexcept = default;

  ~macsec_config() noexcept { zeroize(); }

  /// Deterministically wipes the 256-bit SAK from memory.
  void zeroize() noexcept { security::secure_zeroize(sak); }
};

/// Operational security counters maintained by a MACsec protector.
struct macsec_counters {
  uint64_t tx_protected_frames = 0;
  uint64_t tx_dropped_frames   = 0;
  uint64_t rx_verified_frames  = 0;
  uint64_t rx_auth_failures    = 0;
  uint64_t rx_replay_drops     = 0;
  uint64_t rx_malformed_drops  = 0;
  uint64_t key_rotations       = 0;
};

/// Parses a 64-character hexadecimal string into a 256-bit MACsec SAK.
inline expected<std::array<uint8_t, MACSEC_SAK_LEN>, std::string> parse_macsec_sak_hex(std::string_view hex)
{
  if (hex.size() != MACSEC_SAK_LEN * 2) {
    return make_unexpected(std::string("MACsec SAK hex must be exactly 64 hex characters (32 bytes / 256 bits)"));
  }
  auto hex_nibble = [](char c) -> int {
    if (c >= '0' && c <= '9') {
      return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
      return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
      return 10 + (c - 'A');
    }
    return -1;
  };
  std::array<uint8_t, MACSEC_SAK_LEN> sak{};
  for (size_t i = 0; i < MACSEC_SAK_LEN; ++i) {
    const int hi = hex_nibble(hex[2 * i]);
    const int lo = hex_nibble(hex[2 * i + 1]);
    if (hi < 0 || lo < 0) {
      security::secure_zeroize(sak);
      return make_unexpected(std::string("MACsec SAK contains non-hex characters"));
    }
    sak[i] = static_cast<uint8_t>((hi << 4) | lo);
  }
  return sak;
}

} // namespace ocudu::ether
