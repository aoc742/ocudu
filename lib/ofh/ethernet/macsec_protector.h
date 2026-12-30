// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI

#pragma once

#include "ocudu/adt/expected.h"
#include "ocudu/adt/span.h"
#include "ocudu/ofh/ethernet/macsec_config.h"
#include "ocudu/security/emergency_zeroize.h"
#include <array>
#include <atomic>
#include <cstdint>
#include <mbedtls/gcm.h>
#include <mutex>
#include <optional>

namespace ocudu::ether {

/// Error codes returned by MACsec frame protection and verification operations.
enum class macsec_status {
  ok = 0,
  not_initialized,
  zeroized,
  frame_too_short,
  output_too_small,
  invalid_ethertype,
  replay_rejected,
  auth_failed,
  crypto_error,
};

/// IEEE 802.1AE-style L2 MACsec AES-256-GCM frame protector with sliding-window anti-replay and zero-allocation
/// hot path.
class macsec_protector
{
public:
  explicit macsec_protector(const macsec_config& cfg);
  ~macsec_protector();

  macsec_protector(const macsec_protector&)            = delete;
  macsec_protector& operator=(const macsec_protector&) = delete;

  /// Protects a raw L2 Ethernet frame into a caller-supplied pre-allocated buffer (adds 16B SecTAG + 16B GCM ICV).
  /// Returns the protected frame length on success.
  expected<size_t, macsec_status> protect(span<const uint8_t> plaintext_frame, span<uint8_t> out_protected_frame);

  /// Authenticates, anti-replay checks, and decrypts a MACsec-protected Ethernet frame into a caller-supplied
  /// pre-allocated buffer. Returns the recovered plaintext Ethernet frame length on success.
  expected<size_t, macsec_status> unprotect(span<const uint8_t> protected_frame, span<uint8_t> out_plaintext_frame);

  /// Rotates the active 256-bit SAK, deterministically zeroizing the old key and resetting PN and replay state.
  bool rotate_key(const std::array<uint8_t, MACSEC_SAK_LEN>& new_sak,
                  std::optional<uint8_t>                     new_an = std::nullopt);

  /// Deterministically wipes the active 256-bit SAK, GCM context, and anti-replay state and disables operations.
  void zeroize() noexcept;

  /// Returns a snapshot of operational protection and drop counters.
  [[nodiscard]] macsec_counters get_counters() const noexcept;

  /// Returns the next monotonic 64-bit transmit packet number.
  [[nodiscard]] uint64_t next_tx_pn() const noexcept;

  /// Returns the current 2-bit Association Number.
  [[nodiscard]] uint8_t association_number() const noexcept;

  /// Returns true when key material has been zeroized.
  [[nodiscard]] bool is_zeroized() const noexcept { return zeroized_flag.load(std::memory_order_acquire); }

private:
  bool init_gcm_locked(const std::array<uint8_t, MACSEC_SAK_LEN>& key_bytes);
  void build_iv(uint64_t pn, std::array<uint8_t, 12>& iv) const noexcept;
  bool is_replay_locked(uint64_t pn) const noexcept;
  void accept_pn_locked(uint64_t pn) noexcept;

  static constexpr size_t replay_bitmap_words = MACSEC_MAX_REPLAY_WINDOW / 64;

  mutable std::mutex                    mtx;
  std::atomic<bool>                     zeroized_flag{false};
  bool                                  gcm_initialized = false;
  mbedtls_gcm_context                   gcm_ctx{};
  std::array<uint8_t, MACSEC_SAK_LEN>   sak{};
  uint64_t                              sci                = 0;
  uint8_t                               an                 = 0;
  uint32_t                              replay_window_size = 64;
  bool                                  enforce_encryption = true;
  uint64_t                              tx_pn              = 1;
  bool                                  has_rx_pn          = false;
  uint64_t                              max_rx_pn          = 0;
  std::array<uint64_t, replay_bitmap_words> replay_bitmap{};
  macsec_counters                       counters{};
  security::scoped_zeroize_registration zeroize_reg;
};

} // namespace ocudu::ether
