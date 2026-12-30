// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/adt/span.h"
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <mbedtls/platform_util.h>
#include <string>
#include <type_traits>

namespace ocudu::security {

/// Overwrites sensitive memory deterministically so the compiler cannot optimize away the wipe
/// (NIST SP 800-88 Rev. 1, FIPS 140-3 IG Section 9.7.B).
inline void secure_zeroize(void* ptr, size_t len) noexcept
{
  if (ptr == nullptr || len == 0) {
    return;
  }
  mbedtls_platform_zeroize(ptr, len);
  std::atomic_signal_fence(std::memory_order_seq_cst);
}

/// Overwrites a contiguous byte span with zeros.
inline void secure_zeroize(span<uint8_t> buf) noexcept
{
  secure_zeroize(buf.data(), buf.size());
}

/// Overwrites a fixed-size array of trivially copyable elements with zeros.
template <typename T, size_t N>
inline void secure_zeroize(std::array<T, N>& arr) noexcept
{
  static_assert(std::is_trivially_copyable_v<T>, "secure_zeroize requires trivially copyable element types");
  secure_zeroize(arr.data(), arr.size() * sizeof(T));
}

/// Overwrites a trivially copyable object with zeros.
template <typename T>
inline void secure_zeroize_object(T& obj) noexcept
{
  static_assert(std::is_trivially_copyable_v<T>, "secure_zeroize_object requires a trivially copyable type");
  secure_zeroize(&obj, sizeof(T));
}

/// Returns a redacted log representation of cryptographic key material containing key length and a truncated
/// SHA-256 fingerprint without exposing raw key bytes.
std::string format_redacted_key(span<const uint8_t> key);

} // namespace ocudu::security
