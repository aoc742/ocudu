// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI

#include "macsec_protector.h"
#include "ocudu/security/zeroize.h"
#include <algorithm>
#include <cstring>

namespace ocudu::ether {

namespace {

/// Ethernet MAC header length (6B destination MAC + 6B source MAC).
constexpr size_t eth_mac_addrs_len = 12;

/// Minimum valid Ethernet header length (DST MAC + SRC MAC + 2B EtherType).
constexpr size_t min_eth_frame_len = 14;

/// SecTAG TCI flags: SC=1 (0x20), E=1 (0x08), C=1 (0x04) per IEEE 802.1AE Section 9.5.
constexpr uint8_t sectag_tci_encrypted = 0x2Cu;
constexpr uint8_t sectag_tci_auth_only = 0x20u;

void write_be32(uint8_t* dst, uint32_t val) noexcept
{
  dst[0] = static_cast<uint8_t>((val >> 24u) & 0xFFu);
  dst[1] = static_cast<uint8_t>((val >> 16u) & 0xFFu);
  dst[2] = static_cast<uint8_t>((val >> 8u) & 0xFFu);
  dst[3] = static_cast<uint8_t>(val & 0xFFu);
}

uint32_t read_be32(const uint8_t* src) noexcept
{
  return (static_cast<uint32_t>(src[0]) << 24u) | (static_cast<uint32_t>(src[1]) << 16u) |
         (static_cast<uint32_t>(src[2]) << 8u) | static_cast<uint32_t>(src[3]);
}

void write_be64(uint8_t* dst, uint64_t val) noexcept
{
  for (int i = 7; i >= 0; --i) {
    dst[7 - i] = static_cast<uint8_t>((val >> (i * 8)) & 0xFFu);
  }
}

uint64_t read_be64(const uint8_t* src) noexcept
{
  uint64_t val = 0;
  for (int i = 0; i < 8; ++i) {
    val = (val << 8u) | static_cast<uint64_t>(src[i]);
  }
  return val;
}

} // namespace

macsec_protector::macsec_protector(const macsec_config& cfg) :
  sci(cfg.sci),
  an(static_cast<uint8_t>(cfg.association_number & 0x03u)),
  replay_window_size(std::clamp(cfg.replay_window_size, 1u, MACSEC_MAX_REPLAY_WINDOW)),
  enforce_encryption(cfg.enforce_encryption)
{
  mbedtls_gcm_init(&gcm_ctx);
  init_gcm_locked(cfg.sak);
  zeroize_reg = security::scoped_zeroize_registration(
      security::emergency_zeroize_registry::instance(), "ofh_macsec_protector", [this]() { zeroize(); });
}

macsec_protector::~macsec_protector()
{
  zeroize_reg.reset();
  zeroize();
}

bool macsec_protector::init_gcm_locked(const std::array<uint8_t, MACSEC_SAK_LEN>& key_bytes)
{
  if (gcm_initialized) {
    mbedtls_gcm_free(&gcm_ctx);
    security::secure_zeroize(&gcm_ctx, sizeof(gcm_ctx));
    mbedtls_gcm_init(&gcm_ctx);
    gcm_initialized = false;
  }

  sak = key_bytes;
  const int ret = mbedtls_gcm_setkey(&gcm_ctx, MBEDTLS_CIPHER_ID_AES, sak.data(), MACSEC_SAK_LEN * 8u);
  if (ret != 0) {
    security::secure_zeroize(sak);
    return false;
  }
  gcm_initialized = true;
  zeroized_flag.store(false, std::memory_order_release);
  return true;
}

void macsec_protector::build_iv(uint64_t pn, std::array<uint8_t, 12>& iv) const noexcept
{
  // Fold 64-bit SCI into the 32-bit IV salt prefix and append the strictly monotonic 64-bit PN.
  const uint32_t sci_salt = static_cast<uint32_t>((sci >> 32u) ^ (sci & 0xFFFFFFFFu));
  write_be32(iv.data(), sci_salt);
  write_be64(iv.data() + 4, pn);
}

bool macsec_protector::is_replay_locked(uint64_t pn) const noexcept
{
  if (pn == 0) {
    return true;
  }
  if (!has_rx_pn) {
    return false;
  }
  if (pn > max_rx_pn) {
    return false;
  }
  const uint64_t delta = max_rx_pn - pn;
  if (delta >= replay_window_size) {
    return true;
  }
  const size_t word_idx = static_cast<size_t>(delta / 64u);
  const size_t bit_idx  = static_cast<size_t>(delta % 64u);
  return (replay_bitmap[word_idx] & (uint64_t{1} << bit_idx)) != 0;
}

void macsec_protector::accept_pn_locked(uint64_t pn) noexcept
{
  if (!has_rx_pn) {
    has_rx_pn = true;
    max_rx_pn = pn;
    replay_bitmap.fill(0);
    replay_bitmap[0] = uint64_t{1};
    return;
  }

  if (pn > max_rx_pn) {
    const uint64_t shift = pn - max_rx_pn;
    if (shift >= replay_window_size) {
      replay_bitmap.fill(0);
    } else {
      const size_t word_shift = static_cast<size_t>(shift / 64u);
      const size_t bit_shift  = static_cast<size_t>(shift % 64u);
      for (int i = static_cast<int>(replay_bitmap_words) - 1; i >= 0; --i) {
        uint64_t val = 0;
        if (i >= static_cast<int>(word_shift)) {
          val = replay_bitmap[static_cast<size_t>(i) - word_shift] << bit_shift;
          if (bit_shift != 0 && i > static_cast<int>(word_shift)) {
            val |= replay_bitmap[static_cast<size_t>(i) - word_shift - 1] >> (64u - bit_shift);
          }
        }
        replay_bitmap[static_cast<size_t>(i)] = val;
      }
    }
    max_rx_pn = pn;
    replay_bitmap[0] |= uint64_t{1};
    return;
  }

  const uint64_t delta    = max_rx_pn - pn;
  const size_t   word_idx = static_cast<size_t>(delta / 64u);
  const size_t   bit_idx  = static_cast<size_t>(delta % 64u);
  replay_bitmap[word_idx] |= (uint64_t{1} << bit_idx);
}

expected<size_t, macsec_status> macsec_protector::protect(span<const uint8_t> plaintext_frame,
                                                          span<uint8_t>       out_protected_frame)
{
  std::lock_guard<std::mutex> lock(mtx);
  if (zeroized_flag.load(std::memory_order_acquire)) {
    ++counters.tx_dropped_frames;
    return make_unexpected(macsec_status::zeroized);
  }
  if (!gcm_initialized) {
    ++counters.tx_dropped_frames;
    return make_unexpected(macsec_status::not_initialized);
  }
  if (plaintext_frame.size() < min_eth_frame_len) {
    ++counters.tx_dropped_frames;
    return make_unexpected(macsec_status::frame_too_short);
  }
  const size_t out_len = plaintext_frame.size() + MACSEC_OVERHEAD_BYTES;
  if (out_protected_frame.size() < out_len) {
    ++counters.tx_dropped_frames;
    return make_unexpected(macsec_status::output_too_small);
  }

  const uint64_t pn = tx_pn;
  if (pn == UINT64_MAX) {
    // Exhausted 64-bit packet number space; refuse to wrap GCM nonce.
    ++counters.tx_dropped_frames;
    return make_unexpected(macsec_status::crypto_error);
  }

  // Copy Ethernet destination and source MAC addresses (12B) into the output AAD prefix.
  std::memcpy(out_protected_frame.data(), plaintext_frame.data(), eth_mac_addrs_len);

  // Build 16-byte SecTAG: EtherType (0x88E5) | TCI/AN | SL(0) | SCI_low32 | PN64.
  uint8_t* sectag = out_protected_frame.data() + eth_mac_addrs_len;
  sectag[0]       = static_cast<uint8_t>((MACSEC_ETH_TYPE >> 8u) & 0xFFu);
  sectag[1]       = static_cast<uint8_t>(MACSEC_ETH_TYPE & 0xFFu);
  sectag[2]       = static_cast<uint8_t>((enforce_encryption ? sectag_tci_encrypted : sectag_tci_auth_only) | (an & 0x03u));
  sectag[3]       = 0x00u;
  write_be32(sectag + 4, static_cast<uint32_t>(sci & 0xFFFFFFFFu));
  write_be64(sectag + 8, pn);

  std::array<uint8_t, 12> iv{};
  build_iv(pn, iv);

  const size_t   aad_len     = eth_mac_addrs_len + MACSEC_SECTAG_SIZE;
  const size_t   payload_len = plaintext_frame.size() - eth_mac_addrs_len;
  uint8_t*       cipher_dst  = out_protected_frame.data() + aad_len;
  uint8_t*       icv_dst     = cipher_dst + payload_len;

  int ret = 0;
  if (enforce_encryption) {
    ret = mbedtls_gcm_crypt_and_tag(&gcm_ctx,
                                    MBEDTLS_GCM_ENCRYPT,
                                    payload_len,
                                    iv.data(),
                                    iv.size(),
                                    out_protected_frame.data(),
                                    aad_len,
                                    plaintext_frame.data() + eth_mac_addrs_len,
                                    cipher_dst,
                                    MACSEC_ICV_SIZE,
                                    icv_dst);
  } else {
    // Integrity-only mode: copy payload verbatim and authenticate header + payload as AAD.
    std::memcpy(cipher_dst, plaintext_frame.data() + eth_mac_addrs_len, payload_len);
    ret = mbedtls_gcm_crypt_and_tag(&gcm_ctx,
                                    MBEDTLS_GCM_ENCRYPT,
                                    0,
                                    iv.data(),
                                    iv.size(),
                                    out_protected_frame.data(),
                                    aad_len + payload_len,
                                    nullptr,
                                    nullptr,
                                    MACSEC_ICV_SIZE,
                                    icv_dst);
  }

  security::secure_zeroize(iv);

  if (ret != 0) {
    ++counters.tx_dropped_frames;
    return make_unexpected(macsec_status::crypto_error);
  }

  ++tx_pn;
  ++counters.tx_protected_frames;
  return out_len;
}

expected<size_t, macsec_status> macsec_protector::unprotect(span<const uint8_t> protected_frame,
                                                            span<uint8_t>       out_plaintext_frame)
{
  std::lock_guard<std::mutex> lock(mtx);
  if (zeroized_flag.load(std::memory_order_acquire)) {
    ++counters.rx_auth_failures;
    return make_unexpected(macsec_status::zeroized);
  }
  if (!gcm_initialized) {
    ++counters.rx_auth_failures;
    return make_unexpected(macsec_status::not_initialized);
  }
  if (protected_frame.size() < min_eth_frame_len + MACSEC_OVERHEAD_BYTES) {
    ++counters.rx_malformed_drops;
    return make_unexpected(macsec_status::frame_too_short);
  }

  const size_t plain_len = protected_frame.size() - MACSEC_OVERHEAD_BYTES;
  if (out_plaintext_frame.size() < plain_len) {
    ++counters.rx_malformed_drops;
    return make_unexpected(macsec_status::output_too_small);
  }

  const uint8_t* sectag    = protected_frame.data() + eth_mac_addrs_len;
  const uint16_t eth_type  = static_cast<uint16_t>((static_cast<uint16_t>(sectag[0]) << 8u) | sectag[1]);
  if (eth_type != MACSEC_ETH_TYPE) {
    ++counters.rx_malformed_drops;
    return make_unexpected(macsec_status::invalid_ethertype);
  }

  const uint8_t  tci_an       = sectag[2];
  const bool     is_encrypted = (tci_an & 0x0Cu) == 0x0Cu;
  const uint8_t  rx_an        = static_cast<uint8_t>(tci_an & 0x03u);
  const uint32_t rx_sci_low   = read_be32(sectag + 4);
  const uint64_t rx_pn        = read_be64(sectag + 8);

  if (rx_an != an || rx_sci_low != static_cast<uint32_t>(sci & 0xFFFFFFFFu) || is_encrypted != enforce_encryption) {
    ++counters.rx_auth_failures;
    return make_unexpected(macsec_status::auth_failed);
  }

  if (is_replay_locked(rx_pn)) {
    ++counters.rx_replay_drops;
    return make_unexpected(macsec_status::replay_rejected);
  }

  std::array<uint8_t, 12> iv{};
  build_iv(rx_pn, iv);

  const size_t   aad_len     = eth_mac_addrs_len + MACSEC_SECTAG_SIZE;
  const size_t   payload_len = plain_len - eth_mac_addrs_len;
  const uint8_t* cipher_src  = protected_frame.data() + aad_len;
  const uint8_t* icv_src     = cipher_src + payload_len;

  std::memcpy(out_plaintext_frame.data(), protected_frame.data(), eth_mac_addrs_len);

  int ret = 0;
  if (is_encrypted) {
    ret = mbedtls_gcm_auth_decrypt(&gcm_ctx,
                                   payload_len,
                                   iv.data(),
                                   iv.size(),
                                   protected_frame.data(),
                                   aad_len,
                                   icv_src,
                                   MACSEC_ICV_SIZE,
                                   cipher_src,
                                   out_plaintext_frame.data() + eth_mac_addrs_len);
  } else {
    ret = mbedtls_gcm_auth_decrypt(&gcm_ctx,
                                   0,
                                   iv.data(),
                                   iv.size(),
                                   protected_frame.data(),
                                   aad_len + payload_len,
                                   icv_src,
                                   MACSEC_ICV_SIZE,
                                   nullptr,
                                   nullptr);
    if (ret == 0) {
      std::memcpy(out_plaintext_frame.data() + eth_mac_addrs_len, cipher_src, payload_len);
    }
  }

  security::secure_zeroize(iv);

  if (ret != 0) {
    // Never release unauthenticated bytes or advance the replay window on verification failure.
    security::secure_zeroize(out_plaintext_frame.data(), plain_len);
    ++counters.rx_auth_failures;
    return make_unexpected(macsec_status::auth_failed);
  }

  accept_pn_locked(rx_pn);
  ++counters.rx_verified_frames;
  return plain_len;
}

bool macsec_protector::rotate_key(const std::array<uint8_t, MACSEC_SAK_LEN>& new_sak, std::optional<uint8_t> new_an)
{
  std::lock_guard<std::mutex> lock(mtx);
  security::secure_zeroize(sak);
  if (!init_gcm_locked(new_sak)) {
    return false;
  }
  an        = new_an.has_value() ? static_cast<uint8_t>(*new_an & 0x03u) : static_cast<uint8_t>((an + 1u) & 0x03u);
  tx_pn     = 1;
  has_rx_pn = false;
  max_rx_pn = 0;
  replay_bitmap.fill(0);
  ++counters.key_rotations;
  return true;
}

void macsec_protector::zeroize() noexcept
{
  zeroized_flag.store(true, std::memory_order_release);
  std::lock_guard<std::mutex> lock(mtx);
  if (gcm_initialized) {
    mbedtls_gcm_free(&gcm_ctx);
    gcm_initialized = false;
  }
  security::secure_zeroize(&gcm_ctx, sizeof(gcm_ctx));
  security::secure_zeroize(sak);
  has_rx_pn = false;
  max_rx_pn = 0;
  replay_bitmap.fill(0);
}

macsec_counters macsec_protector::get_counters() const noexcept
{
  std::lock_guard<std::mutex> lock(mtx);
  return counters;
}

uint64_t macsec_protector::next_tx_pn() const noexcept
{
  std::lock_guard<std::mutex> lock(mtx);
  return tx_pn;
}

uint8_t macsec_protector::association_number() const noexcept
{
  std::lock_guard<std::mutex> lock(mtx);
  return an;
}

} // namespace ocudu::ether
