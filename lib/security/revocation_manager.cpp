// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "ocudu/security/revocation_manager.h"
#include "ocudu/ocudulog/ocudulog.h"
#include "ocudu/security/zeroize.h"
#include "fmt/format.h"
#include <algorithm>
#include <array>
#include <mbedtls/md.h>
#include <mbedtls/platform_util.h>

using namespace ocudu;
using namespace ocudu::security;

namespace {

constexpr size_t SHA256_DIGEST_LEN = 32U;

int hex_nibble(char c) noexcept
{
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
}

bool decode_hex_32(std::string_view hex, std::array<uint8_t, SHA256_DIGEST_LEN>& out) noexcept
{
  if (hex.size() != revocation_manager::hmac_sha256_hex_len) {
    return false;
  }
  for (size_t i = 0; i < SHA256_DIGEST_LEN; ++i) {
    const int hi = hex_nibble(hex[2U * i]);
    const int lo = hex_nibble(hex[2U * i + 1U]);
    if (hi < 0 || lo < 0) {
      return false;
    }
    out[i] = static_cast<uint8_t>((hi << 4U) | lo);
  }
  return true;
}

std::string encode_hex_lower(const std::array<uint8_t, SHA256_DIGEST_LEN>& digest)
{
  static constexpr char hex_chars[] = "0123456789abcdef";
  std::string           out;
  out.resize(SHA256_DIGEST_LEN * 2U);
  for (size_t i = 0; i < SHA256_DIGEST_LEN; ++i) {
    out[2U * i]      = hex_chars[(digest[i] >> 4U) & 0x0FU];
    out[2U * i + 1U] = hex_chars[digest[i] & 0x0FU];
  }
  return out;
}

bool constant_time_equal(const std::array<uint8_t, SHA256_DIGEST_LEN>& lhs,
                         const std::array<uint8_t, SHA256_DIGEST_LEN>& rhs) noexcept
{
  volatile uint8_t diff = 0U;
  for (size_t i = 0; i < SHA256_DIGEST_LEN; ++i) {
    diff = static_cast<uint8_t>(diff | static_cast<uint8_t>(lhs[i] ^ rhs[i]));
  }
  return diff == 0U;
}

expected<std::array<uint8_t, SHA256_DIGEST_LEN>, std::string> compute_hmac_sha256(span<const uint8_t> key,
                                                                                  std::string_view    payload)
{
  if (key.empty()) {
    return make_unexpected(std::string("HMAC-SHA256 signing key is not configured"));
  }
  const mbedtls_md_info_t* md_info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  if (md_info == nullptr) {
    return make_unexpected(std::string("MbedTLS SHA-256 digest algorithm is unavailable"));
  }

  std::array<uint8_t, SHA256_DIGEST_LEN> digest{};
  const auto*                            input_ptr = reinterpret_cast<const unsigned char*>(payload.data());
  const int rc = mbedtls_md_hmac(md_info, key.data(), key.size(), input_ptr, payload.size(), digest.data());
  if (rc != 0) {
    mbedtls_platform_zeroize(digest.data(), digest.size());
    return make_unexpected(fmt::format("MbedTLS HMAC-SHA256 computation failed (rc={})", rc));
  }
  return digest;
}

expected<void, std::string> validate_entry_fields(const revocation_entry& entry)
{
  if (entry.identifier.empty()) {
    return make_unexpected(std::string("Revocation identifier must be non-empty"));
  }
  if (entry.issued_ts_ms < 0) {
    return make_unexpected(std::string("Revocation issued_ts_ms must be non-negative"));
  }
  if (entry.signature_hex.size() != revocation_manager::hmac_sha256_hex_len) {
    return make_unexpected(std::string("Revocation signature must be a 64-character hexadecimal HMAC-SHA256"));
  }
  return {};
}

} // namespace

revocation_manager& revocation_manager::instance()
{
  static revocation_manager singleton;
  return singleton;
}

revocation_manager::revocation_manager(std::vector<uint8_t> hmac_key) : signing_key(std::move(hmac_key)) {}

revocation_manager::~revocation_manager()
{
  clear_signing_key();
}

void revocation_manager::set_signing_key(span<const uint8_t> key)
{
  std::lock_guard<std::mutex> lock(state_mtx);
  if (!signing_key.empty()) {
    secure_zeroize(signing_key.data(), signing_key.size());
  }
  signing_key.assign(key.begin(), key.end());
}

void revocation_manager::set_signing_key(std::string_view key)
{
  const auto* ptr = reinterpret_cast<const uint8_t*>(key.data());
  set_signing_key(span<const uint8_t>(ptr, key.size()));
}

void revocation_manager::clear_signing_key() noexcept
{
  std::lock_guard<std::mutex> lock(state_mtx);
  if (!signing_key.empty()) {
    secure_zeroize(signing_key.data(), signing_key.size());
    signing_key.clear();
  }
}

bool revocation_manager::has_signing_key() const
{
  std::lock_guard<std::mutex> lock(state_mtx);
  return !signing_key.empty();
}

std::string revocation_manager::build_canonical_payload(revocation_id_type id_type,
                                                        std::string_view   identifier,
                                                        int64_t            issued_ts_ms,
                                                        std::string_view   reason)
{
  return fmt::format("{}:{}:{}:{}", to_string(id_type), identifier, issued_ts_ms, reason);
}

std::string revocation_manager::build_unban_canonical_payload(revocation_id_type id_type,
                                                              std::string_view   identifier,
                                                              int64_t            issued_ts_ms,
                                                              std::string_view   reason)
{
  return fmt::format("unban:{}:{}:{}:{}", to_string(id_type), identifier, issued_ts_ms, reason);
}

expected<std::string, std::string> revocation_manager::sign_payload(span<const uint8_t> key, std::string_view payload)
{
  auto digest = compute_hmac_sha256(key, payload);
  if (!digest.has_value()) {
    return make_unexpected(digest.error());
  }
  std::string hex = encode_hex_lower(*digest);
  mbedtls_platform_zeroize(digest->data(), digest->size());
  return hex;
}

expected<std::string, std::string> revocation_manager::sign_revocation(span<const uint8_t>     key,
                                                                       const revocation_entry& entry)
{
  return sign_payload(key, build_canonical_payload(entry.id_type, entry.identifier, entry.issued_ts_ms, entry.reason));
}

expected<std::string, std::string> revocation_manager::sign_unban(span<const uint8_t>     key,
                                                                  const revocation_entry& unban_order)
{
  return sign_payload(
      key,
      build_unban_canonical_payload(
          unban_order.id_type, unban_order.identifier, unban_order.issued_ts_ms, unban_order.reason));
}

expected<void, std::string> revocation_manager::verify_signature_locked(std::string_view payload,
                                                                        std::string_view signature_hex) const
{
  if (signing_key.empty()) {
    return make_unexpected(std::string("Revocation signing key is not configured (fail-closed)"));
  }

  std::array<uint8_t, SHA256_DIGEST_LEN> provided{};
  if (!decode_hex_32(signature_hex, provided)) {
    return make_unexpected(std::string("Malformed hexadecimal HMAC-SHA256 signature"));
  }

  auto expected_digest = compute_hmac_sha256(signing_key, payload);
  if (!expected_digest.has_value()) {
    mbedtls_platform_zeroize(provided.data(), provided.size());
    return make_unexpected(expected_digest.error());
  }

  const bool match = constant_time_equal(*expected_digest, provided);
  mbedtls_platform_zeroize(provided.data(), provided.size());
  mbedtls_platform_zeroize(expected_digest->data(), expected_digest->size());

  if (!match) {
    return make_unexpected(std::string("HMAC-SHA256 signature verification failed"));
  }
  return {};
}

void revocation_manager::notify_revoked(const revocation_entry& entry)
{
  // Hold cb_mtx across invocation so concurrent unregister_on_revoked calls wait for completion.
  std::lock_guard<std::mutex> lock(cb_mtx);
  for (const auto& cb_entry : callbacks) {
    if (cb_entry.callback) {
      cb_entry.callback(entry);
    }
  }
}

expected<bool, std::string> revocation_manager::apply_revocation(const revocation_entry& entry)
{
  if (auto valid = validate_entry_fields(entry); !valid.has_value()) {
    return make_unexpected(valid.error());
  }

  const std::string payload = build_canonical_payload(entry.id_type, entry.identifier, entry.issued_ts_ms, entry.reason);
  bool              changed = false;

  {
    std::lock_guard<std::mutex> lock(state_mtx);
    if (auto sig_ok = verify_signature_locked(payload, entry.signature_hex); !sig_ok.has_value()) {
      auto& logger = ocudulog::fetch_basic_logger("SEC");
      logger.warning("Rejected revocation order for {}:{} ({})",
                     to_string(entry.id_type),
                     entry.identifier,
                     sig_ok.error());
      return make_unexpected(sig_ok.error());
    }

    const key_pair key{entry.id_type, entry.identifier};

    // Ignore revocations superseded by an equal or newer signed unban order.
    if (auto unban_it = unban_watermarks.find(key);
        unban_it != unban_watermarks.end() && unban_it->second >= entry.issued_ts_ms) {
      return false;
    }

    auto rev_it = active_revocations.find(key);
    if (rev_it != active_revocations.end() && rev_it->second.issued_ts_ms >= entry.issued_ts_ms) {
      return false;
    }

    active_revocations[key] = entry;
    changed                 = true;
  }

  if (changed) {
    auto& logger = ocudulog::fetch_basic_logger("SEC");
    logger.warning("Applied signed revocation for {}:{} (ts_ms={}, reason={})",
                   to_string(entry.id_type),
                   entry.identifier,
                   entry.issued_ts_ms,
                   entry.reason);
    notify_revoked(entry);
  }
  return changed;
}

expected<bool, std::string> revocation_manager::apply_unban(const revocation_entry& unban_order)
{
  if (auto valid = validate_entry_fields(unban_order); !valid.has_value()) {
    return make_unexpected(valid.error());
  }

  const std::string payload = build_unban_canonical_payload(
      unban_order.id_type, unban_order.identifier, unban_order.issued_ts_ms, unban_order.reason);

  std::lock_guard<std::mutex> lock(state_mtx);
  if (auto sig_ok = verify_signature_locked(payload, unban_order.signature_hex); !sig_ok.has_value()) {
    auto& logger = ocudulog::fetch_basic_logger("SEC");
    logger.warning("Rejected unban order for {}:{} ({})",
                   to_string(unban_order.id_type),
                   unban_order.identifier,
                   sig_ok.error());
    return make_unexpected(sig_ok.error());
  }

  const key_pair key{unban_order.id_type, unban_order.identifier};
  auto&          watermark = unban_watermarks[key];
  if (unban_order.issued_ts_ms > watermark) {
    watermark = unban_order.issued_ts_ms;
  }

  auto rev_it = active_revocations.find(key);
  if (rev_it != active_revocations.end() && unban_order.issued_ts_ms >= rev_it->second.issued_ts_ms) {
    active_revocations.erase(rev_it);
    auto& logger = ocudulog::fetch_basic_logger("SEC");
    logger.info("Applied signed unban for {}:{} (ts_ms={})",
                to_string(unban_order.id_type),
                unban_order.identifier,
                unban_order.issued_ts_ms);
    return true;
  }
  return false;
}

bool revocation_manager::is_revoked(revocation_id_type id_type, std::string_view identifier) const
{
  std::lock_guard<std::mutex> lock(state_mtx);
  return active_revocations.find(key_pair{id_type, std::string(identifier)}) != active_revocations.end();
}

std::optional<revocation_entry> revocation_manager::get_entry(revocation_id_type id_type,
                                                              std::string_view   identifier) const
{
  std::lock_guard<std::mutex> lock(state_mtx);
  auto                        it = active_revocations.find(key_pair{id_type, std::string(identifier)});
  if (it == active_revocations.end()) {
    return std::nullopt;
  }
  return it->second;
}

std::vector<revocation_entry> revocation_manager::export_entries() const
{
  std::lock_guard<std::mutex>   lock(state_mtx);
  std::vector<revocation_entry> out;
  out.reserve(active_revocations.size());
  for (const auto& kv : active_revocations) {
    out.push_back(kv.second);
  }
  return out;
}

revocation_merge_result revocation_manager::merge_entries(span<const revocation_entry> remote_entries)
{
  revocation_merge_result       summary{};
  std::vector<revocation_entry> to_notify;

  {
    std::lock_guard<std::mutex> lock(state_mtx);
    for (const auto& entry : remote_entries) {
      if (auto valid = validate_entry_fields(entry); !valid.has_value()) {
        ++summary.rejected;
        continue;
      }

      const std::string payload =
          build_canonical_payload(entry.id_type, entry.identifier, entry.issued_ts_ms, entry.reason);
      if (auto sig_ok = verify_signature_locked(payload, entry.signature_hex); !sig_ok.has_value()) {
        ++summary.rejected;
        continue;
      }

      const key_pair key{entry.id_type, entry.identifier};
      if (auto unban_it = unban_watermarks.find(key);
          unban_it != unban_watermarks.end() && unban_it->second >= entry.issued_ts_ms) {
        ++summary.ignored;
        continue;
      }

      auto rev_it = active_revocations.find(key);
      if (rev_it == active_revocations.end()) {
        active_revocations.emplace(key, entry);
        ++summary.added;
        to_notify.push_back(entry);
      } else if (entry.issued_ts_ms > rev_it->second.issued_ts_ms) {
        rev_it->second = entry;
        ++summary.updated;
        to_notify.push_back(entry);
      } else {
        ++summary.ignored;
      }
    }
  }

  for (const auto& entry : to_notify) {
    notify_revoked(entry);
  }
  return summary;
}

size_t revocation_manager::active_count() const
{
  std::lock_guard<std::mutex> lock(state_mtx);
  return active_revocations.size();
}

void revocation_manager::clear()
{
  std::lock_guard<std::mutex> lock(state_mtx);
  active_revocations.clear();
  unban_watermarks.clear();
}

revocation_manager::callback_id revocation_manager::register_on_revoked(revocation_cb_t cb)
{
  if (!cb) {
    return 0;
  }
  std::lock_guard<std::mutex> lock(cb_mtx);
  const callback_id           id = next_cb_id++;
  callbacks.push_back(callback_entry{id, std::move(cb)});
  return id;
}

void revocation_manager::unregister_on_revoked(callback_id id)
{
  if (id == 0) {
    return;
  }
  std::lock_guard<std::mutex> lock(cb_mtx);
  callbacks.erase(std::remove_if(callbacks.begin(), callbacks.end(), [id](const callback_entry& e) { return e.id == id; }),
                  callbacks.end());
}
