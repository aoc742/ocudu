// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/adt/expected.h"
#include "ocudu/adt/span.h"
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace ocudu::security {

/// Identifier domain for compromised-node remote stun/kill revocation entries.
enum class revocation_id_type : uint8_t {
  /// 3GPP International Mobile Subscriber Identity (TS 23.003, Section 2.2).
  imsi = 0,
  /// 3GPP Subscription Permanent Identifier (TS 23.003, Section 2.2A).
  supi,
  /// 3GPP gNB-DU identifier (TS 38.473, Section 9.3.1.9).
  gnb_du_id,
  /// X.509 certificate SHA-256 fingerprint for peer node authentication.
  cert_fingerprint,
};

/// Returns the canonical string name of a revocation identifier type.
inline constexpr std::string_view to_string(revocation_id_type id_type) noexcept
{
  switch (id_type) {
    case revocation_id_type::imsi:
      return "imsi";
    case revocation_id_type::supi:
      return "supi";
    case revocation_id_type::gnb_du_id:
      return "gnb_du_id";
    case revocation_id_type::cert_fingerprint:
      return "cert_fingerprint";
  }
  return "imsi";
}

/// Parses a canonical string into a revocation identifier type.
inline constexpr std::optional<revocation_id_type> parse_revocation_id_type(std::string_view value) noexcept
{
  if (value == "imsi") {
    return revocation_id_type::imsi;
  }
  if (value == "supi") {
    return revocation_id_type::supi;
  }
  if (value == "gnb_du_id") {
    return revocation_id_type::gnb_du_id;
  }
  if (value == "cert_fingerprint") {
    return revocation_id_type::cert_fingerprint;
  }
  return std::nullopt;
}

/// Signed cryptographic revocation or unban order entry.
struct revocation_entry {
  /// Domain of the revoked node or subscriber identifier.
  revocation_id_type id_type = revocation_id_type::imsi;
  /// Identifier value within id_type.
  std::string identifier;
  /// Monotonic issuance timestamp in Unix epoch milliseconds.
  int64_t issued_ts_ms = 0;
  /// Operator or system justification for the revocation order.
  std::string reason;
  /// Lowercase hexadecimal HMAC-SHA256 signature (64 hex characters).
  std::string signature_hex;

  bool operator==(const revocation_entry& other) const
  {
    return id_type == other.id_type && identifier == other.identifier && issued_ts_ms == other.issued_ts_ms &&
           reason == other.reason && signature_hex == other.signature_hex;
  }
  bool operator!=(const revocation_entry& other) const { return !(*this == other); }
};

/// Summary counts produced while merging remote signed revocation lists received over gossip or PACE links.
struct revocation_merge_result {
  /// Number of newly revoked identifiers added.
  size_t added = 0;
  /// Number of existing revocation entries updated to a newer timestamp.
  size_t updated = 0;
  /// Number of valid entries ignored because local state is equal or newer.
  size_t ignored = 0;
  /// Number of remote entries rejected due to missing key, invalid fields, or failed signature verification.
  size_t rejected = 0;
};

/// Thread-safe manager enforcing HMAC-SHA256 signed compromised-node revocations (FIPS 198-1, NIST SP 800-88).
class revocation_manager
{
public:
  using callback_id     = uint64_t;
  using revocation_cb_t = std::function<void(const revocation_entry&)>;

  /// [Implementation-defined] Expected length in characters of a hex-encoded HMAC-SHA256 digest.
  static constexpr size_t hmac_sha256_hex_len = 64U;

  /// Returns the process-wide revocation manager singleton.
  static revocation_manager& instance();

  explicit revocation_manager(std::vector<uint8_t> hmac_key = {});
  ~revocation_manager();

  revocation_manager(const revocation_manager&)            = delete;
  revocation_manager& operator=(const revocation_manager&) = delete;

  /// Installs or replaces the HMAC-SHA256 verification key; an empty key forces fail-closed rejection.
  void set_signing_key(span<const uint8_t> key);

  /// Installs or replaces the HMAC-SHA256 verification key from raw string bytes.
  void set_signing_key(std::string_view key);

  /// Deterministically wipes the configured HMAC-SHA256 verification key.
  void clear_signing_key() noexcept;

  /// Returns true when a non-empty HMAC-SHA256 verification key is configured.
  [[nodiscard]] bool has_signing_key() const;

  /// Builds the canonical revocation signing payload "<id_type>:<identifier>:<issued_ts_ms>:<reason>".
  static std::string build_canonical_payload(revocation_id_type id_type,
                                             std::string_view   identifier,
                                             int64_t            issued_ts_ms,
                                             std::string_view   reason);

  /// Builds the canonical unban signing payload "unban:<id_type>:<identifier>:<issued_ts_ms>:<reason>".
  static std::string build_unban_canonical_payload(revocation_id_type id_type,
                                                   std::string_view   identifier,
                                                   int64_t            issued_ts_ms,
                                                   std::string_view   reason);

  /// Computes a lowercase hexadecimal MbedTLS HMAC-SHA256 signature over payload using key.
  static expected<std::string, std::string> sign_payload(span<const uint8_t> key, std::string_view payload);

  /// Computes a lowercase hexadecimal MbedTLS HMAC-SHA256 signature for a revocation entry.
  static expected<std::string, std::string> sign_revocation(span<const uint8_t>     key,
                                                            const revocation_entry& entry);

  /// Computes a lowercase hexadecimal MbedTLS HMAC-SHA256 signature for an unban order.
  static expected<std::string, std::string> sign_unban(span<const uint8_t>     key,
                                                       const revocation_entry& unban_order);

  /// Verifies a signed revocation order and applies it monotonically, returning true when state changed.
  expected<bool, std::string> apply_revocation(const revocation_entry& entry);

  /// Verifies a signed unban order and removes any older active revocation, returning true when state changed.
  expected<bool, std::string> apply_unban(const revocation_entry& unban_order);

  /// Returns true when the given identifier is currently revoked.
  [[nodiscard]] bool is_revoked(revocation_id_type id_type, std::string_view identifier) const;

  /// Returns the active revocation entry for the given identifier, or std::nullopt if not revoked.
  [[nodiscard]] std::optional<revocation_entry> get_entry(revocation_id_type id_type,
                                                          std::string_view   identifier) const;

  /// Exports all active signed revocation entries sorted deterministically for gossip replication.
  [[nodiscard]] std::vector<revocation_entry> export_entries() const;

  /// Verifies and monotonically merges remote signed revocations received over gossip or PACE links.
  revocation_merge_result merge_entries(span<const revocation_entry> remote_entries);

  /// Returns the number of currently active revocations.
  [[nodiscard]] size_t active_count() const;

  /// Clears all active revocations and unban watermarks without modifying the signing key.
  void clear();

  /// Registers a callback invoked when a new or updated revocation takes effect.
  callback_id register_on_revoked(revocation_cb_t cb);

  /// Unregisters a previously registered revocation callback, blocking until any in-flight callback finishes.
  void unregister_on_revoked(callback_id id);

private:
  using key_pair = std::pair<revocation_id_type, std::string>;

  struct callback_entry {
    callback_id     id = 0;
    revocation_cb_t callback;
  };

  expected<void, std::string> verify_signature_locked(std::string_view payload,
                                                      std::string_view signature_hex) const;
  void                        notify_revoked(const revocation_entry& entry);

  mutable std::mutex               state_mtx;
  std::vector<uint8_t>             signing_key;
  std::map<key_pair, revocation_entry> active_revocations;
  std::map<key_pair, int64_t>      unban_watermarks;

  mutable std::mutex          cb_mtx;
  callback_id                 next_cb_id = 1;
  std::vector<callback_entry> callbacks;
};

/// RAII handle registering a revocation callback on construction and unregistering it on destruction.
class scoped_revocation_callback
{
public:
  scoped_revocation_callback() = default;

  scoped_revocation_callback(revocation_manager& manager_, revocation_manager::revocation_cb_t cb) :
    manager(&manager_), id(manager->register_on_revoked(std::move(cb)))
  {
  }

  ~scoped_revocation_callback() { reset(); }

  scoped_revocation_callback(const scoped_revocation_callback&)            = delete;
  scoped_revocation_callback& operator=(const scoped_revocation_callback&) = delete;

  scoped_revocation_callback(scoped_revocation_callback&& other) noexcept :
    manager(std::exchange(other.manager, nullptr)), id(std::exchange(other.id, 0))
  {
  }

  scoped_revocation_callback& operator=(scoped_revocation_callback&& other) noexcept
  {
    if (this != &other) {
      reset();
      manager = std::exchange(other.manager, nullptr);
      id      = std::exchange(other.id, 0);
    }
    return *this;
  }

  /// Unregisters the callback if currently active.
  void reset() noexcept
  {
    if (manager != nullptr && id != 0) {
      manager->unregister_on_revoked(id);
      manager = nullptr;
      id      = 0;
    }
  }

  [[nodiscard]] bool active() const noexcept { return manager != nullptr && id != 0; }

private:
  revocation_manager*             manager = nullptr;
  revocation_manager::callback_id id      = 0;
};

} // namespace ocudu::security
