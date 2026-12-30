// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/adt/expected.h"
#include "fmt/format.h"
#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace ocudu {

struct dtls_context_config;

namespace security {

enum class ciphering_algorithm;
enum class integrity_algorithm;

/// Cryptographic compliance profile controlling allowed 3GPP AS algorithms and transport security rules.
enum class defense_crypto_profile : uint8_t {
  /// Standard 3GPP TS 33.501 profile permitting all negotiated algorithms.
  standard = 0,
  /// FIPS 140-3 compliant profile permitting only AES-based algorithms (NEA2/NIA2) and FIPS-approved transport suites.
  fips_140_3 = 1,
  /// NSA CNSA 2.0 compliant profile permitting only AES-based algorithms (NEA2/NIA2) and CNSA 2.0 transport suites.
  cnsa_2_0 = 2,
};

/// Returns the canonical string name of a cryptographic compliance profile.
inline const char* to_string(defense_crypto_profile profile)
{
  switch (profile) {
    case defense_crypto_profile::standard:
      return "standard";
    case defense_crypto_profile::fips_140_3:
      return "fips_140_3";
    case defense_crypto_profile::cnsa_2_0:
      return "cnsa_2_0";
  }
  return "unknown";
}

inline const char* format_as(defense_crypto_profile profile)
{
  return to_string(profile);
}

/// Parses a cryptographic compliance profile string ("standard", "fips_140_3", "cnsa_2_0").
std::optional<defense_crypto_profile> parse_defense_crypto_profile(std::string_view value);

/// Policy parameters governing 3GPP AS algorithm selection, log redaction, and transport security compliance.
struct defense_crypto_policy {
  /// Active compliance profile.
  defense_crypto_profile profile = defense_crypto_profile::standard;
  /// Permits null ciphering (NEA0) when true.
  bool allow_null_ciphering = true;
  /// Permits null integrity protection (NIA0) when true.
  bool allow_null_integrity = false;
  /// Permits SNOW 3G algorithms (NEA1/NIA1) when true.
  bool allow_snow3g = true;
  /// Permits ZUC algorithms (NEA3/NIA3) when true.
  bool allow_zuc = true;
  /// Requires user-plane integrity protection (DRB integrity=required) when true.
  bool require_up_integrity = false;
  /// Requires user-plane confidentiality protection (DRB confidentiality=required) when true.
  bool require_up_confidentiality = false;
  /// Requires transport-layer protection (DTLS/IPsec) when true.
  bool require_transport_security = false;
  /// Redacts raw cryptographic keys from logs when true.
  bool redact_keys_in_logs = true;
};

/// Constructs a policy preset enforcing all requirements of the specified compliance profile.
defense_crypto_policy make_defense_crypto_policy(defense_crypto_profile profile);

/// Sets process-wide key log redaction state.
void set_key_log_redaction_enabled(bool enabled) noexcept;

/// Returns true when raw cryptographic key bytes must be redacted from logs.
bool is_key_log_redaction_enabled() noexcept;

/// Returns true if the given ciphering algorithm complies with the active defense crypto policy.
bool is_ciphering_allowed(ciphering_algorithm algo, const defense_crypto_policy& policy);

/// Returns true if the given ciphering algorithm complies with the specified compliance profile.
bool is_ciphering_allowed(ciphering_algorithm algo, defense_crypto_profile profile);

/// Returns true if the given integrity algorithm complies with the active defense crypto policy.
bool is_integrity_allowed(integrity_algorithm algo, const defense_crypto_policy& policy);

/// Returns true if the given integrity algorithm complies with the specified compliance profile.
bool is_integrity_allowed(integrity_algorithm algo, defense_crypto_profile profile);

/// Filters a ciphering algorithm preference list to retain only algorithms allowed by the policy.
std::array<ciphering_algorithm, 4>
filter_ciphering_preferences(const std::array<ciphering_algorithm, 4>& prefs, const defense_crypto_policy& policy);

/// Filters an integrity algorithm preference list to retain only algorithms allowed by the policy.
std::array<integrity_algorithm, 4>
filter_integrity_preferences(const std::array<integrity_algorithm, 4>& prefs, const defense_crypto_policy& policy);

/// Validates configured AS algorithm preference lists and DRB protection indications against the policy.
expected<void, std::string> validate_security_config(const defense_crypto_policy&              policy,
                                                     const std::array<integrity_algorithm, 4>& int_prefs,
                                                     const std::array<ciphering_algorithm, 4>& enc_prefs,
                                                     bool                                      up_integrity_required = false,
                                                     bool up_confidentiality_required = true);

/// Validates a DTLS context configuration against the given defense cryptographic policy.
expected<void, std::string> validate_dtls_config(const ocudu::dtls_context_config& cfg,
                                                 const defense_crypto_policy&      policy);

/// Validates a DTLS context configuration against the policy derived from its own crypto_profile field.
expected<void, std::string> validate_dtls_config(const ocudu::dtls_context_config& cfg);

} // namespace security
} // namespace ocudu
