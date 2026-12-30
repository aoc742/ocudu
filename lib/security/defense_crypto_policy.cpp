// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "ocudu/security/defense_crypto_policy.h"
#include "ocudu/gateways/dtls_context_config.h"
#include "ocudu/security/security.h"
#include "ocudu/security/ssl.h"
#include "ocudu/security/zeroize.h"
#include "fmt/format.h"
#include <algorithm>
#include <atomic>
#include <sstream>
#include <vector>

#if !OCUDU_MBEDTLS_PSA
#include <mbedtls/md.h>
#endif

namespace ocudu::security {

namespace {

std::atomic<bool> g_key_log_redaction_enabled{true};

std::vector<std::string> split_colon_list(const std::string& input)
{
  std::vector<std::string> tokens;
  std::stringstream        ss(input);
  std::string              item;
  while (std::getline(ss, item, ':')) {
    if (!item.empty()) {
      tokens.push_back(item);
    }
  }
  return tokens;
}

bool is_cnsa_dtls_cipher(const std::string& cipher)
{
  return cipher == "ECDHE-ECDSA-AES256-GCM-SHA384" || cipher == "ECDHE-RSA-AES256-GCM-SHA384";
}

bool is_fips_dtls_cipher(const std::string& cipher)
{
  return is_cnsa_dtls_cipher(cipher) || cipher == "ECDHE-ECDSA-AES128-GCM-SHA256" ||
         cipher == "ECDHE-RSA-AES128-GCM-SHA256";
}

bool is_cnsa_ecdh_curve(const std::string& curve)
{
  return curve == "P-384" || curve == "P-521" || curve == "secp384r1" || curve == "secp521r1";
}

bool is_fips_ecdh_curve(const std::string& curve)
{
  return is_cnsa_ecdh_curve(curve) || curve == "P-256" || curve == "prime256v1" || curve == "secp256r1";
}

} // namespace

std::string format_redacted_key(span<const uint8_t> key)
{
  std::array<uint8_t, 32> digest{};
#if OCUDU_MBEDTLS_PSA
  size_t out_len = 0;
  if (crypto_init() == 0) {
    psa_hash_compute(PSA_ALG_SHA_256, key.data(), key.size(), digest.data(), digest.size(), &out_len);
  }
#else
  const mbedtls_md_info_t* md_info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
  if (md_info != nullptr) {
    mbedtls_md(md_info, key.data(), key.size(), digest.data());
  }
#endif
  std::string out = fmt::format(
      "[REDACTED len={} fp={:02x}{:02x}{:02x}{:02x}]", key.size(), digest[0], digest[1], digest[2], digest[3]);
  secure_zeroize(digest);
  return out;
}

std::optional<defense_crypto_profile> parse_defense_crypto_profile(std::string_view value)
{
  if (value == "standard") {
    return defense_crypto_profile::standard;
  }
  if (value == "fips_140_3") {
    return defense_crypto_profile::fips_140_3;
  }
  if (value == "cnsa_2_0") {
    return defense_crypto_profile::cnsa_2_0;
  }
  return std::nullopt;
}

defense_crypto_policy make_defense_crypto_policy(defense_crypto_profile profile)
{
  defense_crypto_policy policy{};
  policy.profile = profile;
  switch (profile) {
    case defense_crypto_profile::standard:
      policy.allow_null_ciphering       = true;
      policy.allow_null_integrity       = false;
      policy.allow_snow3g               = true;
      policy.allow_zuc                  = true;
      policy.require_up_integrity       = false;
      policy.require_up_confidentiality = false;
      policy.require_transport_security = false;
      policy.redact_keys_in_logs        = true;
      break;
    case defense_crypto_profile::fips_140_3:
    case defense_crypto_profile::cnsa_2_0:
      // FIPS 140-3 and NSA CNSA 2.0 prohibit null crypto (NEA0/NIA0), SNOW 3G (NEA1/NIA1), and ZUC (NEA3/NIA3).
      policy.allow_null_ciphering       = false;
      policy.allow_null_integrity       = false;
      policy.allow_snow3g               = false;
      policy.allow_zuc                  = false;
      policy.require_up_integrity       = true;
      policy.require_up_confidentiality = true;
      policy.require_transport_security = true;
      policy.redact_keys_in_logs        = true;
      break;
  }
  return policy;
}

void set_key_log_redaction_enabled(bool enabled) noexcept
{
  g_key_log_redaction_enabled.store(enabled, std::memory_order_relaxed);
}

bool is_key_log_redaction_enabled() noexcept
{
  return g_key_log_redaction_enabled.load(std::memory_order_relaxed);
}

bool is_ciphering_allowed(ciphering_algorithm algo, const defense_crypto_policy& policy)
{
  switch (algo) {
    case ciphering_algorithm::nea0:
      return policy.allow_null_ciphering && policy.profile == defense_crypto_profile::standard;
    case ciphering_algorithm::nea1:
      return policy.allow_snow3g && policy.profile == defense_crypto_profile::standard;
    case ciphering_algorithm::nea2:
      return true;
    case ciphering_algorithm::nea3:
      return policy.allow_zuc && policy.profile == defense_crypto_profile::standard;
  }
  return false;
}

bool is_ciphering_allowed(ciphering_algorithm algo, defense_crypto_profile profile)
{
  return is_ciphering_allowed(algo, make_defense_crypto_policy(profile));
}

bool is_integrity_allowed(integrity_algorithm algo, const defense_crypto_policy& policy)
{
  switch (algo) {
    case integrity_algorithm::nia0:
      return policy.allow_null_integrity && policy.profile == defense_crypto_profile::standard;
    case integrity_algorithm::nia1:
      return policy.allow_snow3g && policy.profile == defense_crypto_profile::standard;
    case integrity_algorithm::nia2:
      return true;
    case integrity_algorithm::nia3:
      return policy.allow_zuc && policy.profile == defense_crypto_profile::standard;
  }
  return false;
}

bool is_integrity_allowed(integrity_algorithm algo, defense_crypto_profile profile)
{
  return is_integrity_allowed(algo, make_defense_crypto_policy(profile));
}

std::array<ciphering_algorithm, 4>
filter_ciphering_preferences(const std::array<ciphering_algorithm, 4>& prefs, const defense_crypto_policy& policy)
{
  std::array<ciphering_algorithm, 4> filtered{};
  size_t                             out_idx = 0;
  for (size_t i = 0; i < prefs.size(); ++i) {
    const ciphering_algorithm algo = prefs[i];
    if (!is_ciphering_allowed(algo, policy)) {
      continue;
    }
    bool duplicate = false;
    for (size_t j = 0; j < out_idx; ++j) {
      if (filtered[j] == algo) {
        duplicate = true;
        break;
      }
    }
    if (!duplicate) {
      filtered[out_idx++] = algo;
    }
  }
  if (out_idx == 0) {
    // No allowed algorithm remained; fill with NEA0 so policy-enforced selection rejects it.
    filtered.fill(ciphering_algorithm::nea0);
    return filtered;
  }
  for (; out_idx < filtered.size(); ++out_idx) {
    filtered[out_idx] = filtered[0];
  }
  return filtered;
}

std::array<integrity_algorithm, 4>
filter_integrity_preferences(const std::array<integrity_algorithm, 4>& prefs, const defense_crypto_policy& policy)
{
  std::array<integrity_algorithm, 4> filtered{};
  filtered.fill(integrity_algorithm::nia0);
  size_t out_idx = 0;
  for (size_t i = 0; i < prefs.size(); ++i) {
    const integrity_algorithm algo = prefs[i];
    if (algo == integrity_algorithm::nia0) {
      break;
    }
    if (!is_integrity_allowed(algo, policy)) {
      continue;
    }
    bool duplicate = false;
    for (size_t j = 0; j < out_idx; ++j) {
      if (filtered[j] == algo) {
        duplicate = true;
        break;
      }
    }
    if (!duplicate) {
      filtered[out_idx++] = algo;
    }
  }
  return filtered;
}

expected<void, std::string> validate_security_config(const defense_crypto_policy&              policy,
                                                     const std::array<integrity_algorithm, 4>& int_prefs,
                                                     const std::array<ciphering_algorithm, 4>& enc_prefs,
                                                     bool                                      up_integrity_required,
                                                     bool up_confidentiality_required)
{
  if (policy.require_up_integrity && !up_integrity_required) {
    return make_unexpected(
        fmt::format("Defense crypto profile '{}' requires user-plane integrity protection to be 'required'",
                    to_string(policy.profile)));
  }
  if (policy.require_up_confidentiality && !up_confidentiality_required) {
    return make_unexpected(
        fmt::format("Defense crypto profile '{}' requires user-plane confidentiality protection to be 'required'",
                    to_string(policy.profile)));
  }

  bool has_allowed_int = false;
  for (size_t i = 0; i < int_prefs.size(); ++i) {
    const integrity_algorithm algo = int_prefs[i];
    // NIA0 is the unconfigured sentinel in fixed-size preference arrays; duplicate entries mark padding.
    if (algo == integrity_algorithm::nia0) {
      break;
    }
    if (std::find(int_prefs.begin(), int_prefs.begin() + i, algo) != int_prefs.begin() + i) {
      break;
    }
    if (!is_integrity_allowed(algo, policy)) {
      return make_unexpected(fmt::format("Integrity algorithm NIA{} is prohibited by defense crypto profile '{}'",
                                         to_number(algo),
                                         to_string(policy.profile)));
    }
    has_allowed_int = true;
  }
  if (!has_allowed_int) {
    return make_unexpected(fmt::format("No permitted integrity algorithm configured for defense crypto profile '{}'",
                                       to_string(policy.profile)));
  }

  bool has_allowed_enc = false;
  for (size_t i = 0; i < enc_prefs.size(); ++i) {
    const ciphering_algorithm algo = enc_prefs[i];
    if (std::find(enc_prefs.begin(), enc_prefs.begin() + i, algo) != enc_prefs.begin() + i) {
      break;
    }
    if (!is_ciphering_allowed(algo, policy)) {
      return make_unexpected(fmt::format("Ciphering algorithm NEA{} is prohibited by defense crypto profile '{}'",
                                         to_number(algo),
                                         to_string(policy.profile)));
    }
    has_allowed_enc = true;
  }
  if (!has_allowed_enc) {
    return make_unexpected(fmt::format("No permitted ciphering algorithm configured for defense crypto profile '{}'",
                                       to_string(policy.profile)));
  }

  return {};
}

expected<void, std::string> validate_dtls_config(const ocudu::dtls_context_config& cfg,
                                                 const defense_crypto_policy&      policy)
{
  const bool require_tls = policy.require_transport_security || cfg.require_transport_security;
  if (require_tls && !cfg.enabled) {
    return make_unexpected(
        fmt::format("Transport security (DTLS) is required under defense crypto profile '{}'", to_string(policy.profile)));
  }

  if (!cfg.enabled) {
    return {};
  }

  if (cfg.cert_filename.empty() || cfg.key_filename.empty() || cfg.ca_cert_filename.empty()) {
    return make_unexpected("DTLS requires non-empty cert_filename, key_filename, and ca_cert_filename");
  }

  if (policy.profile == defense_crypto_profile::standard) {
    return {};
  }

  // Enforce DTLS 1.2+ minimum protocol version (RFC 6347 / NIST SP 800-52 Rev. 2 / NSA CNSA 2.0).
  if (cfg.min_version == ocudu::dtls_protocol_version::dtls_1_0) {
    return make_unexpected(fmt::format(
        "DTLS 1.0 is prohibited by defense crypto profile '{}'; minimum version is DTLS 1.2", to_string(policy.profile)));
  }

  if (cfg.max_verify_depth == 0 || cfg.max_verify_depth > 10) {
    return make_unexpected("DTLS max_verify_depth must be in range [1, 10] for defense crypto profiles");
  }

  const auto ciphers = split_colon_list(cfg.cipher_list);
  if (ciphers.empty()) {
    return make_unexpected("DTLS cipher_list must not be empty under defense crypto profiles");
  }
  for (const auto& cipher : ciphers) {
    const bool ok =
        (policy.profile == defense_crypto_profile::cnsa_2_0) ? is_cnsa_dtls_cipher(cipher) : is_fips_dtls_cipher(cipher);
    if (!ok) {
      return make_unexpected(fmt::format("DTLS cipher suite '{}' is prohibited by defense crypto profile '{}'",
                                         cipher,
                                         to_string(policy.profile)));
    }
  }

  const auto curves = split_colon_list(cfg.ecdh_curves);
  if (curves.empty()) {
    return make_unexpected("DTLS ecdh_curves must not be empty under defense crypto profiles");
  }
  for (const auto& curve : curves) {
    const bool ok =
        (policy.profile == defense_crypto_profile::cnsa_2_0) ? is_cnsa_ecdh_curve(curve) : is_fips_ecdh_curve(curve);
    if (!ok) {
      return make_unexpected(fmt::format("DTLS ECDH curve '{}' is prohibited by defense crypto profile '{}'",
                                         curve,
                                         to_string(policy.profile)));
    }
  }

  return {};
}

expected<void, std::string> validate_dtls_config(const ocudu::dtls_context_config& cfg)
{
  return validate_dtls_config(cfg, make_defense_crypto_policy(cfg.crypto_profile));
}

} // namespace ocudu::security
