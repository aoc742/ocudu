// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "ocudu/security/security.h"
#include "ocudu/ran/pci.h"
#include "ocudu/security/ssl.h"
#include "ocudu/security/zeroize.h"
#include "ocudu/support/error_handling.h"
#include <arpa/inet.h>

using namespace ocudu;
using namespace ocudu::security;

bool security_context::select_algorithms(preferred_integrity_algorithms pref_inte_list,
                                         preferred_ciphering_algorithms pref_ciph_list,
                                         const defense_crypto_policy&   policy)
{
  sel_algos.algos_selected = false;

  // Select preferred integrity algorithm subject to the active defense cryptographic policy.
  bool inte_algo_found = false;
  for (unsigned i = 0; i < nof_pref_algos; ++i) {
    const integrity_algorithm algo    = pref_inte_list[i];
    const uint16_t            algo_id = to_number(algo);
    if (algo_id == 0) {
      // Do not allow NIA0.
      logger.error("NIA0 selection not allowed");
      break;
    }
    if (!is_integrity_allowed(algo, policy)) {
      logger.warning("Integrity algorithm NIA{} blocked by defense crypto policy (profile={})",
                     algo_id,
                     to_string(policy.profile));
      continue;
    }
    if (supported_int_algos[algo_id - 1]) {
      inte_algo_found      = true;
      sel_algos.integ_algo = security::integrity_algorithm_from_number(algo_id);
      break;
    }
  }
  if (not inte_algo_found) {
    logger.error("Could not select integrity protection algorithm (profile={})", to_string(policy.profile));
    return false;
  }

  // Select preferred ciphering algorithm subject to the active defense cryptographic policy.
  bool ciph_algo_found = false;
  for (unsigned i = 0; i < nof_pref_algos; ++i) {
    const ciphering_algorithm algo    = pref_ciph_list[i];
    const uint16_t            algo_id = to_number(algo);
    if (!is_ciphering_allowed(algo, policy)) {
      logger.warning("Ciphering algorithm NEA{} blocked by defense crypto policy (profile={})",
                     algo_id,
                     to_string(policy.profile));
      continue;
    }
    if (algo_id == 0) {
      ciph_algo_found       = true;
      sel_algos.cipher_algo = security::ciphering_algorithm::nea0;
      break;
    }
    if (supported_enc_algos[algo_id - 1]) {
      ciph_algo_found       = true;
      sel_algos.cipher_algo = security::ciphering_algorithm_from_number(algo_id);
      break;
    }
  }
  if (not ciph_algo_found) {
    logger.error("Could not select ciphering algorithm (profile={})", to_string(policy.profile));
    return false;
  }
  sel_algos.algos_selected = true;
  return true;
}

void security_context::generate_as_keys()
{
  ocudu_sanity_check(sel_algos.algos_selected, "Tried to generate AS keys, but no algo is selected");
  // Generate K_rrc_enc and K_rrc_int.
  security::generate_k_rrc(as_keys.k_rrc_enc, as_keys.k_rrc_int, k, sel_algos.cipher_algo, sel_algos.integ_algo);

  // Generate K_up_enc and K_up_int.
  security::generate_k_up(as_keys.k_up_enc, as_keys.k_up_int, k, sel_algos.cipher_algo, sel_algos.integ_algo);

  // Never emit raw key bytes in INFO/WARNING logs (DEF-SEC-002).
  logger.info("K_gNB: {}", format_redacted_key(k));
  logger.info("RRC Integrity Key: {}", format_redacted_key(as_keys.k_rrc_int));
  logger.info("RRC Encryption Key: {}", format_redacted_key(as_keys.k_rrc_enc));
  logger.info("UP Integrity Key: {}", format_redacted_key(as_keys.k_up_int));
  logger.info("UP Encryption Key: {}", format_redacted_key(as_keys.k_up_enc));
}

void security_context::horizontal_key_derivation(pci_t target_pci, unsigned target_ssb_arfcn)
{
  logger.info("Regenerating KgNB with PCI={}, SSB-ARFCN={}", target_pci, target_ssb_arfcn);
  logger.info("Old K_gNB: {}", format_redacted_key(k));

  // Generate K_NG-RAN*.
  sec_key k_ng_ran_star = {};

  generate_k_ng_ran_star(k_ng_ran_star, k, target_pci, target_ssb_arfcn);

  // Wipe old K_gNB before installing K_NG-RAN* and clear temporary buffer.
  secure_zeroize(k);
  k = k_ng_ran_star;
  secure_zeroize(k_ng_ran_star);

  generate_as_keys();
}

sec_128_as_config security_context::get_128_as_config(sec_domain domain) const
{
  return truncate_config(get_as_config(domain));
}

sec_as_config security_context::get_as_config(sec_domain domain) const
{
  ocudu_sanity_check(sel_algos.algos_selected, "Tried to get AS config, but no algorithms are selected");
  sec_as_config as_cfg;
  as_cfg.domain = domain;
  switch (domain) {
    case sec_domain::rrc:
      as_cfg.k_int = as_keys.k_rrc_int;
      as_cfg.k_enc = as_keys.k_rrc_enc;
      break;
    case sec_domain::up:
      as_cfg.k_int = as_keys.k_up_int;
      as_cfg.k_enc = as_keys.k_up_enc;
      break;
    default:
      ocudu_assertion_failure("Unsupported sec_domain={}", domain);
  }
  as_cfg.integ_algo  = sel_algos.integ_algo;
  as_cfg.cipher_algo = sel_algos.cipher_algo;
  return as_cfg;
}
/******************************************************************************
 * Key Generation
 *****************************************************************************/
void ocudu::security::generate_k_rrc(sec_key&                  k_rrc_enc,
                                     sec_key&                  k_rrc_int,
                                     const sec_key&            k_gnb,
                                     const ciphering_algorithm enc_alg_id,
                                     const integrity_algorithm int_alg_id)
{
  // Derive RRC ENC
  // algorithm type distinguisher
  std::array<uint8_t, 1> algo_distinguisher{to_number(security_algo_distinguisher::rrc_enc_alg)};

  // algorithm type distinguisher
  std::array<uint8_t, 1> algorithm_identity{static_cast<uint8_t>(enc_alg_id)};

  generic_kdf(k_rrc_enc, k_gnb, fc_value::algorithm_key_derivation, algo_distinguisher, algorithm_identity);

  // Derive RRC INT
  // algorithm type distinguisher
  algo_distinguisher = {to_number(security_algo_distinguisher::rrc_int_alg)};

  // algorithm type distinguisher
  algorithm_identity = {static_cast<uint8_t>(int_alg_id)};

  // Derive RRC int
  generic_kdf(k_rrc_int, k_gnb, fc_value::algorithm_key_derivation, algo_distinguisher, algorithm_identity);
}

void ocudu::security::generate_k_up(sec_key&                  k_up_enc,
                                    sec_key&                  k_up_int,
                                    const sec_key&            k_gnb,
                                    const ciphering_algorithm enc_alg_id,
                                    const integrity_algorithm int_alg_id)
{
  // Derive UP ENC
  // algorithm type distinguisher
  std::array<uint8_t, 1> algo_distinguisher{to_number(security_algo_distinguisher::up_enc_alg)};

  // algorithm type distinguisher
  std::array<uint8_t, 1> algorithm_identity{static_cast<uint8_t>(enc_alg_id)};

  generic_kdf(k_up_enc, k_gnb, fc_value::algorithm_key_derivation, algo_distinguisher, algorithm_identity);

  // Derive UP INT
  // algorithm type distinguisher
  algo_distinguisher = {to_number(security_algo_distinguisher::up_int_alg)};

  // algorithm type distinguisher
  algorithm_identity = {static_cast<uint8_t>(int_alg_id)};

  // Derive UP int
  generic_kdf(k_up_int, k_gnb, fc_value::algorithm_key_derivation, algo_distinguisher, algorithm_identity);
}

void ocudu::security::generate_k_ng_ran_star(sec_key&       k_star,
                                             const sec_key& k,
                                             const pci_t&   target_pci_,
                                             const uint32_t target_ssb_arfcn_)
{
  // PCI
  std::vector<uint8_t> target_pci;
  target_pci.resize(2);
  target_pci[0] = (target_pci_ >> 8U) & 0xffU;
  target_pci[1] = target_pci_ & 0xffU;

  // ARFCN, can be two or three bytes
  std::vector<uint8_t> target_ssb_arfcn;
  if (target_ssb_arfcn_ < (1U << 16)) {
    target_ssb_arfcn.resize(2);
    target_ssb_arfcn[0] = (target_ssb_arfcn_ >> 8U) & 0xffU;
    target_ssb_arfcn[1] = target_ssb_arfcn_ & 0xffU;
  } else if (target_ssb_arfcn_ < (1U << 24)) {
    target_ssb_arfcn.resize(3);
    target_ssb_arfcn[0] = (target_ssb_arfcn_ >> 16U) & 0xffU;
    target_ssb_arfcn[1] = (target_ssb_arfcn_ >> 8U) & 0xffU;
    target_ssb_arfcn[2] = target_ssb_arfcn_ & 0xffU;
  } else {
    report_error("Invalid ARFCN in K_NG-RAN* derivation");
  }

  generic_kdf(k_star, k, fc_value::k_ng_ran_star_derivation, target_pci, target_ssb_arfcn);
}

void ocudu::security::generate_k_sn(sec_key& k_sn, const sec_key& k_gnb, uint16_t sk_counter)
{
  // TS 33.501 Sec. A.16: S = FC || P0 || L0 (5 bytes, no P1).
  // FC = 0x79, P0 = sk-Counter (16-bit big-endian), L0 = 0x0002.
  const std::array<uint8_t, 5> s = {
      to_number(fc_value::k_sn_derivation),
      static_cast<uint8_t>((sk_counter >> 8U) & 0xffU),
      static_cast<uint8_t>(sk_counter & 0xffU),
      0x00U,
      0x02U,
  };
  sha256(k_gnb.data(), k_gnb.size(), s.data(), s.size(), k_sn.data(), 0);
}

void ocudu::security::generic_kdf(sec_key&                   key_out,
                                  const sec_key&             key_in,
                                  const fc_value             fc,
                                  const span<const uint8_t>& p0,
                                  const span<const uint8_t>& p1)
{
  union p_len {
    uint16_t                                  length_value;
    std::array<uint8_t, sizeof(length_value)> bytes;
  };

  std::vector<uint8_t> s;
  s.resize(1 + p0.size() + sizeof(p_len) + p1.size() + sizeof(p_len));

  std::vector<uint8_t>::iterator s_it = s.begin();

  // FC
  *s_it = to_number(fc);
  ++s_it;

  // P0
  std::copy(p0.begin(), p0.end(), s_it);
  s_it += p0.size();

  p_len p0_len = {htons(p0.size())};
  std::copy(p0_len.bytes.begin(), p0_len.bytes.end(), s_it);
  s_it += sizeof(p0_len);

  // P1
  std::copy(p1.begin(), p1.end(), s_it);
  s_it += p1.size();

  p_len p1_len = {htons(p1.size())};
  std::copy(p1_len.bytes.begin(), p1_len.bytes.end(), s_it);
  s_it += sizeof(p1_len);

  sha256(key_in.data(), key_in.size(), s.data(), s.size(), key_out.data(), 0);
  secure_zeroize(s.data(), s.size());
}

sec_128_key ocudu::security::truncate_key(const sec_key& key_in)
{
  sec_128_key key_out = {};
  static_assert(sec_key_len > 0, "sec_key_len too small");
  static_assert(sec_128_key_len > 0, "sec_128_key_len too small");
  static_assert(sec_128_key_len <= sec_key_len, "sec_128_key_len is larger than sec_key_len");
  std::copy(key_in.begin() + (sec_key_len - sec_128_key_len), key_in.end(), key_out.begin());
  return key_out;
}

sec_128_as_config ocudu::security::truncate_config(const sec_as_config& cfg_in)
{
  sec_128_as_config cfg_out = {};
  cfg_out.domain            = cfg_in.domain;
  if (cfg_in.k_int.has_value()) {
    cfg_out.k_128_int = truncate_key(cfg_in.k_int.value());
  }
  cfg_out.k_128_enc   = truncate_key(cfg_in.k_enc);
  cfg_out.integ_algo  = cfg_in.integ_algo;
  cfg_out.cipher_algo = cfg_in.cipher_algo;
  return cfg_out;
}
