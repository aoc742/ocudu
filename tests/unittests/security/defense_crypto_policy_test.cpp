// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "apps/services/remote_control/emergency_zeroize_remote_command.h"
#include "lib/cu_cp/ue_security_manager/ue_security_manager_impl.h"
#include "ocudu/ocudulog/ocudulog.h"
#include "ocudu/security/defense_crypto_policy.h"
#include "ocudu/security/emergency_zeroize.h"
#include "ocudu/security/iab_ipsec_xfrm.h"
#include "ocudu/security/security.h"
#include "ocudu/security/security_engine_factory.h"
#include "ocudu/security/zeroize.h"
#include <arpa/inet.h>
#include <atomic>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>
#include <linux/netlink.h>
#include <linux/xfrm.h>
#include <new>
#include <thread>

using namespace ocudu;
using namespace ocudu::security;

namespace {

sec_key make_nonzero_key(uint8_t seed)
{
  sec_key k{};
  for (size_t i = 0; i < k.size(); ++i) {
    k[i] = static_cast<uint8_t>(seed + i + 1u);
  }
  return k;
}

sec_128_key make_nonzero_128_key(uint8_t seed)
{
  sec_128_key k{};
  for (size_t i = 0; i < k.size(); ++i) {
    k[i] = static_cast<uint8_t>(seed + i + 1u);
  }
  return k;
}

bool is_all_zero(const void* ptr, size_t len)
{
  const auto* p = static_cast<const volatile uint8_t*>(ptr);
  for (size_t i = 0; i < len; ++i) {
    if (p[i] != 0) {
      return false;
    }
  }
  return true;
}

// ============================================================================
// DEF-SEC-001: FIPS 140-3 / CNSA 2.0 Algorithm Policy & ZUC Lockout
// ============================================================================

TEST(defense_crypto_policy_test, def_sec_001_algorithm_allowlist_per_profile)
{
  // Standard profile allows NEA0..NEA3 and NIA1..NIA3, never NIA0.
  EXPECT_TRUE(is_ciphering_allowed(ciphering_algorithm::nea0, defense_crypto_profile::standard));
  EXPECT_TRUE(is_ciphering_allowed(ciphering_algorithm::nea1, defense_crypto_profile::standard));
  EXPECT_TRUE(is_ciphering_allowed(ciphering_algorithm::nea2, defense_crypto_profile::standard));
  EXPECT_TRUE(is_ciphering_allowed(ciphering_algorithm::nea3, defense_crypto_profile::standard));
  EXPECT_FALSE(is_integrity_allowed(integrity_algorithm::nia0, defense_crypto_profile::standard));
  EXPECT_TRUE(is_integrity_allowed(integrity_algorithm::nia1, defense_crypto_profile::standard));
  EXPECT_TRUE(is_integrity_allowed(integrity_algorithm::nia2, defense_crypto_profile::standard));
  EXPECT_TRUE(is_integrity_allowed(integrity_algorithm::nia3, defense_crypto_profile::standard));

  // FIPS 140-3 and CNSA 2.0 strictly prohibit NEA0/NIA0, SNOW 3G (NEA1/NIA1), and ZUC (NEA3/NIA3).
  for (auto profile : {defense_crypto_profile::fips_140_3, defense_crypto_profile::cnsa_2_0}) {
    EXPECT_FALSE(is_ciphering_allowed(ciphering_algorithm::nea0, profile));
    EXPECT_FALSE(is_ciphering_allowed(ciphering_algorithm::nea1, profile));
    EXPECT_TRUE(is_ciphering_allowed(ciphering_algorithm::nea2, profile));
    EXPECT_FALSE(is_ciphering_allowed(ciphering_algorithm::nea3, profile));

    EXPECT_FALSE(is_integrity_allowed(integrity_algorithm::nia0, profile));
    EXPECT_FALSE(is_integrity_allowed(integrity_algorithm::nia1, profile));
    EXPECT_TRUE(is_integrity_allowed(integrity_algorithm::nia2, profile));
    EXPECT_FALSE(is_integrity_allowed(integrity_algorithm::nia3, profile));
  }

  EXPECT_EQ(parse_defense_crypto_profile("standard"), defense_crypto_profile::standard);
  EXPECT_EQ(parse_defense_crypto_profile("fips_140_3"), defense_crypto_profile::fips_140_3);
  EXPECT_EQ(parse_defense_crypto_profile("cnsa_2_0"), defense_crypto_profile::cnsa_2_0);
  EXPECT_FALSE(parse_defense_crypto_profile("legacy").has_value());
}

TEST(defense_crypto_policy_test, def_sec_001_preference_filtering_and_config_validation)
{
  const defense_crypto_policy fips = make_defense_crypto_policy(defense_crypto_profile::fips_140_3);
  const defense_crypto_policy cnsa = make_defense_crypto_policy(defense_crypto_profile::cnsa_2_0);

  const preferred_ciphering_algorithms mixed_enc = {
      ciphering_algorithm::nea0, ciphering_algorithm::nea3, ciphering_algorithm::nea1, ciphering_algorithm::nea2};
  const preferred_integrity_algorithms mixed_int = {
      integrity_algorithm::nia3, integrity_algorithm::nia1, integrity_algorithm::nia2, integrity_algorithm::nia0};

  auto filtered_enc = filter_ciphering_preferences(mixed_enc, fips);
  for (auto algo : filtered_enc) {
    EXPECT_EQ(algo, ciphering_algorithm::nea2);
  }

  auto filtered_int = filter_integrity_preferences(mixed_int, cnsa);
  EXPECT_EQ(filtered_int[0], integrity_algorithm::nia2);
  EXPECT_EQ(filtered_int[1], integrity_algorithm::nia0);

  // Mixed list with ZUC/SNOW3G/NEA0 must be rejected by validate_security_config in FIPS/CNSA profiles.
  EXPECT_FALSE(validate_security_config(fips, mixed_int, mixed_enc, true, true).has_value());

  // AES-only preference list requires both UP integrity and UP confidentiality in FIPS/CNSA.
  const preferred_ciphering_algorithms aes_enc = {
      ciphering_algorithm::nea2, ciphering_algorithm::nea2, ciphering_algorithm::nea2, ciphering_algorithm::nea2};
  const preferred_integrity_algorithms aes_int = {
      integrity_algorithm::nia2, integrity_algorithm::nia0, integrity_algorithm::nia0, integrity_algorithm::nia0};

  EXPECT_FALSE(validate_security_config(fips, aes_int, aes_enc, /*up_int=*/false, /*up_enc=*/true).has_value());
  EXPECT_FALSE(validate_security_config(cnsa, aes_int, aes_enc, /*up_int=*/true, /*up_enc=*/false).has_value());
  EXPECT_TRUE(validate_security_config(fips, aes_int, aes_enc, /*up_int=*/true, /*up_enc=*/true).has_value());
  EXPECT_TRUE(validate_security_config(cnsa, aes_int, aes_enc, /*up_int=*/true, /*up_enc=*/true).has_value());
}

TEST(defense_crypto_policy_test, def_sec_001_security_context_blocks_zuc_snow3g_and_nea0)
{
  const defense_crypto_policy fips = make_defense_crypto_policy(defense_crypto_profile::fips_140_3);
  const preferred_integrity_algorithms pref_int = {
      integrity_algorithm::nia3, integrity_algorithm::nia1, integrity_algorithm::nia2, integrity_algorithm::nia0};
  const preferred_ciphering_algorithms pref_enc = {
      ciphering_algorithm::nea0, ciphering_algorithm::nea3, ciphering_algorithm::nea1, ciphering_algorithm::nea2};

  // UE supporting all algorithms: policy must skip NIA3/NIA1/NEA0/NEA3/NEA1 and select NIA2+NEA2.
  security_context ctx_all{};
  ctx_all.k                   = make_nonzero_key(0x10);
  ctx_all.supported_int_algos = {true, true, true};
  ctx_all.supported_enc_algos = {true, true, true};
  ASSERT_TRUE(ctx_all.select_algorithms(pref_int, pref_enc, fips));
  EXPECT_EQ(ctx_all.sel_algos.integ_algo, integrity_algorithm::nia2);
  EXPECT_EQ(ctx_all.sel_algos.cipher_algo, ciphering_algorithm::nea2);

  // UE supporting only ZUC and SNOW 3G (no AES): FIPS profile must reject negotiation.
  security_context ctx_no_aes{};
  ctx_no_aes.k                   = make_nonzero_key(0x20);
  ctx_no_aes.supported_int_algos = {true, false, true};
  ctx_no_aes.supported_enc_algos = {true, false, true};
  EXPECT_FALSE(ctx_no_aes.select_algorithms(pref_int, pref_enc, fips));
  EXPECT_FALSE(ctx_no_aes.sel_algos.algos_selected);
}

TEST(defense_crypto_policy_test, def_sec_001_ue_security_manager_closes_xn_retrieval_bypass)
{
  ocucp::security_manager_config mgr_cfg{};
  mgr_cfg.int_algo_pref_list = {
      integrity_algorithm::nia2, integrity_algorithm::nia1, integrity_algorithm::nia3, integrity_algorithm::nia0};
  mgr_cfg.enc_algo_pref_list = {
      ciphering_algorithm::nea0, ciphering_algorithm::nea2, ciphering_algorithm::nea1, ciphering_algorithm::nea3};
  mgr_cfg.crypto_policy = make_defense_crypto_policy(defense_crypto_profile::cnsa_2_0);

  ocucp::ue_security_manager sec_mgr(mgr_cfg);

  security_context peer_ctx{};
  peer_ctx.k                   = make_nonzero_key(0x33);
  peer_ctx.supported_int_algos = {true, true, true};
  peer_ctx.supported_enc_algos = {true, true, true};

  // Xn retrieval attack 1: peer attempts to force ZUC (NIA3/NEA3).
  sec_selected_algos zuc_algos{true, integrity_algorithm::nia3, ciphering_algorithm::nea3};
  EXPECT_FALSE(sec_mgr.init_retrieved_security_context(peer_ctx, zuc_algos));
  EXPECT_FALSE(sec_mgr.is_security_enabled());
  EXPECT_FALSE(sec_mgr.is_security_context_initialized());
  EXPECT_TRUE(is_all_zero(sec_mgr.get_security_context().k.data(), sec_key_len));

  // Xn retrieval attack 2: peer attempts to force null ciphering (NIA2/NEA0).
  sec_selected_algos null_ciph_algos{true, integrity_algorithm::nia2, ciphering_algorithm::nea0};
  EXPECT_FALSE(sec_mgr.init_retrieved_security_context(peer_ctx, null_ciph_algos));
  EXPECT_FALSE(sec_mgr.is_security_enabled());

  // Xn retrieval attack 3: peer attempts to force SNOW 3G (NIA1/NEA1).
  sec_selected_algos snow_algos{true, integrity_algorithm::nia1, ciphering_algorithm::nea1};
  EXPECT_FALSE(sec_mgr.init_retrieved_security_context(peer_ctx, snow_algos));
  EXPECT_FALSE(sec_mgr.is_security_enabled());

  // Compliant Xn retrieval: peer signals NIA2/NEA2 -> accepted and enabled.
  sec_selected_algos aes_algos{true, integrity_algorithm::nia2, ciphering_algorithm::nea2};
  EXPECT_TRUE(sec_mgr.init_retrieved_security_context(peer_ctx, aes_algos));
  EXPECT_TRUE(sec_mgr.is_security_enabled());
  EXPECT_EQ(sec_mgr.get_security_algos().integ_algo, integrity_algorithm::nia2);
  EXPECT_EQ(sec_mgr.get_security_algos().cipher_algo, ciphering_algorithm::nea2);

  // Handover context initialization also enforces CNSA 2.0 policy (rejects ZUC-only UE).
  security_context ho_zuc_only{};
  ho_zuc_only.k                   = make_nonzero_key(0x44);
  ho_zuc_only.supported_int_algos = {false, false, true};
  ho_zuc_only.supported_enc_algos = {false, false, true};
  EXPECT_FALSE(sec_mgr.init_handover_security_context(ho_zuc_only));
  EXPECT_FALSE(sec_mgr.is_security_enabled());

  // Handover context with AES support succeeds and selects NIA2/NEA2.
  EXPECT_TRUE(sec_mgr.init_handover_security_context(peer_ctx));
  EXPECT_TRUE(sec_mgr.is_security_enabled());
  EXPECT_EQ(sec_mgr.get_security_algos().integ_algo, integrity_algorithm::nia2);
  EXPECT_EQ(sec_mgr.get_security_algos().cipher_algo, ciphering_algorithm::nea2);
}

// ============================================================================
// DEF-SEC-002: Key Log Redaction, Deterministic Zeroization & Emergency Zeroize
// ============================================================================

TEST(defense_crypto_policy_test, def_sec_002_deterministic_zeroization_of_key_structures)
{
  // Verify raw buffer secure_zeroize.
  std::array<uint8_t, 64> raw{};
  raw.fill(0xA5);
  secure_zeroize(raw);
  EXPECT_TRUE(is_all_zero(raw.data(), raw.size()));

  // Verify sec_as_keys destructor wipes underlying storage.
  alignas(sec_as_keys) uint8_t as_keys_storage[sizeof(sec_as_keys)]{};
  auto*                        keys = ::new (as_keys_storage) sec_as_keys{};
  keys->k_rrc_int                   = make_nonzero_key(0x01);
  keys->k_rrc_enc                   = make_nonzero_key(0x02);
  keys->k_up_int                    = make_nonzero_key(0x03);
  keys->k_up_enc                    = make_nonzero_key(0x04);
  keys->~sec_as_keys();
  EXPECT_TRUE(is_all_zero(as_keys_storage, sizeof(as_keys_storage)));

  // Verify sec_128_as_config and sec_as_config zeroize() wipe key material.
  sec_128_as_config cfg128{};
  cfg128.k_128_int = make_nonzero_128_key(0x11);
  cfg128.k_128_enc = make_nonzero_128_key(0x22);
  cfg128.zeroize();
  EXPECT_FALSE(cfg128.k_128_int.has_value());
  EXPECT_TRUE(is_all_zero(cfg128.k_128_enc.data(), cfg128.k_128_enc.size()));

  sec_as_config cfg256{};
  cfg256.k_int = make_nonzero_key(0x55);
  cfg256.k_enc = make_nonzero_key(0x66);
  cfg256.zeroize();
  EXPECT_FALSE(cfg256.k_int.has_value());
  EXPECT_TRUE(is_all_zero(cfg256.k_enc.data(), cfg256.k_enc.size()));

  // Verify security_context zeroize() wipes root K_gNB and all derived AS keys.
  security_context ctx{};
  ctx.k                   = make_nonzero_key(0x77);
  ctx.supported_int_algos = {true, true, true};
  ctx.supported_enc_algos = {true, true, true};
  ASSERT_TRUE(ctx.select_algorithms({integrity_algorithm::nia2, integrity_algorithm::nia0, integrity_algorithm::nia0, integrity_algorithm::nia0},
                                    {ciphering_algorithm::nea2, ciphering_algorithm::nea2, ciphering_algorithm::nea2, ciphering_algorithm::nea2},
                                    make_defense_crypto_policy(defense_crypto_profile::fips_140_3)));
  ctx.generate_as_keys();
  ctx.zeroize();
  EXPECT_TRUE(is_all_zero(ctx.k.data(), ctx.k.size()));
  EXPECT_TRUE(is_all_zero(ctx.as_keys.k_rrc_enc.data(), sec_key_len));
  EXPECT_TRUE(is_all_zero(ctx.as_keys.k_rrc_int.data(), sec_key_len));
  EXPECT_TRUE(is_all_zero(ctx.as_keys.k_up_enc.data(), sec_key_len));
  EXPECT_TRUE(is_all_zero(ctx.as_keys.k_up_int.data(), sec_key_len));
  EXPECT_EQ(ctx.state, security_state::not_enabled);
}

TEST(defense_crypto_policy_test, def_sec_002_key_log_redaction_never_leaks_raw_bytes)
{
  set_key_log_redaction_enabled(true);

  sec_key k256{};
  for (size_t i = 0; i < k256.size(); ++i) {
    k256[i] = static_cast<uint8_t>(0xD0 + (i % 16));
  }
  const std::string redacted_256 = format_redacted_key(k256);
  EXPECT_NE(redacted_256.find("REDACTED"), std::string::npos);
  EXPECT_NE(redacted_256.find("len=32"), std::string::npos);
  EXPECT_EQ(redacted_256.find("d0 d1 d2 d3"), std::string::npos);

  const std::string formatted_256 = fmt::format("{}", k256);
  EXPECT_EQ(formatted_256, redacted_256);

  sec_128_key k128{};
  for (size_t i = 0; i < k128.size(); ++i) {
    k128[i] = static_cast<uint8_t>(0xA0 + i);
  }
  const std::string formatted_128 = fmt::format("{}", k128);
  EXPECT_NE(formatted_128.find("REDACTED"), std::string::npos);
  EXPECT_NE(formatted_128.find("len=16"), std::string::npos);
  EXPECT_EQ(formatted_128.find("a0 a1 a2 a3"), std::string::npos);
}

TEST(defense_crypto_policy_test, def_sec_002_emergency_zeroize_registry_engine_and_remote_command)
{
  // Test isolated registry + remote command confirmation guardrail.
  emergency_zeroize_registry test_registry;
  std::atomic<int>           wipe_count_a{0};
  std::atomic<int>           wipe_count_b{0};

  scoped_zeroize_registration reg_a(test_registry, "store_a", [&]() { wipe_count_a.fetch_add(1); });
  scoped_zeroize_registration reg_b(test_registry, "store_b", [&]() { wipe_count_b.fetch_add(1); });
  EXPECT_EQ(test_registry.registered_count(), 2u);

  emergency_zeroize_remote_command cmd(test_registry);
  EXPECT_EQ(cmd.get_name(), "emergency_zeroize");

  // Missing confirm, false confirm, and non-boolean confirm must all be rejected without wiping.
  EXPECT_FALSE(cmd.execute(nlohmann::json::object()).has_value());
  EXPECT_FALSE(cmd.execute(nlohmann::json{{"confirm", false}}).has_value());
  EXPECT_FALSE(cmd.execute(nlohmann::json{{"confirm", "true"}}).has_value());
  EXPECT_EQ(wipe_count_a.load(), 0);
  EXPECT_EQ(wipe_count_b.load(), 0);

  // Explicit {"confirm": true} executes zeroization and reports wiped count + timestamp.
  auto res = cmd.execute(nlohmann::json{{"confirm", true}});
  ASSERT_TRUE(res.has_value()) << res.error();
  EXPECT_EQ((*res)["status"], "zeroized");
  EXPECT_EQ((*res)["wiped_components"], 2u);
  EXPECT_TRUE(res->contains("timestamp_utc"));
  EXPECT_TRUE(res->contains("timestamp_unix_ms"));
  EXPECT_EQ(wipe_count_a.load(), 1);
  EXPECT_EQ(wipe_count_b.load(), 1);

  // Verify live security_engine_impl and ue_security_manager wipe and fail closed on global emergency zeroize.
  sec_128_as_config sec_cfg{};
  sec_cfg.domain      = sec_domain::rrc;
  sec_cfg.k_128_int   = make_nonzero_128_key(0x50);
  sec_cfg.k_128_enc   = make_nonzero_128_key(0x60);
  sec_cfg.integ_algo  = integrity_algorithm::nia2;
  sec_cfg.cipher_algo = ciphering_algorithm::nea2;

  auto tx_eng = create_security_engine_tx(security_engine_creation_message{
      sec_cfg, /*bearer_id=*/1, security_direction::downlink, integrity_enabled::on, ciphering_enabled::on});

  byte_buffer pdu_before = byte_buffer::create({0x01, 0x02, 0x03, 0x04, 0x05, 0x06}).value();
  EXPECT_EQ(tx_eng->encrypt_and_protect_integrity(pdu_before, 1, 0), security_status::success);

  ocucp::security_manager_config mgr_cfg{};
  mgr_cfg.int_algo_pref_list = {
      integrity_algorithm::nia2, integrity_algorithm::nia0, integrity_algorithm::nia0, integrity_algorithm::nia0};
  mgr_cfg.enc_algo_pref_list = {
      ciphering_algorithm::nea2, ciphering_algorithm::nea2, ciphering_algorithm::nea2, ciphering_algorithm::nea2};
  mgr_cfg.crypto_policy = make_defense_crypto_policy(defense_crypto_profile::fips_140_3);

  ocucp::ue_security_manager ue_sec_mgr(mgr_cfg);
  security_context           ue_ctx{};
  ue_ctx.k                   = make_nonzero_key(0x88);
  ue_ctx.supported_int_algos = {true, true, true};
  ue_ctx.supported_enc_algos = {true, true, true};
  ASSERT_TRUE(ue_sec_mgr.init_security_context(ue_ctx));
  ASSERT_TRUE(ue_sec_mgr.finalize_security_context());
  EXPECT_TRUE(ue_sec_mgr.is_security_enabled());

  // Trigger global emergency zeroize.
  emergency_zeroize_report global_report = emergency_zeroize_registry::instance().trigger_zeroize();
  EXPECT_GE(global_report.wiped_components, 2u);

  // Security engine must fail closed (never encrypt with wiped zero key).
  byte_buffer pdu_after = byte_buffer::create({0x01, 0x02, 0x03, 0x04, 0x05, 0x06}).value();
  EXPECT_EQ(tx_eng->encrypt_and_protect_integrity(pdu_after, 1, 1), security_status::engine_failure);

  // UE security manager context must be zeroized and disabled.
  EXPECT_FALSE(ue_sec_mgr.is_security_enabled());
  EXPECT_FALSE(ue_sec_mgr.is_security_context_initialized());
  EXPECT_TRUE(is_all_zero(ue_sec_mgr.get_security_context().k.data(), sec_key_len));
}

// ============================================================================
// DEF-SEC-004 (IPsec AES-256-GCM): CNSA 2.0 / CSfC Outer IPsec XFRM Support
// ============================================================================

TEST(defense_crypto_policy_test, def_sec_004_iab_ipsec_xfrm_aes256_gcm_and_zeroize)
{
  const char* psk_hex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

  iab_ipsec_xfrm_config cfg{};
  cfg.enabled  = true;
  cfg.backend  = iab_ipsec_backend::xfrm;
  cfg.cipher   = iab_ipsec_aead_cipher::aes_256_gcm;
  cfg.psk_hex  = psk_hex;
  cfg.spi_base = 0x20000u;
  cfg.dry_run  = true;

  iab_ipsec_tunnel_spec spec{};
  spec.local_ipv4_be  = parse_ipv4_be("10.53.2.11").value();
  spec.remote_ipv4_be = parse_ipv4_be("10.53.3.1").value();
  spec.iab_du_ipv4_be = parse_ipv4_be("10.53.3.1").value();
  spec.is_f1u         = true;
  spec.local_is_donor = true;

  iab_ipsec_xfrm_manager mgr(cfg);
  auto                   res = mgr.provision_tunnel_pair(spec);
  ASSERT_TRUE(res.has_value()) << res.error();
  ASSERT_EQ(res->netlink_frames.size(), 4u);

  // Verify XFRM_MSG_NEWSA encodes rfc4106(gcm(aes)) with 288-bit key+salt (32B AES-256 key + 4B salt) and 128-bit ICV.
  const auto& frame    = res->netlink_frames[0];
  size_t      aead_off = NLMSG_HDRLEN + NLMSG_ALIGN(sizeof(xfrm_usersa_info)) + NLA_HDRLEN;
  ASSERT_GE(frame.size(), aead_off + sizeof(xfrm_algo_aead) + 36u);

  xfrm_algo_aead aead{};
  std::memcpy(&aead, frame.data() + aead_off, sizeof(aead));
  EXPECT_STREQ(aead.alg_name, "rfc4106(gcm(aes))");
  EXPECT_EQ(aead.alg_key_len, 288u);
  EXPECT_EQ(aead.alg_icv_len, 128u);
  EXPECT_EQ(res->outbound_kdf.key_len, 32u);
  auto combined = res->outbound_kdf.combined_bytes();
  ASSERT_EQ(combined.size(), 36u);
  EXPECT_EQ(std::memcmp(frame.data() + aead_off + sizeof(xfrm_algo_aead), combined.data(), 36u), 0);

  // Verify strongSwan backend emits aes256gcm16 for AES-256-GCM.
  const std::string swan_path = "/tmp/ocudu_defense_aes256_swanctl.conf";
  std::filesystem::remove(swan_path);
  cfg.backend              = iab_ipsec_backend::strongswan;
  cfg.strongswan_conf_path = swan_path;
  iab_ipsec_xfrm_manager swan_mgr(cfg);
  ASSERT_TRUE(swan_mgr.provision_tunnel_pair(spec).has_value());
  {
    std::ifstream ifs(swan_path);
    ASSERT_TRUE(ifs.is_open());
    std::string content((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    EXPECT_NE(content.find("aes256gcm16"), std::string::npos);
  }
  std::filesystem::remove(swan_path);

  // Verify deterministic zeroization of iab_ipsec_kdf_material and manager PSK.
  res->outbound_kdf.zeroize();
  EXPECT_TRUE(is_all_zero(res->outbound_kdf.key.data(), res->outbound_kdf.key.size()));
  EXPECT_TRUE(is_all_zero(res->outbound_kdf.key_256.data(), res->outbound_kdf.key_256.size()));
  EXPECT_TRUE(is_all_zero(res->outbound_kdf.salt.data(), res->outbound_kdf.salt.size()));

  mgr.zeroize();
  EXPECT_TRUE(mgr.config().psk_hex.empty());
}

} // namespace
