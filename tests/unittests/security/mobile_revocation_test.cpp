// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "apps/units/o_cu_cp/cu_cp/commands/mobile_revocation_remote_commands.h"
#include "lib/cu_cp/ue_security_manager/ue_security_manager_impl.h"
#include "ocudu/security/revocation_manager.h"
#include "ocudu/security/security.h"
#include <atomic>
#include <cstring>
#include <gtest/gtest.h>
#include <nlohmann/json.hpp>
#include <thread>
#include <vector>

using namespace ocudu;
using namespace ocudu::security;

namespace {

std::vector<uint8_t> make_key(std::string_view text)
{
  return std::vector<uint8_t>(text.begin(), text.end());
}

sec_key make_nonzero_key(uint8_t seed)
{
  sec_key k{};
  for (size_t i = 0; i < k.size(); ++i) {
    k[i] = static_cast<uint8_t>(seed + i + 1U);
  }
  return k;
}

bool is_all_zero(const void* ptr, size_t len)
{
  const auto* p = static_cast<const volatile uint8_t*>(ptr);
  for (size_t i = 0; i < len; ++i) {
    if (p[i] != 0U) {
      return false;
    }
  }
  return true;
}

revocation_entry make_signed_revocation(span<const uint8_t> key,
                                        revocation_id_type  id_type,
                                        std::string         identifier,
                                        int64_t             issued_ts_ms,
                                        std::string         reason)
{
  revocation_entry entry;
  entry.id_type      = id_type;
  entry.identifier   = std::move(identifier);
  entry.issued_ts_ms = issued_ts_ms;
  entry.reason       = std::move(reason);
  auto sig           = revocation_manager::sign_revocation(key, entry);
  EXPECT_TRUE(sig.has_value());
  entry.signature_hex = sig.value();
  return entry;
}

revocation_entry make_signed_unban(span<const uint8_t> key,
                                   revocation_id_type  id_type,
                                   std::string         identifier,
                                   int64_t             issued_ts_ms,
                                   std::string         reason)
{
  revocation_entry entry;
  entry.id_type      = id_type;
  entry.identifier   = std::move(identifier);
  entry.issued_ts_ms = issued_ts_ms;
  entry.reason       = std::move(reason);
  auto sig           = revocation_manager::sign_unban(key, entry);
  EXPECT_TRUE(sig.has_value());
  entry.signature_hex = sig.value();
  return entry;
}

ocucp::security_manager_config make_sec_mgr_cfg()
{
  ocucp::security_manager_config cfg;
  cfg.int_algo_pref_list = {
      integrity_algorithm::nia2, integrity_algorithm::nia1, integrity_algorithm::nia3, integrity_algorithm::nia0};
  cfg.enc_algo_pref_list = {
      ciphering_algorithm::nea2, ciphering_algorithm::nea1, ciphering_algorithm::nea3, ciphering_algorithm::nea0};
  cfg.crypto_policy = make_defense_crypto_policy(defense_crypto_profile::fips_140_3);
  return cfg;
}

security_context make_valid_ue_sec_context(uint8_t seed)
{
  security_context ctx;
  ctx.k                   = make_nonzero_key(seed);
  ctx.supported_int_algos = {true, true, true};
  ctx.supported_enc_algos = {true, true, true};
  ctx.ncc                 = 1;
  return ctx;
}

// ============================================================================
// MOB-ATT-001: Signed Revocation Acceptance, Forged Signature Rejection, Unban
// ============================================================================

TEST(mobile_revocation_test, mob_att_001_signed_revocation_acceptance_all_id_types)
{
  const auto         key = make_key("tactical-revocation-hmac-key-2026");
  revocation_manager mgr(key);

  EXPECT_TRUE(mgr.has_signing_key());
  EXPECT_EQ(revocation_manager::build_canonical_payload(
                revocation_id_type::imsi, "001010123456780", 1700000000001, "ue_captured"),
            "imsi:001010123456780:1700000000001:ue_captured");

  std::vector<revocation_entry> callback_events;
  scoped_revocation_callback    cb_guard(mgr, [&](const revocation_entry& e) { callback_events.push_back(e); });

  const auto e_imsi =
      make_signed_revocation(key, revocation_id_type::imsi, "001010123456780", 1700000000001, "ue_captured");
  const auto e_supi =
      make_signed_revocation(key, revocation_id_type::supi, "imsi-001010123456781", 1700000000002, "compromised_usim");
  const auto e_du =
      make_signed_revocation(key, revocation_id_type::gnb_du_id, "42", 1700000000003, "vehicle_overrun");
  const auto e_cert = make_signed_revocation(
      key, revocation_id_type::cert_fingerprint, "a1b2c3d4e5f60718293a", 1700000000004, "key_compromise");

  auto r1 = mgr.apply_revocation(e_imsi);
  ASSERT_TRUE(r1.has_value());
  EXPECT_TRUE(*r1);
  EXPECT_TRUE(mgr.apply_revocation(e_supi).value());
  EXPECT_TRUE(mgr.apply_revocation(e_du).value());
  EXPECT_TRUE(mgr.apply_revocation(e_cert).value());

  EXPECT_EQ(mgr.active_count(), 4U);
  EXPECT_TRUE(mgr.is_revoked(revocation_id_type::imsi, "001010123456780"));
  EXPECT_TRUE(mgr.is_revoked(revocation_id_type::supi, "imsi-001010123456781"));
  EXPECT_TRUE(mgr.is_revoked(revocation_id_type::gnb_du_id, "42"));
  EXPECT_TRUE(mgr.is_revoked(revocation_id_type::cert_fingerprint, "a1b2c3d4e5f60718293a"));
  EXPECT_FALSE(mgr.is_revoked(revocation_id_type::imsi, "001010123456789"));
  EXPECT_EQ(callback_events.size(), 4U);

  // Duplicate revocation at equal timestamp succeeds idempotently without re-firing callbacks.
  auto dup = mgr.apply_revocation(e_imsi);
  ASSERT_TRUE(dup.has_value());
  EXPECT_FALSE(*dup);
  EXPECT_EQ(callback_events.size(), 4U);
}

TEST(mobile_revocation_test, mob_att_001_rejects_forged_tampered_and_unkeyed_fail_closed)
{
  const auto         real_key   = make_key("authentic-c2-hmac-key");
  const auto         forged_key = make_key("adversary-wrong-key");
  revocation_manager mgr(real_key);

  // Forged signature signed with wrong key.
  auto forged = make_signed_revocation(forged_key, revocation_id_type::imsi, "001010123456780", 1000, "forged");
  EXPECT_FALSE(mgr.apply_revocation(forged).has_value());
  EXPECT_FALSE(mgr.is_revoked(revocation_id_type::imsi, "001010123456780"));

  // Tampered payload after valid signature (reason modified).
  auto tampered = make_signed_revocation(real_key, revocation_id_type::imsi, "001010123456780", 1000, "captured");
  tampered.reason = "captured_tampered";
  EXPECT_FALSE(mgr.apply_revocation(tampered).has_value());

  // Tampered identifier.
  auto tampered_id = make_signed_revocation(real_key, revocation_id_type::imsi, "001010123456780", 1000, "captured");
  tampered_id.identifier = "001010123456781";
  EXPECT_FALSE(mgr.apply_revocation(tampered_id).has_value());

  // Malformed hex signature.
  auto malformed          = make_signed_revocation(real_key, revocation_id_type::imsi, "001010123456780", 1000, "bad");
  malformed.signature_hex = "zzzzzzzz";
  EXPECT_FALSE(mgr.apply_revocation(malformed).has_value());

  // Fail-closed when no signing key is installed.
  revocation_manager unkeyed_mgr;
  EXPECT_FALSE(unkeyed_mgr.has_signing_key());
  auto valid_entry = make_signed_revocation(real_key, revocation_id_type::imsi, "001010123456780", 1000, "captured");
  EXPECT_FALSE(unkeyed_mgr.apply_revocation(valid_entry).has_value());
  EXPECT_EQ(unkeyed_mgr.active_count(), 0U);
}

TEST(mobile_revocation_test, mob_att_001_signed_unban_and_cross_action_replay_protection)
{
  const auto         key = make_key("c2-master-key-v1");
  revocation_manager mgr(key);

  const auto rev = make_signed_revocation(key, revocation_id_type::gnb_du_id, "7", 2000, "suspected_loss");
  ASSERT_TRUE(mgr.apply_revocation(rev).value());
  EXPECT_TRUE(mgr.is_revoked(revocation_id_type::gnb_du_id, "7"));

  // Cross-action replay: submitting the valid revoke signature as an unban order must fail closed.
  EXPECT_FALSE(mgr.apply_unban(rev).has_value());
  EXPECT_TRUE(mgr.is_revoked(revocation_id_type::gnb_du_id, "7"));

  // Valid signed unban with newer timestamp lifts revocation.
  const auto unban = make_signed_unban(key, revocation_id_type::gnb_du_id, "7", 3000, "recovered_and_rekeyed");
  auto       ures  = mgr.apply_unban(unban);
  ASSERT_TRUE(ures.has_value());
  EXPECT_TRUE(*ures);
  EXPECT_FALSE(mgr.is_revoked(revocation_id_type::gnb_du_id, "7"));

  // Replaying the older revocation (ts=2000 < unban watermark 3000) must NOT re-revoke.
  auto replay = mgr.apply_revocation(rev);
  ASSERT_TRUE(replay.has_value());
  EXPECT_FALSE(*replay);
  EXPECT_FALSE(mgr.is_revoked(revocation_id_type::gnb_du_id, "7"));

  // Newer signed revocation (ts=4000 > 3000) re-revokes cleanly.
  const auto rev2 = make_signed_revocation(key, revocation_id_type::gnb_du_id, "7", 4000, "recompromised");
  ASSERT_TRUE(mgr.apply_revocation(rev2).value());
  EXPECT_TRUE(mgr.is_revoked(revocation_id_type::gnb_du_id, "7"));
}

// ============================================================================
// MOB-ATT-001: ue_security_manager Active Context Zeroization & Re-Attach Block
// ============================================================================

TEST(mobile_revocation_test, mob_att_001_ue_security_manager_zeroizes_active_context_and_blocks_reattach)
{
  const auto         key = make_key("cu-cp-revocation-hmac-secret");
  revocation_manager mgr(key);

  ocucp::ue_security_manager ue_sec(make_sec_mgr_cfg(), &mgr);
  ASSERT_TRUE(ue_sec.bind_ue_identity(revocation_id_type::supi, "imsi-001010123456780"));
  EXPECT_FALSE(ue_sec.is_ue_revoked());

  std::atomic<unsigned> teardown_calls{0};
  std::string           teardown_reason;
  ue_sec.set_revocation_teardown_callback([&](const revocation_entry& entry) {
    teardown_reason = entry.reason;
    teardown_calls.fetch_add(1U, std::memory_order_relaxed);
  });

  // Establish active FIPS-compliant security context.
  const security_context initial_ctx = make_valid_ue_sec_context(0x2A);
  ASSERT_TRUE(ue_sec.init_security_context(initial_ctx));
  ASSERT_TRUE(ue_sec.finalize_security_context());
  ASSERT_TRUE(ue_sec.is_security_enabled());
  ASSERT_TRUE(ue_sec.is_security_context_initialized());
  const security_context active_copy = ue_sec.get_security_context();
  EXPECT_FALSE(is_all_zero(active_copy.k.data(), active_copy.k.size()));
  EXPECT_FALSE(is_all_zero(active_copy.as_keys.k_up_enc.data(), active_copy.as_keys.k_up_enc.size()));

  // Issue signed IMSI revocation matching the UE's "imsi-<IMSI>" SUPI binding.
  const auto rev = make_signed_revocation(key, revocation_id_type::imsi, "001010123456780", 5000, "handset_captured");
  ASSERT_TRUE(mgr.apply_revocation(rev).value());

  // Active security context must be immediately zeroized and teardown callback invoked.
  EXPECT_TRUE(ue_sec.is_ue_revoked());
  EXPECT_FALSE(ue_sec.is_security_enabled());
  EXPECT_FALSE(ue_sec.is_security_context_initialized());
  EXPECT_EQ(teardown_calls.load(), 1U);
  EXPECT_EQ(teardown_reason, "handset_captured");

  const security_context wiped = ue_sec.get_security_context();
  EXPECT_TRUE(is_all_zero(wiped.k.data(), wiped.k.size()));
  EXPECT_TRUE(is_all_zero(wiped.as_keys.k_rrc_enc.data(), wiped.as_keys.k_rrc_enc.size()));
  EXPECT_TRUE(is_all_zero(wiped.as_keys.k_rrc_int.data(), wiped.as_keys.k_rrc_int.size()));
  EXPECT_TRUE(is_all_zero(wiped.as_keys.k_up_enc.data(), wiped.as_keys.k_up_enc.size()));
  EXPECT_TRUE(is_all_zero(wiped.as_keys.k_up_int.data(), wiped.as_keys.k_up_int.size()));

  // All re-attach / handover / retrieved context paths must reject the revoked UE fail-closed.
  EXPECT_FALSE(ue_sec.init_security_context(initial_ctx));
  EXPECT_FALSE(ue_sec.init_handover_security_context(initial_ctx));
  EXPECT_FALSE(ue_sec.init_retrieved_security_context(initial_ctx, std::nullopt));
  EXPECT_FALSE(ue_sec.finalize_security_context());
  EXPECT_FALSE(ue_sec.is_security_enabled());

  // A new UE security manager attempting to bind the already-revoked identity is also rejected immediately.
  ocucp::ue_security_manager fresh_ue(make_sec_mgr_cfg(), &mgr);
  EXPECT_FALSE(fresh_ue.bind_ue_identity(revocation_id_type::imsi, "001010123456780"));
  EXPECT_FALSE(fresh_ue.init_security_context(initial_ctx));
}

// ============================================================================
// MOB-ATT-001: Monotonic Gossip / PACE Export & Merge
// ============================================================================

TEST(mobile_revocation_test, mob_att_001_gossip_export_and_monotonic_merge)
{
  const auto         key       = make_key("pace-gossip-shared-hmac-key");
  const auto         wrong_key = make_key("rogue-node-key");
  revocation_manager node_a(key);
  revocation_manager node_b(key);

  const auto r1 = make_signed_revocation(key, revocation_id_type::imsi, "001010123456780", 1000, "lost_radio");
  const auto r2 = make_signed_revocation(key, revocation_id_type::gnb_du_id, "12", 2000, "du_tamper");
  const auto r1_newer =
      make_signed_revocation(key, revocation_id_type::imsi, "001010123456780", 3000, "confirmed_capture");
  const auto forged = make_signed_revocation(wrong_key, revocation_id_type::imsi, "001010123456789", 9999, "spoof");

  ASSERT_TRUE(node_a.apply_revocation(r1).value());
  ASSERT_TRUE(node_a.apply_revocation(r2).value());

  std::vector<revocation_entry> batch = node_a.export_entries();
  ASSERT_EQ(batch.size(), 2U);
  batch.push_back(forged);

  std::atomic<unsigned> b_notified{0};
  scoped_revocation_callback b_cb(node_b, [&](const revocation_entry&) { ++b_notified; });

  const revocation_merge_result res1 = node_b.merge_entries(batch);
  EXPECT_EQ(res1.added, 2U);
  EXPECT_EQ(res1.updated, 0U);
  EXPECT_EQ(res1.ignored, 0U);
  EXPECT_EQ(res1.rejected, 1U);
  EXPECT_EQ(b_notified.load(), 2U);
  EXPECT_TRUE(node_b.is_revoked(revocation_id_type::imsi, "001010123456780"));
  EXPECT_TRUE(node_b.is_revoked(revocation_id_type::gnb_du_id, "12"));
  EXPECT_FALSE(node_b.is_revoked(revocation_id_type::imsi, "001010123456789"));

  // Second merge with r1_newer updates r1 and ignores unchanged r2.
  const std::vector<revocation_entry> batch2 = {r1_newer, r2};
  const revocation_merge_result       res2   = node_b.merge_entries(batch2);
  EXPECT_EQ(res2.added, 0U);
  EXPECT_EQ(res2.updated, 1U);
  EXPECT_EQ(res2.ignored, 1U);
  EXPECT_EQ(res2.rejected, 0U);
  EXPECT_EQ(b_notified.load(), 3U);

  auto stored = node_b.get_entry(revocation_id_type::imsi, "001010123456780");
  ASSERT_TRUE(stored.has_value());
  EXPECT_EQ(stored->issued_ts_ms, 3000);
  EXPECT_EQ(stored->reason, "confirmed_capture");
}

// ============================================================================
// MOB-ATT-001: CU-CP Remote Commands (revoke_node & revocation_list)
// ============================================================================

TEST(mobile_revocation_test, mob_att_001_remote_commands_revoke_node_and_revocation_list)
{
  const auto         key = make_key("ws-remote-cmd-hmac-key");
  revocation_manager mgr(key);

  revoke_node_remote_command     revoke_cmd(mgr);
  revocation_list_remote_command list_cmd(mgr);

  EXPECT_EQ(revoke_cmd.get_name(), "revoke_node");
  EXPECT_EQ(list_cmd.get_name(), "revocation_list");

  const auto valid_rev = make_signed_revocation(key, revocation_id_type::imsi, "001010123456782", 1700001000000, "stun");
  nlohmann::json req{
      {"id_type", "imsi"},
      {"identifier", valid_rev.identifier},
      {"issued_ts_ms", valid_rev.issued_ts_ms},
      {"reason", valid_rev.reason},
      {"signature", valid_rev.signature_hex},
  };

  auto exec_ok = revoke_cmd.execute(req);
  ASSERT_TRUE(exec_ok.has_value()) << exec_ok.error();
  EXPECT_EQ((*exec_ok)["status"], "revoked");
  EXPECT_EQ((*exec_ok)["changed"], true);
  EXPECT_EQ((*exec_ok)["active_revocations"], 1U);

  // Forged signature through remote command must be rejected.
  nlohmann::json forged_req = req;
  forged_req["signature"]   = std::string(64U, '0');
  EXPECT_FALSE(revoke_cmd.execute(forged_req).has_value());

  // Query revocation_list and also test gossip merge via merge_entries.
  const auto gossip_entry =
      make_signed_revocation(key, revocation_id_type::cert_fingerprint, "deadbeef01020304", 1700002000000, "peer_kill");
  nlohmann::json list_req{
      {"merge_entries",
       nlohmann::json::array({
           revocation_entry_to_json(gossip_entry),
           nlohmann::json{{"id_type", "imsi"},
                          {"identifier", "001010123456788"},
                          {"issued_ts_ms", 1700002000001},
                          {"reason", "forged_gossip"},
                          {"signature", std::string(64U, 'f')}},
       })},
  };
  auto list_res = list_cmd.execute(list_req);
  ASSERT_TRUE(list_res.has_value()) << list_res.error();
  EXPECT_EQ((*list_res)["active_count"], 2U);
  EXPECT_EQ((*list_res)["signing_key_configured"], true);
  EXPECT_EQ((*list_res)["merge_result"]["added"], 1U);
  EXPECT_EQ((*list_res)["merge_result"]["rejected"], 1U);
  EXPECT_EQ((*list_res)["entries"].size(), 2U);

  // Signed unban via revoke_node with action="unban".
  const auto unban_entry =
      make_signed_unban(key, revocation_id_type::imsi, "001010123456782", 1700003000000, "cleared");
  nlohmann::json unban_req{
      {"action", "unban"},
      {"id_type", "imsi"},
      {"identifier", unban_entry.identifier},
      {"issued_ts_ms", unban_entry.issued_ts_ms},
      {"reason", unban_entry.reason},
      {"signature", unban_entry.signature_hex},
  };
  auto unban_res = revoke_cmd.execute(unban_req);
  ASSERT_TRUE(unban_res.has_value()) << unban_res.error();
  EXPECT_EQ((*unban_res)["status"], "unbanned");
  EXPECT_EQ((*unban_res)["changed"], true);
  EXPECT_EQ((*unban_res)["active_revocations"], 1U);
}

TEST(mobile_revocation_test, mob_att_001_thread_safety_concurrent_revocations_and_lookups)
{
  const auto         key = make_key("concurrent-hmac-key");
  revocation_manager mgr(key);

  constexpr int kThreads = 4;
  constexpr int kPerThr  = 25;

  std::vector<std::thread> workers;
  for (int t = 0; t < kThreads; ++t) {
    workers.emplace_back([&, t]() {
      for (int i = 0; i < kPerThr; ++i) {
        std::string id  = "0010101234" + std::to_string(t * 100 + i);
        auto        rev = make_signed_revocation(key, revocation_id_type::imsi, id, 10000 + i, "stress");
        auto        res = mgr.apply_revocation(rev);
        EXPECT_TRUE(res.has_value());
        EXPECT_TRUE(mgr.is_revoked(revocation_id_type::imsi, id));
      }
    });
  }
  for (auto& w : workers) {
    w.join();
  }
  EXPECT_EQ(mgr.active_count(), static_cast<size_t>(kThreads * kPerThr));
}

} // namespace
