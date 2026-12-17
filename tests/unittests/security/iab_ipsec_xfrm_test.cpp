// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "ocudu/security/iab_ipsec_xfrm.h"
#include "ocudu/security/ssl.h"
#include <arpa/inet.h>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>
#include <linux/netlink.h>
#include <linux/xfrm.h>
#include <netinet/in.h>

#if !OCUDU_MBEDTLS_PSA
#include <mbedtls/md.h>
#endif

using namespace ocudu;
using namespace ocudu::security;

namespace {

const char* kTestPskHex = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

uint32_t ip_be(const char* s)
{
  auto res = parse_ipv4_be(s);
  EXPECT_TRUE(res.has_value());
  return res.value_or(0);
}

std::array<uint8_t, 32> reference_sha256(const std::vector<uint8_t>& msg)
{
  std::array<uint8_t, 32> digest{};
#if OCUDU_MBEDTLS_PSA
  crypto_init();
  size_t out_len = 0;
  psa_hash_compute(PSA_ALG_SHA_256, msg.data(), msg.size(), digest.data(), digest.size(), &out_len);
#else
  mbedtls_md(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), msg.data(), msg.size(), digest.data());
#endif
  return digest;
}

TEST(iab_ipsec_xfrm_test, psk_and_loopback_validation)
{
  EXPECT_TRUE(parse_iab_psk_hex(kTestPskHex).has_value());
  EXPECT_FALSE(parse_iab_psk_hex("0011").has_value());
  EXPECT_FALSE(parse_iab_psk_hex(std::string(64, 'z')).has_value());

  EXPECT_FALSE(is_valid_iab_ipsec_ipv4(""));
  EXPECT_FALSE(is_valid_iab_ipsec_ipv4("0.0.0.0"));
  EXPECT_FALSE(is_valid_iab_ipsec_ipv4("127.0.0.1"));
  EXPECT_FALSE(is_valid_iab_ipsec_ipv4("127.0.2.1"));
  EXPECT_FALSE(is_valid_iab_ipsec_ipv4("127.255.255.254"));
  EXPECT_TRUE(is_valid_iab_ipsec_ipv4("10.53.1.10"));
  EXPECT_TRUE(is_valid_iab_ipsec_ipv4("10.53.2.11"));
  EXPECT_TRUE(is_valid_iab_ipsec_ipv4("10.53.3.1"));
}

TEST(iab_ipsec_xfrm_test, kdf_matches_sha256_spec_and_isolates_tags_and_directions)
{
  auto psk = parse_iab_psk_hex(kTestPskHex);
  ASSERT_TRUE(psk.has_value());

  const uint32_t cucp_be  = ip_be("10.53.1.10");
  const uint32_t iabdu_be = ip_be("10.53.3.1");

  const auto f1c_u2d = derive_iab_ipsec_kdf(*psk, cucp_be, iabdu_be, false);
  const auto f1c_d2u = derive_iab_ipsec_kdf(*psk, iabdu_be, cucp_be, false);
  const auto f1u_u2d = derive_iab_ipsec_kdf(*psk, cucp_be, iabdu_be, true);

  std::vector<uint8_t> raw;
  raw.insert(raw.end(), psk->begin(), psk->end());
  const uint8_t* s_bytes = reinterpret_cast<const uint8_t*>(&cucp_be);
  const uint8_t* d_bytes = reinterpret_cast<const uint8_t*>(&iabdu_be);
  raw.insert(raw.end(), s_bytes, s_bytes + 4);
  raw.insert(raw.end(), d_bytes, d_bytes + 4);
  const char tag[] = "IAB-F1C-GCM";
  raw.insert(raw.end(), tag, tag + 11);

  const auto expected_digest = reference_sha256(raw);
  EXPECT_EQ(std::memcmp(f1c_u2d.key.data(), expected_digest.data(), 16), 0);
  EXPECT_EQ(std::memcmp(f1c_u2d.salt.data(), expected_digest.data() + 16, 4), 0);

  EXPECT_NE(f1c_u2d.combined(), f1c_d2u.combined());
  EXPECT_NE(f1c_u2d.combined(), f1u_u2d.combined());
}

TEST(iab_ipsec_xfrm_test, deterministic_spi_derivation)
{
  const uint32_t spi_base = 0x10000u;
  const uint32_t iab_du_1 = ip_be("10.53.3.1"); // low 16 bits = 0x0301
  const uint32_t iab_du_2 = ip_be("10.53.3.2"); // low 16 bits = 0x0302
  const uint32_t iab_du_a = ip_be("10.53.0.10"); // low 16 bits = 0x000a -> 0x10028..0x1002b

  // 0 = F1C_U2D (IAB->Donor), 1 = F1C_D2U (Donor->IAB), 2 = F1U_U2D, 3 = F1U_D2U
  EXPECT_EQ(derive_iab_ipsec_spi(spi_base, iab_du_1, false, false), 0x10000u + (0x0301u << 2) + 0u);
  EXPECT_EQ(derive_iab_ipsec_spi(spi_base, iab_du_1, false, true), 0x10000u + (0x0301u << 2) + 1u);
  EXPECT_EQ(derive_iab_ipsec_spi(spi_base, iab_du_1, true, false), 0x10000u + (0x0301u << 2) + 2u);
  EXPECT_EQ(derive_iab_ipsec_spi(spi_base, iab_du_1, true, true), 0x10000u + (0x0301u << 2) + 3u);
  EXPECT_EQ(derive_iab_ipsec_spi(spi_base, iab_du_2, false, false), 0x10000u + (0x0302u << 2) + 0u);
  EXPECT_EQ(derive_iab_ipsec_spi(spi_base, iab_du_a, false, false), 0x10028u);
  EXPECT_EQ(derive_iab_ipsec_spi(spi_base, iab_du_a, false, true), 0x10029u);
  EXPECT_EQ(derive_iab_ipsec_spi(spi_base, iab_du_a, true, false), 0x1002au);
  EXPECT_EQ(derive_iab_ipsec_spi(spi_base, iab_du_a, true, true), 0x1002bu);
}

TEST(iab_ipsec_xfrm_test, builds_valid_xfrm_netlink_sa_and_spd_for_f1c_and_f1u)
{
  iab_ipsec_xfrm_config cfg{};
  cfg.enabled  = true;
  cfg.backend  = iab_ipsec_backend::xfrm;
  cfg.psk_hex  = kTestPskHex;
  cfg.spi_base = 0x10000u;
  cfg.dry_run  = true;

  iab_ipsec_xfrm_manager mgr(cfg);

  // F1-C (SCTP)
  iab_ipsec_tunnel_spec f1c_spec{};
  f1c_spec.local_ipv4_be  = ip_be("10.53.1.10");
  f1c_spec.remote_ipv4_be = ip_be("10.53.3.1");
  f1c_spec.iab_du_ipv4_be = ip_be("10.53.3.1");
  f1c_spec.is_f1u         = false;
  f1c_spec.local_is_donor = true;

  auto f1c_res = mgr.provision_tunnel_pair(f1c_spec);
  ASSERT_TRUE(f1c_res.has_value()) << f1c_res.error();
  ASSERT_EQ(f1c_res->netlink_frames.size(), 4u);
  EXPECT_FALSE(f1c_res->applied_to_kernel);

  {
    const auto& frame = f1c_res->netlink_frames[0];
    ASSERT_GE(frame.size(), NLMSG_HDRLEN + NLMSG_ALIGN(sizeof(xfrm_usersa_info)) + NLA_HDRLEN + sizeof(xfrm_algo_aead) + 20);
    nlmsghdr nlh{};
    std::memcpy(&nlh, frame.data(), sizeof(nlh));
    EXPECT_EQ(nlh.nlmsg_type, XFRM_MSG_NEWSA);
    EXPECT_EQ(nlh.nlmsg_flags & (NLM_F_CREATE | NLM_F_REPLACE), NLM_F_CREATE | NLM_F_REPLACE);
    EXPECT_EQ(nlh.nlmsg_len, frame.size());

    xfrm_usersa_info sa{};
    std::memcpy(&sa, frame.data() + NLMSG_HDRLEN, sizeof(sa));
    EXPECT_EQ(sa.family, AF_INET);
    EXPECT_EQ(sa.mode, XFRM_MODE_TUNNEL);
    EXPECT_EQ(sa.flags, XFRM_STATE_NOPMTUDISC);
    EXPECT_EQ(sa.id.proto, IPPROTO_ESP);
    EXPECT_EQ(ntohl(sa.id.spi), f1c_res->outbound_spi);
    EXPECT_EQ(sa.sel.family, AF_INET);
    EXPECT_EQ(sa.sel.proto, 0);
    EXPECT_EQ(sa.sel.sport, 0);
    EXPECT_EQ(sa.sel.dport, 0);

    nlmsghdr pol_nlh{};
    std::memcpy(&pol_nlh, f1c_res->netlink_frames[1].data(), sizeof(pol_nlh));
    EXPECT_EQ(pol_nlh.nlmsg_type, XFRM_MSG_NEWPOLICY);
    EXPECT_EQ(pol_nlh.nlmsg_flags & (NLM_F_CREATE | NLM_F_REPLACE), NLM_F_CREATE | NLM_F_REPLACE);
    xfrm_userpolicy_info pol_out{};
    std::memcpy(&pol_out, f1c_res->netlink_frames[1].data() + NLMSG_HDRLEN, sizeof(pol_out));
    EXPECT_EQ(pol_out.dir, XFRM_POLICY_OUT);
    EXPECT_EQ(pol_out.sel.proto, 132); // IPPROTO_SCTP
    EXPECT_EQ(pol_out.sel.dport, 0);

    size_t         aead_off = NLMSG_HDRLEN + NLMSG_ALIGN(sizeof(xfrm_usersa_info)) + NLA_HDRLEN;
    xfrm_algo_aead aead{};
    std::memcpy(&aead, frame.data() + aead_off, sizeof(aead));
    EXPECT_STREQ(aead.alg_name, "rfc4106(gcm(aes))");
    EXPECT_EQ(aead.alg_key_len, 160u);
    EXPECT_EQ(aead.alg_icv_len, 128u);
    EXPECT_EQ(std::memcmp(frame.data() + aead_off + sizeof(xfrm_algo_aead), f1c_res->outbound_kdf.combined().data(), 20), 0);
  }

  // F1-U (UDP:2152)
  iab_ipsec_tunnel_spec f1u_spec{};
  f1u_spec.local_ipv4_be  = ip_be("10.53.2.11");
  f1u_spec.remote_ipv4_be = ip_be("10.53.3.1");
  f1u_spec.iab_du_ipv4_be = ip_be("10.53.3.1");
  f1u_spec.is_f1u         = true;
  f1u_spec.local_is_donor = true;

  auto f1u_res = mgr.provision_tunnel_pair(f1u_spec);
  ASSERT_TRUE(f1u_res.has_value()) << f1u_res.error();
  ASSERT_EQ(f1u_res->netlink_frames.size(), 4u);

  {
    const auto& pol_out_frame = f1u_res->netlink_frames[1];
    nlmsghdr    nlh{};
    std::memcpy(&nlh, pol_out_frame.data(), sizeof(nlh));
    EXPECT_EQ(nlh.nlmsg_type, XFRM_MSG_NEWPOLICY);
    EXPECT_EQ(nlh.nlmsg_flags & (NLM_F_CREATE | NLM_F_REPLACE), NLM_F_CREATE | NLM_F_REPLACE);

    // Donor CU-UP outbound (CU-UP -> IAB-DU) must select sport=2152, dport=0.
    xfrm_userpolicy_info pol_out{};
    std::memcpy(&pol_out, pol_out_frame.data() + NLMSG_HDRLEN, sizeof(pol_out));
    EXPECT_EQ(pol_out.dir, XFRM_POLICY_OUT);
    EXPECT_EQ(pol_out.action, XFRM_POLICY_ALLOW);
    EXPECT_EQ(pol_out.sel.proto, IPPROTO_UDP);
    EXPECT_EQ(ntohs(pol_out.sel.sport), 2152);
    EXPECT_EQ(pol_out.sel.sport_mask, 0xFFFFu);
    EXPECT_EQ(pol_out.sel.dport, 0);
    EXPECT_EQ(pol_out.sel.dport_mask, 0u);

    // Donor CU-UP inbound (IAB-DU -> CU-UP) must select dport=2152, sport=0.
    const auto& pol_in_frame = f1u_res->netlink_frames[3];
    nlmsghdr    nlh_in{};
    std::memcpy(&nlh_in, pol_in_frame.data(), sizeof(nlh_in));
    EXPECT_EQ(nlh_in.nlmsg_type, XFRM_MSG_NEWPOLICY);
    EXPECT_EQ(nlh_in.nlmsg_flags & (NLM_F_CREATE | NLM_F_REPLACE), NLM_F_CREATE | NLM_F_REPLACE);
    xfrm_userpolicy_info pol_in{};
    std::memcpy(&pol_in, pol_in_frame.data() + NLMSG_HDRLEN, sizeof(pol_in));
    EXPECT_EQ(pol_in.dir, XFRM_POLICY_IN);
    EXPECT_EQ(pol_in.action, XFRM_POLICY_ALLOW);
    EXPECT_EQ(pol_in.sel.proto, IPPROTO_UDP);
    EXPECT_EQ(ntohs(pol_in.sel.dport), 2152);
    EXPECT_EQ(pol_in.sel.dport_mask, 0xFFFFu);
    EXPECT_EQ(pol_in.sel.sport, 0);
    EXPECT_EQ(pol_in.sel.sport_mask, 0u);
  }
}

TEST(iab_ipsec_xfrm_test, rejects_loopback_ips_and_supports_strongswan_and_disabled_noop)
{
  iab_ipsec_xfrm_config cfg{};
  cfg.enabled = false;
  iab_ipsec_xfrm_manager disabled_mgr(cfg);

  iab_ipsec_tunnel_spec bad_spec{};
  bad_spec.local_ipv4_be  = ip_be("127.0.2.1");
  bad_spec.remote_ipv4_be = ip_be("10.53.3.1");
  bad_spec.iab_du_ipv4_be = ip_be("10.53.3.1");
  // Disabled mode is a safe no-op even without keys.
  EXPECT_TRUE(disabled_mgr.provision_tunnel_pair(bad_spec).has_value());

  cfg.enabled = true;
  cfg.psk_hex = kTestPskHex;
  cfg.dry_run = true;
  iab_ipsec_xfrm_manager enabled_mgr(cfg);
  EXPECT_FALSE(enabled_mgr.provision_tunnel_pair(bad_spec).has_value());

  const std::string swan_path = "/tmp/ocudu_iab_ipsec_test_swanctl.conf";
  std::filesystem::remove(swan_path);
  cfg.backend              = iab_ipsec_backend::strongswan;
  cfg.strongswan_conf_path = swan_path;
  iab_ipsec_xfrm_manager swan_mgr(cfg);

  iab_ipsec_tunnel_spec good_spec{};
  good_spec.local_ipv4_be  = ip_be("10.53.2.11");
  good_spec.remote_ipv4_be = ip_be("10.53.3.1");
  good_spec.iab_du_ipv4_be = ip_be("10.53.3.1");
  good_spec.is_f1u         = true;
  good_spec.local_is_donor = true;

  auto swan_res = swan_mgr.provision_tunnel_pair(good_spec);
  ASSERT_TRUE(swan_res.has_value()) << swan_res.error();

  iab_ipsec_tunnel_spec f1c_spec = good_spec;
  f1c_spec.local_ipv4_be         = ip_be("10.53.1.10");
  f1c_spec.is_f1u                = false;
  auto swan_f1c_res              = swan_mgr.provision_tunnel_pair(f1c_spec);
  ASSERT_TRUE(swan_f1c_res.has_value()) << swan_f1c_res.error();

  // Both tunnels must coexist (append without clobber) and file permissions must be 0600.
  auto st = std::filesystem::status(swan_path);
  EXPECT_EQ(st.permissions() & std::filesystem::perms::all,
            std::filesystem::perms::owner_read | std::filesystem::perms::owner_write);

  std::ifstream ifs(swan_path);
  ASSERT_TRUE(ifs.is_open());
  std::string content((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
  EXPECT_NE(content.find("aes128gcm16"), std::string::npos);
  EXPECT_NE(content.find("udp/2152"), std::string::npos);
  EXPECT_NE(content.find("sctp"), std::string::npos);
  EXPECT_NE(content.find("iab-f1u-10.53.3.1"), std::string::npos);
  EXPECT_NE(content.find("iab-f1c-10.53.3.1"), std::string::npos);
  std::filesystem::remove(swan_path);
}

TEST(iab_ipsec_xfrm_test, remove_tunnel_pair_builds_delpolicy_and_delsa_frames_in_dry_run)
{
  iab_ipsec_xfrm_config cfg{};
  cfg.enabled  = true;
  cfg.backend  = iab_ipsec_backend::xfrm;
  cfg.psk_hex  = kTestPskHex;
  cfg.spi_base = 0x10000u;
  cfg.dry_run  = true;
  iab_ipsec_xfrm_manager mgr(cfg);

  iab_ipsec_tunnel_spec spec{};
  spec.local_ipv4_be  = ip_be("10.53.2.11");
  spec.remote_ipv4_be = ip_be("10.53.3.1");
  spec.iab_du_ipv4_be = ip_be("10.53.3.1");
  spec.is_f1u         = true;
  spec.local_is_donor = true;

  std::vector<std::vector<uint8_t>> del_frames;
  auto rm_res = mgr.remove_tunnel_pair(spec, &del_frames);
  ASSERT_TRUE(rm_res.has_value()) << rm_res.error();
  ASSERT_EQ(del_frames.size(), 4u);

  nlmsghdr h0{};
  nlmsghdr h1{};
  nlmsghdr h2{};
  nlmsghdr h3{};
  std::memcpy(&h0, del_frames[0].data(), sizeof(h0));
  std::memcpy(&h1, del_frames[1].data(), sizeof(h1));
  std::memcpy(&h2, del_frames[2].data(), sizeof(h2));
  std::memcpy(&h3, del_frames[3].data(), sizeof(h3));
  EXPECT_EQ(h0.nlmsg_type, XFRM_MSG_DELPOLICY);
  EXPECT_EQ(h1.nlmsg_type, XFRM_MSG_DELSA);
  EXPECT_EQ(h2.nlmsg_type, XFRM_MSG_DELPOLICY);
  EXPECT_EQ(h3.nlmsg_type, XFRM_MSG_DELSA);

  xfrm_usersa_id sa_out{};
  xfrm_usersa_id sa_in{};
  std::memcpy(&sa_out, del_frames[1].data() + NLMSG_HDRLEN, sizeof(sa_out));
  std::memcpy(&sa_in, del_frames[3].data() + NLMSG_HDRLEN, sizeof(sa_in));
  EXPECT_EQ(ntohl(sa_out.spi), 0x10000u + (0x0301u << 2) + 3u);
  EXPECT_EQ(ntohl(sa_in.spi), 0x10000u + (0x0301u << 2) + 2u);

  xfrm_userpolicy_id pol_out{};
  xfrm_userpolicy_id pol_in{};
  std::memcpy(&pol_out, del_frames[0].data() + NLMSG_HDRLEN, sizeof(pol_out));
  std::memcpy(&pol_in, del_frames[2].data() + NLMSG_HDRLEN, sizeof(pol_in));
  EXPECT_EQ(pol_out.dir, XFRM_POLICY_OUT);
  EXPECT_EQ(ntohs(pol_out.sel.sport), 2152);
  EXPECT_EQ(pol_in.dir, XFRM_POLICY_IN);
  EXPECT_EQ(ntohs(pol_in.sel.dport), 2152);
}

TEST(iab_ipsec_xfrm_test, nrdc_dual_ip_mcg_and_scg_tunnel_pairs_coexist_in_dry_run)
{
  iab_ipsec_xfrm_config cfg{};
  cfg.enabled = true;
  cfg.psk_hex = kTestPskHex;
  cfg.dry_run = true;
  iab_ipsec_xfrm_manager mgr(cfg);

  // MCG F1-U + F1-C tunnels (ip_mcg = 10.53.3.10)
  iab_ipsec_tunnel_spec mcg_f1c{};
  mcg_f1c.local_ipv4_be  = ip_be("10.53.3.10");
  mcg_f1c.remote_ipv4_be = ip_be("10.53.1.10");
  mcg_f1c.iab_du_ipv4_be = ip_be("10.53.3.10");
  mcg_f1c.is_f1u         = false;
  mcg_f1c.local_is_donor = false;

  // SCG F1-U + F1-C tunnels (ip_scg = 10.53.4.10)
  iab_ipsec_tunnel_spec scg_f1c = mcg_f1c;
  scg_f1c.local_ipv4_be         = ip_be("10.53.4.10");
  scg_f1c.iab_du_ipv4_be        = ip_be("10.53.4.10");

  iab_ipsec_tunnel_spec scg_f1u = scg_f1c;
  scg_f1u.remote_ipv4_be        = ip_be("10.53.2.11");
  scg_f1u.is_f1u                = true;

  auto r_mcg_f1c = mgr.provision_tunnel_pair(mcg_f1c);
  auto r_scg_f1c = mgr.provision_tunnel_pair(scg_f1c);
  auto r_scg_f1u = mgr.provision_tunnel_pair(scg_f1u);
  ASSERT_TRUE(r_mcg_f1c.has_value()) << r_mcg_f1c.error();
  ASSERT_TRUE(r_scg_f1c.has_value()) << r_scg_f1c.error();
  ASSERT_TRUE(r_scg_f1u.has_value()) << r_scg_f1u.error();

  EXPECT_NE(r_mcg_f1c->outbound_spi, r_scg_f1c->outbound_spi);
  EXPECT_NE(r_scg_f1c->outbound_spi, r_scg_f1u->outbound_spi);
  EXPECT_NE(r_mcg_f1c->outbound_kdf.combined(), r_scg_f1c->outbound_kdf.combined());
  EXPECT_EQ(r_scg_f1u->netlink_frames.size(), 4U);
}

} // namespace
