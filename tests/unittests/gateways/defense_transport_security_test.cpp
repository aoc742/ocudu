// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI

#include "ocudu/gateways/dtls_context_config.h"
#include "ocudu/gateways/udp_network_gateway.h"
#include "ocudu/gateways/udp_network_gateway_factory.h"
#include "ocudu/ocudulog/ocudulog.h"
#include "ocudu/security/defense_crypto_policy.h"
#include "ocudu/support/executors/inline_task_executor.h"
#include <arpa/inet.h>
#include <chrono>
#include <gtest/gtest.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <thread>
#include <vector>

using namespace ocudu;
using namespace ocudu::security;

namespace {

class capturing_udp_notifier final : public network_gateway_data_notifier_with_src_addr
{
public:
  void on_new_pdu(byte_buffer pdu, const sockaddr_storage& src_addr) override
  {
    (void)src_addr;
    rx_lengths.push_back(pdu.length());
  }

  const std::vector<size_t>& get_lengths() const { return rx_lengths; }

private:
  std::vector<size_t> rx_lengths;
};

sockaddr_storage make_loopback_v4(uint16_t port)
{
  sockaddr_storage ss{};
  auto*            sin = reinterpret_cast<sockaddr_in*>(&ss);
  sin->sin_family      = AF_INET;
  sin->sin_port        = htons(port);
  ::inet_pton(AF_INET, "127.0.0.1", &sin->sin_addr);
  return ss;
}

// ============================================================================
// DEF-SEC-004: CSfC Transport Hardening (DTLS Policy + UDP CSfC MTU & DSCP)
// ============================================================================

TEST(defense_transport_security_test, def_sec_004_dtls_policy_enforcement_fips_and_cnsa)
{
  dtls_context_config cfg{};
  cfg.enabled                    = true;
  cfg.cert_filename              = "/etc/ocudu/certs/node.crt";
  cfg.key_filename               = "/etc/ocudu/certs/node.key";
  cfg.ca_cert_filename           = "/etc/ocudu/certs/ca.crt";
  cfg.crypto_profile             = defense_crypto_profile::cnsa_2_0;
  cfg.require_transport_security = true;
  cfg.min_version                = dtls_protocol_version::dtls_1_2;
  cfg.cipher_list                = "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384";
  cfg.ecdh_curves                = "P-384:P-521";
  cfg.max_verify_depth           = 4;

  // Compliant CNSA 2.0 DTLS config passes.
  EXPECT_TRUE(validate_dtls_config(cfg).has_value());

  // Disabled DTLS fails when transport security is required.
  {
    auto bad    = cfg;
    bad.enabled = false;
    EXPECT_FALSE(validate_dtls_config(bad).has_value());
  }

  // Missing certificate/key/CA fails.
  {
    auto bad            = cfg;
    bad.ca_cert_filename.clear();
    EXPECT_FALSE(validate_dtls_config(bad).has_value());
  }

  // DTLS 1.0 must be rejected under FIPS 140-3 and CNSA 2.0.
  {
    auto bad        = cfg;
    bad.min_version = dtls_protocol_version::dtls_1_0;
    EXPECT_FALSE(validate_dtls_config(bad).has_value());
    bad.crypto_profile = defense_crypto_profile::fips_140_3;
    EXPECT_FALSE(validate_dtls_config(bad).has_value());
  }

  // Weak/non-AEAD ciphers must be rejected.
  {
    auto bad        = cfg;
    bad.cipher_list = "ECDHE-RSA-AES256-CBC-SHA";
    EXPECT_FALSE(validate_dtls_config(bad).has_value());
  }

  // AES-128-GCM and P-256 are rejected under CNSA 2.0, but allowed under FIPS 140-3.
  {
    auto aes128           = cfg;
    aes128.cipher_list    = "ECDHE-ECDSA-AES128-GCM-SHA256";
    aes128.ecdh_curves    = "P-256:P-384";
    aes128.crypto_profile = defense_crypto_profile::cnsa_2_0;
    EXPECT_FALSE(validate_dtls_config(aes128).has_value());

    aes128.crypto_profile = defense_crypto_profile::fips_140_3;
    EXPECT_TRUE(validate_dtls_config(aes128).has_value());
  }

  // Verify depth bounds enforced.
  {
    auto bad             = cfg;
    bad.max_verify_depth = 0;
    EXPECT_FALSE(validate_dtls_config(bad).has_value());
    bad.max_verify_depth = 16;
    EXPECT_FALSE(validate_dtls_config(bad).has_value());
  }
}

TEST(defense_transport_security_test, def_sec_004_udp_csfc_mtu_clamp_and_dscp_preservation)
{
  inline_task_executor rx_exec;
  inline_task_executor tx_exec;

  capturing_udp_notifier server_notifier;
  capturing_udp_notifier client_notifier;

  udp_network_gateway_config server_cfg{};
  server_cfg.if_name           = "CSFC-RX";
  server_cfg.bind_address      = "127.0.0.1";
  server_cfg.bind_port         = 0;
  server_cfg.non_blocking_mode = true;

  auto server = create_udp_network_gateway({server_cfg, server_notifier, tx_exec, rx_exec});
  ASSERT_TRUE(server->create_and_bind());
  auto server_port = server->get_bind_port();
  ASSERT_TRUE(server_port.has_value());

  // Configure client with CSfC MTU clamp (1280 bytes) and EF DSCP (46 -> IP_TOS 184).
  udp_network_gateway_config client_cfg{};
  client_cfg.if_name              = "CSFC-TX";
  client_cfg.bind_address         = "127.0.0.1";
  client_cfg.bind_port            = 0;
  client_cfg.non_blocking_mode    = true;
  client_cfg.dscp                 = 46;
  client_cfg.csfc_mtu_clamp_bytes = 1280;

  auto client = create_udp_network_gateway({client_cfg, client_notifier, tx_exec, rx_exec});
  ASSERT_TRUE(client->create_and_bind());

  // Verify kernel socket IP_TOS reflects DSCP=46 (46 << 2 == 184).
  int       tos     = 0;
  socklen_t tos_len = sizeof(tos);
  ASSERT_EQ(::getsockopt(client->get_socket_fd(), IPPROTO_IP, IP_TOS, &tos, &tos_len), 0);
  EXPECT_EQ((tos >> 2) & 0x3F, 46);

  // Verify invalid DSCP (> 63) fails socket configuration.
  {
    udp_network_gateway_config bad_dscp_cfg = client_cfg;
    bad_dscp_cfg.dscp                       = 64;
    auto bad_gw = create_udp_network_gateway({bad_dscp_cfg, client_notifier, tx_exec, rx_exec});
    EXPECT_FALSE(bad_gw->create_and_bind());
  }

  const sockaddr_storage dst = make_loopback_v4(*server_port);

  // Send compliant 1200B, exact boundary 1280B, oversized 1400B (must be clamped/dropped), and compliant 512B.
  auto make_pdu = [](size_t len) {
    std::vector<uint8_t> data(len, 0x5A);
    return byte_buffer::create(data).value();
  };

  client->handle_pdu(make_pdu(1200), dst);
  client->handle_pdu(make_pdu(1280), dst);
  client->handle_pdu(make_pdu(1400), dst);
  client->handle_pdu(make_pdu(512), dst);

  for (int attempt = 0; attempt < 50 && server_notifier.get_lengths().size() < 3u; ++attempt) {
    server->receive();
    if (server_notifier.get_lengths().size() < 3u) {
      std::this_thread::sleep_for(std::chrono::milliseconds{5});
    }
  }

  const auto& lengths = server_notifier.get_lengths();
  ASSERT_EQ(lengths.size(), 3u);
  EXPECT_EQ(lengths[0], 1200u);
  EXPECT_EQ(lengths[1], 1280u);
  EXPECT_EQ(lengths[2], 512u);

  const udp_network_gateway_metrics m = client->get_metrics();
  EXPECT_EQ(m.nof_tx_pdus, 3u);
  EXPECT_EQ(m.nof_tx_dropped_pdus, 1u);
  EXPECT_EQ(m.nof_tx_bytes, 1200u + 1280u + 512u);

  client->stop();
  server->stop();
}

} // namespace
