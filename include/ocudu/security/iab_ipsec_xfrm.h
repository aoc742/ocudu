// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/adt/expected.h"
#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace ocudu::security {

/// Supported IAB backhaul IPsec provisioning backends.
enum class iab_ipsec_backend {
  /// Direct Linux kernel NETLINK_XFRM programming (AES-128-GCM ESP tunnel mode).
  xfrm,
  /// StrongSwan swanctl configuration generation backend.
  strongswan
};

/// Configuration for IAB Rel-18 NDS/IP (TS 33.401 / TS 33.501) F1-C / F1-U IPsec protection.
struct iab_ipsec_xfrm_config {
  bool              enabled              = false;
  iab_ipsec_backend backend              = iab_ipsec_backend::xfrm;
  std::string       psk_hex;
  uint32_t          spi_base             = 0x10000u;
  std::string       strongswan_conf_path = "/run/iab-ipsec/swanctl_iab.conf";
  /// When true, constructs and validates Netlink XFRM payloads without opening NETLINK_XFRM sockets.
  bool              dry_run              = false;
};

/// Derived AES-128-GCM (RFC 4106) key + salt material for ESP XFRM state.
struct iab_ipsec_kdf_material {
  std::array<uint8_t, 16> key  = {};
  std::array<uint8_t, 4>  salt = {};

  /// Returns 160-bit concatenated key || salt buffer expected by rfc4106(gcm(aes)).
  std::array<uint8_t, 20> combined() const
  {
    std::array<uint8_t, 20> out = {};
    for (size_t i = 0; i < key.size(); ++i) {
      out[i] = key[i];
    }
    for (size_t i = 0; i < salt.size(); ++i) {
      out[key.size() + i] = salt[i];
    }
    return out;
  }
};

/// Parameters describing one directional F1-C or F1-U IPsec ESP tunnel SA.
struct iab_ipsec_tunnel_spec {
  /// Local tunnel endpoint IPv4 address in network byte order.
  uint32_t local_ipv4_be  = 0;
  /// Remote tunnel endpoint IPv4 address in network byte order.
  uint32_t remote_ipv4_be = 0;
  /// Assigned IAB-DU TNL IPv4 address in network byte order (used for deterministic SPI derivation).
  uint32_t iab_du_ipv4_be = 0;
  /// False = F1-C (IPPROTO_SCTP), True = F1-U (IPPROTO_UDP port 2152).
  bool is_f1u             = false;
  /// True when local endpoint is the IAB donor (CU-CP/CU-UP); false when local endpoint is the IAB-DU.
  bool local_is_donor     = true;
};

/// Detailed result returned when provisioning an IAB F1-C or F1-U IPsec tunnel pair (outbound + inbound).
struct iab_ipsec_provision_result {
  uint32_t                        outbound_spi = 0;
  uint32_t                        inbound_spi  = 0;
  iab_ipsec_kdf_material          outbound_kdf;
  iab_ipsec_kdf_material          inbound_kdf;
  std::vector<std::vector<uint8_t>> netlink_frames;
  bool                            applied_to_kernel = false;
  int                             last_errno        = 0;
};

/// Parses a 64-character hexadecimal pre-shared key string into 32 raw bytes.
expected<std::array<uint8_t, 32>, std::string> parse_iab_psk_hex(const std::string& psk_hex);

/// Checks whether an IPv4 address string is usable as an IPsec tunnel endpoint
/// (rejects empty, invalid, 0.0.0.0, and the full 127.0.0.0/8 loopback block).
bool is_valid_iab_ipsec_ipv4(const std::string& ip_str);

/// Checks whether a network-byte-order IPv4 address is non-zero and outside 127.0.0.0/8.
bool is_valid_iab_ipsec_ipv4_be(uint32_t ipv4_be);

/// Parses an IPv4 string into network byte order. Returns 0 on failure.
expected<uint32_t, std::string> parse_ipv4_be(const std::string& ip_str);

/// Formats a network-byte-order IPv4 address into dotted-quad notation.
std::string format_ipv4_be(uint32_t ipv4_be);

/// Derives AES-128-GCM key (16B) and salt (4B) via:
/// SHA256(psk_raw_32B || src_ipv4_be_4B || dst_ipv4_be_4B || ascii_tag),
/// where ascii_tag is "IAB-F1C-GCM" (11B) or "IAB-F1U-GCM" (11B).
iab_ipsec_kdf_material derive_iab_ipsec_kdf(const std::array<uint8_t, 32>& psk_raw,
                                            uint32_t                       src_ipv4_be,
                                            uint32_t                       dst_ipv4_be,
                                            bool                           is_f1u);

/// Computes deterministic non-colliding SPI:
/// spi = spi_base + (id16 << 2) + dir_role
/// where id16 = uint16_t(ntohl(iab_du_ipv4_be) & 0xFFFFu), and dir_role is:
///   0: F1-C IAB-DU->Donor (U2D)
///   1: F1-C Donor->IAB-DU (D2U)
///   2: F1-U IAB-DU->Donor (U2D)
///   3: F1-U Donor->IAB-DU (D2U)
uint32_t derive_iab_ipsec_spi(uint32_t spi_base, uint32_t iab_du_ipv4_be, bool is_f1u, bool donor_to_iab);

/// Builds serialized NETLINK_XFRM messages (XFRM_MSG_NEWSA + XFRM_MSG_NEWPOLICY with
/// NLM_F_CREATE | NLM_F_REPLACE) for one bidirectional ESP tunnel pair
/// (rfc4106(gcm(aes)), 160-bit key+salt, 128-bit ICV, IPPROTO_SCTP or IPPROTO_UDP:2152).
expected<std::vector<std::vector<uint8_t>>, std::string>
build_iab_xfrm_tunnel_pair_messages(const iab_ipsec_xfrm_config&  cfg,
                                    const iab_ipsec_tunnel_spec&  spec,
                                    iab_ipsec_provision_result*   out_details = nullptr);

/// Manager class for provisioning and tearing down Linux NETLINK_XFRM SAs/SPDs or strongSwan configs.
class iab_ipsec_xfrm_manager
{
public:
  explicit iab_ipsec_xfrm_manager(iab_ipsec_xfrm_config cfg = {});

  const iab_ipsec_xfrm_config& config() const { return cfg_; }

  /// Provisions bidirectional ESP tunnel SAs and SPDs (or generates swanctl config for strongswan backend).
  expected<iab_ipsec_provision_result, std::string> provision_tunnel_pair(const iab_ipsec_tunnel_spec& spec);

  /// Removes bidirectional ESP tunnel SAs and SPDs previously provisioned for `spec`.
  /// When `out_frames` is non-null, populates the built XFRM_MSG_DELPOLICY / XFRM_MSG_DELSA Netlink frames
  /// (including in dry-run mode).
  expected<void, std::string> remove_tunnel_pair(const iab_ipsec_tunnel_spec&        spec,
                                                 std::vector<std::vector<uint8_t>>* out_frames = nullptr);

private:
  expected<void, std::string> write_strongswan_config(const iab_ipsec_tunnel_spec&      spec,
                                                      const iab_ipsec_provision_result& res);

  iab_ipsec_xfrm_config cfg_;
};

} // namespace ocudu::security
