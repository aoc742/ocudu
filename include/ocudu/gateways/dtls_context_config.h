// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI

#pragma once

#include "ocudu/gateways/sctp_dtls_mode.h"
#include "ocudu/security/defense_crypto_policy.h"
#include "ocudu/support/io/transport_layer_address.h"
#include <map>
#include <string>

namespace ocudu {

/// Minimum permitted DTLS protocol version (RFC 6347 / RFC 9147).
enum class dtls_protocol_version {
  dtls_1_0 = 0,
  dtls_1_2 = 1,
  dtls_1_3 = 2,
};

struct dtls_context_config {
  /// Default mode of the node.
  dtls_mode   mode = dtls_mode::client;
  std::string session_id;
  std::string cert_filename;
  std::string key_filename;
  std::string ca_cert_filename;
  /// Mode for specific connections, useful for peer-to-peer links where client/server roles vary per peer.
  std::map<transport_layer_address, dtls_mode> mode_map;
  /// Indicates whether DTLS transport security is enabled on this link.
  bool enabled = true;
  /// Cryptographic compliance profile governing DTLS version, cipher suites, and ECDH curves.
  security::defense_crypto_profile crypto_profile = security::defense_crypto_profile::standard;
  /// Rejects unencrypted SCTP links when true.
  bool require_transport_security = false;
  /// Minimum DTLS protocol version enforced on the SSL context (NIST SP 800-52 Rev. 2).
  dtls_protocol_version min_version = dtls_protocol_version::dtls_1_2;
  /// Colon-separated OpenSSL cipher suite allowlist (CNSA 2.0 / FIPS 140-3 AES-256-GCM default).
  std::string cipher_list = "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384";
  /// Colon-separated ECDH curve allowlist (NSA CNSA 2.0 P-384 / P-521 default).
  std::string ecdh_curves = "P-384:P-521";
  /// Maximum peer certificate chain verification depth.
  unsigned max_verify_depth = 4;
};

} // namespace ocudu
