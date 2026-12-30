// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/security/defense_crypto_policy.h"
#include <map>
#include <string>
namespace ocudu {

enum class dtls_appconfig_mode { client, server };

/// Common DTLS option parameters shared across application configurations.
struct dtls_appconfig {
  bool enabled = false;
  // Default mode of the node.
  dtls_appconfig_mode mode = dtls_appconfig_mode::client;
  std::string         cert_filename;
  std::string         key_filename;
  std::string         ca_cert_filename;
  // Mode for specific connections. Useful for peer to peer connections,
  // where the server client model between nodes is not clearly defined.
  std::map<std::string, dtls_appconfig_mode> mode_map;
  /// Defense cryptographic compliance profile applied to this DTLS transport context.
  security::defense_crypto_profile crypto_profile = security::defense_crypto_profile::standard;
  /// Rejects unencrypted transport links when true.
  bool require_transport_security = false;
  /// Colon-separated OpenSSL cipher allowlist.
  std::string cipher_list = "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384";
  /// Colon-separated ECDH curve allowlist.
  std::string ecdh_curves = "P-384:P-521";
  /// Maximum peer certificate chain verification depth.
  unsigned max_verify_depth = 4;
};

} // namespace ocudu
