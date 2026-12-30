// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "dtls_cli11_schema.h"
#include "dtls_appconfig.h"
#include "ocudu/support/cli11_utils.h"

using namespace ocudu;

static void configure_cli11_dtls_args_helper(CLI::App& app, ocudu::dtls_appconfig& config)
{
  add_option(app, "--cert_filename", config.cert_filename, "DTLS certificate filename (PEM format)");
  add_option(app, "--key_filename", config.key_filename, "DTLS key filename (PEM format)");
  add_option(app, "--ca_cert_filename", config.ca_cert_filename, "DTLS CA certificate filename (PEM format)");
  add_option_function<std::string>(
      app,
      "--crypto_profile",
      [&config](const std::string& value) {
        auto parsed = security::parse_defense_crypto_profile(value);
        report_error_if_not(parsed.has_value(), "Invalid DTLS --crypto_profile argument.");
        config.crypto_profile = *parsed;
      },
      "Defense cryptographic compliance profile [standard, fips_140_3, cnsa_2_0]")
      ->default_str(security::to_string(config.crypto_profile))
      ->check([](const std::string& value) -> std::string {
        if (security::parse_defense_crypto_profile(value).has_value()) {
          return {};
        }
        return "DTLS crypto profile not supported. Accepted values [standard, fips_140_3, cnsa_2_0]";
      });
  add_option(app, "--require_transport_security", config.require_transport_security, "Require DTLS transport security")
      ->capture_default_str();
  add_option(app, "--cipher_list", config.cipher_list, "Colon-separated DTLS cipher suite allowlist")
      ->capture_default_str();
  add_option(app, "--ecdh_curves", config.ecdh_curves, "Colon-separated DTLS ECDH curve allowlist")
      ->capture_default_str();
  add_option(app, "--max_verify_depth", config.max_verify_depth, "Maximum certificate chain verification depth")
      ->capture_default_str()
      ->range(1u, 10u);
  app.callback([&config]() { config.enabled = true; });
}

void ocudu::configure_cli11_dtls_peer_args(CLI::App& app, dtls_appconfig& config)
{
  add_option(app, "--mode", config.mode, "DTLS mode")
      ->transform(CLI::CheckedTransformer(std::map<std::string, dtls_appconfig_mode>{
          {"server", dtls_appconfig_mode::server}, {"client", dtls_appconfig_mode::client}}));
  configure_cli11_dtls_args_helper(app, config);
}

void ocudu::configure_cli11_dtls_client_args(CLI::App& app, dtls_appconfig& config)
{
  config.mode = dtls_appconfig_mode::client;
  configure_cli11_dtls_args_helper(app, config);
}

void ocudu::configure_cli11_dtls_server_args(CLI::App& app, dtls_appconfig& config)
{
  config.mode = dtls_appconfig_mode::server;
  configure_cli11_dtls_args_helper(app, config);
}
