// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
#include "sctp_dtls.h"
#include "openssl_error.h"
#include "ocudu/ocudulog/ocudulog.h"
#include "ocudu/support/error_handling.h"
#include <string>
#include <utility>

using namespace ocudu;

#ifdef OCUDU_HAVE_OPENSSL_DTLS

/// Creates an instance of a DTLS context.
std::unique_ptr<dtls_context> ocudu::create_dtls_context(dtls_context_config cfg_)
{
  return std::make_unique<openssl_dtls_context>(cfg_);
}

/// DTLS context instance
openssl_dtls_context::openssl_dtls_context(dtls_context_config cfg_) :
  cfg(std::move(cfg_)), logger(ocudulog::fetch_basic_logger("SCTP"))
{
  report_error_if_not(cfg.key_filename != "", "Invalid DTLS key filename");
  report_error_if_not(cfg.cert_filename != "", "Invalid DTLS cert filename");
  report_error_if_not(cfg.ca_cert_filename != "", "Invalid DTLS CA cert filename");
  logger.info("Initializing DTLS context. mode={} cert={} key={} ca_cert={}",
              format_as(cfg.mode),
              cfg.cert_filename,
              cfg.key_filename,
              cfg.ca_cert_filename);
}

openssl_dtls_context::~openssl_dtls_context()
{
  if (ssl_ctx != nullptr) {
    SSL_CTX_free(ssl_ctx);
  }
}

bool openssl_dtls_context::init(int socket)
{
  // Validate DTLS policy before creating OpenSSL state.
  if (auto policy_res = security::validate_dtls_config(cfg); !policy_res.has_value()) {
    logger.error("DTLS configuration rejected by defense crypto policy. session={} cause={}",
                 cfg.session_id,
                 policy_res.error());
    return false;
  }

  // Create SSL context. We will decide later if a particular SSL
  // session will act as server or client.
  ssl_ctx = SSL_CTX_new(DTLS_method());
  if (ssl_ctx == nullptr) {
    logger.error("Could not initialize DTLS context. Cause: failure to create context. session={} err={}",
                 cfg.session_id,
                 openssl_error{ERR_get_error()});
    return false;
  }

  // Enforce minimum DTLS 1.2 protocol version (RFC 6347 / NIST SP 800-52 Rev. 2).
  int min_proto = DTLS1_2_VERSION;
  if (cfg.min_version == dtls_protocol_version::dtls_1_0 &&
      cfg.crypto_profile == security::defense_crypto_profile::standard) {
    min_proto = DTLS1_VERSION;
  }
  if (!SSL_CTX_set_min_proto_version(ssl_ctx, min_proto)) {
    logger.error("Could not initialize DTLS context. Cause: failure to set minimum DTLS version. session={} err={}",
                 cfg.session_id,
                 openssl_error{ERR_get_error()});
    return false;
  }

  // Enforce FIPS 140-3 / CNSA 2.0 cipher suite allowlist and ECDH curves when configured.
  if (!cfg.cipher_list.empty()) {
    if (!SSL_CTX_set_cipher_list(ssl_ctx, cfg.cipher_list.c_str())) {
      logger.error("Could not initialize DTLS context. Cause: invalid cipher list '{}'. session={} err={}",
                   cfg.cipher_list,
                   cfg.session_id,
                   openssl_error{ERR_get_error()});
      return false;
    }
  }
  if (!cfg.ecdh_curves.empty()) {
    if (!SSL_CTX_set1_groups_list(ssl_ctx, cfg.ecdh_curves.c_str())) {
      logger.error("Could not initialize DTLS context. Cause: invalid ECDH curve list '{}'. session={} err={}",
                   cfg.ecdh_curves,
                   cfg.session_id,
                   openssl_error{ERR_get_error()});
      return false;
    }
  }

  // Set session ID of DTLS context.
  if (!SSL_CTX_set_session_id_context(ssl_ctx, (const unsigned char*)cfg.session_id.c_str(), cfg.session_id.size())) {
    logger.error("Could not initialize DTLS context. Cause: failure to set session id. session={} err={}",
                 cfg.session_id,
                 openssl_error{ERR_get_error()});
    return false;
  }

  // Load certificate from file.
  if (!SSL_CTX_use_certificate_file(ssl_ctx, cfg.cert_filename.c_str(), SSL_FILETYPE_PEM)) {
    logger.error("Could not initialize DTLS context. Cause: invalid certificate file. session={} filename={} err={}",
                 cfg.session_id,
                 cfg.cert_filename,
                 openssl_error{ERR_get_error()});
    return false;
  }

  // Load private key from file.
  if (!SSL_CTX_use_PrivateKey_file(ssl_ctx, cfg.key_filename.c_str(), SSL_FILETYPE_PEM)) {
    logger.error("Could not initialize DTLS context. Cause: invalid key file. session={} filename={} err={}",
                 cfg.session_id,
                 cfg.key_filename,
                 openssl_error{ERR_get_error()});
    return false;
  }

  // Check private key is valid.
  if (!SSL_CTX_check_private_key(ssl_ctx)) {
    logger.error("Could not initialize DTLS context. Cause: invalid key. session={} filename={} err={}",
                 cfg.session_id,
                 cfg.key_filename,
                 openssl_error{ERR_get_error()});
    return false;
  }

  if (!SSL_CTX_load_verify_locations(ssl_ctx, cfg.ca_cert_filename.c_str(), nullptr)) {
    unsigned long err = ERR_get_error();
    logger.error("Could not initialize DTLS context. Cause: invalid CA certificate. session={} filename={} err={}",
                 cfg.session_id,
                 cfg.ca_cert_filename,
                 ERR_reason_error_string(err));
    return false;
  }

  // Set verify callback and certificate chain depth limit.
  SSL_CTX_set_verify(ssl_ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, nullptr);
  if (cfg.max_verify_depth > 0) {
    SSL_CTX_set_verify_depth(ssl_ctx, static_cast<int>(cfg.max_verify_depth));
  }

  // Create BIO to set all necessary socket options required for DTLS, e.g. SCTP-AUTH.
  // This BIO will not be used.
  // If this call fails, make sure AUTH is enabled in the kernel with:
  // `sudo sysctl -w net.sctp.auth_enable=1`.
  BIO* bio = BIO_new_dgram_sctp(socket, BIO_NOCLOSE);
  if (!bio) {
    logger.error(
        "Could not initialize DTLS context. Cause: failed to configure socket. session={} key={} cert={} err={}",
        cfg.session_id,
        cfg.key_filename,
        cfg.cert_filename,
        openssl_error{ERR_get_error()});
    logger.error("Make sure that net.sctp.auth_enable is set to 1");
    return false;
  }
  BIO_free(bio);
  return true;
}

#else

std::unique_ptr<dtls_context> ocudu::create_dtls_context(dtls_context_config cfg_)
{
  report_error("Trying to create DTLS context, but DTLS is not supported");
  return nullptr;
}

#endif
