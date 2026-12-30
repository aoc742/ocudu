// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "ue_security_manager_impl.h"

using namespace ocudu;
using namespace ocucp;

ue_security_manager::ue_security_manager(const security_manager_config& cfg_,
                                         security::revocation_manager*  revocation_mgr_) :
  cfg(cfg_), revocation_mgr(revocation_mgr_), logger(ocudulog::fetch_basic_logger("CU-CP"))
{
  zeroize_reg = security::scoped_zeroize_registration(
      security::emergency_zeroize_registry::instance(), "ue_security_manager", [this]() { zeroize(); });
  if (revocation_mgr != nullptr) {
    revocation_reg = security::scoped_revocation_callback(
        *revocation_mgr, [this](const security::revocation_entry& entry) { on_revocation_event(entry); });
  }
}

ue_security_manager::~ue_security_manager()
{
  revocation_reg.reset();
  zeroize_reg.reset();
  zeroize();
}

void ue_security_manager::zeroize() noexcept
{
  std::lock_guard<std::mutex> lock(sec_mtx);
  sec_context.zeroize();
}

bool ue_security_manager::matches_identity(const bound_identity_t&           bound,
                                           const security::revocation_entry& entry) noexcept
{
  if (bound.first == entry.id_type && bound.second == entry.identifier) {
    return true;
  }

  // Match IMSI revocations against "imsi-<IMSI>" SUPI bindings (TS 23.003, Section 2.2A) and vice versa.
  constexpr std::string_view imsi_prefix = "imsi-";
  if (bound.first == security::revocation_id_type::supi && entry.id_type == security::revocation_id_type::imsi) {
    return bound.second.size() == imsi_prefix.size() + entry.identifier.size() &&
           std::string_view(bound.second).substr(0, imsi_prefix.size()) == imsi_prefix &&
           std::string_view(bound.second).substr(imsi_prefix.size()) == entry.identifier;
  }
  if (bound.first == security::revocation_id_type::imsi && entry.id_type == security::revocation_id_type::supi) {
    return entry.identifier.size() == imsi_prefix.size() + bound.second.size() &&
           std::string_view(entry.identifier).substr(0, imsi_prefix.size()) == imsi_prefix &&
           std::string_view(entry.identifier).substr(imsi_prefix.size()) == bound.second;
  }
  return false;
}

bool ue_security_manager::is_ue_revoked_locked() const
{
  if (revocation_mgr == nullptr || bound_identities.empty()) {
    return false;
  }

  constexpr std::string_view imsi_prefix = "imsi-";
  for (const auto& [id_type, identifier] : bound_identities) {
    if (revocation_mgr->is_revoked(id_type, identifier)) {
      return true;
    }
    if (id_type == security::revocation_id_type::imsi) {
      if (revocation_mgr->is_revoked(security::revocation_id_type::supi, std::string(imsi_prefix) + identifier)) {
        return true;
      }
    } else if (id_type == security::revocation_id_type::supi && identifier.size() > imsi_prefix.size() &&
               std::string_view(identifier).substr(0, imsi_prefix.size()) == imsi_prefix) {
      if (revocation_mgr->is_revoked(security::revocation_id_type::imsi,
                                     std::string_view(identifier).substr(imsi_prefix.size()))) {
        return true;
      }
    }
  }
  return false;
}

void ue_security_manager::on_revocation_event(const security::revocation_entry& entry)
{
  revocation_teardown_cb_t teardown_cb;
  bool                     matched = false;
  {
    std::lock_guard<std::mutex> lock(sec_mtx);
    for (const auto& bound : bound_identities) {
      if (matches_identity(bound, entry)) {
        matched = true;
        break;
      }
    }
    if (matched) {
      sec_context.zeroize();
      teardown_cb = revocation_teardown_cb;
    }
  }

  if (matched) {
    logger.warning("Zeroized active UE security context upon cryptographic revocation of {}:{} (reason={})",
                   security::to_string(entry.id_type),
                   entry.identifier,
                   entry.reason);
    if (teardown_cb) {
      teardown_cb(entry);
    }
  }
}

bool ue_security_manager::bind_ue_identity(security::revocation_id_type id_type, std::string identifier)
{
  if (identifier.empty()) {
    return false;
  }

  std::lock_guard<std::mutex> lock(sec_mtx);
  const bound_identity_t      candidate{id_type, std::move(identifier)};
  bool                        exists = false;
  for (const auto& existing : bound_identities) {
    if (existing == candidate) {
      exists = true;
      break;
    }
  }
  if (!exists) {
    bound_identities.push_back(candidate);
  }

  if (is_ue_revoked_locked()) {
    logger.warning("Rejected UE identity binding {}:{} because identity is cryptographically revoked",
                   security::to_string(candidate.first),
                   candidate.second);
    sec_context.zeroize();
    return false;
  }
  return true;
}

bool ue_security_manager::is_ue_revoked() const
{
  std::lock_guard<std::mutex> lock(sec_mtx);
  return is_ue_revoked_locked();
}

void ue_security_manager::set_revocation_teardown_callback(revocation_teardown_cb_t cb)
{
  std::lock_guard<std::mutex> lock(sec_mtx);
  revocation_teardown_cb = std::move(cb);
}

// up_ue_security_manager
bool ue_security_manager::is_security_context_initialized() const
{
  std::lock_guard<std::mutex> lock(sec_mtx);
  return sec_context.sel_algos.algos_selected;
}

security::sec_as_config ue_security_manager::get_up_as_config() const
{
  std::lock_guard<std::mutex> lock(sec_mtx);
  return sec_context.get_as_config(security::sec_domain::up);
}

security::sec_128_as_config ue_security_manager::get_up_128_as_config() const
{
  std::lock_guard<std::mutex> lock(sec_mtx);
  return sec_context.get_128_as_config(security::sec_domain::up);
}

uint8_t ue_security_manager::get_ncc() const
{
  std::lock_guard<std::mutex> lock(sec_mtx);
  return sec_context.ncc;
}

// ngap_ue_security_manager
bool ue_security_manager::init_security_context(const security::security_context& sec_ctxt)
{
  std::lock_guard<std::mutex> lock(sec_mtx);

  if (is_ue_revoked_locked()) {
    logger.error("Rejected security context initialization for cryptographically revoked UE identity");
    sec_context.zeroize();
    return false;
  }

  // Update the security context.
  sec_context = sec_ctxt;

  // Select security algorithms under the active defense cryptographic policy.
  logger.debug("Integrity protection algorithms preference list: {}", cfg.int_algo_pref_list);
  logger.debug("Ciphering algorithms preference list: {}", cfg.enc_algo_pref_list);
  logger.debug("Integrity protection algorithms supported list: {}", sec_context.supported_int_algos);
  logger.debug("Ciphering algorithms supported list: {}", sec_context.supported_enc_algos);
  if (not sec_context.select_algorithms(cfg.int_algo_pref_list, cfg.enc_algo_pref_list, cfg.crypto_policy)) {
    logger.error("Could not select compliant security algorithm (profile={})",
                 security::to_string(cfg.crypto_policy.profile));
    sec_context.zeroize();
    return false;
  }
  logger.debug("Selected security algorithms integrity=NIA{} ciphering=NEA{}",
               sec_context.sel_algos.integ_algo,
               sec_context.sel_algos.cipher_algo);

  // Generate K_rrc_enc, K_rrc_int, K_up_enc, and K_up_int.
  sec_context.generate_as_keys();

  // Set security state to partially enabled until the UE confirms via Security Mode Complete.
  sec_context.state = security::security_state::partially_enabled;

  return true;
}

bool ue_security_manager::init_handover_security_context(const security::security_context& sec_ctxt)
{
  if (not init_security_context(sec_ctxt)) {
    return false;
  }

  return finalize_security_context();
}

bool ue_security_manager::init_retrieved_security_context(const security::security_context&                  sec_ctxt,
                                                          const std::optional<security::sec_selected_algos>& algos)
{
  std::lock_guard<std::mutex> lock(sec_mtx);

  if (is_ue_revoked_locked()) {
    logger.error("Rejected retrieved security context initialization for cryptographically revoked UE identity");
    sec_context.zeroize();
    return false;
  }

  sec_context = sec_ctxt;

  // Validate peer-signalled algorithms against the active defense crypto policy to prevent Xn policy bypass.
  if (algos.has_value()) {
    if (!algos->algos_selected ||
        !security::is_integrity_allowed(algos->integ_algo, cfg.crypto_policy) ||
        !security::is_ciphering_allowed(algos->cipher_algo, cfg.crypto_policy)) {
      logger.error("Rejected retrieved security context algorithms integrity=NIA{} ciphering=NEA{} under defense "
                   "crypto profile={}",
                   algos->integ_algo,
                   algos->cipher_algo,
                   security::to_string(cfg.crypto_policy.profile));
      sec_context.zeroize();
      return false;
    }
    sec_context.sel_algos = algos.value();
  } else if (not sec_context.select_algorithms(cfg.int_algo_pref_list, cfg.enc_algo_pref_list, cfg.crypto_policy)) {
    logger.error("Could not select compliant security algorithm for the retrieved security context (profile={})",
                 security::to_string(cfg.crypto_policy.profile));
    sec_context.zeroize();
    return false;
  }
  logger.debug("Selected security algorithms integrity=NIA{} ciphering=NEA{}",
               sec_context.sel_algos.integ_algo,
               sec_context.sel_algos.cipher_algo);

  // Derive the AS keys from the KgNB* the peer transferred.
  sec_context.generate_as_keys();

  sec_context.state = security::security_state::fully_enabled;

  return true;
}

bool ue_security_manager::finalize_security_context()
{
  std::lock_guard<std::mutex> lock(sec_mtx);
  if (is_ue_revoked_locked()) {
    logger.error("Rejected security context finalization for cryptographically revoked UE identity");
    sec_context.zeroize();
    return false;
  }
  if (sec_context.state != security::security_state::partially_enabled) {
    logger.error("Attempted to finalize security context, but it is not in partially enabled state");
    return false;
  }

  sec_context.state = security::security_state::fully_enabled;
  return true;
}

bool ue_security_manager::is_security_enabled() const
{
  std::lock_guard<std::mutex> lock(sec_mtx);
  return sec_context.state == security::security_state::fully_enabled;
}

// rrc_ue_security_manager

security::security_context ue_security_manager::get_security_context() const
{
  std::lock_guard<std::mutex> lock(sec_mtx);
  return sec_context;
}

security::security_context ue_security_manager::get_handover_security_context(pci_t    target_pci,
                                                                              unsigned target_ssb_arfcn) const
{
  std::lock_guard<std::mutex> lock(sec_mtx);
  security::security_context  target_sec_context = sec_context;
  target_sec_context.horizontal_key_derivation(target_pci, target_ssb_arfcn);
  return target_sec_context;
}

security::sec_selected_algos ue_security_manager::get_security_algos() const
{
  std::lock_guard<std::mutex> lock(sec_mtx);
  return sec_context.sel_algos;
}

security::sec_as_config ue_security_manager::get_rrc_as_config() const
{
  std::lock_guard<std::mutex> lock(sec_mtx);
  return sec_context.get_as_config(security::sec_domain::rrc);
}

security::sec_128_as_config ue_security_manager::get_rrc_128_as_config() const
{
  std::lock_guard<std::mutex> lock(sec_mtx);
  return sec_context.get_128_as_config(security::sec_domain::rrc);
}

void ue_security_manager::update_security_context(const security::security_context& sec_ctxt)
{
  std::lock_guard<std::mutex> lock(sec_mtx);
  if (is_ue_revoked_locked()) {
    logger.warning("Ignored security context update for cryptographically revoked UE identity");
    sec_context.zeroize();
    return;
  }
  sec_context = sec_ctxt;
}

void ue_security_manager::perform_horizontal_key_derivation(pci_t target_pci, unsigned target_ssb_arfcn)
{
  std::lock_guard<std::mutex> lock(sec_mtx);
  sec_context.horizontal_key_derivation(target_pci, target_ssb_arfcn);
}
