// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "apps/services/remote_control/remote_command.h"
#include "ocudu/security/revocation_manager.h"

namespace ocudu {

/// Serializes a signed revocation entry to JSON.
nlohmann::json revocation_entry_to_json(const security::revocation_entry& entry);

/// Remote command applying an HMAC-SHA256 signed compromised-node revocation or unban order.
class revoke_node_remote_command final : public app_services::remote_command
{
  security::revocation_manager& manager;

public:
  explicit revoke_node_remote_command(
      security::revocation_manager& manager_ = security::revocation_manager::instance()) :
    manager(manager_)
  {
  }

  // See interface for documentation.
  std::string_view get_name() const override { return "revoke_node"; }

  // See interface for documentation.
  std::string_view get_description() const override
  {
    return "Applies an HMAC-SHA256 signed revocation or unban order: "
           "{id_type, identifier, issued_ts_ms, reason, signature, action?}";
  }

  // See interface for documentation.
  expected<nlohmann::json, std::string> execute(const nlohmann::json& json) override;
};

/// Remote command listing active signed revocations and optionally merging remote gossip entries.
class revocation_list_remote_command final : public app_services::remote_command
{
  security::revocation_manager& manager;

public:
  explicit revocation_list_remote_command(
      security::revocation_manager& manager_ = security::revocation_manager::instance()) :
    manager(manager_)
  {
  }

  // See interface for documentation.
  std::string_view get_name() const override { return "revocation_list"; }

  // See interface for documentation.
  std::string_view get_description() const override
  {
    return "Lists active signed revocations and optionally merges remote signed gossip entries";
  }

  // See interface for documentation.
  expected<nlohmann::json, std::string> execute(const nlohmann::json& json) override;
};

} // namespace ocudu
