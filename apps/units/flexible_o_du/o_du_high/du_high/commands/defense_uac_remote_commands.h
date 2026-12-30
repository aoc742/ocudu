// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "apps/services/remote_control/remote_command.h"
#include "ocudu/du/du_high/du_manager/du_configurator.h"

namespace ocudu {

/// Remote command that dynamically activates, updates, or clears SIB1 UAC Access-Identity barring without cell restart,
/// as per TS 38.331, Section 6.3.1.
class uac_barring_remote_command : public app_services::remote_command
{
  odu::du_configurator& configurator;

public:
  explicit uac_barring_remote_command(odu::du_configurator& configurator_) : configurator(configurator_) {}

  // See interface for documentation.
  std::string_view get_name() const override { return "uac_barring_set"; }

  // See interface for documentation.
  std::string_view get_description() const override
  {
    return "Activates, updates, or clears SIB1 UAC access-identity barring and repacks SIB1 without restarting the cell";
  }

  // See interface for documentation.
  expected<nlohmann::json, std::string> execute(const nlohmann::json& json) override;
};

} // namespace ocudu
