// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/adt/expected.h"
#include "ocudu/adt/span.h"
#include "ocudu/ran/arfcn.h"
#include "ocudu/ran/band_helper.h"
#include "ocudu/ran/nr_band.h"
#include <optional>
#include <string>
#include <string_view>

namespace ocudu {

/// [Implementation-defined] Non-3GPP tactical band number for UHF/L-band (1350-1525 MHz).
constexpr nr_band tactical_band_uhf_l = uint_to_nr_band(501);

/// [Implementation-defined] Non-3GPP tactical band number for DoD S-band (2200-2400 MHz).
constexpr nr_band tactical_band_dod_s = uint_to_nr_band(502);

/// [Implementation-defined] Non-3GPP tactical band number for DoD C-band (3100-3450 MHz).
constexpr nr_band tactical_band_dod_c = uint_to_nr_band(503);

/// [Implementation-defined] Non-3GPP tactical band number for NATO Band IV (4400-5000 MHz).
constexpr nr_band tactical_band_nato_iv = uint_to_nr_band(504);

/// Pre-validated tactical, NATO, or DoD non-3GPP spectrum band preset.
struct tactical_band_preset {
  /// Preset identifier used in YAML and CLI configuration.
  std::string_view name;
  /// Human-readable band description.
  std::string_view description;
  /// Lower downlink frequency edge in Hz.
  double dl_freq_min_hz = 0.0;
  /// Upper downlink frequency edge in Hz.
  double dl_freq_max_hz = 0.0;
  /// Lower uplink frequency edge in Hz (equals dl_freq_min_hz for TDD).
  double ul_freq_min_hz = 0.0;
  /// Upper uplink frequency edge in Hz (equals dl_freq_max_hz for TDD).
  double ul_freq_max_hz = 0.0;
  /// Band registry configuration compatible with band_helper::register_custom_bands.
  band_helper::custom_band_config band_cfg;
};

/// Returns the tactical band preset matching \p name, or std::nullopt if unknown.
std::optional<tactical_band_preset> get_tactical_band_preset(std::string_view name);

/// Returns the tactical band preset matching \p band, or std::nullopt if unknown.
std::optional<tactical_band_preset> get_tactical_band_preset(nr_band band);

/// Returns all built-in tactical spectrum band presets.
span<const tactical_band_preset> get_all_tactical_band_presets();

/// Registers the named tactical band presets into the global band_helper custom band registry.
error_type<std::string> register_tactical_band_presets(span<const std::string_view> preset_names);

/// Registers all built-in tactical band presets into the global band_helper custom band registry.
void register_all_tactical_band_presets();

/// Returns the nearest valid downlink NR-ARFCN on the preset channel raster for \p center_freq_hz.
expected<arfcn_t, std::string> freq_hz_to_tactical_arfcn(nr_band band, double center_freq_hz);

/// Validates that a carrier at \p center_freq_hz with \p bw_mhz channel bandwidth fits within \p band.
error_type<std::string> validate_tactical_frequency_assignment(nr_band band, double center_freq_hz, unsigned bw_mhz);

} // namespace ocudu
