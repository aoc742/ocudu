// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "ocudu/ran/tactical_bands.h"
#include "ocudu/adt/static_vector.h"
#include "ocudu/ran/bs_channel_bandwidth.h"
#include "ocudu/ran/frequency_range.h"
#include "ocudu/ran/subcarrier_spacing.h"
#include "fmt/format.h"
#include <algorithm>
#include <array>
#include <cmath>

using namespace ocudu;

namespace {

/// Built-in tactical spectrum presets aligned to the TS 38.104 Section 5.4.2.1 global frequency raster.
///
/// Global raster steps (TS 38.104 Table 5.4.2.1-1):
/// - 0-3000 MHz: delta_F_global = 5 kHz, F_REF_Offs = 0 MHz, N_REF_Offs = 0.
/// - 3000-24250 MHz: delta_F_global = 15 kHz, F_REF_Offs = 3000 MHz, N_REF_Offs = 600000.
constexpr std::array<tactical_band_preset, 4> k_tactical_band_presets = {{
    {
        "tactical_uhf_l_band",
        "Tactical UHF/L-band (1350-1525 MHz TDD, 15 kHz SCS, 100 kHz raster)",
        1350.0e6,
        1525.0e6,
        1350.0e6,
        1525.0e6,
        band_helper::custom_band_config{
            .band          = tactical_band_uhf_l,
            .delta_f_rast  = band_helper::delta_freq_raster::kHz100,
            .dl_nref_first = arfcn_t(270000),
            .dl_nref_step  = arfcn_t(20),
            .dl_nref_last  = arfcn_t(305000),
            .ul_nref_first = arfcn_t(0),
            .ul_nref_step  = arfcn_t(0),
            .ul_nref_last  = arfcn_t(0),
            .ssb_scs       = subcarrier_spacing::kHz15,
            .ssb_case_c    = false,
            .min_40mhz_bw  = false,
            .delta_gscn    = 1,
            .ntn           = false,
        },
    },
    {
        "dod_s_band",
        "DoD S-band (2200-2400 MHz TDD, 30 kHz SCS, 100 kHz raster)",
        2200.0e6,
        2400.0e6,
        2200.0e6,
        2400.0e6,
        band_helper::custom_band_config{
            .band          = tactical_band_dod_s,
            .delta_f_rast  = band_helper::delta_freq_raster::kHz100,
            .dl_nref_first = arfcn_t(440000),
            .dl_nref_step  = arfcn_t(20),
            .dl_nref_last  = arfcn_t(480000),
            .ul_nref_first = arfcn_t(0),
            .ul_nref_step  = arfcn_t(0),
            .ul_nref_last  = arfcn_t(0),
            .ssb_scs       = subcarrier_spacing::kHz30,
            .ssb_case_c    = true,
            .min_40mhz_bw  = false,
            .delta_gscn    = 1,
            .ntn           = false,
        },
    },
    {
        "dod_c_band",
        "DoD C-band (3100-3450 MHz TDD, 30 kHz SCS, 30 kHz raster)",
        3100.0e6,
        3450.0e6,
        3100.0e6,
        3450.0e6,
        band_helper::custom_band_config{
            .band          = tactical_band_dod_c,
            .delta_f_rast  = band_helper::delta_freq_raster::kHz30,
            .dl_nref_first = arfcn_t(606668),
            .dl_nref_step  = arfcn_t(2),
            .dl_nref_last  = arfcn_t(630000),
            .ul_nref_first = arfcn_t(0),
            .ul_nref_step  = arfcn_t(0),
            .ul_nref_last  = arfcn_t(0),
            .ssb_scs       = subcarrier_spacing::kHz30,
            .ssb_case_c    = true,
            .min_40mhz_bw  = false,
            .delta_gscn    = 1,
            .ntn           = false,
        },
    },
    {
        "nato_band_iv",
        "NATO Band IV (4400-5000 MHz TDD, 30 kHz SCS, 30 kHz raster)",
        4400.0e6,
        5000.0e6,
        4400.0e6,
        5000.0e6,
        band_helper::custom_band_config{
            .band          = tactical_band_nato_iv,
            .delta_f_rast  = band_helper::delta_freq_raster::kHz30,
            .dl_nref_first = arfcn_t(693334),
            .dl_nref_step  = arfcn_t(2),
            .dl_nref_last  = arfcn_t(733332),
            .ul_nref_first = arfcn_t(0),
            .ul_nref_step  = arfcn_t(0),
            .ul_nref_last  = arfcn_t(0),
            .ssb_scs       = subcarrier_spacing::kHz30,
            .ssb_case_c    = true,
            .min_40mhz_bw  = false,
            .delta_gscn    = 1,
            .ntn           = false,
        },
    },
}};

} // namespace

std::optional<tactical_band_preset> ocudu::get_tactical_band_preset(std::string_view name)
{
  for (const tactical_band_preset& preset : k_tactical_band_presets) {
    if (preset.name == name) {
      return preset;
    }
  }
  return std::nullopt;
}

std::optional<tactical_band_preset> ocudu::get_tactical_band_preset(nr_band band)
{
  for (const tactical_band_preset& preset : k_tactical_band_presets) {
    if (preset.band_cfg.band == band) {
      return preset;
    }
  }
  return std::nullopt;
}

span<const tactical_band_preset> ocudu::get_all_tactical_band_presets()
{
  return k_tactical_band_presets;
}

error_type<std::string> ocudu::register_tactical_band_presets(span<const std::string_view> preset_names)
{
  static_vector<band_helper::custom_band_config, band_helper::max_nof_custom_bands> bands;
  for (std::string_view name : preset_names) {
    std::optional<tactical_band_preset> preset = get_tactical_band_preset(name);
    if (!preset.has_value()) {
      return make_unexpected(fmt::format("Unknown tactical band preset '{}'", name));
    }
    const bool duplicate =
        std::any_of(bands.begin(), bands.end(), [&](const band_helper::custom_band_config& existing) {
          return existing.band == preset->band_cfg.band;
        });
    if (duplicate) {
      continue;
    }
    if (bands.size() >= band_helper::max_nof_custom_bands) {
      return make_unexpected(fmt::format("Tactical band preset count exceeds max_nof_custom_bands ({})",
                                         band_helper::max_nof_custom_bands));
    }
    bands.push_back(preset->band_cfg);
  }
  band_helper::register_custom_bands(bands);
  return {};
}

void ocudu::register_all_tactical_band_presets()
{
  static_vector<band_helper::custom_band_config, band_helper::max_nof_custom_bands> bands;
  for (const tactical_band_preset& preset : k_tactical_band_presets) {
    bands.push_back(preset.band_cfg);
  }
  band_helper::register_custom_bands(bands);
}

expected<arfcn_t, std::string> ocudu::freq_hz_to_tactical_arfcn(nr_band band, double center_freq_hz)
{
  std::optional<tactical_band_preset> preset = get_tactical_band_preset(band);
  if (!preset.has_value()) {
    return make_unexpected(fmt::format("Band {} is not a known tactical band preset", fmt::underlying(band)));
  }
  if (!std::isfinite(center_freq_hz) || center_freq_hz < preset->dl_freq_min_hz ||
      center_freq_hz > preset->dl_freq_max_hz) {
    return make_unexpected(fmt::format("Frequency {:.3f} MHz is outside tactical band '{}' range [{:.3f}, {:.3f}] MHz",
                                       center_freq_hz / 1e6,
                                       preset->name,
                                       preset->dl_freq_min_hz / 1e6,
                                       preset->dl_freq_max_hz / 1e6));
  }

  const double   f_first_hz  = band_helper::nr_arfcn_to_freq(preset->band_cfg.dl_nref_first);
  const double   step_hz     = static_cast<double>(band_helper::delta_freq_raster_to_khz(preset->band_cfg.delta_f_rast)) * 1e3;
  const uint32_t max_steps   = (preset->band_cfg.dl_nref_last.value() - preset->band_cfg.dl_nref_first.value()) /
                               preset->band_cfg.dl_nref_step.value();
  const double   raw_steps   = (center_freq_hz - f_first_hz) / step_hz;
  const double   clamped     = std::clamp(std::round(raw_steps), 0.0, static_cast<double>(max_steps));
  const uint32_t step_index  = static_cast<uint32_t>(clamped);
  return arfcn_t(preset->band_cfg.dl_nref_first.value() + step_index * preset->band_cfg.dl_nref_step.value());
}

error_type<std::string>
ocudu::validate_tactical_frequency_assignment(nr_band band, double center_freq_hz, unsigned bw_mhz)
{
  std::optional<tactical_band_preset> preset = get_tactical_band_preset(band);
  if (!preset.has_value()) {
    return make_unexpected(fmt::format("Band {} is not a known tactical band preset", fmt::underlying(band)));
  }

  if (!std::isfinite(center_freq_hz) || center_freq_hz <= 0.0) {
    return make_unexpected(fmt::format("Invalid center frequency {:.3f} Hz", center_freq_hz));
  }

  const bs_channel_bandwidth bw    = MHz_to_bs_channel_bandwidth(bw_mhz);
  const unsigned             n_rbs = band_helper::get_n_rbs_from_bw(bw, preset->band_cfg.ssb_scs, frequency_range::FR1);
  if (n_rbs == 0) {
    return make_unexpected(fmt::format("Channel bandwidth {} MHz is not supported for tactical band '{}' ({} kHz SCS)",
                                       bw_mhz,
                                       preset->name,
                                       scs_to_khz(preset->band_cfg.ssb_scs)));
  }

  if (preset->band_cfg.min_40mhz_bw && bw_mhz < 40U) {
    return make_unexpected(fmt::format("Channel bandwidth {} MHz is below the 40 MHz minimum for tactical band '{}'",
                                       bw_mhz,
                                       preset->name));
  }

  const double half_bw_hz = static_cast<double>(bw_mhz) * 0.5e6;
  const double low_edge   = center_freq_hz - half_bw_hz;
  const double high_edge  = center_freq_hz + half_bw_hz;
  if (low_edge < preset->dl_freq_min_hz || high_edge > preset->dl_freq_max_hz) {
    return make_unexpected(fmt::format("Carrier {:.3f} MHz +/- {:.1f} MHz ([{:.3f}, {:.3f}] MHz) exceeds tactical band "
                                       "'{}' boundaries [{:.3f}, {:.3f}] MHz",
                                       center_freq_hz / 1e6,
                                       half_bw_hz / 1e6,
                                       low_edge / 1e6,
                                       high_edge / 1e6,
                                       preset->name,
                                       preset->dl_freq_min_hz / 1e6,
                                       preset->dl_freq_max_hz / 1e6));
  }

  return {};
}
