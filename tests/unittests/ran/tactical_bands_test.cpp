// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "ocudu/ran/band_helper.h"
#include "ocudu/ran/duplex_mode.h"
#include "ocudu/ran/frequency_range.h"
#include "ocudu/ran/tactical_bands.h"
#include <array>
#include <cmath>
#include <gtest/gtest.h>
#include <string_view>

using namespace ocudu;

namespace {

class tactical_bands_test : public ::testing::Test
{
protected:
  void TearDown() override { band_helper::register_custom_bands({}); }
};

} // namespace

TEST_F(tactical_bands_test, all_presets_are_present_and_lookupable)
{
  const auto presets = get_all_tactical_band_presets();
  ASSERT_EQ(presets.size(), 4U);

  for (const std::string_view name : {"tactical_uhf_l_band", "dod_s_band", "dod_c_band", "nato_band_iv"}) {
    const auto by_name = get_tactical_band_preset(name);
    ASSERT_TRUE(by_name.has_value()) << "Missing preset " << name;
    const auto by_band = get_tactical_band_preset(by_name->band_cfg.band);
    ASSERT_TRUE(by_band.has_value());
    EXPECT_EQ(by_band->name, name);
  }

  EXPECT_FALSE(get_tactical_band_preset("nonexistent_band").has_value());
  EXPECT_FALSE(get_tactical_band_preset(nr_band::n78).has_value());
}

TEST_F(tactical_bands_test, register_all_presets_and_verify_band_helper_properties)
{
  register_all_tactical_band_presets();

  // Tactical UHF/L-band: 1350-1525 MHz TDD, 15 kHz SCS, band 501.
  EXPECT_TRUE(band_helper::is_band_known(tactical_band_uhf_l));
  EXPECT_EQ(band_helper::get_duplex_mode(tactical_band_uhf_l), duplex_mode::TDD);
  EXPECT_EQ(band_helper::get_freq_range(tactical_band_uhf_l), frequency_range::FR1);
  EXPECT_EQ(band_helper::get_ssb_pattern(tactical_band_uhf_l, subcarrier_spacing::kHz15), ssb_pattern_case::A);
  EXPECT_EQ(band_helper::get_most_suitable_ssb_scs(tactical_band_uhf_l, subcarrier_spacing::kHz15),
            subcarrier_spacing::kHz15);

  // DoD S-band: 2200-2400 MHz TDD, 30 kHz SCS, band 502.
  EXPECT_TRUE(band_helper::is_band_known(tactical_band_dod_s));
  EXPECT_EQ(band_helper::get_duplex_mode(tactical_band_dod_s), duplex_mode::TDD);
  EXPECT_EQ(band_helper::get_freq_range(tactical_band_dod_s), frequency_range::FR1);
  EXPECT_EQ(band_helper::get_ssb_pattern(tactical_band_dod_s, subcarrier_spacing::kHz30), ssb_pattern_case::C);

  // DoD C-band: 3100-3450 MHz TDD, 30 kHz SCS, band 503.
  EXPECT_TRUE(band_helper::is_band_known(tactical_band_dod_c));
  EXPECT_EQ(band_helper::get_duplex_mode(tactical_band_dod_c), duplex_mode::TDD);
  EXPECT_EQ(band_helper::get_freq_range(tactical_band_dod_c), frequency_range::FR1);
  EXPECT_EQ(band_helper::get_ssb_pattern(tactical_band_dod_c, subcarrier_spacing::kHz30), ssb_pattern_case::C);

  // NATO Band IV: 4400-5000 MHz TDD, 30 kHz SCS, band 504.
  EXPECT_TRUE(band_helper::is_band_known(tactical_band_nato_iv));
  EXPECT_EQ(band_helper::get_duplex_mode(tactical_band_nato_iv), duplex_mode::TDD);
  EXPECT_EQ(band_helper::get_freq_range(tactical_band_nato_iv), frequency_range::FR1);
  EXPECT_EQ(band_helper::get_ssb_pattern(tactical_band_nato_iv, subcarrier_spacing::kHz30), ssb_pattern_case::C);
}

TEST_F(tactical_bands_test, arfcn_frequency_roundtrip_nato_band_iv_4600mhz)
{
  register_all_tactical_band_presets();

  // 4600 MHz in NATO Band IV snaps to the nearest 30 kHz channel raster ARFCN within 15 kHz.
  const auto snapped = freq_hz_to_tactical_arfcn(tactical_band_nato_iv, 4600.0e6);
  ASSERT_TRUE(snapped.has_value()) << snapped.error();
  const double roundtrip_hz = band_helper::nr_arfcn_to_freq(*snapped);
  EXPECT_LE(std::abs(roundtrip_hz - 4600.0e6), 15.0e3);
  EXPECT_EQ(band_helper::freq_to_nr_arfcn(roundtrip_hz), *snapped);
  EXPECT_TRUE(band_helper::is_dl_arfcn_valid_given_band(tactical_band_nato_iv, *snapped, subcarrier_spacing::kHz30)
                  .has_value());
  EXPECT_EQ(band_helper::get_band_from_dl_arfcn(*snapped), tactical_band_nato_iv);
  EXPECT_EQ(band_helper::get_ul_arfcn_from_dl_arfcn(*snapped, tactical_band_nato_iv), *snapped);

  // Exact raster frequency 4605 MHz roundtrips with zero frequency offset.
  const auto exact_4605 = freq_hz_to_tactical_arfcn(tactical_band_nato_iv, 4605.0e6);
  ASSERT_TRUE(exact_4605.has_value());
  EXPECT_DOUBLE_EQ(band_helper::nr_arfcn_to_freq(*exact_4605), 4605.0e6);
  EXPECT_EQ(band_helper::freq_to_nr_arfcn(4605.0e6), *exact_4605);
  EXPECT_TRUE(band_helper::is_dl_arfcn_valid_given_band(tactical_band_nato_iv, *exact_4605, subcarrier_spacing::kHz30)
                  .has_value());
}

TEST_F(tactical_bands_test, arfcn_frequency_roundtrip_dod_s_band_2300mhz)
{
  register_all_tactical_band_presets();

  const auto arfcn = freq_hz_to_tactical_arfcn(tactical_band_dod_s, 2300.0e6);
  ASSERT_TRUE(arfcn.has_value()) << arfcn.error();
  EXPECT_EQ(*arfcn, arfcn_t(460000));
  EXPECT_DOUBLE_EQ(band_helper::nr_arfcn_to_freq(*arfcn), 2300.0e6);
  EXPECT_EQ(band_helper::freq_to_nr_arfcn(2300.0e6), *arfcn);
  EXPECT_TRUE(
      band_helper::is_dl_arfcn_valid_given_band(tactical_band_dod_s, *arfcn, subcarrier_spacing::kHz30).has_value());
  EXPECT_EQ(band_helper::get_band_from_dl_arfcn(*arfcn), tactical_band_dod_s);
  EXPECT_EQ(band_helper::get_ul_arfcn_from_dl_arfcn(*arfcn, tactical_band_dod_s), *arfcn);
}

TEST_F(tactical_bands_test, arfcn_frequency_roundtrip_dod_c_band_3300mhz)
{
  register_all_tactical_band_presets();

  const auto arfcn = freq_hz_to_tactical_arfcn(tactical_band_dod_c, 3300.0e6);
  ASSERT_TRUE(arfcn.has_value()) << arfcn.error();
  EXPECT_EQ(*arfcn, arfcn_t(620000));
  EXPECT_DOUBLE_EQ(band_helper::nr_arfcn_to_freq(*arfcn), 3300.0e6);
  EXPECT_EQ(band_helper::freq_to_nr_arfcn(3300.0e6), *arfcn);
  EXPECT_TRUE(
      band_helper::is_dl_arfcn_valid_given_band(tactical_band_dod_c, *arfcn, subcarrier_spacing::kHz30).has_value());
  EXPECT_EQ(band_helper::get_band_from_dl_arfcn(*arfcn), tactical_band_dod_c);
}

TEST_F(tactical_bands_test, arfcn_frequency_roundtrip_uhf_l_band_1450mhz)
{
  register_all_tactical_band_presets();

  const auto arfcn = freq_hz_to_tactical_arfcn(tactical_band_uhf_l, 1450.0e6);
  ASSERT_TRUE(arfcn.has_value()) << arfcn.error();
  EXPECT_EQ(*arfcn, arfcn_t(290000));
  EXPECT_DOUBLE_EQ(band_helper::nr_arfcn_to_freq(*arfcn), 1450.0e6);
  EXPECT_EQ(band_helper::freq_to_nr_arfcn(1450.0e6), *arfcn);
  EXPECT_TRUE(
      band_helper::is_dl_arfcn_valid_given_band(tactical_band_uhf_l, *arfcn, subcarrier_spacing::kHz15).has_value());
  EXPECT_EQ(band_helper::get_band_from_dl_arfcn(*arfcn), tactical_band_uhf_l);
}

TEST_F(tactical_bands_test, selective_registration_and_unknown_preset_rejection)
{
  const std::array<std::string_view, 2> subset = {"nato_band_iv", "dod_s_band"};
  ASSERT_TRUE(register_tactical_band_presets(subset).has_value());
  EXPECT_TRUE(band_helper::is_band_known(tactical_band_nato_iv));
  EXPECT_TRUE(band_helper::is_band_known(tactical_band_dod_s));
  EXPECT_FALSE(band_helper::is_band_known(tactical_band_dod_c));
  EXPECT_FALSE(band_helper::is_band_known(tactical_band_uhf_l));

  const std::array<std::string_view, 2> invalid = {"nato_band_iv", "invalid_preset"};
  EXPECT_FALSE(register_tactical_band_presets(invalid).has_value());
}

TEST_F(tactical_bands_test, frequency_assignment_validation_accepts_valid_and_rejects_out_of_band)
{
  // Valid assignments.
  EXPECT_TRUE(validate_tactical_frequency_assignment(tactical_band_nato_iv, 4600.0e6, 20U).has_value());
  EXPECT_TRUE(validate_tactical_frequency_assignment(tactical_band_nato_iv, 4700.0e6, 100U).has_value());
  EXPECT_TRUE(validate_tactical_frequency_assignment(tactical_band_dod_s, 2300.0e6, 20U).has_value());
  EXPECT_TRUE(validate_tactical_frequency_assignment(tactical_band_dod_c, 3300.0e6, 40U).has_value());
  EXPECT_TRUE(validate_tactical_frequency_assignment(tactical_band_uhf_l, 1450.0e6, 20U).has_value());

  // Out-of-band center frequencies rejected.
  EXPECT_FALSE(validate_tactical_frequency_assignment(tactical_band_nato_iv, 4300.0e6, 20U).has_value());
  EXPECT_FALSE(validate_tactical_frequency_assignment(tactical_band_nato_iv, 5100.0e6, 20U).has_value());
  EXPECT_FALSE(validate_tactical_frequency_assignment(tactical_band_dod_s, 2100.0e6, 20U).has_value());
  EXPECT_FALSE(validate_tactical_frequency_assignment(tactical_band_dod_c, 3500.0e6, 20U).has_value());
  EXPECT_FALSE(freq_hz_to_tactical_arfcn(tactical_band_nato_iv, 4350.0e6).has_value());
  EXPECT_FALSE(freq_hz_to_tactical_arfcn(tactical_band_dod_s, 2500.0e6).has_value());

  // Channel bandwidth overflowing lower or upper band edge rejected.
  EXPECT_FALSE(validate_tactical_frequency_assignment(tactical_band_nato_iv, 4405.0e6, 20U).has_value());
  EXPECT_FALSE(validate_tactical_frequency_assignment(tactical_band_nato_iv, 4995.0e6, 20U).has_value());

  // Unsupported bandwidth for SCS or non-3GPP bandwidth rejected.
  EXPECT_FALSE(validate_tactical_frequency_assignment(tactical_band_uhf_l, 1450.0e6, 60U).has_value());
  EXPECT_FALSE(validate_tactical_frequency_assignment(tactical_band_nato_iv, 4600.0e6, 7U).has_value());

  // Unknown band rejected.
  EXPECT_FALSE(validate_tactical_frequency_assignment(nr_band::n78, 3500.0e6, 20U).has_value());
}
