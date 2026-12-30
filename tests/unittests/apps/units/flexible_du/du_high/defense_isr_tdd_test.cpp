// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "apps/units/flexible_o_du/o_du_high/du_high/du_high_config_cli11_schema.h"
#include "apps/units/flexible_o_du/o_du_high/du_high/du_high_config_validator.h"
#include "ocudu/ran/band_helper.h"
#include "ocudu/ran/tdd/tdd_tactical_presets.h"
#include <gtest/gtest.h>

using namespace ocudu;

namespace {

class defense_isr_tdd_validator_test : public ::testing::Test
{
protected:
  defense_isr_tdd_validator_test() : app("defense isr tdd validator test")
  {
    configure_cli11_with_du_high_config_schema(app, parsed_cfg);
    app.parse("");
    // Configure Band n78 TDD (3489.42 MHz, 30 kHz SCS, 20 MHz) matching workspace tactical cell baseline.
    auto& c               = parsed_cfg.config.cells_cfg.front().cell;
    c.dl_f_ref_arfcn      = 632628;
    c.band                = nr_band::n78;
    c.common_scs          = subcarrier_spacing::kHz30;
    c.channel_bw_mhz      = bs_channel_bandwidth::MHz20;
    c.prach_cfg.prach_config_index.reset();
    c.tdd_ul_dl_cfg.reset();
  }

  du_high_unit_base_cell_config& cell() { return parsed_cfg.config.cells_cfg.front().cell; }

  bool autoderive_and_validate()
  {
    du_high_unit_config cfg = parsed_cfg.config;
    autoderive_du_high_parameters_after_parsing(cfg);
    return validate_du_high_config(cfg);
  }

  CLI::App              app;
  du_high_parsed_config parsed_cfg;
};

} // namespace

// ============================================================================
// DEF-DDIL-004: Uplink-Heavy Tactical ISR TDD Presets & Validator Tests
// ============================================================================

TEST(defense_tactical_tdd_presets_test, presets_roundtrip_and_compute_accurate_duty_cycles)
{
  const std::array<tactical_tdd_preset, 3> presets = {tactical_tdd_preset::isr_ul_heavy_5ms,
                                                      tactical_tdd_preset::isr_ul_heavy_2p5ms,
                                                      tactical_tdd_preset::balanced_tactical_5ms};

  for (tactical_tdd_preset p : presets) {
    auto parsed = parse_tactical_tdd_preset(to_string(p));
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(*parsed, p);
  }
  EXPECT_FALSE(parse_tactical_tdd_preset("unknown_preset").has_value());

  // 1) isr_ul_heavy_5ms @ 30 kHz: 2 DL + 1 S (6 DL, 4 UL) + 7 UL = 10 slots (140 symbols).
  {
    tdd_ul_dl_config_common cfg     = make_tactical_tdd_config(tactical_tdd_preset::isr_ul_heavy_5ms);
    tdd_duty_cycle_metrics  metrics = compute_tdd_duty_cycle(cfg);
    EXPECT_EQ(metrics.period_slots, 10U);
    EXPECT_EQ(metrics.total_symbols, 140U);
    EXPECT_EQ(metrics.dl_symbols, 34U);
    EXPECT_EQ(metrics.ul_symbols, 102U);
    EXPECT_EQ(metrics.guard_symbols, 4U);
    EXPECT_NEAR(metrics.ul_duty_cycle, 102.0 / 140.0, 1e-6);
    EXPECT_NEAR(metrics.ul_to_dl_ratio, 3.0, 1e-6);
    EXPECT_TRUE(is_ul_heavy_tdd_pattern(cfg));
  }

  // 2) isr_ul_heavy_2p5ms @ 30 kHz: 1 DL + 1 S (10 DL, 2 UL) + 3 UL = 5 slots (70 symbols).
  {
    tdd_ul_dl_config_common cfg     = make_tactical_tdd_config(tactical_tdd_preset::isr_ul_heavy_2p5ms);
    tdd_duty_cycle_metrics  metrics = compute_tdd_duty_cycle(cfg);
    EXPECT_EQ(metrics.period_slots, 5U);
    EXPECT_EQ(metrics.total_symbols, 70U);
    EXPECT_EQ(metrics.dl_symbols, 24U);
    EXPECT_EQ(metrics.ul_symbols, 44U);
    EXPECT_EQ(metrics.guard_symbols, 2U);
    EXPECT_GT(metrics.ul_duty_cycle, 0.60);
    EXPECT_GT(metrics.ul_to_dl_ratio, 1.80);
    EXPECT_TRUE(is_ul_heavy_tdd_pattern(cfg));
  }

  // 3) balanced_tactical_5ms @ 30 kHz: 4 DL + 2 S/F (8 DL, 4 UL) + 4 UL = 10 slots (140 symbols).
  {
    tdd_ul_dl_config_common cfg     = make_tactical_tdd_config(tactical_tdd_preset::balanced_tactical_5ms);
    tdd_duty_cycle_metrics  metrics = compute_tdd_duty_cycle(cfg);
    EXPECT_EQ(metrics.period_slots, 10U);
    EXPECT_EQ(metrics.total_symbols, 140U);
    EXPECT_EQ(metrics.dl_symbols, 64U);
    EXPECT_EQ(metrics.ul_symbols, 60U);
    EXPECT_EQ(metrics.guard_symbols, 16U);
    EXPECT_FALSE(is_ul_heavy_tdd_pattern(cfg));
  }
}

TEST_F(defense_isr_tdd_validator_test, isr_ul_heavy_5ms_passes_full_du_config_validation)
{
  cell().tdd_ul_dl_cfg.emplace();
  cell().tdd_ul_dl_cfg->preset = "isr_ul_heavy_5ms";
  cell().csi_cfg.csi_rs_enabled = true;
  cell().srs_cfg.srs_type_enabled = "periodic";

  EXPECT_TRUE(autoderive_and_validate());
}

TEST_F(defense_isr_tdd_validator_test, isr_ul_heavy_2p5ms_passes_full_du_config_validation)
{
  cell().tdd_ul_dl_cfg.emplace();
  cell().tdd_ul_dl_cfg->preset    = "isr_ul_heavy_2p5ms";
  cell().csi_cfg.csi_rs_enabled   = true;
  cell().srs_cfg.srs_type_enabled = "periodic";

  EXPECT_TRUE(autoderive_and_validate());
}

TEST_F(defense_isr_tdd_validator_test, balanced_tactical_5ms_passes_full_du_config_validation)
{
  cell().tdd_ul_dl_cfg.emplace();
  cell().tdd_ul_dl_cfg->preset    = "balanced_tactical_5ms";
  cell().csi_cfg.csi_rs_enabled   = true;
  cell().srs_cfg.srs_type_enabled = "aperiodic";

  EXPECT_TRUE(autoderive_and_validate());
}

TEST_F(defense_isr_tdd_validator_test, invalid_tdd_preset_name_is_rejected)
{
  cell().tdd_ul_dl_cfg.emplace();
  cell().tdd_ul_dl_cfg->preset                     = "invalid_tactical_pattern";
  cell().tdd_ul_dl_cfg->pattern1.dl_ul_period_slots = 10;
  cell().tdd_ul_dl_cfg->pattern1.nof_dl_slots       = 2;
  cell().tdd_ul_dl_cfg->pattern1.nof_dl_symbols     = 6;
  cell().tdd_ul_dl_cfg->pattern1.nof_ul_slots       = 7;
  cell().tdd_ul_dl_cfg->pattern1.nof_ul_symbols     = 4;

  EXPECT_FALSE(autoderive_and_validate());
}
