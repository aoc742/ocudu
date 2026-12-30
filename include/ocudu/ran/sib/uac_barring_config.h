// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/adt/expected.h"
#include "ocudu/adt/format.h"
#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace ocudu {

/// Maximum number of UAC-BarringInfoSet entries in SIB1, as per TS 38.331, Section 6.3.1 (maxBarringInfoSet = 8).
constexpr unsigned MAX_NOF_UAC_BARRING_INFO_SETS = 8U;

/// Maximum number of UAC-BarringPerCat entries in SIB1, as per TS 38.331, Section 6.3.1 (maxAccessCat-1 = 63).
constexpr unsigned MAX_NOF_UAC_BARRING_CATEGORIES = 63U;

/// Bit positions in the 7-bit uac-BarringForAccessIdentity mask (TS 38.331, Section 6.3.1).
/// Bit value 0 exempts the Access Identity from barring; bit value 1 subjects it to barring (TS 38.331,
/// Section 5.3.14.5).
constexpr uint8_t UAC_AI_BIT_1                   = 1U << 6;
constexpr uint8_t UAC_AI_BIT_2                   = 1U << 5;
constexpr uint8_t UAC_AI_BIT_11                  = 1U << 4;
constexpr uint8_t UAC_AI_BIT_12                  = 1U << 3;
constexpr uint8_t UAC_AI_BIT_13                  = 1U << 2;
constexpr uint8_t UAC_AI_BIT_14                  = 1U << 1;
constexpr uint8_t UAC_AI_BIT_15                  = 1U << 0;
constexpr uint8_t UAC_AI_MASK_VALID_BITS         = 0x7FU;
constexpr uint8_t UAC_AI_MASK_ALL_MISSION_EXEMPT = 0x00U;
constexpr uint8_t UAC_AI_MASK_BAR_ALL_IDENTITIES = 0x7FU;

/// UAC barring factor probability threshold, as per TS 38.331, Section 6.3.1 (uac-BarringFactor).
enum class uac_barring_factor_t {
  p00 = 0,
  p05,
  p10,
  p15,
  p20,
  p25,
  p30,
  p40,
  p50,
  p60,
  p70,
  p75,
  p80,
  p85,
  p90,
  p95,
};

/// Returns the canonical 3GPP string representation of the UAC barring factor.
inline const char* to_string(uac_barring_factor_t factor)
{
  switch (factor) {
    case uac_barring_factor_t::p00:
      return "p00";
    case uac_barring_factor_t::p05:
      return "p05";
    case uac_barring_factor_t::p10:
      return "p10";
    case uac_barring_factor_t::p15:
      return "p15";
    case uac_barring_factor_t::p20:
      return "p20";
    case uac_barring_factor_t::p25:
      return "p25";
    case uac_barring_factor_t::p30:
      return "p30";
    case uac_barring_factor_t::p40:
      return "p40";
    case uac_barring_factor_t::p50:
      return "p50";
    case uac_barring_factor_t::p60:
      return "p60";
    case uac_barring_factor_t::p70:
      return "p70";
    case uac_barring_factor_t::p75:
      return "p75";
    case uac_barring_factor_t::p80:
      return "p80";
    case uac_barring_factor_t::p85:
      return "p85";
    case uac_barring_factor_t::p90:
      return "p90";
    case uac_barring_factor_t::p95:
      return "p95";
  }
  return "p00";
}

/// Parses a UAC barring factor string ("p00".."p95").
inline std::optional<uac_barring_factor_t> parse_uac_barring_factor(std::string_view value)
{
  if (value == "p00") {
    return uac_barring_factor_t::p00;
  }
  if (value == "p05") {
    return uac_barring_factor_t::p05;
  }
  if (value == "p10") {
    return uac_barring_factor_t::p10;
  }
  if (value == "p15") {
    return uac_barring_factor_t::p15;
  }
  if (value == "p20") {
    return uac_barring_factor_t::p20;
  }
  if (value == "p25") {
    return uac_barring_factor_t::p25;
  }
  if (value == "p30") {
    return uac_barring_factor_t::p30;
  }
  if (value == "p40") {
    return uac_barring_factor_t::p40;
  }
  if (value == "p50") {
    return uac_barring_factor_t::p50;
  }
  if (value == "p60") {
    return uac_barring_factor_t::p60;
  }
  if (value == "p70") {
    return uac_barring_factor_t::p70;
  }
  if (value == "p75") {
    return uac_barring_factor_t::p75;
  }
  if (value == "p80") {
    return uac_barring_factor_t::p80;
  }
  if (value == "p85") {
    return uac_barring_factor_t::p85;
  }
  if (value == "p90") {
    return uac_barring_factor_t::p90;
  }
  if (value == "p95") {
    return uac_barring_factor_t::p95;
  }
  return std::nullopt;
}

/// Returns true if \p time_s is a legal TS 38.331 uac-BarringTime value in seconds.
inline bool is_valid_uac_barring_time_s(uint16_t time_s)
{
  static constexpr std::array<uint16_t, 8> valid_times = {4, 8, 16, 32, 64, 128, 256, 512};
  for (uint16_t v : valid_times) {
    if (time_s == v) {
      return true;
    }
  }
  return false;
}

/// Single UAC-BarringInfoSet entry, as per TS 38.331, Section 6.3.1.
struct uac_barring_info_set_config {
  uac_barring_factor_t uac_barring_factor             = uac_barring_factor_t::p00;
  uint16_t             uac_barring_time_s             = 64;
  uint8_t              uac_barring_for_access_identity = UAC_AI_MASK_ALL_MISSION_EXEMPT;

  bool operator==(const uac_barring_info_set_config& other) const
  {
    return uac_barring_factor == other.uac_barring_factor && uac_barring_time_s == other.uac_barring_time_s &&
           uac_barring_for_access_identity == other.uac_barring_for_access_identity;
  }
};

/// Single UAC-BarringPerCat entry mapping an access category (1..63) to an info set index (1..8), as per TS 38.331,
/// Section 6.3.1.
struct uac_barring_per_cat_config {
  uint8_t access_category            = 1;
  uint8_t uac_barring_info_set_index = 1;

  bool operator==(const uac_barring_per_cat_config& other) const
  {
    return access_category == other.access_category &&
           uac_barring_info_set_index == other.uac_barring_info_set_index;
  }
};

/// SIB1 Unified Access Control (UAC) barring configuration, as per TS 38.331, Section 6.3.1.
struct uac_barring_config {
  /// Enables broadcasting uac-BarringInfo in SIB1.
  bool enabled = false;
  /// Default barring factor used when \c info_sets is empty.
  uac_barring_factor_t uac_barring_factor = uac_barring_factor_t::p00;
  /// Default mean barring time in seconds used when \c info_sets is empty.
  uint16_t uac_barring_time_s = 64;
  /// Default 7-bit Access Identity mask (AI 1, 2, 11..15) used when \c info_sets is empty.
  /// Zero bits exempt Mission Priority UEs (AI 1, 2, 11..15) from barring.
  uint8_t uac_barring_for_access_identity = UAC_AI_MASK_ALL_MISSION_EXEMPT;
  /// Explicit list of UAC-BarringInfoSet entries (up to 8). When empty, a single set is synthesized from the default
  /// fields above.
  std::vector<uac_barring_info_set_config> info_sets;
  /// Per-category barring list (up to 63 entries) broadcast in uac-BarringForCommon. When empty and enabled, defaults
  /// to barring MO signalling (category 3) and MO data (category 7) against set 1.
  std::vector<uac_barring_per_cat_config> per_cat_list;

  bool operator==(const uac_barring_config& other) const
  {
    return enabled == other.enabled && uac_barring_factor == other.uac_barring_factor &&
           uac_barring_time_s == other.uac_barring_time_s &&
           uac_barring_for_access_identity == other.uac_barring_for_access_identity &&
           info_sets == other.info_sets && per_cat_list == other.per_cat_list;
  }
  bool operator!=(const uac_barring_config& other) const { return !(*this == other); }
};

/// Validates a UAC barring configuration against TS 38.331, Section 6.3.1 constraints.
inline error_type<std::string> validate_uac_barring_config(const uac_barring_config& cfg)
{
  if (!cfg.enabled) {
    return {};
  }

  size_t nof_sets = cfg.info_sets.size();
  if (nof_sets == 0U) {
    if (!is_valid_uac_barring_time_s(cfg.uac_barring_time_s)) {
      return make_unexpected(
          fmt::format("Invalid uac_barring_time_s={}: must be in {{4, 8, 16, 32, 64, 128, 256, 512}}",
                      cfg.uac_barring_time_s));
    }
    if ((cfg.uac_barring_for_access_identity & ~UAC_AI_MASK_VALID_BITS) != 0U) {
      return make_unexpected(
          fmt::format("Invalid uac_barring_for_access_identity={:#x}: must fit in 7 bits (0..0x7f)",
                      cfg.uac_barring_for_access_identity));
    }
    nof_sets = 1U;
  } else {
    if (nof_sets > MAX_NOF_UAC_BARRING_INFO_SETS) {
      return make_unexpected(fmt::format("UAC info_sets contains {} entries, exceeding maxBarringInfoSet ({})",
                                         nof_sets,
                                         MAX_NOF_UAC_BARRING_INFO_SETS));
    }
    for (size_t i = 0; i != nof_sets; ++i) {
      const auto& s = cfg.info_sets[i];
      if (!is_valid_uac_barring_time_s(s.uac_barring_time_s)) {
        return make_unexpected(fmt::format("Invalid uac_barring_time_s={} in info_sets[{}]", s.uac_barring_time_s, i));
      }
      if ((s.uac_barring_for_access_identity & ~UAC_AI_MASK_VALID_BITS) != 0U) {
        return make_unexpected(fmt::format("Invalid uac_barring_for_access_identity={:#x} in info_sets[{}]",
                                           s.uac_barring_for_access_identity,
                                           i));
      }
    }
  }

  if (cfg.per_cat_list.size() > MAX_NOF_UAC_BARRING_CATEGORIES) {
    return make_unexpected(fmt::format("UAC per_cat_list contains {} entries, exceeding maxAccessCat-1 ({})",
                                       cfg.per_cat_list.size(),
                                       MAX_NOF_UAC_BARRING_CATEGORIES));
  }

  for (size_t i = 0; i != cfg.per_cat_list.size(); ++i) {
    const auto& cat = cfg.per_cat_list[i];
    if (cat.access_category < 1U || cat.access_category > MAX_NOF_UAC_BARRING_CATEGORIES) {
      return make_unexpected(fmt::format("Invalid access_category={} in per_cat_list[{}]: must be in [1..63]",
                                         cat.access_category,
                                         i));
    }
    if (cat.uac_barring_info_set_index < 1U || cat.uac_barring_info_set_index > nof_sets) {
      return make_unexpected(
          fmt::format("Invalid uac_barring_info_set_index={} in per_cat_list[{}]: must be in [1..{}]",
                      cat.uac_barring_info_set_index,
                      i,
                      nof_sets));
    }
  }

  return {};
}

} // namespace ocudu
