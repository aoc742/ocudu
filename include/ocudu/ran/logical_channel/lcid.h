// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/adt/strong_type.h"
#include "fmt/base.h"
#include <cstdint>
#include <type_traits>

namespace ocudu {

/// Logical Channel Identity used to associate one logical channel to the corresponding RLC bearer. Values (0..32)
enum lcid_t : uint16_t {
  LCID_SRB0        = 0,
  LCID_SRB1        = 1,
  LCID_SRB2        = 2,
  LCID_SRB3        = 3,
  LCID_MIN_DRB     = 4,
  LCID_MAX_DRB     = 32,
  MAX_NOF_RB_LCIDS = 33,
  INVALID_LCID     = 64
};

constexpr lcid_t uint_to_lcid(std::underlying_type_t<lcid_t> val)
{
  return static_cast<lcid_t>(val);
}

constexpr std::underlying_type_t<lcid_t> format_as(lcid_t lcid)
{
  return static_cast<std::underlying_type_t<lcid_t>>(lcid);
}

/// Maximum value of Logical Channel ID.
/// \remark See TS 38.331, maxLC-ID.
constexpr lcid_t MAX_LCID = LCID_MAX_DRB;

constexpr bool is_srb(lcid_t lcid)
{
  return lcid <= LCID_SRB3;
}

inline bool is_lcid_valid(lcid_t lcid)
{
  return lcid <= MAX_LCID;
}

/// 3GPP TS 38.331 / TS 38.321 BH-LogicalChannelIdentity-Ext-r16 range and per-UE capacity.
constexpr uint32_t MIN_BH_EXT_LCID       = 320;
constexpr uint32_t MAX_BH_EXT_LCID       = 65855;
constexpr uint32_t MAX_BH_RLC_CHS_PER_UE = 64;

/// Extended Logical Channel Identity (uint32_t-backed to hold 320..65855 without uint16_t overflow).
struct ext_lcid_tag {};
using ext_lcid_t = strong_type<uint32_t, ext_lcid_tag, strong_equality, strong_comparison>;

constexpr ext_lcid_t INVALID_EXT_LCID{0xFFFFFFFFu};

constexpr bool is_legacy_lcid(ext_lcid_t lcid) noexcept
{
  return lcid.value() <= LCID_MAX_DRB;
}

constexpr bool is_bh_elcid(ext_lcid_t lcid) noexcept
{
  return lcid.value() >= MIN_BH_EXT_LCID and lcid.value() <= MAX_BH_EXT_LCID;
}

constexpr lcid_t to_legacy_lcid(ext_lcid_t lcid) noexcept
{
  return is_legacy_lcid(lcid) ? static_cast<lcid_t>(lcid.value()) : INVALID_LCID;
}

constexpr ext_lcid_t from_legacy_lcid(lcid_t lcid) noexcept
{
  return ext_lcid_t{static_cast<uint32_t>(lcid)};
}

constexpr uint16_t to_wire_elcid_16(ext_lcid_t lcid) noexcept
{
  return static_cast<uint16_t>(lcid.value() - MIN_BH_EXT_LCID);
}

constexpr ext_lcid_t from_wire_elcid_16(uint16_t w) noexcept
{
  return ext_lcid_t{MIN_BH_EXT_LCID + w};
}

} // namespace ocudu

namespace fmt {

template <>
struct formatter<ocudu::ext_lcid_t> {
  template <typename ParseContext>
  auto parse(ParseContext& ctx)
  {
    return ctx.begin();
  }

  template <typename FormatContext>
  auto format(ocudu::ext_lcid_t lcid, FormatContext& ctx) const
  {
    if (lcid == ocudu::INVALID_EXT_LCID) {
      return format_to(ctx.out(), "invalid");
    }
    return format_to(ctx.out(), "{}", lcid.value());
  }
};

} // namespace fmt
