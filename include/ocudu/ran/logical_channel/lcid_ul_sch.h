// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include "ocudu/ran/logical_channel/lcid.h"
#include "ocudu/support/ocudu_assert.h"

namespace ocudu {

/// TS 38.321, Table 6.2.1-2b - Values of one-octet eLCID for UL-SCH (wire codepoint = Index - 64).
enum class elcid_ul_sch_t : uint8_t {
  INVALID_ELCID            = 0,
  EXTENDED_SHORT_TRUNC_BSR = 245,
  EXTENDED_LONG_TRUNC_BSR  = 246,
  EXTENDED_SHORT_BSR       = 247,
  EXTENDED_LONG_BSR        = 248,
  EXTENDED_PREEMPTIVE_BSR  = 249,
  DESIRED_GUARD_SYMBOLS    = 254,
  PREEMPTIVE_BSR           = 255
};

/// Number of payload bytes of fixed-sized MAC CEs identified by a one-octet eLCID for UL-SCH.
constexpr uint32_t sizeof_elcid_ce(elcid_ul_sch_t elcid)
{
  switch (elcid) {
    case elcid_ul_sch_t::EXTENDED_SHORT_TRUNC_BSR:
    case elcid_ul_sch_t::EXTENDED_SHORT_BSR:
      return 2;
    case elcid_ul_sch_t::DESIRED_GUARD_SYMBOLS:
      return 4;
    case elcid_ul_sch_t::EXTENDED_LONG_TRUNC_BSR:
    case elcid_ul_sch_t::EXTENDED_LONG_BSR:
    case elcid_ul_sch_t::EXTENDED_PREEMPTIVE_BSR:
    case elcid_ul_sch_t::PREEMPTIVE_BSR:
      return 1; // minimum size (variable-length)
    default:
      return 0;
  }
}

class lcid_ul_sch_t
{
  using underlying_type = std::underlying_type_t<lcid_t>;

public:
  /// UL-SCH LCID values, as per TS 38.321 v17.13.0, Table 6.2.1-2.
  enum options : underlying_type {
    /// CCCH of 64 bits
    CCCH_SIZE_64 = 0b000000,
    /// RedCap CCCH of 64 bits.
    CCCH_SIZE_64_REDCAP = 36,

    /// Identity of the logical channel
    LCID1 = 1,
    // ...
    LCID32 = 32,

    /// Extended logical channel ID field (two-octet eLCID field for BH RLC channels)
    EXT_LCID_2_OCTET = 0b100001,

    /// Extended logical channel ID field (one-octet eLCID field)
    EXT_LCID_1_OCTET = 0b100010,

    /// Reserved UL-SCH LCIDs, as per TS 38.321, Table 6.2.1-2.
    MIN_RESERVED = 37,
    MAX_RESERVED = 42,

    /// Timing Advance Report (44), see TS 38.321, 6.1.3.56.
    TIMING_ADVANCE_REPORT = 0b101100,

    /// CCCH of 48 bits
    CCCH_SIZE_48 = 0b110100,
    /// RedCap CCCH of 48 bits.
    CCCH_SIZE_48_REDCAP = 35,

    BIT_RATE_QUERY = 0b110101,

    CG_CONFIRMATION = 0b110111,
    SE_PHR          = 0b111001, // Single Entry PHR
    CRNTI           = 0b111010,
    SHORT_TRUNC_BSR = 0b111011,
    LONG_TRUNC_BSR  = 0b111100,
    SHORT_BSR       = 0b111101,
    LONG_BSR        = 0b111110,
    PADDING         = 0b111111
  };

  constexpr lcid_ul_sch_t() : lcid_val(PADDING) {}
  constexpr explicit lcid_ul_sch_t(underlying_type lcid_) : lcid_val(lcid_)
  {
    ocudu_assert(lcid_ <= PADDING, "Invalid LCID");
  }
  constexpr lcid_ul_sch_t(lcid_t lcid_) : lcid_val(static_cast<underlying_type>(lcid_))
  {
    ocudu_assert(lcid_val <= PADDING, "Invalid LCID");
  }
  constexpr lcid_ul_sch_t(options lcid_) : lcid_val(lcid_) {}
  static constexpr lcid_ul_sch_t from_elcid(elcid_ul_sch_t elcid_)
  {
    lcid_ul_sch_t lcid{EXT_LCID_1_OCTET};
    lcid.elcid_val = elcid_;
    return lcid;
  }
  static constexpr lcid_ul_sch_t from_bh_lcid(ext_lcid_t bh)
  {
    ocudu_assert(is_bh_elcid(bh), "Invalid BH eLCID={}", bh);
    lcid_ul_sch_t lcid{EXT_LCID_2_OCTET};
    lcid.elcid_2oct_val = to_wire_elcid_16(bh);
    lcid.has_bh_elcid   = true;
    return lcid;
  }
  constexpr lcid_ul_sch_t& operator=(underlying_type lcid)
  {
    ocudu_assert(lcid <= PADDING, "Invalid LCID");
    lcid_val       = lcid;
    elcid_val      = elcid_ul_sch_t::INVALID_ELCID;
    elcid_2oct_val = 0;
    has_bh_elcid   = false;
    return *this;
  }

  explicit constexpr        operator underlying_type() const { return lcid_val; }
  constexpr underlying_type value() const { return lcid_val; }

  /// Whether LCID belongs to CCCH
  constexpr bool is_ccch() const { return lcid_val == CCCH_SIZE_48 || lcid_val == CCCH_SIZE_64 || is_redcap_ccch(); }

  /// Returns whether the LCID identifies RedCap UL CCCH.
  constexpr bool is_redcap_ccch() const { return lcid_val == CCCH_SIZE_48_REDCAP || lcid_val == CCCH_SIZE_64_REDCAP; }

  /// Whether the MAC CE is identified by a one-octet eLCID.
  constexpr bool is_elcid_1oct() const { return lcid_val == EXT_LCID_1_OCTET; }

  constexpr elcid_ul_sch_t to_elcid() const
  {
    ocudu_assert(is_elcid_1oct(), "Invalid to_elcid() access to lcid={}", lcid_val);
    return elcid_val;
  }

  /// Whether this represents a BH RLC channel SDU carried with a two-octet eLCID.
  constexpr bool is_bh_sdu() const { return lcid_val == EXT_LCID_2_OCTET; }

  constexpr uint16_t to_elcid_2oct() const
  {
    ocudu_assert(is_bh_sdu(), "Invalid to_elcid_2oct() access to lcid={}", lcid_val);
    return elcid_2oct_val;
  }

  /// Whether LCID is an MAC CE
  constexpr bool is_ce() const
  {
    // The Timing Advance Report at 44 lies below the MAC CE range starting at BIT_RATE_QUERY.
    return is_elcid_1oct() or (lcid_val <= PADDING and lcid_val >= BIT_RATE_QUERY) or lcid_val == TIMING_ADVANCE_REPORT;
  }

  /// Whether LCID belongs to a Radio Bearer Logical Channel or BH RLC Channel.
  constexpr bool is_sdu() const { return (lcid_val <= LCID32 and lcid_val >= LCID1) or is_bh_sdu(); }

  constexpr lcid_t to_lcid() const
  {
    ocudu_assert(lcid_val <= LCID32 and lcid_val >= LCID1, "Invalid to_lcid() access to lcid={}", lcid_val);
    return static_cast<lcid_t>(lcid_val);
  }

  constexpr ext_lcid_t to_ext_lcid() const
  {
    ocudu_assert(is_sdu(), "Invalid to_ext_lcid() access to lcid={}", lcid_val);
    return is_bh_sdu() ? from_wire_elcid_16(elcid_2oct_val) : from_legacy_lcid(to_lcid());
  }

  /// Returns whether the MAC decoder accepts the LCID.
  constexpr bool is_valid_lcid() const
  {
    if (lcid_val == EXT_LCID_2_OCTET) {
      return has_bh_elcid;
    }
    if (lcid_val == EXT_LCID_1_OCTET) {
      switch (elcid_val) {
        case elcid_ul_sch_t::EXTENDED_SHORT_TRUNC_BSR:
        case elcid_ul_sch_t::EXTENDED_LONG_TRUNC_BSR:
        case elcid_ul_sch_t::EXTENDED_SHORT_BSR:
        case elcid_ul_sch_t::EXTENDED_LONG_BSR:
        case elcid_ul_sch_t::EXTENDED_PREEMPTIVE_BSR:
        case elcid_ul_sch_t::DESIRED_GUARD_SYMBOLS:
        case elcid_ul_sch_t::PREEMPTIVE_BSR:
          return true;
        default:
          return false;
      }
    }
    // These assigned LCIDs require MAC formats that this decoder does not support.
    if ((lcid_val > LCID32 and lcid_val < CCCH_SIZE_48_REDCAP) or
        (lcid_val > MAX_RESERVED and lcid_val < CCCH_SIZE_48 and lcid_val != TIMING_ADVANCE_REPORT)) {
      return false;
    }
    return lcid_val <= PADDING and (lcid_val < MIN_RESERVED or lcid_val > MAX_RESERVED);
  }

  /// Whether LCID subPDU has associated length field
  constexpr bool has_length_field() const
  {
    // Ordinary and RedCap UL CCCH have fixed payload sizes, as per TS 38.321, Section 6.1.2.
    if (is_ccch()) {
      return false;
    }
    return (is_sdu() || is_var_len_ce());
  }

  constexpr bool is_var_len_ce() const
  {
    if (is_elcid_1oct()) {
      switch (elcid_val) {
        case elcid_ul_sch_t::EXTENDED_LONG_TRUNC_BSR:
        case elcid_ul_sch_t::EXTENDED_LONG_BSR:
        case elcid_ul_sch_t::EXTENDED_PREEMPTIVE_BSR:
        case elcid_ul_sch_t::PREEMPTIVE_BSR:
          return true;
        default:
          return false;
      }
    }
    switch (lcid_val) {
      case LONG_TRUNC_BSR:
      case LONG_BSR:
        return true;
      default:
        return false;
    }
  }

  constexpr uint32_t sizeof_ce() const
  {
    if (is_elcid_1oct()) {
      return sizeof_elcid_ce(elcid_val);
    }
    switch (lcid_val) {
      case CCCH_SIZE_48:
      case CCCH_SIZE_48_REDCAP:
        return 6;
      case CCCH_SIZE_64:
      case CCCH_SIZE_64_REDCAP:
        return 8;
      case CRNTI:
        return 2;
      case SHORT_BSR:
      case SHORT_TRUNC_BSR:
        return 1;
      case SE_PHR:
        return 2;
      case TIMING_ADVANCE_REPORT:
        return 2;
      // The CG Confirmation MAC CE has zero size, see TS 38.321, 6.1.3.7.
      case CG_CONFIRMATION:
        return 0;
      // NOTE: LONG_BSR and LONG_TRUNC_BSR are variable-sized MAC CE, not fixed-sized. Right now this function is not
      // called for these two cases.
      // TODO: Verify if these two cases will be used in the future by this function.
      case LONG_BSR:
      case LONG_TRUNC_BSR:
        return 1; // minimum size, could be more than that
      case PADDING:
        return 0;
      default:
        break;
    }
    return 0;
  }

  constexpr bool operator==(lcid_ul_sch_t other) const
  {
    return lcid_val == other.lcid_val and (not is_elcid_1oct() or elcid_val == other.elcid_val) and
           (not is_bh_sdu() or elcid_2oct_val == other.elcid_2oct_val);
  }
  constexpr bool operator!=(lcid_ul_sch_t other) const { return not(*this == other); }

private:
  underlying_type lcid_val;
  elcid_ul_sch_t  elcid_val      = elcid_ul_sch_t::INVALID_ELCID;
  uint16_t        elcid_2oct_val = 0;
  bool            has_bh_elcid   = false;
};

constexpr uint16_t format_as(lcid_ul_sch_t lcid)
{
  return static_cast<uint16_t>(lcid.value());
}

} // namespace ocudu
