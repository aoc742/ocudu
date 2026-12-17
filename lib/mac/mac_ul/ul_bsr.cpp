// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "ul_bsr.h"
#include "ocudu/ocudulog/ocudulog.h"

using namespace ocudu;

/// TS 38.321, Table 6.1.3.1-1 Buffer size levels (in bytes) for 5-bit Buffer Size field, all values <= except marked
static constexpr auto buffer_size_levels_5bit = to_array<uint32_t>(
    {/* == */ 0, 10,    14,    20,    28,    38,    53,    74,     102,    142,           198,
     276,        384,   535,   745,   1038,  1446,  2014,  2806,   3909,   5446,          7587,
     10570,      14726, 20516, 28581, 39818, 55474, 77284, 107669, 150000, /* > */ 150000});

/// TS 38.321, Table 6.1.3.1-2: Buffer size levels (in bytes) for 8-bit Buffer Size field, all values <= except marked
static constexpr auto buffer_size_levels_8bit =
    to_array<uint32_t>({/* == */ 0, 10,       11,       12,       13,
                        14,         15,       16,       17,       18,
                        19,         20,       22,       23,       25,
                        26,         28,       30,       32,       34,
                        36,         38,       40,       43,       46,
                        49,         52,       55,       59,       62,
                        66,         71,       75,       80,       85,
                        91,         97,       103,      110,      117,
                        124,        132,      141,      150,      160,
                        170,        181,      193,      205,      218,
                        233,        248,      264,      281,      299,
                        318,        339,      361,      384,      409,
                        436,        464,      494,      526,      560,
                        597,        635,      677,      720,      767,
                        817,        870,      926,      987,      1051,
                        1119,       1191,     1269,     1351,     1439,
                        1532,       1631,     1737,     1850,     1970,
                        2098,       2234,     2379,     2533,     2698,
                        2873,       3059,     3258,     3469,     3694,
                        3934,       4189,     4461,     4751,     5059,
                        5387,       5737,     6109,     6506,     6928,
                        7378,       7857,     8367,     8910,     9488,
                        10104,      10760,    11458,    12202,    12994,
                        13838,      14736,    15692,    16711,    17795,
                        18951,      20181,    21491,    22885,    24371,
                        25953,      27638,    29431,    31342,    33376,
                        35543,      37850,    40307,    42923,    45709,
                        48676,      51836,    55200,    58784,    62599,
                        66663,      70990,    75598,    80505,    85730,
                        91295,      97221,    103532,   110252,   117409,
                        125030,     133146,   141789,   150992,   160793,
                        171231,     182345,   194182,   206786,   220209,
                        234503,     249725,   265935,   283197,   301579,
                        321155,     342002,   364202,   387842,   413018,
                        439827,     468377,   498780,   531156,   565634,
                        602350,     641449,   683087,   727427,   774645,
                        824928,     878475,   935498,   996222,   1060888,
                        1129752,    1203085,  1281179,  1364342,  1452903,
                        1547213,    1647644,  1754595,  1868488,  1989774,
                        2118933,    2256475,  2402946,  2558924,  2725027,
                        2901912,    3090279,  3290873,  3504487,  3731968,
                        3974215,    4232186,  4506902,  4799451,  5110989,
                        5442750,    5796046,  6172275,  6572925,  6999582,
                        7453933,    7937777,  8453028,  9001725,  9586039,
                        10208280,   10870913, 11576557, 12328006, 13128233,
                        13980403,   14887889, 15854280, 16883401, 17979324,
                        19146385,   20389201, 21712690, 23122088, 24622972,
                        26221280,   27923336, 29735875, 31666069, 33721553,
                        35910462,   38241455, 40723756, 43367187, 46182206,
                        49179951,   52372284, 55771835, 59392055, 63247269,
                        67352729,   71724679, 76380419, 81338368, /* > */ 81338368});

expected<long_bsr_report> ocudu::decode_lbsr(bsr_format format, byte_buffer_view payload)
{
  long_bsr_report lbsr = {};

  // Represents a Long BSR report with buffer size set to 0 for all LCGs.
  static const long_bsr_report empty_lbsr_report = {.list = {
                                                        {uint_to_lcg_id(0), 0},
                                                        {uint_to_lcg_id(1), 0},
                                                        {uint_to_lcg_id(2), 0},
                                                        {uint_to_lcg_id(3), 0},
                                                        {uint_to_lcg_id(4), 0},
                                                        {uint_to_lcg_id(5), 0},
                                                        {uint_to_lcg_id(6), 0},
                                                        {uint_to_lcg_id(7), 0},
                                                    }};

  // A zero-length CE carries no LCG bitmap, and reading it would access memory outside the payload.
  if (payload.empty()) {
    ocudulog::fetch_basic_logger("MAC").warning("Discarding LongBSR CE. Cause: Empty payload.");
    return make_unexpected(default_error_t{});
  }

  byte_buffer_reader reader = payload;

  // read LCG bitmap
  const uint8_t bitmap = *reader;
  ++reader;

  // early stop if LBSR is empty
  if (bitmap == 0) {
    // See TS 38.321, clause 5.4.5. Padding BSR: "UL resources are allocated and number of padding bits is equal to or
    // larger than the size of the Buffer Status Report MAC CE plus its subheader".
    // For Padding BSR, "if the number of padding bits is equal to or larger than the size of the Long BSR plus its
    // subheader, report Long BSR for all LCGs which have data available for transmission".

    // NOTE: This is a loophole in specification where UL resources allocated are big enough that the number of padding
    // bits is larger than size of Long BSR plus its subheader and there is no data available for transmission.

    // [Implementation-defined] If all LCG(i) bits are zero, we assume buffer status to be zero since some basebands
    // send LBSR with all zero to indicate buffer status of zero.
    return empty_lbsr_report;
  }

  for (uint8_t i = 0; i != MAX_NOF_LCGS; i++) {
    // If LCGi bit is enabled, it means the next 8-bit BSR value corresponds to it
    if ((bitmap & (0x1U << i)) != 0) {
      lcg_bsr_report bsr = {};
      bsr.lcg_id         = uint_to_lcg_id(i);
      if (reader.length() > 0) {
        bsr.buffer_size = *reader;
        ++reader;

        if (bsr.buffer_size == 255) {
          ocudulog::fetch_basic_logger("MAC").warning("lcg={}: Discarding BSR. Cause: BSR=255 is invalid.", i);
          return make_unexpected(default_error_t{});
        }
      } else if (format == bsr_format::LONG_TRUNC_BSR) {
        // In the case of Long truncated BSR, some LCG buffer sizes may not be present. Assume BSR > 0 in that case.
        // Assume that the LCG has 64 bytes pending (implementation-defined).
        bsr.buffer_size = 64;
      } else {
        ocudulog::fetch_basic_logger("MAC").error(
            "Error parsing LongBSR CE: sdu_length={} but there are {} active bsr\n",
            payload.length(),
            lbsr.list.size());
        return make_unexpected(default_error_t{});
      }
      lbsr.list.push_back(bsr);
    } else if (format == bsr_format::LONG_TRUNC_BSR) {
      // As per TS 38.321, clause 6.1.3, "For the Long BSR format, this field indicates the presence of the Buffer Size
      // field for the logical channel group i. The LCGi field set to "1" indicates that the Buffer Size field for the
      // logical channel group i is reported. The LCGi field set to "0" indicates that the Buffer Size field for the
      // logical channel group i is not reported.
      // For the Long Truncated BSR format, this field indicates whether logical channel group i has data available.The
      // LCGi field set to "1" indicates that logical channel group i has data available. The LCGi field set to "0"
      // indicates that logical channel group i does not have data available".
      lbsr.list.push_back({uint_to_lcg_id(i), 0});
    }
  }

  return lbsr;
}

expected<long_bsr_report> ocudu::decode_preemptive_bsr(byte_buffer_view payload)
{
  if (payload.empty()) {
    ocudulog::fetch_basic_logger("MAC").warning("Discarding Pre-emptive BSR CE. Cause: Empty payload.");
    return make_unexpected(default_error_t{});
  }

  const uint8_t  bitmap   = payload[0];
  const unsigned expected = 1U + static_cast<unsigned>(__builtin_popcount(bitmap));
  if (payload.length() != expected) {
    ocudulog::fetch_basic_logger("MAC").warning(
        "Discarding Pre-emptive BSR CE. Cause: Payload length {} != expected {}.", payload.length(), expected);
    return make_unexpected(default_error_t{});
  }

  long_bsr_report report = {};
  size_t          idx    = 1;
  for (uint8_t i = 0; i != MAX_NOF_LCGS; ++i) {
    if ((bitmap & (1U << i)) != 0) {
      const uint8_t bs = payload[idx++];
      if (bs == 255) {
        ocudulog::fetch_basic_logger("MAC").warning("lcg={}: Discarding Pre-emptive BSR. Cause: BSR=255 is invalid.",
                                                    i);
        return make_unexpected(default_error_t{});
      }
      report.list.push_back(lcg_bsr_report{uint_to_lcg_id(i), bs});
    }
  }
  return report;
}

expected<ext_lcg_bsr_report_list> ocudu::decode_ext_lbsr(bsr_format format, byte_buffer_view payload)
{
  if (format != bsr_format::EXTENDED_LONG_BSR and format != bsr_format::EXTENDED_LONG_TRUNC_BSR and
      format != bsr_format::EXTENDED_PREEMPTIVE_BSR) {
    ocudulog::fetch_basic_logger("MAC").warning("Discarding Extended BSR CE. Cause: Unsupported format.");
    return make_unexpected(default_error_t{});
  }

  static constexpr size_t BITMAP_BYTES = 32;
  if (payload.length() < BITMAP_BYTES) {
    ocudulog::fetch_basic_logger("MAC").warning(
        "Discarding Extended BSR CE. Cause: Payload length {} < 32-byte bitmap.", payload.length());
    return make_unexpected(default_error_t{});
  }

  unsigned set_bits = 0;
  for (size_t i = 0; i < BITMAP_BYTES; ++i) {
    set_bits += static_cast<unsigned>(__builtin_popcount(payload[i]));
  }

  if (format == bsr_format::EXTENDED_LONG_BSR or format == bsr_format::EXTENDED_PREEMPTIVE_BSR) {
    if (payload.length() != BITMAP_BYTES + set_bits) {
      ocudulog::fetch_basic_logger("MAC").warning(
          "Discarding Extended BSR CE. Cause: Payload length {} != 32 + popcount(bitmap)={}.",
          payload.length(),
          BITMAP_BYTES + set_bits);
      return make_unexpected(default_error_t{});
    }
  } else {
    // EXTENDED_LONG_TRUNC_BSR: 32 <= L <= 32 + popcount(bitmap)
    if (payload.length() > BITMAP_BYTES + set_bits) {
      ocudulog::fetch_basic_logger("MAC").warning(
          "Discarding Extended Long Truncated BSR CE. Cause: Payload length {} > 32 + popcount(bitmap)={}.",
          payload.length(),
          BITMAP_BYTES + set_bits);
      return make_unexpected(default_error_t{});
    }
  }

  ext_lcg_bsr_report_list reports;
  size_t                  bs_idx = BITMAP_BYTES;
  for (size_t byte_idx = 0; byte_idx < BITMAP_BYTES; ++byte_idx) {
    const uint8_t b = payload[byte_idx];
    if (b == 0) {
      continue;
    }
    for (unsigned bit = 0; bit < 8; ++bit) {
      if ((b & (1U << bit)) != 0) {
        const auto lcg_id = static_cast<uint8_t>(byte_idx * 8U + bit);
        uint8_t    bs     = 0;
        if (bs_idx < payload.length()) {
          bs = payload[bs_idx++];
          if (bs == 255) {
            ocudulog::fetch_basic_logger("MAC").warning(
                "ext_lcg={}: Discarding Extended BSR. Cause: BSR=255 is invalid.", lcg_id);
            return make_unexpected(default_error_t{});
          }
        } else {
          // EXTENDED_LONG_TRUNC_BSR truncated tail: bit is 1 so non-zero data is available.
          bs = 64;
        }
        reports.push_back(ext_lcg_bsr_report{ext_lcg_id_t{lcg_id}, bs});
      }
    }
  }

  return reports;
}

size_t ocudu::encode_preemptive_bsr(span<const lcg_bsr_report> reports, span<uint8_t> out)
{
  std::array<bool, MAX_NOF_LCGS>    present{};
  std::array<uint8_t, MAX_NOF_LCGS> levels{};
  for (const auto& r : reports) {
    if (r.lcg_id >= MAX_NOF_LCGS or r.buffer_size == 255) {
      return 0;
    }
    present[r.lcg_id] = true;
    levels[r.lcg_id]  = r.buffer_size;
  }

  uint8_t bitmap = 0;
  size_t  count  = 0;
  for (unsigned i = 0; i < MAX_NOF_LCGS; ++i) {
    if (present[i]) {
      bitmap |= static_cast<uint8_t>(1U << i);
      ++count;
    }
  }
  const size_t total_len = 1U + count;
  if (out.size() < total_len) {
    return 0;
  }
  out[0]     = bitmap;
  size_t pos = 1;
  for (unsigned i = 0; i < MAX_NOF_LCGS; ++i) {
    if (present[i]) {
      out[pos++] = levels[i];
    }
  }
  return total_len;
}

size_t ocudu::encode_ext_lbsr(bsr_format format, span<const ext_lcg_bsr_report> reports, span<uint8_t> out)
{
  if (format != bsr_format::EXTENDED_LONG_BSR and format != bsr_format::EXTENDED_LONG_TRUNC_BSR and
      format != bsr_format::EXTENDED_PREEMPTIVE_BSR) {
    return 0;
  }
  static constexpr size_t BITMAP_BYTES = 32;
  if (out.size() < BITMAP_BYTES) {
    return 0;
  }

  std::array<bool, MAX_NOF_IAB_LCGS>    present{};
  std::array<uint8_t, MAX_NOF_IAB_LCGS> levels{};
  for (const auto& r : reports) {
    if (r.buffer_size == 255) {
      return 0;
    }
    present[r.lcg_id.value()] = true;
    levels[r.lcg_id.value()]  = r.buffer_size;
  }

  std::fill(out.begin(), out.begin() + BITMAP_BYTES, 0);
  size_t count = 0;
  for (size_t i = 0; i < MAX_NOF_IAB_LCGS; ++i) {
    if (present[i]) {
      out[i / 8U] |= static_cast<uint8_t>(1U << (i % 8U));
      ++count;
    }
  }

  const size_t total_len = BITMAP_BYTES + count;
  if (out.size() < total_len) {
    return 0;
  }
  size_t pos = BITMAP_BYTES;
  for (size_t i = 0; i < MAX_NOF_IAB_LCGS; ++i) {
    if (present[i]) {
      out[pos++] = levels[i];
    }
  }
  return total_len;
}

size_t ocudu::encode_guard_symbols_ce(const guard_symbols_ce_payload& ce, span<uint8_t> out)
{
  if (not ce.is_valid() or out.size() < 4) {
    return 0;
  }
  out[0] = static_cast<uint8_t>(((ce.serving_cell_id & 0x1fU) << 2U) | (ce.scs & 0x03U));
  out[1] = static_cast<uint8_t>(((ce.nmb_gs[0] & 0x07U) << 5U) | ((ce.nmb_gs[1] & 0x07U) << 2U) |
                                ((ce.nmb_gs[2] >> 1U) & 0x03U));
  out[2] = static_cast<uint8_t>(((ce.nmb_gs[2] & 0x01U) << 7U) | ((ce.nmb_gs[3] & 0x07U) << 4U) |
                                ((ce.nmb_gs[4] & 0x07U) << 1U) | ((ce.nmb_gs[5] >> 2U) & 0x01U));
  out[3] =
      static_cast<uint8_t>(((ce.nmb_gs[5] & 0x03U) << 6U) | ((ce.nmb_gs[6] & 0x07U) << 3U) | (ce.nmb_gs[7] & 0x07U));
  return 4;
}

expected<guard_symbols_ce_payload> ocudu::decode_guard_symbols_ce(byte_buffer_view payload)
{
  if (payload.length() != 4) {
    return make_unexpected(default_error_t{});
  }
  guard_symbols_ce_payload ce{};
  ce.serving_cell_id = static_cast<uint8_t>((payload[0] >> 2U) & 0x1fU);
  ce.scs             = static_cast<uint8_t>(payload[0] & 0x03U);
  ce.nmb_gs[0]       = static_cast<uint8_t>((payload[1] >> 5U) & 0x07U);
  ce.nmb_gs[1]       = static_cast<uint8_t>((payload[1] >> 2U) & 0x07U);
  ce.nmb_gs[2]       = static_cast<uint8_t>(((payload[1] & 0x03U) << 1U) | ((payload[2] >> 7U) & 0x01U));
  ce.nmb_gs[3]       = static_cast<uint8_t>((payload[2] >> 4U) & 0x07U);
  ce.nmb_gs[4]       = static_cast<uint8_t>((payload[2] >> 1U) & 0x07U);
  ce.nmb_gs[5]       = static_cast<uint8_t>(((payload[2] & 0x01U) << 2U) | ((payload[3] >> 6U) & 0x03U));
  ce.nmb_gs[6]       = static_cast<uint8_t>((payload[3] >> 3U) & 0x07U);
  ce.nmb_gs[7]       = static_cast<uint8_t>(payload[3] & 0x07U);
  if (not ce.is_valid()) {
    return make_unexpected(default_error_t{});
  }
  return ce;
}

size_t ocudu::encode_timing_delta_ce(const timing_delta_ce_payload& ce, span<uint8_t> out)
{
  if (not ce.is_valid() or out.size() < 2) {
    return 0;
  }
  out[0] = static_cast<uint8_t>((ce.t_delta >> 3U) & 0xffU);
  out[1] = static_cast<uint8_t>((ce.t_delta & 0x07U) << 5U);
  return 2;
}

expected<timing_delta_ce_payload> ocudu::decode_timing_delta_ce(byte_buffer_view payload)
{
  if (payload.length() != 2) {
    return make_unexpected(default_error_t{});
  }
  timing_delta_ce_payload ce{};
  ce.t_delta = static_cast<uint16_t>((static_cast<uint16_t>(payload[0]) << 3U) | ((payload[1] >> 5U) & 0x07U));
  if (not ce.is_valid()) {
    return make_unexpected(default_error_t{});
  }
  return ce;
}

size_t ocudu::encode_case7_ta_offset_ce(const case7_ta_offset_ce_payload& ce, span<uint8_t> out)
{
  if (not ce.is_valid() or out.size() < 2) {
    return 0;
  }
  out[0] = static_cast<uint8_t>((ce.t_offset_2 >> 3U) & 0xffU);
  out[1] = static_cast<uint8_t>((ce.t_offset_2 & 0x07U) << 5U);
  return 2;
}

expected<case7_ta_offset_ce_payload> ocudu::decode_case7_ta_offset_ce(byte_buffer_view payload)
{
  if (payload.length() != 2) {
    return make_unexpected(default_error_t{});
  }
  case7_ta_offset_ce_payload ce{};
  ce.t_offset_2 = static_cast<uint16_t>((static_cast<uint16_t>(payload[0]) << 3U) | ((payload[1] >> 5U) & 0x07U));
  if (not ce.is_valid()) {
    return make_unexpected(default_error_t{});
  }
  return ce;
}

/// Converts the buffer size field of a BSR (5 or 8-bit Buffer Size field) into Bytes.
/// \param buff_size_index The buffer size field contained in the MAC PDU.
/// \param format The BSR format that determines the buffer size field length.
/// \return The actual buffer size level in Bytes.
uint32_t ocudu::buff_size_field_to_bytes(size_t buff_size_index, bsr_format format)
{
  // [Implementation-defined] Difference between the 2nd largest and the largest UL buffer size in bytes.
  // The resulting value of largest UL buffer (700kB) is approx. the amount of UL data that can be transmitted during 1
  // frame, assuming (i) 1 UE; (ii) 2 layers-UL MIMO; (iii) 2D1S7U TDD pattern. This value is enough to guarantee that
  // the scheduler UL pending data never reach 0 in between 2 consecutive BSRs, which we observed to be reported every
  // frame during UL-UDP full buffer (this value depends on the configuration).
  static constexpr uint32_t max_offset = 550000;

  // Early exit
  if (buff_size_index == 0) {
    return 0;
  }

  switch (format) {
    case bsr_format::SHORT_BSR:
    case bsr_format::SHORT_TRUNC_BSR: {
      const size_t   idx    = std::min(buff_size_index, buffer_size_levels_5bit.size() - 1);
      const uint32_t offset = buff_size_index >= buffer_size_levels_5bit.size() - 1 ? max_offset : 0;
      return buffer_size_levels_5bit[idx] + offset;
    } break;
    case bsr_format::LONG_BSR:
    case bsr_format::LONG_TRUNC_BSR:
    case bsr_format::PREEMPTIVE_BSR:
    case bsr_format::EXTENDED_LONG_BSR:
    case bsr_format::EXTENDED_LONG_TRUNC_BSR:
    case bsr_format::EXTENDED_PREEMPTIVE_BSR: {
      const size_t   idx    = std::min(buff_size_index, buffer_size_levels_8bit.size() - 1);
      const uint32_t offset = buff_size_index >= buffer_size_levels_8bit.size() - 1 ? max_offset : 0;
      return buffer_size_levels_8bit[idx] + offset;
    } break;
    default:
      break;
  }
  return 0;
}
