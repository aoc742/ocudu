// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "dl_sch_pdu_assembler.h"
#include "cell_dl_harq_buffer_pool.h"
#include "ocudu/mac/mac_pdu_format.h"
#include "ocudu/ran/pdsch/pdsch_constants.h"
#include "ocudu/scheduler/result/pdsch_info.h"
#include "ocudu/support/error_handling.h"
#include "ocudu/support/format/fmt_to_c_str.h"

using namespace ocudu;

/// Minimum size required to fit a MAC subheader and SDU.
static constexpr size_t min_mac_subhdr_and_sdu_space_required(ext_lcid_t lcid)
{
  /// Note: Do not attempt to build an SDU if there is not enough space for the MAC subheader, min payload size and
  /// potential RLC header.
  constexpr size_t MIN_RLC_HEADER_SIZE = 2;

  if (is_bh_elcid(lcid)) {
    return MIN_MAC_BH_SDU_SUBHEADER_SIZE + 1 + MIN_RLC_HEADER_SIZE;
  }
  return MIN_MAC_SDU_SUBHEADER_SIZE + 1 + (to_legacy_lcid(lcid) != LCID_SRB0 ? MIN_RLC_HEADER_SIZE : 0);
}

dl_sch_pdu::mac_sdu_encoder::mac_sdu_encoder(dl_sch_pdu& pdu_, ext_lcid_t lcid_, unsigned max_sdu_size_) :
  pdu(&pdu_),
  lcid(lcid_),
  is_bh(is_bh_elcid(lcid_)),
  // Predict whether a MAC subheader with 8-bit or 16-bit L field is required based on the MAC opportunity size.
  // Note: This L value may be revisited later, if the opportunity was larger than 256 bytes and the actual SDU
  // provided by upper layers is shorter than 256 bytes.
  subhr_len(get_mac_sdu_subheader_size(max_sdu_size_, is_bh_elcid(lcid_))),
  max_sdu_size(max_sdu_size_)
{
}

span<uint8_t> dl_sch_pdu::mac_sdu_encoder::sdu_buffer() const
{
  if (pdu == nullptr) {
    return {};
  }
  unsigned sdu_offset = pdu->byte_offset + subhr_len;
  return pdu->pdu.subspan(sdu_offset, max_sdu_size);
}

unsigned dl_sch_pdu::mac_sdu_encoder::encode_sdu(unsigned sdu_bytes_written)
{
  ocudu_assert(pdu != nullptr, "encode_sdu called for invalid MAC grant");
  if (sdu_bytes_written == 0 or sdu_bytes_written > max_sdu_size) {
    return 0;
  }

  const unsigned min_subhr_len = is_bh ? MIN_MAC_BH_SDU_SUBHEADER_SIZE : MIN_MAC_SDU_SUBHEADER_SIZE;
  const unsigned max_subhr_len = is_bh ? MAX_MAC_BH_SDU_SUBHEADER_SIZE : MAX_MAC_SDU_SUBHEADER_SIZE;

  // Check if we need to change the subheader size because the MAC SDU was smaller than expected.
  // Note: This is important because some basebands reject the message if the PDU could be enclosed by the shorter
  // subheader.
  if (get_mac_sdu_subheader_size(sdu_bytes_written, is_bh) != subhr_len) {
    ocudu_sanity_check(subhr_len == max_subhr_len, "Unexpected subheader size change");

    // Shift bytes to the left by 1 position.
    uint8_t* new_start = pdu->pdu.data() + pdu->byte_offset + min_subhr_len;
    uint8_t* old_start = new_start + 1;
    std::copy(old_start, old_start + sdu_bytes_written, new_start);

    // Update the subheader size.
    subhr_len = min_subhr_len;
  }

  // Encode MAC SubHeader.
  const bool          F_bit     = subhr_len > min_subhr_len;
  const lcid_dl_sch_t wire_lcid = is_bh ? lcid_dl_sch_t::from_bh_lcid(lcid) : lcid_dl_sch_t{to_legacy_lcid(lcid)};
  pdu->encode_subheader(F_bit, wire_lcid, subhr_len, sdu_bytes_written);

  // Advance byte offset to account for MAC SDU.
  pdu->byte_offset += sdu_bytes_written;

  return subhr_len + sdu_bytes_written;
}

dl_sch_pdu::mac_sdu_encoder dl_sch_pdu::get_sdu_encoder(ext_lcid_t lcid, unsigned sdu_payload_len_estimate)
{
  ocudu_assert(is_legacy_lcid(lcid) or is_bh_elcid(lcid), "Invalid ext_lcid={}", lcid);
  if (sdu_payload_len_estimate == 0) {
    return mac_sdu_encoder{};
  }

  const bool is_bh           = is_bh_elcid(lcid);
  unsigned   rem_grant_space = pdu.size() - byte_offset;
  if (rem_grant_space < min_mac_subhdr_and_sdu_space_required(lcid)) {
    // No space available for the smallest possible MAC SDU.
    return mac_sdu_encoder{};
  }

  // Space to be used to encode the MAC subheader + SDU (expected sizes).
  unsigned space_estim = std::min(rem_grant_space, get_mac_sdu_required_bytes(sdu_payload_len_estimate, is_bh));
  // Space to encode expected MAC SDU without subheader.
  unsigned sdu_space_estim = get_mac_sdu_payload_size(space_estim, is_bh);

  return mac_sdu_encoder{*this, lcid, sdu_space_estim};
}

unsigned dl_sch_pdu::add_sdu(ext_lcid_t lcid, span<const uint8_t> sdu)
{
  ocudu_assert(not sdu.empty(), "Trying to add an empty SDU");

  mac_sdu_encoder sdu_enc = get_sdu_encoder(lcid, sdu.size());
  if (not sdu_enc.valid()) {
    return 0;
  }

  // Copy SDU payload.
  std::copy(sdu.begin(), sdu.end(), sdu_enc.sdu_buffer().begin());

  // Encode subheader.
  return sdu_enc.encode_sdu(sdu.size());
}

unsigned dl_sch_pdu::add_sdu(ext_lcid_t lcid, const byte_buffer& sdu)
{
  ocudu_assert(not sdu.empty(), "Trying to add an empty SDU");

  size_t sdu_len = sdu.length();

  mac_sdu_encoder sdu_enc = get_sdu_encoder(lcid, sdu_len);
  if (not sdu_enc.valid()) {
    return 0;
  }

  // Copy SDU payload.
  span<uint8_t> sdu_buf = sdu_enc.sdu_buffer();
  unsigned      offset  = 0;
  for (span<const uint8_t> seg : sdu.segments()) {
    std::memcpy(sdu_buf.data() + offset, seg.data(), seg.size());
    offset += seg.size();
  }
  ocudu_sanity_check(offset == sdu_len, "Error while copying SDU payload");

  // Encode subheader.
  return sdu_enc.encode_sdu(sdu_len);
}

void dl_sch_pdu::add_ue_con_res_id(const ue_con_res_id_t& con_res_payload)
{
  lcid_dl_sch_t lcid        = lcid_dl_sch_t::UE_CON_RES_ID;
  unsigned      header_len  = 1;
  unsigned      payload_len = lcid.sizeof_ce();

  // Encode header and payload.
  encode_subheader(false, lcid_dl_sch_t::UE_CON_RES_ID, header_len, payload_len);

  // Encode UE ConRes ID.
  std::copy(con_res_payload.begin(), con_res_payload.end(), pdu.data() + byte_offset);
  byte_offset += con_res_payload.size();
}

void dl_sch_pdu::add_tag_cmd(const ta_cmd_ce_payload& ce_payload)
{
  const lcid_dl_sch_t lcid        = lcid_dl_sch_t::TA_CMD;
  const unsigned      header_len  = 1;
  const unsigned      payload_len = lcid.sizeof_ce();

  // Encode header and payload.
  encode_subheader(false, lcid_dl_sch_t::TA_CMD, header_len, payload_len);

  // Encode Timing Advance Command.
  pdu[byte_offset++] = (ce_payload.tag_id.value() & 0xc0U) | (ce_payload.ta_cmd & 0x3fU);
}

void dl_sch_pdu::add_differential_koffset(const differential_koffset_ce_payload& ce_payload)
{
  const lcid_dl_sch_t lcid        = lcid_dl_sch_t::from_elcid(elcid_dl_sch_t::DIFFERENTIAL_KOFFSET);
  const unsigned      header_len  = get_mac_ce_subheader_size(lcid);
  const unsigned      payload_len = lcid.sizeof_ce();

  // Encode header and payload.
  encode_subheader(false, lcid, header_len, payload_len);

  // The Differential Koffset field is 6 bits wide and counts slots of 15kHz SCS, as per TS 38.321, Section 6.1.3.57.
  ocudu_assert(ce_payload.koffset.count() >= 0 and ce_payload.koffset.count() <= 0x3f,
               "Invalid Differential Koffset value ({}ms)",
               ce_payload.koffset.count());
  pdu[byte_offset++] = static_cast<uint8_t>(ce_payload.koffset.count()) & 0x3fU;
}

void dl_sch_pdu::add_timing_delta(const timing_delta_ce_payload& ce_payload)
{
  ocudu_assert(ce_payload.is_valid(), "Invalid Timing Delta CE value ({} > 1199)", ce_payload.t_delta);
  const lcid_dl_sch_t lcid        = lcid_dl_sch_t::from_elcid(elcid_dl_sch_t::TIMING_DELTA);
  const unsigned      header_len  = get_mac_ce_subheader_size(lcid);
  const unsigned      payload_len = lcid.sizeof_ce();

  encode_subheader(false, lcid, header_len, payload_len);
  pdu[byte_offset++] = static_cast<uint8_t>((ce_payload.t_delta >> 3U) & 0xffU);
  pdu[byte_offset++] = static_cast<uint8_t>((ce_payload.t_delta & 0x07U) << 5U);
}

void dl_sch_pdu::add_case7_ta_offset(const case7_ta_offset_ce_payload& ce_payload)
{
  ocudu_assert(ce_payload.is_valid(), "Invalid Case-7 TA Offset CE value ({} > 1199)", ce_payload.t_offset_2);
  const lcid_dl_sch_t lcid        = lcid_dl_sch_t::from_elcid(elcid_dl_sch_t::CASE7_TA_OFFSET);
  const unsigned      header_len  = get_mac_ce_subheader_size(lcid);
  const unsigned      payload_len = lcid.sizeof_ce();

  encode_subheader(false, lcid, header_len, payload_len);
  pdu[byte_offset++] = static_cast<uint8_t>((ce_payload.t_offset_2 >> 3U) & 0xffU);
  pdu[byte_offset++] = static_cast<uint8_t>((ce_payload.t_offset_2 & 0x07U) << 5U);
}

void dl_sch_pdu::add_provided_guard_symbols(const guard_symbols_ce_payload& ce_payload)
{
  ocudu_assert(ce_payload.is_valid(), "Invalid Provided Guard Symbols CE payload");
  const lcid_dl_sch_t lcid        = lcid_dl_sch_t::from_elcid(elcid_dl_sch_t::PROVIDED_GUARD_SYMBOLS);
  const unsigned      header_len  = get_mac_ce_subheader_size(lcid);
  const unsigned      payload_len = lcid.sizeof_ce();

  encode_subheader(false, lcid, header_len, payload_len);
  pdu[byte_offset++] = static_cast<uint8_t>(((ce_payload.serving_cell_id & 0x1fU) << 2U) | (ce_payload.scs & 0x03U));
  pdu[byte_offset++] =
      static_cast<uint8_t>(((ce_payload.nmb_gs[0] & 0x07U) << 5U) | ((ce_payload.nmb_gs[1] & 0x07U) << 2U) |
                           ((ce_payload.nmb_gs[2] >> 1U) & 0x03U));
  pdu[byte_offset++] =
      static_cast<uint8_t>(((ce_payload.nmb_gs[2] & 0x01U) << 7U) | ((ce_payload.nmb_gs[3] & 0x07U) << 4U) |
                           ((ce_payload.nmb_gs[4] & 0x07U) << 1U) | ((ce_payload.nmb_gs[5] >> 2U) & 0x01U));
  pdu[byte_offset++] = static_cast<uint8_t>(((ce_payload.nmb_gs[5] & 0x03U) << 6U) |
                                            ((ce_payload.nmb_gs[6] & 0x07U) << 3U) | (ce_payload.nmb_gs[7] & 0x07U));
}

void dl_sch_pdu::add_padding(unsigned len)
{
  // 1 Byte R/LCID MAC subheader.
  unsigned header_len = 1;
  unsigned sdu_len    = len - 1;
  encode_subheader(false, lcid_dl_sch_t::PADDING, header_len, sdu_len);

  // Padding bits.
  std::fill(pdu.data() + byte_offset, pdu.data() + byte_offset + sdu_len, 0);
  byte_offset += sdu_len;
}

void dl_sch_pdu::encode_subheader(bool F_bit, lcid_dl_sch_t lcid, unsigned header_len, unsigned payload_len)
{
  pdu[byte_offset++] = ((F_bit ? 1U : 0U) << 6U) | (lcid.value() & 0x3fU);
  if (lcid.is_bh_sdu()) {
    // 4-octet (F=0) or 5-octet (F=1) R/F/LCID(33)/eLCID(2B BE)/L(1B/2B BE) subheader.
    const uint16_t elcid_be = lcid.to_elcid_2oct();
    pdu[byte_offset++]      = static_cast<uint8_t>((elcid_be >> 8U) & 0xffU);
    pdu[byte_offset++]      = static_cast<uint8_t>(elcid_be & 0xffU);
    if (header_len == MAX_MAC_BH_SDU_SUBHEADER_SIZE) {
      pdu[byte_offset++] = static_cast<uint8_t>((payload_len & 0xff00U) >> 8U);
      pdu[byte_offset++] = static_cast<uint8_t>(payload_len & 0xffU);
      return;
    }
    if (header_len == MIN_MAC_BH_SDU_SUBHEADER_SIZE) {
      pdu[byte_offset++] = static_cast<uint8_t>(payload_len & 0xffU);
      return;
    }
    report_fatal_error("Error while packing BH PDU. Unsupported header length ({})", header_len);
  }
  if (lcid.is_elcid()) {
    // 2 Byte R/LCID/eLCID MAC subheader of a fixed-sized MAC CE, as per TS 38.321, Figure 6.1.2-3. It carries no
    // L field.
    pdu[byte_offset++] = static_cast<uint8_t>(lcid.to_elcid());
    return;
  }
  if (header_len == 3) {
    // 3 Byte R/F/LCID/L MAC subheader with 16-bit L field.
    pdu[byte_offset++] = (payload_len & 0xff00U) >> 8U;
    pdu[byte_offset++] = (payload_len & 0xffU);
    return;
  }
  if (header_len == 2) {
    // 2 Byte R/F/LCID/L MAC subheader with 8-bit L field.
    pdu[byte_offset++] = payload_len & 0xffU;
    return;
  }
  if (header_len == 1) {
    // Do nothing.
    return;
  }
  report_fatal_error("Error while packing PDU. Unsupported header length ({})", header_len);
}

// /////////////////////////

class dl_sch_pdu_assembler::pdu_log_builder
{
public:
  pdu_log_builder(du_ue_index_t           ue_index_,
                  rnti_t                  rnti_,
                  units::bytes            tbs_,
                  fmt::memory_buffer&     fmtbuf_,
                  ocudulog::basic_logger& logger_) :
    ue_index(ue_index_), rnti(rnti_), tbs(tbs_), logger(logger_), fmtbuf(fmtbuf_), enabled(logger.info.enabled())
  {
    fmtbuf.clear();
  }

  void add_sdu(ext_lcid_t lcid, unsigned len)
  {
    if (not enabled) {
      return;
    }
    if (lcid != current_sdu_lcid) {
      if (current_sdu_lcid != INVALID_EXT_LCID) {
        fmt::format_to(std::back_inserter(fmtbuf),
                       "{}SDU: lcid={} nof_sdus={} total_size={}",
                       separator(),
                       current_sdu_lcid,
                       nof_sdus,
                       sum_bytes);
      }
      current_sdu_lcid = lcid;
      nof_sdus         = 1;
      sum_bytes        = units::bytes{len};
    } else {
      ++nof_sdus;
      sum_bytes += units::bytes{len};
    }
  }

  void add_conres_id(const ue_con_res_id_t& conres)
  {
    if (not enabled) {
      return;
    }
    fmt::format_to(std::back_inserter(fmtbuf), "{}CON_RES: id={:x}", separator(), fmt::join(conres, ""));
  }

  void add_ta_cmd(const ta_cmd_ce_payload& ce_payload)
  {
    if (not enabled) {
      return;
    }
    fmt::format_to(std::back_inserter(fmtbuf),
                   "{}TA_CMD: tag_id={}, ta_cmd={}",
                   separator(),
                   ce_payload.tag_id.value(),
                   ce_payload.ta_cmd);
  }

  void add_differential_koffset(const differential_koffset_ce_payload& ce_payload)
  {
    if (not enabled) {
      return;
    }
    fmt::format_to(std::back_inserter(fmtbuf), "{}DIFF_KOFFSET: koffset={}ms", separator(), ce_payload.koffset.count());
  }

  void add_timing_delta(const timing_delta_ce_payload& ce_payload)
  {
    if (not enabled) {
      return;
    }
    fmt::format_to(std::back_inserter(fmtbuf), "{}T_DELTA: t_delta={}", separator(), ce_payload.t_delta);
  }

  void add_case7_ta_offset(const case7_ta_offset_ce_payload& ce_payload)
  {
    if (not enabled) {
      return;
    }
    fmt::format_to(std::back_inserter(fmtbuf), "{}CASE7_TA_OFFSET: t_offset_2={}", separator(), ce_payload.t_offset_2);
  }

  void add_provided_guard_symbols(const guard_symbols_ce_payload& ce_payload)
  {
    if (not enabled) {
      return;
    }
    fmt::format_to(std::back_inserter(fmtbuf),
                   "{}Provided Guard Symbols: cell_id={} scs={}",
                   separator(),
                   ce_payload.serving_cell_id,
                   ce_payload.scs);
  }

  void log()
  {
    if (not enabled) {
      return;
    }

    // Log pending LCID SDUs.
    if (current_sdu_lcid != INVALID_EXT_LCID) {
      fmt::format_to(std::back_inserter(fmtbuf),
                     "{}SDU: lcid={} nof_sdus={} total_size={}",
                     separator(),
                     current_sdu_lcid,
                     nof_sdus,
                     sum_bytes);
    }

    logger.info("DL PDU: ue={} rnti={} size={}: {}", ue_index, rnti, tbs, to_c_str(fmtbuf));
  }

private:
  const char* separator() const { return fmtbuf.size() == 0 ? "" : ", "; }

  du_ue_index_t ue_index;
  rnti_t        rnti;
  units::bytes  tbs;

  ocudulog::basic_logger& logger;
  fmt::memory_buffer&     fmtbuf;
  const bool              enabled;

  ext_lcid_t   current_sdu_lcid = INVALID_EXT_LCID;
  unsigned     nof_sdus         = 0;
  units::bytes sum_bytes{0U};
};

// /////////////////////////

dl_sch_pdu_assembler::dl_sch_pdu_assembler(mac_dl_ue_repository&     ue_mng_,
                                           cell_dl_harq_buffer_pool& cell_dl_harq_buffers) :
  ue_mng(ue_mng_), harq_buffers(cell_dl_harq_buffers), logger(ocudulog::fetch_basic_logger("MAC"))
{
}

/// Buffer passed to the lower layers when HARQ allocation fails.
static const std::vector<uint8_t> zero_buffer(MAX_DL_PDU_LENGTH, 0);

/// Returns a shared_transport_block that holds a buffer filled with zeros.
static shared_transport_block make_shared_zero_buffer(size_t sz)
{
  return shared_transport_block(span<const uint8_t>(zero_buffer.data(), sz));
}

shared_transport_block dl_sch_pdu_assembler::assemble_newtx_pdu(rnti_t                rnti,
                                                                harq_id_t             h_id,
                                                                unsigned              tb_idx,
                                                                const dl_msg_tb_info& tb_info,
                                                                unsigned              tb_size_bytes)
{
  du_ue_index_t ue_idx = ue_mng.get_ue_index(rnti);
  if (ue_idx == INVALID_DU_UE_INDEX) {
    logger.error("DL rnti={} h_id={}: Failed to assemble MAC PDU. Cause: C-RNTI has no associated UE id.", rnti, h_id);
    return make_shared_zero_buffer(tb_size_bytes);
  }

  auto shared_buffer = harq_buffers.allocate_dl_harq_buffer(ue_idx, h_id);
  if (not shared_buffer or shared_buffer->get_buffer().size() < tb_size_bytes) {
    logger.warning(
        "DL ue={} rnti={} h_id={}: Failed to assemble MAC PDU. Cause: No HARQ buffers available", ue_idx, rnti, h_id);
    return make_shared_zero_buffer(tb_size_bytes);
  }
  dl_sch_pdu ue_pdu(shared_buffer->get_buffer().first(tb_size_bytes));

  pdu_log_builder pdu_logger{ue_idx, rnti, units::bytes{tb_size_bytes}, fmtbuf, logger};

  // Encode added subPDUs.
  for (const dl_msg_lc_info& sched_lch : tb_info.lc_chs_to_sched) {
    if (sched_lch.lcid.is_sdu()) {
      assemble_sdus(ue_pdu, rnti, sched_lch, pdu_logger);
    } else {
      assemble_ce(ue_pdu, rnti, sched_lch, pdu_logger);
    }
  }

  // Add Padding if required.
  unsigned current_size = ue_pdu.nof_bytes();
  if (current_size < tb_size_bytes) {
    ue_pdu.add_padding(tb_size_bytes - current_size);
  } else if (current_size > tb_size_bytes) {
    logger.error("ERROR: Allocated subPDUs exceed TB size ({} > {})", current_size, tb_size_bytes);
    return make_shared_zero_buffer(tb_size_bytes);
  }

  pdu_logger.log();

  return shared_buffer->transfer_to_buffer_view(ue_pdu.nof_bytes());
}

void dl_sch_pdu_assembler::assemble_sdus(dl_sch_pdu&           ue_pdu,
                                         rnti_t                rnti,
                                         const dl_msg_lc_info& lc_grant_info,
                                         pdu_log_builder&      pdu_logger)
{
  // Fetch RLC Bearer (legacy 0..32 or BH-RLC 320..65855).
  const ext_lcid_t    ext_lcid = lc_grant_info.lcid.to_ext_lcid();
  const bool          is_bh    = is_bh_elcid(ext_lcid);
  mac_sdu_tx_builder* bearer   = ue_mng.get_lc_sdu_builder(rnti, ext_lcid);
  ocudu_sanity_check(bearer != nullptr, "Scheduler is allocating inexistent bearers");

  const unsigned total_space =
      std::min(get_mac_sdu_required_bytes(lc_grant_info.sched_bytes, is_bh), ue_pdu.nof_empty_bytes());
  unsigned rem_bytes        = total_space;
  size_t   min_mac_sdu_size = min_mac_subhdr_and_sdu_space_required(ext_lcid);
  while (rem_bytes >= min_mac_sdu_size) {
    // Get MAC opportunity size based on the remaining bytes to encode for this LCID.
    const unsigned mac_opportunity_size = get_mac_sdu_payload_size(rem_bytes, is_bh);

    // Setup a SDU encoder.
    dl_sch_pdu::mac_sdu_encoder sdu_enc = ue_pdu.get_sdu_encoder(ext_lcid, mac_opportunity_size);
    if (not sdu_enc.valid()) {
      logger.info("ue={} rnti={} lcid={}: Insufficient MAC opportunity size={}. Remaining space in PDU={}",
                  ue_mng.get_ue_index(rnti),
                  rnti,
                  ext_lcid,
                  mac_opportunity_size,
                  rem_bytes);
      break;
    }

    // Fetch MAC Tx SDU from upper layers and write inplace, into the buffer provided by the SDU encoder.
    size_t sdu_actual_len = bearer->on_new_tx_sdu(sdu_enc.sdu_buffer());
    if (sdu_actual_len == 0) {
      // The RLC Tx window is full or the RLC buffer is empty.
      logger.debug("ue={} rnti={} lcid={}: Unable to encode MAC SDU in MAC opportunity of size={}.",
                   ue_mng.get_ue_index(rnti),
                   rnti,
                   ext_lcid,
                   mac_opportunity_size);
      break;
    }

    // Encode MAC subheader + SDU.
    size_t subh_and_sdu_size = sdu_enc.encode_sdu(sdu_actual_len);
    if (subh_and_sdu_size == 0) {
      logger.error("ue={} rnti={} lcid={}: Scheduled SDU with size={} cannot fit in scheduled DL grant",
                   ue_mng.get_ue_index(rnti),
                   rnti,
                   ext_lcid,
                   lc_grant_info.sched_bytes);
      break;
    }
    ocudu_assert(rem_bytes >= subh_and_sdu_size, "Too many bytes were packed in MAC SDU");

    // Log SDU.
    pdu_logger.add_sdu(ext_lcid, subh_and_sdu_size);

    rem_bytes -= subh_and_sdu_size;
  }

  if (rem_bytes == total_space) {
    // No SDU was encoded for this LCID.
    // Causes for failure to create MAC SDU include: RLC Tx window is full, mismatch between the logical channel buffer
    // states in the scheduler and RLC bearers, or the MAC opportunity is too small.
    if (rem_bytes < min_mac_sdu_size) {
      logger.warning("ue={} rnti={} lcid={}: Skipping MAC SDU encoding into PDU of {} bytes ({} available). Cause: "
                     "Allocated SDU size={} is too small.",
                     ue_mng.get_ue_index(rnti),
                     rnti,
                     ext_lcid,
                     ue_pdu.capacity(),
                     ue_pdu.nof_empty_bytes(),
                     lc_grant_info.sched_bytes);
    } else {
      logger.info("ue={} rnti={} lcid={}: Skipping MAC SDU encoding. Cause: RLC could not encode any SDU",
                  ue_mng.get_ue_index(rnti),
                  rnti,
                  ext_lcid);
    }
  }
}

void dl_sch_pdu_assembler::assemble_ce(dl_sch_pdu&           ue_pdu,
                                       rnti_t                rnti,
                                       const dl_msg_lc_info& subpdu,
                                       pdu_log_builder&      pdu_logger)
{
  switch (subpdu.lcid.value()) {
    case lcid_dl_sch_t::UE_CON_RES_ID: {
      ue_con_res_id_t conres = ue_mng.get_con_res_id(rnti);
      std::copy(conres.begin(), conres.end(), conres.begin());
      ue_pdu.add_ue_con_res_id(conres);
      pdu_logger.add_conres_id(conres);
    } break;
    case lcid_dl_sch_t::TA_CMD: {
      ocudu_assert(std::holds_alternative<ta_cmd_ce_payload>(subpdu.ce_payload) == true,
                   "Invalid MAC CE payload for lcid={}",
                   subpdu.lcid.value());
      const auto ce_payload = std::get<ta_cmd_ce_payload>(subpdu.ce_payload);
      ue_pdu.add_tag_cmd(ce_payload);
      pdu_logger.add_ta_cmd(ce_payload);
    } break;
    case lcid_dl_sch_t::EXT_LCID_1_OCTET: {
      // Every MAC CE identified by a one-octet eLCID shares this LCID, so the eLCID decides which one it is.
      switch (subpdu.lcid.to_elcid()) {
        case elcid_dl_sch_t::DIFFERENTIAL_KOFFSET: {
          ocudu_assert(std::holds_alternative<differential_koffset_ce_payload>(subpdu.ce_payload),
                       "Invalid MAC CE payload for elcid={}",
                       static_cast<unsigned>(subpdu.lcid.to_elcid()));
          const auto ce_payload = std::get<differential_koffset_ce_payload>(subpdu.ce_payload);
          ue_pdu.add_differential_koffset(ce_payload);
          pdu_logger.add_differential_koffset(ce_payload);
        } break;
        case elcid_dl_sch_t::TIMING_DELTA: {
          ocudu_assert(std::holds_alternative<timing_delta_ce_payload>(subpdu.ce_payload),
                       "Invalid MAC CE payload for elcid={}",
                       static_cast<unsigned>(subpdu.lcid.to_elcid()));
          const auto ce_payload = std::get<timing_delta_ce_payload>(subpdu.ce_payload);
          ue_pdu.add_timing_delta(ce_payload);
          pdu_logger.add_timing_delta(ce_payload);
        } break;
        case elcid_dl_sch_t::CASE7_TA_OFFSET: {
          ocudu_assert(std::holds_alternative<case7_ta_offset_ce_payload>(subpdu.ce_payload),
                       "Invalid MAC CE payload for elcid={}",
                       static_cast<unsigned>(subpdu.lcid.to_elcid()));
          const auto ce_payload = std::get<case7_ta_offset_ce_payload>(subpdu.ce_payload);
          ue_pdu.add_case7_ta_offset(ce_payload);
          pdu_logger.add_case7_ta_offset(ce_payload);
        } break;
        case elcid_dl_sch_t::PROVIDED_GUARD_SYMBOLS: {
          ocudu_assert(std::holds_alternative<guard_symbols_ce_payload>(subpdu.ce_payload),
                       "Invalid MAC CE payload for elcid={}",
                       static_cast<unsigned>(subpdu.lcid.to_elcid()));
          const auto ce_payload = std::get<guard_symbols_ce_payload>(subpdu.ce_payload);
          ue_pdu.add_provided_guard_symbols(ce_payload);
          pdu_logger.add_provided_guard_symbols(ce_payload);
        } break;
        default:
          report_fatal_error("Invalid MAC CE elcid={}", static_cast<unsigned>(subpdu.lcid.to_elcid()));
      }
    } break;
    default:
      report_fatal_error("Invalid MAC CE lcid={}", subpdu.lcid);
  }
}

shared_transport_block
dl_sch_pdu_assembler::assemble_retx_pdu(rnti_t rnti, harq_id_t h_id, unsigned tb_idx, unsigned tbs_bytes)
{
  du_ue_index_t ue_idx = ue_mng.get_ue_index(rnti);
  if (ue_idx == INVALID_DU_UE_INDEX) {
    logger.error("DL rnti={} h_id={}: Failed to assemble MAC PDU. Cause: C-RNTI has no associated UE id.", rnti, h_id);
    return make_shared_zero_buffer(tbs_bytes);
  }

  auto shared_buffer = harq_buffers.allocate_dl_harq_buffer(ue_idx, h_id);
  if (not shared_buffer or shared_buffer->get_buffer().size() < tbs_bytes) {
    logger.warning("DL ue={} rnti={} h_id={}: Failed to assemble MAC PDU. Cause: No HARQ buffers available",
                   ue_mng.get_ue_index(rnti),
                   rnti,
                   h_id);
    return make_shared_zero_buffer(tbs_bytes);
  }

  return shared_buffer->transfer_to_buffer_view(tbs_bytes);
}
