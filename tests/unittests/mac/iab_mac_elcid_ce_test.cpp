// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "lib/mac/mac_ctrl/mac_controller.h"
#include "lib/mac/mac_dl/cell_dl_harq_buffer_pool.h"
#include "lib/mac/mac_dl/dl_sch_pdu_assembler.h"
#include "lib/mac/mac_ul/mac_ul_sch_pdu.h"
#include "lib/mac/mac_ul/mac_ul_ue_manager.h"
#include "lib/mac/mac_ul/ul_bsr.h"
#include "lib/mac/rnti_manager.h"
#include "lib/mac/mac_sched/ocudu_scheduler_adapter.h"
#include "lib/mac/rnti_manager.h"
#include "mac_ctrl_test_dummies.h"
#include "mac_test_helpers.h"
#include "tests/test_doubles/mac/dummy_mac_metrics_notifier.h"
#include "tests/test_doubles/scheduler/dummy_scheduler_ue_metric_notifier.h"
#include "tests/test_doubles/scheduler/scheduler_config_helper.h"
#include "ocudu/scheduler/config/scheduler_expert_config_factory.h"
#include "ocudu/ran/pdsch/pdsch_constants.h"
#include "ocudu/support/async/eager_async_task.h"
#include "ocudu/support/executors/manual_task_worker.h"
#include "ocudu/du/du_high/du_high_clock_controller.h"
#include "ocudu/mac/iab_mac_ce.h"
#include "ocudu/mac/mac_pdu_format.h"
#include "ocudu/ran/logical_channel/lcid_dl_sch.h"
#include "ocudu/ran/logical_channel/lcid_ul_sch.h"
#include "ocudu/support/async/async_test_utils.h"
#include "ocudu/support/executors/manual_task_worker.h"
#include <gtest/gtest.h>
#include <iomanip>
#include <sstream>
#include <string>
#include <vector>

using namespace ocudu;

namespace {

byte_buffer hex_to_byte_buffer(const std::string& hex)
{
  report_fatal_error_if_not(hex.size() % 2 == 0, "Hex string length must be even");
  byte_buffer buf;
  for (size_t i = 0; i < hex.size(); i += 2) {
    uint8_t byte = static_cast<uint8_t>(std::stoul(hex.substr(i, 2), nullptr, 16));
    report_fatal_error_if_not(buf.append(byte), "Failed to append byte");
  }
  return buf;
}

std::string bytes_to_hex(span<const uint8_t> data)
{
  std::ostringstream oss;
  for (uint8_t b : data) {
    oss << std::hex << std::nouppercase << std::setw(2) << std::setfill('0') << static_cast<unsigned>(b);
  }
  return oss.str();
}

class dummy_sdu_tx_builder final : public mac_sdu_tx_builder
{
public:
  explicit dummy_sdu_tx_builder(std::vector<uint8_t> payload_) : payload(std::move(payload_)) {}

  size_t on_new_tx_sdu(span<uint8_t> mac_sdu_buf) override
  {
    const size_t n = std::min(mac_sdu_buf.size(), payload.size());
    std::copy_n(payload.begin(), n, mac_sdu_buf.begin());
    return n;
  }

  rlc_buffer_state on_buffer_state_update() override { return rlc_buffer_state{static_cast<unsigned>(payload.size())}; }

private:
  std::vector<uint8_t> payload;
};

class dummy_sdu_rx_notifier final : public mac_sdu_rx_notifier
{
public:
  void   on_new_sdu(byte_buffer_slice sdu) override { received_len += sdu.length(); }
  size_t received_len = 0;
};

class spy_mac_ul_configurator final : public mac_ul_configurator
{
public:
  std::vector<mac_bh_logical_channel_config> last_bh_added;
  std::vector<ext_lcid_t>                    last_bh_removed;

  async_task<bool> add_ue(const mac_ue_create_request& msg) override { return launch_no_op_task(true); }
  async_task<bool> addmod_bearers(du_ue_index_t ue_index, const std::vector<mac_logical_channel_config>&) override
  {
    return launch_no_op_task(true);
  }
  async_task<bool> remove_bearers(du_ue_index_t, span<const lcid_t>) override { return launch_no_op_task(true); }
  async_task<bool> addmod_bh_bearers(du_ue_index_t, const std::vector<mac_bh_logical_channel_config>& chs) override
  {
    last_bh_added.assign(chs.begin(), chs.end());
    return launch_no_op_task(true);
  }
  async_task<bool> remove_bh_bearers(du_ue_index_t, span<const ext_lcid_t> lcids) override
  {
    last_bh_removed.assign(lcids.begin(), lcids.end());
    return launch_no_op_task(true);
  }
  async_task<void> remove_ue(const mac_ue_delete_request&) override { return launch_no_op_task(); }
  bool             flush_ul_ccch_msg(du_ue_index_t, du_cell_index_t, slot_point, byte_buffer, msg3_mac_ce_list) override
  {
    return true;
  }
  void handle_ue_config_applied(du_ue_index_t) override {}
};

class spy_mac_dl_configurator final : public mac_dl_configurator
{
public:
  std::vector<mac_bh_logical_channel_config>              last_bh_added;
  std::vector<ext_lcid_t>                                 last_bh_removed;
  std::vector<std::unique_ptr<mac_cell_dummy_controller>> cell_ctrls;
  test_helpers::dummy_mac_sfn_time_mapper                 sfn_time_mapper;

  async_task<bool> add_ue(const mac_ue_create_request&) override { return launch_no_op_task(true); }
  async_task<void> remove_ue(const mac_ue_delete_request&) override { return launch_no_op_task(); }
  async_task<bool> addmod_bearers(du_ue_index_t, du_cell_index_t, span<const mac_logical_channel_config>) override
  {
    return launch_no_op_task(true);
  }
  async_task<bool> remove_bearers(du_ue_index_t, du_cell_index_t, span<const lcid_t>) override
  {
    return launch_no_op_task(true);
  }
  async_task<bool>
  addmod_bh_bearers(du_ue_index_t, du_cell_index_t, span<const mac_bh_logical_channel_config> chs) override
  {
    last_bh_added.assign(chs.begin(), chs.end());
    return launch_no_op_task(true);
  }
  async_task<bool> remove_bh_bearers(du_ue_index_t, du_cell_index_t, span<const ext_lcid_t> lcids) override
  {
    last_bh_removed.assign(lcids.begin(), lcids.end());
    return launch_no_op_task(true);
  }
  mac_dl_cell_controller& add_cell(const mac_cell_creation_request&, mac_cell_config_dependencies) override
  {
    cell_ctrls.push_back(std::make_unique<mac_cell_dummy_controller>());
    return *cell_ctrls.back();
  }
  void                      remove_cell(du_cell_index_t) override {}
  mac_subframe_time_mapper& get_subframe_time_mapper() override { return sfn_time_mapper; }
};

} // namespace

TEST(iab_mac_elcid_test, lcid_dl_and_ul_sch_equality_and_bh_range)
{
  const lcid_dl_sch_t bh_min = lcid_dl_sch_t::from_bh_lcid(ext_lcid_t{MIN_BH_EXT_LCID});
  const lcid_dl_sch_t bh_max = lcid_dl_sch_t::from_bh_lcid(ext_lcid_t{MAX_BH_EXT_LCID});
  EXPECT_TRUE(bh_min.is_bh_sdu());
  EXPECT_TRUE(bh_min.is_sdu());
  EXPECT_FALSE(bh_min.is_ce());
  EXPECT_EQ(bh_min.to_ext_lcid(), ext_lcid_t{320});
  EXPECT_EQ(bh_max.to_ext_lcid(), ext_lcid_t{65855});
  EXPECT_NE(bh_min, bh_max);
  EXPECT_NE(lcid_dl_sch_t::from_bh_lcid(ext_lcid_t{321}), lcid_dl_sch_t{lcid_dl_sch_t::EXT_LCID_2_OCTET});
  EXPECT_NE(bh_min, lcid_dl_sch_t{lcid_dl_sch_t::TA_CMD});

  const lcid_ul_sch_t ul_bh_min = lcid_ul_sch_t::from_bh_lcid(ext_lcid_t{320});
  const lcid_ul_sch_t ul_bh_max = lcid_ul_sch_t::from_bh_lcid(ext_lcid_t{65855});
  EXPECT_TRUE(ul_bh_min.is_bh_sdu());
  EXPECT_TRUE(ul_bh_min.is_sdu());
  EXPECT_EQ(ul_bh_min.to_ext_lcid(), ext_lcid_t{320});
  EXPECT_EQ(ul_bh_max.to_ext_lcid(), ext_lcid_t{65855});
  EXPECT_NE(ul_bh_min, ul_bh_max);

  // UL-SCH fixed vs variable length eLCID MAC CEs (TS 38.321 Table 6.2.1-2b).
  EXPECT_TRUE(lcid_ul_sch_t::from_elcid(elcid_ul_sch_t::PREEMPTIVE_BSR).is_var_len_ce());
  EXPECT_TRUE(lcid_ul_sch_t::from_elcid(elcid_ul_sch_t::EXTENDED_LONG_BSR).is_var_len_ce());
  EXPECT_TRUE(lcid_ul_sch_t::from_elcid(elcid_ul_sch_t::EXTENDED_LONG_TRUNC_BSR).is_var_len_ce());
  EXPECT_TRUE(lcid_ul_sch_t::from_elcid(elcid_ul_sch_t::EXTENDED_PREEMPTIVE_BSR).is_var_len_ce());
  EXPECT_FALSE(lcid_ul_sch_t::from_elcid(elcid_ul_sch_t::DESIRED_GUARD_SYMBOLS).is_var_len_ce());
  EXPECT_FALSE(lcid_ul_sch_t::from_elcid(elcid_ul_sch_t::EXTENDED_SHORT_BSR).is_var_len_ce());
  EXPECT_FALSE(lcid_ul_sch_t::from_elcid(elcid_ul_sch_t::EXTENDED_SHORT_TRUNC_BSR).is_var_len_ce());
  EXPECT_EQ(lcid_ul_sch_t::from_elcid(elcid_ul_sch_t::DESIRED_GUARD_SYMBOLS).sizeof_ce(), 4U);
  EXPECT_EQ(lcid_ul_sch_t::from_elcid(elcid_ul_sch_t::EXTENDED_SHORT_BSR).sizeof_ce(), 2U);
  EXPECT_EQ(lcid_ul_sch_t::from_elcid(elcid_ul_sch_t::EXTENDED_SHORT_TRUNC_BSR).sizeof_ce(), 2U);
}

TEST(iab_mac_elcid_test, golden_vectors_bh_sdu_pack_and_unpack)
{
  // Vector 1: bh_sdu_min_elcid_f0 -> "21000004deadbeef"
  {
    std::vector<uint8_t>       buf(64);
    dl_sch_pdu                 pdu(buf);
    const std::vector<uint8_t> payload{0xde, 0xad, 0xbe, 0xef};
    ASSERT_EQ(pdu.add_sdu(ext_lcid_t{320}, span<const uint8_t>{payload}), 8U);
    EXPECT_EQ(bytes_to_hex(pdu.get()), "21000004deadbeef");

    mac_ul_sch_subpdu subpdu;
    byte_buffer       wire = hex_to_byte_buffer("21000004deadbeef");
    ASSERT_TRUE(subpdu.unpack(wire));
    EXPECT_TRUE(subpdu.lcid().is_bh_sdu());
    EXPECT_EQ(subpdu.lcid().to_ext_lcid(), ext_lcid_t{320});
    EXPECT_EQ(subpdu.sdu_length(), 4U);
    EXPECT_EQ(subpdu.total_length(), 8U);
  }

  // Vector 2: bh_sdu_max_elcid_f1 -> "61ffff012c" + 300x"aa"
  {
    std::vector<uint8_t>       buf(512);
    dl_sch_pdu                 pdu(buf);
    const std::vector<uint8_t> payload(300, 0xaa);
    ASSERT_EQ(pdu.add_sdu(ext_lcid_t{65855}, span<const uint8_t>{payload}), 305U);
    std::string expected_hex = "61ffff012c" + std::string(600, 'a');
    EXPECT_EQ(bytes_to_hex(pdu.get()), expected_hex);

    mac_ul_sch_subpdu subpdu;
    byte_buffer       wire = hex_to_byte_buffer(expected_hex);
    ASSERT_TRUE(subpdu.unpack(wire));
    EXPECT_TRUE(subpdu.lcid().is_bh_sdu());
    EXPECT_EQ(subpdu.lcid().to_ext_lcid(), ext_lcid_t{65855});
    EXPECT_EQ(subpdu.sdu_length(), 300U);
    EXPECT_EQ(subpdu.total_length(), 305U);
  }

  // Vector 3: bh_sdu_mid_elcid_f0_255 -> "2102a8ff" + 255x"55"
  {
    std::vector<uint8_t>       buf(512);
    dl_sch_pdu                 pdu(buf);
    const std::vector<uint8_t> payload(255, 0x55);
    ASSERT_EQ(pdu.add_sdu(ext_lcid_t{1000}, span<const uint8_t>{payload}), 259U);
    std::string expected_hex = "2102a8ff" + std::string(510, '5');
    EXPECT_EQ(bytes_to_hex(pdu.get()), expected_hex);

    mac_ul_sch_subpdu subpdu;
    byte_buffer       wire = hex_to_byte_buffer(expected_hex);
    ASSERT_TRUE(subpdu.unpack(wire));
    EXPECT_TRUE(subpdu.lcid().is_bh_sdu());
    EXPECT_EQ(subpdu.lcid().to_ext_lcid(), ext_lcid_t{1000});
    EXPECT_EQ(subpdu.sdu_length(), 255U);
    EXPECT_EQ(subpdu.total_length(), 259U);
  }
}

TEST(iab_mac_elcid_test, golden_vectors_dl_mac_ces)
{
  // Vector 4: dl_ce_timing_delta_0 -> "22ff0000"
  {
    std::vector<uint8_t> buf(32);
    dl_sch_pdu           pdu(buf);
    pdu.add_timing_delta(timing_delta_ce_payload{0});
    EXPECT_EQ(bytes_to_hex(pdu.get()), "22ff0000");

    auto dec = decode_timing_delta_ce(byte_buffer::create({0x00, 0x00}).value());
    ASSERT_TRUE(dec.has_value());
    EXPECT_EQ(dec->t_delta, 0U);
  }

  // Vector 5: dl_ce_timing_delta_1199 -> "22ff95e0"
  {
    std::vector<uint8_t> buf(32);
    dl_sch_pdu           pdu(buf);
    pdu.add_timing_delta(timing_delta_ce_payload{1199});
    EXPECT_EQ(bytes_to_hex(pdu.get()), "22ff95e0");

    auto dec = decode_timing_delta_ce(byte_buffer::create({0x95, 0xe0}).value());
    ASSERT_TRUE(dec.has_value());
    EXPECT_EQ(dec->t_delta, 1199U);
  }

  // Vector 6: dl_ce_provided_guard_symbols -> "22fe1529c053"
  {
    std::vector<uint8_t>     buf(32);
    dl_sch_pdu               pdu(buf);
    guard_symbols_ce_payload gs{};
    gs.serving_cell_id = 5;
    gs.scs             = 1;
    gs.nmb_gs          = {1, 2, 3, 4, 0, 1, 2, 3};
    pdu.add_provided_guard_symbols(gs);
    EXPECT_EQ(bytes_to_hex(pdu.get()), "22fe1529c053");

    auto dec = decode_guard_symbols_ce(byte_buffer::create({0x15, 0x29, 0xc0, 0x53}).value());
    ASSERT_TRUE(dec.has_value());
    EXPECT_EQ(*dec, gs);
  }
}

TEST(iab_mac_elcid_test, golden_vectors_ul_mac_ces_and_bsrs)
{
  // Vector 7: ul_ce_desired_guard_symbols -> "22fe1529c053"
  {
    mac_ul_sch_subpdu subpdu;
    byte_buffer       wire = hex_to_byte_buffer("22fe1529c053");
    ASSERT_TRUE(subpdu.unpack(wire));
    EXPECT_TRUE(subpdu.lcid().is_ce());
    EXPECT_TRUE(subpdu.lcid().is_elcid_1oct());
    EXPECT_EQ(subpdu.lcid().to_elcid(), elcid_ul_sch_t::DESIRED_GUARD_SYMBOLS);
    EXPECT_EQ(subpdu.sdu_length(), 4U);

    auto dec = decode_guard_symbols_ce(subpdu.payload());
    ASSERT_TRUE(dec.has_value());
    EXPECT_EQ(dec->serving_cell_id, 5U);
    EXPECT_EQ(dec->scs, 1U);
    EXPECT_EQ(dec->nmb_gs, (std::array<uint8_t, 8>{1, 2, 3, 4, 0, 1, 2, 3}));
  }

  // Vector 8: ul_ce_preemptive_bsr_lcg_1_5 -> "22ff03222a80" (actually bitmap LCG0=0, LCG1=1, LCG5=1 -> 0x22)
  // Wait: TS 38.321 §6.1.3.26 oct1 bitmap has bits 0..7 in LSB..MSB (LCG0=bit0, LCG1=bit1, LCG5=bit5 -> 0x22),
  // preceded by subheader 0x22 0xff and length L=0x03 -> "22ff03222a80".
  {
    mac_ul_sch_subpdu subpdu;
    byte_buffer       wire = hex_to_byte_buffer("22ff03222a80");
    ASSERT_TRUE(subpdu.unpack(wire));
    EXPECT_EQ(subpdu.lcid().to_elcid(), elcid_ul_sch_t::PREEMPTIVE_BSR);
    EXPECT_EQ(subpdu.sdu_length(), 3U);

    auto lbsr = decode_preemptive_bsr(subpdu.payload());
    ASSERT_TRUE(lbsr.has_value());
    ASSERT_EQ(lbsr->list.size(), 2U);
    EXPECT_EQ(lbsr->list[0].lcg_id, uint_to_lcg_id(1));
    EXPECT_EQ(lbsr->list[0].buffer_size, 42U);
    EXPECT_EQ(lbsr->list[1].lcg_id, uint_to_lcg_id(5));
    EXPECT_EQ(lbsr->list[1].buffer_size, 128U);
  }

  // Vector 9: ul_ce_ext_long_bsr_lcg_200 -> "22f821" + 25x"00" + "01" + 6x"00" + "63"
  {
    const std::string hex = "22f821" + std::string(50, '0') + "01" + std::string(12, '0') + "63";
    mac_ul_sch_subpdu subpdu;
    byte_buffer       wire = hex_to_byte_buffer(hex);
    ASSERT_TRUE(subpdu.unpack(wire));
    EXPECT_EQ(subpdu.lcid().to_elcid(), elcid_ul_sch_t::EXTENDED_LONG_BSR);
    EXPECT_EQ(subpdu.sdu_length(), 33U);

    auto ext_lbsr = decode_ext_lbsr(bsr_format::EXTENDED_LONG_BSR, subpdu.payload());
    ASSERT_TRUE(ext_lbsr.has_value());
    ASSERT_EQ(ext_lbsr->size(), 1U);
    EXPECT_EQ((*ext_lbsr)[0].lcg_id, ext_lcg_id_t{200});
    EXPECT_EQ((*ext_lbsr)[0].buffer_size, 99U);
  }

  // Vector 10: ul_ce_ext_preemptive_bsr_256_f1 -> "62f90120" + 32x"ff" + 256x"10"
  {
    // Build exact 256 x "10" string cleanly.
    std::string hex2;
    hex2.reserve(8 + 64 + 512);
    hex2 += "62f90120";
    hex2 += std::string(64, 'f');
    for (unsigned i = 0; i < 256; ++i) {
      hex2 += "10";
    }
    mac_ul_sch_subpdu subpdu;
    byte_buffer       wire = hex_to_byte_buffer(hex2);
    ASSERT_TRUE(subpdu.unpack(wire));
    EXPECT_EQ(subpdu.lcid().to_elcid(), elcid_ul_sch_t::EXTENDED_PREEMPTIVE_BSR);
    EXPECT_EQ(subpdu.sdu_length(), 288U);

    auto ext_lbsr = decode_ext_lbsr(bsr_format::EXTENDED_PREEMPTIVE_BSR, subpdu.payload());
    ASSERT_TRUE(ext_lbsr.has_value());
    ASSERT_EQ(ext_lbsr->size(), 256U);
    EXPECT_EQ((*ext_lbsr)[0].lcg_id, ext_lcg_id_t{0});
    EXPECT_EQ((*ext_lbsr)[0].buffer_size, 0x10U);
    EXPECT_EQ((*ext_lbsr)[255].lcg_id, ext_lcg_id_t{255});
    EXPECT_EQ((*ext_lbsr)[255].buffer_size, 0x10U);
  }
}

TEST(iab_mac_elcid_test, golden_vectors_malformed_and_ext_short_bsr_rejection)
{
  // Truncated / L=0 / overrun BH SDU subheaders must be rejected cleanly by unpack().
  for (const char* bad_sdu_hex : {"2100", "61ffff01", "21000000", "21000005aabb"}) {
    mac_ul_sch_subpdu subpdu;
    byte_buffer       wire = hex_to_byte_buffer(bad_sdu_hex);
    EXPECT_FALSE(subpdu.unpack(wire)) << "Expected unpack failure for " << bad_sdu_hex;
  }

  // Out-of-range T_delta (>1199) and Guard Symbols NmbGS1 > 4 ("22fe00a00000" Provided, "22fe00e00000" Desired).
  EXPECT_FALSE(decode_timing_delta_ce(hex_to_byte_buffer("f000")).has_value());
  {
    mac_ul_sch_subpdu subpdu;
    ASSERT_TRUE(subpdu.unpack(hex_to_byte_buffer("22fe00a00000")));
    EXPECT_FALSE(decode_guard_symbols_ce(subpdu.payload()).has_value());
  }
  {
    mac_ul_sch_subpdu subpdu;
    ASSERT_TRUE(subpdu.unpack(hex_to_byte_buffer("22fe00e00000")));
    EXPECT_FALSE(decode_guard_symbols_ce(subpdu.payload()).has_value());
  }

  // Pre-emptive BSR bitmap/length mismatch ("22ff01ff").
  {
    mac_ul_sch_subpdu subpdu;
    ASSERT_TRUE(subpdu.unpack(hex_to_byte_buffer("22ff01ff")));
    EXPECT_FALSE(decode_preemptive_bsr(subpdu.payload()).has_value());
  }

  // Extended Long BSR invalid length L < 32 ("22f81f" + 31*00) or L mismatch ("22f821" + 32*00 + "00").
  {
    mac_ul_sch_subpdu subpdu;
    ASSERT_TRUE(subpdu.unpack(hex_to_byte_buffer("22f81f" + std::string(62, '0'))));
    EXPECT_FALSE(decode_ext_lbsr(bsr_format::EXTENDED_LONG_BSR, subpdu.payload()).has_value());
  }
  {
    mac_ul_sch_subpdu subpdu;
    ASSERT_TRUE(subpdu.unpack(hex_to_byte_buffer("22f821" + std::string(64, '0') + "00")));
    EXPECT_FALSE(decode_ext_lbsr(bsr_format::EXTENDED_LONG_BSR, subpdu.payload()).has_value());
  }

  // Extended Pre-emptive BSR overrun ("62f90101" + 32*ff + "10": L=257 exceeds 33-byte payload, rejected by unpack).
  {
    mac_ul_sch_subpdu subpdu;
    EXPECT_FALSE(subpdu.unpack(hex_to_byte_buffer("62f90101" + std::string(64, 'f') + "10")));
  }

  // Fixed 2-byte Extended Short BSR ("22f7052a") must unpack cleanly and never be treated as a 32-byte bitmap.
  {
    mac_ul_sch_subpdu subpdu;
    ASSERT_TRUE(subpdu.unpack(hex_to_byte_buffer("22f7052a")));
    EXPECT_EQ(subpdu.lcid().to_elcid(), elcid_ul_sch_t::EXTENDED_SHORT_BSR);
    EXPECT_EQ(subpdu.sdu_length(), 2U);
    EXPECT_EQ(subpdu.total_length(), 4U);
    EXPECT_FALSE(decode_ext_lbsr(bsr_format::EXTENDED_LONG_BSR, subpdu.payload()).has_value());
  }
}

TEST(iab_mac_elcid_test, dl_sch_pdu_assembler_bh_sdu_and_mac_ce_end_to_end)
{
  ocudulog::init();
  auto rnti_table = std::make_unique<du_rnti_table>();
  auto ue_mng     = std::make_unique<mac_dl_ue_repository>(*rnti_table);
  auto harqs      = std::make_unique<cell_dl_harq_buffer_pool>(
      MAX_NOF_PRBS, pdsch_constants::MAX_NOF_LAYERS_PER_CODEWORD, MAX_NOF_HARQS * 4, 4);
  auto assembler = std::make_unique<dl_sch_pdu_assembler>(*ue_mng, *harqs);

  dummy_sdu_tx_builder bh_builder_min({0xde, 0xad, 0xbe, 0xef});
  dummy_sdu_tx_builder bh_builder_max(std::vector<uint8_t>(300, 0xaa));

  mac_ue_create_request req = test_helpers::make_default_ue_creation_request();
  req.bh_bearers.push_back(mac_bh_logical_channel_config{ext_lcid_t{320}, nullptr, &bh_builder_min});
  req.bh_bearers.push_back(mac_bh_logical_channel_config{ext_lcid_t{65855}, nullptr, &bh_builder_max});
  rnti_table->add_ue(req.crnti, req.ue_index);
  harqs->allocate_ue_buffers(req.ue_index, MAX_NOF_HARQS);
  ue_mng->add_ue(mac_dl_ue_context{req});

  ASSERT_TRUE(ue_mng->contains_lcid(req.crnti, ext_lcid_t{320}));
  ASSERT_TRUE(ue_mng->contains_lcid(req.crnti, ext_lcid_t{65855}));
  EXPECT_EQ(ue_mng->get_lc_sdu_builder(req.crnti, ext_lcid_t{320}), &bh_builder_min);

  dl_msg_tb_info tb_info;
  tb_info.lc_chs_to_sched.push_back(
      dl_msg_lc_info{lcid_dl_sch_t::from_elcid(elcid_dl_sch_t::TIMING_DELTA), 2, timing_delta_ce_payload{1199}});
  tb_info.lc_chs_to_sched.push_back(dl_msg_lc_info{lcid_dl_sch_t::from_bh_lcid(ext_lcid_t{320}), 4});
  tb_info.lc_chs_to_sched.push_back(dl_msg_lc_info{lcid_dl_sch_t::from_bh_lcid(ext_lcid_t{65855}), 300});

  const unsigned    tb_size      = 4 + 8 + 305;
  auto              result       = assembler->assemble_newtx_pdu(req.crnti, to_harq_id(0), 0, tb_info, tb_size);
  const std::string expected_hex = "22ff95e0" + std::string("21000004deadbeef") + "61ffff012c" + std::string(600, 'a');
  EXPECT_EQ(bytes_to_hex(result.get_buffer()), expected_hex);
}

TEST(iab_mac_elcid_test, case7_ta_offset_ce_encode_decode_and_assemble)
{
  EXPECT_EQ(static_cast<unsigned>(elcid_dl_sch_t::CASE7_TA_OFFSET), 242U);
  EXPECT_EQ(sizeof_elcid_ce(elcid_dl_sch_t::CASE7_TA_OFFSET), 2U);

  std::array<uint8_t, 2> buf{};
  case7_ta_offset_ce_payload ce{1199};
  EXPECT_EQ(encode_case7_ta_offset_ce(ce, buf), 2U);
  EXPECT_EQ(buf[0], 0x95U);
  EXPECT_EQ(buf[1], 0xe0U);

  byte_buffer bb;
  ASSERT_TRUE(bb.append(buf));
  auto decoded = decode_case7_ta_offset_ce(bb);
  ASSERT_TRUE(decoded.has_value());
  EXPECT_EQ(decoded->t_offset_2, 1199U);

  case7_ta_offset_ce_payload invalid{1200};
  EXPECT_FALSE(invalid.is_valid());
  EXPECT_EQ(encode_case7_ta_offset_ce(invalid, buf), 0U);
  std::array<uint8_t, 2> bad_bytes{static_cast<uint8_t>(1200 >> 3U), static_cast<uint8_t>((1200 & 0x07U) << 5U)};
  byte_buffer            bad_bb;
  ASSERT_TRUE(bad_bb.append(bad_bytes));
  EXPECT_FALSE(decode_case7_ta_offset_ce(bad_bb).has_value());

  // Negative vector 0xf000 (codepoint value 1920 > 1199) matching mac_elcid_ces.json ("22f2f000").
  std::array<uint8_t, 2> neg_bytes{0xf0U, 0x00U};
  byte_buffer            neg_bb;
  ASSERT_TRUE(neg_bb.append(neg_bytes));
  EXPECT_FALSE(decode_case7_ta_offset_ce(neg_bb).has_value());

  du_rnti_table         rnti_table;
  auto                  ue_mng = std::make_unique<mac_dl_ue_repository>(rnti_table);
  auto                  harqs  = std::make_unique<cell_dl_harq_buffer_pool>(
      MAX_NOF_PRBS, pdsch_constants::MAX_NOF_LAYERS_PER_CODEWORD, MAX_NOF_HARQS * 16U, 16U);
  auto                  assembler = std::make_unique<dl_sch_pdu_assembler>(*ue_mng, *harqs);
  mac_ue_create_request req       = test_helpers::make_default_ue_creation_request();
  req.ue_index                    = to_du_ue_index(0);
  rnti_table.add_ue(req.crnti, req.ue_index);
  harqs->allocate_ue_buffers(req.ue_index, MAX_NOF_HARQS);
  ue_mng->add_ue(mac_dl_ue_context{req});

  const lcid_dl_sch_t c7_lcid = lcid_dl_sch_t::from_elcid(elcid_dl_sch_t::CASE7_TA_OFFSET);
  {
    dl_msg_tb_info tb_info;
    tb_info.lc_chs_to_sched.push_back(dl_msg_lc_info{c7_lcid, 4U, case7_ta_offset_ce_payload{0}});
    auto res0 = assembler->assemble_newtx_pdu(req.crnti, to_harq_id(0), 0, tb_info, 4U);
    EXPECT_EQ(bytes_to_hex(res0.get_buffer()), "22f20000");
  }
  {
    dl_msg_tb_info tb_info;
    tb_info.lc_chs_to_sched.push_back(dl_msg_lc_info{c7_lcid, 4U, case7_ta_offset_ce_payload{552}});
    auto res552 = assembler->assemble_newtx_pdu(req.crnti, to_harq_id(0), 0, tb_info, 4U);
    EXPECT_EQ(bytes_to_hex(res552.get_buffer()), "22f24500");
  }
  {
    dl_msg_tb_info tb_info;
    tb_info.lc_chs_to_sched.push_back(dl_msg_lc_info{c7_lcid, 4U, case7_ta_offset_ce_payload{1199}});
    auto result = assembler->assemble_newtx_pdu(req.crnti, to_harq_id(0), 0, tb_info, 4U);
    EXPECT_EQ(bytes_to_hex(result.get_buffer()), "22f295e0");
  }
}

TEST(iab_mac_elcid_test, mac_controller_forwards_bh_reconfig_and_ul_manager_tracks_bh_bearers)
{
  ocudulog::init();
  manual_task_worker                       worker{128};
  dummy_ue_executor_mapper                 ul_exec_mapper{worker};
  dummy_dl_executor_mapper                 dl_exec_mapper{&worker};
  dummy_mac_event_indicator                du_mng_notifier;
  timer_manager                            timers;
  test_helpers::dummy_mac_clock_controller clock_ctrl{timers};
  mac_scheduler_dummy_adapter              sched_cfg_adapter;
  dummy_mac_metrics_notifier               mac_notifier;
  mac_control_config                       maccfg{du_mng_notifier,
                            worker,
                            clock_ctrl,
                            mac_control_config::metrics_config{std::chrono::milliseconds{1000}, mac_notifier}};
  spy_mac_ul_configurator                  ul_unit;
  spy_mac_dl_configurator                  dl_unit;
  auto                                     rnti_table = std::make_unique<rnti_manager>();
  auto mac_ctrl = std::make_unique<mac_controller>(maccfg, ul_unit, dl_unit, *rnti_table, sched_cfg_adapter);

  auto&  ctrl_cfg = static_cast<mac_ctrl_configurator&>(*mac_ctrl);
  rnti_t ue_crnti = ctrl_cfg.add_ue(to_du_ue_index(0), to_du_cell_index(0), rnti_t::INVALID_RNTI);
  ASSERT_NE(ue_crnti, rnti_t::INVALID_RNTI);

  dummy_sdu_rx_notifier rx_notif;
  dummy_sdu_tx_builder  tx_builder({0x01, 0x02});

  mac_ue_reconfiguration_request reconf{};
  reconf.ue_index    = to_du_ue_index(0);
  reconf.pcell_index = to_du_cell_index(0);
  reconf.crnti       = ue_crnti;
  reconf.bh_bearers_to_addmod.push_back(mac_bh_logical_channel_config{ext_lcid_t{320}, &rx_notif, &tx_builder});
  reconf.bh_bearers_to_rem.push_back(ext_lcid_t{400});

  auto                                                t_reconf = mac_ctrl->handle_ue_reconfiguration_request(reconf);
  lazy_task_launcher<mac_ue_reconfiguration_response> launcher_reconf(t_reconf);
  while (worker.run_pending_tasks()) {
  }
  ASSERT_TRUE(t_reconf.ready());
  EXPECT_TRUE(t_reconf.get().result);
  ASSERT_EQ(ul_unit.last_bh_added.size(), 1U);
  EXPECT_EQ(ul_unit.last_bh_added[0].lcid, ext_lcid_t{320});
  ASSERT_EQ(ul_unit.last_bh_removed.size(), 1U);
  EXPECT_EQ(ul_unit.last_bh_removed[0], ext_lcid_t{400});
  ASSERT_EQ(dl_unit.last_bh_added.size(), 1U);
  EXPECT_EQ(dl_unit.last_bh_added[0].lcid, ext_lcid_t{320});
  ASSERT_EQ(dl_unit.last_bh_removed.size(), 1U);
  EXPECT_EQ(dl_unit.last_bh_removed[0], ext_lcid_t{400});

  // Verify mac_ul_ue_manager stores/removes BH UL bearers cleanly.
  auto                  ul_rnti_table = std::make_unique<du_rnti_table>();
  auto                  ul_mng        = std::make_unique<mac_ul_ue_manager>(*ul_rnti_table);
  mac_ue_create_request ul_req        = test_helpers::make_default_ue_creation_request();
  ul_req.bh_bearers.push_back(mac_bh_logical_channel_config{ext_lcid_t{65855}, &rx_notif, nullptr});
  ASSERT_TRUE(ul_mng->add_ue(ul_req));
  auto* u_ctx = ul_mng->find_ue(ul_req.ue_index);
  ASSERT_NE(u_ctx, nullptr);
  EXPECT_TRUE(u_ctx->bh_ul_bearers.contains(65855U));
  EXPECT_EQ(u_ctx->bh_ul_bearers[65855U], &rx_notif);
  ASSERT_TRUE(ul_mng->remove_bh_bearers(ul_req.ue_index, std::array<ext_lcid_t, 1>{ext_lcid_t{65855}}));
  EXPECT_FALSE(u_ctx->bh_ul_bearers.contains(65855U));
}

#include "ocudu/ran/pdsch/pdsch_constants.h"

TEST(iab_mac_elcid_test, dl_sch_pdu_assembler_encodes_provided_guard_symbols_ce_with_bh_sdu)
{
  du_rnti_table         rnti_table;
  auto                  ue_mng = std::make_unique<mac_dl_ue_repository>(rnti_table);
  auto                  harqs  = std::make_unique<cell_dl_harq_buffer_pool>(
      MAX_NOF_PRBS, pdsch_constants::MAX_NOF_LAYERS_PER_CODEWORD, MAX_NOF_HARQS * 16U, 16U);
  auto                  assembler = std::make_unique<dl_sch_pdu_assembler>(*ue_mng, *harqs);
  dummy_sdu_tx_builder  bh_builder({0xaa, 0xbb, 0xcc, 0xdd});
  mac_ue_create_request req = test_helpers::make_default_ue_creation_request();
  req.ue_index              = to_du_ue_index(0);
  req.bh_bearers.push_back(mac_bh_logical_channel_config{ext_lcid_t{320}, nullptr, &bh_builder});
  rnti_table.add_ue(req.crnti, req.ue_index);
  harqs->allocate_ue_buffers(req.ue_index, MAX_NOF_HARQS);
  ue_mng->add_ue(mac_dl_ue_context{req});

  guard_symbols_ce_payload gs{};
  gs.serving_cell_id = 5;
  gs.scs             = 1;
  gs.nmb_gs          = {1, 2, 3, 4, 0, 1, 2, 3};

  const lcid_dl_sch_t gs_lcid = lcid_dl_sch_t::from_elcid(elcid_dl_sch_t::PROVIDED_GUARD_SYMBOLS);
  const unsigned      gs_total_len = get_mac_ce_subheader_size(gs_lcid) + gs_lcid.sizeof_ce();
  const lcid_dl_sch_t bh_lcid = lcid_dl_sch_t::from_bh_lcid(ext_lcid_t{320});
  const unsigned      bh_total_len = 4U + 4U; // 4-octet eLCID+L subheader + 4B payload

  dl_msg_tb_info tb_info;
  tb_info.lc_chs_to_sched.push_back(dl_msg_lc_info{gs_lcid, gs_total_len, gs});
  tb_info.lc_chs_to_sched.push_back(dl_msg_lc_info{bh_lcid, bh_total_len});

  const unsigned      tb_size = gs_total_len + bh_total_len + 4U;
  auto                tb      = assembler->assemble_newtx_pdu(req.crnti, to_harq_id(0), 0, tb_info, tb_size);
  span<const uint8_t> result  = tb.get_buffer();
  ASSERT_EQ(result.size(), tb_size);
  // First subPDU is Provided Guard Symbols CE (2-octet eLCID escape = 34).
  EXPECT_EQ(result[0] & 0x3fU, 34U);
  // Confirm BH SDU payload bytes appear in assembled PDU.
  const std::array<uint8_t, 4> expected_bh{0xaa, 0xbb, 0xcc, 0xdd};
  EXPECT_NE(std::search(result.begin(), result.end(), expected_bh.begin(), expected_bh.end()), result.end());
}

TEST(iab_mac_elcid_test, pre_bsr_notifier_triggers_on_child_sr_new_pusch_grant_and_nonzero_bsr)
{
  mac_expert_config       mac_cfg{};
  scheduler_expert_config sched_cfg = config_helpers::make_default_scheduler_expert_config();
  timer_manager           timers;
  manual_task_worker      ctrl_worker{128};
  test_helpers::dummy_ue_rlf_notifier rlf_notif;
  rnti_manager                        rnti_mng;
  dummy_scheduler_cell_metrics_notifier sched_cell_metrics;

  struct pre_bsr_event {
    uint8_t  lcg_id;
    uint32_t bytes;
    bool     ext;
  };
  std::vector<pre_bsr_event> events;

  ocudu_mac_sched_config adapter_cfg{mac_cfg, ctrl_worker, timers, sched_cfg};
  adapter_cfg.iab_pre_bsr_notifier = [&events](uint8_t lcg_id, uint32_t buffer_bytes, bool is_extended_lcg) {
    events.push_back({lcg_id, buffer_bytes, is_extended_lcg});
  };
  ocudu_scheduler_adapter adapter(adapter_cfg, rnti_mng);

  mac_cell_creation_request mac_cell_req = test_helpers::make_default_mac_cell_config();
  mac_cell_req.sched_req                  = sched_config_helper::make_default_sched_cell_configuration_request();
  mac_cell_req.sched_req.metrics.notifier = &sched_cell_metrics;
  adapter.add_cell(mac_scheduler_cell_creation_request{mac_cell_req, &sched_cell_metrics});

  const du_ue_index_t ue_idx = to_du_ue_index(0);
  const rnti_t        crnti  = to_rnti(0x4601);
  ASSERT_TRUE(rnti_mng.add_ue(crnti, ue_idx));
  mac_ue_create_request ue_req = test_helpers::make_default_ue_creation_request();
  ue_req.ue_index              = ue_idx;
  ue_req.crnti                 = crnti;
  ue_req.rlf_notifier          = &rlf_notif;
  ue_req.initial_fallback      = false;
  ue_req.sched_cfg             = sched_config_helper::create_default_sched_ue_creation_request(
      mac_cell_req.sched_req.ran, {LCID_MIN_DRB}).cfg;
  slot_point_extended sl{subcarrier_spacing::kHz15, 0};
  unsigned            next_slot = 0;
  auto create_task = adapter.handle_ue_creation_request(ue_req);
  lazy_task_launcher<bool> create_launcher{create_task};
  for (; next_slot < 20 && !create_launcher.ready(); ++next_slot) {
    (void)adapter.slot_indication(sl + next_slot, to_du_cell_index(0));
    ctrl_worker.run_pending_tasks();
  }
  ASSERT_TRUE(create_launcher.ready());
  ASSERT_TRUE(create_launcher.result.value_or(false));
  adapter.handle_ue_config_applied(ue_idx);

  // Advance slot_indication to store a valid UCI expectation slot for SR decoding.
  slot_point sr_slot;
  for (unsigned end = next_slot + 80; next_slot < end; ++next_slot) {
    const auto res = adapter.slot_indication(sl + next_slot, to_du_cell_index(0));
    if (res.success()) {
      for (const pucch_info& p : res.ul().pucchs()) {
        if (p.crnti == crnti && p.uci_bits.sr_bits != sr_nof_bits::no_sr) {
          sr_slot = (sl + next_slot).without_hyper_sfn();
          break;
        }
      }
      if (sr_slot.valid()) {
        ++next_slot;
        break;
      }
    }
  }
  ASSERT_TRUE(sr_slot.valid());
  events.clear();

  // 1) Child UE SR indication must fire Pre-BSR immediately before any UL BSR arrives.
  mac_uci_indication_message uci_msg{};
  uci_msg.sl_rx = sr_slot;
  auto& uci_pdu = uci_msg.ucis.emplace_back();
  uci_pdu.rnti  = crnti;
  auto& f01     = uci_pdu.pdu.emplace<mac_uci_pdu::pucch_f0_or_f1_type>();
  f01.sr_info.emplace().detected = true;
  adapter.get_cell_control_info_handler(to_du_cell_index(0)).handle_uci(uci_msg);
  ASSERT_EQ(events.size(), 1U);
  EXPECT_GT(events[0].bytes, 0U);
  EXPECT_FALSE(events[0].ext);

  // Duplicate SR on exact same sl_rx does not double-fire.
  adapter.get_cell_control_info_handler(to_du_cell_index(0)).handle_uci(uci_msg);
  EXPECT_EQ(events.size(), 1U);

  // 2) Short BSR with bs=0 must not fire, whereas bs>0 fires immediately.
  mac_bsr_ce_info sbsr0{};
  sbsr0.cell_index = to_du_cell_index(0);
  sbsr0.ue_index   = ue_idx;
  sbsr0.rnti       = crnti;
  sbsr0.bsr_fmt    = bsr_format::SHORT_BSR;
  sbsr0.lcg_reports.push_back(lcg_bsr_report{uint_to_lcg_id(2), 0});
  adapter.handle_ul_bsr_indication(sbsr0);
  EXPECT_EQ(events.size(), 1U);

  // 3) Advance slots past the 10-slot dedup window so the scheduled child UL PUSCH grant triggers Pre-BSR cleanly.
  events.clear();
  for (unsigned i = 0; i < 20; ++i, ++next_slot) {
    (void)adapter.slot_indication(sl + next_slot, to_du_cell_index(0));
  }
  mac_bsr_ce_info sbsr_nz{};
  sbsr_nz.cell_index = to_du_cell_index(0);
  sbsr_nz.ue_index   = ue_idx;
  sbsr_nz.rnti       = crnti;
  sbsr_nz.bsr_fmt    = bsr_format::SHORT_BSR;
  sbsr_nz.lcg_reports.push_back(lcg_bsr_report{uint_to_lcg_id(2), 25U});
  adapter.handle_ul_bsr_indication(sbsr_nz);
  ASSERT_GE(events.size(), 1U);
  const size_t after_bsr_count = events.size();

  // Advancing slots to let the scheduler emit new-TX PUSCH grants (>10 slots past BSR/SR) triggers Pre-BSR on PUSCH grant.
  bool saw_pusch = false;
  for (unsigned i = 0; i < 30; ++i, ++next_slot) {
    const auto res = adapter.slot_indication(sl + next_slot, to_du_cell_index(0));
    if (res.success() && !res.ul().puschs().empty()) {
      saw_pusch = true;
    }
  }
  EXPECT_TRUE(saw_pusch);
  EXPECT_GT(events.size(), after_bsr_count);
}
