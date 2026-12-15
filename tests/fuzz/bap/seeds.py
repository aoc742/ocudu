# SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
# SPDX-License-Identifier: BSD-3-Clause-Open-MPI
# Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

"""
Seed corpus of the BAP PDU fuzz harness, aligned with SPEC_PHASE1.md §3.3
and tests/unittests/bap/bap_pdu_test.cpp.
"""

BAP_SEEDS = {
    "data_zero_addr_zero_path": bytes.fromhex("800000"),
    "data_addr_10_path_3_ipv4_ping": bytes.fromhex("80280345b8001400010000401100000a3501140a35010b"),
    "data_max_addr_max_path": bytes.fromhex("8fffffdeadbeef"),
    "data_reserved_bits_set_rx": bytes.fromhex("f02803cafe"),
    "ctrl_fc_per_bh_rlc_ch_single": bytes.fromhex("000102001000"),
    "ctrl_fc_per_bh_rlc_ch_multi": bytes.fromhex("000001000000ffffffffff"),
    "ctrl_fc_per_routing_id_multi": bytes.fromhex("080028030002000fffffffffff"),
    "ctrl_fc_polling": bytes.fromhex("10"),
    "ctrl_bh_rlf_indication": bytes.fromhex("18"),
    "ctrl_bh_rlf_recovery_indication": bytes.fromhex("20"),
    "ctrl_reserved_type_15": bytes.fromhex("78aabb"),
    "malformed_trunc_data_1": bytes.fromhex("80"),
    "malformed_trunc_data_2": bytes.fromhex("8000"),
    "malformed_ctrl_ch_empty": bytes.fromhex("00"),
    "malformed_ctrl_ch_partial": bytes.fromhex("000102"),
    "malformed_ctrl_route_empty": bytes.fromhex("08"),
    "malformed_ctrl_route_partial": bytes.fromhex("080028"),
    "malformed_ctrl_poll_trailing": bytes.fromhex("10ff"),
}

CORPORA = {
    "bap_pdu_fuzzer": ("bap", BAP_SEEDS),
}
