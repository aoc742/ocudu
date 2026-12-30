# SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
# SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
# SPDX-License-Identifier: BSD-3-Clause-Open-MPI
# Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

set_directory_properties(PROPERTIES LABELS "sched")

include_directories(../../..)

add_subdirectory(test_utils)
add_subdirectory(support)
add_subdirectory(cell)
add_subdirectory(common_scheduling)
add_subdirectory(ue_context)
add_subdirectory(ue_scheduling)
add_subdirectory(uci_and_pucch)
add_subdirectory(policy)
add_subdirectory(config)
add_subdirectory(slicing)
add_subdirectory(srs_scheduling)
add_subdirectory(rrm)
add_subdirectory(cg_scheduler)
if (ENABLE_SCHEDTRACE)
    add_subdirectory(trace)
endif (ENABLE_SCHEDTRACE)

add_executable(pdcch_resource_allocator_test pdcch/pdcch_resource_allocator_test.cpp)
target_link_libraries(pdcch_resource_allocator_test
	ocudu_sched
	ocudulog
	mac_configuration_helpers
	sched_config
	scheduler_test_utils
	gtest
	ocudu_gtest_main)
add_test(pdcch_resource_allocator_test pdcch_resource_allocator_test)

add_executable(scheduler_test
        scheduler_retx_test.cpp
        scheduler_ue_removal_test.cpp
        scheduler_tdd_test.cpp
        scheduler_pdsch_repetition_test.cpp
        scheduler_pusch_repetition_test.cpp
        scheduler_ue_fallback_mode_test.cpp
        scheduler_ta_cmd_test.cpp
        scheduler_ue_koffset_test.cpp
		scheduler_multi_cell_test.cpp
		scheduler_multi_slice_test.cpp
        scheduler_qos_test.cpp
        scheduler_multi_grants_test.cpp
        scheduler_multi_ue_test.cpp
        scheduler_ntn_koffset_test.cpp
		scheduler_no_ue_test.cpp
        scheduler_positioning_test.cpp
        scheduler_iab_bh_lc_test.cpp
        scheduler_iab_tdd_hsna_test.cpp
)
target_link_libraries(scheduler_test
        ocudu_sched
        sched_config
        scheduler_test_suite
        sched_test_doubles
        sched_rrm
        ocudu_du_config_validators
        gtest
        ocudu_gtest_main)
gtest_discover_tests(scheduler_test)

add_executable(scheduler_metrics_handler_test scheduler_metrics_handler_test.cpp)
target_link_libraries(scheduler_metrics_handler_test
        ocudu_sched
        sched_config
        sched_test_doubles
        scheduler_test_utils
        gtest
        ocudu_gtest_main)
add_test(scheduler_metrics_handler_test scheduler_metrics_handler_test)

add_executable(scheduler_iab_timing_test scheduler_iab_timing_test.cpp)
target_link_libraries(scheduler_iab_timing_test
        ocudu_sched
        sched_config
        scheduler_test_suite
        sched_test_doubles
        sched_rrm
        ocudu_du_config_validators
        gtest
        ocudu_gtest_main)
gtest_discover_tests(scheduler_iab_timing_test)

add_executable(defense_antijam_test defense_antijam_test.cpp)
target_link_libraries(defense_antijam_test
        ocudu_sched
        sched_config
        scheduler_test_suite
        sched_test_doubles
        sched_rrm
        ocudu_du_config_validators
        ocudu_du_high_unit_helpers
        gtest
        ocudu_gtest_main)
if (ZEROMQ_FOUND AND ENABLE_ZEROMQ)
    target_compile_definitions(defense_antijam_test PRIVATE OCUDU_TEST_HAS_ZEROMQ=1)
    target_include_directories(defense_antijam_test PRIVATE ${CMAKE_SOURCE_DIR}/lib/radio/zmq)
    target_link_libraries(defense_antijam_test ocudu_radio_zmq ocudu_radio)
endif (ZEROMQ_FOUND AND ENABLE_ZEROMQ)
gtest_discover_tests(defense_antijam_test)

add_executable(mobile_sync_hop_test mobile_sync_hop_test.cpp)
target_link_libraries(mobile_sync_hop_test
        ocudu_sched
        sched_config
        scheduler_test_suite
        sched_test_doubles
        sched_rrm
        ocudu_du_config_validators
        ocudu_du_high_unit_helpers
        gtest
        ocudu_gtest_main)
gtest_discover_tests(mobile_sync_hop_test)
