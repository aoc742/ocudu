# SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
# SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
# SPDX-License-Identifier: BSD-3-Clause-Open-MPI
# Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

set_directory_properties(PROPERTIES LABELS "defense")

add_executable(defense_emcon_lpi_test defense_emcon_lpi_test.cpp)
target_include_directories(defense_emcon_lpi_test PRIVATE
        ${CMAKE_SOURCE_DIR}
        ${CMAKE_SOURCE_DIR}/tests/test_doubles/utils)
target_link_libraries(defense_emcon_lpi_test
        ocudu_sched
        ocudu_lower_phy
        ocudu_ru_sdr
        ocudu_du_high_unit_helpers
        ocudu_app_services
        sched_config
        sched_config_manager
        scheduler_test_utils
        scheduler_test_suite
        sched_test_doubles
        ocudulog
        gtest
        ocudu_gtest_main)
gtest_discover_tests(defense_emcon_lpi_test)

add_executable(mobile_ooda_sidelink_test mobile_ooda_sidelink_test.cpp)
target_include_directories(mobile_ooda_sidelink_test PRIVATE ${CMAKE_SOURCE_DIR})
target_link_libraries(mobile_ooda_sidelink_test
        ocudu_du_high_unit_helpers
        ocudu_sched
        ocudu_ran
        ocudu_app_services
        ocudulog
        gtest
        ocudu_gtest_main)
gtest_discover_tests(mobile_ooda_sidelink_test)
