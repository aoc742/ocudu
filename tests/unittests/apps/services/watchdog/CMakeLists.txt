# SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
# SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
# SPDX-License-Identifier: BSD-3-Clause-Open-MPI

set_directory_properties(PROPERTIES LABELS "apps")

add_executable(defense_watchdog_test defense_watchdog_test.cpp)
target_include_directories(defense_watchdog_test PRIVATE ${CMAKE_SOURCE_DIR} ${CMAKE_SOURCE_DIR}/external)
target_link_libraries(defense_watchdog_test
        ocudu_defense_watchdog_app_service
        ocudu_remote_control_app_service
        ocudu_versioning
        ocudu_support
        GTest::gtest
        ocudu_gtest_main)
gtest_discover_tests(defense_watchdog_test)
