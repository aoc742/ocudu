# SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
# SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
# SPDX-License-Identifier: BSD-3-Clause-Open-MPI
# Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

set_directory_properties(PROPERTIES LABELS "bap")

add_executable(bap_test
  bap_entity_test.cpp
  bap_mapping_test.cpp
  bap_pdu_test.cpp
  bap_routing_test.cpp
)
target_link_libraries(bap_test
  ocudu_bap
  ocudu_pcap
  ocudu_support
  ocudulog
  GTest::gtest
  GTest::gtest_main
)
target_include_directories(bap_test PRIVATE ${CMAKE_SOURCE_DIR})
gtest_discover_tests(bap_test TEST_PREFIX "bap_test.")

add_executable(bap_rt_determinism_test bap_rt_determinism_test.cpp)
target_link_libraries(bap_rt_determinism_test
  ocudu_bap
  ocudu_du_iab
  ocudu_support
  ocudulog
  GTest::gtest
  GTest::gtest_main
)
target_include_directories(bap_rt_determinism_test PRIVATE ${CMAKE_SOURCE_DIR})
gtest_discover_tests(bap_rt_determinism_test)
