# SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
# SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
# SPDX-License-Identifier: BSD-3-Clause-Open-MPI
# Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

set(SOURCES
        defense_watchdog.cpp
        defense_watchdog_appconfig_cli11_schema.cpp
        defense_watchdog_appconfig_yaml_writer.cpp
        defense_health_remote_command.cpp)

add_library(ocudu_defense_watchdog_app_service STATIC ${SOURCES})
target_include_directories(ocudu_defense_watchdog_app_service PRIVATE ${CMAKE_SOURCE_DIR})
target_link_libraries(ocudu_defense_watchdog_app_service PRIVATE ocudulog ocudu_remote_control_app_service yaml-cpp)
