# SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
# SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
# SPDX-License-Identifier: BSD-3-Clause-Open-MPI
# Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.


add_definitions(-DUWS_NO_ZLIB)

find_package(MbedTLS REQUIRED)
if (BUILD_STATIC)
  set(REMOTE_CONTROL_MBEDTLS_LIBS "${MBEDTLS_STATIC_LIBRARIES}")
else ()
  set(REMOTE_CONTROL_MBEDTLS_LIBS "${MBEDTLS_LIBRARIES}")
endif ()

set(SOURCES
        remote_command_dispatcher.cpp
        remote_control_appconfig_cli11_schema.cpp
        remote_server.cpp)

add_library(ocudu_remote_control_app_service STATIC ${SOURCES})
target_include_directories(ocudu_remote_control_app_service PRIVATE ${CMAKE_SOURCE_DIR} ${MBEDTLS_INCLUDE_DIRS})
target_link_libraries(ocudu_remote_control_app_service PRIVATE uSockets ocudu_versioning ocudulog ${REMOTE_CONTROL_MBEDTLS_LIBS})
