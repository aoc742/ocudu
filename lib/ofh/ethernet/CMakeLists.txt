# SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
# SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
# SPDX-License-Identifier: BSD-3-Clause-Open-MPI


set(SOURCES
        ethernet_factories.cpp
        ethernet_frame_builder_impl.cpp
        ethernet_transmitter_impl.cpp
        ethernet_receiver_impl.cpp
        ethernet_rx_buffer_impl.cpp
        macsec_protector.cpp
        macsec_ethernet_transmitter.cpp
        macsec_ethernet_receiver.cpp
        vlan_ethernet_frame_builder_impl.cpp
        vlan_ethernet_frame_decoder_impl.cpp)

add_library(ocudu_ofh_ethernet STATIC ${SOURCES})
target_link_libraries(ocudu_ofh_ethernet ocudulog ocudu_instrumentation ocudu_security)

if (DPDK_FOUND)
    add_subdirectory(dpdk)
    target_link_libraries(ocudu_ofh_ethernet ocudu_ofh_dpdk_ethernet)
endif (DPDK_FOUND)
