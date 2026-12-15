# SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
# SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
# SPDX-License-Identifier: BSD-3-Clause-Open-MPI
# Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

set(SOURCES
  bap_entity.cpp
  bap_mapping.cpp
  bap_pcap.cpp
  bap_pdu.cpp
  bap_routing_table.cpp
)

add_library(ocudu_bap STATIC ${SOURCES})
target_link_libraries(ocudu_bap ocudu_support ocudulog ocudu_pcap)
