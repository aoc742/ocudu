// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#include "ocudu/security/emergency_zeroize.h"
#include "ocudu/ocudulog/ocudulog.h"
#include <algorithm>

using namespace ocudu;
using namespace ocudu::security;

emergency_zeroize_registry& emergency_zeroize_registry::instance()
{
  static emergency_zeroize_registry singleton;
  return singleton;
}

emergency_zeroize_registry::registration_id
emergency_zeroize_registry::register_component(std::string name, zeroize_cb_t zeroize_cb)
{
  if (!zeroize_cb) {
    return 0;
  }
  std::lock_guard<std::mutex> lock(mtx);
  const registration_id       id = next_id++;
  entries.push_back(entry{id, std::move(name), std::move(zeroize_cb)});
  return id;
}

void emergency_zeroize_registry::unregister_component(registration_id id)
{
  if (id == 0) {
    return;
  }
  std::lock_guard<std::mutex> lock(mtx);
  entries.erase(std::remove_if(entries.begin(), entries.end(), [id](const entry& e) { return e.id == id; }),
                entries.end());
}

emergency_zeroize_report emergency_zeroize_registry::trigger_zeroize()
{
  emergency_zeroize_report report{};
  {
    // Hold the mutex across callback invocation so a concurrent destructor cannot destroy a component while
    // its callback is executing.
    std::lock_guard<std::mutex> lock(mtx);
    report.component_names.reserve(entries.size());
    for (auto& e : entries) {
      if (e.callback) {
        e.callback();
        ++report.wiped_components;
        report.component_names.push_back(e.name);
      }
    }
    report.timestamp = std::chrono::system_clock::now();
  }

  auto& logger = ocudulog::fetch_basic_logger("SEC");
  logger.warning("Emergency zeroization completed: wiped_components={}", report.wiped_components);
  return report;
}

size_t emergency_zeroize_registry::registered_count() const
{
  std::lock_guard<std::mutex> lock(mtx);
  return entries.size();
}
