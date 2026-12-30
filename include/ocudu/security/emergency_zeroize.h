// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-FileCopyrightText: Copyright (C) 2026 OCUDU contributors
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

namespace ocudu::security {

/// Summary report returned after executing an emergency key zeroization sweep.
struct emergency_zeroize_report {
  /// Number of registered cryptographic components wiped during the sweep.
  uint64_t wiped_components = 0;
  /// UTC wall-clock timestamp when the zeroization sweep completed.
  std::chrono::system_clock::time_point timestamp{};
  /// Names of the components that were wiped.
  std::vector<std::string> component_names;
};

/// Thread-safe registry of cryptographic key stores supporting immediate emergency zeroization
/// (FIPS 140-3 Section 7.9, NIST SP 800-88).
class emergency_zeroize_registry
{
public:
  using registration_id = uint64_t;
  using zeroize_cb_t    = std::function<void()>;

  /// Returns the process-wide emergency zeroization registry singleton.
  static emergency_zeroize_registry& instance();

  emergency_zeroize_registry()                                             = default;
  emergency_zeroize_registry(const emergency_zeroize_registry&)            = delete;
  emergency_zeroize_registry& operator=(const emergency_zeroize_registry&) = delete;

  /// Registers a named cryptographic component callback and returns its unique registration handle.
  registration_id register_component(std::string name, zeroize_cb_t zeroize_cb);

  /// Unregisters a previously registered component by handle. Blocks until any active zeroize sweep completes.
  void unregister_component(registration_id id);

  /// Invokes every registered zeroize callback atomically under lock and returns a summary report.
  emergency_zeroize_report trigger_zeroize();

  /// Returns the current number of registered components.
  [[nodiscard]] size_t registered_count() const;

private:
  struct entry {
    registration_id id = 0;
    std::string     name;
    zeroize_cb_t    callback;
  };

  mutable std::mutex mtx;
  registration_id    next_id = 1;
  std::vector<entry> entries;
};

/// RAII handle that registers a zeroize callback on construction and unregisters it on destruction.
class scoped_zeroize_registration
{
public:
  scoped_zeroize_registration() = default;

  scoped_zeroize_registration(emergency_zeroize_registry&              registry_,
                              std::string                              name,
                              emergency_zeroize_registry::zeroize_cb_t cb) :
    registry(&registry_), id(registry->register_component(std::move(name), std::move(cb)))
  {
  }

  ~scoped_zeroize_registration() { reset(); }

  scoped_zeroize_registration(const scoped_zeroize_registration&)            = delete;
  scoped_zeroize_registration& operator=(const scoped_zeroize_registration&) = delete;

  scoped_zeroize_registration(scoped_zeroize_registration&& other) noexcept :
    registry(std::exchange(other.registry, nullptr)), id(std::exchange(other.id, 0))
  {
  }

  scoped_zeroize_registration& operator=(scoped_zeroize_registration&& other) noexcept
  {
    if (this != &other) {
      reset();
      registry = std::exchange(other.registry, nullptr);
      id       = std::exchange(other.id, 0);
    }
    return *this;
  }

  /// Unregisters the callback if currently active.
  void reset() noexcept
  {
    if (registry != nullptr && id != 0) {
      registry->unregister_component(id);
      registry = nullptr;
      id       = 0;
    }
  }

  [[nodiscard]] bool active() const noexcept { return registry != nullptr && id != 0; }

private:
  emergency_zeroize_registry*                 registry = nullptr;
  emergency_zeroize_registry::registration_id id       = 0;
};

} // namespace ocudu::security
