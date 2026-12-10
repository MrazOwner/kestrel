#pragma once

#include <string>
#include <vector>

#include "configs/cfg_model.h"

namespace kestrel::app {

enum class CheckStatus { ok, warn, fail, skip };

struct Check {
  std::string name;
  CheckStatus status{CheckStatus::ok};
  std::string detail;
  std::string hint;
};

struct DoctorReport {
  std::vector<Check> checks;
};

// Read-only environment diagnostics: configuration, capabilities, namespaces,
// nftables, nfqueue, kernel buffers. Does not change any state.
[[nodiscard]] DoctorReport run_doctor(const cfg::Config& config);

// 0 when nothing failed; otherwise the exit code matching the first failure.
[[nodiscard]] int doctor_exit_code(const DoctorReport& report);

void print_doctor(const DoctorReport& report, bool json);

}  // namespace kestrel::app
