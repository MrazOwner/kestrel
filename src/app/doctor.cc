#include "app/doctor.h"

#include <unistd.h>

#include <cstdio>
#include <fstream>
#include <string>
#include <string_view>
#include <vector>

#include "app/caps.h"
#include "configs/cfg_compile.h"
#include "log/log_fmt.h"
#include "nfqueue/nfq.h"
#include "nfqueue/nft.h"
#include "nfqueue/nft_rules.h"
#include "util/str.h"

namespace kestrel::app {

namespace {

constexpr std::uint64_t k_desired_rmem_max = 4ULL * 1024 * 1024;

std::string read_line(const std::string& path) {
  std::ifstream file(path);
  if (!file.is_open()) {
    return {};
  }
  std::string line;
  std::getline(file, line);
  return str::trim(line).empty() ? std::string() : std::string(str::trim(line));
}

std::string read_link(const std::string& path) {
  char buffer[256] = {};
  const ssize_t length = ::readlink(path.c_str(), buffer, sizeof(buffer) - 1);
  if (length <= 0) {
    return {};
  }
  return std::string(buffer, static_cast<std::size_t>(length));
}

Check make_check(std::string name, CheckStatus status, std::string detail, std::string hint = {}) {
  return Check{std::move(name), status, std::move(detail), std::move(hint)};
}

Check check_config(const cfg::Config& config) {
  const auto compiled = cfg::compile(config);
  if (!compiled) {
    return make_check("config", CheckStatus::fail, compiled.error().message,
                      "run 'kestrel config check' for details");
  }
  return make_check("config", CheckStatus::ok,
                    "schema_version=" + str::from_u64(compiled->cfg.schema_version) + ", " +
                        str::from_u64(compiled->cfg.strategies.size()) + " strategy(ies)");
}

Check check_capabilities() {
  const std::uint64_t capabilities = effective_capabilities();
  const bool net_admin = has_capability(capabilities, k_cap_net_admin);
  const bool net_raw = has_capability(capabilities, k_cap_net_raw);
  if (net_admin && net_raw) {
    return make_check("capabilities", CheckStatus::ok, "CAP_NET_ADMIN, CAP_NET_RAW");
  }
  std::string missing;
  if (!net_admin) {
    missing.append("CAP_NET_ADMIN ");
  }
  if (!net_raw) {
    missing.append("CAP_NET_RAW");
  }
  return make_check("capabilities", CheckStatus::fail,
                    std::string("missing ") + std::string(str::trim(missing)),
                    "run as root or grant AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW");
}

Check check_netns() {
  const std::string own = read_link("/proc/self/ns/net");
  const std::string host = read_link("/proc/1/ns/net");
  if (own.empty() || host.empty()) {
    return make_check("netns", CheckStatus::skip, "cannot read /proc namespace links");
  }
  if (own == host) {
    return make_check("netns", CheckStatus::ok, "host network namespace");
  }
  return make_check("netns", CheckStatus::warn,
                    "not the host network namespace (packet rewriting needs the host netns)",
                    "run on the host or join it with 'nsenter -t 1 -n'");
}

Check check_nftables(const cfg::Config& config) {
  if (!has_net_admin()) {
    return make_check("nftables", CheckStatus::skip, "CAP_NET_ADMIN is missing");
  }
  const auto listed = nfq::nft_run("list tables");
  if (!listed) {
    return make_check("nftables", CheckStatus::fail, listed.error().message,
                      "check that the nf_tables kernel module is available");
  }
  const std::string table = "table inet " + config.table;
  if (listed->find(table) != std::string::npos) {
    return make_check("nftables", CheckStatus::warn,
                      "table '" + config.table + "' already exists (stale rules?)",
                      "'kestrel run' replaces the table atomically");
  }
  return make_check("nftables", CheckStatus::ok,
                    "libnftables " + std::string(nfq::k_libnftables_version) + ", table absent");
}

Check check_nfqueue(const cfg::Config& config) {
  if (!has_net_admin()) {
    return make_check("nfqueue", CheckStatus::skip, "CAP_NET_ADMIN is missing");
  }
  const auto probed = nfq::probe(config);
  if (probed) {
    return make_check("nfqueue", CheckStatus::ok,
                      "queues " + str::from_u64(config.queues.out) + " and " +
                          str::from_u64(config.queues.in) + " are bindable");
  }
  const std::string message = probed.error().message;
  if (message.find("busy") != std::string::npos) {
    return make_check("nfqueue", CheckStatus::warn, message,
                      "another process holds the queue; is kestrel already running?");
  }
  return make_check("nfqueue", CheckStatus::fail, message,
                    "check that the nfnetlink_queue module is available");
}

Check check_kernel_buffers() {
  const std::string value = read_line("/proc/sys/net/core/rmem_max");
  const auto parsed = str::parse_u64(value);
  if (!parsed.has_value()) {
    return make_check("rmem_max", CheckStatus::skip, "cannot read net.core.rmem_max");
  }
  if (*parsed >= k_desired_rmem_max) {
    return make_check("rmem_max", CheckStatus::ok, value);
  }
  return make_check(
      "rmem_max", CheckStatus::warn, value + " is below " + str::from_u64(k_desired_rmem_max),
      "raise it with 'sysctl -w net.core.rmem_max=" + str::from_u64(k_desired_rmem_max) + "'");
}

Check check_module() {
  std::ifstream file("/sys/module/nfnetlink_queue");
  if (file.is_open()) {
    return make_check("nfnetlink", CheckStatus::ok, "module loaded");
  }
  return make_check("nfnetlink", CheckStatus::warn, "module not loaded",
                    "it is loaded automatically on the first queue bind");
}

const char* status_name(CheckStatus status) {
  switch (status) {
    case CheckStatus::ok:
      return "ok";
    case CheckStatus::warn:
      return "warn";
    case CheckStatus::fail:
      return "fail";
    case CheckStatus::skip:
      return "skip";
  }
  return "?";
}

}  // namespace

DoctorReport run_doctor(const cfg::Config& config) {
  DoctorReport report;
  report.checks.push_back(check_config(config));
  report.checks.push_back(check_capabilities());
  report.checks.push_back(check_netns());
  report.checks.push_back(check_nftables(config));
  report.checks.push_back(check_nfqueue(config));
  report.checks.push_back(check_kernel_buffers());
  report.checks.push_back(check_module());
  return report;
}

int doctor_exit_code(const DoctorReport& report) {
  for (const Check& check : report.checks) {
    if (check.status != CheckStatus::fail) {
      continue;
    }
    if (check.name == "config") {
      return exit_code(Err::config);
    }
    if (check.name == "capabilities") {
      return exit_code(Err::caps);
    }
    if (check.name == "nftables") {
      return exit_code(Err::nft);
    }
    if (check.name == "nfqueue") {
      return exit_code(Err::nfqueue);
    }
    return exit_code(Err::runtime);
  }
  return 0;
}

void print_doctor(const DoctorReport& report, bool json) {
  if (json) {
    std::string out = "[\n";
    for (std::size_t i = 0; i < report.checks.size(); ++i) {
      const Check& check = report.checks[i];
      if (i != 0) {
        out.append(",\n");
      }
      out.append("  {\"name\": \"");
      out.append(log::json_escape(check.name));
      out.append("\", \"status\": \"");
      out.append(status_name(check.status));
      out.append("\", \"detail\": \"");
      out.append(log::json_escape(check.detail));
      out.append("\"");
      if (!check.hint.empty()) {
        out.append(", \"hint\": \"");
        out.append(log::json_escape(check.hint));
        out.append("\"");
      }
      out.push_back('}');
    }
    out.append("\n]\n");
    std::fwrite(out.data(), 1, out.size(), stdout);
    return;
  }

  for (const Check& check : report.checks) {
    std::string line;
    line.append(status_name(check.status));
    for (std::size_t i = line.size(); i < 5; ++i) {
      line.push_back(' ');
    }
    line.append(check.name);
    for (std::size_t i = check.name.size(); i < 16; ++i) {
      line.push_back(' ');
    }
    line.append(check.detail);
    if (!check.hint.empty()) {
      line.append(" — hint: ");
      line.append(check.hint);
    }
    line.push_back('\n');
    std::fwrite(line.data(), 1, line.size(), stdout);
  }
}

}  // namespace kestrel::app
