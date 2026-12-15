#include "app/commands.h"

#include <dirent.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "app/auto_config.h"
#include "app/auto_db.h"
#include "app/auto_rtc.h"
#include "app/cli_dispatch.h"
#include "app/ctl.h"
#include "configs/cfg_compile.h"
#include "configs/cfg_toml.h"
#include "util/result.h"
#include "util/str.h"

namespace kestrel::app {

namespace {

using namespace autotool;

volatile sig_atomic_t g_stop = 0;

void on_signal(int) {
  g_stop = 1;
}

// Process helpers
struct ProcResult {
  int exit_code{127};
  std::string out;
  std::string err;
};

std::string self_exe() {
  char path[4096] = {};
  const ssize_t length = ::readlink("/proc/self/exe", path, sizeof(path) - 1);
  if (length <= 0) {
    return "kestrel";
  }
  path[length] = '\0';
  return path;
}

std::string tail_lines(const std::string& text, std::size_t count) {
  std::vector<std::string> lines;
  std::string current;
  for (const char c : text) {
    if (c == '\n') {
      if (!current.empty()) {
        lines.push_back(current);
      }
      current.clear();
    } else {
      current.push_back(c);
    }
  }
  if (!current.empty()) {
    lines.push_back(current);
  }
  std::string out;
  const std::size_t start = lines.size() > count ? lines.size() - count : 0;
  for (std::size_t i = start; i < lines.size(); ++i) {
    out += lines[i];
    out.push_back('\n');
  }
  return out;
}

ProcResult run_capture(const std::vector<std::string>& arguments) {
  ProcResult result;
  int out_pipe[2] = {-1, -1};
  int err_pipe[2] = {-1, -1};
  if (::pipe(out_pipe) != 0 || ::pipe(err_pipe) != 0) {
    result.err = "pipe failed";
    return result;
  }
  const pid_t pid = ::fork();
  if (pid < 0) {
    result.err = "fork failed";
    return result;
  }
  if (pid == 0) {
    ::dup2(out_pipe[1], STDOUT_FILENO);
    ::dup2(err_pipe[1], STDERR_FILENO);
    for (const int fd : {out_pipe[0], out_pipe[1], err_pipe[0], err_pipe[1]}) {
      ::close(fd);
    }
    std::vector<char*> argv;
    argv.reserve(arguments.size() + 1);
    for (const std::string& argument : arguments) {
      argv.push_back(const_cast<char*>(argument.c_str()));
    }
    argv.push_back(nullptr);
    ::execv(argv[0], argv.data());
    _exit(127);
  }
  ::close(out_pipe[1]);
  ::close(err_pipe[1]);
  auto read_all = [](int fd, std::string& out) {
    char buffer[4096];
    for (;;) {
      const ssize_t count = ::read(fd, buffer, sizeof(buffer));
      if (count <= 0) {
        break;
      }
      out.append(buffer, static_cast<std::size_t>(count));
    }
    ::close(fd);
  };
  read_all(out_pipe[0], result.out);
  read_all(err_pipe[0], result.err);
  int status = 0;
  if (::waitpid(pid, &status, 0) > 0 && WIFEXITED(status)) {
    result.exit_code = WEXITSTATUS(status);
  }
  return result;
}

bool same_network_namespace(pid_t pid) {
  char self[64] = {};
  char other[64] = {};
  const ssize_t self_len = ::readlink("/proc/self/ns/net", self, sizeof(self) - 1);
  if (self_len <= 0) return true;
  std::snprintf(other, sizeof(other), "/proc/%d/ns/net", static_cast<int>(pid));
  char target[64] = {};
  const ssize_t target_len = ::readlink(other, target, sizeof(target) - 1);
  if (target_len <= 0) return true;
  return self_len == target_len &&
         std::memcmp(self, target, static_cast<std::size_t>(self_len)) == 0;
}

bool process_running() {
  DIR* proc = ::opendir("/proc");
  if (proc == nullptr) {
    return false;
  }
  const pid_t self = ::getpid();
  bool found = false;
  while (dirent* entry = ::readdir(proc)) {
    if (entry->d_name[0] < '0' || entry->d_name[0] > '9') {
      continue;
    }
    const pid_t pid = static_cast<pid_t>(std::strtol(entry->d_name, nullptr, 10));
    if (pid == self) {
      continue;
    }
    if (!same_network_namespace(pid)) {
      continue;
    }
    const std::string path = std::string("/proc/") + entry->d_name + "/comm";
    std::FILE* comm = std::fopen(path.c_str(), "r");
    if (comm == nullptr) {
      continue;
    }
    char name[64] = {};
    if (std::fgets(name, sizeof(name), comm) != nullptr) {
      std::string value(name);
      while (!value.empty() && (value.back() == '\n' || value.back() == '\r')) {
        value.pop_back();
      }
      if (value == "kestrel") {
        found = true;
      }
    }
    std::fclose(comm);
    if (found) {
      break;
    }
  }
  ::closedir(proc);
  return found;
}

bool service_active() {
  return std::system("systemctl is-active --quiet kestrel.service >/dev/null 2>&1") == 0;
}

void service_stop() {
  static_cast<void>(std::system("systemctl stop kestrel.service >/dev/null 2>&1"));
}

void service_start() {
  static_cast<void>(std::system("systemctl start kestrel.service >/dev/null 2>&1"));
}

bool daemon_ready() {
  return ctl_request(ctl_client_socket_path(), "status").has_value();
}

pid_t start_daemon(const std::string& config_path, const std::string& log_path,
                   std::string& error) {
  const pid_t pid = ::fork();
  if (pid < 0) {
    error = "fork failed";
    return -1;
  }
  if (pid == 0) {
    const int log_fd = ::open(log_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (log_fd >= 0) {
      ::dup2(log_fd, STDOUT_FILENO);
      ::dup2(log_fd, STDERR_FILENO);
      ::close(log_fd);
    }
    const std::string exe = self_exe();
    ::execl(exe.c_str(), "kestrel", "run", "--config", config_path.c_str(), "--log-level", "warn",
            static_cast<char*>(nullptr));
    _exit(127);
  }
  for (int attempt = 0; attempt < 80; ++attempt) {
    if (g_stop != 0) {
      error = "interrupted";
      break;
    }
    int status = 0;
    if (::waitpid(pid, &status, WNOHANG) == pid) {
      error = "kestrel exited during startup";
      break;
    }
    if (daemon_ready()) {
      return pid;
    }
    ::usleep(100'000);
  }
  if (error.empty()) {
    error = "kestrel did not become ready";
  }
  ::kill(pid, SIGTERM);
  ::waitpid(pid, nullptr, 0);
  return -1;
}

void stop_daemon(pid_t pid) {
  if (pid <= 0) {
    return;
  }
  ::kill(pid, SIGTERM);
  for (int attempt = 0; attempt < 40; ++attempt) {
    int status = 0;
    if (::waitpid(pid, &status, WNOHANG) == pid) {
      ::usleep(150'000);
      return;
    }
    ::usleep(100'000);
  }
  ::kill(pid, SIGKILL);
  ::waitpid(pid, nullptr, 0);
  ::usleep(150'000);
}

// ---------------------------------------------------------------------------
// Config editing
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// Measurements
// ---------------------------------------------------------------------------
struct Measurement {
  int attempts{0};
  int attempts_ok{0};
  int hosts_ok{0};
  std::vector<std::string> failed_hosts;
  double median_ms{-1.0};
  std::string error;
  bool early{false};
};

struct Options {
  std::string config;
  std::string target;
  std::string db;
  std::string overlay;
  std::string provider;
  std::string results;
  std::string apply_id;
  std::vector<std::string> rtc_endpoints;
  std::string self;
  int attempts{0};
  int timeout_ms{0};
  bool json{false};
  bool dry_run{false};
  bool no_apply{false};
  bool no_service{false};
  bool isolated{false};
  bool stop_service{false};
  int top{0};
};

struct TestRun {
  std::vector<std::map<std::string, std::pair<std::string, double>>> attempts;
  std::string error;
};

TestRun run_tests(const Options& options, const Database& database, const std::string& hosts_file,
                  int attempts, bool baseline, int timeout_override = 0) {
  TestRun run;
  for (int attempt = 0; attempt < attempts; ++attempt) {
    if (g_stop != 0) {
      run.error = "interrupted";
      break;
    }
    std::vector<std::string> args = {options.self, "test"};
    if (baseline) {
      args.push_back("--baseline");
    } else {
      args.push_back("--config");
      args.push_back(options.config);
    }
    if (database.test_type == "udp_rtc") {
      args.push_back("--udp");
      args.push_back("--kind");
      args.push_back(database.probe_kind);
      for (const std::string& endpoint : database.test_hosts) {
        args.push_back("--endpoint");
        args.push_back(endpoint);
      }
    } else {
      args.push_back("--list");
      args.push_back(hosts_file);
    }
    args.push_back("--json");
    args.push_back("--timeout-ms");
    args.push_back(std::to_string(timeout_override > 0 ? timeout_override : options.timeout_ms));
    const ProcResult proc = run_capture(args);
    JsonReader reader(proc.out);
    auto root = reader.parse();
    if (!root) {
      run.error = "cannot parse test output: " + reader.error();
      if (!proc.err.empty()) {
        run.error += " (" + tail_lines(proc.err, 2) + ")";
      }
      break;
    }
    const Json* results = root->at("results");
    if (results == nullptr || results->type != Json::Type::array) {
      run.error = "test output has no results array";
      break;
    }
    std::map<std::string, std::pair<std::string, double>> host_results;
    for (const Json& item : results->array) {
      if (item.type != Json::Type::object) {
        continue;
      }
      const Json* host = item.at("host");
      const Json* result = item.at("result");
      const Json* tls = item.at("tls_ms");
      if (host == nullptr || result == nullptr || host->type != Json::Type::string ||
          result->type != Json::Type::string) {
        continue;
      }
      const double ms = tls != nullptr && tls->type == Json::Type::number ? tls->number : -1.0;
      host_results[host->string] = {result->string, ms};
    }
    if (host_results.empty()) {
      run.error = "test returned no host results";
      break;
    }
    run.attempts.push_back(std::move(host_results));
  }
  return run;
}

bool hosts_all_ok(const TestRun& run, const std::vector<std::string>& hosts) {
  if (run.attempts.empty()) {
    return false;
  }
  for (const auto& attempt : run.attempts) {
    for (const std::string& host : hosts) {
      const auto it = attempt.find(host);
      if (it == attempt.end() || (it->second.first != "ok" && it->second.first != "ok-data")) {
        return false;
      }
    }
  }
  return true;
}

TestRun run_candidate_tests(const Options& options, const Database& database,
                            const std::string& hosts_file, const std::vector<std::string>& hosts,
                            int attempts) {
  const int quick_timeout = std::min(options.timeout_ms, 1500);
  TestRun total = run_tests(options, database, hosts_file, 1, false, quick_timeout);
  if (attempts > 1 && hosts_all_ok(total, hosts)) {
    TestRun rest = run_tests(options, database, hosts_file, attempts - 1, false);
    if (total.error.empty() && !rest.error.empty()) {
      total.error = rest.error;
    }
    for (auto& attempt : rest.attempts) {
      total.attempts.push_back(std::move(attempt));
    }
  }
  return total;
}

Measurement summarize(const TestRun& run, const std::vector<std::string>& hosts) {
  Measurement measurement;
  measurement.attempts = static_cast<int>(run.attempts.size());
  if (!run.error.empty()) {
    measurement.error = run.error;
  }
  std::vector<double> medians;
  std::map<std::string, int> ok_by_host;
  for (const auto& attempt : run.attempts) {
    bool all_ok = true;
    std::vector<double> times;
    for (const std::string& host : hosts) {
      const auto it = attempt.find(host);
      if (it == attempt.end()) {
        all_ok = false;
        continue;
      }
      const bool ok = it->second.first == "ok" || it->second.first == "ok-data";
      if (ok) {
        ++ok_by_host[host];
        if (it->second.second >= 0) {
          times.push_back(it->second.second);
        }
      } else {
        all_ok = false;
      }
    }
    if (all_ok) {
      ++measurement.attempts_ok;
      if (!times.empty()) {
        std::sort(times.begin(), times.end());
        medians.push_back(times[times.size() / 2]);
      }
    }
  }
  for (const std::string& host : hosts) {
    if (ok_by_host[host] > 0) {
      ++measurement.hosts_ok;
    } else {
      measurement.failed_hosts.push_back(host);
    }
  }
  if (!medians.empty()) {
    std::sort(medians.begin(), medians.end());
    measurement.median_ms = medians[medians.size() / 2];
  }
  return measurement;
}

void print_measurement_row(const std::string& name, const Measurement& m, int /*attempts*/) {
  std::printf("%-34s %d/%d  %d/%zu  ", name.c_str(), m.attempts_ok, m.attempts, m.hosts_ok,
              m.failed_hosts.size() + static_cast<std::size_t>(m.hosts_ok));
  if (m.early) {
    std::printf(" early");
  }
  std::printf("  ");
  if (m.median_ms >= 0) {
    std::printf("%7.0f ms", m.median_ms);
  } else {
    std::printf("%10s", "-");
  }
  if (!m.error.empty()) {
    std::printf("  %s", m.error.c_str());
  }
  if (!m.failed_hosts.empty()) {
    std::printf("  failed:");
    for (const std::string& host : m.failed_hosts) {
      std::printf(" %s", host.c_str());
    }
  }
  std::printf("\n");
}

double success_rate(const Measurement& measurement) {
  return measurement.attempts == 0 ? 0.0
                                   : static_cast<double>(measurement.attempts_ok) /
                                         static_cast<double>(measurement.attempts);
}

bool better_than(const Measurement& candidate, const Measurement& current) {
  if (candidate.attempts_ok == 0) {
    return false;
  }
  if (candidate.hosts_ok != current.hosts_ok) {
    return candidate.hosts_ok > current.hosts_ok;
  }
  const double candidate_rate = success_rate(candidate);
  const double current_rate = success_rate(current);
  if (candidate_rate + 1e-9 < current_rate) {
    return false;
  }
  if (candidate_rate > current_rate + 1e-9) {
    return true;
  }
  if (candidate.median_ms < 0) {
    return false;
  }
  if (current.median_ms < 0) {
    return true;
  }
  return candidate.median_ms + 5.0 < current.median_ms;
}

std::string find_isolated_script(const std::string& self) {
  std::vector<std::filesystem::path> candidates;
  if (const char* env = std::getenv("KESTREL_AUTO_ISOLATED_SCRIPT");
      env != nullptr && *env != '\0') {
    candidates.emplace_back(env);
  }
  std::error_code ec;
  const std::filesystem::path exe = std::filesystem::weakly_canonical(self, ec);
  const std::filesystem::path dir = exe.parent_path();
  candidates.push_back(dir / ".." / ".." / "scripts" / "auto-isolated.sh");
  candidates.push_back(dir / ".." / "scripts" / "auto-isolated.sh");
  candidates.push_back(dir / "scripts" / "auto-isolated.sh");
  candidates.push_back(std::filesystem::current_path(ec) / "scripts" / "auto-isolated.sh");
  candidates.emplace_back("/usr/lib/kestrel/auto-isolated.sh");
  candidates.emplace_back("/usr/local/lib/kestrel/auto-isolated.sh");
  candidates.emplace_back("/usr/share/kestrel/auto-isolated.sh");
  for (const auto& candidate : candidates) {
    std::error_code access_error;
    if (std::filesystem::is_regular_file(candidate, access_error) &&
        ::access(candidate.c_str(), X_OK) == 0) {
      const auto canonical = std::filesystem::weakly_canonical(candidate, access_error);
      return access_error ? candidate.string() : canonical.string();
    }
  }
  return {};
}

}  // namespace

int run_auto(int argc, char** argv, const GlobalOpts& /*global*/) {
  Options options;
  options.self = self_exe();
  for (int i = 1; i < argc; ++i) {
    const std::string_view argument = argv[i];
    if (argument == "--help" || argument == "-h") {
      print_command_help(stdout, "auto");
      return 0;
    }
    if (argument == "--json") {
      options.json = true;
      continue;
    }
    if (argument == "--dry-run") {
      options.dry_run = true;
      continue;
    }
    if (argument == "--no-apply") {
      options.no_apply = true;
      continue;
    }
    if (argument == "--no-service") {
      options.no_service = true;
      continue;
    }
    if (argument == "--isolated") {
      options.isolated = true;
      continue;
    }
    if (argument == "--stop-service") {
      options.stop_service = true;
      continue;
    }
    const auto value = [&](std::string_view name) -> std::optional<std::string> {
      if (i + 1 >= argc) {
        std::fprintf(stderr, "kestrel: %s: missing value\n", std::string(name).c_str());
        return std::nullopt;
      }
      ++i;
      return std::string(argv[i]);
    };
    if (argument == "--config") {
      const auto parsed = value(argument);
      if (!parsed) return 1;
      options.config = *parsed;
    } else if (argument == "--target") {
      const auto parsed = value(argument);
      if (!parsed) return 1;
      options.target = *parsed;
    } else if (argument == "--db") {
      const auto parsed = value(argument);
      if (!parsed) return 1;
      options.db = *parsed;
    } else if (argument == "--provider") {
      const auto parsed = value(argument);
      if (!parsed) return 1;
      options.provider = *parsed;
    } else if (argument == "--overlay") {
      const auto parsed = value(argument);
      if (!parsed) return 1;
      options.overlay = *parsed;
    } else if (argument == "--results") {
      const auto parsed = value(argument);
      if (!parsed) return 1;
      options.results = *parsed;
    } else if (argument == "--apply-id") {
      const auto parsed = value(argument);
      if (!parsed) return 1;
      options.apply_id = *parsed;
    } else if (argument == "--rtc-endpoint") {
      const auto parsed = value(argument);
      if (!parsed) return 1;
      options.rtc_endpoints.push_back(*parsed);
    } else if (argument == "--top") {
      const auto parsed = value(argument);
      if (!parsed) return 1;
      const auto number = str::parse_u64(*parsed);
      if (!number.has_value() || *number == 0 || *number > 100) {
        std::fputs("kestrel: --top: expected 1..100\n", stderr);
        return 1;
      }
      options.top = static_cast<int>(*number);
    } else if (argument == "--attempts") {
      const auto parsed = value(argument);
      if (!parsed) return 1;
      const auto number = str::parse_u64(*parsed);
      if (!number.has_value() || *number < 1 || *number > 20) {
        std::fputs("kestrel: --attempts: expected 1..20\n", stderr);
        return 1;
      }
      options.attempts = static_cast<int>(*number);
    } else if (argument == "--timeout-ms") {
      const auto parsed = value(argument);
      if (!parsed) return 1;
      const auto number = str::parse_u64(*parsed);
      if (!number.has_value() || *number < 100 || *number > 30'000) {
        std::fputs("kestrel: --timeout-ms: expected 100..30000\n", stderr);
        return 1;
      }
      options.timeout_ms = static_cast<int>(*number);
    } else {
      std::fprintf(stderr, "kestrel: unknown auto option '%s'\n", std::string(argument).c_str());
      return 1;
    }
  }
  if (options.config.empty() || options.target.empty()) {
    std::fputs(
        "usage: kestrel auto --config FILE --target strategy.NAME [--db FILE] "
        "[--provider NAME] [--overlay FILE] [--results FILE] [--top N] "
        "[--rtc-endpoint HOST:PORT] [--apply-id ID] [--attempts N] [--timeout-ms N]\n"
        "                    [--dry-run] [--no-apply] [--isolated] [--stop-service] [--json]\n",
        stderr);
    return 1;
  }
  options.target = normalize_target(options.target);
  if (options.db.empty()) {
    options.db = find_default_db(options.config, options.target);
  }
  if (options.db.empty()) {
    std::fputs("kestrel: cannot find strategy database; pass --db FILE\n", stderr);
    return 1;
  }

  std::string error;
  auto database = load_database(options.db, options.target, error);
  if (!database) {
    std::fprintf(stderr, "kestrel: %s\n", error.c_str());
    return 1;
  }
  if (options.overlay.empty() && !options.provider.empty()) {
    options.overlay = provider_overlay_path(options.db, options.provider, options.target);
    if (options.overlay.empty()) {
      std::fprintf(stderr, "kestrel: no overlay for provider '%s'; using the base database\n",
                   options.provider.c_str());
    }
  }
  if (!options.overlay.empty()) {
    if (!apply_overlay(*database, options.overlay, options.target, error)) {
      std::fprintf(stderr, "kestrel: %s\n", error.c_str());
      return 1;
    }
  }
  if (options.top > 0 && static_cast<int>(database->candidates.size()) > options.top) {
    database->candidates.resize(static_cast<std::size_t>(options.top));
  }
  const int attempts = options.attempts != 0 ? options.attempts : database->attempts;
  if (options.timeout_ms == 0) {
    options.timeout_ms = database->timeout_ms;
  }
  if (options.results.empty() && !options.provider.empty()) {
    const std::filesystem::path base = std::filesystem::path(options.db).parent_path();
    const std::string stem = std::filesystem::path(options.db).stem().string();
    options.results = (base / "providers" / options.provider / (stem + ".results.json")).string();
  }

  std::FILE* config_file = std::fopen(options.config.c_str(), "rb");
  if (config_file == nullptr) {
    std::fprintf(stderr, "kestrel: cannot open config '%s'\n", options.config.c_str());
    return 1;
  }
  std::string original_config;
  char buffer[4096];
  for (;;) {
    const std::size_t count = std::fread(buffer, 1, sizeof(buffer), config_file);
    if (count == 0) break;
    original_config.append(buffer, count);
  }
  std::fclose(config_file);
  {
    const auto parsed = cfg::load_config_file(options.config);
    if (!parsed) {
      std::fprintf(stderr, "kestrel: %s\n", parsed.error().message.c_str());
      return 1;
    }
  }
  std::string current_do;
  {
    std::string get_error;
    if (!get_target_do(original_config, options.target, current_do, get_error)) {
      std::fprintf(stderr, "kestrel: %s\n", get_error.c_str());
      return 1;
    }
  }

  std::string config_dir = std::filesystem::path(options.config).parent_path().string();
  if (config_dir.empty()) {
    config_dir = ".";
  }
  const std::string suffix = ".kestrel-auto-" + std::to_string(::getpid());
  const std::string temp_config = config_dir + "/." +
                                  std::filesystem::path(options.config).filename().string() +
                                  suffix + ".toml";
  const std::string hosts_file = "/tmp/kestrel-auto-" + std::to_string(::getpid()) + "-hosts.txt";
  const std::string log_path = "/tmp/kestrel-auto-" + std::to_string(::getpid()) + ".log";

  auto cleanup_files = [&]() {
    std::error_code ec;
    std::filesystem::remove(temp_config, ec);
    std::filesystem::remove(hosts_file, ec);
    std::filesystem::remove(log_path, ec);
  };

  // Dry run: validate every candidate config without touching the daemon.
  if (options.dry_run) {
    std::printf("database: %s\ntarget: strategy.%s\ntest: %s, hosts=%zu, attempts=%d\n",
                options.db.c_str(), options.target.c_str(), database->test_type.c_str(),
                database->test_hosts.size(), attempts);
    for (const Candidate& candidate : database->candidates) {
      std::string edited = original_config;
      std::string edit_error;
      bool valid = replace_target_do(edited, options.target, candidate.do_value, edit_error);
      if (valid && !write_file(temp_config, edited, edit_error)) {
        valid = false;
      }
      if (valid) {
        const auto parsed = cfg::load_config_file(temp_config);
        if (!parsed) {
          valid = false;
          edit_error = parsed.error().message;
        } else {
          const auto compiled = cfg::compile(*parsed);
          if (!compiled) {
            valid = false;
            edit_error = compiled.error().message;
          }
        }
      }
      std::printf("  %-32s %s%s\n", candidate.id.c_str(),
                  valid ? "ok" : "INVALID: ", valid ? "" : edit_error.c_str());
    }
    cleanup_files();
    return 0;
  }

  if (::geteuid() != 0) {
    std::fputs("kestrel: auto needs root (nftables, NFQUEUE, raw sockets); run with sudo\n",
               stderr);
    return 2;
  }
  if (options.isolated && options.stop_service) {
    std::fputs("kestrel: use either --isolated or --stop-service, not both\n", stderr);
    return 1;
  }
  if (!options.rtc_endpoints.empty()) {
    if (database->test_type != "udp_rtc") {
      std::fputs("kestrel: --rtc-endpoint is only valid for udp_rtc databases\n", stderr);
      return 1;
    }
    database->test_hosts = options.rtc_endpoints;
  }
  std::vector<std::string> detected_endpoints;
  if (database->test_type == "udp_rtc" && database->test_hosts.empty()) {
    const std::string endpoint = detect_active_rtc_endpoint();
    if (!endpoint.empty()) {
      detected_endpoints.push_back(endpoint);
      options.rtc_endpoints.push_back(endpoint);
      database->test_hosts = options.rtc_endpoints;
      std::fprintf(stderr, "kestrel: detected active Discord RTC endpoint %s\n", endpoint.c_str());
    } else {
      std::fputs(
          "kestrel: no active Discord voice endpoint detected. Join a voice call first\n"
          "and keep it running, or pass --rtc-endpoint IP:PORT.\n",
          stderr);
      return 1;
    }
  }
  const bool already_isolated = std::getenv("KESTREL_AUTO_ISOLATED") != nullptr;
  const bool host_active = service_active() || process_running();
  if (!options.no_service && !already_isolated &&
      (options.isolated || (host_active && !options.stop_service))) {
    const std::string script = find_isolated_script(options.self);
    if (script.empty()) {
      std::fputs(
          "kestrel: host Kestrel is running; cannot find scripts/auto-isolated.sh.\n"
          "Run from the repository or use --stop-service to stop it temporarily.\n",
          stderr);
      return 1;
    }
    std::fputs(host_active
                   ? "kestrel: host Kestrel is running; switching auto to an isolated network "
                     "namespace (host service stays up)\n"
                   : "kestrel: starting auto in an isolated network namespace\n",
               stderr);
    std::fflush(stderr);
    ::setenv("KESTREL_BIN", options.self.c_str(), 1);
    std::vector<std::string> exec_args;
    exec_args.push_back(script);
    for (int i = 1; i < argc; ++i) {
      exec_args.emplace_back(argv[i]);
    }
    for (const std::string& endpoint : detected_endpoints) {
      exec_args.emplace_back("--rtc-endpoint");
      exec_args.emplace_back(endpoint);
    }
    std::vector<char*> exec_argv;
    exec_argv.reserve(exec_args.size() + 1);
    for (std::string& argument : exec_args) {
      exec_argv.push_back(argument.data());
    }
    exec_argv.push_back(nullptr);
    ::execv(script.c_str(), exec_argv.data());
    std::fprintf(stderr, "kestrel: cannot execute %s: %s\n", script.c_str(), std::strerror(errno));
    return 1;
  }
  if (database->test_type == "tls_handshake" &&
      filter_resolvable_hosts(database->test_hosts) == 0) {
    std::fputs("kestrel: no test hosts resolve; check the strategy database\n", stderr);
    return 1;
  }
  const bool service_was_active = !options.no_service && service_active();
  if (service_was_active) {
    service_stop();
    ::usleep(300'000);
  }
  if (process_running()) {
    if (service_was_active) {
      service_start();
    }
    std::fputs("kestrel: another kestrel daemon is running; stop it before auto\n", stderr);
    return 1;
  }
  for (const std::string& host : database->test_hosts) {
    if (host.find_first_of(" \t\r\n") != std::string::npos) {
      std::fprintf(stderr, "kestrel: invalid test host '%s'\n", host.c_str());
      return 1;
    }
  }
  {
    std::FILE* hosts = std::fopen(hosts_file.c_str(), "wb");
    if (hosts == nullptr) {
      std::fputs("kestrel: cannot write temporary host list\n", stderr);
      return 1;
    }
    for (const std::string& host : database->test_hosts) {
      std::fprintf(hosts, "%s\n", host.c_str());
    }
    std::fclose(hosts);
  }

  ::signal(SIGINT, on_signal);
  ::signal(SIGTERM, on_signal);

  bool success = true;
  pid_t daemon_pid = -1;
  auto restore = [&]() {
    if (daemon_pid > 0) {
      stop_daemon(daemon_pid);
      daemon_pid = -1;
    }
    if (service_was_active) {
      service_start();
    }
    cleanup_files();
  };

  // Baseline and current use fewer attempts; candidates are staged below.
  const int baseline_attempts = std::min(attempts, 2);
  const int current_attempts = std::min(attempts, 3);
  TestRun baseline_run = run_tests(options, *database, hosts_file, baseline_attempts, true);
  if (baseline_run.error == "interrupted" || g_stop != 0) {
    restore();
    return 130;
  }
  const Measurement baseline = summarize(baseline_run, database->test_hosts);

  // Current target strategy as the reference.
  if (!write_file(temp_config, original_config, error)) {
    std::fprintf(stderr, "kestrel: %s\n", error.c_str());
    restore();
    return 1;
  }
  std::string start_error;
  daemon_pid = start_daemon(temp_config, log_path, start_error);
  if (daemon_pid < 0) {
    std::fprintf(stderr, "kestrel: cannot start kestrel for the current strategy: %s\n%s",
                 start_error.c_str(),
                 tail_lines(
                     [&]() {
                       std::FILE* file = std::fopen(log_path.c_str(), "rb");
                       std::string log;
                       if (file != nullptr) {
                         char chunk[4096];
                         for (;;) {
                           const std::size_t n = std::fread(chunk, 1, sizeof(chunk), file);
                           if (n == 0) break;
                           log.append(chunk, n);
                         }
                         std::fclose(file);
                       }
                       return log;
                     }(),
                     5)
                     .c_str());
    restore();
    return 1;
  }
  TestRun current_run = run_tests(options, *database, hosts_file, current_attempts, false);
  stop_daemon(daemon_pid);
  daemon_pid = -1;
  if (g_stop != 0) {
    restore();
    return 130;
  }
  const Measurement current = summarize(current_run, database->test_hosts);

  struct Row {
    Candidate candidate;
    Measurement measurement;
    bool valid{true};
    std::string reason;
  };
  std::vector<Row> rows;
  for (const Candidate& candidate : database->candidates) {
    if (g_stop != 0) break;
    Row row;
    row.candidate = candidate;
    if (std::string_view(str::trim(candidate.do_value)) ==
        std::string_view(str::trim(current_do))) {
      row.valid = false;
      row.reason = "same as current strategy";
      rows.push_back(std::move(row));
      continue;
    }
    std::string edited = original_config;
    std::string edit_error;
    if (!replace_target_do(edited, options.target, candidate.do_value, edit_error) ||
        !write_file(temp_config, edited, edit_error)) {
      row.valid = false;
      row.reason = edit_error;
      rows.push_back(std::move(row));
      continue;
    }
    {
      const auto parsed = cfg::load_config_file(temp_config);
      if (!parsed) {
        row.valid = false;
        row.reason = parsed.error().message;
        rows.push_back(std::move(row));
        continue;
      }
      const auto compiled = cfg::compile(*parsed);
      if (!compiled) {
        row.valid = false;
        row.reason = compiled.error().message;
        rows.push_back(std::move(row));
        continue;
      }
    }
    // Every TLS test host must match the target strategy, otherwise the test
    // would measure a different strategy.
    std::string mismatch;
    if (database->test_type == "tls_handshake") {
      for (const std::string& host : database->test_hosts) {
        const ProcResult probe =
            run_capture({options.self, "probe", "--config", temp_config, "--host", host});
        const std::string output = probe.out + "\n" + probe.err;
        const std::size_t position = output.find("strategy=");
        std::string selected;
        if (position != std::string::npos) {
          const std::size_t begin = position + std::strlen("strategy=");
          const std::size_t end = output.find_first_of(" \n", begin);
          selected = output.substr(begin, end == std::string::npos ? end : end - begin);
        }
        if (!selected.empty() && selected != "strategy." + options.target &&
            selected != options.target) {
          mismatch = host + " selects " + selected;
          break;
        }
      }
    }
    if (!mismatch.empty()) {
      row.valid = false;
      row.reason = mismatch;
      rows.push_back(std::move(row));
      continue;
    }
    daemon_pid = start_daemon(temp_config, log_path, start_error);
    if (daemon_pid < 0) {
      row.valid = false;
      row.reason = "daemon: " + start_error;
      rows.push_back(std::move(row));
      continue;
    }
    TestRun run =
        run_candidate_tests(options, *database, hosts_file, database->test_hosts, attempts);
    stop_daemon(daemon_pid);
    daemon_pid = -1;
    row.measurement = summarize(run, database->test_hosts);
    if (attempts > 1 && run.attempts.size() < static_cast<std::size_t>(attempts)) {
      row.measurement.early = true;
    }
    rows.push_back(std::move(row));
  }

  if (g_stop != 0) {
    restore();
    return 130;
  }

  // Choose the best valid candidate.
  const Row* best = nullptr;
  for (const Row& row : rows) {
    if (!row.valid || row.measurement.error == "interrupted" || row.measurement.attempts_ok == 0) {
      continue;
    }
    if (best == nullptr || better_than(row.measurement, best->measurement)) {
      best = &row;
    }
  }
  bool forced = false;
  if (!options.apply_id.empty()) {
    best = nullptr;
    for (const Row& row : rows) {
      if (row.candidate.id == options.apply_id) {
        best = &row;
        break;
      }
    }
    if (best == nullptr) {
      std::fprintf(stderr, "kestrel: --apply-id: candidate '%s' is not in the database\n",
                   options.apply_id.c_str());
      restore();
      return 1;
    }
    if (!best->valid || best->measurement.attempts_ok == 0) {
      std::fprintf(stderr, "kestrel: --apply-id: candidate '%s' did not pass any attempt\n",
                   options.apply_id.c_str());
      restore();
      return 1;
    }
    forced = true;
  }
  const bool apply =
      !options.no_apply && best != nullptr && (forced || better_than(best->measurement, current));
  bool applied = false;
  if (apply) {
    struct stat config_stat{};
    const bool have_owner = ::stat(options.config.c_str(), &config_stat) == 0;
    auto keep_owner = [&](const std::string& path) {
      if (!have_owner) return;
      static_cast<void>(::chown(path.c_str(), config_stat.st_uid, config_stat.st_gid));
      static_cast<void>(::chmod(path.c_str(), config_stat.st_mode & 07777));
    };
    const std::string backup = options.config + ".bak";
    if (!write_file(backup, original_config, error)) {
      std::fprintf(stderr, "kestrel: cannot write backup: %s\n", error.c_str());
      success = false;
    } else {
      keep_owner(backup);
      std::string edited = original_config;
      if (!replace_target_do(edited, options.target, best->candidate.do_value, error) ||
          !write_file(options.config, edited, error)) {
        std::fprintf(stderr, "kestrel: cannot apply candidate: %s\n", error.c_str());
        success = false;
      } else {
        keep_owner(options.config);
        applied = true;
      }
    }
  }

  if (options.json) {
    std::printf(
        "{\"mode\":\"auto\",\"target\":\"strategy.%s\",\"baseline\":{\"ok\":%d,\"attempts\":%d},"
        "\"current\":{\"ok\":%d,\"attempts\":%d},\"best\":",
        options.target.c_str(), baseline.attempts_ok, baseline.attempts, current.attempts_ok,
        current.attempts);
    if (best == nullptr) {
      std::fputs("null", stdout);
    } else {
      std::printf("{\"id\":\"%s\",\"ok\":%d,\"attempts\":%d,\"median_ms\":%.0f}",
                  best->candidate.id.c_str(), best->measurement.attempts_ok,
                  best->measurement.attempts, best->measurement.median_ms);
    }
    std::printf(",\"better\":%s,\"applied\":%s}\n",
                (best != nullptr && better_than(best->measurement, current)) ? "true" : "false",
                applied ? "true" : "false");
  } else {
    std::printf("baseline (no kestrel)\n");
    print_measurement_row("baseline", baseline, attempts);
    std::printf("\ncurrent strategy.%s\n", options.target.c_str());
    print_measurement_row("current", current, attempts);
    std::printf("\ncandidates (%d attempts, %zu hosts)\n", attempts, database->test_hosts.size());
    for (const Row& row : rows) {
      if (!row.valid) {
        std::printf("%-34s invalid: %s\n", row.candidate.id.c_str(), row.reason.c_str());
        continue;
      }
      print_measurement_row(row.candidate.id, row.measurement, attempts);
    }
    if (best != nullptr) {
      const bool beats_current = better_than(best->measurement, current);
      std::printf("\nbest candidate: %s", best->candidate.id.c_str());
      if (apply) {
        std::printf(" (%s to %s, backup %s.bak)\n", forced ? "applied by --apply-id" : "applied",
                    options.config.c_str(), options.config.c_str());
      } else if (beats_current && options.no_apply) {
        std::printf(" (would be applied; skipped by --no-apply)\n");
      } else {
        std::printf(
            " (not better than current: %d/%d vs %d/%d, %.0f ms vs %.0f ms; "
            "config unchanged)\n",
            best->measurement.attempts_ok, best->measurement.attempts, current.attempts_ok,
            current.attempts, best->measurement.median_ms, current.median_ms);
      }
    } else {
      std::printf("\nno valid candidate\n");
    }
  }

  if (!options.results.empty()) {
    std::error_code ec;
    const std::filesystem::path result_path(options.results);
    if (result_path.has_parent_path()) {
      std::filesystem::create_directories(result_path.parent_path(), ec);
    }
    std::string text =
        "{\n  \"version\": 1,\n  \"provider\": \"" + json_escape(options.provider) +
        "\",\n  \"target\": \"strategy." + json_escape(options.target) +
        "\",\n  \"attempts\": " + std::to_string(attempts) +
        ",\n  \"baseline\": {\"ok\": " + std::to_string(baseline.attempts_ok) +
        ", \"attempts\": " + std::to_string(baseline.attempts) +
        ", \"hosts_ok\": " + std::to_string(baseline.hosts_ok) + ", \"median_ms\": " +
        (baseline.median_ms >= 0 ? std::to_string(static_cast<long>(baseline.median_ms)) : "null") +
        "},\n  \"current\": {\"ok\": " + std::to_string(current.attempts_ok) +
        ", \"attempts\": " + std::to_string(current.attempts) +
        ", \"hosts_ok\": " + std::to_string(current.hosts_ok) + ", \"median_ms\": " +
        (current.median_ms >= 0 ? std::to_string(static_cast<long>(current.median_ms)) : "null") +
        "},\n  \"candidates\": [\n";
    for (std::size_t index = 0; index < rows.size(); ++index) {
      const Row& row = rows[index];
      text += "    {\"id\": \"" + json_escape(row.candidate.id) + "\", \"do\": \"" +
              json_escape(row.candidate.do_value) +
              "\", \"valid\": " + (row.valid ? "true" : "false") +
              ", \"ok\": " + std::to_string(row.measurement.attempts_ok) +
              ", \"attempts\": " + std::to_string(row.measurement.attempts) +
              ", \"hosts_ok\": " + std::to_string(row.measurement.hosts_ok) + ", \"median_ms\": " +
              (row.measurement.median_ms >= 0
                   ? std::to_string(static_cast<long>(row.measurement.median_ms))
                   : "null") +
              ", \"reason\": \"" + json_escape(row.reason) + "\"}" +
              (index + 1 < rows.size() ? "," : "") + "\n";
    }
    text += "  ]\n}\n";
    if (write_file(options.results, text, error)) {
      if (!options.json) {
        std::printf("results: %s\n", options.results.c_str());
      }
    } else {
      std::fprintf(stderr, "kestrel: cannot write results: %s\n", error.c_str());
    }
  }

  restore();
  return success ? 0 : 1;
}

}  // namespace kestrel::app
