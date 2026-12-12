#include "windows/win_divert.h"

#include <windows.h>

#include <windivert.h>

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <deque>
#include <functional>
#include <map>
#include <mutex>
#include <span>
#include <thread>
#include <utility>
#include <vector>

#include "engine/engine_pipeline.h"
#include "packets/pkt.h"
#include "windows/win_common.h"

namespace kestrel::windows {

namespace {

constexpr std::size_t k_packet_buffer = 65535;
constexpr std::size_t k_queue_length = 8192;
constexpr std::size_t k_max_holds = 8192;
constexpr std::size_t k_max_pending = 4096;

HANDLE g_handle = nullptr;
volatile LONG g_stop = 0;

BOOL WINAPI console_handler(DWORD event) {
  if (event == CTRL_C_EVENT || event == CTRL_BREAK_EVENT || event == CTRL_CLOSE_EVENT) {
    ::InterlockedExchange(&g_stop, 1);
    if (g_handle != nullptr) {
      static_cast<void>(::WinDivertShutdown(g_handle, WINDIVERT_SHUTDOWN_BOTH));
    }
    return TRUE;
  }
  return FALSE;
}

struct RawPacket {
  std::vector<std::uint8_t> bytes;
  WINDIVERT_ADDRESS address{};
};

struct PacketQueue {
  std::mutex mutex;
  std::deque<RawPacket> packets;

  bool push(RawPacket packet) {
    const std::lock_guard<std::mutex> lock(mutex);
    if (packets.size() >= k_max_pending) {
      return false;
    }
    packets.push_back(std::move(packet));
    return true;
  }

  bool pop(RawPacket& out) {
    const std::lock_guard<std::mutex> lock(mutex);
    if (packets.empty()) {
      return false;
    }
    out = std::move(packets.front());
    packets.pop_front();
    return true;
  }
};

void reader_thread(PacketQueue& queue) {
  std::vector<std::uint8_t> buffer(k_packet_buffer);
  while (::InterlockedCompareExchange(&g_stop, 0, 0) == 0) {
    WINDIVERT_ADDRESS address{};
    UINT received = 0;
    if (::WinDivertRecv(g_handle, buffer.data(), static_cast<UINT>(buffer.size()), &received,
                        &address) == 0) {
      if (::InterlockedCompareExchange(&g_stop, 0, 0) != 0) {
        break;
      }
      const DWORD error = ::GetLastError();
      if (error == ERROR_OPERATION_ABORTED) {
        break;
      }
      std::fprintf(stderr, "kestrel: WinDivertRecv failed (error %lu)\n",
                   static_cast<unsigned long>(error));
      ::InterlockedExchange(&g_stop, 1);
      break;
    }
    RawPacket packet;
    packet.bytes.assign(buffer.begin(), buffer.begin() + received);
    packet.address = address;
    if (!queue.push(std::move(packet))) {
      std::fprintf(stderr, "kestrel: packet queue overflow, passing a packet through\n");
      UINT sent = 0;
      static_cast<void>(::WinDivertSend(g_handle, buffer.data(), received, &sent, &address));
    }
  }
}

struct HeldPacket {
  std::vector<std::uint8_t> bytes;
  WINDIVERT_ADDRESS address{};
};

struct Backend {
  engine::Pipeline pipeline;
  std::map<std::uint32_t, HeldPacket> held;
  std::uint32_t next_id{1};
  std::uint64_t seen{0};
  std::uint64_t accepted{0};
  std::uint64_t dropped{0};
  std::uint64_t emitted{0};
  std::uint64_t malformed{0};
  std::uint64_t send_failures{0};

  explicit Backend(const cfg::CompiledConfig& compiled) : pipeline(compiled) {}

  bool send_packet(const std::vector<std::uint8_t>& bytes, const WINDIVERT_ADDRESS& address) {
    if (bytes.empty()) {
      return false;
    }
    UINT sent = 0;
    if (::WinDivertSend(g_handle, bytes.data(), static_cast<UINT>(bytes.size()), &sent, &address) ==
        0) {
      ++send_failures;
      return false;
    }
    return true;
  }

  void pass_through(std::span<const std::uint8_t> bytes, const WINDIVERT_ADDRESS& address) {
    UINT sent = 0;
    static_cast<void>(
        ::WinDivertSend(g_handle, bytes.data(), static_cast<UINT>(bytes.size()), &sent, &address));
    ++accepted;
  }

  void accept_held(std::uint32_t id) {
    auto it = held.find(id);
    if (it == held.end()) {
      return;
    }
    send_packet(it->second.bytes, it->second.address);
    held.erase(it);
  }

  void send_emissions(const engine::PendingPlan& plan) {
    WINDIVERT_ADDRESS address{};
    bool have_address = false;
    for (std::uint32_t id : plan.drop_ids) {
      if (auto it = held.find(id); it != held.end()) {
        address = it->second.address;
        have_address = true;
        break;
      }
    }
    for (std::uint32_t id : plan.accept_ids) {
      if (auto it = held.find(id); it != held.end()) {
        address = it->second.address;
        have_address = true;
        break;
      }
    }
    if (!have_address) {
      std::fprintf(stderr, "kestrel: plan has no captured address, accepting originals\n");
      for (std::uint32_t id : plan.drop_ids) {
        accept_held(id);
      }
      for (std::uint32_t id : plan.accept_ids) {
        accept_held(id);
      }
      return;
    }
    address.direction = WINDIVERT_DIRECTION_OUTBOUND;
    bool first = true;
    bool ok = true;
    for (const engine::Emission& emission : plan.emissions) {
      if (first && plan.delay_after_first_us > 0) {
        ::Sleep(plan.delay_after_first_us / 1000U);
      }
      if (!send_packet(emission.bytes, address)) {
        ok = false;
        break;
      }
      ++emitted;
      first = false;
    }
    if (!ok) {
      // Transactional executor, same as on Linux: never drop the originals
      // when the replacement packets did not reach the wire.
      for (std::uint32_t id : plan.drop_ids) {
        accept_held(id);
      }
    } else {
      for (std::uint32_t id : plan.drop_ids) {
        held.erase(id);
        ++dropped;
      }
      for (std::uint32_t id : plan.accept_ids) {
        accept_held(id);
      }
    }
  }

  void dispatch() {
    const auto now =
        static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                       std::chrono::steady_clock::now().time_since_epoch())
                                       .count());
    pipeline.expire(now);
    for (std::uint32_t id : pipeline.take_releases()) {
      accept_held(id);
    }
    for (const engine::PendingPlan& plan : pipeline.take_plans()) {
      send_emissions(plan);
    }
  }

  void on_packet(std::span<const std::uint8_t> bytes, const WINDIVERT_ADDRESS& address) {
    ++seen;
    const auto view = pkt::parse(bytes);
    if (!view) {
      ++malformed;
      pass_through(bytes, address);
      return;
    }
    const std::uint32_t id = next_id++;
    const bool egress = address.direction == WINDIVERT_DIRECTION_OUTBOUND;
    const engine::Verdict verdict = pipeline.on_packet(*view, id, egress);
    if (verdict == engine::Verdict::hold) {
      if (held.size() >= k_max_holds) {
        pass_through(bytes, address);
        return;
      }
      HeldPacket held_packet;
      held_packet.bytes.assign(bytes.begin(), bytes.end());
      held_packet.address = address;
      held.emplace(id, std::move(held_packet));
    } else if (verdict == engine::Verdict::accept) {
      pass_through(bytes, address);
    } else {
      ++dropped;
    }
  }

  void release_all() {
    for (auto& entry : held) {
      send_packet(entry.second.bytes, entry.second.address);
    }
    held.clear();
  }
};

void print_stats(const Backend& backend) {
  std::fprintf(stderr,
               "kestrel: seen=%llu accepted=%llu dropped=%llu emitted=%llu malformed=%llu "
               "send_failures=%llu held=%llu\n",
               static_cast<unsigned long long>(backend.seen),
               static_cast<unsigned long long>(backend.accepted),
               static_cast<unsigned long long>(backend.dropped),
               static_cast<unsigned long long>(backend.emitted),
               static_cast<unsigned long long>(backend.malformed),
               static_cast<unsigned long long>(backend.send_failures),
               static_cast<unsigned long long>(backend.held.size()));
}

}  // namespace

int run_intercept(const cfg::CompiledConfig& compiled) {
  if (!is_admin()) {
    std::fprintf(stderr, "kestrel: administrator rights are required for WinDivert\n");
    return 2;
  }

  g_handle = ::WinDivertOpen("ip and (tcp or udp)", WINDIVERT_LAYER_NETWORK, 0, 0);
  if (g_handle == INVALID_HANDLE_VALUE) {
    std::fprintf(stderr,
                 "kestrel: WinDivertOpen failed (error %lu); is WinDivert.dll/.sys next to "
                 "kestrel.exe?\n",
                 static_cast<unsigned long>(::GetLastError()));
    return 75;
  }
  static_cast<void>(::WinDivertSetParam(g_handle, WINDIVERT_PARAM_QUEUE_LEN, k_queue_length));
  static_cast<void>(::WinDivertSetParam(g_handle, WINDIVERT_PARAM_QUEUE_TIME, 2000));
  static_cast<void>(::SetConsoleCtrlHandler(console_handler, TRUE));
  ::InterlockedExchange(&g_stop, 0);

  PacketQueue queue;
  Backend backend(compiled);
  std::thread reader(reader_thread, std::ref(queue));
  std::fprintf(stderr, "kestrel: WinDivert backend ready, stopping with Ctrl+C\n");

  while (::InterlockedCompareExchange(&g_stop, 0, 0) == 0) {
    ::Sleep(10);
    RawPacket packet;
    while (queue.pop(packet)) {
      backend.on_packet(std::span<const std::uint8_t>(packet.bytes.data(), packet.bytes.size()),
                        packet.address);
    }
    backend.dispatch();
  }

  ::WinDivertShutdown(g_handle, WINDIVERT_SHUTDOWN_BOTH);
  if (reader.joinable()) {
    reader.join();
  }
  backend.release_all();
  print_stats(backend);
  ::SetConsoleCtrlHandler(console_handler, FALSE);
  ::WinDivertClose(g_handle);
  g_handle = nullptr;
  return 0;
}

}  // namespace kestrel::windows
