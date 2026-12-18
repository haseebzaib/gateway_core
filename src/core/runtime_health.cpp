#include "gateway/core/runtime_health.hpp"

#include "spdlog/spdlog.h"
#include "spdlog/pattern_formatter.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <thread>

#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

namespace core::health
{
    namespace
    {
        // A worker that has not completed a loop iteration for this long is
        // considered hung. Generous on purpose: the sensor thread can block for
        // a few seconds while a serial/Modbus device is (re)opened.
        constexpr std::int64_t kStaleAfterMs = 60'000;
        // Supervision cadence when systemd did not ask for a watchdog.
        constexpr std::int64_t kDefaultCheckMs = 5'000;

        constexpr std::array<const char*, 3> kWorkerNames {"ipc", "sensor", "device"};
        std::array<std::atomic<std::int64_t>, 3> lastBeatMs {};

        std::int64_t steady_ms()
        {
            return std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now().time_since_epoch()).count();
        }

        // Writes "<N>" so journald stores each line at the right priority
        // (stdout of a systemd service is parsed with SyslogLevelPrefix=yes).
        // Priority <= 2 (critical) makes journald sync to disk at once, which
        // is what keeps the last words of a crash.
        class syslogPriorityFlag final : public spdlog::custom_flag_formatter
        {
        public:
            void format(const spdlog::details::log_msg& msg, const std::tm&, spdlog::memory_buf_t& dest) override
            {
                char priority = '6';
                switch (msg.level)
                {
                case spdlog::level::trace:
                case spdlog::level::debug: priority = '7'; break;
                case spdlog::level::info: priority = '6'; break;
                case spdlog::level::warn: priority = '4'; break;
                case spdlog::level::err: priority = '3'; break;
                case spdlog::level::critical: priority = '2'; break;
                default: break;
                }
                const char text[3] {'<', priority, '>'};
                dest.append(text, text + 3);
            }

            std::unique_ptr<custom_flag_formatter> clone() const override
            {
                return std::make_unique<syslogPriorityFlag>();
            }
        };

        // sd_notify without linking libsystemd: one datagram to $NOTIFY_SOCKET.
        bool notify_systemd(std::string_view message)
        {
            const char* path = std::getenv("NOTIFY_SOCKET");
            if (!path || !*path) return false;

            sockaddr_un address {};
            address.sun_family = AF_UNIX;
            const std::size_t length = std::strlen(path);
            if (length >= sizeof(address.sun_path)) return false;
            std::memcpy(address.sun_path, path, length);
            if (address.sun_path[0] == '@') address.sun_path[0] = '\0'; // abstract namespace

            const int fd = ::socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
            if (fd < 0) return false;
            const auto addressLength = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + length);
            const ssize_t sent = ::sendto(fd, message.data(), message.size(), MSG_NOSIGNAL,
                reinterpret_cast<const sockaddr*>(&address), addressLength);
            ::close(fd);
            return sent == static_cast<ssize_t>(message.size());
        }

        [[noreturn]] void on_terminate()
        {
            std::string reason = "std::terminate called without an active exception";
            if (const std::exception_ptr active = std::current_exception())
            {
                try
                {
                    std::rethrow_exception(active);
                }
                catch (const std::exception& exception)
                {
                    reason = std::string("uncaught exception: ") + exception.what();
                }
                catch (...)
                {
                    reason = "uncaught non-standard exception";
                }
            }
            SPDLOG_CRITICAL("gateway_core terminating: {}", reason);
            if (auto logger = spdlog::default_logger()) logger->flush();
            std::abort(); // SIGABRT -> core dump for post-mortem
        }
    }

    void init_logging()
    {
        auto formatter = std::make_unique<spdlog::pattern_formatter>();
        // Under systemd, journald timestamps every line; the prefix sets its
        // priority. Run by hand in a terminal, keep the usual readable layout.
        if (std::getenv("JOURNAL_STREAM"))
            formatter->add_flag<syslogPriorityFlag>('*').set_pattern("%*[%l] [%s:%#] %v");
        else
            formatter->set_pattern("[%Y-%m-%d %H:%M:%S.%e] [%^%l%$] [%s:%#] %v");
        spdlog::set_formatter(std::move(formatter));

        const char* level = std::getenv("GATEWAY_CORE_LOG_LEVEL");
        spdlog::set_level(level && *level ? spdlog::level::from_str(level) : spdlog::level::info);
        // stdout to a pipe is block-buffered: without a per-line flush the last
        // lines before a crash would die in the libc buffer.
        spdlog::flush_on(spdlog::level::trace);
    }

    void install_crash_handlers()
    {
        std::set_terminate(on_terminate);
    }

    void beat(worker who)
    {
        lastBeatMs[static_cast<std::size_t>(who)].store(steady_ms(), std::memory_order_relaxed);
    }

    void supervise()
    {
        const std::int64_t start = steady_ms();
        for (auto& beatMs : lastBeatMs)
            if (beatMs.load(std::memory_order_relaxed) == 0) beatMs.store(start, std::memory_order_relaxed);

        std::int64_t checkMs = kDefaultCheckMs;
        const char* watchdogUsec = std::getenv("WATCHDOG_USEC");
        const bool watchdog = watchdogUsec && *watchdogUsec;
        if (watchdog)
        {
            const std::int64_t intervalMs = std::strtoll(watchdogUsec, nullptr, 10) / 1000;
            if (intervalMs > 0) checkMs = std::max<std::int64_t>(500, intervalMs / 3);
        }

        notify_systemd("READY=1");
        SPDLOG_INFO("gateway_core supervising {} worker threads (watchdog {})",
            lastBeatMs.size(), watchdog ? "enabled" : "not requested");

        std::array<bool, 3> stale {};
        while (true)
        {
            const std::int64_t now = steady_ms();
            bool allHealthy = true;
            for (std::size_t index = 0; index < lastBeatMs.size(); ++index)
            {
                const std::int64_t ageMs = now - lastBeatMs[index].load(std::memory_order_relaxed);
                const bool isStale = ageMs > kStaleAfterMs;
                if (isStale && !stale[index])
                    SPDLOG_CRITICAL("worker thread '{}' has made no progress for {} ms; "
                        "withholding watchdog so systemd restarts gateway_core",
                        kWorkerNames[index], ageMs);
                else if (!isStale && stale[index])
                    SPDLOG_WARN("worker thread '{}' is progressing again", kWorkerNames[index]);
                stale[index] = isStale;
                allHealthy = allHealthy && !isStale;
            }
            if (allHealthy) notify_systemd("WATCHDOG=1");
            std::this_thread::sleep_for(std::chrono::milliseconds(checkMs));
        }
    }

    failureLog::failureLog(std::string where) : where_(std::move(where)) {}

    void failureLog::failed(std::string_view error)
    {
        if (!failing_ || error != lastError_)
        {
            if (failing_ && repeats_ > 0)
                SPDLOG_WARN("{}: previous error repeated {} more time(s)", where_, repeats_);
            SPDLOG_ERROR("{}: {}", where_, error);
            lastError_.assign(error);
            repeats_ = 0;
            failing_ = true;
            return;
        }
        ++repeats_;
    }

    void failureLog::ok()
    {
        if (!failing_) return;
        SPDLOG_INFO("{}: recovered (last error repeated {} more time(s))", where_, repeats_);
        failing_ = false;
        repeats_ = 0;
        lastError_.clear();
    }
}
