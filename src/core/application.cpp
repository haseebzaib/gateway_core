#include "spdlog/spdlog.h"
#include "gateway/core/application.hpp"
#include "gateway/core/interprocess.hpp"
#include "gateway/core/sensorprocess.hpp"
#include "gateway/core/deviceprocess.hpp"
#include "gateway/core/runtime_health.hpp"
#include "thread"

namespace core::application
{
    void run()
    {
        core::health::init_logging();
        core::health::install_crash_handlers();
        SPDLOG_INFO("Application started");

        std::jthread threadIpc(core::interprocess::main);
        std::jthread threadSensorProcess(core::sensorprocess::main);
        std::jthread threadDeviceProcess(core::deviceprocess::main);

        // Workers never return; the main thread watches them and keeps the
        // systemd watchdog fed only while all of them are making progress.
        core::health::supervise();
    }
}
