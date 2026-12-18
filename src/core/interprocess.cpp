#include "gateway/core/interprocess.hpp"
#include "gateway/core/runtime_health.hpp"
#include "thread"
#include "chrono"
#include "spdlog/spdlog.h"
#include "gateway/modules/ipc/tcp_socket.hpp"

#include <cstdlib>
#include <string>

namespace core
{
    namespace interprocess
    {
        namespace
        {
            // Stop moving messages into the socket once this much is waiting on
            // a slow/stalled hub; the rest stays in messageProtocol_, which is
            // itself size-capped. Without this the socket queue grew unbounded.
            constexpr std::size_t kSocketTxHighWaterBytes = 512 * 1024;
            constexpr auto kListenRetryDelay = std::chrono::seconds(2);

            std::string environment_or(const char* name, const char* fallback)
            {
                const char* value = std::getenv(name);
                return value && *value ? value : fallback;
            }

            std::uint16_t ipc_port()
            {
                const long port = std::strtol(environment_or("GATEWAY_CORE_IPC_PORT", "8765").c_str(), nullptr, 10);
                return port > 0 && port <= 65535 ? static_cast<std::uint16_t>(port) : 8765;
            }
        }

        void main()
        {
            module::ipc::tcpSocket socket;
            const std::string bindAddress = environment_or("GATEWAY_CORE_IPC_BIND", "127.0.0.1");
            const std::uint16_t port = ipc_port();
            core::health::failureLog listenLog("IPC server " + bindAddress + ":" + std::to_string(port));
            core::health::failureLog loopLog("IPC loop");

            auto nextListenAttempt = std::chrono::steady_clock::now();
            bool wasConnected = false;
            SPDLOG_INFO("IPC thread running");

            while (true)
            {
                core::health::beat(core::health::worker::ipc);
                try
                {
                    const auto state = socket.get_state();
                    const bool needsServer = state == module::ipc::tcpSocket::state::idle
                        || state == module::ipc::tcpSocket::state::closed
                        || state == module::ipc::tcpSocket::state::error;
                    if (needsServer)
                    {
                        if (std::chrono::steady_clock::now() >= nextListenAttempt)
                        {
                            if (socket.start_server(port, bindAddress))
                                listenLog.ok();
                            else
                            {
                                // e.g. port still held by a previous instance:
                                // keep retrying instead of leaving the thread dead.
                                listenLog.failed(socket.last_error());
                                nextListenAttempt = std::chrono::steady_clock::now() + kListenRetryDelay;
                            }
                        }
                    }
                    else
                    {
                        socket.poll_once(50);
                    }

                    const bool connected = socket.is_connected();
                    if (connected)
                    {
                        if (auto data = socket.get_received(); data.has_value())
                            messageProtocol_.receive(*data);

                        while (socket.pending_tx_bytes() < kSocketTxHighWaterBytes)
                        {
                            auto tx = messageProtocol_.get_next_tx();
                            if (!tx) break;
                            socket.send_data(std::as_bytes(std::span{tx->data(), tx->size()}));
                        }
                    }

                    if (connected != wasConnected)
                    {
                        if (!connected)
                        {
                            // A frame cut off by the disconnect must not be
                            // completed by bytes from the next connection.
                            messageProtocol_.reset_rx();
                            SPDLOG_WARN("Hub IPC connection lost; waiting for it to reconnect");
                        }
                        wasConnected = connected;
                    }
                    loopLog.ok();
                }
                catch (const std::exception& exception)
                {
                    loopLog.failed(exception.what());
                    socket.close();
                    messageProtocol_.reset_rx();
                    wasConnected = false;
                }

                std::this_thread::sleep_for(std::chrono::milliseconds(50));
            }
        }
    }
}
