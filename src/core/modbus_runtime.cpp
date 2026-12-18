#include "gateway/core/modbus_runtime.hpp"
#include "gateway/core/runtime_health.hpp"
#include "spdlog/spdlog.h"
#include <algorithm>
#include <chrono>
#include <sstream>
#include <thread>

namespace core::sensorprocess
{
    modbusRuntime::modbusRuntime(module::message_protocol::messageProtocol& protocol)
        : protocol_(protocol)
    {
    }

    modbusRuntime::~modbusRuntime()
    {
        stop();
    }

    void modbusRuntime::apply_rtu(const rs485Config& config)
    {
        stop();
        if (!config.enabled)
        {
            SPDLOG_INFO("Modbus RTU {} disabled", config.portName);
            return;
        }
        start("modbusRtu", config.portName, config.modbus.pollInterval,
            [settings = config.modbus](module::modbus::client& client) { return client.connect_rtu(settings); });
    }

    void modbusRuntime::apply_tcp(const modbusTcpConnectionConfig& config)
    {
        stop();
        if (!config.enabled)
        {
            SPDLOG_INFO("Modbus TCP {} disabled", config.modbus.id);
            return;
        }
        start("modbusTcp", config.modbus.id, config.modbus.pollInterval,
            [settings = config.modbus](module::modbus::client& client) { return client.connect_tcp(settings); });
    }

    void modbusRuntime::stop()
    {
        if (!worker_.joinable()) return;
        worker_.request_stop();
        worker_.join();
    }

    void modbusRuntime::apply_anomaly_rules(const nlohmann::json& payload)
    {
        const sensorAnomalyConfig config = parse_sensor_anomaly_config(payload);

        std::vector<std::unique_ptr<anomaly_detection::baseDetector>> detectors;
        detectors.push_back(std::make_unique<anomaly_detection::thresholdDetector>(config.thresholdRules));
        detectors.push_back(std::make_unique<anomaly_detection::rangeCheckDetector>(config.rangeRules));
        detectors.push_back(std::make_unique<anomaly_detection::deltaDetection>(config.deltaRules));
        detectors.push_back(std::make_unique<anomaly_detection::slopeDetection>(config.slopeRules));
        detectors.push_back(std::make_unique<anomaly_detection::zScoreDetection>(config.zScoreRules));
        detectors.push_back(std::make_unique<anomaly_detection::timeoutDetector>(config.timeoutRules));
        detectors.push_back(std::make_unique<anomaly_detection::multiConditionDetector>(config.multiConditionRules));

        std::lock_guard<std::mutex> lock(anomalyMutex_);
        anomalyDetectors_ = std::move(detectors);
        SPDLOG_INFO("{} {} anomaly rules applied (threshold={} range={} delta={} slope={} z_score={} timeout={} multi_condition={})",
            config.sourceType, config.sourceId,
            config.thresholdRules.size(), config.rangeRules.size(), config.deltaRules.size(),
            config.slopeRules.size(), config.zScoreRules.size(), config.timeoutRules.size(),
            config.multiConditionRules.size());
    }

    void modbusRuntime::evaluate_anomalies(
        const std::string& sourceType,
        const std::string& sourceId,
        const std::vector<module::modbus::sample>& samples)
    {
        anomaly_detection::metricSnapshot snapshot;
        snapshot.timestamp_ms = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()).count());
        for (const module::modbus::sample& sample : samples)
        {
            snapshot.samples.push_back({
                .name = sample.name,
                .value = sample.value,
                .timestamp_ms = snapshot.timestamp_ms,
                .type = anomaly_detection::metricType::Gauge,
            });
        }

        std::vector<anomaly_detection::anomalyEvent> allEvents;
        {
            std::lock_guard<std::mutex> lock(anomalyMutex_);
            for (const std::unique_ptr<anomaly_detection::baseDetector>& detector : anomalyDetectors_)
            {
                std::vector<anomaly_detection::anomalyEvent> events = detector->update(snapshot);
                allEvents.insert(allEvents.end(), events.begin(), events.end());
            }
        }

        if (!allEvents.empty())
        {
            protocol_.send_sensor_anomaly_data(sourceType, sourceId, allEvents);
        }
    }

    void modbusRuntime::start(
        std::string sourceType,
        std::string sourceId,
        std::chrono::milliseconds pollInterval,
        std::function<bool(module::modbus::client&)> connect)
    {
        sourceId_ = sourceId;
        worker_ = std::jthread(
            [this, sourceType = std::move(sourceType), sourceId = std::move(sourceId), pollInterval, connect = std::move(connect)](std::stop_token token) mutable {
                run(token, std::move(sourceType), std::move(sourceId), pollInterval, std::move(connect));
            });
    }

    void modbusRuntime::run(
        std::stop_token stopToken,
        std::string sourceType,
        std::string sourceId,
        std::chrono::milliseconds pollInterval,
        std::function<bool(module::modbus::client&)> connect)
    {
        module::modbus::client client;
        constexpr auto reconnectDelay = std::chrono::seconds(2);
        auto nextConnect = std::chrono::steady_clock::now();
        auto nextPoll = nextConnect;

        // Field rule: log when the state CHANGES, never once per retry/poll.
        // A device that is unreachable for a week must leave a couple of
        // lines in the journal, not 300,000.
        enum class linkState { unknown, connected, unreachable };
        linkState link = linkState::unknown;
        std::string lastConnectError;
        bool pollFailing = false;
        std::string lastPollErrors;
        core::health::failureLog loopLog(sourceType + " " + sourceId + " worker");

        const auto describe_errors = [&client]() {
            std::string text;
            for (const auto& error : client.last_errors())
            {
                if (!text.empty()) text += "; ";
                text += error.name + "@" + std::to_string(error.source.address) + ": " + error.message;
            }
            return text;
        };

        while (!stopToken.stop_requested())
        {
            try
            {
                const auto now = std::chrono::steady_clock::now();
                if (!client.is_connected())
                {
                    if (now >= nextConnect)
                    {
                        if (connect(client))
                        {
                            SPDLOG_INFO("{} {} connected{}", sourceType, sourceId,
                                link == linkState::unreachable ? " (recovered)" : "");
                            link = linkState::connected;
                            lastConnectError.clear();
                            nextPoll = std::chrono::steady_clock::now();
                        }
                        else
                        {
                            const std::string& error = client.last_connect_error();
                            if (link != linkState::unreachable || error != lastConnectError)
                                SPDLOG_WARN("{} {} unreachable: {} (retrying every {} s)",
                                    sourceType, sourceId, error, reconnectDelay.count());
                            link = linkState::unreachable;
                            lastConnectError = error;
                            protocol_.send_modbus_status(sourceType, sourceId, "disconnected", "connection failed");
                            nextConnect = std::chrono::steady_clock::now() + reconnectDelay;
                        }
                    }
                }
                else if (now >= nextPoll)
                {
                    std::vector<module::modbus::sample> samples;
                    const bool success = client.poll(samples);

                    if (success)
                    {
                        if (pollFailing)
                            SPDLOG_INFO("{} {} all registers reading again", sourceType, sourceId);
                        pollFailing = false;
                        lastPollErrors.clear();
                        if (spdlog::should_log(spdlog::level::debug))
                        {
                            std::ostringstream summary;
                            for (const auto& sample : samples)
                                summary << ' ' << sample.name << '=' << sample.value << sample.unit;
                            SPDLOG_DEBUG("{} {} poll ok samples={}{}", sourceType, sourceId, samples.size(), summary.str());
                        }
                    }
                    else
                    {
                        const std::string errors = describe_errors();
                        if (!pollFailing || errors != lastPollErrors)
                            SPDLOG_WARN("{} {} register read failed: {}", sourceType, sourceId, errors);
                        pollFailing = true;
                        lastPollErrors = errors;
                    }

                    protocol_.send_modbus_samples(sourceType, sourceId, samples, client.last_errors(), success);
                    if (success)
                    {
                        evaluate_anomalies(sourceType, sourceId, samples);
                    }
                    if (client.connection_lost())
                    {
                        SPDLOG_WARN("{} {} connection lost; reconnecting", sourceType, sourceId);
                        client.disconnect();
                        link = linkState::unknown;
                        nextConnect = std::chrono::steady_clock::now() + reconnectDelay;
                    }
                    nextPoll = std::chrono::steady_clock::now() + pollInterval;
                }
                loopLog.ok();
            }
            catch (const std::exception& exception)
            {
                // Contain anything thrown by decoding, detectors or allocation to
                // this one connection: drop it and reconnect after a back-off.
                loopLog.failed(exception.what());
                client.disconnect();
                link = linkState::unknown;
                nextConnect = std::chrono::steady_clock::now() + reconnectDelay;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        client.disconnect();
        SPDLOG_INFO("{} {} worker stopped", sourceType, sourceId);
    }
}
