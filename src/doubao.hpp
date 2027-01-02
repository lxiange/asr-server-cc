#pragma once

#include "engine.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <deque>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>

namespace vk {

namespace net {
class WsClient;
} // namespace net

// Exposed for unit testing
struct DoubaoTranscript {
    std::map<int64_t, std::string> sentences;
    std::string current;
    int64_t next_index = 0;

    std::string result() const;
    std::optional<std::string> update(const std::string& json_str);
};

class DoubaoEngine : public Engine {
public:
    DoubaoEngine();
    ~DoubaoEngine() override;

    // Loads (or registers, ~0.9s once) the device and keeps a small pool of upgraded WebSockets ready.
    void prewarm() override;
    void set_polish(bool enabled) override { polish_.store(enabled, std::memory_order_relaxed); }
    bool polish_enabled() const override { return polish_.load(std::memory_order_relaxed); }
    std::string run(std::shared_ptr<audio::AudioChannel> audio, PartialFn partial) override;

    // Probes Doubao candidate hosts in parallel, caches the lowest-RTT host for 10 min,
    // and returns the measured RTT in ms (or -1 if all failed).
    static int ping_best_host_ms(int timeout_ms = 3000);
    static void reset_best_host();

private:
    struct WarmWs {
        std::unique_ptr<net::WsClient> ws;
        std::string did;
        std::chrono::steady_clock::time_point created;
        std::chrono::steady_clock::time_point last_ping;
    };

    std::mutex mu_;
    std::deque<WarmWs> warm_;
    size_t opening_ = 0;
    std::atomic<bool> polish_{false};

    std::unique_ptr<net::WsClient> take_warm(const std::string& expected_did);
    void clear_warm();
};

} // namespace vk
