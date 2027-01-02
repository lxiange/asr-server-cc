#pragma once

#include "engine.hpp"

#include <atomic>
#include <chrono>
#include <deque>
#include <memory>
#include <mutex>

namespace vk {

class WeTypeEngine : public Engine {
public:
    WeTypeEngine();
    ~WeTypeEngine() override;

    void prewarm() override;
    void set_polish(bool enabled) override { polish_.store(enabled, std::memory_order_relaxed); }
    bool polish_enabled() const override { return polish_.load(std::memory_order_relaxed); }
    std::string run(std::shared_ptr<audio::AudioChannel> audio, PartialFn partial) override;
    static int ping_origin_ms(int timeout_ms = 4500);

private:
    struct Client;
    struct WarmClient {
        std::unique_ptr<Client> client;
        std::chrono::steady_clock::time_point last_used{};
    };
    std::mutex mu_;
    std::deque<WarmClient> pool_;
    size_t opening_ = 0;
    std::atomic<bool> polish_{true};

    std::pair<std::unique_ptr<Client>, bool> take_client();
};

} // namespace vk
