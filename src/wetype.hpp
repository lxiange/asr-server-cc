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
    std::string run(std::shared_ptr<audio::AudioChannel> audio, PartialFn partial) override;

private:
    struct Client;
    struct WarmClient {
        std::unique_ptr<Client> client;
        std::chrono::steady_clock::time_point last_used{};
    };
    std::mutex mu_;
    std::deque<WarmClient> pool_;
    size_t opening_ = 0;

    std::pair<std::unique_ptr<Client>, bool> take_client();
};

} // namespace vk
