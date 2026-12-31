#pragma once

#include "engine.hpp"

#include <chrono>
#include <deque>
#include <memory>
#include <mutex>

namespace vk {

class QwenEngine : public Engine {
public:
    QwenEngine();
    ~QwenEngine() override;

    // Keeps a small pool of fresh, already-attached sessions ready (WS upgrade + attach take ~1.2s).
    void prewarm() override;
    std::string run(std::shared_ptr<audio::AudioChannel> audio, PartialFn partial) override;

private:
    struct Session;
    struct WarmEntry {
        std::unique_ptr<Session> session;
        std::chrono::steady_clock::time_point since;
    };

    std::mutex mu_;
    std::deque<WarmEntry> warm_;
    size_t opening_ = 0;

    std::unique_ptr<Session> take_warm();
    static std::unique_ptr<Session> open_attached_session();
};

} // namespace vk
