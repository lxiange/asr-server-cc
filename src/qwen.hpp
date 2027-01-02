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

    // Keeps a small pool of upgraded (unattached) WebSocket sessions ready.
    // /channel/attach is sent at run() start because pre-attached sessions degrade
    // to non-streaming fallback on the server after ~20s of silence.
    void prewarm() override;
    void set_polish(bool enabled) override { polish_.store(enabled, std::memory_order_relaxed); }
    bool polish_enabled() const override { return polish_.load(std::memory_order_relaxed); }
    std::string run(std::shared_ptr<audio::AudioChannel> audio, PartialFn partial) override;
    static int ping_origin_ms(int timeout_ms = 4500);

private:
    struct Session;
    struct WarmEntry {
        std::unique_ptr<Session> session;
        std::chrono::steady_clock::time_point since;
    };

    std::mutex mu_;
    std::deque<WarmEntry> warm_;
    size_t opening_ = 0;
    std::atomic<bool> polish_{false};

    std::unique_ptr<Session> take_warm();
    static std::unique_ptr<Session> open_ws_session();
    static std::unique_ptr<Session> open_attached_session(bool polish);
};

} // namespace vk
