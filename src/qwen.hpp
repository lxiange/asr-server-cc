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
    static std::unique_ptr<Session> open_ws_session();
    static std::unique_ptr<Session> open_attached_session();
};

} // namespace vk
