#pragma once

#include "audio.hpp"

#include <atomic>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>

namespace vk {

using PartialFn = std::function<void(const std::string&)>;

class Engine {
public:
    virtual ~Engine() = default;
    virtual std::string run(std::shared_ptr<audio::AudioChannel> audio, PartialFn partial) = 0;

    // Makes the next run() fast: pre-connects sockets / sessions, loads device credentials.
    // Must be idempotent and cheap when already warm (it is called periodically).
    virtual void prewarm() {}

    // Enables or disables upstream server-side text polishing where supported.
    virtual void set_polish(bool /*enabled*/) {}
    virtual bool polish_enabled() const { return false; }

    // Runs prewarm() on a background thread (at most one at a time per engine).
    void prewarm_async() {
        std::lock_guard<std::mutex> lk(warm_mu_);
        if (warm_busy_.load()) return;
        if (warm_thread_.joinable()) warm_thread_.join();
        warm_busy_.store(true);
        warm_thread_ = std::thread([this]() {
            try {
                prewarm();
            } catch (...) {
            }
            warm_busy_.store(false);
        });
    }

protected:
    // Derived destructors must call this first: the warm thread calls the derived prewarm().
    void join_warm() {
        std::lock_guard<std::mutex> lk(warm_mu_);
        if (warm_thread_.joinable()) warm_thread_.join();
    }

private:
    std::mutex warm_mu_;
    std::thread warm_thread_;
    std::atomic<bool> warm_busy_{false};
};

} // namespace vk
