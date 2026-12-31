#pragma once

#include "engine.hpp"

namespace vk {

class BaiduEngine : public Engine {
public:
    BaiduEngine() = default;
    ~BaiduEngine() override { join_warm(); }

    // Pre-connects the two TLS sockets used for the /up and /down streams.
    void prewarm() override;
    std::string run(std::shared_ptr<audio::AudioChannel> audio, PartialFn partial) override;
};

} // namespace vk
