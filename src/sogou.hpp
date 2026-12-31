#pragma once

#include "engine.hpp"

namespace vk {

class SogouEngine : public Engine {
public:
    SogouEngine() = default;
    ~SogouEngine() override { join_warm(); }

    void prewarm() override;
    std::string run(std::shared_ptr<audio::AudioChannel> audio, PartialFn partial) override;
};

} // namespace vk
