#pragma once

#include "engine.hpp"

#include <cstdint>
#include <map>
#include <optional>
#include <string>

namespace vk {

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
    DoubaoEngine() = default;
    ~DoubaoEngine() override { join_warm(); }

    // Loads (or registers, ~0.9s once) the device and pre-connects the WebSocket host.
    void prewarm() override;
    std::string run(std::shared_ptr<audio::AudioChannel> audio, PartialFn partial) override;
};

} // namespace vk
