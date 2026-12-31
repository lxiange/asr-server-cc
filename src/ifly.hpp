#pragma once

#include "engine.hpp"
#include "json.hpp"

#include <cstdint>
#include <map>
#include <optional>
#include <string>

namespace vk {

// Exposed for unit testing
std::optional<std::string> ifly_pgs_text(std::map<int64_t, std::string>& segs, const Json& v);

class IflyEngine : public Engine {
public:
    IflyEngine() = default;
    ~IflyEngine() override { join_warm(); }

    void prewarm() override;
    std::string run(std::shared_ptr<audio::AudioChannel> audio, PartialFn partial) override;
};

} // namespace vk
