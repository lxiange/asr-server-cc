#pragma once

#include <cstdint>
#include <vector>

namespace vk {

class Opus {
public:
    static constexpr int VOIP = 2048;
    static constexpr int AUDIO = 2049;

    Opus(int application, int bitrate, int complexity);
    static Opus baidu();

    ~Opus();
    Opus(const Opus&) = delete;
    Opus& operator=(const Opus&) = delete;
    Opus(Opus&& other) noexcept;
    Opus& operator=(Opus&& other) noexcept;

    std::vector<uint8_t> encode(const int16_t* pcm, size_t samples);
    std::vector<uint8_t> encode(const std::vector<int16_t>& pcm);

    // Baidu format: BE32(len) + BE32(OPUS_GET_FINAL_RANGE) + opus
    std::vector<uint8_t> encode_bd(const int16_t* pcm, size_t samples);
    std::vector<uint8_t> encode_bd(const std::vector<int16_t>& pcm);

private:
    void* enc_ = nullptr; // OpusEncoder*
    std::vector<uint8_t> buf_;
};

} // namespace vk
