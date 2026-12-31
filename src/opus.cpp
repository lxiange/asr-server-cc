#include "opus.hpp"

#include <opus.h>
#include <stdexcept>
#include <string>

namespace vk {

Opus::Opus(int application, int bitrate, int complexity) : buf_(4000, 0) {
    int err = 0;
    OpusEncoder* enc = opus_encoder_create(16000, 1, application, &err);
    if (!enc || err != OPUS_OK) {
        throw std::runtime_error("Opus 编码器创建失败 (" + std::to_string(err) + ")");
    }
    opus_encoder_ctl(enc, OPUS_SET_BITRATE(bitrate));
    opus_encoder_ctl(enc, OPUS_SET_COMPLEXITY(complexity));
    enc_ = enc;
}

Opus Opus::baidu() {
    Opus o(AUDIO, 32000, 10);
    opus_encoder_ctl(static_cast<OpusEncoder*>(o.enc_), OPUS_SET_VBR(0));
    return o;
}

Opus::~Opus() {
    if (enc_) {
        opus_encoder_destroy(static_cast<OpusEncoder*>(enc_));
        enc_ = nullptr;
    }
}

Opus::Opus(Opus&& other) noexcept : enc_(other.enc_), buf_(std::move(other.buf_)) {
    other.enc_ = nullptr;
}

Opus& Opus::operator=(Opus&& other) noexcept {
    if (this != &other) {
        if (enc_) {
            opus_encoder_destroy(static_cast<OpusEncoder*>(enc_));
        }
        enc_ = other.enc_;
        buf_ = std::move(other.buf_);
        other.enc_ = nullptr;
    }
    return *this;
}

std::vector<uint8_t> Opus::encode(const int16_t* pcm, size_t samples) {
    opus_int32 n = opus_encode(static_cast<OpusEncoder*>(enc_), pcm, static_cast<int>(samples),
                               buf_.data(), static_cast<opus_int32>(buf_.size()));
    if (n <= 0) {
        throw std::runtime_error("Opus 编码失败 " + std::to_string(n));
    }
    return std::vector<uint8_t>(buf_.begin(), buf_.begin() + n);
}

std::vector<uint8_t> Opus::encode(const std::vector<int16_t>& pcm) {
    return encode(pcm.data(), pcm.size());
}

std::vector<uint8_t> Opus::encode_bd(const int16_t* pcm, size_t samples) {
    opus_int32 n = opus_encode(static_cast<OpusEncoder*>(enc_), pcm, static_cast<int>(samples),
                               buf_.data(), static_cast<opus_int32>(buf_.size()));
    if (n <= 0) {
        throw std::runtime_error("Opus 编码失败 " + std::to_string(n));
    }
    opus_uint32 range = 0;
    opus_encoder_ctl(static_cast<OpusEncoder*>(enc_), OPUS_GET_FINAL_RANGE(&range));

    uint32_t un = static_cast<uint32_t>(n);
    std::vector<uint8_t> v;
    v.reserve(8 + static_cast<size_t>(n));
    v.push_back(static_cast<uint8_t>((un >> 24) & 0xFF));
    v.push_back(static_cast<uint8_t>((un >> 16) & 0xFF));
    v.push_back(static_cast<uint8_t>((un >> 8) & 0xFF));
    v.push_back(static_cast<uint8_t>(un & 0xFF));
    v.push_back(static_cast<uint8_t>((range >> 24) & 0xFF));
    v.push_back(static_cast<uint8_t>((range >> 16) & 0xFF));
    v.push_back(static_cast<uint8_t>((range >> 8) & 0xFF));
    v.push_back(static_cast<uint8_t>(range & 0xFF));
    v.insert(v.end(), buf_.begin(), buf_.begin() + n);
    return v;
}

std::vector<uint8_t> Opus::encode_bd(const std::vector<int16_t>& pcm) {
    return encode_bd(pcm.data(), pcm.size());
}

} // namespace vk
