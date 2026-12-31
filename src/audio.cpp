#include "audio.hpp"
#include "util.hpp"

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <stdexcept>
#include <sys/wait.h>
#include <unistd.h>

namespace vk::audio {

namespace {

std::atomic<uint8_t> g_fast_override{0};

inline int16_t to_i16(float s) {
    if (s > 1.0f) s = 1.0f;
    if (s < -1.0f) s = -1.0f;
    return static_cast<int16_t>(s * 32767.0f);
}

inline uint16_t rd_le16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
}

inline uint32_t rd_le32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

void set_nb(int fd) {
    int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags >= 0) ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

} // namespace

void set_fast_mode(bool enabled) {
    g_fast_override.store(enabled ? 2 : 1, std::memory_order_relaxed);
}

bool is_fast_mode() {
    uint8_t v = g_fast_override.load(std::memory_order_relaxed);
    if (v == 2) return true;
    if (v == 1) return false;
    static bool env_val = []() {
        const char* s = std::getenv("VOICEKEY_FAST");
        if (!s) return false;
        std::string lo = to_lower_ascii(s);
        return lo == "1" || lo == "true";
    }();
    return env_val;
}

// ============================================================
// AudioChannel
// ============================================================
AudioChannel::AudioChannel(size_t max_queue, bool streaming)
    : max_queue_(max_queue), streaming_(streaming) {}

AudioChannel::~AudioChannel() {
    cancel();
    if (wake_pipe_[0] >= 0) ::close(wake_pipe_[0]);
    if (wake_pipe_[1] >= 0) ::close(wake_pipe_[1]);
}

void AudioChannel::signal_wake_locked() const {
    if (wake_pipe_[1] >= 0 && !wake_signaled_) {
        uint8_t b = 1;
        ssize_t r = ::write(wake_pipe_[1], &b, 1);
        if (r > 0 || (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))) {
            wake_signaled_ = true;
        }
    }
}

int AudioChannel::wake_fd() const {
    std::lock_guard<std::mutex> lk(mu_);
    if (wake_pipe_[0] < 0) {
        if (::pipe(wake_pipe_) == 0) {
            set_nb(wake_pipe_[0]);
            set_nb(wake_pipe_[1]);
            if (!queue_.empty() || closed_) {
                signal_wake_locked();
            }
        }
    }
    return wake_pipe_[0];
}

void AudioChannel::drain_wake() {
    std::lock_guard<std::mutex> lk(mu_);
    if (wake_pipe_[0] >= 0) {
        uint8_t buf[64];
        while (::read(wake_pipe_[0], buf, sizeof(buf)) > 0) {}
    }
    wake_signaled_ = false;
}

bool AudioChannel::push(std::vector<int16_t> frame) {
    std::unique_lock<std::mutex> lk(mu_);
    if (max_queue_ > 0) {
        cv_not_full_.wait(lk, [&]() {
            return cancelled_ || closed_ || queue_.size() < max_queue_;
        });
    }
    if (cancelled_ || closed_) return false;
    queue_.push_back(std::move(frame));
    signal_wake_locked();
    lk.unlock();
    cv_not_empty_.notify_one();
    return true;
}

void AudioChannel::push_batch(const std::vector<std::vector<int16_t>>& frames) {
    if (frames.empty()) return;
    {
        std::lock_guard<std::mutex> lk(mu_);
        if (cancelled_ || closed_) return;
        for (const auto& f : frames) {
            queue_.push_back(f);
        }
        signal_wake_locked();
    }
    cv_not_empty_.notify_one();
}

void AudioChannel::close() {
    {
        std::lock_guard<std::mutex> lk(mu_);
        closed_ = true;
        signal_wake_locked();
    }
    cv_not_empty_.notify_all();
    cv_not_full_.notify_all();
}

void AudioChannel::cancel() {
    {
        std::lock_guard<std::mutex> lk(mu_);
        cancelled_ = true;
        closed_ = true;
        signal_wake_locked();
    }
    cv_not_empty_.notify_all();
    cv_not_full_.notify_all();
}

std::optional<std::vector<int16_t>> AudioChannel::recv() {
    std::unique_lock<std::mutex> lk(mu_);
    cv_not_empty_.wait(lk, [&]() { return !queue_.empty() || closed_; });
    if (queue_.empty()) return std::nullopt;
    auto f = std::move(queue_.front());
    queue_.pop_front();
    lk.unlock();
    cv_not_full_.notify_one();
    return f;
}

bool AudioChannel::try_recv(std::vector<int16_t>& out, bool* eof) {
    std::unique_lock<std::mutex> lk(mu_);
    if (queue_.empty()) {
        if (eof) *eof = closed_;
        return false;
    }
    out = std::move(queue_.front());
    queue_.pop_front();
    if (eof) *eof = false;
    lk.unlock();
    cv_not_full_.notify_one();
    return true;
}

// ============================================================
// Lead
// ============================================================
Lead::Lead(std::shared_ptr<AudioChannel> upstream)
    : upstream_(std::move(upstream)),
      fast_(is_fast_mode() || upstream_->is_streaming()) {
    if (fast_) {
        // Zero-thread inline mode: emit LEAD silent frames directly, then read straight from upstream_.
        lead_rem_ = LEAD;
        return;
    }
    out_ = std::make_shared<AudioChannel>(1, false);
    worker_ = std::thread([this]() {
        auto next = std::chrono::steady_clock::now();
        auto emit = [&](std::vector<int16_t> frame) -> bool {
            auto now = std::chrono::steady_clock::now();
            if (next > now) {
                std::this_thread::sleep_until(next);
            } else {
                next = now;
            }
            if (stop_.load(std::memory_order_relaxed)) return false;
            if (!out_->push(std::move(frame))) return false;
            next += std::chrono::milliseconds(20);
            return true;
        };

        for (size_t i = 0; i < LEAD; ++i) {
            if (!emit(std::vector<int16_t>(FRAME, 0))) {
                out_->close();
                return;
            }
        }
        while (!stop_.load(std::memory_order_relaxed)) {
            auto frame = upstream_->recv();
            if (!frame.has_value()) break;
            if (!emit(std::move(*frame))) break;
        }
        out_->close();
    });
}

std::optional<std::vector<int16_t>> Lead::recv() {
    if (fast_) {
        if (stop_.load(std::memory_order_relaxed)) return std::nullopt;
        if (lead_rem_ > 0) {
            --lead_rem_;
            return std::vector<int16_t>(FRAME, 0);
        }
        return upstream_->recv();
    }
    return out_->recv();
}

bool Lead::try_recv(std::vector<int16_t>& out, bool* eof) {
    if (fast_) {
        if (stop_.load(std::memory_order_relaxed)) {
            if (eof) *eof = true;
            return false;
        }
        if (lead_rem_ > 0) {
            --lead_rem_;
            out.assign(FRAME, 0);
            if (eof) *eof = false;
            return true;
        }
        return upstream_->try_recv(out, eof);
    }
    return out_->try_recv(out, eof);
}

void Lead::stop() {
    stop_.store(true, std::memory_order_relaxed);
    if (out_) out_->cancel();
    if (upstream_) upstream_->cancel();
    if (worker_.joinable()) worker_.join();
}

Lead::~Lead() {
    stop();
}

// ============================================================
// Framer (polyphase windowed-sinc resampler -> 16kHz int16 320-sample frames)
// ============================================================
Framer::Framer(uint32_t sample_rate)
    : rate_(sample_rate), step_(static_cast<double>(sample_rate) / 16000.0) {
    if (rate_ == 0) {
        throw std::runtime_error("无效采样率 0");
    }
    if (rate_ != 16000) {
        constexpr double kPi = 3.14159265358979323846;
        const double cutoff = (rate_ > 16000) ? (16000.0 / static_cast<double>(rate_)) : 1.0;
        kernel_.resize(static_cast<size_t>((kPhases + 1) * kTaps));
        for (int p = 0; p <= kPhases; ++p) {
            double frac = static_cast<double>(p) / static_cast<double>(kPhases);
            double wsum = 0.0;
            double tmp[kTaps];
            for (int t = 0; t < kTaps; ++t) {
                int k = t - (kHalf - 1); // -7 .. +8
                double d = static_cast<double>(k) - frac;
                double x = d * cutoff;
                double sinc = (std::abs(x) < 1e-9) ? 1.0 : (std::sin(kPi * x) / (kPi * x));
                double win = 0.5 * (1.0 + std::cos(kPi * d / static_cast<double>(kHalf)));
                double w = sinc * win;
                tmp[t] = w;
                wsum += w;
            }
            float inv = (wsum > 1e-9) ? static_cast<float>(1.0 / wsum) : 0.0f;
            float* dst = kernel_.data() + static_cast<size_t>(p * kTaps);
            for (int t = 0; t < kTaps; ++t) {
                dst[t] = static_cast<float>(tmp[t]) * inv;
            }
        }
    }
}

std::vector<std::vector<int16_t>> Framer::push(const float* mono, size_t count) {
    if (rate_ == 16000) {
        pending_.reserve(pending_.size() + count);
        for (size_t i = 0; i < count; ++i) {
            pending_.push_back(to_i16(mono[i]));
        }
    } else if (count > 0) {
        inbuf_.insert(inbuf_.end(), mono, mono + count);
        const int in_size = static_cast<int>(inbuf_.size());
        const double limit = static_cast<double>(in_size - kHalf);
        if (pos_ < limit) {
            size_t est_out = static_cast<size_t>((limit - pos_) / step_) + 2;
            pending_.reserve(pending_.size() + est_out);
        }

        const float* in_ptr = inbuf_.data();
        const float* k_ptr = kernel_.data();

        while (pos_ + kHalf < static_cast<double>(in_size)) {
            int center = static_cast<int>(std::floor(pos_));
            double frac = pos_ - static_cast<double>(center);
            double fp = frac * static_cast<double>(kPhases);
            int p0 = static_cast<int>(fp);
            if (p0 >= kPhases) p0 = kPhases - 1;
            float alpha = static_cast<float>(fp - static_cast<double>(p0));
            const float* w0 = k_ptr + static_cast<size_t>(p0 * kTaps);
            const float* w1 = w0 + kTaps;

            float sample = 0.0f;
            int base = center - (kHalf - 1);
            if (base >= 0 && base + kTaps <= in_size) {
                const float* src = in_ptr + base;
                if (alpha < 1e-6f) {
                    for (int t = 0; t < kTaps; ++t) {
                        sample += src[t] * w0[t];
                    }
                } else {
                    float a0 = 1.0f - alpha;
                    for (int t = 0; t < kTaps; ++t) {
                        sample += src[t] * (w0[t] * a0 + w1[t] * alpha);
                    }
                }
            } else {
                float sum = 0.0f;
                float wsum = 0.0f;
                float a0 = 1.0f - alpha;
                for (int t = 0; t < kTaps; ++t) {
                    int idx = base + t;
                    if (idx < 0 || idx >= in_size) continue;
                    float w = w0[t] * a0 + w1[t] * alpha;
                    sum += in_ptr[idx] * w;
                    wsum += w;
                }
                sample = (wsum > 1e-6f) ? (sum / wsum) : 0.0f;
            }
            pending_.push_back(to_i16(sample));
            pos_ += step_;
        }
        int drop = static_cast<int>(std::floor(pos_)) - kHalf;
        if (drop > 0 && static_cast<size_t>(drop) < inbuf_.size()) {
            inbuf_.erase(inbuf_.begin(), inbuf_.begin() + drop);
            pos_ -= static_cast<double>(drop);
        }
    }

    std::vector<std::vector<int16_t>> frames;
    size_t offset = 0;
    frames.reserve(pending_.size() / FRAME);
    while (pending_.size() - offset >= FRAME) {
        frames.emplace_back(pending_.begin() + static_cast<ptrdiff_t>(offset),
                            pending_.begin() + static_cast<ptrdiff_t>(offset + FRAME));
        offset += FRAME;
    }
    if (offset > 0) {
        pending_.erase(pending_.begin(), pending_.begin() + static_cast<ptrdiff_t>(offset));
    }
    return frames;
}

std::vector<std::vector<int16_t>> Framer::push(const std::vector<float>& mono) {
    return push(mono.data(), mono.size());
}

std::optional<std::vector<int16_t>> Framer::flush() {
    if (rate_ != 16000 && !inbuf_.empty()) {
        double step = static_cast<double>(rate_) / 16000.0;
        while (pos_ < static_cast<double>(inbuf_.size())) {
            size_t idx = static_cast<size_t>(pos_);
            if (idx < inbuf_.size()) {
                pending_.push_back(to_i16(inbuf_[idx]));
            }
            pos_ += step;
        }
        inbuf_.clear();
    }
    if (pending_.empty()) return std::nullopt;
    std::vector<int16_t> f = std::move(pending_);
    pending_.clear();
    f.resize(FRAME, 0);
    return f;
}

float level(const std::vector<int16_t>& frame) {
    if (frame.empty()) return 0.0f;
    double sum = 0.0;
    for (int16_t s : frame) {
        double fs = static_cast<double>(s);
        sum += fs * fs;
    }
    double rms = std::sqrt(sum / static_cast<double>(frame.size())) / 32768.0;
    double db = 20.0 * std::log10(std::max(rms, 1e-6));
    double norm = (db + 50.0) / 40.0;
    if (norm < 0.0) norm = 0.0;
    if (norm > 1.0) norm = 1.0;
    return static_cast<float>(norm);
}

// ============================================================
// WAV Decoder (PCM 8/16/24/32-bit int & 32-bit IEEE float)
// ============================================================
std::vector<std::vector<int16_t>> decode_wav_frames(const uint8_t* bytes, size_t len) {
    if (len < 44 || std::memcmp(bytes, "RIFF", 4) != 0 || std::memcmp(bytes + 8, "WAVE", 4) != 0) {
        throw std::runtime_error("不是有效的 WAV 文件");
    }

    bool got_fmt = false;
    uint16_t audio_fmt = 0;
    uint16_t channels = 0;
    uint32_t sample_rate = 0;
    uint16_t bits_per_sample = 0;
    const uint8_t* data_ptr = nullptr;
    size_t data_len = 0;

    size_t pos = 12;
    while (pos + 8 <= len) {
        const uint8_t* cid = bytes + pos;
        uint32_t csize = rd_le32(bytes + pos + 4);
        pos += 8;
        size_t avail = std::min<size_t>(csize, len - pos);

        if (std::memcmp(cid, "fmt ", 4) == 0 && avail >= 16) {
            audio_fmt = rd_le16(bytes + pos);
            channels = rd_le16(bytes + pos + 2);
            sample_rate = rd_le32(bytes + pos + 4);
            bits_per_sample = rd_le16(bytes + pos + 14);
            if (audio_fmt == 0xFFFE && avail >= 40) {
                audio_fmt = rd_le16(bytes + pos + 24);
            }
            got_fmt = true;
        } else if (std::memcmp(cid, "data", 4) == 0) {
            data_ptr = bytes + pos;
            data_len = avail;
            break;
        }
        pos += csize + (csize & 1u);
    }

    if (!got_fmt || !data_ptr || channels == 0 || sample_rate == 0) {
        throw std::runtime_error("WAV 头不完整");
    }
    if (audio_fmt != 1 && audio_fmt != 3) {
        throw std::runtime_error("不支持的 WAV 编码格式");
    }
    size_t bytes_per_sample = bits_per_sample / 8;
    if (bytes_per_sample == 0 || (audio_fmt == 3 && bits_per_sample != 32) ||
        (audio_fmt == 1 && bits_per_sample != 8 && bits_per_sample != 16 &&
         bits_per_sample != 24 && bits_per_sample != 32)) {
        throw std::runtime_error("不支持的 WAV 位深");
    }

    size_t frame_bytes = bytes_per_sample * channels;
    size_t num_frames = data_len / frame_bytes;

    // Fast path: 16kHz mono 16-bit PCM WAV -> slice directly into int16 frames with zero float conversion
    if (audio_fmt == 1 && channels == 1 && sample_rate == 16000 && bits_per_sample == 16) {
        std::vector<std::vector<int16_t>> frames;
        frames.reserve((num_frames + FRAME - 1) / FRAME);
        size_t pos_s = 0;
        while (pos_s < num_frames) {
            size_t take = std::min<size_t>(FRAME, num_frames - pos_s);
            std::vector<int16_t> f(FRAME, 0);
            const uint8_t* src = data_ptr + pos_s * 2;
            for (size_t i = 0; i < take; ++i) {
                f[i] = static_cast<int16_t>(rd_le16(src + i * 2));
            }
            frames.push_back(std::move(f));
            pos_s += take;
        }
        return frames;
    }

    std::vector<float> mono;
    mono.reserve(num_frames);

    for (size_t i = 0; i < num_frames; ++i) {
        float acc = 0.0f;
        const uint8_t* p = data_ptr + i * frame_bytes;
        for (uint16_t ch = 0; ch < channels; ++ch) {
            const uint8_t* sp = p + ch * bytes_per_sample;
            float v = 0.0f;
            if (audio_fmt == 3) {
                std::memcpy(&v, sp, 4);
            } else if (bits_per_sample == 8) {
                v = (static_cast<float>(sp[0]) - 128.0f) / 128.0f;
            } else if (bits_per_sample == 16) {
                int16_t s = static_cast<int16_t>(rd_le16(sp));
                v = static_cast<float>(s) / 32768.0f;
            } else if (bits_per_sample == 24) {
                int32_t s = static_cast<int32_t>(sp[0]) |
                            (static_cast<int32_t>(sp[1]) << 8) |
                            (static_cast<int32_t>(sp[2]) << 16);
                if (s & 0x800000) s |= ~0xFFFFFF;
                v = static_cast<float>(s) / 8388608.0f;
            } else {
                int32_t s = static_cast<int32_t>(rd_le32(sp));
                v = static_cast<float>(s) / 2147483648.0f;
            }
            acc += v;
        }
        mono.push_back(acc / static_cast<float>(channels));
    }

    Framer framer(sample_rate);
    auto frames = framer.push(mono);
    if (auto last = framer.flush()) {
        frames.push_back(std::move(*last));
    }
    return frames;
}

// ============================================================
// ffmpeg fallback decoder
// ============================================================
std::vector<std::vector<int16_t>> decode_ffmpeg_frames(const uint8_t* bytes, size_t len) {
    int in_pipe[2], out_pipe[2], err_pipe[2];
    if (::pipe(in_pipe) != 0) throw std::runtime_error("创建 pipe 失败");
    if (::pipe(out_pipe) != 0) {
        ::close(in_pipe[0]); ::close(in_pipe[1]);
        throw std::runtime_error("创建 pipe 失败");
    }
    if (::pipe(err_pipe) != 0) {
        ::close(in_pipe[0]); ::close(in_pipe[1]);
        ::close(out_pipe[0]); ::close(out_pipe[1]);
        throw std::runtime_error("创建 pipe 失败");
    }

    pid_t pid = ::fork();
    if (pid < 0) {
        ::close(in_pipe[0]); ::close(in_pipe[1]);
        ::close(out_pipe[0]); ::close(out_pipe[1]);
        ::close(err_pipe[0]); ::close(err_pipe[1]);
        throw std::runtime_error("fork ffmpeg 失败");
    }
    if (pid == 0) {
        ::dup2(in_pipe[0], STDIN_FILENO);
        ::dup2(out_pipe[1], STDOUT_FILENO);
        ::dup2(err_pipe[1], STDERR_FILENO);
        ::close(in_pipe[0]); ::close(in_pipe[1]);
        ::close(out_pipe[0]); ::close(out_pipe[1]);
        ::close(err_pipe[0]); ::close(err_pipe[1]);

        const char* argv[] = {
            "ffmpeg", "-hide_banner", "-loglevel", "error",
            "-i", "pipe:0", "-ar", "16000", "-ac", "1", "-f", "s16le", "pipe:1",
            nullptr
        };
        ::execvp("ffmpeg", const_cast<char* const*>(argv));
        _exit(127);
    }

    ::close(in_pipe[0]);
    ::close(out_pipe[1]);
    ::close(err_pipe[1]);

    set_nb(in_pipe[1]);
    set_nb(out_pipe[0]);
    set_nb(err_pipe[0]);

    size_t written = 0;
    bool in_open = true;
    bool out_open = true;
    bool err_open = true;
    if (len == 0) {
        ::close(in_pipe[1]);
        in_open = false;
    }

    std::vector<uint8_t> pcm;
    std::string stderr_str;

    while (in_open || out_open || err_open) {
        struct pollfd pfds[3];
        int nfds = 0;
        int idx_in = -1, idx_out = -1, idx_err = -1;
        if (in_open) {
            idx_in = nfds;
            pfds[nfds++] = {in_pipe[1], POLLOUT, 0};
        }
        if (out_open) {
            idx_out = nfds;
            pfds[nfds++] = {out_pipe[0], POLLIN, 0};
        }
        if (err_open) {
            idx_err = nfds;
            pfds[nfds++] = {err_pipe[0], POLLIN, 0};
        }
        int r = ::poll(pfds, static_cast<nfds_t>(nfds), 30000);
        if (r < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (r == 0) break;

        if (idx_in >= 0 && (pfds[idx_in].revents & (POLLOUT | POLLERR | POLLHUP))) {
            ssize_t n = ::write(in_pipe[1], bytes + written, len - written);
            if (n > 0) {
                written += static_cast<size_t>(n);
                if (written >= len) {
                    ::close(in_pipe[1]);
                    in_open = false;
                }
            } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                // wait
            } else {
                ::close(in_pipe[1]);
                in_open = false;
            }
        }
        if (idx_out >= 0 && (pfds[idx_out].revents & (POLLIN | POLLHUP | POLLERR))) {
            uint8_t buf[8192];
            ssize_t n = ::read(out_pipe[0], buf, sizeof(buf));
            if (n > 0) {
                pcm.insert(pcm.end(), buf, buf + n);
            } else if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK)) {
                ::close(out_pipe[0]);
                out_open = false;
            }
        }
        if (idx_err >= 0 && (pfds[idx_err].revents & (POLLIN | POLLHUP | POLLERR))) {
            char buf[2048];
            ssize_t n = ::read(err_pipe[0], buf, sizeof(buf));
            if (n > 0) {
                stderr_str.append(buf, static_cast<size_t>(n));
            } else if (n == 0 || (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK)) {
                ::close(err_pipe[0]);
                err_open = false;
            }
        }
    }

    if (in_open) ::close(in_pipe[1]);
    if (out_open) ::close(out_pipe[0]);
    if (err_open) ::close(err_pipe[0]);

    int status = 0;
    ::waitpid(pid, &status, 0);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        if (WIFEXITED(status) && WEXITSTATUS(status) == 127) {
            throw std::runtime_error("启动 ffmpeg 失败: 未找到 ffmpeg");
        }
        throw std::runtime_error("ffmpeg 解码失败: " + trim_ascii(stderr_str));
    }

    std::vector<std::vector<int16_t>> frames;
    frames.reserve(pcm.size() / (FRAME * 2) + 1);
    std::vector<int16_t> cur;
    cur.reserve(FRAME);
    for (size_t i = 0; i + 1 < pcm.size(); i += 2) {
        int16_t sample = static_cast<int16_t>(
            static_cast<uint16_t>(pcm[i]) | (static_cast<uint16_t>(pcm[i + 1]) << 8));
        cur.push_back(sample);
        if (cur.size() == FRAME) {
            frames.push_back(std::move(cur));
            cur.clear();
            cur.reserve(FRAME);
        }
    }
    if (!cur.empty()) {
        cur.resize(FRAME, 0);
        frames.push_back(std::move(cur));
    }
    return frames;
}

std::vector<std::vector<int16_t>> decode_audio_to_frames(const uint8_t* bytes, size_t len) {
    try {
        auto frames = decode_wav_frames(bytes, len);
        if (!frames.empty()) return frames;
    } catch (...) {
    }
    return decode_ffmpeg_frames(bytes, len);
}

std::shared_ptr<AudioChannel> frames_to_channel(const std::vector<std::vector<int16_t>>& frames) {
    auto ch = std::make_shared<AudioChannel>(0);
    ch->push_batch(frames);
    ch->close();
    return ch;
}

FileFeed::~FileFeed() {
    stop.store(true, std::memory_order_relaxed);
    if (channel) channel->cancel();
    if (feeder.joinable()) feeder.join();
}

std::unique_ptr<FileFeed> file_frames(const std::string& path, bool realtime) {
    auto data = read_file_bytes(path);
    if (!data.has_value()) {
        throw std::runtime_error("读取文件失败: " + path);
    }
    auto frames = decode_audio_to_frames(data->data(), data->size());
    auto feed = std::make_unique<FileFeed>();
    feed->channel = std::make_shared<AudioChannel>(0);
    FileFeed* raw = feed.get();
    feed->feeder = std::thread([raw, frames = std::move(frames), realtime]() mutable {
        for (auto& f : frames) {
            if (raw->stop.load(std::memory_order_relaxed)) break;
            if (!raw->channel->push(std::move(f))) break;
            if (realtime) {
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
            }
        }
        raw->channel->close();
    });
    return feed;
}

} // namespace vk::audio
