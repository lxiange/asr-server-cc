#pragma once

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace vk::audio {

static constexpr size_t FRAME = 320; // 20ms @ 16kHz mono
static constexpr size_t LEAD = 10;   // 200ms leading silence

void set_fast_mode(bool enabled);
bool is_fast_mode();

// Thread-safe frame channel with poll()-compatible wakeup pipe
class AudioChannel {
public:
    explicit AudioChannel(size_t max_queue = 0, bool streaming = false); // 0 = unbounded
    ~AudioChannel();

    AudioChannel(const AudioChannel&) = delete;
    AudioChannel& operator=(const AudioChannel&) = delete;

    // True when frames arrive in real time (e.g. /v1/realtime) rather than a pre-buffered file.
    bool is_streaming() const { return streaming_; }

    // Push a frame. Returns false if channel is closed/cancelled.
    bool push(std::vector<int16_t> frame);
    // Signal end of stream (no more frames will be pushed).
    void close();
    // Signal consumer cancellation (unblocks blocked pushers).
    void cancel();

    // Blocking pop; returns nullopt when closed and empty.
    std::optional<std::vector<int16_t>> recv();
    // Non-blocking try_pop: returns true if a frame was popped, false if empty (sets *eof=true if closed & empty).
    bool try_recv(std::vector<int16_t>& out, bool* eof);

    // Readable fd that becomes readable whenever a frame is pushed or channel is closed.
    // Lazily allocates the wakeup pipe on first call so engines that never poll() pay zero fds/syscalls.
    int wake_fd() const;
    void drain_wake();

    // Push a batch of frames under a single lock.
    void push_batch(const std::vector<std::vector<int16_t>>& frames);

private:
    size_t max_queue_ = 0;
    std::condition_variable cv_not_empty_;
    std::condition_variable cv_not_full_;
    std::deque<std::vector<int16_t>> queue_;
    mutable std::mutex mu_;
    mutable int wake_pipe_[2] = {-1, -1};
    mutable bool wake_signaled_ = false;
    bool closed_ = false;
    bool cancelled_ = false;
    bool streaming_ = false;

    void signal_wake_locked() const;
};

// Prepends 200ms silence and paces frames (20ms/frame in realtime mode, zero-thread inline in fast/streaming mode)
class Lead {
public:
    explicit Lead(std::shared_ptr<AudioChannel> upstream);
    ~Lead();

    Lead(const Lead&) = delete;
    Lead& operator=(const Lead&) = delete;

    std::optional<std::vector<int16_t>> recv();
    bool try_recv(std::vector<int16_t>& out, bool* eof);
    int wake_fd() const { return fast_ ? upstream_->wake_fd() : out_->wake_fd(); }
    void drain_wake() { if (fast_) upstream_->drain_wake(); else out_->drain_wake(); }
    void stop();

private:
    std::shared_ptr<AudioChannel> upstream_;
    std::shared_ptr<AudioChannel> out_;
    size_t lead_rem_ = 0;
    bool fast_ = false;
    std::atomic<bool> stop_{false};
    std::thread worker_;
};

// Arbitrary sample rate mono float -> 16kHz int16 320-sample frames
class Framer {
public:
    explicit Framer(uint32_t sample_rate);

    std::vector<std::vector<int16_t>> push(const float* mono, size_t count);
    std::vector<std::vector<int16_t>> push(const std::vector<float>& mono);
    std::optional<std::vector<int16_t>> flush();

private:
    static constexpr int kHalf = 8;
    static constexpr int kTaps = kHalf * 2;
    static constexpr int kPhases = 128;

    uint32_t rate_;
    double step_ = 1.0;
    double pos_ = 0.0;
    std::vector<float> inbuf_;
    std::vector<int16_t> pending_;
    std::vector<float> kernel_; // (kPhases + 1) * kTaps precomputed windowed-sinc weights
};

float level(const std::vector<int16_t>& frame);

std::vector<std::vector<int16_t>> decode_wav_frames(const uint8_t* bytes, size_t len);
std::vector<std::vector<int16_t>> decode_ffmpeg_frames(const uint8_t* bytes, size_t len);
std::vector<std::vector<int16_t>> decode_audio_to_frames(const uint8_t* bytes, size_t len);

// Create an AudioChannel populated with frames (immediately closed after pushing)
std::shared_ptr<AudioChannel> frames_to_channel(const std::vector<std::vector<int16_t>>& frames);

// For vk-test: load WAV file and return an AudioChannel fed at realtime or fast pace
struct FileFeed {
    std::shared_ptr<AudioChannel> channel;
    std::thread feeder;
    std::atomic<bool> stop{false};

    ~FileFeed();
};

std::unique_ptr<FileFeed> file_frames(const std::string& path, bool realtime);

} // namespace vk::audio
