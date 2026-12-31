// vk-test doubao|wetype|qwen|baidu|sogou|iflytek file.wav

#include "audio.hpp"
#include "baidu.hpp"
#include "doubao.hpp"
#include "engine.hpp"
#include "ifly.hpp"
#include "qwen.hpp"
#include "sogou.hpp"
#include "util.hpp"
#include "wetype.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <memory>
#include <string>
#include <thread>

int main(int argc, char** argv) {
    std::signal(SIGPIPE, SIG_IGN);

    if (argc < 3) {
        std::fprintf(stderr, "usage: vk-test doubao|wetype|qwen|baidu|sogou|iflytek file.wav\n");
        return 2;
    }

    std::string mode = argv[1];
    std::string file = argv[2];

    std::unique_ptr<vk::Engine> engine;
    if (mode == "wetype") engine = std::make_unique<vk::WeTypeEngine>();
    else if (mode == "baidu") engine = std::make_unique<vk::BaiduEngine>();
    else if (mode == "sogou") engine = std::make_unique<vk::SogouEngine>();
    else if (mode == "iflytek" || mode == "ifly") engine = std::make_unique<vk::IflyEngine>();
    else if (mode == "qwen") engine = std::make_unique<vk::QwenEngine>();
    else engine = std::make_unique<vk::DoubaoEngine>();

    const char* fast_env = std::getenv("VOICEKEY_FAST");
    bool fast = fast_env && (std::string(fast_env) == "1" || vk::to_lower_ascii(fast_env) == "true");
    vk::audio::set_fast_mode(fast);

    auto start = std::chrono::steady_clock::now();
    if (std::getenv("VK_PREWARM")) {
        try {
            engine->prewarm();
        } catch (const std::exception& e) {
            std::printf("prewarm failed: %s\n", e.what());
        }
    }
    std::atomic<bool> stop_keepwarm{false};
    std::thread keepwarm;
    if (std::getenv("VK_KEEPWARM")) {
        keepwarm = std::thread([&]() {
            while (!stop_keepwarm.load()) {
                for (int i = 0; i < 20 && !stop_keepwarm.load(); ++i) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(100));
                }
                if (!stop_keepwarm.load()) engine->prewarm_async();
            }
        });
    }
    int repeat = 1;
    if (const char* r = std::getenv("VK_REPEAT")) repeat = std::max(1, std::atoi(r));
    int rc = 0;
    for (int i = 0; i < repeat; ++i) {
        start = std::chrono::steady_clock::now();
        try {
            auto feed = vk::audio::file_frames(file, !fast);
            std::string text = engine->run(feed->channel, [](const std::string& p) {
                if (!std::getenv("VK_QUIET")) {
                    std::printf("… %s\n", p.c_str());
                    std::fflush(stdout);
                }
            });
            double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
            std::printf("FINAL[%d]: %s (%.2fs)\n", i + 1, text.c_str(), secs);
            std::fflush(stdout);
        } catch (const std::exception& e) {
            double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
            std::printf("ERROR[%d]: %s (%.2fs)\n", i + 1, e.what(), secs);
            rc = 1;
        }
        if (const char* gap = std::getenv("VK_REPEAT_GAP_MS"); gap && i + 1 < repeat) {
            std::this_thread::sleep_for(std::chrono::milliseconds(std::atoi(gap)));
        }
    }
    stop_keepwarm.store(true);
    if (keepwarm.joinable()) keepwarm.join();
    return rc;
}
