# voicekey-asr-server (C++23 / FTLC Static)

A static C++23 rewrite of [`lln556/voicekey-asr-server`](https://github.com/lln556/voicekey-asr-server/), compiled with [**FTLC**](https://rysana.com/ftlc) (Faster Than Light Compiler).

## Highlights

- **Static self-contained binary**: Compiles vendored `libopus 1.5.2` and `Mbed TLS 3.6.8` directly into static `.a` archives with `ftlc` and links them statically—no `-fdlopen`, no `libssl`, and no `libopus` shared libraries needed at runtime.
  - On **Linux**, `ftlc` produces a 100% statically linked executable.
  - On **macOS**, the binary links only Apple's mandatory `/usr/lib/libSystem.B.dylib`.
- **Zero external build dependencies**: Just `ftlc`, `make`, and `ar`—no CMake, no Homebrew libraries, no pkg-config.
- **Self-contained C++23 core**: HTTP/1.1 server & RFC 7578 multipart parser, HTTP/1.1 streaming client, RFC 6455 WebSocket client, JSON parser/serializer, Protobuf codec, WAV decoder & windowed-sinc resampler, plus MD5, SHA-1, SHA-256, HMAC-SHA1/256, AES-128-CBC, AES-256-ECB, CRC-32, raw Deflate, Snappy, and `secp128r1` ECDH.
- **Full OpenAI-compatible API parity**:
  - `GET /` & `GET /health`
  - `GET /v1/models`
  - `POST /v1/audio/transcriptions` (`json`, `text`, `verbose_json`, `srt`, `vtt`; up to 25 MB; WAV direct decode + optional `ffmpeg` fallback for MP3/M4A/OGG/WebM/FLAC)
  - `WS /v1/realtime` — OpenAI Realtime streaming transcription WebSocket API (streams audio live to all 6 upstream engines and emits incremental `conversation.item.input_audio_transcription.delta` and `.completed` events)

## Supported Models (`model`)

| `model` | Backend | Aliases |
|---|---|---|
| `wetype` (default) | WeChat IME | `wechat`, `wechat-voice`, `wetype-voice`, `weixin` |
| `qwen` | Qwen IME | `qwen-asr`, `qwen-ime` |
| `doubao` | Doubao IME | `doubao-asr`, `doubao-voice` |
| `iflytek` | iFlytek IAT | `ifly`, `xunfei` |
| `baidu` | Baidu IME | — |
| `sogou` | Sogou IME | — |

## Prerequisites

1. **Install FTLC**:
   ```bash
   curl -fsSL https://ftlc.sh | bash
   export PATH="$HOME/.ftlc/bin:$PATH"
   ```
2. **Optional runtime dependency**: `ffmpeg` is only needed if you upload non-WAV formats (MP3/M4A/OGG/WebM/FLAC). WAV uploads work out of the box with zero external tools.

## Build & Run

```bash
# Build static vk-server and vk-test with ftlc
make

# Run unit tests
make test

# Start the HTTP ASR server
cp .env.example .env
mkdir -p data
./build/vk-server
```

### Test with `curl`

```bash
curl -X POST http://127.0.0.1:8000/v1/audio/transcriptions \
  -H "Authorization: Bearer sk-local" \
  -F "file=@audio.wav" \
  -F "model=wetype"
```

### Realtime WebSocket API (`WS /v1/realtime`)

Supports both OpenAI Realtime GA (`session.update` with `session.audio.input`) and Beta (`OpenAI-Beta: realtime=v1` / `transcription_session.update`) transcription clients:

- **Endpoint**: `ws://<host>:8000/v1/realtime?intent=transcription&model=qwen` (optional `model`, `language`, `sample_rate`, `format`, `api_key` query params)
- **Auth** (when `API_KEY` is set): `Authorization: Bearer <API_KEY>`, `Sec-WebSocket-Protocol: realtime, openai-insecure-api-key.<API_KEY>`, or `?api_key=<API_KEY>`
- **Input audio formats**: `pcm16` / `audio/pcm` (default 24,000 Hz, configurable 8–48 kHz), `g711_ulaw` / `audio/pcmu` (8 kHz), `g711_alaw` / `audio/pcma` (8 kHz)
- **Client events**: `session.update`, `transcription_session.update`, `input_audio_buffer.append`, `input_audio_buffer.commit`, `input_audio_buffer.clear`
- **Server events**: `session.created` / `transcription_session.created`, `session.updated` / `transcription_session.updated`, `input_audio_buffer.speech_started` / `speech_stopped` (when `server_vad` is enabled), `input_audio_buffer.committed`, `conversation.item.created`, `conversation.item.input_audio_transcription.delta`, `conversation.item.input_audio_transcription.completed`, `conversation.item.input_audio_transcription.failed`, `input_audio_buffer.cleared`, `error`
- **Upstream streaming**: Streams audio frames live to whichever backend is selected (`qwen`, `wetype`, `doubao`, `iflytek`, `baidu`, `sogou`) as `input_audio_buffer.append` arrives—using small streaming batches for WeType (120 ms) and Sogou (200 ms) rather than file-upload batch sizes—and forwards live upstream partials as `.delta` events.

### CLI test tool (`vk-test`)

```bash
VOICEKEY_FAST=1 ./build/vk-test wetype audio.wav
# warm-path measurement: prewarm first, run 3 times, print latency traces
VOICEKEY_FAST=1 VK_PREWARM=1 VK_REPEAT=3 VK_TRACE=1 ./build/vk-test qwen audio.wav
```

### Benchmark

```bash
scripts/bench.sh mylabel audio.wav   # cold + warm latency per model, logs in build/bench_*
```

## Environment Variables

| Variable | Default | Description |
|---|---|---|
| `HOST` | `0.0.0.0` | Listen address |
| `PORT` | `8000` | Listen port |
| `DEFAULT_MODEL` | `wetype` | Fallback ASR model |
| `API_KEY` | *(empty)* | Optional Bearer token (`Authorization: Bearer <API_KEY>`) |
| `DATA_DIR` | `./data` | Directory for cached device registrations (`wetype.json`, `qwen.json`, etc.) |
| `VOICEKEY_FAST` | `1` | Non-realtime batch upload mode for low latency |
| `SSL_CERT_FILE` | *(auto)* | Optional custom CA bundle path for TLS verification |
| `VK_KEEPWARM` | `1` | Keep the default model and recently used engines pre-connected (`0` disables) |
| `VK_KEEPWARM_IDLE_SEC` | `600` | An engine stays warm this long after its last request (default model: always) |
| `VK_QWEN_WARM_POOL` | `2` | Number of pre-attached Qwen sessions kept warm (1–4) so back-to-back requests stay warm |
| `VK_TRACE` | *(off)* | `1` prints per-request latency traces (DNS, TCP, TLS, upgrade, engine milestones) |

## Latency

Measured on a 3.1 s Mandarin WAV from a client ~170-210 ms RTT from the ASR hosts
(`scripts/bench.sh`; "cold" = first request after server start, "warm" = immediately after):

| model | before (cold / warm) | after (cold / warm) |
|---|---|---|
| `wetype` | 1.05 s / 1.20 s | 0.97 s / 0.90 s |
| `qwen` | 2.73 s / **11.1 s** | 1.25 s / 1.17 s |
| `doubao` | 3.22 s / 1.74 s | 1.19 s / 1.18 s |
| `iflytek` | 1.82 s / 1.87 s | 1.38 s / 1.36 s |
| `baidu` | 1.50 s / 1.38 s | 0.84 s / 0.69 s |
| `sogou` | **24.0 s / 13.2 s** | 0.52 s / 0.53 s |

What makes it fast:

- **Pre-connected socket pool**: DNS + TCP + TLS (3-4 RTT) are done ahead of time; pooled sockets
  are liveness-checked and expire before each host's measured idle timeout (wetype 20 s, qwen 30 s,
  sogou/xfyun/baidu 60 s, doubao 90 s). A stale socket is retried once, only if no response arrived.
- **HTTP keep-alive** (sogou, doubao registration) and **TLS session resumption** (per-host cache).
- **Warm sessions**: qwen keeps a fresh *attached* session ready (upgrade + attach is ~1.2 s server-side);
  wetype's authenticated connection is kept alive with WebSocket pings.
- **Startup prewarm** of all engines, then a keep-warm loop for the default/recently used models;
  each request immediately starts preparing the connection for the next one.

> [!NOTE]
> Keep-warm cost is small: the keep-warm loop runs every 2 s, answers the servers' WebSocket
> keepalive pings (qwen closes a session ~10 s after an unanswered ping), replaces the warm qwen
> session every 2 minutes, refreshes idle TLS sockets every ~45 s, and sends wetype a ping every
> ~8 s. It only applies to "hot" engines (the default model, or used within
> `VK_KEEPWARM_IDLE_SEC`). Set `VK_KEEPWARM=0` to disable it (startup prewarm and per-request reuse
> still apply).
- **Protocol fixes**: sogou now numbers batches from 1 and marks the final batch with a negative
  sequence number (full punctuated result instead of a truncated one) and sends large batches in
  fast mode; doubao pipelines `StartTask` + `StartSession`; iflytek no longer blocks 1 ms per frame.

The remaining time is mostly server-side recognition after the last audio byte (~0.6-1.2 s).

## TypeWhisper Plugin (macOS)

You can use `voicekey-asr-cc` directly inside [TypeWhisper](https://typewhisper.com) as a native in-process plugin (`VoiceKeyASRPlugin.bundle`)—no separate HTTP server or background daemon needed.

- **Requirements**: macOS 14.0+ (Apple Silicon / `arm64`), TypeWhisper 1.8.0+ (tested on 1.9.2).
- **Capabilities**: All 6 ASR backends (`wetype`, `qwen`, `doubao`, `iflytek`, `baidu`, `sogou`), switchable **Batch** and **Live Streaming** modes, and background connection keep-warm.

### Install from GitHub Releases

Download and install the latest prebuilt `.bundle` in one command:

```bash
curl -fsSL https://github.com/lxiange/asr-server-cc/releases/latest/download/VoiceKeyASRPlugin-arm64.zip -o /tmp/VoiceKeyASRPlugin.zip && \
mkdir -p "$HOME/Library/Application Support/TypeWhisper/Plugins" && \
rm -rf "$HOME/Library/Application Support/TypeWhisper/Plugins/VoiceKeyASRPlugin.bundle" && \
ditto -x -k /tmp/VoiceKeyASRPlugin.zip "$HOME/Library/Application Support/TypeWhisper/Plugins/" && \
xattr -cr "$HOME/Library/Application Support/TypeWhisper/Plugins/VoiceKeyASRPlugin.bundle" && \
rm -f /tmp/VoiceKeyASRPlugin.zip
```

> [!NOTE]
> The prebuilt bundle is ad-hoc signed, so `xattr -cr` is required to clear macOS Gatekeeper quarantine on downloaded files. If you download and unzip manually via the browser, run `xattr -cr /path/to/VoiceKeyASRPlugin.bundle` before installing via **TypeWhisper → Settings → Integrations → Install from File...**.

### Build & Install from Source

Requires TypeWhisper installed at `/Applications/TypeWhisper.app` and Apple Command Line Tools (`xcode-select --install`):

```bash
make install-plugin
```

To build without installing (produces `build/VoiceKeyASRPlugin.bundle`):

```bash
make plugin
```

### Usage in TypeWhisper

1. **Restart TypeWhisper** after installing the bundle.
2. Open **Settings → Integrations**, enable **VoiceKey ASR**, and click into its settings:
   - **Model**: Pick any of the 6 backends (`WeType`, `Qwen`, `Doubao`, `iFlytek`, `Baidu`, `Sogou`). You can also switch models directly from TypeWhisper's model picker.
   - **Mode**:
     - **Streaming** *(default)*: Streams microphone audio live while you speak for real-time captions and near-instant finalization.
     - **Batch**: Uploads audio once after recording stops, with up to 3 automatic retries on transient errors.
   - **Keep connections warm**: Keeps TLS/WebSocket sessions pre-connected in the background for the selected model to minimize latency (automatically refreshes after macOS sleep/wake).
3. Select **VoiceKey ASR** as your active transcription engine and dictate as usual.

Device registration files (`wetype.json`, `qwen.json`, etc.) are stored automatically inside TypeWhisper's plugin data directory (`~/Library/Application Support/TypeWhisper/PluginData/com.voicekey.asr/data/`).

## Docker

Builds a minimal `FROM scratch` image containing only the static `/vk-server` binary and CA certificates (exposed on `0.0.0.0:8234` via `docker-compose.yml`, with all config set inline):

```bash
docker compose up --build -d
```

## License

Apache-2.0 (see [LICENSE](LICENSE) and [NOTICE](NOTICE)).
