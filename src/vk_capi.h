#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct vk_ctx vk_ctx_t;
typedef struct vk_stream vk_stream_t;

// Partial transcript callback. Return true to continue, false to cancel transcription.
typedef bool (*vk_partial_cb)(const char* text, void* user_data);

// Create a VoiceKey ASR context holding all 6 engines and an optional keep-warm loop.
// - data_dir: directory for cached device registrations (wetype.json, qwen.json, etc.).
// - default_model: initial active model ("wetype", "qwen", "doubao", "iflytek", "baidu", "sogou").
// - keepwarm: whether to run the background keep-warm loop for the active/recent engines.
vk_ctx_t* vk_ctx_create(const char* data_dir, const char* default_model, bool keepwarm);

// Stop background threads and release all engines.
void vk_ctx_destroy(vk_ctx_t* ctx);

// Switch the active model (persists as keep-warm target and immediately triggers async prewarm).
void vk_ctx_set_model(vk_ctx_t* ctx, const char* model);

// Enable or disable the background keep-warm loop.
void vk_ctx_set_keepwarm(vk_ctx_t* ctx, bool enabled);

// Enable or disable upstream server-side text polishing (supported on WeType, Qwen, Doubao).
void vk_ctx_set_polish(vk_ctx_t* ctx, bool enabled);

// Notify the context that macOS woke from sleep: sweeps dead pooled sockets and re-prewarms.
void vk_ctx_on_wake(vk_ctx_t* ctx);

// Measure TCP connect RTT (in ms) to the API endpoint for `model`.
// Returns >= 1 on success, or -1 on timeout / failure / unknown model.
int vk_ping_model_ms(const char* model, int timeout_ms);

// Batch transcription of 16 kHz mono float PCM samples in [-1.0, 1.0].
// Returns 0 on success (sets *out_text), non-zero on error (sets *out_error).
// Caller must free *out_text / *out_error with vk_free_string().
int vk_transcribe_batch(
    vk_ctx_t* ctx,
    const char* model,
    const float* samples_16k,
    size_t sample_count,
    vk_partial_cb on_partial,
    void* user_data,
    char** out_text,
    char** out_error
);

// Open a live streaming session. Starts the upstream engine immediately on a worker thread.
// on_partial (if non-null) is invoked on the worker thread with cumulative partial text.
// Returns NULL on immediate failure (sets *out_error).
vk_stream_t* vk_stream_open(
    vk_ctx_t* ctx,
    const char* model,
    vk_partial_cb on_partial,
    void* user_data,
    char** out_error
);

// Push a chunk of 16 kHz mono float PCM samples to an open streaming session.
// Returns 0 on success, non-zero if the stream already failed or was cancelled.
int vk_stream_push_f32(
    vk_stream_t* stream,
    const float* samples_16k,
    size_t sample_count,
    char** out_error
);

// Finish the streaming session, wait for final text, and destroy the stream handle.
// The stream pointer is always freed and must not be used after this call.
// Returns 0 on success (sets *out_text), non-zero on error (sets *out_error).
int vk_stream_finish(
    vk_stream_t* stream,
    char** out_text,
    char** out_error
);

// Cancel the streaming session immediately, wait for worker teardown, and destroy the stream handle.
// The stream pointer is always freed and must not be used after this call.
void vk_stream_cancel(vk_stream_t* stream);

// Free strings returned via out_text or out_error. Safe to call with NULL.
void vk_free_string(char* s);

#ifdef __cplusplus
} // extern "C"
#endif
