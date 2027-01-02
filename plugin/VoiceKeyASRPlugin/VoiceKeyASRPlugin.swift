import AppKit
import CVoiceKey
import Foundation
import SwiftUI
import TypeWhisperPluginSDK
import os

// MARK: - Models & Mode

enum VoiceKeyTranscriptionMode: String, CaseIterable, Identifiable, Sendable {
    case batch
    case streaming

    var id: String { rawValue }

    var displayName: String {
        switch self {
        case .batch: return "Batch"
        case .streaming: return "Streaming"
        }
    }

    var summary: String {
        switch self {
        case .batch:
            return "Uploads audio after recording stops with automatic retries."
        case .streaming:
            return "Streams audio live while you speak for real-time preview and fast finalization."
        }
    }
}

enum VoiceKeyPingState: Equatable, Sendable {
    case idle
    case pinging
    case ok(Int)
    case failed
}

private struct VoiceKeyModelSpec: Sendable {
    let id: String
    let displayName: String
    let subtitle: String
}

private let voiceKeyModels: [VoiceKeyModelSpec] = [
    VoiceKeyModelSpec(id: "wetype", displayName: "WeType (WeChat IME)", subtitle: "Tencent WeChat"),
    VoiceKeyModelSpec(id: "qwen", displayName: "Qwen IME", subtitle: "Alibaba Qwen"),
    VoiceKeyModelSpec(id: "doubao", displayName: "Doubao IME", subtitle: "ByteDance Doubao"),
    VoiceKeyModelSpec(id: "iflytek", displayName: "iFlytek IAT", subtitle: "iFlytek"),
    VoiceKeyModelSpec(id: "baidu", displayName: "Baidu IME", subtitle: "Baidu"),
    VoiceKeyModelSpec(id: "sogou", displayName: "Sogou IME", subtitle: "Sogou"),
]

// MARK: - Partial Callback Bridge

private final class PartialCallbackBox: @unchecked Sendable {
    let handler: @Sendable (String) -> Bool

    init(_ handler: @escaping @Sendable (String) -> Bool) {
        self.handler = handler
    }
}

private func vkPartialTrampoline(_ cText: UnsafePointer<CChar>?, _ userData: UnsafeMutableRawPointer?) -> Bool {
    guard let cText, let userData else { return true }
    let box = Unmanaged<PartialCallbackBox>.fromOpaque(userData).takeUnretainedValue()
    let text = String(cString: cText)
    return box.handler(text)
}

private func takeCString(_ ptr: UnsafeMutablePointer<CChar>?) -> String? {
    guard let ptr else { return nil }
    defer { vk_free_string(ptr) }
    return String(cString: ptr)
}

// MARK: - In-Process C++ Core Wrapper

private final class VoiceKeyCore: @unchecked Sendable {
    let raw: OpaquePointer
    let dataDirectory: URL

    init?(dataDirectory: URL, defaultModel: String, keepWarm: Bool) {
        guard let ctx = vk_ctx_create(dataDirectory.path, defaultModel, keepWarm) else {
            return nil
        }
        self.raw = ctx
        self.dataDirectory = dataDirectory
    }

    deinit {
        vk_ctx_destroy(raw)
    }

    func setModel(_ model: String) {
        vk_ctx_set_model(raw, model)
    }

    func setKeepWarm(_ enabled: Bool) {
        vk_ctx_set_keepwarm(raw, enabled)
    }

    func setPolish(_ enabled: Bool) {
        vk_ctx_set_polish(raw, enabled)
    }

    func onSystemWake() {
        vk_ctx_on_wake(raw)
    }
}

private struct SendablePointer: @unchecked Sendable {
    let raw: OpaquePointer
}

private struct SendableCallbackBox: @unchecked Sendable {
    let unmanaged: Unmanaged<PartialCallbackBox>
}

// MARK: - Live Streaming Session

private final class VoiceKeyLiveSession: LiveTranscriptionSession, @unchecked Sendable {
    private struct State {
        var stream: SendablePointer?
        var callbackBox: SendableCallbackBox?
        var closed = false
    }

    private let core: VoiceKeyCore
    private let language: String?
    private let state: OSAllocatedUnfairLock<State>
    private let ioQueue = DispatchQueue(label: "com.voicekey.asr.live-session", qos: .userInitiated)

    init(
        core: VoiceKeyCore,
        model: String,
        language: String?,
        onProgress: @Sendable @escaping (String) -> Bool
    ) throws {
        self.core = core
        self.language = language

        let box = Unmanaged.passRetained(PartialCallbackBox(onProgress))
        var errPtr: UnsafeMutablePointer<CChar>?
        guard let stream = vk_stream_open(
            core.raw,
            model,
            vkPartialTrampoline,
            box.toOpaque(),
            &errPtr
        ) else {
            box.release()
            let message = takeCString(errPtr) ?? "Failed to open VoiceKey streaming session"
            throw PluginTranscriptionError.apiError(message)
        }

        self.state = OSAllocatedUnfairLock(initialState: State(
            stream: SendablePointer(raw: stream),
            callbackBox: SendableCallbackBox(unmanaged: box),
            closed: false
        ))
    }

    private func takeActive() -> (SendablePointer?, SendableCallbackBox?) {
        state.withLock { st in
            guard !st.closed else { return (nil, nil) }
            st.closed = true
            let s = st.stream
            let b = st.callbackBox
            st.stream = nil
            st.callbackBox = nil
            return (s, b)
        }
    }

    deinit {
        let (stream, box) = takeActive()
        if let stream {
            vk_stream_cancel(stream.raw)
        }
        box?.unmanaged.release()
    }

    func appendAudio(samples: [Float]) async throws {
        guard !samples.isEmpty else { return }
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            ioQueue.async { [self] in
                let stream: SendablePointer? = state.withLock { st in
                    st.closed ? nil : st.stream
                }
                guard let stream else {
                    cont.resume()
                    return
                }
                var errPtr: UnsafeMutablePointer<CChar>?
                let rc: Int32 = samples.withUnsafeBufferPointer { buf in
                    guard let base = buf.baseAddress else { return 0 }
                    return vk_stream_push_f32(stream.raw, base, buf.count, &errPtr)
                }
                if rc == 0 {
                    cont.resume()
                } else {
                    let msg = takeCString(errPtr) ?? "VoiceKey stream write failed"
                    cont.resume(throwing: PluginTranscriptionError.apiError(msg))
                }
            }
        }
    }

    func finish() async throws -> PluginTranscriptionResult {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<PluginTranscriptionResult, Error>) in
            ioQueue.async { [self] in
                let (stream, box) = takeActive()
                guard let stream else {
                    box?.unmanaged.release()
                    cont.resume(returning: PluginTranscriptionResult(text: "", detectedLanguage: language))
                    return
                }

                var textPtr: UnsafeMutablePointer<CChar>?
                var errPtr: UnsafeMutablePointer<CChar>?
                let rc = vk_stream_finish(stream.raw, &textPtr, &errPtr)
                box?.unmanaged.release()

                if rc == 0 {
                    let text = takeCString(textPtr) ?? ""
                    cont.resume(returning: PluginTranscriptionResult(text: text, detectedLanguage: language))
                } else {
                    _ = takeCString(textPtr)
                    let msg = takeCString(errPtr) ?? "VoiceKey streaming transcription failed"
                    cont.resume(throwing: PluginTranscriptionError.apiError(msg))
                }
            }
        }
    }

    func cancel() async {
        await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
            ioQueue.async { [self] in
                let (stream, box) = takeActive()
                if let stream {
                    vk_stream_cancel(stream.raw)
                }
                box?.unmanaged.release()
                cont.resume()
            }
        }
    }
}

// MARK: - Plugin Entry Point

@objc(VoiceKeyASRPlugin)
final class VoiceKeyASRPlugin: NSObject,
    TranscriptionEnginePlugin,
    LiveTranscriptionCapablePlugin,
    LiveTranscriptionModelSupportProviding,
    LiveTranscriptionProgressModeProviding,
    TranscriptPreviewFallbackPolicyProviding,
    @unchecked Sendable {

    static let pluginId = "com.voicekey.asr"
    static let pluginName = "VoiceKey ASR"

    private static let logger = Logger(subsystem: "com.voicekey.asr", category: "Plugin")
    private static let modelKey = "selectedModel"
    private static let modeKey = "transcriptionMode"
    private static let keepWarmKey = "keepWarm"
    private static let polishKey = "aiPolish"

    private struct ConfigState {
        var host: HostServices?
        var core: VoiceKeyCore?
        var selectedModelId: String = "wetype"
        var mode: VoiceKeyTranscriptionMode = .streaming
        var keepWarm: Bool = true
        var polishEnabled: Bool = false
        var wakeObserver: NSObjectProtocol?
        var latencies: [String: VoiceKeyPingState] = [:]
    }

    private let state = OSAllocatedUnfairLock(initialState: ConfigState())
    private let workQueue = DispatchQueue(
        label: "com.voicekey.asr.batch",
        qos: .userInitiated,
        attributes: .concurrent
    )

    required override init() {
        super.init()
    }

    // MARK: - TypeWhisperPlugin

    func activate(host: HostServices) {
        let savedModel = (host.userDefault(forKey: Self.modelKey) as? String)
            .flatMap { id in voiceKeyModels.contains(where: { $0.id == id }) ? id : nil }
            ?? voiceKeyModels[0].id

        let savedMode = (host.userDefault(forKey: Self.modeKey) as? String)
            .flatMap(VoiceKeyTranscriptionMode.init(rawValue:))
            ?? .streaming

        let savedKeepWarm = (host.userDefault(forKey: Self.keepWarmKey) as? Bool) ?? true
        let savedPolish = (host.userDefault(forKey: Self.polishKey) as? Bool) ?? false

        let dataDir = host.pluginDataDirectory.appendingPathComponent("data", isDirectory: true)
        let core = VoiceKeyCore(dataDirectory: dataDir, defaultModel: savedModel, keepWarm: savedKeepWarm)
        if core == nil {
            Self.logger.error("Failed to initialize VoiceKey C++ core")
        } else {
            core?.setPolish(savedPolish)
            Self.logger.info("VoiceKey ASR activated (model=\(savedModel), mode=\(savedMode.rawValue), keepWarm=\(savedKeepWarm), polish=\(savedPolish))")
        }

        let wakeObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didWakeNotification,
            object: nil,
            queue: nil
        ) { [weak self] _ in
            guard let self else { return }
            let core = self.state.withLock { $0.core }
            core?.onSystemWake()
        }

        let oldObserver: NSObjectProtocol? = state.withLock { st in
            let prev = st.wakeObserver
            st.host = host
            st.core = core
            st.selectedModelId = savedModel
            st.mode = savedMode
            st.keepWarm = savedKeepWarm
            st.polishEnabled = savedPolish
            st.wakeObserver = wakeObserver
            return prev
        }
        if let oldObserver {
            NSWorkspace.shared.notificationCenter.removeObserver(oldObserver)
        }
    }

    func deactivate() {
        let oldObserver: NSObjectProtocol? = state.withLock { st in
            let prev = st.wakeObserver
            st.wakeObserver = nil
            st.core = nil
            st.host = nil
            return prev
        }
        if let oldObserver {
            NSWorkspace.shared.notificationCenter.removeObserver(oldObserver)
        }
        Self.logger.info("VoiceKey ASR deactivated")
    }

    @MainActor
    var settingsView: AnyView? {
        AnyView(VoiceKeyASRSettingsView(plugin: self))
    }

    // MARK: - Settings Accessors

    var transcriptionMode: VoiceKeyTranscriptionMode {
        state.withLock { $0.mode }
    }

    func setTranscriptionMode(_ mode: VoiceKeyTranscriptionMode) {
        let host: HostServices? = state.withLock { st in
            st.mode = mode
            return st.host
        }
        host?.setUserDefault(mode.rawValue, forKey: Self.modeKey)
        host?.notifyCapabilitiesChanged()
    }

    var keepWarmEnabled: Bool {
        state.withLock { $0.keepWarm }
    }

    func setKeepWarmEnabled(_ enabled: Bool) {
        let (host, core): (HostServices?, VoiceKeyCore?) = state.withLock { st in
            st.keepWarm = enabled
            return (st.host, st.core)
        }
        host?.setUserDefault(enabled, forKey: Self.keepWarmKey)
        core?.setKeepWarm(enabled)
    }

    var polishEnabled: Bool {
        state.withLock { $0.polishEnabled }
    }

    func setPolishEnabled(_ enabled: Bool) {
        let (host, core): (HostServices?, VoiceKeyCore?) = state.withLock { st in
            st.polishEnabled = enabled
            return (st.host, st.core)
        }
        host?.setUserDefault(enabled, forKey: Self.polishKey)
        core?.setPolish(enabled)
    }

    var dataDirectoryPath: String? {
        state.withLock { $0.core?.dataDirectory.path }
    }

    var cachedLatencies: [String: VoiceKeyPingState] {
        state.withLock { $0.latencies }
    }

    func pingModel(_ modelId: String, timeoutMs: Int32 = 3000) async -> VoiceKeyPingState {
        let ms: Int32 = await withCheckedContinuation { cont in
            workQueue.async {
                let result = vk_ping_model_ms(modelId, timeoutMs)
                cont.resume(returning: result)
            }
        }
        let pingState: VoiceKeyPingState = ms >= 0 ? .ok(Int(ms)) : .failed
        let host: HostServices? = state.withLock { st in
            st.latencies[modelId] = pingState
            return st.host
        }
        host?.notifyCapabilitiesChanged()
        return pingState
    }

    // MARK: - TranscriptionEnginePlugin

    var providerId: String { "voicekey-asr" }
    var providerDisplayName: String { "VoiceKey ASR" }
    var isConfigured: Bool { true }

    var transcriptionModels: [PluginModelInfo] {
        let latencies = cachedLatencies
        return voiceKeyModels.map { spec in
            let detail: String
            switch latencies[spec.id] {
            case .ok(let ms):
                detail = "\(spec.subtitle) · \(ms) ms"
            case .failed:
                detail = "\(spec.subtitle) · Timeout"
            default:
                detail = spec.subtitle
            }
            return PluginModelInfo(
                id: spec.id,
                displayName: spec.displayName,
                sizeDescription: detail,
                languageCount: 2
            )
        }
    }

    var selectedModelId: String? {
        state.withLock { $0.selectedModelId }
    }

    func selectModel(_ modelId: String) {
        guard voiceKeyModels.contains(where: { $0.id == modelId }) else { return }
        let (host, core): (HostServices?, VoiceKeyCore?) = state.withLock { st in
            st.selectedModelId = modelId
            return (st.host, st.core)
        }
        host?.setUserDefault(modelId, forKey: Self.modelKey)
        core?.setModel(modelId)
        host?.notifyCapabilitiesChanged()
    }

    var supportsTranslation: Bool { false }
    var supportsStreaming: Bool { transcriptionMode == .streaming }
    var supportedLanguages: [String] { [] }

    // MARK: - Live Streaming & Preview Policy

    var liveTranscriptionProgressMode: LiveTranscriptionProgressMode { .completeSnapshot }

    // In Batch mode, avoid repeated partial-buffer cloud uploads while recording.
    var allowsTranscriptPreviewFallback: Bool { false }

    func supportsLiveTranscriptionSession(forModelId modelId: String?) -> Bool {
        transcriptionMode == .streaming
    }

    func createLiveTranscriptionSession(
        language: String?,
        translate: Bool,
        prompt: String?,
        onProgress: @Sendable @escaping (String) -> Bool
    ) async throws -> any LiveTranscriptionSession {
        let (core, model) = try resolveCoreAndModel()
        return try VoiceKeyLiveSession(
            core: core,
            model: model,
            language: language,
            onProgress: onProgress
        )
    }

    // MARK: - Batch Transcription

    func transcribe(
        audio: AudioData,
        language: String?,
        translate: Bool,
        prompt: String?
    ) async throws -> PluginTranscriptionResult {
        try await runBatch(audio: audio, language: language, onProgress: nil)
    }

    func transcribe(
        audio: AudioData,
        language: String?,
        translate: Bool,
        prompt: String?,
        onProgress: @Sendable @escaping (String) -> Bool
    ) async throws -> PluginTranscriptionResult {
        try await runBatch(audio: audio, language: language, onProgress: onProgress)
    }

    private func runBatch(
        audio: AudioData,
        language: String?,
        onProgress: (@Sendable (String) -> Bool)?
    ) async throws -> PluginTranscriptionResult {
        guard !audio.samples.isEmpty else {
            return PluginTranscriptionResult(text: "", detectedLanguage: language)
        }

        let (core, model) = try resolveCoreAndModel()
        let samples = audio.samples

        return try await withCheckedThrowingContinuation { (cont: CheckedContinuation<PluginTranscriptionResult, Error>) in
            workQueue.async {
                let box: Unmanaged<PartialCallbackBox>? = onProgress.map {
                    Unmanaged.passRetained(PartialCallbackBox($0))
                }
                defer { box?.release() }

                var textPtr: UnsafeMutablePointer<CChar>?
                var errPtr: UnsafeMutablePointer<CChar>?
                let rc: Int32 = samples.withUnsafeBufferPointer { buf in
                    guard let base = buf.baseAddress else { return 0 }
                    if let box {
                        return vk_transcribe_batch(
                            core.raw,
                            model,
                            base,
                            buf.count,
                            vkPartialTrampoline,
                            box.toOpaque(),
                            &textPtr,
                            &errPtr
                        )
                    } else {
                        return vk_transcribe_batch(
                            core.raw,
                            model,
                            base,
                            buf.count,
                            nil,
                            nil,
                            &textPtr,
                            &errPtr
                        )
                    }
                }

                if rc == 0 {
                    let text = takeCString(textPtr) ?? ""
                    cont.resume(returning: PluginTranscriptionResult(text: text, detectedLanguage: language))
                } else {
                    _ = takeCString(textPtr)
                    let msg = takeCString(errPtr) ?? "VoiceKey batch transcription failed"
                    cont.resume(throwing: PluginTranscriptionError.apiError(msg))
                }
            }
        }
    }

    private func resolveCoreAndModel() throws -> (VoiceKeyCore, String) {
        let (core, model): (VoiceKeyCore?, String) = state.withLock { st in
            (st.core, st.selectedModelId)
        }
        guard let core else {
            throw PluginTranscriptionError.notConfigured
        }
        return (core, model)
    }
}

// MARK: - Settings View

private struct VoiceKeyASRSettingsView: View {
    let plugin: VoiceKeyASRPlugin

    @State private var selectedModel: String
    @State private var mode: VoiceKeyTranscriptionMode
    @State private var keepWarm: Bool
    @State private var polishEnabled: Bool
    @State private var latencies: [String: VoiceKeyPingState]
    @State private var isPinging = false
    @State private var pingGeneration = 0

    init(plugin: VoiceKeyASRPlugin) {
        self.plugin = plugin
        _selectedModel = State(initialValue: plugin.selectedModelId ?? "wetype")
        _mode = State(initialValue: plugin.transcriptionMode)
        _keepWarm = State(initialValue: plugin.keepWarmEnabled)
        _polishEnabled = State(initialValue: plugin.polishEnabled)
        _latencies = State(initialValue: plugin.cachedLatencies)
    }

    var body: some View {
        Form {
            Section {
                ForEach(voiceKeyModels, id: \.id) { spec in
                    Button {
                        selectedModel = spec.id
                        plugin.selectModel(spec.id)
                    } label: {
                        HStack(spacing: 10) {
                            Image(systemName: selectedModel == spec.id ? "checkmark.circle.fill" : "circle")
                                .foregroundStyle(selectedModel == spec.id ? Color.accentColor : Color.secondary)

                            VStack(alignment: .leading, spacing: 1) {
                                Text(spec.displayName)
                                    .foregroundStyle(.primary)
                                Text(spec.subtitle)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }

                            Spacer()

                            latencyBadge(for: spec.id)
                        }
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
            } header: {
                HStack {
                    Text("Model")
                    Spacer()
                    Button {
                        refreshLatencies()
                    } label: {
                        HStack(spacing: 4) {
                            if isPinging {
                                ProgressView()
                                    .controlSize(.mini)
                            } else {
                                Image(systemName: "arrow.clockwise")
                            }
                            Text("Test Latency")
                        }
                        .font(.caption)
                    }
                    .buttonStyle(.borderless)
                    .disabled(isPinging)
                }
            }

            Section("Transcription Mode") {
                Picker("Mode", selection: $mode) {
                    ForEach(VoiceKeyTranscriptionMode.allCases) { item in
                        Text(item.displayName).tag(item)
                    }
                }
                .pickerStyle(.segmented)
                .onChange(of: mode) { _, newValue in
                    plugin.setTranscriptionMode(newValue)
                }

                Text(mode.summary)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Section("Post-Processing") {
                Toggle("Server-side AI polish", isOn: $polishEnabled)
                    .onChange(of: polishEnabled) { _, newValue in
                        plugin.setPolishEnabled(newValue)
                    }

                Text("Refines punctuation, spacing, and fluency on WeType, Qwen, and Doubao. Adds ~0.4–1.0 s on Qwen or ~0.6–3.3 s on WeType after stopping; disable for lowest latency.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            Section("Performance") {
                Toggle("Keep connections warm", isOn: $keepWarm)
                    .onChange(of: keepWarm) { _, newValue in
                        plugin.setKeepWarmEnabled(newValue)
                    }

                Text("Pre-connects TLS/WebSocket sessions in the background for the selected model to reduce latency.")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .formStyle(.grouped)
        .padding(.vertical, 4)
        .onAppear {
            selectedModel = plugin.selectedModelId ?? "wetype"
            mode = plugin.transcriptionMode
            keepWarm = plugin.keepWarmEnabled
            polishEnabled = plugin.polishEnabled
            latencies = plugin.cachedLatencies
            refreshLatencies()
        }
    }

    @ViewBuilder
    private func latencyBadge(for modelId: String) -> some View {
        switch latencies[modelId] ?? .idle {
        case .idle:
            Text("—")
                .font(.caption.monospacedDigit())
                .foregroundStyle(.secondary)
        case .pinging:
            ProgressView()
                .controlSize(.small)
        case .ok(let ms):
            Text("\(ms) ms")
                .font(.caption.monospacedDigit())
                .foregroundStyle(latencyColor(ms))
                .padding(.horizontal, 6)
                .padding(.vertical, 2)
                .background(latencyColor(ms).opacity(0.12))
                .clipShape(Capsule())
        case .failed:
            Text("Timeout")
                .font(.caption)
                .foregroundStyle(.red)
                .padding(.horizontal, 6)
                .padding(.vertical, 2)
                .background(Color.red.opacity(0.12))
                .clipShape(Capsule())
        }
    }

    private func latencyColor(_ ms: Int) -> Color {
        if ms < 120 { return .green }
        if ms < 250 { return .orange }
        return .red
    }

    private func refreshLatencies() {
        pingGeneration += 1
        let gen = pingGeneration
        isPinging = true
        for spec in voiceKeyModels {
            latencies[spec.id] = .pinging
        }

        Task {
            await withTaskGroup(of: (String, VoiceKeyPingState).self) { group in
                for spec in voiceKeyModels {
                    group.addTask {
                        let result = await plugin.pingModel(spec.id)
                        return (spec.id, result)
                    }
                }
                for await (modelId, result) in group {
                    await MainActor.run {
                        guard pingGeneration == gen else { return }
                        latencies[modelId] = result
                    }
                }
            }
            await MainActor.run {
                guard pingGeneration == gen else { return }
                isPinging = false
            }
        }
    }
}
