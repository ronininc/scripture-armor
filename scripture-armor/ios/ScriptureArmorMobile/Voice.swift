import Foundation
import Speech
import AVFoundation

// Voice uses the phone's BUILT-IN speech (Speech framework). No model/LLM is bundled — the ruling's "no llama".
@MainActor
final class Voice: ObservableObject {
    @Published var heard = "Tap to speak — uses your iPhone's built-in speech, no model loaded."
    @Published var listening = false
    private let recognizer = SFSpeechRecognizer()
    private let engine = AVAudioEngine()
    private var task: SFSpeechRecognitionTask?

    func toggle() {
        if listening { stop(); return }
        SFSpeechRecognizer.requestAuthorization { status in
            Task { @MainActor in
                guard status == .authorized, let rec = self.recognizer, rec.isAvailable else {
                    self.heard = "Speech not available or not authorized."; return
                }
                self.start(rec)
            }
        }
    }

    private func start(_ rec: SFSpeechRecognizer) {
        let req = SFSpeechAudioBufferRecognitionRequest()
        let node = engine.inputNode
        let format = node.outputFormat(forBus: 0)
        node.installTap(onBus: 0, bufferSize: 1024, format: format) { buffer, _ in req.append(buffer) }
        engine.prepare()
        do { try engine.start() } catch { heard = "Microphone unavailable."; return }
        listening = true; heard = "Listening..."
        task = rec.recognitionTask(with: req) { result, _ in
            if let r = result { Task { @MainActor in self.heard = r.bestTranscription.formattedString } }
        }
    }

    private func stop() {
        engine.stop(); engine.inputNode.removeTap(onBus: 0); task?.cancel(); task = nil; listening = false
    }
}
