// Prints the words in a picture, so the check can say what was on the screen.
import AppKit
import Vision

let picture = NSImage(contentsOfFile: CommandLine.arguments[1])!.cgImage(forProposedRect: nil, context: nil, hints: nil)!
for level in [VNRequestTextRecognitionLevel.accurate, .fast] {
  let request = VNRecognizeTextRequest()
  request.recognitionLevel = level
  guard (try? VNImageRequestHandler(cgImage: picture).perform([request])) != nil, let found = request.results, !found.isEmpty else { continue }
  print(found.compactMap { $0.topCandidates(1).first?.string }.joined(separator: " | "))
  break
}
