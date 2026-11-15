// Byte-bounded NDJSON framing for requester, owner and mesh sockets.
// Decode only complete frames so UTF-8 split across network chunks survives.
export function createBoundedLines(maxBytes) {
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1) throw new RangeError('Invalid frame limit');
  let buffer = Buffer.alloc(0), used = 0, failed = false;
  const decoder = new TextDecoder('utf-8', { fatal: true });
  function refuse(code) {
    failed = true; buffer.fill(0); buffer = Buffer.alloc(0); used = 0;
    const error = new Error('Invalid socket frame'); error.code = code; throw error;
  }
  return {
    push(chunk) {
      if (failed) return refuse('FRAME_CLOSED');
      const input = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      const lines = []; let start = 0;
      while (start < input.length) {
        const newline = input.indexOf(10, start);
        const end = newline < 0 ? input.length : newline;
        const length = end - start;
        if (used + length > maxBytes) return refuse('FRAME_TOO_LARGE');
        if (buffer.length < used + length) {
          const next = Buffer.alloc(Math.min(maxBytes, Math.max(used + length, buffer.length * 2, 256)));
          buffer.copy(next, 0, 0, used); buffer.fill(0); buffer = next;
        }
        input.copy(buffer, used, start, end); used += length;
        if (newline < 0) break;
        try { lines.push(decoder.decode(buffer.subarray(0, used))); }
        catch { return refuse('FRAME_INVALID_UTF8'); }
        buffer.fill(0, 0, used); used = 0; start = newline + 1;
      }
      return lines;
    },
  };
}
