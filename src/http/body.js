import { Fault, requireThat } from '../errors.js';

export const MAX_BODY_BYTES = 24 * 1024;
const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

export function readJson(request) {
  const contentType = request.headers['content-type'] ?? '';
  const length = request.headers['content-length'];
  requireThat(/^application\/json(?:\s*;\s*charset=utf-8)?$/i.test(contentType.trim()),
    'unsupported_media_type', 'Send UTF-8 application/json', 415);
  requireThat(request.headers['content-encoding'] === undefined,
    'unsupported_content_encoding', 'Compressed request bodies are unsupported', 415);
  requireThat(length === undefined || (/^\d+$/.test(length) && Number(length) <= MAX_BODY_BYTES),
    'body_too_large', 'Request body exceeds the byte limit', 413);
  return new Promise((resolve, reject) => {
    const chunks = [];
    let bytes = 0;
    let failed = false;
    request.on('data', (chunk) => {
      if (failed) {
        return;
      }
      bytes += chunk.length;
      if (bytes > MAX_BODY_BYTES) {
        failed = true;
        chunks.length = 0;
        reject(new Fault(413, 'body_too_large', 'Request body exceeds the byte limit'));
        return;
      }
      chunks.push(chunk);
    });
    request.once('error', reject);
    request.once('end', () => {
      if (failed) {
        return;
      }
      try {
        resolve(JSON.parse(decoder.decode(Buffer.concat(chunks, bytes))));
      } catch {
        reject(new Fault(400, 'invalid_json', 'Body is not valid UTF-8 JSON'));
      }
    });
  });
}

export function sendJson(response, status, data, extra = {}) {
  const bytes = Buffer.from(JSON.stringify(data));
  response.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': bytes.length,
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    ...extra,
  });
  response.end(bytes);
}
