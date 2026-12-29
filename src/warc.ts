import { Buffer } from 'node:buffer';
import { gunzipSync } from 'node:zlib';
import { maxRecordBytes, recordMediaType } from './record.ts';

export class InvalidArchive extends Error {}

function invalid(): never {
  throw new InvalidArchive('Invalid Perma archive');
}

function headers(data: Buffer) {
  const end = data.subarray(0, 16384).indexOf('\r\n\r\n');
  if (end < 0) invalid();
  const [first, ...lines] = data.toString('latin1', 0, end).split('\r\n');
  const fields = new Map<string, string>();
  for (const line of lines) {
    const match = /^([a-zA-Z0-9!#$%&'*+.^_`|~-]+):[ \t]*([^\r\n\0]*)$/.exec(line);
    if (!match) invalid();
    const name = match[1].toLowerCase();
    if (fields.has(name) && (name.startsWith('content-') || name.startsWith('warc-'))) invalid();
    fields.set(name, match[2].trim());
  }
  return { first, fields, rest: data.subarray(end + 4) };
}

function expand(compressed: Uint8Array, maxOutputLength: number) {
  try {
    return gunzipSync(compressed, { maxOutputLength });
  } catch (error) {
    if (error instanceof Error && 'code' in error &&
        ['Z_DATA_ERROR', 'Z_BUF_ERROR', 'ERR_BUFFER_TOO_LARGE'].includes(String(error.code))) invalid();
    throw error;
  }
}

/** Only a complete, unique HTTP response for the exact key URL is eligible. */
export function readKeyResponse(compressed: Uint8Array, target: string, createdAt: string, now: number) {
  // WARC compression and the archived HTTP content coding are independent.
  const archive: Buffer = expand(compressed, 512 * 1024);
  let data = archive;
  let found: { capturedAt: string; bytes: Uint8Array } | undefined;
  let count = 0;
  while (data.length) {
    if (++count > 64) invalid();
    const { first, fields, rest } = headers(data);
    const size = fields.get('content-length') ?? '';
    if (!/^WARC\/1\.[01]$/.test(first) || !/^\d{1,6}$/.test(size)) invalid();
    const length = Number(size);
    if (rest.toString('latin1', length, length + 4) !== '\r\n\r\n') invalid();
    data = rest.subarray(length + 4);
    if (fields.get('warc-target-uri') !== target || fields.get('warc-type') !== 'response') continue;
    if (found || fields.has('warc-truncated') || fields.has('warc-segment-number') ||
        !/^application\/http;\s*msgtype=response$/i.test(fields.get('content-type') ?? '')) invalid();
    const date = fields.get('warc-date') ?? '';
    const at = Date.parse(date);
    if (!Number.isFinite(at) || at < 0 || at > now || Math.abs(at - Date.parse(createdAt)) > 600000) invalid();
    const capturedAt = new Date(at).toISOString();
    if (date !== capturedAt && date !== capturedAt.replace('.000Z', 'Z')) invalid();
    const http = headers(rest.subarray(0, length));
    const type = http.fields.get('content-type')?.split(';')[0].trim().toLowerCase();
    const declared = http.fields.get('content-length');
    const coding = (http.fields.get('content-encoding') ?? 'identity').toLowerCase();
    const gzip = target.endsWith('.json') && coding === 'gzip';
    if (!/^HTTP\/(?:1\.[01]|2(?:\.0)?) 200(?: |$)/.test(http.first) || type !== recordMediaType(target) ||
        http.fields.has('transfer-encoding') || http.fields.has('content-range') ||
        (!gzip && coding !== 'identity') || http.rest.length > (gzip ? 8192 : maxRecordBytes(target)) ||
        (declared !== undefined && declared !== String(http.rest.length))) invalid();
    found = { capturedAt, bytes: gzip ? expand(http.rest, maxRecordBytes(target)) : http.rest };
  }
  if (!found) invalid();
  return found;
}
