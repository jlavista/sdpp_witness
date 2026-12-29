// SDPP CDX and raw replay profiles (web/witness.ts). No DNS or document verdicts here.
import { InvalidArchive, readKeyResponse } from './warc.ts';
import { maxRecordBytes, recordIdentity, recordMediaType } from './record.ts';

export const providers = ['ia', 'arquivo', 'perma'] as const;
export type Provider = typeof providers[number];
type Index = Exclude<Provider, 'perma'>;
type Failure = 'unavailable' | 'timeout' | 'rate_limited' | 'invalid_response';
type Capture = { capturedAt: string; originalUrl: string; originalStatus: 200; replayUrl: string; record: string;
  source?: 'perma-warc'; userUpload?: false };
type Link = { createdAt: string; url: string; archivedRecord?: { capturedAt: string; record: string } };

export interface Answer {
  id: Provider;
  checkedAt: string;
  status: 'ok' | 'not_found' | 'metadata_only' | 'partial' | Failure;
  captures: Capture[];
  links: Link[];
  truncated?: boolean;
  errors?: { reason: Failure; httpStatus?: number; replayUrl?: string }[];
  retryAfter?: number;
}

const indexes = { ia: 'https://web.archive.org/cdx/search/cdx', arquivo: 'https://arquivo.pt/wayback/cdx' };
const replays = { ia: 'https://web.archive.org/web/', arquivo: 'https://arquivo.pt/noFrame/replay/' };
const maxCaptures = 8;
const maxIndexBytes = 65536;

class ArchiveError extends Error {
  reason: Failure | 'not_found';
  httpStatus?: number;
  retryAfter?: number;

  constructor(reason: Failure | 'not_found', httpStatus?: number, retryAfter?: number) {
    super(reason);
    this.reason = reason;
    this.httpStatus = httpStatus;
    this.retryAfter = retryAfter;
  }
}

function invalid(): never {
  throw new ArchiveError('invalid_response');
}

function parseJSON(text: string) {
  try {
    return JSON.parse(text);
  } catch (error) {
    if (error instanceof SyntaxError) invalid();
    throw error;
  }
}

async function request(url: string, signal: AbortSignal, apiKey?: string) {
  if (apiKey && !/^https:\/\/api\.perma\.cc\/v1\/archives\/[A-Z0-9]{4}-[A-Z0-9]{4}\/(?:download)?$/.test(url)) invalid();
  const response = await fetch(url, {
    redirect: 'manual', signal, cache: 'no-store',
    headers: {
      'Accept-Encoding': 'identity',
      'User-Agent': 'SDPP archive relay/0.1 (+https://github.com/jlavista/sdpp_witness)',
      ...(apiKey ? { Authorization: `ApiKey ${apiKey}` } : {}),
    },
  });
  const { status, headers } = response;
  if (status !== 200 || response.redirected || !response.body) {
    await response.body?.cancel();
    if (status === 429) {
      const raw = headers.get('Retry-After') ?? '';
      const delay = /^\d{1,9}$/.test(raw) ? Number(raw) : Math.ceil((Date.parse(raw) - Date.now()) / 1000);
      throw new ArchiveError('rate_limited', status, Number.isFinite(delay) ? Math.max(1, delay) : 60);
    }
    if (status === 404 && url.startsWith('https://perma.cc/timemap/json/') && headers.get('X-Memento-Count') === '0') {
      throw new ArchiveError('not_found', 404);
    }
    throw new ArchiveError(status >= 300 && status < 400 ? 'invalid_response' : 'unavailable', status);
  }
  return { headers, body: response.body };
}

async function read(url: string, signal: AbortSignal, replay?: { original: string; at: string }): Promise<string> {
  const { headers, body } = await request(url, signal);
  if (replay) {
    const date = headers.get('Memento-Datetime');
    const original = headers.get('Link')?.match(/<([^>]+)>\s*;\s*rel="?original"?(?:\s*[,;]|$)/i);
    if (headers.get('Content-Type')?.split(';')[0].trim().toLowerCase() !== recordMediaType(replay.original) ||
        (date !== null && Date.parse(date) !== Date.parse(replay.at)) ||
        (original && original[1] !== replay.original)) {
      await body.cancel();
      invalid();
    }
  }
  return decode(await bounded(body, replay ? maxRecordBytes(replay.original) : maxIndexBytes));
}

async function bounded(body: ReadableStream<Uint8Array>, limit: number) {
  const bytes = new Uint8Array(limit);
  const reader = body.getReader();
  let n = 0;
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    if (n + value.length > bytes.length) {
      await reader.cancel();
      invalid();
    }
    bytes.set(value, n);
    n += value.length;
  }
  return bytes.subarray(0, n);
}

function decode(bytes: Uint8Array) {
  try {
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch (error) {
    if (error instanceof TypeError) invalid();
    throw error;
  }
}

function parseRecord(body: string, target: string) {
  const json = target.endsWith('.json');
  const record = !json && body.endsWith('\n') ? body.slice(0, -1) : body;
  if (!recordIdentity(record, json)) invalid();
  return record;
}

function dates(id: Index, target: string, text: string, now: number) {
  const stamps = new Map<string, string>();
  let count = 0;
  function add(stamp: unknown, url: unknown, status: unknown) {
    count++;
    if (typeof stamp !== 'string' || typeof url !== 'string' || status == null) invalid();
    if (url !== target || (status !== '200' && status !== 200)) return;
    if (!/^\d{14}$/.test(stamp)) invalid();
    const iso = `${stamp.slice(0, 4)}-${stamp.slice(4, 6)}-${stamp.slice(6, 8)}T${stamp.slice(8, 10)}:${stamp.slice(10, 12)}:${stamp.slice(12, 14)}.000Z`;
    const at = Date.parse(iso);
    if (!Number.isFinite(at) || at < 0 || at > now || new Date(at).toISOString() !== iso) invalid();
    stamps.set(stamp, iso);
  }
  if (id === 'ia') {
    const rows = parseJSON(text);
    if (!Array.isArray(rows) || (rows.length && JSON.stringify(rows[0]) !== '["timestamp","original","statuscode","digest"]')) invalid();
    for (const row of rows.slice(1)) {
      if (!Array.isArray(row) || row.length !== 4) invalid();
      add(row[0], row[1], row[2]);
    }
  } else {
    for (const line of text.split('\n')) {
      if (!line.trim()) continue;
      const row = parseJSON(line);
      add(row?.timestamp, row?.url, row?.status);
    }
  }
  const newest = [...stamps].sort(([a], [b]) => a < b ? 1 : a > b ? -1 : 0).slice(0, maxCaptures);
  return { newest, truncated: count > maxCaptures };
}

async function indexed(id: Index, url: string, answer: Answer, signal: AbortSignal, now: number) {
  const params = new URLSearchParams({ url, output: 'json' });
  params.set(id === 'ia' ? 'fl' : 'fields', id === 'ia' ? 'timestamp,original,statuscode,digest' : 'timestamp,url,status,digest');
  params.set('filter', id === 'ia' ? 'statuscode:200' : '=status:200');
  params.set('limit', String(id === 'ia' ? -(maxCaptures + 1) : maxCaptures + 1));
  if (id === 'arquivo') params.set('sort', 'reverse');
  const { newest, truncated } = dates(id, url, await read(`${indexes[id]}?${params}`, signal), now);
  if (truncated) answer.truncated = true;
  for (const [stamp, capturedAt] of newest) {
    const replayUrl = `${replays[id]}${stamp}id_/${url}`;
    try {
      const body = await read(replayUrl, signal, { original: url, at: capturedAt });
      const record = parseRecord(body, url);
      answer.captures.push({ capturedAt, originalUrl: url, originalStatus: 200, replayUrl, record });
    } catch (error) {
      if (!(error instanceof ArchiveError) || error.reason === 'not_found') throw error;
      (answer.errors ??= []).push({ reason: error.reason, httpStatus: error.httpStatus, replayUrl });
      if (error.reason !== 'invalid_response') {
        if (error.retryAfter) answer.retryAfter = error.retryAfter;
        answer.status = answer.captures.length ? 'partial' : error.reason;
        return;
      }
    }
  }
  if (answer.errors) answer.status = answer.captures.length ? 'partial' : 'invalid_response';
  else if (answer.captures.length) answer.status = 'ok';
}

async function perma(url: string, answer: Answer, signal: AbortSignal, now: number, apiKey?: string) {
  const map = parseJSON(await read(`https://perma.cc/timemap/json/${url}`, signal));
  if (map?.original_uri !== url || !Array.isArray(map.mementos?.list)) invalid();
  // A TimeMap lists links, not evidence of what was fetched or whether a user supplied it.
  const links = new Map<string, Link>();
  for (const item of map.mementos.list) {
    if (typeof item?.uri !== 'string' || !/^https:\/\/perma\.cc\/[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(item.uri) ||
        typeof item.datetime !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z$/.test(item.datetime)) invalid();
    const at = Date.parse(item.datetime);
    if (!Number.isFinite(at) || at < 0 || at > now || new Date(at).toISOString().slice(0, 19) !== item.datetime.slice(0, 19)) invalid();
    links.set(item.uri, { url: item.uri, createdAt: new Date(at).toISOString() });
  }
  answer.links = [...links.values()].sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt)).slice(0, maxCaptures);
  if (links.size > maxCaptures) answer.truncated = true;
  if (links.size) answer.status = 'metadata_only';
  if (!apiKey) return;

  for (const link of answer.links) {
    try {
      const archived = await permaRecord(link, url, signal, now, apiKey);
      if (link === answer.links[0] && url.endsWith('.txt')) link.archivedRecord = archived;
      answer.captures.push({ ...archived, originalUrl: url, originalStatus: 200, replayUrl: link.url,
        source: 'perma-warc', userUpload: false });
    } catch (error) {
      if (error instanceof InvalidArchive) error = new ArchiveError('invalid_response');
      if (!(error instanceof ArchiveError) || error.reason === 'not_found') throw error;
      (answer.errors ??= []).push({ reason: error.reason, httpStatus: error.httpStatus, replayUrl: link.url });
      if (error.retryAfter) answer.retryAfter = error.retryAfter;
      if (error.reason !== 'invalid_response' && error.httpStatus !== 403 && error.httpStatus !== 404) break;
    }
  }
  if (answer.captures.length) answer.status = answer.errors ? 'partial' : 'ok';
}

async function permaRecord(link: Link, target: string, signal: AbortSignal, now: number, apiKey: string) {
  // Only look up a public TimeMap GUID. Never list the account or follow a supplied download URL.
  const guid = link.url.slice('https://perma.cc/'.length);
  const endpoint = `https://api.perma.cc/v1/archives/${guid}/`;
  const info = await request(endpoint, signal, apiKey);
  if (info.headers.get('Content-Type')?.split(';')[0].trim().toLowerCase() !== 'application/json') {
    await info.body.cancel();
    invalid();
  }
  const archive = parseJSON(decode(await bounded(info.body, maxIndexBytes)));
  if (archive?.guid !== guid || archive.url !== target || archive.is_private !== false || archive.user_deleted !== false ||
      archive.is_unlisted === true || typeof archive.creation_timestamp !== 'string' ||
      Date.parse(archive.creation_timestamp) !== Date.parse(link.createdAt) || !Array.isArray(archive.captures)) invalid();
  const primary = archive.captures.filter((c: { role?: unknown } | null) => c?.role === 'primary');
  if (primary.length !== 1 || primary[0].url !== target || primary[0].status !== 'success' ||
      primary[0].record_type !== 'response' || primary[0].user_upload !== false ||
      typeof primary[0].content_type !== 'string' || primary[0].content_type.split(';')[0].trim().toLowerCase() !== recordMediaType(target)) invalid();

  const download = await request(`${endpoint}download`, signal, apiKey);
  const type = download.headers.get('Content-Type')?.split(';')[0].trim().toLowerCase();
  if (type !== 'application/gzip' && type !== 'application/x-gzip' && type !== 'application/octet-stream') {
    await download.body.cancel();
    invalid();
  }
  const warc = await bounded(download.body, 256 * 1024);
  const { capturedAt, bytes } = readKeyResponse(warc, target, link.createdAt, now);
  return { capturedAt, record: parseRecord(decode(bytes), target) };
}

export async function collect(id: Provider, url: string, signal: AbortSignal, permaKey?: string): Promise<Answer> {
  const now = Date.now();
  const answer: Answer = { id, checkedAt: new Date(now).toISOString(), status: 'not_found', captures: [], links: [] };
  try {
    if (id === 'perma') await perma(url, answer, signal, now, permaKey);
    else await indexed(id, url, answer, signal, now);
  } catch (error) {
    if (!(error instanceof ArchiveError || error instanceof TypeError || error instanceof DOMException || signal.aborted)) throw error;
    const failure = error instanceof ArchiveError ? error : new ArchiveError(signal.aborted ? 'timeout' : 'unavailable');
    if (failure.reason === 'not_found') return answer;
    (answer.errors ??= []).push({ reason: failure.reason, httpStatus: failure.httpStatus });
    if (failure.retryAfter) answer.retryAfter = failure.retryAfter;
    answer.status = answer.captures.length ? 'partial' : answer.links.length ? 'metadata_only' : failure.reason;
  }
  return answer;
}
