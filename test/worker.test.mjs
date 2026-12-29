import assert from 'node:assert/strict';
import test from 'node:test';
import { gzipSync } from 'node:zlib';
import { createHash } from 'node:crypto';
import worker, { compact } from '../src/index.ts';
import { collect } from '../src/archives.ts';
import { readKeyResponse, InvalidArchive } from '../src/warc.ts';
import { keyFileStem, recordIdentity } from '../src/record.ts';

const original = 'https://example.org/.well-known/sdpp/beeq-scij-beeq-scij-beeq.txt';
const endpoint = 'https://relay.example/v1/witnesses';
const ph = Buffer.alloc(64, 9).toString('base64');
const query = `?domain=example.org&selector=key1&ph=${encodeURIComponent(ph)}`;
const revoked = 'v=SDPP1; d=example.org; s=key1; a=mldsa87; ph=';
const record = `${revoked}${ph}; na=1999999999`;
const stamp = '20250102030405';
const ia = (...rows) => Response.json([['timestamp', 'original', 'statuscode', 'digest'], ...rows]);
const row = (date = stamp, url = original, code = '200') => [date, url, code, '-'];
const replay = (body = record, headers = {}) => new Response(body, { headers: { 'Content-Type': 'text/plain', ...headers } });

function service(t, fetcher, allowed = true, permaKey) {
  const store = new Map();
  const pending = [];
  const previous = globalThis.caches;
  globalThis.caches = { default: {
    async match(key) { return store.get(key)?.clone(); },
    async put(key, response) { store.set(key, response); },
  } };
  t.after(() => {
    if (previous) globalThis.caches = previous;
    else delete globalThis.caches;
  });
  t.mock.method(globalThis, 'fetch', fetcher);
  return async (suffix = query, method = 'GET', route = endpoint) => {
    const req = new Request(route + suffix, { method, headers: { Origin: 'https://sdpp.net', Cookie: 'not-forwarded' } });
    const response = await worker.fetch(req, { LOOKUPS: { limit: async () => ({ success: allowed }) }, PERMA_API_KEY: permaKey },
      { waitUntil: promise => pending.push(promise) });
    await Promise.all(pending);
    return response;
  };
}

test('only canonical public identities are accepted; never fetch a supplied URL', async t => {
  const call = service(t, () => assert.fail('Unexpected archive request'));
  for (const q of ['', '?domain=example.org', '?selector=key1', '?domain=example.org&selector=key1',
    query + '&ph=', query + '&url=https://example.org', query + '&domain=example.org', query + '&selector=other',
    ...['', 'abc', ph.slice(0, -2), ph.slice(0, -3) + 'x==', Buffer.alloc(63).toString('base64')]
      .map(value => `?domain=example.org&selector=key1&ph=${encodeURIComponent(value)}`),
    ...['?domain=127.0.0.1&selector=x',
    '?domain=https://example.org&selector=x', '?domain=example.org&selector=../other',
    '?domain=bad.local&selector=x', '?domain=Example.org&selector=x', '?domain=x..org&selector=x',
    '?domain=example.org&selector=' + 'a'.repeat(64), '?domain=example.org&selector=x%0A',
    `?domain=${('a'.repeat(60) + '.').repeat(4)}org&selector=press1`].map(q => `${q}&ph=${encodeURIComponent(ph)}`)]) {
    assert.equal((await call(q)).status, 400, q);
  }
  assert.equal((await call(query, 'POST')).status, 405);
  assert.equal((await call('/other')).status, 404);
  const opts = await call('', 'OPTIONS');
  assert.equal(opts.status, 204);
  assert.equal(opts.headers.get('access-control-allow-origin'), '*');
});

test('the filename uses 100 digest bits, but caches isolate full fingerprints and selectors', async t => {
  assert.equal(keyFileStem('3a81oZNherrMQXNJriBBMRLm+k6JqX6iCp7u5ktV05ohkpkqJ0/BqDa6PCOj/uu9RU1EI2Q86A4qmslPpUyknw=='),
    '3wxt-limt-mf5l-vtcb-one2');
  const digest = Buffer.from(ph, 'base64');
  digest[12] ^= 8;
  const other = digest.toString('base64');
  assert.equal(keyFileStem(other), keyFileStem(ph));
  digest[12] ^= 16;
  assert.notEqual(keyFileStem(digest.toString('base64')), keyFileStem(ph));
  const call = service(t, async address => {
    if (address.includes('cdx?')) return address.includes('arquivo.pt') ? new Response('') : ia(row());
    if (address.includes('/timemap/')) return Response.json({ original_uri: original, mementos: { list: [] } });
    return replay();
  });
  await call();
  assert.ok((await (await call()).json()).witnesses.every(w => w.cached));
  for (const suffix of [query.replace('key1', 'key2'), query.replace(encodeURIComponent(ph), encodeURIComponent(other))]) {
    const response = await (await call(suffix)).json();
    assert.equal(response.url, original);
    assert.ok(response.witnesses.every(w => !w.cached));
    assert.equal(response.witnesses[0].captures[0].record, record);
    assert.equal((await (await call(suffix)).json()).witnesses[0].cached, false);
  }
});

test('public records require one canonical domain and selector; DNS text is not a public file', () => {
  assert.deepEqual(recordIdentity(record), { domain: 'example.org', selector: 'key1', ph });
  for (const bad of [record.replace('d=example.org; ', ''), record.replace('s=key1; ', ''), record.replace('; s=', '; s=key1; s='),
    record.replace('example.org', 'Example.org'), record.replace('key1', 'bad_label'), record.replace('d=example.org; s=key1; ', ''),
    revoked + '; na=1', record.replace('key1', ''), record.replace('example.org', 'example.org.')]) {
    assert.equal(recordIdentity(bad), undefined);
  }
});

test('rate limiting happens before any requests to the archives', async t => {
  const call = service(t, () => assert.fail('Not allowed'), false);
  assert.equal((await call()).status, 429);
});

test('all three providers run concurrently; distinct dated replays, no verdict and no publisher traffic', async t => {
  const contacts = [];
  let start;
  const ready = new Promise(resolve => { start = resolve; });
  const call = service(t, async (address, init) => {
    const url = new URL(address);
    assert.equal(init.redirect, 'manual');
    assert.equal(new Headers(init.headers).has('cookie'), false);
    contacts.push(address);
    if (contacts.length === 3) start();
    await ready;
    if (url.pathname.endsWith('/cdx')) {
      assert.equal(url.searchParams.get('url'), original);
      assert.equal(url.searchParams.get('limit'), url.hostname === 'web.archive.org' ? '-9' : '9');
      if (url.hostname === 'arquivo.pt') assert.equal(url.searchParams.get('sort'), 'reverse');
      if (url.hostname === 'web.archive.org') return ia(row(), row(), row('20230102030405'),
        row(stamp, original.replace('https:', 'http:')), row('20240102030405', original, '302'));
      assert.equal(url.hostname, 'arquivo.pt');
      return new Response([original.replace('example.org', 'www.example.org'), original]
        .map(url => JSON.stringify({ url, timestamp: stamp, status: 200 })).join('\n'));
    }
    if (url.hostname === 'perma.cc') {
      assert.equal(address, 'https://perma.cc/timemap/json/' + original);
      return Response.json({ original_uri: original, mementos: { list: [
        { uri: 'https://perma.cc/AB12-CD34', datetime: '2025-01-02T03:04:05Z' },
      ] } });
    }
    if (address === `https://web.archive.org/web/20230102030405id_/${original}`) return replay(revoked);
    assert.ok([`https://web.archive.org/web/${stamp}id_/${original}`, `https://arquivo.pt/noFrame/replay/${stamp}id_/${original}`].includes(address));
    return replay(record + '\n', { 'Memento-Datetime': 'Thu, 02 Jan 2025 03:04:05 GMT', Link: `<${original}>; rel="original"` });
  });
  const response = await call();
  assert.equal(response.headers.get('access-control-allow-origin'), '*');
  const body = await response.json();
  assert.equal(body.url, original);
  assert.equal(body.relayed, true);
  assert.ok(!('verified' in body));
  const [wayback, arquivo, perma] = body.witnesses;
  assert.deepEqual(body.witnesses.map(w => w.status), ['ok', 'ok', 'metadata_only']);
  assert.deepEqual(wayback.captures.map(c => c.record), [record, revoked]);
  assert.equal(wayback.captures[0].capturedAt, '2025-01-02T03:04:05.000Z');
  assert.equal(arquivo.captures[0].record, record);
  assert.equal(arquivo.captures[0].originalUrl, original);
  assert.equal(perma.links[0].url, 'https://perma.cc/AB12-CD34');
  assert.deepEqual(perma.captures, []);
  const cached = await (await call(`?selector=key1&domain=example.org&ph=${encodeURIComponent(ph)}`)).json();
  assert.deepEqual(cached.witnesses.map(w => w.cached), [false, true, true]);
  assert.equal(contacts.length, 9);
});

test('distinguishes real misses, temporary provider failure and blocked access; retries only failures', async t => {
  let attempts = 0;
  const call = service(t, async address => {
    attempts++;
    if (address.includes('web.archive.org')) throw new TypeError('network error');
    if (address.includes('arquivo.pt')) return new Response('');
    return new Response('Challenge', { status: 403 });
  });
  const result = await (await call()).json();
  assert.deepEqual(result.witnesses.map(w => w.status), ['unavailable', 'not_found', 'unavailable']);
  assert.equal(result.witnesses[2].errors[0].httpStatus, 403);
  await call();
  assert.equal(attempts, 5);
});

test('rejects redirects, substitutions, malformed and oversized replay bodies, retaining valid records', async t => {
  const invalid = [
    Response.redirect('https://example.org/'), replay(record, { 'Memento-Datetime': 'Fri, 03 Jan 2025 03:04:05 GMT' }),
    replay(record, { Link: '<https://other.org/>; rel="original"' }), replay(record + '\r\n'), replay(record + '\n\n'),
    replay('x'.repeat(513)), replay(record, { 'Content-Type': 'text/html' }), replay('not a key record'),
    replay(record.replace('==', '=!')), replay(record.replace('1999999999', '999999999999')),
  ];
  for (const bad of invalid) {
    const responses = [ia(row(), row('20240102030405')), bad, replay()];
    const stub = t.mock.method(globalThis, 'fetch', async () => responses.shift());
    const a = await collect('ia', original, new AbortController().signal);
    assert.equal(a.status, 'partial');
    assert.equal(a.errors[0].reason, 'invalid_response');
    assert.deepEqual(a.captures.map(c => c.record), [record]);
    stub.mock.restore();
  }
});

test('invalid indexes and unsafe Perma metadata never count as records', async t => {
  const responses = [
    ['ia', ia(row('20250230000000'))], ['ia', ia(row('29990101000000'))], ['ia', new Response('x'.repeat(65537))],
    ['arquivo', new Response('bad JSON')], ['perma', new Response('')],
    ['perma', Response.json({ original_uri: original, mementos: { list: [{ uri: 'https://other.org/AB12-CD34', datetime: '2025-01-02T03:04:05Z' }] } })],
    ['perma', Response.json({ original_uri: original + '/', mementos: { list: [] } })],
  ];
  for (const [id, response] of responses) {
    const stub = t.mock.method(globalThis, 'fetch', async () => response);
    const a = await collect(id, original, new AbortController().signal);
    assert.equal(a.status, 'invalid_response');
    assert.deepEqual([a.captures, a.links], [[], []]);
    stub.mock.restore();
  }
});

const permaUrl = 'https://perma.cc/AB12-CD34';
const permaApi = 'https://api.perma.cc/v1/archives/AB12-CD34/';
const createdAt = '2025-01-02T03:04:05.688Z';
const capturedAt = '2025-01-02T03:04:11.203Z';
const timeMap = () => Response.json({ original_uri: original, mementos: { list: [{ uri: permaUrl, datetime: createdAt }] } });
const primary = { role: 'primary', status: 'success', url: original, record_type: 'response', content_type: 'text/plain', user_upload: false };
const archive = overrides => Response.json({
  guid: 'AB12-CD34', url: original, is_private: false, user_deleted: false, creation_timestamp: '2025-01-02T03:04:05.688364Z',
  captures: [primary], notes: 'not for clients', warc_download_url: 'https://other.example/never-follow', ...overrides,
});

function member({ url = original, body = record + '\n', status = 200, date = capturedAt, extra = '', type = 'text/plain' } = {}) {
  const message = `HTTP/1.1 ${status} OK\r\nContent-Type: ${type}; charset=utf-8\r\nContent-Length: ${body.length}\r\n\r\n${body}`;
  return gzipSync(`WARC/1.1\r\nWARC-Target-URI: ${url}\r\nWARC-Date: ${date}\r\nWARC-Type: response\r\n${extra}` +
    `Content-Type: application/http; msgtype=response\r\nContent-Length: ${message.length}\r\n\r\n${message}\r\n\r\n`);
}
const warc = (...members) => new Response(Buffer.concat(members), { headers: { 'Content-Type': 'application/gzip' } });

function jsonFile(byte, n = 2592, algorithm = 'mldsa87') {
  const key = Buffer.alloc(n, byte);
  return { v: 'SDPP1', d: 'example.org', s: 'key1', a: algorithm, p: key.toString('base64'),
    ph: createHash('sha512').update(key).digest('base64') };
}
const active = jsonFile(3);
const jsonBody = JSON.stringify(active) + '\n';
const tombstone = '{"v":"SDPP1","d":"example.org","s":"key1","a":"mldsa87","ph":""}\n';

test('v2 rejects noncanonical bytes, incorrect fingerprints, wrong lengths and signed publisher files', () => {
  assert.equal(recordIdentity(jsonBody, true).ph, active.ph);
  assert.equal(recordIdentity(tombstone, true).ph, '');
  assert.equal(recordIdentity(JSON.stringify(jsonFile(8, 8, 'future')) + '\n', true).selector, 'key1');
  for (const bad of [jsonBody.trimEnd(), jsonBody + '\n', jsonBody.replace('\n', '\r\n'), '\ufeff' + jsonBody,
    jsonBody.replace('{', '{"v":"SDPP1",'), jsonBody.replace('key1', '\\u006bey1'),
    JSON.stringify(jsonFile(5, 30)) + '\n', JSON.stringify({ ...active, $sdpp: [] }) + '\n',
    JSON.stringify({ ...active, ph }) + '\n', JSON.stringify({ ...active, na: '1' }) + '\n',
    tombstone.replace('}', ',"na":1}'), record + '\n']) assert.equal(recordIdentity(bad, true), undefined);
});

test('v2 preserves exact bytes once across WARC and replays, without hiding newer conflicts or reusing v1', async t => {
  const target = `https://example.org/.well-known/sdpp/${keyFileStem(active.ph)}.json`;
  const type = 'application/json';
  const call = service(t, async address => {
    const url = new URL(address);
    if (url.pathname.endsWith('/cdx')) {
      const requested = url.searchParams.get('url');
      if (requested.endsWith('.txt')) return url.hostname === 'arquivo.pt' ? new Response('') : ia();
      assert.equal(requested, target);
      return url.hostname === 'arquivo.pt' ? new Response('') : ia(row('20250102030412', target), row(stamp, target));
    }
    if (address.includes('/timemap/') && address.endsWith('.txt'))
      return Response.json({ original_uri: target.replace('.json', '.txt'), mementos: { list: [] } });
    if (address === `https://perma.cc/timemap/json/${target}`)
      return Response.json({ original_uri: target, mementos: { list: [{ uri: permaUrl, datetime: createdAt }] } });
    if (address === permaApi) return archive({ url: target, captures: [{ ...primary, url: target, content_type: type }] });
    if (address === permaApi + 'download') return warc(member({ url: target, type, body: jsonBody }));
    assert.ok(address.endsWith('id_/' + target));
    return replay(address.includes(stamp) ? jsonBody : tombstone, { 'Content-Type': type });
  }, true, 'fixture-only');
  const q = query.replace(encodeURIComponent(ph), encodeURIComponent(active.ph));
  await call(q);
  const run = async () => (await call(q, 'GET', endpoint.replace('v1', 'v2'))).json();
  const response = await run();
  assert.equal(response.url, target);
  assert.deepEqual(response.records, [tombstone, jsonBody]);
  assert.deepEqual(response.witnesses[0].captures.map(c => c.recordIndex), [0, 1]);
  assert.equal(response.witnesses[2].captures[0].recordIndex, 1);
  assert.equal(response.witnesses[2].links[0].archivedRecord, undefined);
  assert.equal((await run()).witnesses[0].cached, false);
});

test('24 distinct large records remain bounded without dropping observations', () => {
  const data = compact(['ia', 'arquivo', 'perma'].map((id, i) => ({ id, links: [], captures:
    Array.from({ length: 8 }, (_, j) => ({ record: JSON.stringify(jsonFile(i * 8 + j, 2940, 'future')) + '\n',
      capturedAt, originalUrl: original, originalStatus: 200, replayUrl: `https://archive.example/${j}` })) })));
  assert.equal(data.records.length, 24);
  assert.ok(data.records.every(body => recordIdentity(body, true)));
  assert.equal(data.witnesses[2].captures[7].recordIndex, 23);
  assert.ok(Buffer.byteLength(JSON.stringify(data)) < 262144);
});

test('v2 separates WARC compression from bounded HTTP gzip and fails on incomplete or oversized data', () => {
  const url = original.replace('.txt', '.json');
  function read(payload) {
    const head = Buffer.from(`HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: ${payload.length}\r\n\r\n`);
    const warc = Buffer.from(`WARC/1.1\r\nWARC-Target-URI: ${url}\r\nWARC-Date: ${capturedAt}\r\nWARC-Type: response\r\n` +
      `Content-Type: application/http; msgtype=response\r\nContent-Length: ${head.length + payload.length}\r\n\r\n`);
    return readKeyResponse(gzipSync(Buffer.concat([warc, head, payload, Buffer.from('\r\n\r\n')])), url, createdAt, Date.now());
  }
  const payload = gzipSync(jsonBody);
  assert.equal(read(payload).bytes.toString(), jsonBody);
  assert.throws(() => read(payload.subarray(0, -1)), InvalidArchive);
  assert.throws(() => read(gzipSync(Buffer.alloc(4097))), InvalidArchive);
  assert.throws(() => read(Buffer.alloc(8193)), InvalidArchive);
});

test('server-only Perma key reads a public WARC, preserves v1 links and caches no account data', async t => {
  const contacts = [];
  const call = service(t, async (url, init) => {
    contacts.push(url);
    const headers = new Headers(init.headers);
    assert.equal(init.method ?? 'GET', 'GET');
    assert.equal(init.redirect, 'manual');
    assert.equal(headers.get('cookie'), null);
    assert.equal(headers.get('authorization'), url.startsWith(permaApi) ? 'ApiKey fixture-only' : null);
    if (url.startsWith('https://web.archive.org/')) return ia();
    if (url.startsWith('https://arquivo.pt/')) return new Response('');
    if (url === `https://perma.cc/timemap/json/${original}`) return timeMap();
    if (url === permaApi) return archive();
    if (url === permaApi + 'download') return warc(member({ url: 'https://other.example/' }), member(), member({ url: 'https://example.org/favicon.ico' }));
    assert.fail('Unexpected request');
  }, true, 'fixture-only');
  for (const cached of [false, true]) {
    const response = await (await call()).json();
    assert.doesNotMatch(JSON.stringify(response), /fixture-only|not for clients|other\.example/);
    const perma = response.witnesses[2];
    assert.equal(perma.status, 'ok');
    assert.equal(perma.cached, cached);
    assert.deepEqual(perma.captures, [{ capturedAt, record, originalUrl: original, originalStatus: 200,
      replayUrl: permaUrl, source: 'perma-warc', userUpload: false }]);
    assert.deepEqual(perma.links, [{ url: permaUrl, createdAt, archivedRecord: { capturedAt, record } }]);
  }
  assert.equal(contacts.length, 5);
});

test('an inaccessible Perma entry does not hide another valid public capture', async t => {
  const inaccessible = 'https://perma.cc/XY12-ZZ34';
  const responses = [
    Response.json({ original_uri: original, mementos: { list: [
      { uri: permaUrl, datetime: createdAt }, { uri: inaccessible, datetime: '2025-02-01T00:00:00Z' },
    ] } }),
    new Response('not available', { status: 403 }), archive(), warc(member({ body: revoked })),
  ];
  t.mock.method(globalThis, 'fetch', async () => responses.shift());
  const answer = await collect('perma', original, new AbortController().signal, 'fixture-only');
  assert.equal(answer.status, 'partial');
  assert.equal(answer.errors[0].replayUrl, inaccessible);
  assert.equal(answer.captures.length, 1);
  assert.equal(answer.captures[0].record, revoked);
  assert.equal(answer.captures[0].replayUrl, permaUrl);
  assert.equal(answer.links[0].archivedRecord, undefined);
});

test('Perma refuses non-public, mismatched or uploaded records before any download', async t => {
  for (const changed of [{ is_private: true }, { user_deleted: true }, { is_unlisted: true }, { guid: 'AB12-CD35' },
    { url: original + '/' }, { creation_timestamp: capturedAt }, { captures: [] }, { captures: [primary, primary] },
    ...[{ user_upload: true }, { user_upload: undefined }, { status: 'failed' }, { url: original + '/' },
      { record_type: 'resource' }, { content_type: 'text/html' }].map(fields => ({ captures: [{ ...primary, ...fields }] }))]) {
    const stub = t.mock.method(globalThis, 'fetch', async url => {
      if (url === permaApi) return archive(changed);
      if (url === `https://perma.cc/timemap/json/${original}`) return timeMap();
      assert.fail('Ineligible archive downloaded');
    });
    const answer = await collect('perma', original, new AbortController().signal, 'fixture-only');
    assert.deepEqual(answer.links, [{ url: permaUrl, createdAt }]);
    assert.equal(answer.errors[0].reason, 'invalid_response');
    stub.mock.restore();
  }
});

test('bad or inaccessible Perma downloads leave just the public listing, not observations', async t => {
  for (const bad of [Response.redirect('https://other.example/'), new Response('denied', { status: 403 }),
    new Response('blocked', { status: 429 }), new Response('challenge'), warc(Buffer.from('bad gzip')),
    warc(Buffer.alloc(256 * 1024 + 1)), warc(gzipSync(Buffer.alloc(512 * 1024 + 1))),
    warc(member({ url: original + '/' })), warc(member(), member()), warc(member({ status: 302 })),
    warc(member({ date: '2024-01-01T00:00:00Z' })), warc(member({ extra: 'WARC-Truncated: length\r\n' })),
    warc(member({ body: record + '\r\n' })), warc(member({ body: 'x'.repeat(513) })), warc(member({ body: 'challenge' }))]) {
    const responses = [timeMap(), archive(), bad];
    const stub = t.mock.method(globalThis, 'fetch', async () => responses.shift());
    const answer = await collect('perma', original, new AbortController().signal, 'fixture-only');
    assert.equal(answer.status, 'metadata_only');
    assert.deepEqual(answer.links, [{ url: permaUrl, createdAt }]);
    assert.deepEqual(answer.captures, []);
    assert.equal(answer.errors.length, 1);
    if (bad.status === 429) assert.equal(answer.retryAfter, 60);
    stub.mock.restore();
  }
});

test('limits the index before downloading a long history and retains the newest conflict', async t => {
  let replays = 0;
  const stamps = Array.from({ length: 601 }, (_, i) => new Date(Date.UTC(2025, 0, 1, 0, 0, i))
    .toISOString().replace(/\D/g, '').slice(0, 14));
  t.mock.method(globalThis, 'fetch', async address => {
    if (address.includes('cdx?')) {
      const limit = Number(new URL(address).searchParams.get('limit'));
      assert.equal(limit, -9);
      return ia(...stamps.slice(limit).map(t => row(t)));
    }
    replays++;
    return replay(address.includes(stamps.at(-1)) ? revoked : record);
  });
  const a = await collect('ia', original, new AbortController().signal);
  assert.equal(replays, 8);
  assert.equal(a.truncated, true);
  assert.equal(a.captures[0].record, revoked);
  assert.equal(a.captures.at(-1).capturedAt, '2025-01-01T00:09:53.000Z');
});

test('a deadline returns timeout, not a false miss', async t => {
  t.mock.method(globalThis, 'fetch', async (_, init) => { init.signal.throwIfAborted(); });
  const a = await collect('arquivo', original, AbortSignal.abort());
  assert.equal(a.status, 'timeout');
});

test('honors an archive cooldown without blocking other providers', async t => {
  let calls = 0;
  const call = service(t, async address => {
    if (address.includes('perma.cc')) return new Response('404 page not found', { status: 404, headers: { 'X-Memento-Count': '0' } });
    if (address.includes('arquivo.pt')) return new Response('');
    calls++;
    return new Response(null, { status: 429, headers: { 'Retry-After': '120' } });
  });
  const first = await (await call()).json();
  assert.deepEqual(first.witnesses.map(w => w.status), ['rate_limited', 'not_found', 'not_found']);
  assert.equal(first.witnesses[0].retryAfter, 120);
  const second = await (await call()).json();
  assert.equal(second.witnesses[0].status, 'rate_limited');
  assert.equal(calls, 1);
});
