import assert from 'node:assert/strict';
import test from 'node:test';
import worker from '../src/index.ts';
import { collect } from '../src/archives.ts';

const original = 'https://example.org/.well-known/sdpp/key1.txt';
const endpoint = 'https://relay.example/v1/witnesses';
const query = '?domain=example.org&selector=key1';
const record = `v=SDPP1; a=mldsa87; ph=${Buffer.alloc(64, 9).toString('base64')}; na=1999999999`;
const revoked = 'v=SDPP1; a=mldsa87; ph=';
const stamp = '20250102030405';
const ia = (...rows) => Response.json([['timestamp', 'original', 'statuscode', 'digest'], ...rows]);
const row = (date = stamp, url = original, code = '200') => [date, url, code, '-'];
const replay = (body = record, headers = {}) => new Response(body, { headers: { 'Content-Type': 'text/plain', ...headers } });

function service(t, fetcher, allowed = true) {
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
  return async (suffix = query, method = 'GET') => {
    const req = new Request(endpoint + suffix, { method, headers: { Origin: 'https://sdpp.net', Cookie: 'not-forwarded' } });
    const response = await worker.fetch(req, { LOOKUPS: { limit: async () => ({ success: allowed }) } },
      { waitUntil: promise => pending.push(promise) });
    await Promise.all(pending);
    return response;
  };
}

test('only canonical public identities are accepted; never fetch a supplied URL', async t => {
  const call = service(t, () => assert.fail('Unexpected archive request'));
  for (const q of ['', '?domain=example.org', '?selector=key1', query + '&url=https://example.org',
    query + '&domain=example.org', query + '&selector=other', '?domain=127.0.0.1&selector=x',
    '?domain=https://example.org&selector=x', '?domain=example.org&selector=../other',
    '?domain=bad.local&selector=x', '?domain=Example.org&selector=x', '?domain=x..org&selector=x',
    '?domain=example.org&selector=' + 'a'.repeat(64), '?domain=example.org&selector=x%0A',
    `?domain=${('a'.repeat(60) + '.').repeat(4)}org&selector=press1`]) {
    assert.equal((await call(q)).status, 400, q);
  }
  assert.equal((await call(query, 'POST')).status, 405);
  assert.equal((await call('/other')).status, 404);
  const opts = await call('', 'OPTIONS');
  assert.equal(opts.status, 204);
  assert.equal(opts.headers.get('access-control-allow-origin'), '*');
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
  const cached = await (await call('?selector=key1&domain=example.org')).json();
  assert.ok(cached.witnesses.every(w => w.cached));
  assert.equal(contacts.length, 6);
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
    replay('x'.repeat(257)), replay(record, { 'Content-Type': 'text/html' }), replay('not a key record'),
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

test('replays at most eight exact, newest captures and exposes incomplete history', async t => {
  let replays = 0;
  t.mock.method(globalThis, 'fetch', async address => {
    if (address.includes('cdx?')) return ia(...Array.from({ length: 12 }, (_, i) => row(`20250101${String(i).padStart(2,'0')}0000`)));
    replays++;
    return replay();
  });
  const a = await collect('ia', original, new AbortController().signal);
  assert.equal(replays, 8);
  assert.equal(a.truncated, true);
  assert.equal(a.captures.at(-1).capturedAt, '2025-01-01T04:00:00.000Z');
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
