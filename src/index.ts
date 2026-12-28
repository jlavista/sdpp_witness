import { collect, providers, type Answer, type Provider } from './archives.ts';
import { keyFileStem, recordIdentity, validIdentity } from './record.ts';

interface Env { LOOKUPS: RateLimit; PERMA_API_KEY?: string }

const endpoint = '/v1/witnesses';
const headers = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, OPTIONS',
  'Cache-Control': 'no-store',
  'X-Content-Type-Options': 'nosniff',
};
const retryAt = new Map<Provider, number>();

interface Target { domain: string; selector: string; ph: string; url: string }

async function lookup(id: Provider, target: Target, origin: string, ctx: ExecutionContext, permaKey?: string) {
  const cacheId = permaKey ? 'perma-warc' : id;
  const { domain, selector, ph } = target;
  const key = `${origin}/_cache/v1/${cacheId}?${new URLSearchParams({ domain, selector, ph })}`;
  const cache = caches.default;
  const hit = await cache.match(key).catch(() => {
    console.warn('Archive cache read failed', id);
    return undefined;
  });
  if (hit) return { ...await hit.json<Answer>(), cached: true };
  const remaining = (retryAt.get(id) ?? 0) - Date.now();
  if (remaining > 0) {
    return { id, status: 'rate_limited', retryAfter: Math.ceil(remaining / 1000), cached: false, captures: [], links: [] };
  }
  const answer = await collect(id, target.url, AbortSignal.timeout(20000), permaKey);
  if (answer.retryAfter) retryAt.set(id, Date.now() + answer.retryAfter * 1000);
  const ttl = answer.status === 'not_found' ? 60 : ['ok', 'metadata_only'].includes(answer.status) ? 300 : 0;
  // Return contradictions at the requested URL to the verifier, but never cache them as this key.
  if (ttl && !answer.errors && answer.captures.every(c => {
    const identity = recordIdentity(c.record);
    return identity?.domain === domain && identity.selector === selector && identity.ph === ph;
  })) {
    const response = Response.json(answer, { headers: { 'Cache-Control': `public, max-age=${ttl}` } });
    ctx.waitUntil(cache.put(key, response).catch(() => console.warn('Archive cache write failed', id)));
  }
  return { ...answer, cached: false };
}

export default {
  async fetch(request, env, ctx) {
    const { pathname, searchParams, origin } = new URL(request.url);
    if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers });
    if (request.method !== 'GET') {
      return Response.json({ error: 'Use GET' }, { status: 405, headers: { ...headers, Allow: 'GET, OPTIONS' } });
    }
    if (pathname === '/') {
      const params = new URLSearchParams({ domain: 'verysimpleprovenance.org', selector: 'key1',
        ph: 'Y3ydMG+JSYJoIV/38NCccwUA0rgNX+YanTlXirwuyLLO4iECdGo23Q2JdrIgeziDIoe1S+6d6CbTBDG9fZ7okg==' });
      return Response.json({ service: 'SDPP archive relay', example: `${endpoint}?${params}` }, { headers });
    }
    if (pathname !== endpoint) return Response.json({ error: 'Not found' }, { status: 404, headers });

    const domain = searchParams.get('domain') ?? '';
    const selector = searchParams.get('selector') ?? '';
    const ph = searchParams.get('ph') ?? '';
    const stem = keyFileStem(ph);
    if ([...searchParams].length !== 3 || !validIdentity(domain, selector) || !stem) {
      return Response.json({ error: 'Supply only a lowercase ASCII domain, selector and URL-encoded padded SHA-512 key fingerprint (ph)' },
        { status: 400, headers });
    }
    const { success } = await env.LOOKUPS.limit({ key: request.headers.get('CF-Connecting-IP') ?? 'unknown' });
    if (!success) {
      return Response.json({ error: 'Too many lookups' }, { status: 429, headers: { ...headers, 'Retry-After': '60' } });
    }
    const target = { domain, selector, ph, url: `https://${domain}/.well-known/sdpp/${stem}.txt` };
    const witnesses = await Promise.all(providers.map(id => lookup(id, target, origin, ctx, id === 'perma' ? env.PERMA_API_KEY : undefined)));
    return Response.json({ ...target, relayed: true, witnesses }, { headers });
  },
} satisfies ExportedHandler<Env>;
