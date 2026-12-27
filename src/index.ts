import { collect, providers, type Answer, type Provider } from './archives.ts';

interface Env { LOOKUPS: RateLimit; PERMA_API_KEY?: string }

const endpoint = '/v1/witnesses';
const headers = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, OPTIONS',
  'Cache-Control': 'no-store',
  'X-Content-Type-Options': 'nosniff',
};
const label = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const retryAt = new Map<Provider, number>();

function valid(domain: string, selector: string) {
  const labels = domain.split('.');
  if (`${selector}._sdpp.${domain}`.length > 253 || !label.test(selector) || labels.length < 2 ||
      !labels.every(s => label.test(s) && (s.slice(2, 4) !== '--' || s.startsWith('xn--'))) ||
      /^(?:[0-9]+|0x[0-9a-f]*)$/.test(labels.at(-1)!) ||
      /(?:^|\.)(?:localhost|local|internal|home\.arpa)$/.test(domain)) return false;
  try {
    return new URL(`https://${domain}`).hostname === domain;
  } catch (error) {
    if (error instanceof TypeError) return false;
    throw error;
  }
}

async function lookup(id: Provider, target: string, origin: string, ctx: ExecutionContext, permaKey?: string) {
  const cacheId = permaKey ? 'perma-archive' : id;
  const key = `${origin}/_cache/v1/${cacheId}?url=${encodeURIComponent(target)}`;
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
  const answer = await collect(id, target, AbortSignal.timeout(20000), permaKey);
  if (answer.retryAfter) retryAt.set(id, Date.now() + answer.retryAfter * 1000);
  const ttl = answer.status === 'not_found' ? 60 : ['ok', 'metadata_only'].includes(answer.status) ? 300 : 0;
  if (ttl && !answer.errors) {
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
      return Response.json({ service: 'SDPP archive relay', example: `${endpoint}?domain=verysimpleprovenance.org&selector=key1` }, { headers });
    }
    if (pathname !== endpoint) return Response.json({ error: 'Not found' }, { status: 404, headers });

    const domain = searchParams.get('domain') ?? '';
    const selector = searchParams.get('selector') ?? '';
    if ([...searchParams].length !== 2 || !valid(domain, selector)) {
      return Response.json({ error: 'Supply only a lowercase ASCII domain and selector, e.g. domain=example.org&selector=key1' },
        { status: 400, headers });
    }
    const { success } = await env.LOOKUPS.limit({ key: request.headers.get('CF-Connecting-IP') ?? 'unknown' });
    if (!success) {
      return Response.json({ error: 'Too many lookups' }, { status: 429, headers: { ...headers, 'Retry-After': '60' } });
    }
    const url = `https://${domain}/.well-known/sdpp/${selector}.txt`;
    const witnesses = await Promise.all(providers.map(id => lookup(id, url, origin, ctx, id === 'perma' ? env.PERMA_API_KEY : undefined)));
    return Response.json({ domain, selector, url, relayed: true, witnesses }, { headers });
  },
} satisfies ExportedHandler<Env>;
