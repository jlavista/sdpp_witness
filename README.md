# SDPP archive relay

One read-only Cloudflare Worker for [SDPP](https://sdpp.net/). Ask for a domain
and a **selector** plus the full public key fingerprint `ph`, not a key file. The Worker queries Wayback, Arquivo.pt and
Perma.cc in parallel. Clients need no credentials. An optional server-side
Perma API key enables reading public archive records. This repository is
independent of the signed-receipt pilot.

[Example lookup for `verysimpleprovenance.org` / `key1`](https://sdpp-witness.ialavista.workers.dev/v1/witnesses?domain=verysimpleprovenance.org&selector=key1&ph=Y3ydMG%2BJSYJoIV%2F38NCccwUA0rgNX%2BYanTlXirwuyLLO4iECdGo23Q2JdrIgeziDIoe1S%2B6d6CbTBDG9fZ7okg%3D%3D)

```http
GET /v1/witnesses?domain=verysimpleprovenance.org&selector=key1&ph=Y3ydMG%2BJSYJoIV%2F38NCccwUA0rgNX%2BYanTlXirwuyLLO4iECdGo23Q2JdrIgeziDIoe1S%2B6d6CbTBDG9fZ7okg%3D%3D
```

The only lookup target for that example is
`https://verysimpleprovenance.org/.well-known/sdpp/mn6j-2mdp-rfey-e2bb-l737.txt`.
The filename uses the first 20 lowercase RFC 4648 Base32 symbols of the decoded
SHA-512 digest, in groups of four. The Worker sends
the URL to the archives, never to the publisher. Use lowercase ASCII DNS names
(punycode for international names). Full URLs, IP addresses, duplicate parameters
and additional query fields are rejected. Never send a document, signature,
document hash, private key or password.

## JSON publisher records (Preview 10)

Use `GET /v2/witnesses` with the same three query parameters as the Preview 9
example above. The target is now `https://DOMAIN/.well-known/sdpp/STEM.json`.
The relay never contacts the publisher. For clients still using Preview 9,
`/v1/witnesses` continues to query `.txt` files in a separate cache.

Version 2 returns `records`, an array of up to 24 distinct complete JSON file
strings. Each capture uses a zero-based integer `recordIndex` instead of `record`.
Read `records[capture.recordIndex]` without trimming or reformatting it. Only
identical bodies share an index. Keep the URL, timestamp and witness of every
capture, including conflicts. Never count table rows as independent witnesses.
Check the response limit (256 KiB), index range, exact bytes including LF, full
key digest and expected DNS and publisher identity on the client. Neither a
stored public key nor a reply from the relay authorizes the publisher.

## Browser use (Preview 9)

```js
const base = 'https://sdpp-witness.ialavista.workers.dev';
const ph = 'Y3ydMG+JSYJoIV/38NCccwUA0rgNX+YanTlXirwuyLLO4iECdGo23Q2JdrIgeziDIoe1S+6d6CbTBDG9fZ7okg==';
const params = new URLSearchParams({ domain: 'verysimpleprovenance.org', selector: 'key1', ph });
const res = await fetch(`${base}/v1/witnesses?${params}`, {
  credentials: 'omit', referrerPolicy: 'no-referrer', redirect: 'error',
});
if (!res.ok) throw new Error(`Archive relay: HTTP ${res.status}`);
const { witnesses } = await res.json();
for (const { id, status, captures, links } of witnesses) {
  console.log(id, status, captures, links);
}
```

`GET /` returns an example request. The API supports cross-origin GETs and
OPTIONS. HTTP 200 means the lookup finished, **not** that a key was verified.
The response contains `domain`, `selector`, `ph`, `url`, `relayed: true` and
`witnesses` in the order `ia`, `arquivo`, `perma`. Each answer has a `status`,
`captures`, `links`, `cached` and, when consulted, `checkedAt`.

| Status | Meaning |
| --- | --- |
| `ok` | At least one raw key record was retrieved. |
| `metadata_only` | Perma listings were found but no eligible archive bytes were available. A link alone is not evidence. |
| `not_found` | No eligible entries were listed for the requested URL. |
| `partial` | Some records were retrieved, but another replay failed. See `errors`. |
| `invalid_response` | Invalid or oversized response, mismatched replay, or redirect. |
| `timeout`, `unavailable`, `rate_limited` | No usable result from this service. A retry delay, if supplied, is in seconds. |

Wayback, Arquivo and Perma captures include `capturedAt`, `originalUrl`, `originalStatus`,
`replayUrl` and `record`. The relay checks the exact original HTTPS URL, original
and replay status 200, visible replay metadata, and SDPP key-record syntax.
It removes at most one final LF. Compare each returned `v=SDPP1; d=...; s=...; a=...; ph=...`
line including any `; na=...` with the expected labeled record. A syntactically
valid difference or revocation at the exact URL is returned for conflict detection,
not silently dropped. DNS text without the identity fields is not a file.
See the [SDPP witness profiles](https://sdpp.net/specifications.html#witness).
The relay requests the last nine Wayback rows (`limit=-9`) or the newest nine
Arquivo.pt rows (`sort=reverse&limit=9`). A ninth row signals truncation.
It checks exact URLs and dates before replaying at most eight distinct capture times.

### Perma.cc

The Worker uses the public TimeMap for discovery. Each link retains `url` and
`createdAt`. With the `PERMA_API_KEY` Worker secret, eligible HTTP responses
from the archive appear in `captures` with `source: "perma-warc"` and
`userUpload: false`. `capturedAt` comes from the WARC response, not the time
the link was created. `replayUrl` identifies the public Perma link. The newest
link retains `archivedRecord` only in v1 for older callers; do not count that copy twice.

The Worker makes at most two authenticated GETs per listed GUID (up to eight),
to the [Perma API](https://api.perma.cc/) for its metadata and WARC. It never lists account archives,
follows redirects, or sends credentials to the public viewer. It requires an
active public record for the exact URL, a successful non-uploaded primary
capture and a single matching HTTP 200 response (`application/json` in v2,
`text/plain` in v1). It accepts at most 256 KiB compressed, 512 KiB expanded,
64 WARC records and 4096 key record bytes (512 in v1). For JSON, an archived
HTTP gzip body has its own limits: 8192 bytes compressed and 4096 decoded.
Only the key record and capture date are added, never the archive or account
metadata. Unavailable, unauthorized or malformed downloads leave the public
links intact and report an error. Access depends on the Perma account.

The relay can see the caller's address, domain, selector and public `ph` (never a document digest). The
archives receive the public key URL. A relay can change or omit results:
label these as relayed responses, not independent proof. Verify the document
and live DNS separately. Never override revocation or infer continuous
publication from a sampled history.

## Limits

- 20 seconds per service, including index and replays. Maximum 64 KiB per
  index and 4096 bytes per JSON replay (512 for v1). At most eight newest distinct captures per
  archive; `truncated: true` indicates additional entries. Do not infer a
  complete history from a truncated or partial answer.
- Successful results are cached for five minutes per service, location, domain,
  selector and full fingerprint;
  misses for one minute. Failures are not cached. A provider's HTTP 429
  pauses fresh lookups for that provider in the current Worker instance.
- The configured Cloudflare rate limiter allows 30 lookups per client IP per
  minute per location. A local limit returns HTTP 429. Invalid input returns
  400, unknown paths 404 and unsupported methods 405.

## Development and Cloudflare deployment

Use Node.js 24 and npm. Run `npm ci`, `npm run build` (type checks and offline
tests), then `npm run dev` for the local Worker. The GitHub check also runs
`npx wrangler deploy --dry-run`.

For authenticated Perma access, run `npx wrangler secret put PERMA_API_KEY`
on the target Worker and enter the key at the prompt. Never put it in a URL,
browser, Wrangler configuration or Git. Without the secret the Worker uses
public TimeMap links only.

For [automatic deployments from GitHub](https://developers.cloudflare.com/workers/ci-cd/builds/):

1. In [Workers & Pages](https://dash.cloudflare.com/?to=/:account/workers-and-pages),
   open the existing `sdpp-witness` Worker and choose **Settings > Builds >
   Connect > GitHub**. Grant the Cloudflare Workers & Pages app access only to
   `jlavista/sdpp_witness` (underscore), not the similarly named receipt project.
2. Use branch `main`, the repository root, build command `npm run build` and
   deploy command `npx wrangler deploy`. Use Cloudflare's generated build token.
3. Save the connection. After a push to `main`, check the commit in Cloudflare's
   build history and open the live lookup above. Archive coverage, access rules
   and rate limits vary by network.
