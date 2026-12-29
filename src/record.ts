import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';

export const maxRecordBytes = (target: string) => target.endsWith('.json') ? 4096 : 512;
export const recordMediaType = (target: string) => target.endsWith('.json') ? 'application/json' : 'text/plain';
const label = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const published = /^v=SDPP1; d=([a-z0-9.-]+); s=([a-z0-9-]+); a=[a-z][a-z0-9-]{0,31}; ph=(?:([A-Za-z0-9+/]{86}==)(?:; na=(0|[1-9][0-9]{0,11}))?)?$/;

export function validIdentity(domain: string, selector: string) {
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

export function keyFileStem(ph: string) {
  if (!/^[A-Za-z0-9+/]{86}==$/.test(ph)) return;
  const bytes = atob(ph);
  if (bytes.length !== 64 || btoa(bytes) !== ph) return;
  const alphabet = 'abcdefghijklmnopqrstuvwxyz234567';
  let stem = '';
  for (let bit = 0; bit < 100; bit += 5) {
    if (bit && bit % 20 === 0) stem += '-';
    const i = bit >> 3;
    const pair = (bytes.charCodeAt(i) << 8) | bytes.charCodeAt(i + 1);
    stem += alphabet[(pair >> (11 - bit % 8)) & 31];
  }
  return stem;
}

const jsonRecord = /^\{"v":"SDPP1","d":"([a-z0-9.-]+)","s":"([a-z0-9-]+)","a":"([a-z][a-z0-9-]{0,31})",(?:"p":"([A-Za-z0-9+/]+={0,2})","ph":"([A-Za-z0-9+/]{86}==)"(?:,"na":(0|[1-9][0-9]{0,11}))?|"ph":"")\}\n$/;

export function recordIdentity(line: string, json = false) {
  if (json) {
    const match = line.length <= 4096 && jsonRecord.exec(line);
    if (!match) return;
    const [, domain, selector, algorithm, p, ph = '', cutoff] = match;
    if (!validIdentity(domain, selector) || Number(cutoff ?? 0) > 253402300799) return;
    if (p) {
      const key = Buffer.from(p, 'base64');
      if (!key.length || key.toString('base64') !== p ||
          (algorithm === 'mldsa87' && key.length !== 2592) || (algorithm === 'mldsa65' && key.length !== 1952) ||
          createHash('sha512').update(key).digest('base64') !== ph) return;
    }
    return { domain, selector, ph };
  }
  const m = line.length <= 512 && published.exec(line);
  if (!m || !validIdentity(m[1], m[2]) || (m[3] && !keyFileStem(m[3])) || Number(m[4] ?? 0) > 253402300799) return;
  return { domain: m[1], selector: m[2], ph: m[3] ?? '' };
}
