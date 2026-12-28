export const maxRecordBytes = 512;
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

export function recordIdentity(line: string) {
  const m = line.length <= maxRecordBytes && published.exec(line);
  if (!m || !validIdentity(m[1], m[2]) || (m[3] && !keyFileStem(m[3])) || Number(m[4] ?? 0) > 253402300799) return;
  return { domain: m[1], selector: m[2], ph: m[3] ?? '' };
}
