import { isPrivateHostname } from './proxy-url.js';

const groups = ['abcdefghijkmnopqrstuvwxyz', 'ABCDEFGHJKLMNPQRSTUVWXYZ', '23456789', '!@#$%^&*()-_+=?'];
const words = ('acorn amber anchor apple arch atlas bamboo beach berry bird blossom blue bridge brook cabin cactus canyon cedar cherry cloud coral crane dawn delta dune eagle elm ember fern field fire fish flame forest frost garden glass glow grape harbor hazel hill honey island jade lake leaf lemon light linen lotus maple meadow mint moon moss night oak ocean olive orange orchid otter pearl pine plum pond rain raven reef river rock rose sand sea shadow shell sky snow star stone storm sun tiger trail tree valley violet wave whale wind wolf wood').split(' ');

function random(n) {
  const bound = 0x100000000 - (0x100000000 % n);
  const buffer = new Uint32Array(1);
  do { crypto.getRandomValues(buffer); } while (buffer[0] >= bound);
  return buffer[0] % n;
}

export function generatePassword(length, sets = [0,1,2,3], memorable = false) {
  if (!Number.isInteger(length) || length < 8 || length > (memorable ? 24 : 128)) throw new RangeError('Invalid length');
  const pick = pool => pool[random(pool.length)];
  if (memorable) return Array.from({ length }, () => pick(words)).join('-');
  const pools = [...new Set(sets)].map(i => groups[i]);
  if (!pools.length || pools.some(p => !p)) throw new Error('Select character types');
  const output = pools.map(pick), pool = pools.join('');
  while (output.length < length) output.push(pick(pool));
  for (let i = output.length - 1; i > 0; i--) {
    const j = random(i + 1);
    [output[i], output[j]] = [output[j], output[i]];
  }
  return output.join('');
}

export async function totp(value, now = Date.now()) {
  const url = /^otpauth:\/\//i.test(value) ? new URL(value) : null;
  if (url && url.hostname !== 'totp') throw new Error('Unsupported OTP');
  const secret = (url ? url.searchParams.get('secret') || '' : value).toUpperCase().replace(/\s+/g,'').replace(/=+$/, '');
  const algorithm = (url?.searchParams.get('algorithm') || 'SHA1').toUpperCase().replace('-','');
  const digits = Number(url?.searchParams.get('digits') || 6);
  const period = Number(url?.searchParams.get('period') || 30);
  if (!/^[A-Z2-7]+$/.test(secret) || ![6,7,8].includes(digits) || !['SHA1','SHA256','SHA512'].includes(algorithm)
      || !Number.isSafeInteger(period) || period < 1 || [1,3,6].includes(secret.length % 8)) throw new Error('Invalid OTP');
  const bytes = [], alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let buffer = 0, bits = 0;
  for (const char of secret) {
    buffer = (buffer << 5) | alphabet.indexOf(char);
    bits += 5;
    if (bits >= 8) { bits -= 8; bytes.push((buffer >>> bits) & 255); }
  }
  const key = await crypto.subtle.importKey('raw', new Uint8Array(bytes), { name: 'HMAC', hash: algorithm.replace('SHA','SHA-') }, false, ['sign']);
  const seconds = Math.floor(now / 1000);
  const counter = new DataView(new ArrayBuffer(8));
  counter.setBigUint64(0, BigInt(Math.floor(seconds/period)));
  const digest = new Uint8Array(await crypto.subtle.sign('HMAC', key, counter));
  const num = new DataView(digest.buffer).getUint32(digest.at(-1) & 15) & 0x7fffffff;
  return { code: String(num % 10**digits).padStart(digits,'0'), remaining: period - seconds % period };
}

export function site(value, publicOnly = false) {
  try {
    const url = new URL(value);
    if (!['http:', 'https:'].includes(url.protocol) || url.username || url.password ||
      (publicOnly && isPrivateHostname(url.hostname))) return null;
    return url;
  } catch { return null; }
}

export function origins(items, exclusions = []) {
  const map = new Map();
  for (const item of items) {
    if (item.type !== 1 || item.decrypted.error || item.decrypted.reprompt) continue;
    for (const [i,uri] of (item.decrypted.uris || []).entries()) {
      const url = site(uri, true);
      if (!url || [4,5].includes(item.raw?.Login?.Uris?.[i]?.Match)) continue;
      if (exclusions.some(x => url.hostname === x || url.hostname.endsWith('.' + x) || url.origin === x)) continue;
      if (!map.has(url.origin)) map.set(url.origin, new Set());
      map.get(url.origin).add(item.id);
    }
  }
  return map;
}

export function healthIndex(report) {
  const index = new Map();
  for (const issue of report.issues) {
    for (const item of issue.items ?? issue.groups.flat()) {
      if (!index.has(item.id)) index.set(item.id, new Set());
      index.get(item.id).add(issue.id);
    }
  }
  return index;
}

export function matches(item, text, folders, health, activity) {
  const d = item.decrypted;
  const protectedItem = !!d.reprompt;
  const type = ['','login','note','card','identity','ssh'][item.type];
  const lower = value => String(value ?? '').toLowerCase();
  const account = protectedItem ? '' : lower(d.username || d.identity?.username);
  const uris = protectedItem ? [] : (d.uris || []);
  const folder = lower(folders[item.raw.FolderId]);
  const fields = [d.name, folder, account, ...uris];
  if (!protectedItem) fields.push(d.notes, d.card?.cardholderName, d.card?.brand, d.card?.number, d.sshKey?.keyFingerprint,
    d.sshKey?.publicKey, ...Object.values(d.identity || {}), ...(d.fields || []).flatMap(f => [f.name, f.type === 0 ? f.value : '']));
  const terms = lower(text).match(/(?:[^\s"]+|"[^"]*")+/g) || [];
  return terms.every(term => {
    const q = term.replaceAll('"','');
    const value = q.slice(q.indexOf(':')+1);
    if (q.startsWith('account:')) return account.includes(value);
    if (q.startsWith('folder:')) return value === 'none' ? !item.raw.FolderId : folder.includes(value);
    if (q.startsWith('type:')) return value === type || value === String(item.type);
    if (q.startsWith('domain:')) return uris.some(uri => {
      const host = site(uri)?.hostname;
      return host === value || host?.endsWith('.'+value);
    });
    if (q.startsWith('health:')) return value === 'healthy' ? !health.has(item.id) : health.get(item.id)?.has(value);
    if (q.startsWith('unused:')) return Number(value) > 0 && activity?.has(item.id) && activity.get(item.id) < Date.now()-86400000*Number(value);
    if (q.startsWith('older:')) return Number(value) > 0 && Date.parse(item.raw.RevisionDate) < Date.now()-86400000*Number(value);
    return fields.some(field => lower(field).includes(q));
  });
}
