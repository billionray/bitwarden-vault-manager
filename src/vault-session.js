import { decryptSymmetricKey, decryptToString, encryptString, makeMasterKey, stretchKey } from './crypto.js';

export const idleTimeout = 5 * 60_000;
const sessionLifetime = 60 * 60_000;

async function keysFor(password, { email, kdfConfig }) {
  return stretchKey(await makeMasterKey(password, email, kdfConfig));
}

export async function verifyMasterPassword(password, authentication, currentKey) {
  const stretched = await keysFor(password, authentication);
  const key = await decryptSymmetricKey(authentication.encryptedKey, stretched);
  let diff = 0;
  for (const part of ['encKey','macKey']) {
    for (let i = 0; i < 32; i++) diff |= key[part][i] ^ currentKey[part][i];
  }
  return diff === 0;
}

// The public envelope contains just the inputs needed for the user's KDF.
export async function sealSession(authentication, client, stretched, now = Date.now()) {
  const { email, kdfConfig, encryptedKey } = authentication;
  const encrypted = await encryptString(JSON.stringify({
    serverUrl:client.serverUrl, accessToken:client.accessToken, encryptedKey, expires:now + sessionLifetime,
  }), stretched);
  return JSON.stringify({ email, kdfConfig, encrypted });
}

export async function unlockSession(saved, password, now = Date.now()) {
  if (!saved?.encrypted?.startsWith('2.')) throw new Error('Invalid session');
  const stretched = await keysFor(password, saved);
  const data = JSON.parse(await decryptToString(saved.encrypted, stretched));
  if (!data.accessToken || !data.encryptedKey || !Number.isFinite(data.expires) || now >= data.expires) {
    throw new Error('expired');
  }
  const symmetricKey = await decryptSymmetricKey(data.encryptedKey, stretched);
  const authentication = { email:saved.email, kdfConfig:saved.kdfConfig, encryptedKey:data.encryptedKey };
  return { symmetricKey, authentication, serverUrl:data.serverUrl, accessToken:data.accessToken };
}

// Activity is opt-in. Neither vault IDs nor the account name appear in storage keys.
export async function createActivityLog(key, server, storage) {
  const signer = await crypto.subtle.importKey('raw',key.macKey,{name:'HMAC',hash:'SHA-256'},false,['sign']);
  const digest = await crypto.subtle.sign('HMAC', signer, new TextEncoder().encode('vault-activity/' + server));
  const name = 'vault-activity-' + btoa(String.fromCharCode(...new Uint8Array(digest)));
  const data = new Map();
  let enabled = false;
  const saved = storage.getItem(name);
  if (saved?.startsWith('2.')) {
    for (const [id,when] of JSON.parse(await decryptToString(saved, key))) {
      if (typeof id === 'string' && Number.isFinite(when)) data.set(id,when);
    }
    enabled = true;
  }
  let version = 0;
  async function persist() {
    const current = ++version;
    const encrypted = await encryptString(JSON.stringify([...data]), key);
    if (enabled && version === current) storage.setItem(name, encrypted);
  }
  return {
    get enabled() { return enabled; },
    data,
    async toggle() {
      if (enabled) {
        storage.removeItem(name);
        enabled = false;
        version++;
        data.clear();
      } else {
        enabled = true;
        try { await persist(); } catch (error) { enabled = false; throw error; }
      }
    },
    async record(id) {
      if (!enabled) return;
      data.set(id,Date.now());
      await persist();
    },
  };
}
