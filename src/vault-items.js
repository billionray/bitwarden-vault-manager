import { decryptToString, decryptSymmetricKey, encryptString } from './crypto.js';
import { normalizeCipher, schemaFields as camel } from './bitwarden-api.js';
import { buildCipherCreatePayload, uriChecksum } from './merge-payload.js';

import { t } from './i18n.js';

const sections = {
  3: ['card', 'Card', ['cardholderName','number','expMonth','expYear','code','brand']],
  4: ['identity', 'Identity', ['title','firstName','middleName','lastName','company','email','phone','username',
    'passportNumber','licenseNumber','ssn','address1','address2','address3','city','state','postalCode','country']],
  5: ['sshKey', 'SshKey', ['privateKey','publicKey','keyFingerprint']],
};

// An incomplete item remains available for diagnostics but is never a write source.
export async function decryptItem(raw, userKey) {
  const d = { favorite:raw.Favorite, reprompt:raw.Reprompt, creationDate:raw.CreationDate, organizationId:raw.OrganizationId };
  const item = { id:raw.Id, type:raw.Type, raw, decrypted:d };
  const failures = [], log = [];
  const fail = (field, detail = t('item.decrypt.fail')) => {
    failures.push(field);
    log.push({ field, status:'fail', detail });
  };
  function finish() {
    if (failures.length) {
      d.error = 'Fields failed: ' + failures.join(', ');
      d.decryptErrors = failures;
      d.decryptLog = log;
    }
    return item;
  }
  let key = userKey;
  if (raw.OrganizationId) {
    fail('organization', t('item.readonly'));
    return finish();
  }
  if (raw.Key != null) {
    try {
      key = await decryptSymmetricKey(raw.Key, userKey);
      log.push({ field:'key', status:'ok', detail:t('decrypt.cipher.key.ok') });
    } catch {
      fail('key', t('decrypt.cipher.key.fail'));
      return finish();
    }
  }
  for (const field of raw._malformed || []) fail(field);
  async function field(name, value, required = false) {
    if (!value) {
      if (required || (value != null && value !== '')) fail(name);
      return null;
    }
    try {
      const text = await decryptToString(value, key);
      if (required && !text) throw new Error();
      log.push({ field:name, status:'ok', detail:t('decrypt.ok') });
      return text;
    } catch {
      fail(name);
      return null;
    }
  }
  d.name = await field('name', raw.Name, true);
  d.notes = await field('notes', raw.Notes);
  if (raw.Type === 1) {
    const login = raw.Login;
    if (!login) fail('login');
    else {
      d.username = await field('username', login.Username);
      d.password = await field('password', login.Password);
      d.totp = await field('totp', login.Totp);
      d.passwordRevisionDate = login.PasswordRevisionDate ?? null;
      d.uris = [];
      for (const [i,u] of login.Uris.entries()) {
        const uri = await field(`uri[${i}]`, u.Uri, true);
        if (u.Match !== null && ![0,1,2,3,4,5].includes(u.Match)) fail(`match[${i}]`);
        if (u.UriChecksum != null && uri) {
          const digest = await field(`uriChecksum[${i}]`, u.UriChecksum, true);
          if (digest !== await uriChecksum(uri)) {
            if (digest) fail(`uriChecksum[${i}]`);
            d.uris.push(null);
            continue;
          }
        }
        d.uris.push(uri);
      }
    }
  } else if (sections[raw.Type]) {
    const [name, property, keys] = sections[raw.Type];
    if (!raw[property] || typeof raw[property] !== 'object') fail(name);
    else {
      const source = camel(raw[property]);
      d[name] = {};
      for (const k of keys) d[name][k] = await field(name + '.' + k, source[k]);
    }
  } else if (raw.Type !== 2) fail('type', t('item.readonly'));

  d.fields = [];
  for (const [i,entry] of raw.Fields.entries()) {
    const f = camel(entry);
    const type = f.type ?? 0;
    if (![0,1,2,3].includes(type) || (type === 3 && !Number.isInteger(f.linkedId))) fail(`field[${i}].type`);
    d.fields.push({
      name:await field(`field[${i}].name`, f.name), value:await field(`field[${i}].value`, f.value),
      type, linkedId:f.linkedId ?? null,
    });
  }
  d.passwordHistory = [];
  for (const [i,entry] of raw.PasswordHistory.entries()) {
    const h = camel(entry);
    d.passwordHistory.push({
      password:await field(`history[${i}]`, h.password, true), lastUsedDate:h.lastUsedDate,
    });
  }
  return finish();
}

// Limit concurrent crypto jobs for large vaults and keep the server's order.
export async function decryptItems(ciphers, key) {
  const items = new Array(ciphers.length);
  let next = 0;
  async function worker() {
    while (next < ciphers.length) {
      const i = next++;
      items[i] = await decryptItem(ciphers[i], key);
    }
  }
  await Promise.all(Array.from({ length:Math.min(8,ciphers.length) }, worker));
  return items;
}

export function canEdit(item) {
  const raw = item.raw;
  const original = raw?._original;
  return !!item.decrypted && !item.decrypted.error && !raw?._malformed?.length && !raw?.OrganizationId && !raw?.DeletedDate &&
    original?.edit !== false && original?.Edit !== false && [1,2,3,4,5].includes(item.type);
}

export function draftFromItem(item) {
  const d = item.decrypted;
  return {
    ...d, type: item.type, folderId: item.raw.FolderId ?? null,
    uris: (d.uris || []).map((uri, i) => ({ uri, match: item.raw.Login?.Uris?.[i]?.Match ?? null })),
  };
}

export async function prepareWrite(item, draft, userKey, demo = false) {
  const original = camel(item.raw._original || item.raw);
  if (!canEdit(item) || draft.type !== item.type || (!demo && item.id &&
      (!item.raw._original || original.id !== item.id || (original.key ?? null) !== item.raw.Key))) {
    throw new Error('Read-only or incomplete item');
  }
  const key = !demo && original.key ? await decryptSymmetricKey(original.key, userKey) : userKey;
  const data = { ...draft };
  const prev = item.decrypted;
  if (item.type === 1 && (prev.password || '') !== (draft.password || '')) {
    data.passwordRevisionDate = new Date().toISOString();
    if (prev.password) {
      data.passwordHistory = [{ password: prev.password, lastUsedDate: data.passwordRevisionDate }, ...(draft.passwordHistory || [])];
    }
  }
  const patch = await buildCipherCreatePayload(data, demo, key);
  const payload = { ...original, ...patch, fields: patch.fields ?? null, key: original.key ?? null };
  // The response's attachment array is not an update dictionary. Omitting both
  // request dictionaries preserves server-side attachment keys and file names.
  for (const k of ['attachments','attachments2','id','object','revisionDate','creationDate','deletedDate','edit','viewPassword','collectionIds','data']) delete payload[k];
  if (item.type === 1) {
    const oldLogin = camel(original.login);
    payload.login = {
      ...oldLogin, ...patch.login,
      autofillOnPageLoad: oldLogin.autofillOnPageLoad ?? draft.autofillOnPageLoad ?? null,
      passwordRevisionDate: data.passwordRevisionDate ?? oldLogin.passwordRevisionDate ?? null,
    };
    delete payload.login.uri;
    if (oldLogin.fido2Credentials) payload.login.fido2Credentials = oldLogin.fido2Credentials.map(camel);
    payload.passwordHistory = patch.passwordHistory ?? null;
  } else if (item.type === 2) {
    payload.secureNote = { type: 0, ...camel(original.secureNote) };
  } else {
    const [section] = sections[item.type];
    if (!data[section]) throw new Error('Missing item fields');
    payload[section] = camel(original[section]);
    for (const [name, value] of Object.entries(data[section])) {
      payload[section][name] = !value ? null : demo ? value : await encryptString(value, key);
    }
  }
  return { payload, data };
}

export function demoItem(item, { data, payload }) {
  const id = item.id || crypto.randomUUID();
  const raw = normalizeCipher({ ...payload, id, revisionDate: new Date().toISOString() });
  return { id, type: data.type, raw, decrypted: { ...data, uris: (data.uris || []).map(u => u.uri) } };
}

// Require a readback containing every encrypted value we wrote before retiring donors.
// Servers may add fields, omit nulls or normalize date strings.
export function verifyWrite(expected, actual) {
  function matches(a, b, name = '') {
    if (a == null) return b == null || (Array.isArray(b) && b.length === 0);
    if (Array.isArray(a)) return Array.isArray(b) && a.length === b.length && a.every((v,i) => matches(v, b[i]));
    if (typeof a === 'object') {
      const received = camel(b);
      return Object.entries(a).every(([k,v]) => matches(v, received[k], k));
    }
    if (name.endsWith('Date') && Date.parse(a) === Date.parse(b)) return true;
    return a === b;
  }
  const { type, name, key, notes, login, fields, passwordHistory, folderId, favorite, reprompt } = expected;
  if (!matches({ type, name, key, notes, login, fields, passwordHistory, folderId, favorite, reprompt }, actual)) {
    throw new Error('Server readback mismatch');
  }
}
