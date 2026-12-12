/**
 * Bitwarden API Client
 * Handles authentication, vault sync, cipher updates, and deletion
 * 
 * Supports two auth methods:
 * 1. Personal API Key (recommended, bypasses CAPTCHA)
 * 2. Master password (may trigger CAPTCHA)
 * 
 * Uses Vite dev proxy / Cloudflare Pages Functions to bypass CORS
 */

const SERVERS = {
  '': {  // bitwarden.com (default)
    apiUrl: '/bw-api',
    identityUrl: '/bw-identity',
  },
  'https://vault.bitwarden.com': {
    apiUrl: '/bw-api',
    identityUrl: '/bw-identity',
  },
  'https://vault.bitwarden.eu': {
    apiUrl: '/bw-eu-api',
    identityUrl: '/bw-eu-identity',
  },
};

const SELF_HOST_PROXY_PREFIX = '/bw-selfhost';

export function normalizeServerUrl(serverUrl = '') {
  const raw = String(serverUrl || '').trim().replace(/：/g, ':').replace(/／/g, '/');
  if (!raw) return '';

  let normalized = raw;
  if (/^[a-z][a-z\d+.-]*:\/\//i.test(raw) && !/^https?:\/\//i.test(raw)) {
    throw new Error('Bitwarden server URL must start with http:// or https://');
  }
  if (!/^https?:\/\//i.test(normalized)) {
    normalized = `https://${normalized}`;
  }

  let url;
  try {
    url = new URL(normalized);
  } catch {
    throw new Error('Invalid Bitwarden server URL');
  }

  if (!['http:', 'https:'].includes(url.protocol)) {
    throw new Error('Bitwarden server URL must start with http:// or https://');
  }

  url.hash = '';
  url.search = '';
  url.username = '';
  url.password = '';
  url.pathname = url.pathname
    .replace(/\/+$/g, '')
    .replace(/\/(api|identity)$/i, '');

  return url.toString().replace(/\/+$/g, '');
}

function getServerConfig(serverUrl = '') {
  const normalized = normalizeServerUrl(serverUrl);
  if (!normalized) return SERVERS[''];
  return SERVERS[normalized] || null;
}

const aliases = new Map([
  ['SSN','ssn'], ['SSHKey','sshKey'], ['URI','uri'], ['URIs','uris'], ['URIChecksum','uriChecksum'],
  ['FIDO2Credentials','fido2Credentials'], ['ID','id'],
]);

// Convert field names at schema boundaries only, never opaque dictionary keys.
export function schemaFields(source) {
  return Object.fromEntries(Object.entries(source || {}).map(([key, value]) =>
    [aliases.get(key) ?? key.charAt(0).toLowerCase() + key.slice(1), value]));
}

export function normalizeCipher(source) {
  const c = schemaFields(source);
  if (!c.id || typeof c.id !== 'string' || !Number.isInteger(c.type)) throw new Error('Invalid cipher response');
  const login = schemaFields(c.login);
  const malformed = [];
  function array(value, field) {
    if (value == null) return [];
    if (Array.isArray(value) && value.every(entry => entry && typeof entry === 'object' && !Array.isArray(entry))) return value;
    malformed.push(field);
    return [];
  }
  const uris = array(login.uris, 'uris');
  const links = !uris.length && login.uri ? [{ uri: login.uri }] : uris;
  return {
    _original: source, _malformed: malformed,
    Id: c.id, Type: c.type, Name: c.name, Notes: c.notes, FolderId: c.folderId ?? null,
    Favorite: c.favorite ?? false, Reprompt: c.reprompt ?? 0,
    OrganizationId: c.organizationId ?? null, CollectionIds: c.collectionIds ?? [],
    RevisionDate: c.revisionDate, CreationDate: c.creationDate, DeletedDate: c.deletedDate ?? null,
    Login: c.login ? {
      Username: login.username, Password: login.password,
      PasswordRevisionDate: login.passwordRevisionDate, Totp: login.totp,
      Uris: links.map(entry => {
        const { uri, match, uriChecksum } = schemaFields(entry);
        return { Uri: uri, Match: match ?? null, UriChecksum: uriChecksum };
      }),
      Fido2Credentials: array(login.fido2Credentials, 'passkeys'),
    } : null,
    Card: c.card, Identity: c.identity, SecureNote: c.secureNote, SshKey: c.sshKey,
    Fields: array(c.fields, 'fields'), PasswordHistory: array(c.passwordHistory, 'passwordHistory'),
    Key: c.key ?? null,
  };
}

export class BitwardenClient {
  constructor(serverUrl = '') {
    const normalizedServerUrl = normalizeServerUrl(serverUrl);
    const config = getServerConfig(normalizedServerUrl);
    if (config) {
      this.apiUrl = config.apiUrl;
      this.identityUrl = config.identityUrl;
    } else {
      const proxyBase = `${SELF_HOST_PROXY_PREFIX}/${encodeURIComponent(normalizedServerUrl)}`;
      this.apiUrl = `${proxyBase}/api`;
      this.identityUrl = `${proxyBase}/identity`;
    }
    this.serverUrl = normalizedServerUrl;
    this.accessToken = null;
    this.refreshToken = null;
    this.clientVersion = '2025.1.0';
  }

  /**
   * Prelogin: get KDF parameters for the account
   */
  async prelogin(email) {
    const res = await fetch(`${this.identityUrl}/accounts/prelogin`, {
      method: 'POST',
      redirect: 'error',
      signal: AbortSignal.timeout(30000),
      headers: {
        'Content-Type': 'application/json',
        'Bitwarden-Client-Version': this.clientVersion,
        'Bitwarden-Client-Name': 'web',
      },
      body: JSON.stringify({ email }),
    });
    if (!res.ok) throw new Error(`Prelogin failed: ${res.status}`);
    const data = schemaFields(await res.json());
    return {
      kdf:data.kdf, kdfIterations:data.kdfIterations,
      kdfMemory:data.kdfMemory, kdfParallelism:data.kdfParallelism,
    };
  }

  /**
   * Login with Personal API Key (bypasses CAPTCHA & 2FA)
   * client_id format: "user.xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
   */
  async loginWithApiKey(clientId, clientSecret, email) {
    const body = new URLSearchParams({
      grant_type: 'client_credentials',
      client_id: clientId,
      client_secret: clientSecret,
      scope: 'api',
      deviceType: '9',
      deviceIdentifier: crypto.randomUUID(),
      deviceName: 'Bitwarden Vault Manager',
    });

    const res = await fetch(`${this.identityUrl}/connect/token`, {
      method: 'POST',
      redirect: 'error',
      signal: AbortSignal.timeout(30000),
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'Bitwarden-Client-Version': this.clientVersion,
        'Bitwarden-Client-Name': 'web',
      },
      body: body.toString(),
    });

    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error_description || data.ErrorModel?.Message || `API Key login failed: ${res.status}`);
    }

    if (!data.access_token) throw new Error('Missing access token');
    const token = schemaFields(data);
    const options = schemaFields(token.userDecryptionOptions);
    const unlock = schemaFields(options.masterPasswordUnlock);
    const nested = schemaFields(unlock.kdf);
    const encryptedKey = unlock.masterKeyEncryptedUserKey ?? token.key;
    if (!encryptedKey) throw new Error('Missing master-password unlock key');

    let kdfConfig = {
      kdf: nested.kdfType ?? token.kdf,
      kdfIterations: nested.iterations ?? token.kdfIterations,
      kdfMemory: nested.memory ?? token.kdfMemory,
      kdfParallelism: nested.parallelism ?? token.kdfParallelism,
    };
    if (email && (kdfConfig.kdf == null || kdfConfig.kdfIterations == null ||
        (kdfConfig.kdf === 1 && (kdfConfig.kdfMemory == null || kdfConfig.kdfParallelism == null)))) {
      kdfConfig = await this.prelogin(email);
    }
    if (unlock.salt != null) kdfConfig.salt = unlock.salt;

    this.accessToken = data.access_token;
    this.refreshToken = data.refresh_token;
    return { accessToken:data.access_token, encryptedKey, encryptedPrivateKey:token.privateKey, kdfConfig };
  }

  /**
   * Login with master password (may trigger CAPTCHA)
   */
  async loginWithPassword(email, hashedPassword, twoFactorToken = null, captchaResponse = null) {
    const body = new URLSearchParams({
      grant_type: 'password',
      username: email,
      password: hashedPassword,
      scope: 'api offline_access',
      client_id: 'web',
      deviceType: '9',
      deviceIdentifier: crypto.randomUUID(),
      deviceName: 'Bitwarden Vault Manager',
    });

    if (twoFactorToken) {
      body.set('twoFactorToken', twoFactorToken);
      body.set('twoFactorProvider', '1');
      body.set('twoFactorRemember', '0');
    }
    if (captchaResponse) {
      body.set('captchaResponse', captchaResponse);
    }

    const res = await fetch(`${this.identityUrl}/connect/token`, {
      method: 'POST',
      redirect: 'error',
      signal: AbortSignal.timeout(30000),
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'Bitwarden-Client-Version': this.clientVersion,
        'Bitwarden-Client-Name': 'web',
      },
      body: body.toString(),
    });

    const data = await res.json();

    if (!res.ok) {
      // Check for CAPTCHA requirement
      if (data.HCaptcha_SiteKey) {
        throw {
          type: 'captcha_required',
          siteKey: data.HCaptcha_SiteKey,
          message: 'CAPTCHA is required. Please use API Key login instead (recommended).',
        };
      }
      // Check for 2FA requirement
      if (data.TwoFactorProviders2 || data.error_description?.includes('Two factor')) {
        throw { type: '2fa_required', providers: data.TwoFactorProviders2 };
      }
      throw new Error(data.error_description || data.ErrorModel?.Message || `Login failed: ${res.status}`);
    }

    if (!data.access_token) throw new Error('Missing access token');
    this.accessToken = data.access_token;
    this.refreshToken = data.refresh_token;

    return {
      accessToken: data.access_token,
      encryptedKey: data.Key ?? data.key,
      encryptedPrivateKey: data.PrivateKey ?? data.privateKey,
    };
  }

  /**
   * Sync: fetch entire vault (encrypted)
   */
  async sync() {
    const res = await this._authedFetch(`${this.apiUrl}/sync`);
    if (!res.ok) throw new Error(`Sync failed: ${res.status}`);
    const data = await res.json();
    
    // Normalize response keys: Bitwarden API returns camelCase, 
    // but our code expects PascalCase throughout
    const entries = data.Ciphers ?? data.ciphers;
    if (!Array.isArray(entries)) throw new Error('Invalid sync response');
    const ciphers = entries.map(normalizeCipher);
    if (new Set(ciphers.map(c => c.Id)).size !== ciphers.length) throw new Error('Duplicate cipher ID');

    // Separate active and trashed items
    const activeCiphers = ciphers.filter(c => !c.DeletedDate);
    const trashedCiphers = ciphers.filter(c => !!c.DeletedDate);

    const folders = (data.Folders || data.folders || []).map(f => ({
      Id: f.Id || f.id,
      Name: f.Name || f.name,
      RevisionDate: f.RevisionDate || f.revisionDate,
    }));

    return { Ciphers: activeCiphers, Trash: trashedCiphers, Folders: folders };
  }

  /**
   * Get a single cipher by ID
   */
  async getCipher(id) {
    const res = await this._authedFetch(`${this.apiUrl}/ciphers/${encodeURIComponent(id)}`);
    if (!res.ok) throw new Error(`Get cipher failed: ${res.status}`);
    return res.json();
  }

  // Compare against the revision the user actually reviewed, never silently rebase a draft.
  async assertCurrent(item) {
    const current = normalizeCipher(await this.getCipher(item.id));
    if (!item.raw.RevisionDate || item.id !== current.Id || item.type !== current.Type ||
        current.RevisionDate !== item.raw.RevisionDate || current.Key !== (item.raw.Key ?? null) ||
        current.DeletedDate || current.OrganizationId || current._original.edit === false || current._original.Edit === false) {
      throw new Error('Revision conflict or read-only item. Sync and review before saving.');
    }
    return current;
  }

  async updateCipher(item, payload) {
    const current = await this.assertCurrent(item);
    if ((payload.key ?? null) !== current.Key || payload.type !== current.Type) throw new Error('Invalid item key or type');
    const res = await this._authedFetch(`${this.apiUrl}/ciphers/${encodeURIComponent(item.id)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ...payload, lastKnownRevisionDate: item.raw.RevisionDate }),
    });
    if (!res.ok) throw new Error(`Update failed: ${res.status}`);
    return item.id;
  }

  async createCipher(cipherPayload) {
    const res = await this._authedFetch(`${this.apiUrl}/ciphers`, {
      method: 'POST',
      redirect: 'error',
      signal: AbortSignal.timeout(30000),
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(cipherPayload),
    });
    if (!res.ok) throw new Error(`Create failed: ${res.status}`);
    const result = await res.json();
    if (!(result.id || result.Id)) throw new Error('Missing created item ID. Sync to verify.');
    return result;
  }

  async softDeleteBulk(ids) {
    const res = await this._authedFetch(`${this.apiUrl}/ciphers/delete`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ids }),
    });
    if (!res.ok) throw new Error(`Bulk delete failed: ${res.status}`);
  }

  /**
   * Create a new folder
   * @param {string} encryptedName - The encrypted folder name (CipherString)
   */
  async createFolder(encryptedName) {
    const res = await this._authedFetch(`${this.apiUrl}/folders`, {
      method: 'POST',
      redirect: 'error',
      signal: AbortSignal.timeout(30000),
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: encryptedName }),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(`Create folder failed: ${res.status} - ${err.Message || ''}`);
    }
    return res.json();
  }

  /**
   * Update (rename) a folder
   * @param {string} id - Folder ID
   * @param {string} encryptedName - The new encrypted folder name
   */
  async updateFolder(id, encryptedName) {
    const res = await this._authedFetch(`${this.apiUrl}/folders/${encodeURIComponent(id)}`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name: encryptedName }),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(`Update folder failed: ${res.status} - ${err.Message || ''}`);
    }
    return res.json();
  }

  /**
   * Delete a folder
   * @param {string} id - Folder ID
   */
  async deleteFolder(id) {
    const res = await this._authedFetch(`${this.apiUrl}/folders/${encodeURIComponent(id)}`, {
      method: 'DELETE',
    });
    if (!res.ok) throw new Error(`Delete folder failed: ${res.status}`);
  }

  /**
   * Bulk move ciphers to a folder (or remove from folder with null)
   */
  async bulkMoveCiphersToFolder(ids, folderId) {
    const res = await this._authedFetch(`${this.apiUrl}/ciphers/move`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ids, folderId }),
    });
    if (!res.ok) throw new Error(`Bulk move failed: ${res.status}`);
  }

  /**
   * Restore ciphers from trash (bulk)
   */
  async restoreBulk(ids) {
    const res = await this._authedFetch(`${this.apiUrl}/ciphers/restore`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ids }),
    });
    if (!res.ok) throw new Error(`Bulk restore failed: ${res.status}`);
  }

  /**
   * Permanently delete ciphers (bulk) — irreversible!
   */
  async permanentDeleteBulk(ids) {
    const res = await this._authedFetch(`${this.apiUrl}/ciphers`, {
      method: 'DELETE',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ids }),
    });
    if (!res.ok) throw new Error(`Permanent delete failed: ${res.status}`);
  }

  async exportVault() {
    const res = await this._authedFetch(`${this.apiUrl}/ciphers`, {
      method: 'GET',
    });
    if (!res.ok) {
      throw new Error(`Export vault failed: ${res.status}`);
    }
    return res.json(); // { data: [...ciphers] }
  }

  /**
   * Import ciphers (for merge fallback)
   * @param {Object} importData - { ciphers: [...], folders: [...], folderRelationships: [...] }
   */
  async importCiphers(importData) {
    const res = await this._authedFetch(`${this.apiUrl}/ciphers/import`, {
      method: 'POST',
      redirect: 'error',
      signal: AbortSignal.timeout(30000),
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(importData),
    });
    if (!res.ok) {
      const err = await res.json().catch(() => ({}));
      throw new Error(`Import ciphers failed: ${res.status} - ${err.Message || JSON.stringify(err)}`);
    }
  }

  async _authedFetch(url, options = {}) {
    const maxRetries = ['GET', 'HEAD'].includes(options.method || 'GET') ? 3 : 0;
    for (let attempt = 0; attempt <= maxRetries; attempt++) {
      const headers = {
        ...options.headers,
        Authorization: `Bearer ${this.accessToken}`,
        'Bitwarden-Client-Version': this.clientVersion,
        'Bitwarden-Client-Name': 'web',
      };
      try {
        const res = await fetch(url, { signal: AbortSignal.timeout(30000), ...options, headers, redirect: 'error' });
        // 4xx = business error, don't retry; 2xx/3xx = success
        if (res.ok || res.status < 500) return res;
        // 5xx = server error, retry unless last attempt
        if (attempt === maxRetries) return res;
      } catch (err) {
        // Network error (offline, DNS, timeout) — retry unless last attempt
        if (attempt === maxRetries) throw err;
      }
      // Exponential backoff: 1s → 2s → 4s + random jitter (0-500ms)
      const delay = Math.min(1000 * Math.pow(2, attempt), 8000);
      const jitter = Math.random() * 500;
      await new Promise(r => setTimeout(r, delay + jitter));
    }
  }
}
