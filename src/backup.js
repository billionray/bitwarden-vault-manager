import { encryptCredentials, decryptCredentials } from './credential-file.js';
import { draftFromItem } from './vault-items.js';

export async function encryptBackup(items, folders, password) {
  const records = items.filter(item => !item.raw.OrganizationId).map(item => {
    const draft = item.decrypted.error ? null : draftFromItem(item);
    if (draft) delete draft.decryptLog;
    return { id:item.id, deletedDate:item.raw.DeletedDate, data:draft, original:item.raw._original };
  });
  return encryptCredentials({
    kind:'vault-backup', version:1, created:new Date().toISOString(), folders, items:records,
  }, password);
}

export async function readBackup(bytes, password) {
  const data = await decryptCredentials(bytes,password);
  if (data?.kind !== 'vault-backup' || data.version !== 1 || !Array.isArray(data.items) ||
      data.items.some(item => !item || typeof item.id !== 'string' || (item.data && typeof item.data !== 'object'))) {
    throw new Error('Invalid vault backup');
  }
  return data;
}
