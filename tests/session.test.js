import test from 'node:test';
import assert from 'node:assert/strict';
import { createCipheriv, createHmac, randomBytes } from 'node:crypto';
import { makeMasterKey, stretchKey } from '../src/crypto.js';
import { createActivityLog, sealSession, unlockSession, verifyMasterPassword } from '../src/vault-session.js';
import { encryptCredentials } from '../src/credential-file.js';
import { encryptBackup, readBackup } from '../src/backup.js';
import { matches } from '../src/vault-tools.js';
import { checkBatchSnapshot } from '../src/operations.js';

const email = 'example@example.test';
const password = 'synthetic test password';
const kdfConfig = { kdf:0, kdfIterations:10000 };
const userKey = { encKey:new Uint8Array(randomBytes(32)), macKey:new Uint8Array(randomBytes(32)) };

test('session reload needs master password, rejects expired or altered data and never stores raw keys', async () => {
  const stretched = await stretchKey(await makeMasterKey(password,email,kdfConfig));
  const iv = randomBytes(16);
  const cipher = createCipheriv('aes-256-cbc', stretched.encKey, iv);
  const bytes = Buffer.concat([cipher.update(userKey.encKey),cipher.update(userKey.macKey),cipher.final()]);
  const mac = createHmac('sha256',stretched.macKey).update(iv).update(bytes).digest();
  const encryptedKey = '2.'+[iv,bytes,mac].map(x => x.toString('base64')).join('|');
  const auth = { email, kdfConfig, encryptedKey };
  const client = { accessToken:'synthetic-token', serverUrl:'https://vault.example/team' };
  const text = await sealSession(auth,client,stretched,100);
  for (const secret of [password,client.accessToken,client.serverUrl,encryptedKey,
    Buffer.from(userKey.encKey).toString('base64'),Buffer.from(userKey.macKey).toString('base64')]) assert.ok(!text.includes(secret));
  const saved = JSON.parse(text);
  const unlocked = await unlockSession(saved,password,200);
  assert.deepEqual(unlocked.symmetricKey,userKey);
  assert.equal(unlocked.accessToken,client.accessToken);
  assert.equal(await verifyMasterPassword(password,auth,userKey),true);
  assert.equal(await verifyMasterPassword(password,auth,stretched),false);
  await assert.rejects(verifyMasterPassword('wrong',auth,userKey));
  await assert.rejects(unlockSession(saved,'wrong',200));
  await assert.rejects(unlockSession(saved,password,3600100),/expired/);
  await assert.rejects(unlockSession({ ...saved, encrypted:saved.encrypted.replace(/^2/, '0') },password,200));
  await assert.rejects(unlockSession({ ...saved, email:'different@example.test' },password,200));
});

test('usage tracking is opt-in, encrypted, isolated by profile and removable', async () => {
  const store = new Map();
  const storage = { setItem:(k,v)=>store.set(k,v), getItem:k=>store.get(k), removeItem:k=>store.delete(k) };
  const log = await createActivityLog(userKey,'https://vault.example',storage);
  const id = 'synthetic-entry-id';
  await log.record(id);
  assert.equal(store.size,0);
  await log.toggle();
  await Promise.all([log.record(id), log.record('another-entry')]);
  assert.ok(!JSON.stringify([...store]).includes(id));
  assert.equal((await createActivityLog(userKey,'https://other.example',storage)).enabled,false);
  const loaded = await createActivityLog(userKey,'https://vault.example',storage);
  assert.ok(loaded.enabled && loaded.data.has(id) && loaded.data.has('another-entry'));
  const entry = { id, type:1, raw:{}, decrypted:{} };
  assert.equal(matches(entry,'unused:30',{},new Map(),new Map()),false);
  assert.equal(matches(entry,'unused:30',{},new Map(),new Map([[id,1]])),true);
  await loaded.toggle();
  assert.equal(store.size,0);
});

test('portable backup round trips large fields and trash without including organization items or login files', async () => {
  const note = 'synthetic'.repeat(20000);
  const normal = { id:'one', type:2, raw:{}, decrypted:{ notes:note } };
  const trash = { id:'trash', type:1, raw:{ DeletedDate:'2026-01-01' }, decrypted:{ username:'fixture' } };
  const org = { ...normal, id:'organization', raw:{ OrganizationId:'private-org' } };
  const invalid = { ...normal, id:'bad', decrypted:{ error:'failed' }, raw:{ _original:{name:'encrypted'} } };
  const bytes = text => new TextEncoder().encode(text);
  const file = await encryptBackup([normal,trash,org,invalid],{},password);
  assert.ok(!file.includes('synthetic'));
  const data = await readBackup(bytes(file), password);
  assert.deepEqual(data.items.map(item => item.id),['one','trash','bad']);
  assert.equal(data.items[0].data.notes,note);
  assert.equal(data.items[1].deletedDate,trash.raw.DeletedDate);
  assert.equal(data.items[2].data,null);
  assert.equal(data.items[2].original.name,'encrypted');
  await assert.rejects(readBackup(bytes(file),'incorrect password'));
  await assert.rejects(readBackup(bytes(await encryptCredentials({ clientId:'test' },password)), password));
});

test('bulk preflight rejects changed revisions and prevents deletion of records already restored elsewhere', () => {
  const raw = { Id:'a', Type:1, RevisionDate:'2026-01-03', DeletedDate:'2026-01-01', Key:null };
  const a = { id:'a', type:1, raw };
  checkBatchSnapshot([a],{ Trash:[raw] },true);
  for (const snapshot of [
    { Trash:[], Ciphers:[{ ...raw, DeletedDate:null }] },
    { Trash:[{ ...raw, RevisionDate:'2026-02-01' }] },
    { Trash:[{ ...raw, Key:'changed' }] },
    { Trash:[{ ...raw, OrganizationId:'org' }] },
  ]) assert.throws(() => checkBatchSnapshot([a],snapshot,true));
});
