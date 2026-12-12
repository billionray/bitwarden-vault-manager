import test from 'node:test';
import assert from 'node:assert/strict';
import { createCipheriv, createHmac, createHash, randomBytes } from 'node:crypto';
import { BitwardenClient, normalizeCipher } from '../src/bitwarden-api.js';
import { decryptItem, decryptItems, prepareWrite, draftFromItem, demoItem, verifyWrite, canEdit } from '../src/vault-items.js';
import { decryptToString, encryptString } from '../src/crypto.js';

const key = () => ({ encKey:randomBytes(32), macKey:randomBytes(32) });
const user = key();
const enc = (value, k = user) => encryptString(value, k);
const revisionDate = '2026-01-01T00:00:00.000Z';

function wrapKey(itemKey) {
  const iv = randomBytes(16);
  const cipher = createCipheriv('aes-256-cbc', user.encKey, iv);
  const data = Buffer.concat([cipher.update(itemKey.encKey), cipher.update(itemKey.macKey), cipher.final()]);
  const mac = createHmac('sha256', user.macKey).update(iv).update(data).digest();
  return '2.' + [iv, data, mac].map(bytes => bytes.toString('base64')).join('|');
}

const read = original => decryptItem(normalizeCipher(original), user);

test('sync accepts Bitwarden and Vaultwarden casing and separates trash on first login', async t => {
  const client = new BitwardenClient('https://vault.example/team');
  const encrypted = await enc('Example');
  const replies = [
    { ciphers:[{ id:'1', type:2, name:encrypted }, { id:'2', type:2, name:encrypted, deletedDate:revisionDate }] },
    { Ciphers:[{ Id:'1', Type:2, Name:encrypted }, { Id:'2', Type:2, Name:encrypted, DeletedDate:revisionDate }] },
  ];
  t.mock.method(globalThis, 'fetch', async url => {
    assert.equal(url, '/bw-selfhost/https%3A%2F%2Fvault.example%2Fteam/api/sync');
    return Response.json(replies.shift());
  });
  for (let i = 0; i < 2; i++) {
    const data = await client.sync();
    assert.deepEqual(data.Ciphers.map(x => x.Id), ['1']);
    assert.deepEqual(data.Trash.map(x => x.Id), ['2']);
    assert.equal((await decryptItems(data.Trash, user))[0].decrypted.name, 'Example');
  }
});

test('a damaged item key never falls back to the user key and bad fields block writes', async () => {
  const base = { id:'a', name:await enc('Name'), type:1, login:{ username:await enc('test') } };
  const item = await read({ ...base, key:'invalid' });
  assert.equal(item.decrypted.name, undefined);
  assert.deepEqual(item.decrypted.decryptErrors, ['key']);
  for (const broken of [
    item, await read({ ...base, login:{ password:'invalid' } }), await read({ ...base, login:null }),
    await read({ ...base, fields:[{ name:'bad', type:1 }] }), await read({ ...base, fields:[{ type:3 }] }),
    await read({ ...base, login:{ uris:[null] } }), await read({ ...base, passwordHistory:[{}] }),
    await read({ ...base, organizationId:'organization' }), await read({ ...base, edit:false }),
    await read({ ...base, deletedDate:revisionDate }),
  ]) {
    assert.equal(canEdit(broken), false);
    await assert.rejects(prepareWrite(broken, draftFromItem(broken), user));
  }
});

test('keyed login edit retains passkeys, clears nullable fields, updates history and keeps URI rules', async () => {
  const secret = key(), wrapped = wrapKey(secret);
  const value = text => enc(text, secret);
  const passkey = { CredentialId:await value('id'), KeyValue:await value('private') };
  const original = {
    Id:'item', Type:1, Key:wrapped, Name:await value('before'), RevisionDate:revisionDate, Favorite:true, Reprompt:1,
    Login:{ Username:await value('user'), Password:await value('old'), Totp:await value('totp'), AutofillOnPageLoad:false,
      Uris:[{ Uri:await value('https://old.example'), Match:3 }, { Uri:await value('https://new.example/path'), Match:0 }],
      Fido2Credentials:[passkey] },
    Fields:[{ Name:await value('linked'), Type:3, LinkedId:100 }],
    PasswordHistory:[{ Password:await value('even older'), LastUsedDate:revisionDate }],
    Attachments:[{ Id:'file', FileName:await value('title'), Key:'opaque' }],
  };
  const item = await read(original);
  assert.equal(item.decrypted.error, undefined);
  const draft = draftFromItem(item);
  draft.password = 'new secret';
  draft.totp = null;
  draft.uris.shift();
  const { payload } = await prepareWrite(item, draft, user);
  assert.equal(payload.key, wrapped);
  assert.equal(payload.login.autofillOnPageLoad, false);
  assert.equal(payload.login.totp, null);
  assert.equal(payload.login.uris[0].match, 0);
  assert.equal(payload.fields[0].linkedId, 100);
  assert.deepEqual(payload.login.fido2Credentials, [{ credentialId:passkey.CredentialId, keyValue:passkey.KeyValue }]);
  assert.equal(payload.attachments, undefined);
  assert.equal(payload.attachments2, undefined);
  assert.equal(original.Attachments.length, 1);
  const checksum = createHash('sha256').update('https://new.example/path').digest('base64');
  assert.equal(await decryptToString(payload.login.uris[0].uriChecksum, secret), checksum);
  await assert.rejects(decryptToString(payload.login.password, user));
  const fresh = await read({ ...payload, id:'item' });
  assert.deepEqual(fresh.decrypted.passwordHistory.map(h => h.password), ['old', 'even older']);
  assert.equal(fresh.decrypted.password, 'new secret');
  assert.equal(fresh.decrypted.totp, null);
  assert.equal(fresh.decrypted.reprompt, 1);
  assert.equal(fresh.decrypted.fields[0].linkedId, 100);
  assert.equal(fresh.decrypted.error, undefined);
  draft.fields = [];
  assert.equal((await prepareWrite(item, draft, user)).payload.fields, null);
  verifyWrite(payload, { ...payload, revisionDate });
  assert.throws(() => verifyWrite(payload, { ...payload, fields:null }), /readback/);
  assert.throws(() => verifyWrite(payload, { ...payload, login:{ ...payload.login, fido2Credentials:[] } }), /readback/);
});

test('legacy single URI is preserved and invalid encrypted checksums disable the entry', async () => {
  const uri = await enc('https://sample.example/');
  const base = { id:'i', type:1, name:await enc('name') };
  const item = await read({ ...base, login:{ uri } });
  assert.deepEqual(item.decrypted.uris, ['https://sample.example/']);
  const corrupt = await read({ ...base, login:{ uris:[{ uri, uriChecksum:await enc('invalid') }] } });
  assert.equal(canEdit(corrupt), false);
  assert.deepEqual(corrupt.decrypted.uris, [null]);
});

test('per-cipher key round trips preserve non-login data including SSN aliases and SSH keys', async () => {
  const k = key();
  const base = { Id:'id', Key:wrapKey(k), Name:await enc('Title', k), Notes:await enc('original', k) };
  const value = await enc('example', k);
  for (const [type, raw, section, field] of [
    [3, { Card:{ Number:value, Brand:await enc('Other', k) } }, 'card','number'],
    [4, { Identity:{ SSN:value } }, 'identity','ssn'],
    [4, { Identity:{ Ssn:value } }, 'identity','ssn'],
    [4, { identity:{ ssn:value } }, 'identity','ssn'],
    [5, { SSHKey:{ PrivateKey:value, PublicKey:value, KeyFingerprint:value } }, 'sshKey','privateKey'],
    [5, { sshKey:{ privateKey:value } }, 'sshKey','privateKey'],
  ]) {
    const item = await read({ ...base, Type:type, ...raw });
    assert.equal(item.decrypted[section][field], 'example');
    const { payload } = await prepareWrite(item, { ...draftFromItem(item), name:'edited' }, user);
    assert.equal(payload.key, base.Key);
    assert.equal(await decryptToString(payload[section][field], k), 'example');
    assert.equal((await read({ ...payload, id:'id' })).decrypted.name, 'edited');
    assert.equal(payload.login, undefined);
  }
  const note = await read({ ...base, Type:2, SecureNote:{ Type:0 } });
  assert.deepEqual((await prepareWrite(note, draftFromItem(note), user)).payload.secureNote, { type:0 });
});

test('demo create and update share all five real item schemas', async () => {
  for (const [type, values] of [[1,{ username:'user', uris:[{ uri:'https://demo.example', match:0 }] }],
    [2,{ notes:'note' }],[3,{ card:{number:'123'} }],[4,{ identity:{ssn:'synthetic'} }],[5,{ sshKey:{keyFingerprint:'hash'} }]]) {
    const shell = { type, raw:{Type:type}, decrypted:{} };
    const data = { type, name:'sample', ...values };
    const created = demoItem(shell, await prepareWrite(shell, data, null, true));
    const updated = demoItem(created, await prepareWrite(created, { ...draftFromItem(created), favorite:true }, null, true));
    assert.equal(updated.raw.Favorite, true);
    assert.equal(updated.id, created.id);
    if (type === 1) {
      assert.equal(updated.raw.Login.Uris[0].Match, 0);
      assert.deepEqual(updated.decrypted.uris, ['https://demo.example']);
    } else for (const [key,value] of Object.entries(values)) assert.deepEqual(updated.decrypted[key], value);
  }
});

test('write conflicts and failed reads stop PUT. POST and DELETE are never replayed', async t => {
  const client = new BitwardenClient();
  const original = { id:'one', type:1, name:await enc('item'), login:{}, revisionDate };
  const item = await read(original);
  const { payload } = await prepareWrite(item, draftFromItem(item), user);
  const calls = [];
  let current;
  t.mock.method(globalThis,'fetch',async (url, init) => {
    calls.push([url,init.method ?? 'GET',init.body && JSON.parse(init.body)]);
    if (!init.method) return current;
    if (init.method === 'PUT') return new Response(null,{status:204});
    return new Response(null,{status:503});
  });
  for (const response of [
    new Response(null,{status:404}), Response.json({ ...original, key:'changed' }),
    Response.json({ ...original, revisionDate:'new revision' }), Response.json({ ...original, deletedDate:revisionDate }),
  ]) {
    current = response;
    await assert.rejects(client.updateCipher(item, payload));
  }
  assert.ok(calls.every(([,method]) => method === 'GET'));
  current = Response.json(original);
  await client.updateCipher(item, payload);
  assert.equal(calls.at(-1)[2].lastKnownRevisionDate, revisionDate);
  assert.equal(calls.at(-1)[0], '/bw-api/ciphers/one');
  await assert.rejects(client.createCipher(payload));
  await assert.rejects(client.permanentDeleteBulk(['one']));
  assert.deepEqual(calls.slice(-2).map(([url,method]) => [url,method]), [['/bw-api/ciphers','POST'],['/bw-api/ciphers','DELETE']]);
  assert.deepEqual(calls.at(-1)[2], { ids:['one'] });
});
