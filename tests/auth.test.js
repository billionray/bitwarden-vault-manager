import test from 'node:test';
import assert from 'node:assert/strict';
import { BitwardenClient } from '../src/bitwarden-api.js';
import { makeMasterKey, encryptString, decryptToString } from '../src/crypto.js';

test('API login reads nested unlock fields in both server response styles', async t => {
  let token;
  t.mock.method(globalThis, 'fetch', async (path,options) => {
    assert.equal(path,'/bw-eu-identity/connect/token');
    assert.equal(options.redirect,'error');
    assert.equal(new URLSearchParams(options.body).get('client_id'),'user.example');
    return Response.json({access_token:'test-token', ...token});
  });
  const client = new BitwardenClient('https://vault.bitwarden.eu');
  token = {
    Key:'legacy',
    UserDecryptionOptions:{ MasterPasswordUnlock:{
      MasterKeyEncryptedUserKey:'current', Salt:'correct@example.test',
      Kdf:{ KdfType:1, Iterations:3, Memory:64, Parallelism:4 },
    } },
  };
  const first = await client.loginWithApiKey('user.example','test-only','user@example.test');
  assert.equal(first.encryptedKey,'current');
  assert.deepEqual(first.kdfConfig,{kdf:1,kdfIterations:3,kdfMemory:64,kdfParallelism:4,salt:'correct@example.test'});
  token = { userDecryptionOptions:{ masterPasswordUnlock:{
    masterKeyEncryptedUserKey:'another', salt:'original@example.test', kdf:{kdfType:0,iterations:10000},
  } } };
  const second = await client.loginWithApiKey('user.example','test-only','user@example.test');
  assert.equal(second.encryptedKey,'another');
  const key = await makeMasterKey('test','user@example.test',second.kdfConfig);
  assert.deepEqual(key,await makeMasterKey('test',' ORIGINAL@example.test ',{kdf:0,kdfIterations:10000}));
});

test('legacy login requests missing KDF parameters only when needed, with no credentials in prelogin', async t => {
  const calls = [];
  let token = { Key:'legacy', Kdf:0, KdfIterations:10000 };
  t.mock.method(globalThis,'fetch',async (path,options) => {
    calls.push(path);
    if (path.endsWith('/prelogin')) {
      assert.deepEqual(JSON.parse(options.body),{email:'user@example.test'});
      assert.equal(options.headers.Authorization,undefined);
      return Response.json({Kdf:1,KdfIterations:2,KdfMemory:32,KdfParallelism:1});
    }
    return Response.json({access_token:'test-token', ...token});
  });
  const client = new BitwardenClient('https://vault.example/vault');
  const login = () => client.loginWithApiKey('user.example','test-only','user@example.test');
  assert.equal((await login()).kdfConfig.kdf,0);
  assert.equal(calls.length,1);
  token = {key:'legacy', kdf:1};
  assert.deepEqual((await login()).kdfConfig,{kdf:1,kdfIterations:2,kdfMemory:32,kdfParallelism:1});
  assert.equal(calls.length,3);
  assert.equal(calls[2],client.identityUrl+'/accounts/prelogin');
  token = {};
  await assert.rejects(login(),/unlock key/);
});

test('invalid KDF parameters stop before invoking PBKDF2 or loading Argon2', async () => {
  const argon = { kdf:1, kdfIterations:3, kdfMemory:64, kdfParallelism:4 };
  for (const config of [
    { kdf:2, kdfIterations:1 }, { kdf:0, kdfIterations:0 }, { kdf:0, kdfIterations:2_000_001 },
    { ...argon,kdfIterations:600000 }, { ...argon,kdfMemory:1025 }, { ...argon,kdfParallelism:17 },
    { ...argon,kdfIterations:1.5 }, { ...argon,salt:'' },
  ]) await assert.rejects(makeMasterKey('example','example@example.test',config), /KDF/);
});

test('cipher decoding preserves leading characters and rejects a mislabeled MAC', async () => {
  const key = { encKey:crypto.getRandomValues(new Uint8Array(32)), macKey:crypto.getRandomValues(new Uint8Array(32)) };
  const plain = '\ufeff test 值 ';
  const encrypted = await encryptString(plain,key);
  assert.equal(await decryptToString(encrypted,key),plain);
  await assert.rejects(decryptToString(encrypted.replace(/^2/,'0'),key));
});
