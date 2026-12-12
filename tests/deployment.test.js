import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { createVaultServer } from '../server.js';
import { onRequest } from '../functions/[[path]].js';
import { createSelfHostedProxyUrl } from '../src/proxy-url.js';

async function local(t, server) {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise(resolve => {
    server.close(resolve);
    server.closeAllConnections();
  }));
  return 'http://127.0.0.1:' + server.address().port;
}

test('standalone proxy accepts only exact configured bases and internal HTTP is opt-in', () => {
  const config = { allowedBases:'http://localhost:8899/vault,https://vault.example/team', allowInternalHttp:true };
  const path = base => '/bw-selfhost/'+encodeURIComponent(base)+'/api/sync';
  assert.equal(String(createSelfHostedProxyUrl(path('http://localhost:8899/vault'), config)), 'http://localhost:8899/vault/api/sync');
  assert.throws(() => createSelfHostedProxyUrl(path('http://localhost:8899/vault'), { ...config, publicOnly:true }));
  assert.throws(() => createSelfHostedProxyUrl(path('http://vault.example'), { ...config, allowedBases:'http://vault.example' }));
  assert.throws(() => createSelfHostedProxyUrl(path('https://vault.example'), config));
  assert.throws(() => createSelfHostedProxyUrl(path('https://vault.example/team/more'), config));
});

test('standalone server streams real local requests, filters headers and does not serve source files', async t => {
  const calls = [];
  const upstream = await local(t, createServer(async (req,res) => {
    let body = '';
    for await (const chunk of req) body += chunk;
    calls.push({ url:req.url, method:req.method, body, auth:req.headers.authorization, cookie:req.headers.cookie });
    if (req.url.endsWith('/redirect')) return res.writeHead(302,{ Location:'/other' }).end();
    if (req.url.endsWith('/html')) return res.writeHead(200,{ 'Content-Type':'text/html' }).end('unexpected');
    if (req.method === 'DELETE') return res.writeHead(204).end();
    res.writeHead(200,{ 'Content-Type':'application/json', 'Set-Cookie':'unexpected=1' });
    res.end('{"ok":true}');
  }));
  const base = upstream + '/vault';
  const manager = await local(t,createVaultServer({SELF_HOSTED_BASES:base}));
  const root = manager + '/bw-selfhost/' + encodeURIComponent(base);
  const headers = { Authorization:'Bearer test-only', Cookie:'local=1', 'Content-Type':'application/json' };
  const body = JSON.stringify({ ids:['a','b'] });
  const response = await fetch(root+'/api/ciphers/move?test=1',{ method:'PUT', headers, body });
  assert.equal(response.status,200);
  assert.deepEqual(await response.json(),{ok:true});
  assert.equal(response.headers.has('set-cookie'),false);
  assert.equal(response.headers.get('cache-control'),'no-store');
  assert.deepEqual(calls[0],{ url:'/vault/api/ciphers/move?test=1', method:'PUT', body, auth:'Bearer test-only', cookie:undefined });
  assert.equal((await fetch(root+'/api/ciphers',{method:'DELETE',headers,body})).status,204);
  assert.equal(calls[1].body, body);
  for (const suffix of ['html','redirect']) assert.equal((await fetch(root+'/api/'+suffix)).status,502);
  assert.equal((await fetch(manager+'/bw-selfhost/'+encodeURIComponent(upstream)+'/api/sync')).status,400);
  assert.equal(calls.length,4);
  for (const path of ['/.env','/.git/config','/src/app.js','/functions/abc','/assets/../server.js','/package.json']) {
    assert.equal((await fetch(manager+path)).status,404);
  }
});

test('official US/EU proxy uses the same header and response isolation as self-hosting', async t => {
  const requests = [];
  t.mock.method(globalThis,'fetch', async (url, init) => {
    requests.push([String(url),init.headers.get('authorization'),init.headers.has('cookie'),init.redirect]);
    return new Response('{}',{ headers:{'Content-Type':'application/json','Set-Cookie':'unexpected=1'} });
  });
  for (const [prefix,server] of [['/bw-api','api.bitwarden.com'],['/bw-eu-identity','identity.bitwarden.eu']]) {
    const request = new Request('https://manager.example'+prefix+'/config',{ headers:{ Cookie:'test',Authorization:'Bearer example' } });
    const response = await onRequest({request});
    assert.equal(response.headers.has('set-cookie'),false);
    assert.deepEqual(requests.at(-1),['https://'+server+'/config','Bearer example',false,'manual']);
  }
});
