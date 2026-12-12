import { createServer } from 'node:http';
import { readFile } from 'node:fs/promises';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { pathToFileURL } from 'node:url';
import { routeRequest } from './functions/[[path]].js';

const types = { html:'text/html', js:'text/javascript', css:'text/css', svg:'image/svg+xml', txt:'text/plain', wasm:'application/wasm' };

async function staticAsset(path, method) {
  const file = path === '/' ? '/index.html' : path;
  if (!['GET','HEAD'].includes(method) ||
      !/^\/(?:index\.html|(?:favicon|icons)\.svg|(?:llms|robots)\.txt|assets\/[\w.-]+\.(?:js|css|svg|wasm))$/.test(file)) {
    return new Response(null, { status:404 });
  }
  try {
    const bytes = await readFile(new URL('./dist'+file, import.meta.url));
    return new Response(method === 'HEAD' ? null : bytes, { headers:{
      'Content-Type':types[file.split('.').pop()],
      'Content-Length':String(bytes.length),
      'Referrer-Policy':'no-referrer',
      'X-Content-Type-Options':'nosniff',
      'Cache-Control':file.startsWith('/assets/') ? 'public, max-age=31536000, immutable' : 'no-cache',
      'Content-Security-Policy':"default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; connect-src 'self' https: http:; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    } });
  } catch { return new Response(null, { status:404 }); }
}

export function createVaultServer(env = process.env) {
  return createServer(async (req, res) => {
    try {
      if (!/^\/(?![\/\\])/.test(req.url) || req.headers['sec-fetch-site'] === 'cross-site' && req.url.startsWith('/bw-')) {
        res.writeHead(400).end();
        return;
      }
      const url = new URL(req.url, 'http://localhost');
      const body = ['GET','HEAD'].includes(req.method) ? null : Readable.toWeb(req);
      const request = new Request(url, { method:req.method, headers:req.headers, body, duplex:'half' });
      const result = await routeRequest({ request, env, next:() => staticAsset(url.pathname, req.method) }, true);
      res.writeHead(result.status, Object.fromEntries(result.headers));
      if (result.body) await pipeline(Readable.fromWeb(result.body), res);
      else res.end();
    } catch {
      if (!res.headersSent) res.writeHead(502);
      res.end();
    }
  });
}

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  const port = Number(process.env.PORT || 8080);
  const host = process.env.HOST || '127.0.0.1';
  createVaultServer().listen(port, host, () => console.log(`Vault Manager listening on ${host}:${port}`));
}
