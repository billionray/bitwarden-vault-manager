import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeCiphers, buildMergeOperations } from '../src/dedup-engine.js';
import { searchAndFilter, getFilterCounts } from '../src/search-engine.js';
import { analyzeHealth } from '../src/health-engine.js';
import { planMerge, selectFields, changedUrls, runChunks, executeMerges, resumeMerges } from '../src/operations.js';
import { generatePassword, totp, matches, healthIndex, origins } from '../src/vault-tools.js';

const item = (id, changes = {}) => ({
  id, type:1,
  raw:{ RevisionDate:'2022-04-01T00:00:00Z', FolderId:'work', Login:{ Uris:[{ Match:0 }] } },
  decrypted:{ name:'Site', username:'example', password:'safe-test-only', uris:['https://a.example.org:8443/login'], ...changes },
});
const group = (...items) => ({ items, label:'group', type:'exact', selectedKeepIndex:1 });

test('full URI distinguishes paths, ports, queries, schemes, IPs and missing origins', () => {
  const cases = [
    ['https://a.example.org/p', 'https://b.example.org/p', null],
    ['https://a.example.org/p', 'http://a.example.org/p', null],
    ['https://a.example.org/p', 'https://a.example.org:4430/p', null],
    ['https://a.example.org/p', 'https://a.example.org/P', 'same_site'],
    ['https://a.example.org/p', 'https://a.example.org/p?user=a', 'same_site'],
    ['http://10.0.1.2', 'http://192.168.1.2', null], ['', '', null],
    ['https://a.example.org/p', 'https://a.example.org/p', 'exact'],
  ];
  for (const [a,b,expected] of cases) {
    const groups = analyzeCiphers([item('a',{ uris:[a] }),item('b',{ uris:[b] })]).duplicateGroups;
    assert.equal(groups[0]?.type ?? null, expected);
    assert.equal(!!groups[0]?.autoMergeable, expected === 'exact');
  }
  for (const changes of [{ reprompt:1 }, { password:'' }, { error:'bad' }]) {
    assert.ok(!analyzeCiphers([item('a',changes),item('b',changes)]).duplicateGroups[0]?.autoMergeable);
  }
});

test('single and batch merges keep the selected ID for both identical and complementary items', async () => {
  const a = item('a'), b = item('b'), c = item('c',{notes:'first'}), d = item('d',{notes:'second'});
  const one = group(a,b), two = group(c,d);
  for (const groups of [[one],[two],[one,two]]) {
    const { plans, errors } = planMerge(groups);
    assert.equal(errors.length,0);
    const selected = groups.map(g => g.items[1].id);
    assert.deepEqual(plans.map(p => p.keep.id), selected);
    assert.ok(buildMergeOperations(groups).toDelete.every(id => !selected.includes(id)));
    const removed = [], writes = [];
    const result = await executeMerges(plans, {
      check:() => {},
      write:async (keep, draft) => { writes.push(keep.id); assert.equal(draft.notes,'first\n\nsecond'); return keep; },
      trash:async ids => removed.push(...ids),
    });
    assert.equal(result.deleted, groups.length);
    assert.equal(result.succeeded, groups.length);
    assert.deepEqual(removed,groups.map(g=>g.items[0].id));
    assert.deepEqual(writes, groups.includes(two) ? ['d'] : []);
  }
  assert.equal(planMerge([one,group(a,c)]).errors.length,1);
  assert.equal(planMerge([group(a)]).plans.length,0);
  assert.equal(planMerge([{...one, selectedKeepIndex:-1}]).plans.length,0);
});

test('merge fails closed for unsafe metadata and never silently changes the chosen passkey owner', () => {
  const a = item('a'), b = item('b');
  a.raw.Login.Fido2Credentials = [{ CredentialId:'key' }];
  assert.equal(planMerge([group(a,b)]).plans.length,0);
  for (const extra of [{ OrganizationId:'o' },{ _original:{ attachments:[{}] } },{ _original:{ Edit:false } }]) {
    const candidate = item('c');
    Object.assign(candidate.raw, extra);
    assert.equal(planMerge([group(candidate,b)]).plans.length,0);
  }
  assert.equal(planMerge([group(item('d',{password:'different'}),b)]).plans.length,0);
});

test('field choices preserve the remaining union including URI match and linked fields', () => {
  const a = item('a',{ name:'first', notes:'one', fields:[{ name:'linked',type:3,linkedId:100 }] });
  const b = item('b',{ name:'second', notes:'two', uris:['https://a.example.org:8443/other'] });
  const plan = planMerge([group(a,b)]).plans[0];
  const data = selectFields(plan,{ name:'0',notes:'1',uris:'0' });
  assert.equal(data.name,'first');
  assert.equal(data.notes,'two');
  assert.deepEqual(data.uris,[{ uri:a.decrypted.uris[0],match:0 }]);
  assert.equal(data.fields[0].linkedId,100);
  assert.equal(plan.draft.uris.length,2);
});

test('a conflict, invalid readback or changed donor stops all deletion', async () => {
  for (const stage of ['before','readback','after']) {
    const { plans } = planMerge([group(item('a',{ notes:'a' }),item('b'))]);
    const removed = [];
    let written = false;
    const result = await executeMerges(plans,{
      check:async entry => {
        if (stage === 'before' || (stage === 'after' && written && entry.id === 'a')) throw new Error('conflict');
      },
      write:async keep => {
        written = true;
        if (stage === 'readback') throw new Error('readback failed');
        return keep;
      },
      trash:ids => removed.push(...ids),
    });
    assert.deepEqual(removed,[]);
    assert.equal(result.failures.length,1);
    assert.equal(result.deleted,0);
    assert.equal(written,stage !== 'before');
  }
});

test('a partially committed merge retries only pending donors without duplicating notes', async () => {
  const items = Array.from({length:103},(_,i) => item(String(i),{ notes:String(i) }));
  const { plans } = planMerge([group(...items)]);
  const removed = [];
  let writes = 0;
  const ops = {
    check:() => {},
    write:async keep => { writes++; return keep; },
    trash:async ids => { if (removed.length) throw new Error('request failed'); removed.push(...ids); },
  };
  const partial = await executeMerges(plans,ops);
  assert.equal(partial.deleted,100);
  assert.equal(partial.succeeded,0);
  const live = items.filter(i => !removed.includes(i.id));
  const retry = planMerge(resumeMerges(partial.failures,live));
  const failedAgain = await executeMerges(retry.plans,ops);
  assert.equal(failedAgain.failures[0].updated,true);
  const secondRetry = planMerge(resumeMerges(failedAgain.failures,live));
  const result = await executeMerges(secondRetry.plans,{ ...ops, trash:async ids => removed.push(...ids) });
  assert.equal(result.deleted,2);
  assert.equal(writes,1);
  assert.equal(new Set(removed).size,102);
  assert.ok(!removed.includes('1'));
  live.find(i=>i.id==='1').raw.RevisionDate = 'newer';
  assert.deepEqual(resumeMerges(partial.failures,live),[]);
});

test('batch accounting separates failed chunks and continues independent requests', async () => {
  const ids = Array.from({length:215},(_,i)=>'id-'+i);
  const calls = [];
  const result = await runChunks(ids, chunk => {
    calls.push(chunk.length);
    if (calls.length === 2) throw new Error('failed');
  });
  assert.deepEqual(calls,[100,100,15]);
  assert.deepEqual(result.failed[0].ids,ids.slice(100,200));
  assert.equal(result.done.length,115);
});

test('URL changes match full values and leave unrelated URIs and rules intact', () => {
  const a = item('a',{ uris:['https://one.example/path','https://one.example/path2'] });
  a.raw.Login.Uris.push({Match:3});
  assert.equal(changedUrls(a,'https://one.example','https://two.example','keep'),null);
  const data = changedUrls(a,a.decrypted.uris[0],'https://two.example','keep');
  assert.deepEqual(data.uris,[{uri:'https://two.example', match:0},{uri:'https://one.example/path2', match:3}]);
  assert.deepEqual(changedUrls(a,'','','').uris.map(u=>u.match),[null,null]);
  assert.deepEqual(changedUrls(a,'','','0').uris.map(u=>u.match),[0,0]);
});

test('health counts each login once and does not mistake decrypt failure for missing data', () => {
  const data = [item('a',{password:'123',uris:['http://a.example/']}),item('b',{password:'123'}),
    item('bad',{password:null,name:null,uris:[],error:'failed'}),item('good',{passwordRevisionDate:new Date().toISOString()})];
  const report = analyzeHealth(data);
  assert.equal(report.summary.healthy,1);
  assert.deepEqual([...healthIndex(report).get('bad')],['decrypt-fail']);
  assert.equal(healthIndex(report).get('a').has('reused-pw'),true);
});

test('folder filters and health agree on unreadable, passkey-only and blank records', () => {
  const broken = item('broken', { name:null, uris:[], password:null, error:'failed' });
  const passkey = item('key', {password:null, uris:['HTTP://login.example/']});
  passkey.raw.Login.Fido2Credentials = [{}];
  const blank = item('blank',{name:' ', uris:[' '], password:' '});
  const items = [broken,passkey,blank];
  const counts = getFilterCounts(items);
  const health = healthIndex(analyzeHealth(items));
  for (const key of ['empty-pw','no-url','no-name','http-uri','decrypt-fail']) {
    const found = searchAndFilter(items, {activeFilters:new Set([key])});
    const expected = items.filter(i => health.get(i.id)?.has(key === 'http-uri' ? 'http' : key));
    assert.deepEqual(found,expected);
    assert.equal(counts[key],1);
  }
  assert.deepEqual([...health.get('key')],['http']);
  assert.deepEqual([...health.get('broken')],['decrypt-fail']);
  assert.equal(counts['weak-pw'],0);
  passkey.decrypted.reprompt = 1;
  assert.deepEqual(searchAndFilter([passkey], { query:'login.example' }),[]);
});

test('search supports combined tokens and hides protected or hidden values', () => {
  const a = item('a',{ fields:[{ name:'custom',type:1,value:'hidden' }] });
  const search = query => matches(a, query,{work:'My folder'},new Map([['a',new Set(['http'])]]));
  assert.ok(search('domain:example.org account:exam type:login folder:"My folder" health:http older:120'));
  for (const query of ['domain:ample.org','account:xyz','type:card','hidden','safe-test-only']) assert.ok(!search(query));
  a.decrypted.reprompt = 1;
  assert.ok(!search('account:exam'));
  assert.ok(!search('domain:example.org'));
});

test('origin checks deduplicate links and skip excluded, private, protected or disabled addresses', () => {
  const a = item('a',{uris:['https://a.example:8443/login?secret=value','https://a.example:8443/account',
    'http://a.example','https://b.example','http://localhost:5000','https://x.ignore.example','https://disabled.example']});
  a.raw.Login.Uris[6] = { Match:5 };
  const b = item('b',{reprompt:1});
  const map = origins([a,b],['ignore.example','https://b.example']);
  assert.deepEqual([...map.keys()],['https://a.example:8443','http://a.example']);
  assert.deepEqual([...map.values()].flatMap(ids=>[...ids]),['a','a']);
});

test('password generator honors requested length, class coverage and memorable mode', () => {
  for (let i=0; i<20; i++) {
    const pw = generatePassword(24);
    assert.equal(pw.length,24);
    for (const pattern of [/[a-z]/,/[A-Z]/,/[2-9]/,/[^a-zA-Z0-9]/]) assert.match(pw,pattern);
  }
  assert.match(generatePassword(32,[2]),/^[2-9]{32}$/);
  assert.equal(generatePassword(12,[],true).split('-').length,12);
  assert.throws(()=>generatePassword(0));
  assert.throws(()=>generatePassword(12,[]));
});

test('TOTP matches RFC 6238 SHA-1 and SHA-256 samples and handles period boundaries', async () => {
  const key = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
  const base = 'otpauth://totp/example?digits=8&secret=';
  assert.deepEqual(await totp(base + key,59000),{ code:'94287082', remaining:1 });
  assert.equal((await totp(key,60000)).remaining,30);
  const key256 = key + 'GEZDGNBVGY3TQOJQGEZA';
  assert.equal((await totp(base + key256 + '&algorithm=SHA256',59000)).code,'46119246');
  for (const input of ['','not!base32',base+key+'&period=0','otpauth://hotp/code?secret='+key]) await assert.rejects(totp(input));
});
