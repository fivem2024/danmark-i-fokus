import {DatabaseSync} from 'node:sqlite';
import assert from 'node:assert/strict';
import {caseVault} from './case-vault.js';
const sqlite=new DatabaseSync(':memory:');
class Stmt{constructor(q,a=[]){this.q=q;this.a=a}bind(...a){return new Stmt(this.q,a)}async run(){return sqlite.prepare(this.q).run(...this.a)}async first(){return sqlite.prepare(this.q).get(...this.a)||null}async all(){return {results:sqlite.prepare(this.q).all(...this.a)}}}
const store=new Map(),env={CASE_DB:{prepare:q=>new Stmt(q),batch:async s=>Promise.all(s.map(q=>q.run()))},CASE_FILES:{put:async(k,b)=>store.set(k,b),get:async k=>store.has(k)?{body:store.get(k)}:null,delete:async k=>store.delete(k)}};
const owner={role:'owner'},editor={role:'editor'};
const person=crypto.randomUUID(),other=crypto.randomUUID(),c=crypto.randomUUID(),c2=crypto.randomUUID(),entry=crypto.randomUUID(),encrypted=Buffer.alloc(64,5).toString('base64');
async function req(path,method='GET',body,role=owner){return caseVault(new Request('https://test.invalid/api/vault/'+path,{method,headers:body instanceof ArrayBuffer?{'Content-Length':String(body.byteLength)}:{'Content-Type':'application/json'},body:body===undefined?undefined:body instanceof ArrayBuffer?body:JSON.stringify(body)}),env,role)}
assert.equal((await req('config','GET',undefined,editor)).status,403);
assert.equal((await req('people')).status,409);
assert.equal((await req('config','POST',{salt:Buffer.alloc(16).toString('base64'),verifier:encrypted})).status,201);
assert.equal((await req('config','POST',{salt:Buffer.alloc(16).toString('base64'),verifier:encrypted})).status,409);
for(const id of [person,other])assert.equal((await req('people','POST',{id,encrypted})).status,201);
assert.equal((await req('people/'+person+'/cases','POST',{id:c,encrypted})).status,201);
assert.equal((await req('people/'+other+'/cases','POST',{id:c2,encrypted})).status,201);
assert.equal((await (await req('people/'+person+'/cases')).json()).length,1);
assert.equal((await req('cases/'+c+'/entries','POST',{id:entry,encrypted})).status,201);
assert.equal((await (await req('cases/'+c2+'/entries')).json()).length,0);
const bytes=new Uint8Array(64).fill(7).buffer,path='cases/'+c+'/entries/'+entry+'/file';
assert.equal((await req(path,'PUT',bytes)).status,200);
assert.deepEqual(new Uint8Array(await (await req(path)).arrayBuffer()),new Uint8Array(bytes));
assert.equal((await req('cases/'+c2+'/entries/'+entry+'/file')).status,404);
assert.equal((await req(path,'GET',undefined,editor)).status,403);
assert.equal((await req('cases/'+c+'/entries/'+entry,'DELETE')).status,200);
assert.equal(store.size,0);
console.log('PASS: owner-only, setup lock, distinct people/cases, private attachment access, deletion.');
