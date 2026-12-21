import {DatabaseSync} from 'node:sqlite';
import assert from 'node:assert/strict';
import {teamVault} from './team-vault.js';
const db=new DatabaseSync(':memory:'),accounts=new DatabaseSync(':memory:');
accounts.exec('CREATE TABLE users(id TEXT PRIMARY KEY, name TEXT, username TEXT, role TEXT, active INTEGER)');
class Stmt{constructor(db,q,a=[]){this.db=db;this.q=q;this.a=a}bind(...a){return new Stmt(this.db,this.q,a)}async run(){return this.db.prepare(this.q).run(...this.a)}async first(){return this.db.prepare(this.q).get(...this.a)||null}async all(){return {results:this.db.prepare(this.q).all(...this.a)}}}
const bind=d=>({prepare:q=>new Stmt(d,q),batch:async s=>{d.exec('BEGIN');try{let r=[];for(const q of s)r.push(await q.run());d.exec('COMMIT');return r}catch(e){d.exec('ROLLBACK');throw e}}});
const env={CASE_DB:bind(db),DB:bind(accounts)};
const owner={id:crypto.randomUUID(),role:'owner'},alice={id:crypto.randomUUID(),role:'editor'},bob={id:crypto.randomUUID(),role:'editor'},charlie={id:crypto.randomUUID(),role:'editor'};
const users=[owner,alice,bob,charlie];
for(const [i,u] of users.entries())accounts.prepare('INSERT INTO users VALUES(?,?,?,?,1)').run(u.id,'Test '+i,'test'+i,u.role);
async function req(u,path,method='GET',body){return teamVault(new Request('https://test.invalid/api/team-vault/'+path,{method,headers:typeof body==='string'?{'Content-Length':String(body.length)}:{'Content-Type':'application/json'},body:body===undefined?undefined:typeof body==='string'?body:JSON.stringify(body)}),env,u)}
const b64=x=>Buffer.from(x).toString('base64'),unb64=x=>Buffer.from(x,'base64');
const keys=new Map(),ec=new TextEncoder();
const rsa={name:'RSA-OAEP',hash:'SHA-256'};
async function reg(u){const pair=await crypto.subtle.generateKey({...rsa,modulusLength:2048,publicExponent:new Uint8Array([1,0,1])},true,['encrypt','decrypt']);keys.set(u.id,pair);assert.equal((await req(u,'config','POST',{salt:b64(new Uint8Array(16)),public_key:b64(await crypto.subtle.exportKey('spki',pair.publicKey)),private_key:b64(new Uint8Array(100).fill(7))})).status,201)}
await reg(alice);assert.equal((await req(alice,'cases')).status,409);
for(const u of [owner,bob,charlie])await reg(u);
assert.equal((await req(alice,'config','POST',{})).status,409);
const person=crypto.randomUUID(),c=crypto.randomUUID(),other=crypto.randomUUID(),entry=crypto.randomUUID(),key=crypto.getRandomValues(new Uint8Array(32)),cipher=b64(new Uint8Array(64).fill(1));
async function wrap(u){return b64(await crypto.subtle.encrypt({name:'RSA-OAEP'},keys.get(u.id).publicKey,key))}
async function create(u,cid,pid){return req(u,'cases','POST',{id:cid,person_id:pid,encrypted:cipher,selfWrapped:await wrap(u),ownerWrapped:await wrap(owner)})}
assert.equal((await create(alice,c,person)).status,201);
assert.equal((await create(alice,other,person)).status,201);
assert.equal((await create(bob,crypto.randomUUID(),person)).status,404);
assert.equal((await (await req(bob,'cases')).json()).length,0);
assert.equal((await (await req(owner,'cases')).json()).length,2);
assert.equal((await req(bob,'cases/'+c+'/entries')).status,404);
assert.equal((await req(alice,'cases/'+c+'/access','POST',{user_id:bob.id,wrapped:await wrap(bob)})).status,201);
const bobCases=await (await req(bob,'cases')).json();assert.equal(bobCases.length,1);assert.equal(bobCases[0].id,c);
assert.deepEqual(new Uint8Array(await crypto.subtle.decrypt({name:'RSA-OAEP'},keys.get(bob.id).privateKey,unb64(bobCases[0].wrapped))),key);
assert.equal((await req(bob,'cases/'+other+'/entries')).status,404);
assert.equal((await req(bob,'cases/'+c+'/access','POST',{user_id:charlie.id,wrapped:await wrap(charlie)})).status,403);
assert.equal((await req(bob,'cases/'+c+'/entries','POST',{id:entry,encrypted:cipher})).status,201);
const path='cases/'+c+'/entries/'+entry+'/file',payload=b64(new Uint8Array(2*1024*1024+28).fill(3));
assert.equal((await req(charlie,path)).status,404);
assert.equal((await req(alice,path,'PUT',payload)).status,403);
assert.equal((await req(bob,path,'PUT',payload)).status,200);
assert.equal(await (await req(owner,path)).text(),payload);
assert.equal((await req(alice,'cases/'+c+'/access/'+bob.id,'DELETE')).status,200);
assert.equal((await req(bob,path)).status,404);
assert.equal((await req(bob,'cases/'+c+'/entries','POST',{id:crypto.randomUUID(),encrypted:cipher})).status,404);
assert.equal((await req(alice,'cases/'+c+'/access/'+owner.id,'DELETE')).status,400);
assert.equal((await req(alice,'cases/'+c+'/entries/'+entry,'DELETE')).status,200);
assert.equal((await req(owner,path)).status,404);
assert.equal(db.prepare('SELECT count(*) n FROM team_file_parts').get().n,0);
console.log('PASS: independent user keys, owner access, creator-only sharing, one-case invitation, attachment protection, revocation and cleanup.');
