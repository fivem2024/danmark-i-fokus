import { DatabaseSync } from 'node:sqlite';
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import worker from './worker.js';
const sqlite=new DatabaseSync(':memory:');sqlite.exec(readFileSync('schema.sql','utf8'));
class D1Stmt{constructor(sql,args=[]){this.sql=sql;this.args=args}bind(...args){return new D1Stmt(this.sql,args)}async run(){return sqlite.prepare(this.sql).run(...this.args)}async first(){return sqlite.prepare(this.sql).get(...this.args)||null}async all(){return {results:sqlite.prepare(this.sql).all(...this.args)}}}
const env={DB:{prepare:q=>new D1Stmt(q),batch:async s=>Promise.all(s.map(q=>q.run()))},PASSWORD_PEPPER:'test-only-pepper-not-production-12345678',OWNER_SETUP_CODE:'test-only-setup-123456789123456'};
async function req(path,method='GET',data=null,token=''){const r=await worker.fetch(new Request('https://api.example.test'+path,{method,headers:{Origin:'https://fivem2024.github.io','Content-Type':'application/json',...(token?{Authorization:'Bearer '+token}:{})},...(data===null?{}:{body:JSON.stringify(data)})}),env);return {status:r.status,data:await r.json()}}
const owner=await req('/api/setup','POST',{code:env.OWNER_SETUP_CODE,name:'Test owner',username:'owner',password:'test-password-only-123'});assert.equal(owner.status,201);const t=owner.data.token;
assert.equal((await req('/api/setup','POST',{code:env.OWNER_SETUP_CODE,name:'Other',username:'other',password:'test-password-only-123'})).status,403);
assert.equal((await req('/api/editor/articles','POST',{title:'No auth'})).status,401);
const staff=await req('/api/staff','POST',{name:'Test editor',username:'editor',password:'test-password-only-123'},t);assert.equal(staff.status,201);
const login=await req('/api/login','POST',{username:'editor',password:'test-password-only-123'});assert.equal(login.status,200);const e=login.data.token;
assert.equal((await req('/api/staff','GET',null,e)).status,403);
assert.equal((await req('/api/staff','POST',{name:'no',username:'no',password:'test-password-only-123'},e)).status,403);
const portrait='data:image/jpeg;base64,'+Buffer.from([255,216,255,1,255,217]).toString('base64');
const otherPortrait='data:image/jpeg;base64,'+Buffer.from([255,216,255,2,255,217]).toString('base64');
const avatar=(id)=>worker.fetch(new Request('https://api.example.test/api/article-avatar/'+id),env);
assert.equal((await req('/api/profile')).status,401);
assert.equal((await req('/api/profile','POST',{data:portrait})).status,401);
assert.equal((await req('/api/profile','POST',{data:'invalid'},e)).status,400);
assert.equal((await req('/api/profile','POST',{data:otherPortrait},t)).status,200);
assert.equal((await req('/api/profile','POST',{data:portrait,user_id:owner.data.user?.id},e)).status,200);
assert.equal((await req('/api/profile','GET',null,t)).data.image,otherPortrait);
assert.equal((await req('/api/profile','GET',null,e)).data.image,portrait);
const draft=await req('/api/editor/articles','POST',{title:'Test private draft',status:'draft'},e);assert.equal(draft.status,200);assert.equal((await req('/api/articles')).data.length,0);
assert.equal((await avatar(draft.data.id)).status,404);
const publish=await req('/api/editor/articles','POST',{...draft.data,summary:'Example',body:'Test',status:'published'},e);assert.equal(publish.status,200);assert.equal((await req('/api/articles')).data.length,1);
const pic=await avatar(publish.data.id);assert.equal(pic.status,200);assert.equal(pic.headers.get('Content-Type'),'image/jpeg');assert.equal(Buffer.from(await pic.arrayBuffer()).toString('base64'),portrait.split(',')[1]);
assert.equal((await req('/api/profile','DELETE',null,e)).status,200);
assert.equal((await avatar(publish.data.id)).status,404);
assert.equal((await req('/api/profile','GET',null,t)).data.image,otherPortrait);
assert.equal((await req('/api/editor/articles','GET',null,t)).data.length,1);
assert.equal((await req('/api/staff/'+staff.data.id,'PATCH',{active:false},t)).status,200);
assert.equal((await req('/api/editor/articles','GET',null,e)).status,401);
console.log('PASS: setup lock, anonymous denial, owner creates employees, editor cannot administer staff, draft private, publishing, deactivation revokes session');

console.log('PASS: private profile settings, individual portraits, published-only access, avatar removal');

for(const origin of ['https://fivem2024.github.io','https://danmarkifokus.dk','https://www.danmarkifokus.dk']){
 const preflight=await worker.fetch(new Request('https://api.example.test/api/login',{method:'OPTIONS',headers:{Origin:origin,'Access-Control-Request-Method':'POST','Access-Control-Request-Headers':'authorization,content-type'}}),env);
 assert.equal(preflight.status,204);assert.equal(preflight.headers.get('Access-Control-Allow-Origin'),origin);
 const news=await worker.fetch(new Request('https://api.example.test/api/articles',{headers:{Origin:origin}}),env);
 assert.equal(news.status,200);assert.equal(news.headers.get('Access-Control-Allow-Origin'),origin);
 const me=await worker.fetch(new Request('https://api.example.test/api/me',{headers:{Origin:origin,Authorization:'Bearer '+t}}),env);
 assert.equal(me.status,200);assert.equal(me.headers.get('Access-Control-Allow-Origin'),origin);
}
for(const origin of ['http://danmarkifokus.dk','https://danmarkifokus.dk.evil.example','null']){
 for(const method of ['GET','OPTIONS']){
  const denied=await worker.fetch(new Request('https://api.example.test/api/articles',{method,headers:{Origin:origin}}),env);
  assert.equal(denied.status,403);assert.equal(denied.headers.get('Access-Control-Allow-Origin'),null);
 }
}
console.log('PASS: existing and new HTTPS origins permitted; unrelated and insecure origins rejected');
