// Encrypted private case archive. Authenticated owner-only access is required by caller.
// This module never shares case data with public article routes.
const schema=[
'CREATE TABLE IF NOT EXISTS vault_config (id INTEGER PRIMARY KEY CHECK(id=1), salt TEXT NOT NULL, verifier TEXT NOT NULL)',
'CREATE TABLE IF NOT EXISTS vault_people (id TEXT PRIMARY KEY, encrypted TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)',
'CREATE TABLE IF NOT EXISTS vault_cases (id TEXT PRIMARY KEY, person_id TEXT NOT NULL REFERENCES vault_people(id), encrypted TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)',
'CREATE INDEX IF NOT EXISTS vault_cases_person ON vault_cases(person_id)',
'CREATE TABLE IF NOT EXISTS vault_entries (id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES vault_cases(id), encrypted TEXT NOT NULL, has_file INTEGER NOT NULL DEFAULT 0, byte_size INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL)',
'CREATE INDEX IF NOT EXISTS vault_entries_case ON vault_entries(case_id)',
'CREATE TABLE IF NOT EXISTS vault_file_parts (entry_id TEXT NOT NULL REFERENCES vault_entries(id) ON DELETE CASCADE, part INTEGER NOT NULL, cipher TEXT NOT NULL, PRIMARY KEY(entry_id,part))',
"CREATE TRIGGER IF NOT EXISTS vault_attachment_quota BEFORE UPDATE OF byte_size ON vault_entries WHEN NEW.byte_size>OLD.byte_size AND (SELECT COALESCE(SUM(byte_size),0) FROM vault_entries)+NEW.byte_size-OLD.byte_size>209715200 BEGIN SELECT RAISE(ABORT,'vault_attachment_quota'); END"];
const MAX_FILE=5*1024*1024, MAX=MAX_FILE+28, MAX_ENCODED=Math.ceil(MAX/3)*4, PART=524288;
function json(data,status=200){return new Response(JSON.stringify(data),{status,headers:{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store'}})}
function fail(status,msg){throw Object.assign(new Error(msg),{status})}
function validId(id){return typeof id==='string'&&/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(id)}
function cipher(v,max=200000){return typeof v==='string'&&v.length>=40&&v.length<=max&&/^[A-Za-z0-9+/=]+$/.test(v)}
async function data(req){const raw=await req.text();if(raw.length>220000)fail(413,'Oplysningerne er for store.');try{return JSON.parse(raw)}catch{fail(400,'Ugyldige oplysninger.')}}
async function list(db,q,...args){return (await db.prepare(q).bind(...args).all()).results}
async function one(db,q,...args){return db.prepare(q).bind(...args).first()}
async function run(db,q,...args){return db.prepare(q).bind(...args).run()}
export async function caseVault(req,env,owner){
 if(owner.role!=='owner')return json({error:'Kun chefredaktøren har adgang til sagsarkivet.'},403);
 const db=env.CASE_DB, p=new URL(req.url).pathname.replace(/\/$/,''), method=req.method;
 if(!db)return json({error:'Det private sagsarkiv er ikke tilsluttet endnu.'},503);
 try{
 // Idempotent schema creation, only reached after owner session check. No public migrations.
 await db.batch(schema.map(q=>db.prepare(q)));
 const config=await one(db,'SELECT salt,verifier FROM vault_config WHERE id=1');
 if(p==='/api/vault/config'&&method==='GET')return json({config:config||null,files:true,maxFile:MAX_FILE,storageLimit:209715200});
 if(p==='/api/vault/config'&&method==='POST'){
  if(config)fail(409,'Arkivet er allerede oprettet.');const d=await data(req);
  if(typeof d.salt!=='string'||! /^[A-Za-z0-9+/]{22}==$/.test(d.salt)||!cipher(d.verifier,500))fail(400,'Ugyldig krypteringsopsætning.');
  await run(db,'INSERT INTO vault_config(id,salt,verifier) VALUES(1,?,?)',d.salt,d.verifier);return json({ok:true},201);
 }
 if(!config)fail(409,'Opret arkivnøglen først.');
 const now=new Date().toISOString();
 if(p==='/api/vault/people'&&method==='GET')return json(await list(db,'SELECT * FROM vault_people ORDER BY updated_at DESC LIMIT 2000'));
 if(p==='/api/vault/people'&&method==='POST'){
  const d=await data(req);if(!validId(d.id)||!cipher(d.encrypted))fail(400,'Ugyldig krypteret person.');
  await run(db,'INSERT INTO vault_people(id,encrypted,created_at,updated_at) VALUES(?,?,?,?)',d.id,d.encrypted,now,now);return json({ok:true},201);
 }
 let m=p.match(/^\/api\/vault\/people\/([a-f0-9-]+)\/cases$/);
 if(m&&method==='GET')return json(await list(db,'SELECT * FROM vault_cases WHERE person_id=? ORDER BY updated_at DESC',m[1]));
 if(m&&method==='POST'){
  const d=await data(req);if(!validId(m[1])||!validId(d.id)||!cipher(d.encrypted))fail(400,'Ugyldig krypteret sag.');
  if(!await one(db,'SELECT id FROM vault_people WHERE id=?',m[1]))fail(404,'Personen findes ikke.');
  await run(db,'INSERT INTO vault_cases(id,person_id,encrypted,created_at,updated_at) VALUES(?,?,?,?,?)',d.id,m[1],d.encrypted,now,now);return json({ok:true},201);
 }
 m=p.match(/^\/api\/vault\/cases\/([a-f0-9-]+)\/entries$/);
 if(m&&method==='GET')return json(await list(db,'SELECT * FROM vault_entries WHERE case_id=? ORDER BY created_at DESC',m[1]));
 if(m&&method==='POST'){
  const d=await data(req);if(!validId(m[1])||!validId(d.id)||!cipher(d.encrypted))fail(400,'Ugyldig krypteret post.');
  if(!await one(db,'SELECT id FROM vault_cases WHERE id=?',m[1]))fail(404,'Sagen findes ikke.');
  await run(db,'INSERT INTO vault_entries(id,case_id,encrypted,created_at) VALUES(?,?,?,?)',d.id,m[1],d.encrypted,now);return json({ok:true},201);
 }
 m=p.match(/^\/api\/vault\/cases\/([a-f0-9-]+)\/entries\/([a-f0-9-]+)\/file-d1$/);
 if(m){
  if(!validId(m[1])||!validId(m[2]))fail(400,'Ugyldigt ID.');
  const row=await one(db,'SELECT id,has_file,byte_size FROM vault_entries WHERE id=? AND case_id=?',m[2],m[1]);if(!row)fail(404,'Posten findes ikke.');
  if(method==='PUT'){
   if(row.has_file)fail(409,'Filen er allerede arkiveret.');
   const len=Number(req.headers.get('Content-Length'));
   if(!Number.isInteger(len)||len<40||len>MAX_ENCODED)fail(413,'Filen må højst fylde 5 MB.');
   const encoded=await req.text();
   if(encoded.length!==len||encoded.length%4!==0||!/^[A-Za-z0-9+/]+={0,2}$/.test(encoded))fail(400,'Ugyldigt krypteret bilag.');
   const bytes=encoded.length/4*3-(encoded.endsWith('==')?2:encoded.endsWith('=')?1:0);
   if(bytes<28||bytes>MAX)fail(413,'Filen må højst fylde 5 MB.');
   const stmts=[];
   for(let i=0;i<encoded.length;i+=PART)stmts.push(db.prepare('INSERT INTO vault_file_parts(entry_id,part,cipher) VALUES(?,?,?)').bind(m[2],i/PART,encoded.slice(i,i+PART)));
   stmts.push(db.prepare('UPDATE vault_entries SET has_file=1,byte_size=? WHERE id=? AND case_id=?').bind(bytes,m[2],m[1]));
   try{await db.batch(stmts)}catch(e){if(String(e.message).includes('vault_attachment_quota'))fail(413,'Arkivets grænse på 200 MB bilag er nået.');throw e}
   return json({ok:true});
  }
  if(method==='GET'){
   if(!row.has_file)fail(404,'Filen findes ikke.');
   const parts=await list(db,'SELECT part,cipher FROM vault_file_parts WHERE entry_id=? ORDER BY part',m[2]);
   const payload=parts.map((part,i)=>{if(part.part!==i)fail(500,'Bilaget er ufuldstændigt.');return part.cipher}).join('');
   if(payload.length!==Math.ceil(row.byte_size/3)*4)fail(500,'Bilaget er ufuldstændigt.');
   return new Response(payload,{headers:{'Content-Type':'text/plain; charset=us-ascii','Cache-Control':'no-store','Content-Disposition':'attachment','X-Content-Type-Options':'nosniff'}});
  }
 }
 m=p.match(/^\/api\/vault\/cases\/([a-f0-9-]+)\/entries\/([a-f0-9-]+)$/);
 if(m&&method==='DELETE'){
  const row=await one(db,'SELECT id,has_file FROM vault_entries WHERE id=? AND case_id=?',m[2],m[1]);if(!row)fail(404,'Posten findes ikke.');await db.batch([db.prepare('DELETE FROM vault_file_parts WHERE entry_id=?').bind(m[2]),db.prepare('DELETE FROM vault_entries WHERE id=? AND case_id=?').bind(m[2],m[1])]);return json({ok:true});
 }
 return json({error:'Ikke fundet.'},404);
 }catch(e){return json({error:e.status?e.message:'Sagsarkivet kunne ikke fuldføre handlingen.'},e.status||500)}
}
