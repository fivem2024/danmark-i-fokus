// Separate collaborative archive; legacy owner vault remains untouched.
const schema=[
"CREATE TABLE IF NOT EXISTS team_keys (user_id TEXT PRIMARY KEY, salt TEXT NOT NULL, public_key TEXT NOT NULL, private_key TEXT NOT NULL)",
"CREATE TABLE IF NOT EXISTS team_cases (id TEXT PRIMARY KEY, person_id TEXT NOT NULL, creator TEXT NOT NULL, encrypted TEXT NOT NULL, created_at TEXT NOT NULL)",
"CREATE INDEX IF NOT EXISTS team_cases_creator ON team_cases(creator)",
"CREATE INDEX IF NOT EXISTS team_cases_person ON team_cases(person_id)",
"CREATE TABLE IF NOT EXISTS team_access (case_id TEXT NOT NULL REFERENCES team_cases(id), user_id TEXT NOT NULL, wrapped TEXT NOT NULL, PRIMARY KEY(case_id,user_id))",
"CREATE INDEX IF NOT EXISTS team_access_user ON team_access(user_id)",
"CREATE TABLE IF NOT EXISTS team_entries (id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES team_cases(id), creator TEXT NOT NULL, encrypted TEXT NOT NULL, created_at TEXT NOT NULL, has_file INTEGER NOT NULL DEFAULT 0, byte_size INTEGER NOT NULL DEFAULT 0)",
"CREATE INDEX IF NOT EXISTS team_entries_case ON team_entries(case_id)",
"CREATE TABLE IF NOT EXISTS team_file_parts (entry_id TEXT NOT NULL REFERENCES team_entries(id) ON DELETE CASCADE, part INTEGER NOT NULL, cipher TEXT NOT NULL, PRIMARY KEY(entry_id,part))",
"CREATE TRIGGER IF NOT EXISTS team_file_quota BEFORE UPDATE OF byte_size ON team_entries WHEN NEW.byte_size>OLD.byte_size AND (SELECT COALESCE(SUM(byte_size),0) FROM team_entries)+NEW.byte_size-OLD.byte_size>104857600 BEGIN SELECT RAISE(ABORT,'team_file_quota'); END"
];
const MAX=5*1024*1024+28, MAX_ENCODED=Math.ceil(MAX/3)*4, PART=524288;
function json(d,status=200){return new Response(JSON.stringify(d),{status,headers:{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store'}})}
function fail(status,msg){throw Object.assign(new Error(msg),{status})}
const id=v=>typeof v==='string'&&/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(v);
const enc=(v,max=200000)=>typeof v==='string'&&v.length>=40&&v.length<=max&&v.length%4===0&&/^[A-Za-z0-9+/]+={0,2}$/.test(v);
const wrap=v=>enc(v,344)&&v.length===344;
async function body(req){const raw=await req.text();if(raw.length>220000)fail(413,'Oplysningerne er for store.');try{return JSON.parse(raw)}catch{fail(400,'Ugyldige oplysninger.')}}
const one=(db,q,...a)=>db.prepare(q).bind(...a).first(), run=(db,q,...a)=>db.prepare(q).bind(...a).run();
const all=async(db,q,...a)=>(await db.prepare(q).bind(...a).all()).results;
export async function teamVault(req,env,u){
 const db=env.CASE_DB, auth=env.DB, method=req.method,p=new URL(req.url).pathname.replace(/\/$/,'').slice('/api/team-vault/'.length);
 if(!db||!auth)return json({error:'Sagsarkivet er ikke tilsluttet.'},503);
 try{
 await db.batch(schema.map(q=>db.prepare(q)));
 const self=await one(db,'SELECT * FROM team_keys WHERE user_id=?',u.id);
 const chief=await one(auth,"SELECT id FROM users WHERE role='owner' AND active=1");
 const chiefKey=chief&&await one(db,'SELECT public_key FROM team_keys WHERE user_id=?',chief.id);
 if(p==='config'&&method==='GET')return json({config:self||null,ownerReady:!!chiefKey,maxFile:5*1024*1024});
 if(p==='config'&&method==='POST'){
  if(self)fail(409,'Du har allerede en arkivnøgle.');const d=await body(req);
  if(!/^[A-Za-z0-9+/]{22}==$/.test(d.salt||'')||!enc(d.public_key,1024)||!enc(d.private_key,8192))fail(400,'Ugyldig nøgleopsætning.');
  // The key pair is produced in the browser. The private key remains encrypted.
  await run(db,'INSERT INTO team_keys(user_id,salt,public_key,private_key) VALUES(?,?,?,?)',u.id,d.salt,d.public_key,d.private_key);return json({ok:true},201);
 }
 if(!self)fail(409,'Opret din egen arkivkode først.');
 if(!chiefKey)fail(409,'Chefredaktøren skal aktivere det fælles sagsarkiv først.');
 const now=new Date().toISOString();
 if(p==='directory'&&method==='GET'){
  const users=await all(auth,'SELECT id,name,username,role FROM users WHERE active=1 ORDER BY name');
  const keys=await all(db,'SELECT user_id,public_key FROM team_keys');
  return json(users.map(x=>({...x,public_key:keys.find(k=>k.user_id===x.id)?.public_key||null})));
 }
 if(p==='cases'&&method==='GET')return json(await all(db,'SELECT c.*,a.wrapped FROM team_cases c JOIN team_access a ON a.case_id=c.id AND a.user_id=? ORDER BY c.created_at DESC LIMIT 2000',u.id));
 if(p==='cases'&&method==='POST'){
  const d=await body(req);if(!id(d.id)||!id(d.person_id)||!enc(d.encrypted)||!wrap(d.selfWrapped)||!wrap(d.ownerWrapped))fail(400,'Ugyldig sag.');
  const existing=await one(db,'SELECT id FROM team_cases WHERE person_id=? LIMIT 1',d.person_id);
  if(existing&&!await one(db,"SELECT c.id FROM team_cases c JOIN team_access a ON a.case_id=c.id AND a.user_id=? WHERE c.person_id=? AND (c.creator=? OR ?='owner') LIMIT 1",u.id,d.person_id,u.id,u.role))fail(404,'Personen findes ikke.');
  const stmts=[db.prepare('INSERT INTO team_cases(id,person_id,creator,encrypted,created_at) VALUES(?,?,?,?,?)').bind(d.id,d.person_id,u.id,d.encrypted,now),db.prepare('INSERT INTO team_access(case_id,user_id,wrapped) VALUES(?,?,?)').bind(d.id,u.id,d.selfWrapped)];
  if(chief.id!==u.id)stmts.push(db.prepare('INSERT INTO team_access(case_id,user_id,wrapped) VALUES(?,?,?)').bind(d.id,chief.id,d.ownerWrapped));
  await db.batch(stmts);return json({ok:true},201);
 }
 const m=p.match(/^cases\/([a-f0-9-]+)(?:\/(.*))?$/);if(!m||!id(m[1]))fail(404,'Ikke fundet.');
 const cid=m[1], sub=m[2]||'', c=await one(db,'SELECT c.* FROM team_cases c JOIN team_access a ON a.case_id=c.id AND a.user_id=? WHERE c.id=?',u.id,cid);
 if(!c)fail(404,'Sagen findes ikke.');
 const manage=c.creator===u.id||u.role==='owner';
 if(sub==='access'&&method==='GET'){
  if(!manage)fail(403,'Kun sagens opretter og chefredaktøren kan administrere adgang.');
  const members=await all(db,'SELECT user_id FROM team_access WHERE case_id=?',cid);
  return json(members.map(x=>x.user_id));
 }
 if(sub==='access'&&method==='POST'){
  if(!manage)fail(403,'Kun sagens opretter og chefredaktøren kan tilføje medarbejdere.');
  const d=await body(req);if(!id(d.user_id)||!wrap(d.wrapped))fail(400,'Ugyldig adgang.');
  const target=await one(auth,'SELECT id FROM users WHERE id=? AND active=1',d.user_id);
  if(!target||!await one(db,'SELECT user_id FROM team_keys WHERE user_id=?',d.user_id))fail(400,'Medarbejderen har ikke aktiveret sit arkiv.');
  await run(db,'INSERT INTO team_access(case_id,user_id,wrapped) VALUES(?,?,?) ON CONFLICT(case_id,user_id) DO NOTHING',cid,d.user_id,d.wrapped);return json({ok:true},201);
 }
 let a=sub.match(/^access\/([a-f0-9-]+)$/);
 if(a&&method==='DELETE'){
  if(!manage)fail(403,'Du kan ikke ændre sagens adgang.');if(a[1]===c.creator||a[1]===chief.id)fail(400,'Sagens opretter og chefredaktør kan ikke fjernes.');
  await run(db,'DELETE FROM team_access WHERE case_id=? AND user_id=?',cid,a[1]);return json({ok:true});
 }
 if(sub==='entries'&&method==='GET')return json(await all(db,'SELECT * FROM team_entries WHERE case_id=? ORDER BY created_at DESC',cid));
 if(sub==='entries'&&method==='POST'){
  const d=await body(req);if(!id(d.id)||!enc(d.encrypted))fail(400,'Ugyldigt materiale.');
  await run(db,'INSERT INTO team_entries(id,case_id,creator,encrypted,created_at) VALUES(?,?,?,?,?)',d.id,cid,u.id,d.encrypted,now);return json({ok:true},201);
 }
 a=sub.match(/^entries\/([a-f0-9-]+)(?:\/(file))?$/);
 if(a&&id(a[1])){
  const entry=await one(db,'SELECT * FROM team_entries WHERE case_id=? AND id=?',cid,a[1]);if(!entry)fail(404,'Materialet findes ikke.');
  if(a[2]==='file'&&method==='PUT'){
   if(entry.creator!==u.id)fail(403,'Kun materialets opretter kan vedhæfte filen.');if(entry.has_file)fail(409,'Filen er allerede arkiveret.');
   const len=Number(req.headers.get('Content-Length'));if(!Number.isInteger(len)||len<40||len>MAX_ENCODED)fail(413,'Filen må højst fylde 5 MB.');
   const payload=await req.text();if(payload.length!==len||!enc(payload,MAX_ENCODED))fail(400,'Ugyldigt krypteret bilag.');
   const bytes=payload.length/4*3-(payload.endsWith('==')?2:payload.endsWith('=')?1:0);if(bytes<28||bytes>MAX)fail(413,'Filen må højst fylde 5 MB.');
   const stmts=[];for(let i=0;i<payload.length;i+=PART)stmts.push(db.prepare('INSERT INTO team_file_parts(entry_id,part,cipher) VALUES(?,?,?)').bind(entry.id,i/PART,payload.slice(i,i+PART)));
   stmts.push(db.prepare('UPDATE team_entries SET has_file=1,byte_size=? WHERE id=? AND case_id=?').bind(bytes,entry.id,cid));
   try{await db.batch(stmts)}catch(e){if(String(e.message).includes('team_file_quota'))fail(413,'Medarbejderarkivets lagergrænse på 100 MB er nået.');throw e}
   return json({ok:true});
  }
  if(a[2]==='file'&&method==='GET'){
   if(!entry.has_file)fail(404,'Filen findes ikke.');
   const parts=await all(db,'SELECT part,cipher FROM team_file_parts WHERE entry_id=? ORDER BY part',entry.id);
   const payload=parts.map((x,i)=>{if(x.part!==i)fail(500,'Bilaget er ufuldstændigt.');return x.cipher}).join('');
   if(payload.length!==Math.ceil(entry.byte_size/3)*4)fail(500,'Bilaget er ufuldstændigt.');
   return new Response(payload,{headers:{'Content-Type':'text/plain; charset=us-ascii','Cache-Control':'no-store','Content-Disposition':'attachment','X-Content-Type-Options':'nosniff'}});
  }
  if(!a[2]&&method==='DELETE'){
   if(!manage&&entry.creator!==u.id)fail(403,'Du kan kun slette dit eget materiale.');
   await db.batch([db.prepare('DELETE FROM team_file_parts WHERE entry_id=?').bind(entry.id),db.prepare('DELETE FROM team_entries WHERE id=? AND case_id=?').bind(entry.id,cid)]);return json({ok:true});
  }
 }
 return json({error:'Ikke fundet.'},404);
 }catch(e){return json({error:e.status?e.message:'Sagsarkivet kunne ikke fuldføre handlingen.'},e.status||500)}
}
