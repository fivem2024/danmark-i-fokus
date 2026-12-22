import {teamVault} from "./team-vault.js";
import {caseVault} from "./case-vault.js";
// Danmark i Fokus editorial backend. Requires D1 binding DB and secret OWNER_SETUP_CODE.
const FRONTENDS = new Set(["https://fivem2024.github.io", "https://danmarkifokus.dk", "https://www.danmarkifokus.dk"]);
const MAX_PASSWORD = 128;
const enc = new TextEncoder();
const fields = "id,title,summary,body,category,region,image,credit,author,status,created_at AS createdAt,updated_at AS updatedAt,published_at AS publishedAt";
const categories = ["Danmark","Krimi","Politik","Trafik","Sport","Kultur","Vejret"];
const regions = ["Hele Danmark","Hovedstaden","Sjælland","Fyn","Sydjylland","Midtjylland","Nordjylland","Bornholm"];
function b64(bytes){ return btoa(String.fromCharCode(...new Uint8Array(bytes))); }
function unb64(s){ return Uint8Array.from(atob(s),x=>x.charCodeAt(0)); }
function random(n=32){return b64(crypto.getRandomValues(new Uint8Array(n))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=/g,"");}
async function digest(s){return b64(await crypto.subtle.digest("SHA-256",enc.encode(s)));}
function equal(a,b){if(typeof a!=="string"||typeof b!=="string"||a.length!==b.length)return false;let d=0;for(let i=0;i<a.length;i++)d|=a.charCodeAt(i)^b.charCodeAt(i);return d===0;}
async function passwordHash(password,salt,pepper){const key=await crypto.subtle.importKey("raw",enc.encode(password+"\0"+pepper),"PBKDF2",false,["deriveBits"]);return b64(await crypto.subtle.deriveBits({name:"PBKDF2",salt:unb64(salt),iterations:100000,hash:"SHA-256"},key,256));}
function validatePassword(p){return typeof p==="string"&&p.length>=12&&p.length<=MAX_PASSWORD;}
const clean=(v,n)=>typeof v==="string"?v.trim().slice(0,n):"";
const nameKey=s=>clean(s,40).toLowerCase();
const userShape=u=>({id:u.id,username:u.username,name:u.name,role:u.role,active:!!u.active});
class HttpError extends Error{constructor(status,msg){super(msg);this.status=status;}}
function requireOk(condition,status,message){if(!condition)throw new HttpError(status,message);}
function json(data,status=200){return new Response(JSON.stringify(data),{status,headers:{"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store"}});}
async function body(req){const text=await req.text();requireOk(text.length<1_500_000,413,"Filen er for stor.");try{return JSON.parse(text)}catch{throw new HttpError(400,"Ugyldige oplysninger.")}}
async function rate(db,id,max=8,period=900){
 const now=Math.floor(Date.now()/1000);
 const row=await db.prepare("INSERT INTO attempts(id,attempts,expires_at) VALUES(?,1,?) ON CONFLICT(id) DO UPDATE SET attempts=CASE WHEN expires_at<=? THEN 1 ELSE attempts+1 END, expires_at=CASE WHEN expires_at<=? THEN ? ELSE expires_at END RETURNING attempts").bind(id,now+period,now,now,now+period).first();
 requireOk(row.attempts<=max,429,"For mange forsøg. Prøv igen om 15 minutter.");
}
async function session(req,db){
 const token=req.headers.get("Authorization")?.match(/^Bearer ([A-Za-z0-9_-]{43})$/)?.[1];
 if(!token)throw new HttpError(401,"Log ind for at fortsætte.");
 const row=await db.prepare("SELECT u.* FROM sessions s JOIN users u ON s.user_id=u.id WHERE s.token_hash=? AND s.expires_at>? AND u.active=1").bind(await digest(token),Date.now()).first();
 if(!row)throw new HttpError(401,"Din session er udløbet. Log ind igen.");
 return {...row,token};
}
async function makeSession(db,u){const token=random();await db.prepare("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)").bind(await digest(token),u.id,Date.now()+8*3600*1000).run();return {user:userShape(u),token};}
async function createUser(db,env,d,role){
 const username=nameKey(d.username),name=clean(d.name,100);
 requireOk(/^[a-z0-9._-]{3,40}$/.test(username),400,"Brugernavnet skal være 3–40 tegn (a-z, tal, punktum, bindestreg eller underscore).");
 requireOk(name&&validatePassword(d.password),400,"Angiv navn og en adgangskode på mindst 12 tegn.");
 const salt=b64(crypto.getRandomValues(new Uint8Array(16)));
 const hash=await passwordHash(d.password,salt,env.PASSWORD_PEPPER);
 const u={id:crypto.randomUUID(),username,name,role,active:1};
 try{await db.prepare("INSERT INTO users(id,username,name,role,salt,password_hash,active,created_at) VALUES(?,?,?,?,?,?,1,?)").bind(u.id,username,name,role,salt,hash,new Date().toISOString()).run()}catch(e){if(String(e).includes("UNIQUE"))throw new HttpError(409,"Kontoen findes allerede.");throw e}
 return u;
}
async function route(req,env){
 const db=env.DB,url=new URL(req.url),p=url.pathname.replace(/\/$/,"")||"/",method=req.method,ip=req.headers.get("CF-Connecting-IP")||"unknown";
 if(method==="GET"&&p==="/")return json({service:"Danmark i Fokus",status:"online"});
 requireOk(db,503,"Databasen er ikke tilsluttet.");
 if(method==="GET"&&p==="/api/articles"){const result=await db.prepare("SELECT "+fields+" FROM articles WHERE status='published' ORDER BY published_at DESC LIMIT 500").all();return json(result.results)}
 if(method==="GET"&&p==="/api/setup-status"){const owner=await db.prepare("SELECT id FROM users WHERE role='owner'").first();return json({configured:!!owner})}
 // Public portraits are only served for an actually published article.
 if(method==="GET"&&/^\/api\/article-avatar\/[a-zA-Z0-9_-]{1,64}$/.test(p)){
  const id=p.split("/").pop();
  let pic;try{pic=await db.prepare("SELECT pr.data FROM author_profiles pr JOIN articles a ON a.user_id=pr.user_id WHERE a.id=? AND a.status='published' LIMIT 1").bind(id).first()}catch(e){if(!String(e).includes("no such table"))throw e;}
  requireOk(pic,404,"Intet profilbillede.");return new Response(unb64(pic.data),{headers:{"Content-Type":"image/jpeg","Cache-Control":"no-store","X-Content-Type-Options":"nosniff"}});
 }
 if(method==="GET"&&/^\/api\/images\/[a-f0-9-]+$/.test(p)){
 const id=p.split("/").pop();
 let permitted=await db.prepare("SELECT i.data FROM images i JOIN articles a ON a.image=? WHERE i.id=? AND a.status='published' LIMIT 1").bind(url.origin+"/api/images/"+id,id).first();
 if(!permitted){const u=await session(req,db);permitted=await db.prepare("SELECT data FROM images WHERE id=? AND (user_id=? OR ?='owner')").bind(id,u.id,u.role).first()}
 requireOk(permitted,404,"Billedet findes ikke.");return new Response(unb64(permitted.data),{headers:{"Content-Type":"image/jpeg","Cache-Control":"no-store","X-Content-Type-Options":"nosniff"}});
 }
 requireOk(typeof env.PASSWORD_PEPPER==="string"&&env.PASSWORD_PEPPER.length>=32,503,"Serverens sikkerhedsopsætning mangler.");
 if(method==="POST"&&p==="/api/setup"){
 await rate(db,"setup:"+await digest(ip),5);
 const d=await body(req);
 requireOk(!await db.prepare("SELECT id FROM users WHERE role='owner'").first(),403,"Ejeren er allerede oprettet.");
 requireOk(typeof env.OWNER_SETUP_CODE==="string"&&env.OWNER_SETUP_CODE.length>=24&&equal(await digest(String(d.code||"")),await digest(env.OWNER_SETUP_CODE)),403,"Forkert opsætningskode.");
 const u=await createUser(db,env,d,"owner");return json(await makeSession(db,u),201);
 }
 if(method==="POST"&&p==="/api/login"){
 const d=await body(req),username=nameKey(d.username);await rate(db,"ip:"+await digest(ip),30);await rate(db,"user:"+await digest(username),8);
 requireOk(validatePassword(d.password),401,"Forkert brugernavn eller adgangskode.");
 const u=await db.prepare("SELECT * FROM users WHERE username=?").bind(username).first();
 const verify=await passwordHash(d.password,u?.salt||b64(new Uint8Array(16)),env.PASSWORD_PEPPER);
 requireOk(u&&u.active&&equal(verify,u.password_hash),401,"Forkert brugernavn eller adgangskode.");
 await db.prepare("DELETE FROM attempts WHERE id=?").bind("user:"+await digest(username)).run();await db.prepare("DELETE FROM sessions WHERE expires_at<=?").bind(Date.now()).run();return json(await makeSession(db,u));
 }
 const u=await session(req,db);
 if(p.startsWith("/api/team-vault/"))return teamVault(req,env,u);
 if(p.startsWith("/api/vault/"))return caseVault(req,env,u);
 if(p==="/api/profile"&&["GET","POST","DELETE"].includes(method)){
  await db.prepare("CREATE TABLE IF NOT EXISTS author_profiles (user_id TEXT PRIMARY KEY REFERENCES users(id),data TEXT NOT NULL,updated_at TEXT NOT NULL)").run();
  if(method==="GET"){const row=await db.prepare("SELECT data FROM author_profiles WHERE user_id=?").bind(u.id).first();return json({image:row?"data:image/jpeg;base64,"+row.data:""});}
  if(method==="DELETE"){await db.prepare("DELETE FROM author_profiles WHERE user_id=?").bind(u.id).run();return json({image:""});}
  const d=await body(req);
  requireOk(typeof d.data==="string"&&/^data:image\/jpeg;base64,[A-Za-z0-9+/]+={0,2}$/.test(d.data)&&d.data.length<=200000,400,"Vælg et gyldigt profilbillede under 145 KB.");
  const data=d.data.split(",")[1];let bytes;try{bytes=unb64(data)}catch{throw new HttpError(400,"Ugyldigt billede.");}
  requireOk(bytes.length>=4&&bytes[0]===255&&bytes[1]===216&&bytes[2]===255&&bytes[bytes.length-2]===255&&bytes[bytes.length-1]===217,400,"Ugyldigt JPEG-billede.");
  await db.prepare("INSERT INTO author_profiles(user_id,data,updated_at) VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE SET data=excluded.data,updated_at=excluded.updated_at").bind(u.id,data,new Date().toISOString()).run();
  return json({image:"data:image/jpeg;base64,"+data});
 }
 if(method==="GET"&&p==="/api/me")return json(userShape(u));
 if(method==="POST"&&p==="/api/logout"){await db.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await digest(u.token)).run();return json({ok:true})}
 if(method==="GET"&&p==="/api/staff"){requireOk(u.role==="owner",403,"Kun ejeren kan administrere medarbejdere.");const rows=await db.prepare("SELECT id,username,name,role,active,created_at FROM users ORDER BY role DESC,name").all();return json(rows.results.map(userShape))}
 if(method==="POST"&&p==="/api/staff"){requireOk(u.role==="owner",403,"Kun ejeren kan oprette medarbejdere.");return json(userShape(await createUser(db,env,await body(req),"editor")),201)}
 if(method==="PATCH"&&p.startsWith("/api/staff/")){
 requireOk(u.role==="owner",403,"Kun ejeren kan administrere medarbejdere.");const id=p.split("/").pop(),d=await body(req);
 const target=await db.prepare("SELECT * FROM users WHERE id=? AND role='editor'").bind(id).first();requireOk(target,404,"Medarbejderen findes ikke.");
 if(typeof d.active==="boolean"){await db.prepare("UPDATE users SET active=? WHERE id=?").bind(d.active?1:0,id).run();if(!d.active)await db.prepare("DELETE FROM sessions WHERE user_id=?").bind(id).run();}
 if(d.password!==undefined){requireOk(validatePassword(d.password),400,"Adgangskoden skal have mindst 12 tegn.");const salt=b64(crypto.getRandomValues(new Uint8Array(16)));const hash=await passwordHash(d.password,salt,env.PASSWORD_PEPPER);await db.batch([db.prepare("UPDATE users SET password_hash=?,salt=? WHERE id=?").bind(hash,salt,id),db.prepare("DELETE FROM sessions WHERE user_id=?").bind(id)]);}
 return json({ok:true});
 }
 if(method==="POST"&&p==="/api/password"){const d=await body(req);requireOk(validatePassword(d.current)&&validatePassword(d.password),400,"Brug en adgangskode på mindst 12 tegn.");requireOk(equal(await passwordHash(d.current,u.salt,env.PASSWORD_PEPPER),u.password_hash),403,"Nuværende adgangskode er forkert.");const salt=b64(crypto.getRandomValues(new Uint8Array(16))),hash=await passwordHash(d.password,salt,env.PASSWORD_PEPPER);await db.batch([db.prepare("UPDATE users SET password_hash=?,salt=? WHERE id=?").bind(hash,salt,u.id),db.prepare("DELETE FROM sessions WHERE user_id=?").bind(u.id)]);return json({ok:true})}
 if(method==="GET"&&p==="/api/editor/articles"){const rows=u.role==="owner"?await db.prepare("SELECT "+fields+" FROM articles ORDER BY updated_at DESC LIMIT 500").all():await db.prepare("SELECT "+fields+" FROM articles WHERE user_id=? ORDER BY updated_at DESC LIMIT 500").bind(u.id).all();return json(rows.results)}
 if(method==="POST"&&p==="/api/editor/articles"){
 const d=await body(req),id=clean(d.id,64)||crypto.randomUUID(),old=await db.prepare("SELECT * FROM articles WHERE id=?").bind(id).first();requireOk(!old||old.user_id===u.id||u.role==="owner",403,"Du kan kun redigere dine egne artikler.");
 const title=clean(d.title,220),summary=clean(d.summary,500),articleBody=clean(d.body,45000),status=d.status==="published"?"published":"draft",category=categories.includes(d.category)?d.category:"Danmark",region=regions.includes(d.region)?d.region:"Hele Danmark";
 requireOk(title&&(status==="draft"||summary&&articleBody),400,"Tilføj overskrift, manchet og artikeltekst.");
 let image=clean(d.image,1000);if(image)requireOk(image.startsWith("https://"),400,"Ugyldig billedadresse.");
 if(image.startsWith(url.origin+"/api/images/")){const imageId=image.split("/").pop();const pic=await db.prepare("SELECT user_id FROM images WHERE id=?").bind(imageId).first();requireOk(pic&&(pic.user_id===u.id||u.role==="owner"||old?.image===image),403,"Billedet er ikke tilgængeligt.");}
 const now=new Date().toISOString(),v=[id,old?.user_id||u.id,title,summary,articleBody,category,region,image,clean(d.credit,200),old?.author||u.name,status,old?.created_at||now,now,status==="published"?(old?.published_at||now):""];
 await db.prepare("INSERT INTO articles(id,user_id,title,summary,body,category,region,image,credit,author,status,created_at,updated_at,published_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO UPDATE SET title=excluded.title,summary=excluded.summary,body=excluded.body,category=excluded.category,region=excluded.region,image=excluded.image,credit=excluded.credit,status=excluded.status,updated_at=excluded.updated_at,published_at=excluded.published_at").bind(...v).run();return json(await db.prepare("SELECT "+fields+" FROM articles WHERE id=?").bind(id).first());
 }
 if(method==="DELETE"&&p.startsWith("/api/editor/articles/")){const id=p.split("/").pop();const old=await db.prepare("SELECT user_id FROM articles WHERE id=?").bind(id).first();requireOk(old&&(u.role==="owner"||old.user_id===u.id),403,"Du kan kun fjerne dine egne artikler.");await db.prepare("DELETE FROM articles WHERE id=?").bind(id).run();return json({ok:true})}
 if(method==="POST"&&p==="/api/editor/images"){const d=await body(req);requireOk(typeof d.data==="string"&&/^data:image\/jpeg;base64,[A-Za-z0-9+/=]+$/.test(d.data)&&d.data.length<1_000_000,400,"Vælg et JPEG-billede under 750 KB.");const data=d.data.split(",")[1],bytes=unb64(data);requireOk(bytes[0]===255&&bytes[1]===216&&bytes[2]===255,400,"Ugyldigt JPEG-billede.");const id=crypto.randomUUID();await db.prepare("INSERT INTO images(id,user_id,data,created_at) VALUES(?,?,?,?)").bind(id,u.id,data,new Date().toISOString()).run();return json({url:url.origin+"/api/images/"+id})}
 return json({error:"Ikke fundet."},404);
}
export default {async fetch(req,env){
 const origin=req.headers.get("Origin");const allowed=origin!==null&&FRONTENDS.has(origin);const headers={...(allowed?{"Access-Control-Allow-Origin":origin}:{}),"Access-Control-Allow-Methods":"GET,POST,PUT,PATCH,DELETE,OPTIONS","Access-Control-Allow-Headers":"Content-Type,Authorization","Access-Control-Max-Age":"600","Vary":"Origin","X-Content-Type-Options":"nosniff","Referrer-Policy":"no-referrer"};
 if(origin!==null&&!allowed)return new Response("Forbidden",{status:403,headers});
 if(req.method==="OPTIONS")return new Response(null,{status:204,headers});
 try{const response=await route(req,env);for(const [k,v] of Object.entries(headers))response.headers.set(k,v);return response}catch(e){const response=json({error:e instanceof HttpError?e.message:"En serverfejl opstod. Prøv igen senere."},e.status||500);for(const [k,v] of Object.entries(headers))response.headers.set(k,v);return response}
}};
