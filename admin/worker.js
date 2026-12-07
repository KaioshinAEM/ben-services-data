/* Ben Services — admin du contenu (Cloudflare Worker, un seul fichier)
 *
 * Routes : /admin (page), /api/login, /api/logout, /api/me, /api/content (GET, PUT)
 * Secrets  : GITHUB_TOKEN, SESSION_SECRET, PASS_SUPER, PASS_ADMIN
 * Variables: GITHUB_REPO ("KaioshinAEM/ben-services-data"), GITHUB_BRANCH ("main")
 * KV (facultatif mais recommandé) : LOGIN — limite les tentatives de connexion
 *
 * Rôles :
 *  - super : modifie tout le contenu (y compris numéro WhatsApp, réseaux, note des tarifs)
 *  - admin : modifie téléphone affiché, horaires, prix/noms/quartiers des zones existantes, gaz, enseignes
 * Le serveur applique ces droits lui-même : l'interface ne fait que les afficher.
 */

const FILE = "content.json";
const SESSION_SECONDS = 12 * 3600;
const MAX_FAILS = 5, FAIL_WINDOW = 900;
const enc = new TextEncoder(), dec = new TextDecoder();

export default {
  async fetch(req, env) {
    try { return await route(req, env); }
    catch (e) { return json({ error: "Erreur interne. Réessayez dans un instant." }, 500); }
  },
};

/* ---------- Routage ---------- */
async function route(req, env) {
  const url = new URL(req.url), path = url.pathname;
  if (path === "/" ) return Response.redirect(url.origin + "/admin", 302);
  if (path === "/admin" && req.method === "GET") return page();
  if (!path.startsWith("/api/")) return json({ error: "Introuvable" }, 404);

  if (req.method !== "GET") {                       // protection CSRF : même origine + en-tête maison
    const o = req.headers.get("Origin");
    if ((o && o !== url.origin) || req.headers.get("X-Admin") !== "1") return json({ error: "Requête refusée" }, 403);
  }

  if (path === "/api/login" && req.method === "POST") return login(req, env);
  if (path === "/api/logout" && req.method === "POST") return json({ ok: true }, 200, { "Set-Cookie": cookie("", 0) });

  const role = await sessionRole(req, env);
  if (!role) return json({ error: "Non connecté" }, 401);
  if (path === "/api/me" && req.method === "GET") return json({ role });
  if (path === "/api/content" && req.method === "GET") return getContent(env);
  if (path === "/api/content" && req.method === "PUT") return putContent(req, env, role);
  return json({ error: "Introuvable" }, 404);
}

/* ---------- Connexion et session ---------- */
async function login(req, env) {
  const ip = req.headers.get("CF-Connecting-IP") || "inconnue";
  const kvKey = "fail:" + ip;
  if (env.LOGIN) {
    const n = parseInt((await env.LOGIN.get(kvKey)) || "0", 10);
    if (n >= MAX_FAILS) return json({ error: "Trop de tentatives. Réessayez dans 15 minutes." }, 429);
  }
  let body; try { body = await req.json(); } catch { return json({ error: "Requête invalide" }, 400); }
  const pw = typeof body.password === "string" ? body.password : "";
  const isSuper = await same(pw, env.PASS_SUPER || "\u0000no"), isAdmin = await same(pw, env.PASS_ADMIN || "\u0000no");
  const role = isSuper ? "super" : isAdmin ? "admin" : null;
  if (!role || !pw) {
    if (env.LOGIN) {
      const n = parseInt((await env.LOGIN.get(kvKey)) || "0", 10);
      await env.LOGIN.put(kvKey, String(n + 1), { expirationTtl: FAIL_WINDOW });
    }
    return json({ error: "Mot de passe incorrect." }, 401);
  }
  if (env.LOGIN) await env.LOGIN.delete(kvKey);
  const token = await sign({ r: role, e: Math.floor(Date.now() / 1000) + SESSION_SECONDS }, env.SESSION_SECRET);
  return json({ role }, 200, { "Set-Cookie": cookie(token, SESSION_SECONDS) });
}
function cookie(v, maxAge) { return "bs_admin=" + v + "; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=" + maxAge; }
async function sessionRole(req, env) {
  const m = /(?:^|;\s*)bs_admin=([^;]+)/.exec(req.headers.get("Cookie") || "");
  if (!m || !env.SESSION_SECRET) return null;
  const p = await verify(m[1], env.SESSION_SECRET);
  return p && (p.r === "super" || p.r === "admin") && p.e > Date.now() / 1000 ? p.r : null;
}
const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const unb64u = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
async function hmacKey(secret) { return crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]); }
async function sign(payload, secret) {
  const data = b64u(enc.encode(JSON.stringify(payload)));
  return data + "." + b64u(await crypto.subtle.sign("HMAC", await hmacKey(secret), enc.encode(data)));
}
async function verify(token, secret) {
  const [data, sig] = token.split(".");
  if (!data || !sig) return null;
  try {
    const ok = await crypto.subtle.verify("HMAC", await hmacKey(secret), unb64u(sig), enc.encode(data));
    return ok ? JSON.parse(dec.decode(unb64u(data))) : null;
  } catch { return null; }
}
async function same(a, b) {                          // comparaison à temps constant (via HMAC des deux côtés)
  const k = await hmacKey("compare");
  const [x, y] = await Promise.all([crypto.subtle.sign("HMAC", k, enc.encode(a)), crypto.subtle.sign("HMAC", k, enc.encode(b))]);
  const A = new Uint8Array(x), B = new Uint8Array(y); let d = 0;
  for (let i = 0; i < A.length; i++) d |= A[i] ^ B[i];
  return d === 0;
}

/* ---------- GitHub ---------- */
function gh(env, path, init = {}) {
  return fetch("https://api.github.com/repos/" + env.GITHUB_REPO + "/contents/" + path, {
    ...init,
    headers: {
      Authorization: "Bearer " + env.GITHUB_TOKEN, Accept: "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "ben-services-admin", "Content-Type": "application/json",
    },
  });
}
const toB64 = (s) => { const b = enc.encode(s); let r = ""; for (let i = 0; i < b.length; i += 0x8000) r += String.fromCharCode(...b.subarray(i, i + 0x8000)); return btoa(r); };
const fromB64 = (s) => dec.decode(Uint8Array.from(atob(s.replace(/\s/g, "")), (c) => c.charCodeAt(0)));
async function readFile(env) {
  const r = await gh(env, FILE + "?ref=" + encodeURIComponent(env.GITHUB_BRANCH || "main"));
  if (!r.ok) throw new Error("github " + r.status);
  const j = await r.json();
  return { content: JSON.parse(fromB64(j.content)), sha: j.sha };
}
async function getContent(env) {
  try { return json(await readFile(env)); } catch { return json({ error: "Impossible de lire le contenu pour le moment." }, 502); }
}

/* ---------- Écriture avec droits par rôle ---------- */
async function putContent(req, env, role) {
  let body; try { body = await req.json(); } catch { return json({ error: "Requête invalide" }, 400); }
  if (!body || typeof body.sha !== "string" || !body.content || typeof body.content !== "object") return json({ error: "Requête invalide" }, 400);
  let current;
  try { current = (await readFile(env)).content; } catch { return json({ error: "Impossible de lire le contenu actuel." }, 502); }

  let next = role === "super" ? body.content : mergeAdmin(current, body.content);
  const err = validate(next);
  if (err) return json({ error: err }, 422);
  next = clean(next);
  const changed = ["company", "zones", "zonesNote", "gas", "stores"].filter((k) => JSON.stringify(current[k]) !== JSON.stringify(next[k]));
  if (!changed.length) return json({ ok: true, unchanged: true, sha: body.sha });
  next.updated = new Date().toISOString().slice(0, 10);

  const r = await gh(env, FILE, {
    method: "PUT",
    body: JSON.stringify({
      message: "Contenu modifié (" + role + ") : " + changed.join(", "),
      content: toB64(JSON.stringify(next, null, 2) + "\n"), sha: body.sha, branch: env.GITHUB_BRANCH || "main",
    }),
  });
  if (r.status === 409 || r.status === 422) return json({ error: "Le contenu a été modifié ailleurs entre-temps. Rechargez la page, puis refaites votre modification." }, 409);
  if (!r.ok) return json({ error: "L'enregistrement a échoué. Rien n'a été modifié." }, 502);
  const j = await r.json();
  return json({ ok: true, sha: j.content && j.content.sha, changed });
}

function mergeAdmin(cur, inc) {
  const out = JSON.parse(JSON.stringify(cur)), c = (inc && inc.company) || {};
  out.company.phoneDisplay = c.phoneDisplay; out.company.phoneTel = c.phoneTel; out.company.hours = c.hours;
  if (Array.isArray(inc.zones)) out.zones.forEach((z) => {
    const n = inc.zones.find((x) => x && x.id === z.id);
    if (n) { z.price = n.price; z.title = n.title; z.places = n.places; }
  });
  out.gas = inc.gas; out.stores = inc.stores;
  return out;
}

/* ---------- Validation (mêmes règles que le site, en plus strict) ---------- */
const str = (s, max) => typeof s === "string" && s.trim() !== "" && s.length <= max && !/[<>\u0000-\u001f]/.test(s);
const int = (n, min, max) => Number.isInteger(n) && n >= min && n <= max;
function validate(c) {
  if (!c || c.version !== 1) return "Format du contenu invalide (version).";
  const co = c.company;
  if (!co || !/^\d{8,15}$/.test(co.whatsapp || "")) return "Numéro WhatsApp invalide (chiffres seulement, avec l'indicatif).";
  if (!str(co.phoneDisplay, 30)) return "Téléphone affiché invalide.";
  if (!/^\+?\d{8,15}$/.test(co.phoneTel || "")) return "Téléphone pour l'appel invalide (ex. +242065040458).";
  if (!str(co.hours, 80)) return "Horaires invalides.";
  for (const k of ["tiktok", "facebook", "instagram"]) {
    const v = co.socials && co.socials[k];
    if (typeof v !== "string" || !(v === "" || /^https:\/\/[^\s<>"]{4,300}$/.test(v))) return "Lien " + k + " invalide (doit commencer par https://).";
  }
  if (!Array.isArray(c.zones) || c.zones.length < 1 || c.zones.length > 9) return "Zones invalides.";
  for (const z of c.zones) {
    if (!z || !int(z.id, 1, 99) || !/^t[1-9]$/.test(z.tag || "") || !str(z.sub, 30)) return "Zone invalide.";
    if (!int(z.price, 100, 100000)) return "Prix de la zone « " + (z.title || z.id) + " » invalide.";
    if (!str(z.title, 60)) return "Nom de zone invalide.";
    if (!Array.isArray(z.places) || z.places.length < 1 || z.places.length > 200 || !z.places.every((p) => str(p, 60))) return "Quartiers invalides dans la zone « " + z.title + " ».";
  }
  if (c.zonesNote !== undefined && !str(c.zonesNote, 700)) return "Note des tarifs invalide.";
  if (!Array.isArray(c.gas) || c.gas.length > 30) return "Liste du gaz invalide.";
  for (const g of c.gas) if (!g || !str(g.size, 20) || !int(g.price, 100, 1000000) || typeof g.active !== "boolean") return "Une bouteille de gaz est invalide (taille ou prix).";
  if (!Array.isArray(c.stores) || c.stores.length > 60) return "Liste des enseignes invalide.";
  for (const s of c.stores) if (!s || !str(s.name, 60) || (s.tagline !== "" && !str(s.tagline, 80)) || typeof s.active !== "boolean") return "Une enseigne est invalide (nom ou description).";
  return null;
}
function clean(c) {                                   // ne garde que les champs connus, texte nettoyé
  const t = (s) => String(s).replace(/\s+/g, " ").trim();
  return {
    version: 1, updated: c.updated,
    company: { whatsapp: c.company.whatsapp, phoneDisplay: t(c.company.phoneDisplay), phoneTel: c.company.phoneTel, hours: t(c.company.hours),
      socials: { tiktok: c.company.socials.tiktok, facebook: c.company.socials.facebook, instagram: c.company.socials.instagram } },
    zones: c.zones.map((z) => ({ id: z.id, price: z.price, tag: z.tag, title: t(z.title), sub: t(z.sub), places: z.places.map(t) })),
    zonesNote: c.zonesNote === undefined ? undefined : t(c.zonesNote),
    gas: c.gas.map((g) => ({ size: t(g.size), price: g.price, active: g.active })),
    stores: c.stores.map((s) => ({ name: t(s.name), tagline: t(s.tagline || ""), active: s.active })),
  };
}

/* ---------- Réponses ---------- */
function json(obj, status = 200, extra = {}) {
  return new Response(JSON.stringify(obj), { status, headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...extra } });
}
function page() {
  const nonce = b64u(crypto.getRandomValues(new Uint8Array(16)));
  const html = PAGE.replace(/__NONCE__/g, nonce);
  return new Response(html, { headers: {
    "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'none'; script-src 'nonce-" + nonce + "'; style-src 'nonce-" + nonce + "'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  } });
}

/* ---------- Page d'administration (mobile d'abord) ---------- */
const PAGE = String.raw`<!doctype html>
<html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow"><title>Ben Services — Administration</title>
<style nonce="__NONCE__">
:root{--o:#e8710a;--ink:#1d1d1f;--mut:#6b6b70;--line:#e3e3e6;--bg:#f6f5f2;--ok:#1a7f45;--ko:#c62828}
*{box-sizing:border-box}body{margin:0;font:16px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--ink)}
header{position:sticky;top:0;z-index:5;background:#fff;border-bottom:1px solid var(--line);padding:10px 16px;display:flex;align-items:center;gap:10px}
header b{flex:1}.pill{font-size:.75rem;background:#fff3e6;color:var(--o);border-radius:99px;padding:2px 10px}
main{max-width:720px;margin:0 auto;padding:16px 16px 120px}
nav{display:flex;gap:6px;overflow-x:auto;padding:12px 16px 0;max-width:720px;margin:0 auto}
nav button{flex:none;border:1px solid var(--line);background:#fff;border-radius:99px;padding:8px 14px;font:inherit;cursor:pointer}
nav button.on{background:var(--o);border-color:var(--o);color:#fff}
.card{background:#fff;border:1px solid var(--line);border-radius:14px;padding:14px;margin:12px 0}
label{display:block;font-size:.85rem;color:var(--mut);margin:10px 0 4px}
input[type=text],input[type=number],input[type=password],textarea{width:100%;font:inherit;padding:11px 12px;border:1px solid var(--line);border-radius:10px;background:#fff}
textarea{min-height:140px}input:focus,textarea:focus,button:focus-visible{outline:2px solid var(--o);outline-offset:1px}
.row{display:flex;gap:8px;align-items:center;margin:8px 0}.row>*{min-width:0}.row .g{flex:1}
.chk{display:flex;gap:6px;align-items:center;font-size:.9rem;white-space:nowrap}.chk input{width:20px;height:20px}
button.b{font:inherit;border:0;border-radius:10px;padding:11px 16px;background:var(--o);color:#fff;cursor:pointer}
button.l{font:inherit;border:1px solid var(--line);border-radius:10px;padding:9px 12px;background:#fff;cursor:pointer}
button.x{color:var(--ko)}h2{font-size:1.05rem;margin:4px 0 2px}.hint{color:var(--mut);font-size:.85rem;margin:2px 0 8px}
.bar{position:fixed;left:0;right:0;bottom:0;background:#fff;border-top:1px solid var(--line);padding:10px 16px;display:flex;gap:10px;align-items:center;justify-content:center}
.bar span{flex:1;max-width:520px;font-size:.9rem}.ok{color:var(--ok)}.ko{color:var(--ko)}.hide{display:none}
.login{max-width:380px;margin:12vh auto;padding:0 16px}
</style></head><body>
<div id="app"></div>
<script nonce="__NONCE__">
(function(){
var app=document.getElementById("app"),S={role:null,content:null,sha:null,dirty:false,tab:"infos",msg:null};
function el(t,a,k){var e=document.createElement(t);if(a)for(var x in a){if(x==="class")e.className=a[x];else if(x==="text")e.textContent=a[x];else e[x]=a[x];}(k||[]).forEach(function(c){if(c)e.appendChild(c)});return e}
function api(m,p,b){return fetch(p,{method:m,headers:{"X-Admin":"1","Content-Type":"application/json"},body:b?JSON.stringify(b):undefined,credentials:"same-origin"}).then(function(r){return r.json().catch(function(){return{}}).then(function(j){if(!r.ok){var e=new Error(j.error||"Erreur");e.status=r.status;throw e}return j})})}
function dirty(){S.dirty=true;S.msg=null;paintBar()}
function field(label,val,set,opt){opt=opt||{};var i=el("input",{type:opt.type||"text",value:val==null?"":val,inputMode:opt.mode||""});i.addEventListener("input",function(){set(opt.type==="number"?(i.value===""?NaN:Number(i.value)):i.value);dirty()});return el("div",null,[el("label",{text:label}),i])}
function loginView(err){app.innerHTML="";var pw=el("input",{type:"password",autocomplete:"current-password"}),m=el("p",{class:"ko",text:err||""});
 function go(){api("POST","/api/login",{password:pw.value}).then(load).catch(function(e){loginView(e.message)})}
 pw.addEventListener("keydown",function(e){if(e.key==="Enter")go()});
 app.appendChild(el("div",{class:"login"},[el("h1",{text:"Ben Services"}),el("p",{class:"hint",text:"Administration du contenu du site."}),el("label",{text:"Mot de passe"}),pw,m,el("div",{class:"row"},[el("button",{class:"b",text:"Se connecter",onclick:go})])]));pw.focus()}
function load(){return api("GET","/api/me").then(function(m){S.role=m.role;return api("GET","/api/content")}).then(function(c){S.content=c.content;S.sha=c.sha;S.dirty=false;S.msg=null;paint()}).catch(function(e){if(e.status===401)loginView();else{app.innerHTML="";app.appendChild(el("main",null,[el("p",{class:"ko",text:e.message}),el("button",{class:"b",text:"Réessayer",onclick:load})]))}})}
var TABS=[["infos","Infos"],["zones","Zones"],["gaz","Gaz"],["stores","Enseignes"]];
function paint(){app.innerHTML="";var c=S.content,tabs=TABS.concat(S.role==="super"?[["adv","Avancé"]]:[]);
 app.appendChild(el("header",null,[el("b",{text:"Ben Services"}),el("span",{class:"pill",text:S.role==="super"?"Super admin":"Admin"}),el("button",{class:"l",text:"Quitter",onclick:function(){if(S.dirty&&!confirm("Des modifications ne sont pas enregistrées. Quitter quand même ?"))return;api("POST","/api/logout").then(function(){loginView()})}})]));
 app.appendChild(el("nav",null,tabs.map(function(t){return el("button",{class:S.tab===t[0]?"on":"",text:t[1],onclick:function(){S.tab=t[0];paint()}})})));
 var m=el("main");app.appendChild(m);
 if(S.tab==="infos"){var co=c.company;m.appendChild(el("div",{class:"card"},[el("h2",{text:"Contact et horaires"}),
  field("Téléphone affiché sur le site",co.phoneDisplay,function(v){co.phoneDisplay=v}),
  field("Téléphone pour le bouton Appeler (avec +242)",co.phoneTel,function(v){co.phoneTel=v},{mode:"tel"}),
  field("Horaires",co.hours,function(v){co.hours=v})]))}
 if(S.tab==="zones"){m.appendChild(el("p",{class:"hint",text:"Un quartier par ligne. Le prix s'applique à tous les quartiers de la zone."}));
  c.zones.forEach(function(z){var ta=el("textarea",{value:z.places.join("\n")});ta.addEventListener("input",function(){z.places=ta.value.split("\n").map(function(s){return s.trim()}).filter(Boolean);dirty()});
   m.appendChild(el("div",{class:"card"},[el("h2",{text:z.sub}),field("Nom de la zone",z.title,function(v){z.title=v}),field("Prix de livraison (FCFA)",z.price,function(v){z.price=v},{type:"number",mode:"numeric"}),el("label",{text:"Quartiers"}),ta]))})}
 if(S.tab==="gaz"){m.appendChild(el("p",{class:"hint",text:"Prix officiels des bouteilles. Décochez « Affichée » pour masquer une taille sans la supprimer."}));
  c.gas.forEach(function(g,i){var a=el("input",{type:"checkbox",checked:g.active});a.addEventListener("change",function(){g.active=a.checked;dirty()});
   m.appendChild(el("div",{class:"card"},[el("div",{class:"row"},[el("div",{class:"g"},[field("Taille",g.size,function(v){g.size=v})]),el("div",{class:"g"},[field("Prix (FCFA)",g.price,function(v){g.price=v},{type:"number",mode:"numeric"})])]),el("div",{class:"row"},[el("label",{class:"chk"},[a,el("span",{text:"Affichée"})]),el("span",{class:"g"}),el("button",{class:"l x",text:"Supprimer",onclick:function(){if(confirm("Supprimer cette bouteille ?")){c.gas.splice(i,1);dirty();paint()}}})])]))});
  m.appendChild(el("button",{class:"l",text:"+ Ajouter une taille",onclick:function(){c.gas.push({size:"",price:1000,active:true});dirty();paint()}}))}
 if(S.tab==="stores"){m.appendChild(el("p",{class:"hint",text:"Enseignes où Ben Services commande pour les clients. Décochez « Affichée » pour la retirer du site sans la supprimer."}));
  c.stores.forEach(function(s,i){var a=el("input",{type:"checkbox",checked:s.active});a.addEventListener("change",function(){s.active=a.checked;dirty()});
   m.appendChild(el("div",{class:"card"},[field("Nom",s.name,function(v){s.name=v}),field("Description courte",s.tagline,function(v){s.tagline=v}),el("div",{class:"row"},[el("label",{class:"chk"},[a,el("span",{text:"Affichée"})]),el("span",{class:"g"}),el("button",{class:"l x",text:"Supprimer",onclick:function(){if(confirm("Supprimer cette enseigne ?")){c.stores.splice(i,1);dirty();paint()}}})])]))});
  m.appendChild(el("button",{class:"l",text:"+ Ajouter une enseigne",onclick:function(){c.stores.push({name:"",tagline:"",active:true});dirty();paint()}}))}
 if(S.tab==="adv"&&S.role==="super"){var co2=c.company;m.appendChild(el("div",{class:"card"},[el("h2",{text:"Réservé au super admin"}),
  field("Numéro WhatsApp (chiffres, avec indicatif, sans +)",co2.whatsapp,function(v){co2.whatsapp=v},{mode:"numeric"}),
  field("Lien TikTok",co2.socials.tiktok,function(v){co2.socials.tiktok=v}),field("Lien Facebook",co2.socials.facebook,function(v){co2.socials.facebook=v}),field("Lien Instagram (vide = masqué)",co2.socials.instagram,function(v){co2.socials.instagram=v}),
  el("label",{text:"Note sous la grille des tarifs"}),(function(){var t=el("textarea",{value:c.zonesNote||""});t.addEventListener("input",function(){c.zonesNote=t.value;dirty()});return t})()]))}
 var bar=el("div",{class:"bar",id:"bar"});app.appendChild(bar);paintBar()}
function paintBar(){var bar=document.getElementById("bar");if(!bar)return;bar.innerHTML="";
 var t=el("span",{class:S.msg&&S.msg.ko?"ko":S.msg?"ok":"",text:S.msg?S.msg.t:(S.dirty?"Modifications non enregistrées":"Aucune modification")});
 var b=el("button",{class:"b",text:"Enregistrer",disabled:!S.dirty,onclick:save});bar.appendChild(t);bar.appendChild(b)}
function save(){var b=document.querySelector("#bar button");b.disabled=true;b.textContent="Enregistrement…";
 api("PUT","/api/content",{content:S.content,sha:S.sha}).then(function(r){S.sha=r.sha||S.sha;S.dirty=false;S.msg={t:r.unchanged?"Rien à enregistrer.":"Enregistré. Le site se met à jour d'ici 5 minutes."};paintBar();b=document.querySelector("#bar button");if(b)b.textContent="Enregistrer"}).catch(function(e){if(e.status===401){loginView("Session expirée : reconnectez-vous (vos modifications n'ont pas été enregistrées).");return}S.msg={ko:1,t:e.message};paintBar();b=document.querySelector("#bar button");if(b){b.disabled=false;b.textContent="Enregistrer"}})}
window.addEventListener("beforeunload",function(e){if(S.dirty){e.preventDefault();e.returnValue=""}});
load();
})();
</script></body></html>`;
