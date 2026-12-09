/* Ben Services — admin du contenu (Cloudflare Worker, un seul fichier) — version 2
 *
 * Routes : /admin (page) ; /api/login, /api/logout, /api/me, /api/content (GET, PUT),
 *          /api/account (PUT), /api/password (POST), /api/reset-admin (POST, super)
 * Secrets  : GITHUB_TOKEN, SESSION_SECRET, PASS_SUPER, PASS_ADMIN (mots de passe de départ)
 * Variables: GITHUB_REPO ("KaioshinAEM/ben-services-data"), GITHUB_BRANCH ("main")
 * KV (obligatoire pour changer de mot de passe et pour le profil) : binding LOGIN
 *    clés : fail:<ip> (tentatives), pw:<role> (empreinte du mot de passe), pwv:<role> (version),
 *           profile:<role> (nom + photo)
 *
 * Rôles :
 *  - super : tout, y compris numéro WhatsApp, réseaux sociaux, note des tarifs, mot de passe de l'admin
 *  - admin : téléphone affiché, horaires, zones (ajout, suppression, ordre), gaz, enseignes, bandeau, annonce
 * Le serveur applique ces droits lui-même : l'interface ne fait que les afficher.
 *
 * Mot de passe oublié (super) : supprimer la clé pw:super dans le KV → le secret PASS_SUPER redevient valable.
 */

const FILE = "content.json";
const SITE = "https://benservices-bzv.netlify.app";
const SESSION_SECONDS = 12 * 3600;
const MAX_FAILS = 5, FAIL_WINDOW = 900;
const PBKDF2_ITER = 100000;
const DEFAULT_MARQUEE = ["Super U", "Franprix", "Yes Club", "Clucks", "La Mandarine", "La Pointe", "Big Man", "La Gourmandine", "Bouteilles de gaz"];
const DEFAULT_SERVICES = [
  { title: "Courses", text: "Alimentation, épicerie, supermarché, pharmacie… Nous faisons vos achats ou récupérons votre commande.", photo: "superu", icon: "bag", active: true },
  { title: "Repas", text: "Livraison de repas depuis votre restaurant préféré, chaud et à l'heure.", photo: "colis", icon: "fork", active: true },
  { title: "Courrier et colis", text: "Documents, courriers, colis : déposés rapidement à la bonne adresse.", photo: "motos2", icon: "mail", active: true },
  { title: "Entreprises et particuliers", text: "Un service de livraison pour votre activité, ou pour vos besoins du quotidien.", photo: "equipe", icon: "shop", active: true },
];
const SVC_PHOTOS = ["superu", "colis", "motos2", "equipe", "duo", "livreur"];
const SVC_ICONS = ["bag", "fork", "mail", "shop", "box", "home", "cross", "clock"];
const ROLES = ["super", "admin"];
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
  if (path === "/") return Response.redirect(url.origin + "/admin", 302);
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
  if (path === "/api/me" && req.method === "GET") return json({ role, ...(await profile(env, role)), site: SITE });
  if (path === "/api/content" && req.method === "GET") return getContent(env);
  if (path === "/api/content" && req.method === "PUT") return putContent(req, env, role);
  if (path === "/api/account" && req.method === "PUT") return putAccount(req, env, role);
  if (path === "/api/password" && req.method === "POST") return changePassword(req, env, role);
  if (path === "/api/reset-admin" && req.method === "POST") return resetAdmin(req, env, role);
  return json({ error: "Introuvable" }, 404);
}

/* ---------- KV ---------- */
async function kvGet(env, key) { if (!env.LOGIN) return null; const v = await env.LOGIN.get(key); return v === null || v === undefined ? null : v; }
async function kvJson(env, key) { const v = await kvGet(env, key); if (!v) return null; try { return JSON.parse(v); } catch { return null; } }
async function pwVersion(env, role) { return parseInt((await kvGet(env, "pwv:" + role)) || "0", 10) || 0; }

/* ---------- Mots de passe ---------- */
async function hashPw(pw, saltB64, iter) {
  const key = await crypto.subtle.importKey("raw", enc.encode(pw), "PBKDF2", false, ["deriveBits"]);
  return b64u(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: unb64u(saltB64), iterations: iter }, key, 256));
}
async function setPw(env, role, pw) {
  const salt = b64u(crypto.getRandomValues(new Uint8Array(16)));
  await env.LOGIN.put("pw:" + role, JSON.stringify({ salt, iter: PBKDF2_ITER, hash: await hashPw(pw, salt, PBKDF2_ITER) }));
  await env.LOGIN.put("pwv:" + role, String((await pwVersion(env, role)) + 1));
}
async function checkPw(env, role, pw) {
  const rec = await kvJson(env, "pw:" + role);
  if (rec && rec.salt && rec.hash) return same(await hashPw(pw, rec.salt, rec.iter || PBKDF2_ITER), rec.hash);
  const secret = role === "super" ? env.PASS_SUPER : env.PASS_ADMIN;     // mot de passe de départ
  return secret ? same(pw, secret) : false;
}
function pwProblem(pw) {
  if (typeof pw !== "string" || pw.length < 12) return "Le mot de passe doit faire au moins 12 caractères.";
  if (pw.length > 200) return "Mot de passe trop long.";
  return null;
}

/* ---------- Connexion et session ---------- */
async function failCount(env, ip) { return parseInt((await kvGet(env, "fail:" + ip)) || "0", 10) || 0; }
async function addFail(env, ip) { if (env.LOGIN) await env.LOGIN.put("fail:" + ip, String((await failCount(env, ip)) + 1), { expirationTtl: FAIL_WINDOW }); }
async function login(req, env) {
  const ip = req.headers.get("CF-Connecting-IP") || "inconnue";
  if (await failCount(env, ip) >= MAX_FAILS) return json({ error: "Trop de tentatives. Réessayez dans 15 minutes." }, 429);
  let body; try { body = await req.json(); } catch { return json({ error: "Requête invalide" }, 400); }
  const pw = typeof body.password === "string" ? body.password : "";
  let role = null;
  if (pw && pw.length <= 200) { if (await checkPw(env, "super", pw)) role = "super"; else if (await checkPw(env, "admin", pw)) role = "admin"; }
  if (!role) { await addFail(env, ip); return json({ error: "Mot de passe incorrect." }, 401); }
  if (env.LOGIN) await env.LOGIN.delete("fail:" + ip);
  return json({ role }, 200, { "Set-Cookie": cookie(await newSession(env, role), SESSION_SECONDS) });
}
async function newSession(env, role) {
  return sign({ r: role, e: Math.floor(Date.now() / 1000) + SESSION_SECONDS, v: await pwVersion(env, role) }, env.SESSION_SECRET);
}
function cookie(v, maxAge) { return "bs_admin=" + v + "; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=" + maxAge; }
async function sessionRole(req, env) {
  const m = /(?:^|;\s*)bs_admin=([^;]+)/.exec(req.headers.get("Cookie") || "");
  if (!m || !env.SESSION_SECRET) return null;
  const p = await verify(m[1], env.SESSION_SECRET);
  if (!p || !ROLES.includes(p.r) || !(p.e > Date.now() / 1000)) return null;
  if ((p.v || 0) !== (await pwVersion(env, p.r))) return null;          // mot de passe changé : anciennes sessions invalides
  return p.r;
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

/* ---------- Compte : profil et mot de passe ---------- */
async function profile(env, role) {
  const p = (await kvJson(env, "profile:" + role)) || {};
  return { name: typeof p.name === "string" ? p.name : "", avatar: typeof p.avatar === "string" ? p.avatar : "" };
}
async function putAccount(req, env, role) {
  if (!env.LOGIN) return json({ error: "Le stockage (KV) n'est pas configuré." }, 503);
  let b; try { b = await req.json(); } catch { return json({ error: "Requête invalide" }, 400); }
  const name = typeof b.name === "string" ? b.name.replace(/\s+/g, " ").trim() : "";
  if (name.length > 40 || /[<>\u0000-\u001f]/.test(name)) return json({ error: "Nom invalide (40 caractères maximum)." }, 422);
  const avatar = typeof b.avatar === "string" ? b.avatar : "";
  if (avatar && (!/^data:image\/(jpeg|png|webp);base64,[A-Za-z0-9+/=]+$/.test(avatar) || avatar.length > 80000)) return json({ error: "Photo invalide ou trop lourde." }, 422);
  await env.LOGIN.put("profile:" + role, JSON.stringify({ name, avatar }));
  return json({ ok: true, name, avatar });
}
async function changePassword(req, env, role) {
  if (!env.LOGIN) return json({ error: "Le stockage (KV) n'est pas configuré." }, 503);
  const ip = req.headers.get("CF-Connecting-IP") || "inconnue";
  if (await failCount(env, ip) >= MAX_FAILS) return json({ error: "Trop de tentatives. Réessayez dans 15 minutes." }, 429);
  let b; try { b = await req.json(); } catch { return json({ error: "Requête invalide" }, 400); }
  if (typeof b.current !== "string" || !(await checkPw(env, role, b.current))) { await addFail(env, ip); return json({ error: "Le mot de passe actuel est incorrect." }, 401); }
  const prob = pwProblem(b.next); if (prob) return json({ error: prob }, 422);
  if (b.next === b.current) return json({ error: "Le nouveau mot de passe doit être différent de l'ancien." }, 422);
  const other = role === "super" ? "admin" : "super";
  if (await checkPw(env, other, b.next)) return json({ error: "Ce mot de passe est déjà utilisé. Choisissez-en un autre." }, 422);
  await setPw(env, role, b.next);
  return json({ ok: true }, 200, { "Set-Cookie": cookie(await newSession(env, role), SESSION_SECONDS) });
}
async function resetAdmin(req, env, role) {
  if (role !== "super") return json({ error: "Réservé au super admin." }, 403);
  if (!env.LOGIN) return json({ error: "Le stockage (KV) n'est pas configuré." }, 503);
  let b; try { b = await req.json(); } catch { return json({ error: "Requête invalide" }, 400); }
  const prob = pwProblem(b.next); if (prob) return json({ error: prob }, 422);
  if (await checkPw(env, "super", b.next)) return json({ error: "Ce mot de passe est déjà le vôtre. Choisissez-en un autre." }, 422);
  await setPw(env, "admin", b.next);
  return json({ ok: true });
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
  return { content: backfill(JSON.parse(fromB64(j.content))), sha: j.sha };
}
function backfill(c) {                                // champs ajoutés après la v1 : valeurs de départ si absents
  if (!Array.isArray(c.marquee)) c.marquee = DEFAULT_MARQUEE.slice();
  if (!c.announcement || typeof c.announcement !== "object") c.announcement = { active: false, text: "" };
  if (!Array.isArray(c.services)) c.services = JSON.parse(JSON.stringify(DEFAULT_SERVICES));
  return c;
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

  let next = applyRole(current, body.content, role);
  const err = validate(next);
  if (err) return json({ error: err }, 422);
  next = clean(next);
  const KEYS = ["company", "zones", "zonesNote", "gas", "stores", "services", "marquee", "announcement"];
  const changed = KEYS.filter((k) => JSON.stringify(current[k]) !== JSON.stringify(next[k]));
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
  return json({ ok: true, sha: j.content && j.content.sha, changed, content: next });
}

function applyRole(cur, inc, role) {
  const out = JSON.parse(JSON.stringify(cur)), c = (inc && inc.company) || {};
  out.company.phoneDisplay = c.phoneDisplay; out.company.phoneTel = c.phoneTel; out.company.hours = c.hours;
  out.zones = normalizeZones(cur.zones, inc && inc.zones);
  out.gas = inc && inc.gas; out.stores = inc && inc.stores; out.services = inc && inc.services; out.marquee = inc && inc.marquee; out.announcement = inc && inc.announcement;
  if (role === "super") {
    out.company.whatsapp = c.whatsapp; out.company.socials = c.socials;
    out.zonesNote = inc.zonesNote;
  }
  return out;
}
function normalizeZones(cur, inc) {                   // le serveur attribue id, « Zone N » et couleur
  if (!Array.isArray(inc)) return inc;
  const known = new Set(cur.map((z) => z.id)), used = new Set();
  let next = Math.max(0, ...cur.map((z) => z.id)) + 1;
  return inc.map((z, i) => {
    z = z && typeof z === "object" ? z : {};
    const id = known.has(z.id) && !used.has(z.id) ? z.id : next++;
    used.add(id);
    return { id, price: z.price, tag: "t" + ((i % 8) + 1), title: z.title, sub: "Zone " + (i + 1), places: z.places };
  });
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
  if (!Array.isArray(c.zones) || c.zones.length < 1 || c.zones.length > 12) return "Il faut entre 1 et 12 zones.";
  for (const z of c.zones) {
    if (!z || !int(z.id, 1, 999) || !/^t[1-8]$/.test(z.tag || "") || !str(z.sub, 30)) return "Zone invalide.";
    if (!str(z.title, 60)) return "Chaque zone doit avoir un nom.";
    if (!int(z.price, 100, 100000)) return "Prix de la zone « " + z.title + " » invalide (entre 100 et 100 000 FCFA).";
    if (!Array.isArray(z.places) || z.places.length < 1 || z.places.length > 200 || !z.places.every((p) => str(p, 60))) return "La zone « " + z.title + " » doit avoir au moins un quartier (60 caractères maximum chacun).";
  }
  if (c.zonesNote !== undefined && !str(c.zonesNote, 700)) return "Note des tarifs invalide.";
  if (!Array.isArray(c.gas) || c.gas.length > 30) return "Liste du gaz invalide.";
  for (const g of c.gas) if (!g || !str(g.size, 20) || !int(g.price, 100, 1000000) || typeof g.active !== "boolean") return "Une bouteille de gaz est invalide (taille ou prix).";
  if (!Array.isArray(c.stores) || c.stores.length > 60) return "Liste des enseignes invalide.";
  for (const s of c.stores) if (!s || !str(s.name, 60) || (s.tagline !== "" && !str(s.tagline, 80)) || typeof s.active !== "boolean") return "Une enseigne est invalide (nom ou description).";
  if (!Array.isArray(c.services) || c.services.length < 1 || c.services.length > 8) return "Il faut entre 1 et 8 services.";
  for (const v of c.services) {
    if (!v || !str(v.title, 40)) return "Chaque service doit avoir un titre (40 caractères maximum).";
    if (!str(v.text, 200)) return "Le service « " + v.title + " » doit avoir une description (200 caractères maximum).";
    if (!SVC_PHOTOS.includes(v.photo) || !SVC_ICONS.includes(v.icon)) return "Photo ou icône invalide pour « " + v.title + " ».";
    if (typeof v.active !== "boolean") return "Service invalide.";
  }
  if (!c.services.some((v) => v.active)) return "Au moins un service doit rester affiché.";
  if (!Array.isArray(c.marquee) || c.marquee.length < 1 || c.marquee.length > 24 || !c.marquee.every((m) => str(m, 40))) return "Le bandeau doit avoir entre 1 et 24 mots (40 caractères maximum chacun).";
  const a = c.announcement;
  if (!a || typeof a.active !== "boolean" || typeof a.text !== "string" || a.text.length > 140 || /[<>\u0000-\u001f]/.test(a.text)) return "Annonce invalide (140 caractères maximum).";
  if (a.active && a.text.trim() === "") return "L'annonce est activée mais son texte est vide.";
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
    services: c.services.map((v) => ({ title: t(v.title), text: t(v.text), photo: v.photo, icon: v.icon, active: v.active })),
    marquee: c.marquee.map(t),
    announcement: { active: c.announcement.active, text: t(c.announcement.text) },
  };
}

/* ---------- Réponses ---------- */
function json(obj, status = 200, extra = {}) {
  return new Response(JSON.stringify(obj), { status, headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...extra } });
}
function page() {
  const nonce = b64u(crypto.getRandomValues(new Uint8Array(16)));
  const html = PAGE.replace(/__NONCE__/g, nonce).replace(/__SITE__/g, SITE);
  return new Response(html, { headers: {
    "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'none'; script-src 'nonce-" + nonce + "'; style-src 'nonce-" + nonce + "'; connect-src 'self'; img-src 'self' data: " + SITE + "; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  } });
}

/* ---------- Page d'administration (mobile d'abord) ---------- */
const PAGE = String.raw`<!doctype html>
<html lang="fr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="robots" content="noindex,nofollow"><meta name="theme-color" content="#0E3B1E"><title>Ben Services — Espace de gestion</title>
<style nonce="__NONCE__">
:root{--ink:#0E3B1E;--ink2:#0A2D17;--or:#F89F21;--or2:#E58A0A;--neon:#D6F000;--green:#22B455;--paper:#F4F5EE;--card:#fff;--line:#E4E7DD;--mut:#5a695e;--ko:#C62828;--r:20px;--sh:0 8px 28px rgba(14,59,30,.10)}
*{box-sizing:border-box}html{-webkit-text-size-adjust:100%}
body{margin:0;font:16px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:var(--paper);color:#12261a;padding-bottom:calc(150px + env(safe-area-inset-bottom))}
button{font:inherit;cursor:pointer;-webkit-tap-highlight-color:transparent}
:focus-visible{outline:3px solid var(--or);outline-offset:2px}
.top{position:sticky;top:0;z-index:20;background:var(--ink);color:#fff;display:flex;align-items:center;gap:12px;padding:10px 16px;padding-top:calc(10px + env(safe-area-inset-top))}
.top img.logo{width:38px;height:38px;border-radius:10px;background:#fff}
.top .t{flex:1;min-width:0;line-height:1.2}.top .t b{display:block;font-size:1.05rem}.top .t span{font-size:.78rem;opacity:.75}
.av{width:42px;height:42px;border-radius:50%;border:2px solid var(--or);background:var(--or);color:var(--ink);font-weight:800;display:grid;place-items:center;overflow:hidden;padding:0;flex:none}
.av img{width:100%;height:100%;object-fit:cover;display:block}
.wrap{max-width:760px;margin:0 auto;padding:18px 16px}
.hero{background:linear-gradient(135deg,var(--ink),var(--ink2));color:#fff;border-radius:var(--r);padding:22px 20px;position:relative;overflow:hidden;box-shadow:var(--sh)}
.hero:after{content:"";position:absolute;right:-40px;top:-40px;width:160px;height:160px;border-radius:50%;background:var(--or);opacity:.9}
.hero h1{margin:0 0 4px;font-size:1.5rem;line-height:1.2;position:relative;z-index:1}.hero p{margin:0 0 16px;opacity:.85;position:relative;z-index:1;max-width:80%}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:8px;border:0;border-radius:14px;padding:12px 18px;font-weight:700;background:var(--or);color:var(--ink);text-decoration:none;min-height:46px;position:relative;z-index:1}
.btn.alt{background:#fff;color:var(--ink);border:1px solid var(--line)}.btn.ghost{background:transparent;color:var(--ink);border:1px solid var(--line)}.btn.dng{background:#fff;color:var(--ko);border:1px solid #f1c9c9}
.btn:disabled{opacity:.5;cursor:not-allowed}
.stats{display:grid;grid-template-columns:repeat(3,1fr);gap:10px;margin:14px 0}
.stat{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:14px 10px;text-align:center}.stat b{display:block;font-size:1.6rem;line-height:1.1;color:var(--ink)}.stat span{font-size:.78rem;color:var(--mut)}
.card{background:var(--card);border:1px solid var(--line);border-radius:var(--r);padding:16px;margin:14px 0;box-shadow:0 1px 0 rgba(14,59,30,.03)}
.card h2{margin:0 0 2px;font-size:1.1rem}.hint{color:var(--mut);font-size:.88rem;margin:2px 0 10px}
label.l{display:block;font-size:.82rem;font-weight:700;color:var(--mut);margin:12px 0 5px}
.in{width:100%;font:inherit;padding:12px 14px;border:1.5px solid var(--line);border-radius:12px;background:#fff;color:inherit;min-height:48px}
.in:focus{border-color:var(--or);outline:none;box-shadow:0 0 0 3px rgba(248,159,33,.25)}textarea.in{min-height:150px;resize:vertical}
.row{display:flex;gap:10px;align-items:center}.row>.g{flex:1;min-width:0}.sp{flex:1}
.money{position:relative}.money .in{padding-right:64px;font-weight:800;font-size:1.15rem}.money i{position:absolute;right:14px;top:50%;transform:translateY(-50%);font-style:normal;font-weight:700;color:var(--mut);font-size:.85rem}
.zt{display:inline-block;border-radius:10px;padding:5px 12px;font-weight:800;font-size:.85rem}
.zt.t1{background:var(--green);color:#fff}.zt.t2{background:#0D0D0D;color:#fff}.zt.t3{background:#8DC21F;color:var(--ink)}.zt.t4{background:var(--or);color:var(--ink)}.zt.t5{background:var(--ink);color:var(--neon)}.zt.t6{background:#FFE9C4;color:var(--ink)}.zt.t7{background:var(--neon);color:var(--ink)}.zt.t8{background:var(--or2);color:#fff}
.seg{display:flex;background:#e9ebe1;border-radius:14px;padding:4px;gap:4px}.seg button{flex:1;border:0;background:transparent;border-radius:11px;padding:10px;font-weight:700;color:var(--mut)}.seg button.on{background:#fff;color:var(--ink);box-shadow:0 1px 4px rgba(0,0,0,.12)}
.ib{width:42px;height:42px;border-radius:12px;border:1px solid var(--line);background:#fff;display:grid;place-items:center;color:var(--ink);padding:0;flex:none}.ib:disabled{opacity:.35}.ib.dng{color:var(--ko)}
.ib svg,.nav svg,.btn svg{width:22px;height:22px;stroke:currentColor;fill:none;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}
.sw{position:relative;display:inline-flex;align-items:center;gap:10px;font-weight:700;cursor:pointer;user-select:none}
.sw input{position:absolute;opacity:0;width:1px;height:1px}.sw s{width:50px;height:30px;border-radius:99px;background:#cfd4c6;position:relative;transition:background .15s;flex:none;text-decoration:none}
.sw s:after{content:"";position:absolute;left:3px;top:3px;width:24px;height:24px;border-radius:50%;background:#fff;box-shadow:0 1px 3px rgba(0,0,0,.3);transition:transform .15s}
.sw input:checked+s{background:var(--green)}.sw input:checked+s:after{transform:translateX(20px)}.sw input:focus-visible+s{outline:3px solid var(--or);outline-offset:2px}
.chips{display:flex;flex-wrap:wrap;gap:8px;margin:8px 0}.chip{display:inline-flex;align-items:center;gap:4px;background:#fff7e8;border:1px solid #f6d9a8;border-radius:99px;padding:4px 4px 4px 14px;font-weight:700}
.chip button{border:0;background:transparent;width:30px;height:30px;border-radius:50%;color:var(--ko);font-size:1.1rem;line-height:1}
.prev{background:var(--ink);color:#fff;text-align:center;border-radius:12px;padding:10px 14px;font-weight:700;margin:10px 0 0;font-size:.92rem}
.mq{background:var(--or);color:var(--ink);border-radius:12px;padding:10px 14px;font-weight:800;margin:10px 0 0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.cnt{font-size:.78rem;color:var(--mut);text-align:right}
.nav{position:fixed;left:0;right:0;bottom:0;z-index:30;background:#fff;border-top:1px solid var(--line);display:flex;padding:6px 6px calc(6px + env(safe-area-inset-bottom))}
.nav button{flex:1;border:0;background:transparent;display:flex;flex-direction:column;align-items:center;gap:2px;padding:6px 2px;color:var(--mut);font-size:.72rem;font-weight:700;border-radius:12px}
.nav button.on{color:var(--ink)}.nav button.on span{background:var(--or);color:var(--ink)}.nav button span{display:grid;place-items:center;width:52px;height:30px;border-radius:99px}
.save{position:fixed;left:12px;right:12px;bottom:calc(76px + env(safe-area-inset-bottom));z-index:25;max-width:736px;margin:0 auto;background:var(--ink);color:#fff;border-radius:18px;padding:10px 10px 10px 16px;display:flex;align-items:center;gap:10px;box-shadow:0 12px 30px rgba(0,0,0,.28)}
.save span{flex:1;font-size:.92rem;font-weight:600}.save .btn{min-height:42px;padding:8px 16px}.save .btn.alt{background:transparent;color:#fff;border-color:rgba(255,255,255,.35)}
.toast{position:fixed;left:50%;top:calc(70px + env(safe-area-inset-top));transform:translateX(-50%);z-index:50;max-width:min(92vw,520px);padding:12px 18px;border-radius:14px;color:#fff;font-weight:700;box-shadow:0 10px 28px rgba(0,0,0,.28);background:var(--green)}
.toast.ko{background:var(--ko)}
.login{min-height:100vh;display:grid;place-items:center;padding:20px;background:linear-gradient(160deg,var(--ink),var(--ink2))}
.login .box{background:#fff;border-radius:24px;padding:26px 22px;width:100%;max-width:390px;text-align:center;box-shadow:0 20px 60px rgba(0,0,0,.35)}
.login img{width:200px;max-width:70%;height:auto;margin:0 auto 6px;display:block}.login h1{font-size:1.25rem;margin:6px 0 2px}.login .err{color:var(--ko);font-weight:700;min-height:1.4em;margin:8px 0}
.big{width:96px;height:96px;font-size:2rem;margin:0 auto 10px;border-width:3px}
.skel{height:90px;border-radius:var(--r);background:linear-gradient(90deg,#e9ebe1,#f6f7f1,#e9ebe1);background-size:200% 100%;animation:sk 1.2s infinite;margin:14px 0}@keyframes sk{to{background-position:-200% 0}}
.pick{display:flex;flex-wrap:wrap;gap:8px;margin:2px 0 4px}.pick button{padding:0;border:2px solid var(--line);border-radius:12px;overflow:hidden;width:64px;height:64px;background:#ddd}
.pick button.on{border-color:var(--or);box-shadow:0 0 0 3px rgba(248,159,33,.3)}.pick img{width:100%;height:100%;object-fit:cover;display:block}
.pick.ic button{display:grid;place-items:center;background:#fff;color:var(--ink);width:48px;height:48px}.pick.ic button.on{background:var(--ink);color:var(--neon)}
.pick svg{width:24px;height:24px;stroke:currentColor;fill:none;stroke-width:2;stroke-linecap:round;stroke-linejoin:round}
.hide{display:none}.ctr{text-align:center}
@media (min-width:900px){.nav{max-width:520px;left:50%;right:auto;transform:translateX(-50%);border:1px solid var(--line);border-radius:22px 22px 0 0}}
@media (prefers-reduced-motion:reduce){*{animation:none!important;transition:none!important}}
</style></head><body>
<div id="app"></div>
<script nonce="__NONCE__">
(function(){
var SITE="__SITE__";
var app=document.getElementById("app");
var S={role:null,name:"",avatar:"",content:null,orig:"",sha:null,tab:"home",sub:"zones",vsub:"services",busy:false};
var ICON={home:"M3 11l9-8 9 8v9a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1z",pin:"M12 21s7-6.2 7-11a7 7 0 1 0-14 0c0 4.8 7 11 7 11zM12 12.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5z",store:"M4 9l1-5h14l1 5M4 9v11h16V9M4 9a3 3 0 0 0 5.3 2 3 3 0 0 0 5.4 0A3 3 0 0 0 20 9M9 20v-6h6v6",mega:"M3 11v2a1 1 0 0 0 1 1h2l5 4V6L6 10H4a1 1 0 0 0-1 1zM15 9a4 4 0 0 1 0 6M18 6a8 8 0 0 1 0 12",user:"M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM4 21a8 8 0 0 1 16 0",up:"M12 19V5M5 12l7-7 7 7",down:"M12 5v14M19 12l-7 7-7-7",trash:"M4 7h16M10 11v6M14 11v6M6 7l1 13h10l1-13M9 7V4h6v3",plus:"M12 5v14M5 12h14",ext:"M14 4h6v6M20 4l-9 9M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"};
var SVC_IC={bag:"M6 2 3 6v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2V6l-3-4zM3 6h18M16 10a4 4 0 0 1-8 0",fork:"M3 2v7c0 1.1.9 2 2 2h4a2 2 0 0 0 2-2V2M7 2v20M21 15V2a5 5 0 0 0-5 5v6c0 1.1.9 2 2 2h3zm0 0v7",mail:"M4 4h16a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2zM22 7l-8.97 5.7a1.94 1.94 0 0 1-2.06 0L2 7",shop:"M4 7h16a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2V9a2 2 0 0 1 2-2zM16 21V5a2 2 0 0 0-2-2h-4a2 2 0 0 0-2 2v16",box:"M21 8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16zM3.3 7l8.7 5 8.7-5M12 22V12",home:"M3 9l9-7 9 7v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2zM9 22V12h6v10",cross:"M9 3h6v6h6v6h-6v6H9v-6H3V9h6z",clock:"M12 2a10 10 0 1 0 0 20 10 10 0 0 0 0-20zM12 6v6l4 2"};
var SVC_PH=[["superu","equipe-superu.webp","Équipe chez Super U"],["colis","livreur-colis.webp","Livreur avec une pizza"],["motos2","deux-motos.webp","Colis en main"],["equipe","equipe-motos.webp","Équipe et motos"],["duo","duo-livreurs.webp","Duo de livreurs"],["livreur","livreur-moto.webp","Livreur et sa moto"]];
var SVC_IC_LABEL={bag:"Courses",fork:"Repas",mail:"Courrier",shop:"Magasin",box:"Colis",home:"Maison",cross:"Pharmacie",clock:"Rapide"};
for(var k in SVC_IC)ICON["s_"+k]=SVC_IC[k];
function icon(n){var s=document.createElementNS("http://www.w3.org/2000/svg","svg");s.setAttribute("viewBox","0 0 24 24");s.setAttribute("aria-hidden","true");var p=document.createElementNS("http://www.w3.org/2000/svg","path");p.setAttribute("d",ICON[n]);s.appendChild(p);return s}
function el(t,a,k){var e=document.createElement(t);if(a)for(var x in a){if(x==="class")e.className=a[x];else if(x==="text")e.textContent=a[x];else e[x]=a[x];}(k||[]).forEach(function(c){if(c)e.appendChild(c)});return e}
function api(m,p,b){return fetch(p,{method:m,headers:{"X-Admin":"1","Content-Type":"application/json"},body:b?JSON.stringify(b):undefined,credentials:"same-origin"}).then(function(r){return r.json().catch(function(){return{}}).then(function(j){if(!r.ok){var e=new Error(j.error||"Erreur");e.status=r.status;throw e}return j})})}
function fcfa(n){return isFinite(n)?String(Math.round(n)).replace(/\B(?=(\d{3})+(?!\d))/g," ")+" FCFA":"—"}
function toast(t,ko){var o=document.querySelector(".toast");if(o)o.remove();var x=el("div",{class:"toast"+(ko?" ko":""),text:t,role:"status"});document.body.appendChild(x);setTimeout(function(){x.remove()},ko?6000:4200)}
function dirty(){return JSON.stringify(S.content)!==S.orig}
function mark(){var b=document.getElementById("savebar");if(b)paintSave()}
function field(label,val,set,o){o=o||{};var i=el(o.area?"textarea":"input",{class:"in",value:val==null?"":val});if(!o.area){i.type=o.type||"text";if(o.mode)i.inputMode=o.mode}if(o.max)i.maxLength=o.max;if(o.ph)i.placeholder=o.ph;if(o.ac)i.autocomplete=o.ac;
 i.addEventListener("input",function(){set(o.type==="number"?(i.value===""?NaN:Number(i.value)):i.value);if(o.onInput)o.onInput(i.value);mark()});
 return el("div",null,[el("label",{class:"l",text:label}),i])}
function sw(label,checked,set){var i=el("input",{type:"checkbox",checked:!!checked});i.addEventListener("change",function(){set(i.checked);mark()});return el("label",{class:"sw"},[i,el("s"),el("span",{text:label})])}
function ib(ic,label,fn,cls,dis){var b=el("button",{class:"ib"+(cls?" "+cls:""),type:"button",title:label,disabled:!!dis});b.setAttribute("aria-label",label);b.appendChild(icon(ic));b.addEventListener("click",fn);return b}
function move(arr,i,d){var j=i+d;if(j<0||j>=arr.length)return;var t=arr[i];arr[i]=arr[j];arr[j]=t;paint()}
function avatar(cls){var b=el("div",{class:"av "+(cls||"")});if(S.avatar){b.appendChild(el("img",{src:S.avatar,alt:""}))}else{b.textContent=(S.name||(S.role==="super"?"S":"A")).trim().charAt(0).toUpperCase()}return b}
function who(){return S.name||(S.role==="super"?"Super admin":"Administrateur")}

/* ----- Connexion ----- */
function loginView(err){app.innerHTML="";var pw=el("input",{class:"in",type:"password",autocomplete:"current-password",placeholder:"Votre mot de passe"}),m=el("div",{class:"err",text:err||"",role:"alert"}),b=el("button",{class:"btn",type:"button",text:"Se connecter"});
 function go(){b.disabled=true;api("POST","/api/login",{password:pw.value}).then(load).catch(function(e){loginView(e.message)})}
 pw.addEventListener("keydown",function(e){if(e.key==="Enter")go()});b.addEventListener("click",go);
 var logo=el("img",{src:SITE+"/assets/img/logo-couleur.svg",alt:"Ben Services"});logo.addEventListener("error",function(){logo.remove()});
 app.appendChild(el("div",{class:"login"},[el("div",{class:"box"},[logo,el("h1",{text:"Espace de gestion"}),el("p",{class:"hint",text:"Modifiez les infos de votre site en toute simplicité."}),el("label",{class:"l",text:"Mot de passe"}),pw,m,b])]));pw.focus()}

/* ----- Chargement ----- */
function load(){app.innerHTML="";app.appendChild(el("div",{class:"wrap"},[el("div",{class:"skel"}),el("div",{class:"skel"}),el("div",{class:"skel"})]));
 return api("GET","/api/me").then(function(m){S.role=m.role;S.name=m.name||"";S.avatar=m.avatar||"";return api("GET","/api/content")}).then(function(c){S.content=c.content;S.sha=c.sha;S.orig=JSON.stringify(c.content);paint()}).catch(function(e){if(e.status===401)loginView();else{app.innerHTML="";app.appendChild(el("div",{class:"wrap"},[el("div",{class:"card"},[el("p",{text:e.message}),el("button",{class:"btn",type:"button",text:"Réessayer",onclick:load})])]))}})}

/* ----- Coque ----- */
var TABS=[["home","Accueil","home"],["livraison","Livraison","pin"],["stores","Enseignes","store"],["vitrine","Vitrine","mega"],["compte","Compte","user"]];
function paint(){var y=window.scrollY;app.innerHTML="";var c=S.content;
 var logo=el("img",{class:"logo",src:SITE+"/assets/img/apple-touch-icon.png",alt:""});logo.addEventListener("error",function(){logo.remove()});
 var ab=el("button",{class:"av",type:"button",title:"Mon compte"},[]);ab.setAttribute("aria-label","Mon compte");if(S.avatar)ab.appendChild(el("img",{src:S.avatar,alt:""}));else ab.textContent=who().charAt(0).toUpperCase();ab.addEventListener("click",function(){go("compte")});
 app.appendChild(el("div",{class:"top"},[logo,el("div",{class:"t"},[el("b",{text:"Ben Services"}),el("span",{text:S.role==="super"?"Super admin":"Administrateur"})]),ab]));
 var w=el("div",{class:"wrap"});app.appendChild(w);
 ({home:homeTab,livraison:livraisonTab,stores:storesTab,vitrine:vitrineTab,compte:compteTab})[S.tab](w,c);
 var nav=el("nav",{class:"nav","aria-label":"Sections"},TABS.map(function(t){var b=el("button",{type:"button",class:S.tab===t[0]?"on":""},[el("span",null,[icon(t[2])]),el("em",{text:t[1],style:""})]);b.firstChild.nextSibling.style.fontStyle="normal";if(S.tab===t[0])b.setAttribute("aria-current","page");b.addEventListener("click",function(){go(t[0])});return b}));
 app.appendChild(nav);var sb=el("div",{class:"save hide",id:"savebar"});app.appendChild(sb);paintSave();window.scrollTo(0,y)}
function go(t){S.tab=t;paint();window.scrollTo(0,0)}
function paintSave(){var sb=document.getElementById("savebar");if(!sb)return;var d=S.tab!=="compte"&&dirty();sb.classList.toggle("hide",!d);if(!d)return;sb.innerHTML="";
 sb.appendChild(el("span",{text:"Modifications non enregistrées"}));
 sb.appendChild(el("button",{class:"btn alt",type:"button",text:"Annuler",onclick:function(){if(confirm("Annuler vos modifications non enregistrées ?")){S.content=JSON.parse(S.orig);paint()}}}));
 sb.appendChild(el("button",{class:"btn",type:"button",text:S.busy?"Enregistrement…":"Enregistrer",disabled:S.busy,onclick:save}))}
function problem(c){
 for(var i=0;i<c.zones.length;i++){var z=c.zones[i];if(!String(z.title||"").trim())return "Donnez un nom à la zone "+(i+1)+".";if(!(z.price>=100))return "Vérifiez le prix de « "+z.title+" ».";if(!z.places.length)return "Ajoutez au moins un quartier à « "+z.title+" »."}
 for(i=0;i<c.gas.length;i++){if(!String(c.gas[i].size).trim()||!(c.gas[i].price>=100))return "Vérifiez la taille et le prix de chaque bouteille."}
 for(i=0;i<c.stores.length;i++){if(!String(c.stores[i].name).trim())return "Une enseigne n'a pas de nom."}
 for(i=0;i<c.services.length;i++){if(!String(c.services[i].title).trim()||!String(c.services[i].text).trim())return "Chaque service a besoin d'un titre et d'une description."}
 if(!c.services.some(function(v){return v.active}))return "Au moins un service doit rester affiché.";
 if(c.announcement.active&&!c.announcement.text.trim())return "L'annonce est activée mais vide.";
 if(!c.marquee.length)return "Le bandeau doit contenir au moins un mot.";
 return null}
function save(){var p=problem(S.content);if(p){toast(p,true);return}S.busy=true;paintSave();
 api("PUT","/api/content",{content:S.content,sha:S.sha}).then(function(r){S.busy=false;if(r.content){S.content=r.content}S.sha=r.sha||S.sha;S.orig=JSON.stringify(S.content);toast(r.unchanged?"Rien à enregistrer.":"Enregistré. Le site se met à jour d'ici 5 minutes.");paint()}).catch(function(e){S.busy=false;if(e.status===401){loginView("Session expirée : reconnectez-vous. Vos modifications n'ont pas été enregistrées.");return}toast(e.message,true);paintSave()})}

/* ----- Accueil ----- */
function homeTab(w,c){var nz=c.zones.length,ng=c.gas.filter(function(g){return g.active}).length,ns=c.stores.filter(function(s){return s.active}).length;
 var h=el("div",{class:"hero"},[el("h1",{text:"Bonjour "+who()+" 👋"}),el("p",{text:"Voici ce qui est en ligne sur votre site. Vos changements apparaissent en quelques minutes."})]);
 var a=el("a",{class:"btn",href:SITE,target:"_blank",rel:"noopener"},[el("span",{text:"Voir le site"}),icon("ext")]);h.appendChild(a);w.appendChild(h);
 w.appendChild(el("div",{class:"stats"},[el("div",{class:"stat"},[el("b",{text:nz}),el("span",{text:"zones"})]),el("div",{class:"stat"},[el("b",{text:ng}),el("span",{text:"bouteilles"})]),el("div",{class:"stat"},[el("b",{text:ns}),el("span",{text:"enseignes"})])]));
 var items=[["livraison","Zones et prix de livraison","Modifier un tarif ou ajouter une zone desservie."],["livraison","Prix du gaz","Mettre à jour les bouteilles affichées."],["stores","Enseignes","Ajouter ou masquer une enseigne."],["vitrine","Services affichés sur l'accueil","Ajouter, modifier ou masquer un service."],["vitrine","Annonce et bandeau","Prévenir vos clients d'une fermeture ou d'une nouveauté."]];
 var card=el("div",{class:"card"},[el("h2",{text:"Que voulez-vous faire ?"})]);
 items.forEach(function(it){var b=el("button",{class:"btn ghost",type:"button"},[el("span",{text:it[1]})]);b.style.width="100%";b.style.justifyContent="flex-start";b.style.margin="6px 0";b.addEventListener("click",function(){if(it[1].indexOf("gaz")>-1)S.sub="gaz";else if(it[0]==="livraison")S.sub="zones";if(it[0]==="vitrine")S.vsub=it[1].indexOf("Services")>-1?"services":"annonce";go(it[0])});card.appendChild(b)});
 w.appendChild(card);
 if(c.updated)w.appendChild(el("p",{class:"hint ctr",text:"Dernière mise à jour du contenu : "+c.updated}))}

/* ----- Livraison : zones + gaz ----- */
function livraisonTab(w,c){var sg=el("div",{class:"seg",role:"tablist"},[["zones","Zones"],["gaz","Gaz"]].map(function(t){return el("button",{type:"button",class:S.sub===t[0]?"on":"",text:t[1],onclick:function(){S.sub=t[0];paint()}})}));w.appendChild(sg);
 if(S.sub==="zones"){w.appendChild(el("p",{class:"hint",text:"Un quartier par ligne. Le prix s'applique à tous les quartiers de la zone."}));
  c.zones.forEach(function(z,i){var ta=el("textarea",{class:"in",value:z.places.join("\n")});var cnt=el("div",{class:"cnt",text:z.places.length+" quartier"+(z.places.length>1?"s":"")});
   ta.addEventListener("input",function(){z.places=ta.value.split("\n").map(function(s){return s.trim()}).filter(Boolean);cnt.textContent=z.places.length+" quartier"+(z.places.length>1?"s":"");mark()});
   var pv=el("div",{class:"hint",text:"Vos clients verront : "+fcfa(z.price)});var money=el("div",{class:"money"});var pi=el("input",{class:"in",type:"number",inputMode:"numeric",value:z.price,min:100});pi.addEventListener("input",function(){z.price=pi.value===""?NaN:Number(pi.value);pv.textContent="Vos clients verront : "+fcfa(z.price);mark()});money.appendChild(pi);money.appendChild(el("i",{text:"FCFA"}));
   w.appendChild(el("div",{class:"card"},[el("div",{class:"row"},[el("span",{class:"zt t"+((i%8)+1),text:"Zone "+(i+1)}),el("span",{class:"sp"}),ib("up","Monter cette zone",function(){move(c.zones,i,-1)},"",i===0),ib("down","Descendre cette zone",function(){move(c.zones,i,1)},"",i===c.zones.length-1),ib("trash","Supprimer cette zone",function(){if(c.zones.length<2){toast("Il faut garder au moins une zone.",true);return}if(confirm("Supprimer la zone « "+(z.title||"sans nom")+" » et ses quartiers ?")){c.zones.splice(i,1);paint()}},"dng")]),
    field("Nom de la zone",z.title,function(v){z.title=v},{max:60}),el("label",{class:"l",text:"Prix de livraison"}),money,pv,el("label",{class:"l",text:"Quartiers"}),ta,cnt]))});
  if(c.zones.length<12)w.appendChild(el("button",{class:"btn alt",type:"button",onclick:function(){c.zones.push({id:0,price:1000,title:"Nouvelle zone",places:[]});paint();window.scrollTo(0,document.body.scrollHeight)}},[icon("plus"),el("span",{text:"Ajouter une zone"})]));
 }else{w.appendChild(el("p",{class:"hint",text:"Prix officiels des bouteilles. Désactivez « Affichée » pour masquer une taille sans la supprimer."}));
  c.gas.forEach(function(g,i){w.appendChild(el("div",{class:"card"},[el("div",{class:"row"},[el("div",{class:"g"},[field("Taille",g.size,function(v){g.size=v},{max:20,ph:"ex. 12,5 kg"})]),el("div",{class:"g"},[field("Prix (FCFA)",g.price,function(v){g.price=v},{type:"number",mode:"numeric"})])]),el("div",{class:"row"},[sw("Affichée",g.active,function(v){g.active=v}),el("span",{class:"sp"}),ib("up","Monter",function(){move(c.gas,i,-1)},"",i===0),ib("down","Descendre",function(){move(c.gas,i,1)},"",i===c.gas.length-1),ib("trash","Supprimer cette bouteille",function(){if(confirm("Supprimer la bouteille « "+(g.size||"sans nom")+" » ?")){c.gas.splice(i,1);paint()}},"dng")])]))});
  w.appendChild(el("button",{class:"btn alt",type:"button",onclick:function(){c.gas.push({size:"",price:1000,active:true});paint();window.scrollTo(0,document.body.scrollHeight)}},[icon("plus"),el("span",{text:"Ajouter une taille"})]))}}

/* ----- Enseignes ----- */
function storesTab(w,c){w.appendChild(el("p",{class:"hint",text:"Les enseignes où Ben Services commande pour les clients (page « Où commander »). Désactivez « Affichée » pour en retirer une du site sans la supprimer."}));
 c.stores.forEach(function(s,i){w.appendChild(el("div",{class:"card"},[field("Nom",s.name,function(v){s.name=v},{max:60}),field("Description courte",s.tagline,function(v){s.tagline=v},{max:80,ph:"ex. Pizzas et manakish"}),el("div",{class:"row"},[sw("Affichée",s.active,function(v){s.active=v}),el("span",{class:"sp"}),ib("up","Monter",function(){move(c.stores,i,-1)},"",i===0),ib("down","Descendre",function(){move(c.stores,i,1)},"",i===c.stores.length-1),ib("trash","Supprimer cette enseigne",function(){if(confirm("Supprimer l'enseigne « "+(s.name||"sans nom")+" » ?")){c.stores.splice(i,1);paint()}},"dng")])]))});
 w.appendChild(el("button",{class:"btn alt",type:"button",onclick:function(){c.stores.push({name:"",tagline:"",active:true});paint();window.scrollTo(0,document.body.scrollHeight)}},[icon("plus"),el("span",{text:"Ajouter une enseigne"})]))}

/* ----- Vitrine : annonce, bandeau, contact ----- */
function servicesView(w,c){w.appendChild(el("p",{class:"hint",text:"Les cartes « Ce que nous livrons pour vous » de la page d'accueil. Désactivez « Affichée » pour masquer un service sans le supprimer."}));
 c.services.forEach(function(v,i){var tx=el("textarea",{class:"in",value:v.text,maxLength:200});tx.style.minHeight="96px";var cn=el("div",{class:"cnt",text:v.text.length+"/200"});tx.addEventListener("input",function(){v.text=tx.value;cn.textContent=v.text.length+"/200";mark()});
  var ph=el("div",{class:"pick"},SVC_PH.map(function(o){var b=el("button",{type:"button",class:v.photo===o[0]?"on":"",title:o[2]},[el("img",{src:SITE+"/assets/img/"+o[1],alt:o[2],loading:"lazy"})]);b.setAttribute("aria-label",o[2]);b.setAttribute("aria-pressed",String(v.photo===o[0]));b.addEventListener("click",function(){v.photo=o[0];paint()});return b}));
  var ic=el("div",{class:"pick ic"},Object.keys(SVC_IC).map(function(k){var b=el("button",{type:"button",class:v.icon===k?"on":"",title:SVC_IC_LABEL[k]},[icon("s_"+k)]);b.setAttribute("aria-label",SVC_IC_LABEL[k]);b.setAttribute("aria-pressed",String(v.icon===k));b.addEventListener("click",function(){v.icon=k;paint()});return b}));
  w.appendChild(el("div",{class:"card"},[field("Titre",v.title,function(t){v.title=t},{max:40}),el("label",{class:"l",text:"Description"}),tx,cn,el("label",{class:"l",text:"Photo"}),ph,el("label",{class:"l",text:"Icône"}),ic,
   el("div",{class:"row",style:""},[sw("Affichée",v.active,function(x){v.active=x}),el("span",{class:"sp"}),ib("up","Monter",function(){move(c.services,i,-1)},"",i===0),ib("down","Descendre",function(){move(c.services,i,1)},"",i===c.services.length-1),ib("trash","Supprimer ce service",function(){if(c.services.length<2){toast("Gardez au moins un service.",true);return}if(confirm("Supprimer le service « "+(v.title||"sans titre")+" » ?")){c.services.splice(i,1);paint()}},"dng")])]))});
 if(c.services.length<8)w.appendChild(el("button",{class:"btn alt",type:"button",onclick:function(){c.services.push({title:"Nouveau service",text:"",photo:"superu",icon:"box",active:true});paint();window.scrollTo(0,document.body.scrollHeight)}},[icon("plus"),el("span",{text:"Ajouter un service"})]))}
function vitrineTab(w,c){var part=S.vsub;w.appendChild(el("div",{class:"seg",role:"tablist"},[["services","Services"],["annonce","Annonce"],["contact","Contact"]].map(function(t){return el("button",{type:"button",class:part===t[0]?"on":"",text:t[1],onclick:function(){S.vsub=t[0];paint();window.scrollTo(0,0)}})})));
 if(part==="services"){servicesView(w,c);return}
 var a=c.announcement,pv=el("div",{class:"prev",text:a.text||"Votre annonce apparaît ici"}),cnt=el("div",{class:"cnt",text:(a.text||"").length+"/140"});
 var ta=el("input",{class:"in",type:"text",maxLength:140,value:a.text,placeholder:"ex. Fermé le 25 décembre, réouverture le 26"});ta.addEventListener("input",function(){a.text=ta.value;pv.textContent=a.text||"Votre annonce apparaît ici";cnt.textContent=a.text.length+"/140";mark()});
 if(part==="annonce")w.appendChild(el("div",{class:"card"},[el("h2",{text:"Annonce"}),el("p",{class:"hint",text:"Un bandeau affiché tout en haut de chaque page du site."}),sw("Afficher l'annonce",a.active,function(v){a.active=v}),el("label",{class:"l",text:"Texte"}),ta,cnt,pv]));
 var chips=el("div",{class:"chips"});var mp=el("div",{class:"mq"});function pm(){mp.textContent=c.marquee.join("  •  ")}
 function drawChips(){chips.innerHTML="";c.marquee.forEach(function(m,i){var l=el("button",{type:"button",text:"‹",title:"Reculer"}),r=el("button",{type:"button",text:"›",title:"Avancer"}),x=el("button",{type:"button",text:"×",title:"Retirer"});l.setAttribute("aria-label","Reculer "+m);r.setAttribute("aria-label","Avancer "+m);x.setAttribute("aria-label","Retirer "+m);
  l.addEventListener("click",function(){if(i>0){var t=c.marquee[i];c.marquee[i]=c.marquee[i-1];c.marquee[i-1]=t;drawChips();pm();mark()}});r.addEventListener("click",function(){if(i<c.marquee.length-1){var t=c.marquee[i];c.marquee[i]=c.marquee[i+1];c.marquee[i+1]=t;drawChips();pm();mark()}});
  x.addEventListener("click",function(){if(c.marquee.length<2){toast("Gardez au moins un mot dans le bandeau.",true);return}c.marquee.splice(i,1);drawChips();pm();mark()});
  chips.appendChild(el("span",{class:"chip"},[el("span",{text:m}),l,r,x]))})}
 var ni=el("input",{class:"in",type:"text",maxLength:40,placeholder:"Ajouter un mot ou une enseigne"});function add(){var v=ni.value.replace(/\s+/g," ").trim();if(!v)return;if(c.marquee.length>=24){toast("24 mots au maximum.",true);return}c.marquee.push(v);ni.value="";drawChips();pm();mark()}
 ni.addEventListener("keydown",function(e){if(e.key==="Enter"){e.preventDefault();add()}});drawChips();pm();
 if(part==="annonce")w.appendChild(el("div",{class:"card"},[el("h2",{text:"Bandeau défilant"}),el("p",{class:"hint",text:"Les mots qui défilent sous l'accueil. Les flèches changent l'ordre, la croix retire un mot."}),chips,el("div",{class:"row"},[el("div",{class:"g"},[ni]),el("button",{class:"btn",type:"button",text:"Ajouter",onclick:add})]),mp]));
 var co=c.company;if(part==="contact")w.appendChild(el("div",{class:"card"},[el("h2",{text:"Contact et horaires"}),field("Téléphone affiché sur le site",co.phoneDisplay,function(v){co.phoneDisplay=v},{max:30}),field("Téléphone du bouton Appeler (avec +242)",co.phoneTel,function(v){co.phoneTel=v},{mode:"tel",max:20}),field("Horaires",co.hours,function(v){co.hours=v},{max:80})]));
 if(part==="contact"&&S.role==="super")w.appendChild(el("div",{class:"card"},[el("h2",{text:"Réservé au super admin"}),el("p",{class:"hint",text:"Ces réglages changent la façon dont les clients vous écrivent. L'administrateur ne les voit pas."}),
  field("Numéro WhatsApp (chiffres, avec l'indicatif, sans +)",co.whatsapp,function(v){co.whatsapp=v},{mode:"numeric",max:15}),field("Lien TikTok",co.socials.tiktok,function(v){co.socials.tiktok=v}),field("Lien Facebook",co.socials.facebook,function(v){co.socials.facebook=v}),field("Lien Instagram (vide = masqué)",co.socials.instagram,function(v){co.socials.instagram=v}),
  field("Note sous la grille des tarifs",c.zonesNote||"",function(v){c.zonesNote=v},{area:true,max:700})]))}

/* ----- Compte ----- */
function shrink(file){return new Promise(function(ok,ko){var fr=new FileReader();fr.onerror=function(){ko(new Error("Lecture impossible"))};fr.onload=function(){var im=new Image();im.onerror=function(){ko(new Error("Image illisible"))};im.onload=function(){var s=Math.min(im.width,im.height),cv=document.createElement("canvas");cv.width=cv.height=192;cv.getContext("2d").drawImage(im,(im.width-s)/2,(im.height-s)/2,s,s,0,0,192,192);ok(cv.toDataURL("image/jpeg",0.82))};im.src=fr.result};fr.readAsDataURL(file)})}
function compteTab(w,c){var big=avatar("big");w.appendChild(el("div",{class:"card ctr"},[big]));var card=w.lastChild;var nm=S.name;
 var fi=el("input",{type:"file",accept:"image/*",class:"hide"});fi.addEventListener("change",function(){if(!fi.files[0])return;shrink(fi.files[0]).then(function(d){S.avatar=d;return api("PUT","/api/account",{name:S.name,avatar:d})}).then(function(){toast("Photo enregistrée.");paint()}).catch(function(e){toast(e.message,true)})});
 card.appendChild(el("button",{class:"btn alt",type:"button",text:"Changer la photo",onclick:function(){fi.click()}}));card.appendChild(fi);
 if(S.avatar)card.appendChild(el("button",{class:"btn ghost",type:"button",text:"Retirer la photo",onclick:function(){S.avatar="";api("PUT","/api/account",{name:S.name,avatar:""}).then(function(){toast("Photo retirée.");paint()}).catch(function(e){toast(e.message,true)})}}));
 var ni=el("input",{class:"in",type:"text",maxLength:40,value:S.name,placeholder:"Votre prénom"});ni.addEventListener("input",function(){nm=ni.value});
 w.appendChild(el("div",{class:"card"},[el("h2",{text:"Mon profil"}),el("label",{class:"l",text:"Nom affiché"}),ni,el("div",{class:"row"},[el("span",{class:"sp"}),el("button",{class:"btn",type:"button",text:"Enregistrer le nom",onclick:function(){api("PUT","/api/account",{name:nm,avatar:S.avatar}).then(function(r){S.name=r.name;toast("Nom enregistré.");paint()}).catch(function(e){toast(e.message,true)})}})])]));
 function pwCard(title,hint,fields,label,run){var inputs=fields.map(function(f){return el("input",{class:"in",type:"password",autocomplete:f[2],placeholder:f[1]})});var kids=[el("h2",{text:title}),el("p",{class:"hint",text:hint})];fields.forEach(function(f,i){kids.push(el("label",{class:"l",text:f[0]}));kids.push(inputs[i])});
  kids.push(el("div",{class:"row"},[el("span",{class:"sp"}),el("button",{class:"btn",type:"button",text:label,onclick:function(){run(inputs.map(function(i){return i.value}),inputs)}})]));return el("div",{class:"card"},kids)}
 w.appendChild(pwCard("Changer mon mot de passe","12 caractères au minimum. Vous resterez connecté sur cet appareil ; les autres appareils seront déconnectés.",[["Mot de passe actuel","","current-password"],["Nouveau mot de passe","12 caractères minimum","new-password"],["Confirmer le nouveau mot de passe","","new-password"]],"Changer le mot de passe",function(v,inp){
  if(v[1]!==v[2]){toast("Les deux nouveaux mots de passe ne sont pas identiques.",true);return}
  api("POST","/api/password",{current:v[0],next:v[1]}).then(function(){inp.forEach(function(i){i.value=""});toast("Mot de passe changé.")}).catch(function(e){toast(e.message,true)})}));
 if(S.role==="super")w.appendChild(pwCard("Mot de passe de l'administrateur","Si votre frère a oublié son mot de passe, définissez-en un nouveau ici et communiquez-le lui par un canal privé. Il pourra ensuite le changer lui-même.",[["Nouveau mot de passe de l'administrateur","12 caractères minimum","new-password"]],"Réinitialiser",function(v,inp){
  api("POST","/api/reset-admin",{next:v[0]}).then(function(){inp[0].value="";toast("Mot de passe de l'administrateur réinitialisé.")}).catch(function(e){toast(e.message,true)})}));
 w.appendChild(el("button",{class:"btn dng",type:"button",text:"Se déconnecter",onclick:function(){if(dirty()&&!confirm("Des modifications ne sont pas enregistrées. Quitter quand même ?"))return;api("POST","/api/logout").then(function(){S.content=null;loginView()})}}))}

window.addEventListener("beforeunload",function(e){if(S.content&&dirty()){e.preventDefault();e.returnValue=""}});
load();
})();
</script></body></html>`;
