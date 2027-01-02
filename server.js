require('dotenv').config();
const express    = require('express');
const cors       = require('cors');
const crypto     = require('crypto');
const stripe     = require('stripe')(process.env.STRIPE_SECRET_KEY);
const https = require('https');
const rateLimit  = require('express-rate-limit');
const helmet     = require('helmet');

const app = express();

// Nécessaire pour Render (proxy) — permet au rate limiter de lire la vraie IP
app.set("trust proxy", 1);

// ─── SÉCURITÉ — Headers HTTP ──────────────────────────────────────────────────
app.use(helmet({ contentSecurityPolicy: false, crossOriginEmbedderPolicy: false }));

// ─── CORS ─────────────────────────────────────────────────────────────────────
const ALLOWED_ORIGINS = [
  process.env.FRONTEND_URL,
  'https://lateliersouvenirs.fr',
  'https://www.lateliersouvenirs.fr',
  'https://lateliersouvenirs.pages.dev',
  'http://localhost:5500',
  'http://127.0.0.1:5500',
].filter(Boolean);

app.use(cors({
  origin: (origin, cb) => {
    if (!origin || ALLOWED_ORIGINS.includes(origin)) return cb(null, true);
    cb(new Error('Origine non autorisée'));
  }
}));

// ─── SANTÉ (avant la limite globale) ─────────────────────────────────────────
// Les robots de surveillance (UptimeRobot, cron-job.org) appellent /health très souvent :
// cette route ne doit jamais être bloquée par la limite de requêtes ci-dessous.
app.get('/health', (req, res) => {
  res.json({ status: 'ok', service: "L'Atelier Souvenirs API", secure: true });
});

// ─── CLÉ DES ROUTES DE MAINTENANCE ───────────────────────────────────────────
// Accepte la clé dans l'en-tête « x-key » (préférable : elle ne reste ni dans l'historique
// ni dans les journaux) ou, comme avant, dans l'adresse (?key=…) pour ne rien casser.
function keyOk(req) {
  const secret = process.env.FOLLOWUP_SECRET;
  if (!secret) return false;
  const given = String(req.get('x-key') || req.query.key || '');
  const a = Buffer.from(given), b = Buffer.from(secret);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

// ─── RATE LIMITING ────────────────────────────────────────────────────────────
app.use(rateLimit({
  windowMs: 15 * 60 * 1000, max: 100,
  message: { error: 'Trop de requêtes, réessayez dans quelques minutes.' },
}));

const stripeLimiter = rateLimit({
  windowMs: 10 * 60 * 1000, max: 25,
  message: { error: 'Trop de tentatives de paiement. Réessayez dans 10 minutes.' },
});

const reviewLimiter = rateLimit({
  windowMs: 60 * 60 * 1000, max: 5,
  message: { error: 'Trop d\'avis soumis. Réessayez dans une heure.' },
});

// ─── SANITISATION ─────────────────────────────────────────────────────────────
function sanitizeString(str, maxLen = 500) {
  if (typeof str !== 'string') return '';
  return str.trim().slice(0, maxLen)
    .replace(/<[^>]*>/g, '')
    .replace(/[<>"'`;]/g, '')
    .replace(/[\x00-\x1F\x7F]/g, '');
}

// Pour noms et adresses : on garde les apostrophes (rue de l'Église, D'Angelo…),
// que sanitizeString supprime. L'échappement HTML se fait à l'affichage (escHtml).
function cleanText(str, maxLen = 200) {
  if (typeof str !== 'string') return '';
  return str.replace(/[\x00-\x1F\x7F]/g, '').replace(/<[^>]*>/g, '').replace(/[<>`;]/g, '').trim().slice(0, maxLen);
}
function escHtml(str) {
  return String(str == null ? '' : str).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}
const TEXT_META_KEYS = new Set([
  'client_nom', 'client_prenom', 'client_nom_famille',
  'mr_point_nom', 'mr_point_adr', 'mr_point_ville',
  'home_street', 'home_street2', 'home_ville',
]);

// items_json a besoin de ses guillemets pour rester du JSON valide —
// sanitizeString les détruirait. On valide la structure autrement :
// on parse, on vérifie que c'est bien un tableau, on re-sérialise proprement.

// Couleur du texte choisie par le client : on affiche le code hexadécimal (pour
// recréer le visuel à l'identique dans Canva) avec une pastille et un nom.
const COLOR_NAMES = { '#ffffff': 'blanc', '#1c1c1e': 'noir', '#e05a45': 'corail', '#c49a3c': 'doré', '#4a9b8e': 'vert d\'eau', '#f5d499': 'crème' };
function colorTag(i) {
  const c = String((i && i.customColor) || '').trim().toLowerCase();
  if (!/^#[0-9a-f]{6}$/.test(c)) return '';
  const name = COLOR_NAMES[c] ? ` (${COLOR_NAMES[c]})` : '';
  return ` — couleur : <span style="display:inline-block;width:11px;height:11px;border:1px solid #999;border-radius:3px;background:${c};vertical-align:middle"></span> <strong>${c.toUpperCase()}</strong>${name}`;
}

function sanitizeItemsJson(str) {
  if (typeof str !== 'string') return '';
  try {
    const parsed = JSON.parse(str.trim().slice(0, 20000));
    if (!Array.isArray(parsed)) return '';
    const ids = a => (Array.isArray(a) ? a : []).map(String).filter(x => UUID_RE.test(x)).slice(0, 10);
    parsed.forEach(it => {
      if (!it || typeof it !== 'object') return;
      it.photoIds = ids(it.photoIds);
      it.previewId = UUID_RE.test(String(it.previewId || '')) ? String(it.previewId) : '';
      if (!it.photoIds.length) delete it.photoIds;
      if (!it.previewId) delete it.previewId;
    });
    return JSON.stringify(parsed.slice(0, 50)); // borne raisonnable du nombre d'articles
  } catch {
    return '';
  }
}

// ─── GARDE-FOU SUR LE MONTANT ────────────────────────────────────────────────
// Le montant du paiement est calculé par le navigateur du client. Le serveur ne
// peut donc pas lui faire confiance aveuglément : il recalcule un MINIMUM
// plausible à partir de la liste des articles et refuse un montant en dessous.
// Ce minimum est volontairement large (prix unitaire le plus bas possible de
// chaque produit, tarifs dégressifs inclus, moins 15 % pour le meilleur code
// promo, frais de port non comptés) : un vrai client ne peut pas descendre
// dessous, même avec un code promo.
// ► Quand tu ajoutes un nouveau produit au site, ajoute-le aussi ici
//   (sinon il est compté au prix de PRICE_FLOOR_DEFAULT).
const PRICE_FLOORS = [
  ['magnet frigo', 5],          // 7 € à l'unité, puis 15 € les 3, +5 € par magnet en plus
  ['coque', 20],
  ['puzzle photo', 20],         // A4 20 €, les cadres plus grands coûtent plus cher
  ['grand puzzle', 35],
  ['cadre a4', 20],             // 25 € à l'unité, 60 € les 3
  ['sous-verres', 3],           // 5 € à l'unité, jusqu'à 3 € à partir de 7
  ['etui', 35],
  ['tapis de souris', 10],
  ['marque-page', 7],
  ['panneau', 10],              // Bébé à bord
  ['carnet de voyage', 12.9],
];
const PRICE_FLOOR_DEFAULT = 5;
const MAX_PROMO_PERCENT = 0.15; // EMMA15 est le code le plus fort

function normName(str) {
  return String(str || '').toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').trim();
}

// Renvoie { status: 'ok' | 'low' | 'unreadable', minCents }
function checkOrderAmount(itemsJsonStr, amountCents) {
  let items;
  try { items = JSON.parse(itemsJsonStr); } catch { return { status: 'unreadable', minCents: 0 }; }
  if (!Array.isArray(items) || !items.length) return { status: 'unreadable', minCents: 0 };
  let sum = 0;
  items.forEach(it => {
    if (!it || typeof it !== 'object' || !(parseFloat(it.price) > 0)) return; // lignes de remise ignorées
    const qty = sanitizeNumber(it.quantity, 1, 99) || 1;
    const n = normName(it.name);
    const hit = PRICE_FLOORS.find(([key]) => n.startsWith(key));
    sum += (hit ? hit[1] : PRICE_FLOOR_DEFAULT) * qty;
  });
  const minCents = Math.max(50, Math.floor(sum * (1 - MAX_PROMO_PERCENT) * 100) - 2);
  return { status: amountCents < minCents ? 'low' : 'ok', minCents };
}

// Stripe refuse toute valeur de metadata de plus de 500 caractères. Avec 4 articles
// distincts ou plus, la liste des produits (items_json) dépassait cette limite et la
// création du paiement échouait : le client voyait « le formulaire de paiement n'a pas
// pu se charger ». On découpe donc les longues valeurs sur plusieurs clés
// (items_json, items_json_2, items_json_3…) et on les recolle à la lecture.
// Même principe pour les identifiants de photos (photo_ids, preview_ids).
const META_CHUNK = 450; // marge sous la limite de 500
const META_MAX_CHUNKS = { items_json: 8, photo_ids: 4, preview_ids: 4, fiche_json: 8 };

function setChunkedMetadata(target, key, value, clearUnused = false) {
  const maxChunks = META_MAX_CHUNKS[key] || 1;
  const cap = META_CHUNK * maxChunks;
  value = String(value || '');
  if (value.length > cap) value = value.slice(0, cap);
  let pos = 0, n = 0;
  while (pos < value.length && n < maxChunks) {
    let end = Math.min(pos + META_CHUNK, value.length);
    // ne jamais couper au milieu d'un emoji (paire de substitution UTF-16)
    const last = value.charCodeAt(end - 1);
    if (end < value.length && last >= 0xD800 && last <= 0xDBFF) end -= 1;
    target[n === 0 ? key : key + '_' + (n + 1)] = value.slice(pos, end);
    pos = end; n++;
  }
  // Mise à jour : les anciens morceaux inutilisés doivent être effacés (chaîne vide chez Stripe)
  if (clearUnused) {
    if (n === 0) target[key] = '';
    for (let k = Math.max(n, 1) + 1; k <= maxChunks; k++) target[key + '_' + k] = '';
  }
}

function readChunkedMetadata(md, key) {
  md = md || {};
  let out = md[key] || '';
  for (let n = 2; n <= (META_MAX_CHUNKS[key] || 1); n++) {
    if (md[key + '_' + n]) out += md[key + '_' + n];
  }
  return out;
}

function setItemsMetadata(target, json) {
  if (!json) return;
  const cap = META_CHUNK * META_MAX_CHUNKS.items_json;
  if (json.length > cap) {
    // Panier exceptionnellement gros : version compacte, puis on retire les dernières lignes
    const arr = JSON.parse(json).map(i => ({
      name: String(i.name || '').slice(0, 60), price: i.price, quantity: i.quantity,
      customText: String(i.customText || '').slice(0, 30),
    }));
    json = JSON.stringify(arr);
    while (json.length > cap && arr.length > 1) { arr.pop(); json = JSON.stringify(arr); }
  }
  setChunkedMetadata(target, 'items_json', json);
}

function readItemsJson(md) {
  return readChunkedMetadata(md, 'items_json') || '[]';
}

// Identifiants de photos : uniquement des UUID séparés par des virgules.
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
function sanitizePhotoIds(str) {
  return String(str || '').split(',').map(x => x.trim()).filter(x => UUID_RE.test(x)).join(',');
}

function sanitizeEmail(email) {
  if (typeof email !== 'string') return '';
  const c = email.trim().toLowerCase().slice(0, 254);
  return /^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$/.test(c) ? c : '';
}

function sanitizeNumber(val, min, max) {
  const n = parseInt(val);
  return (!isNaN(n) && n >= min && n <= max) ? n : null;
}

const VALID_PRODUCTS = ['Coque de téléphone', 'Magnet frigo', 'Puzzle A4', 'Cadre A4 sur plaque aluminium', 'Sous-verres ronds personnalisés', 'Étui à rabat personnalisé', 'Tapis de souris', 'Marque-page personnalisé', 'Carnet de voyage personnalisé', 'Prestation événementielle', 'Autre produit', 'Grand puzzle', 'Grand puzzle 210 pièces', 'Panneau Bébé à bord personnalisé'];
const COUNTRY_NAMES = {
  FR: 'France', BE: 'Belgique', LU: 'Luxembourg', ES: 'Espagne',
  PT: 'Portugal', DE: 'Allemagne', IT: 'Italie', AT: 'Autriche', CH: 'Suisse',
};

// ─── MAILER (via l'API Resend en HTTPS — le SMTP sortant est bloqué sur Render gratuit) ─
function sendEmailResend({ to, subject, html, attachments = [] }) {
  return new Promise((resolve, reject) => {
    if (!process.env.RESEND_API_KEY) {
      console.log('⚠️ RESEND_API_KEY non configurée');
      return resolve(null);
    }
    const payload = JSON.stringify({
      from: process.env.RESEND_FROM || "L'Atelier Souvenirs <onboarding@resend.dev>",
      to: [to],
      reply_to: 'latelierdu83@gmail.com',
      subject,
      html,
      attachments: attachments.map(a => ({ filename: a.filename, content: a.content })),
    });
    const req = https.request({
      hostname: 'api.resend.com',
      path: '/emails',
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${process.env.RESEND_API_KEY}`,
        'Content-Type': 'application/json',
        'Content-Length': Buffer.byteLength(payload),
      },
      timeout: 15000,
    }, (res) => {
      let body = '';
      res.on('data', c => body += c);
      res.on('end', () => {
        if (res.statusCode >= 200 && res.statusCode < 300) resolve(JSON.parse(body || '{}'));
        else reject(new Error(`Resend ${res.statusCode} : ${body}`));
      });
    });
    req.on('timeout', () => { req.destroy(); reject(new Error('Resend : délai de connexion dépassé')); });
    req.on('error', reject);
    req.write(payload);
    req.end();
  });
}

async function sendOrderConfirmationEmail({ email, name, items, total, orderId, mrPoint, homeAddress, photosMissing = 0 }) {
  const safeName = escHtml(cleanText(name, 100));
  const safeId   = sanitizeString(orderId, 50);
  const itemsHtml = items.map(i => `
    <tr>
      <td style="padding:8px 12px;border-bottom:1px solid #eee">${sanitizeString(i.name, 100)}${i.customText ? `<br><span style="font-size:11px;color:#7a7570">Personnalisation : « ${sanitizeString(i.customText, 200)} »${i.customFont ? ` — police : ${sanitizeString(i.customFont, 50)}` : ''}</span>` : ''}</td>
      <td style="padding:8px 12px;border-bottom:1px solid #eee;text-align:center">×${sanitizeNumber(i.quantity,1,99)||1}</td>
      <td style="padding:8px 12px;border-bottom:1px solid #eee;text-align:right">${(parseFloat(i.price)*parseInt(i.quantity)).toFixed(2)} €</td>
    </tr>`).join('');

  const mrHtml = mrPoint ? `
    <div style="background:#f0fdf4;border:1px solid #86efac;border-radius:10px;padding:16px;margin-top:12px;font-size:13px;color:#2c3e35">
      📍 <strong>Point relais Mondial Relay</strong><br>
      ${escHtml(cleanText(mrPoint.nom, 100))}<br>
      ${escHtml(cleanText(mrPoint.adresse, 200))}, ${escHtml(cleanText(mrPoint.cp, 10))} ${escHtml(cleanText(mrPoint.ville, 100))}
    </div>` : homeAddress ? `
    <div style="background:#f0fdf4;border:1px solid #86efac;border-radius:10px;padding:16px;margin-top:12px;font-size:13px;color:#2c3e35">
      📦 <strong>Livraison à domicile (Colissimo)</strong><br>
      ${escHtml(cleanText(homeAddress.street, 200))}<br>
      ${escHtml(cleanText(homeAddress.cp, 10))} ${escHtml(cleanText(homeAddress.ville, 100))}, ${escHtml(COUNTRY_NAMES[homeAddress.pays] || homeAddress.pays)}
    </div>` : '';

  await sendEmailResend({
    to: email,
    subject: `✅ Commande confirmée — L'Atelier Souvenirs`,
    html: `<!DOCTYPE html><html lang="fr"><head><meta charset="UTF-8"></head>
<body style="margin:0;padding:0;background:#faf8f5;font-family:Arial,sans-serif">
<div style="max-width:560px;margin:0 auto;padding:32px 16px">
  <div style="text-align:center;margin-bottom:32px">
    <div style="font-size:22px;font-weight:700;color:#2c3e35">L'Atelier <span style="color:#e05a45;font-style:italic">Souvenirs</span></div>
    <div style="font-size:12px;color:#7a7570;margin-top:4px">Atelier du sud de la France · Personnalisation par sublimation</div>
  </div>
  <div style="background:#fff;border-radius:16px;padding:28px;margin-bottom:16px;border:1px solid #e8e4df">
    <h1 style="font-size:20px;font-weight:700;color:#2c3e35;text-align:center;margin:0 0 8px">✅ Commande confirmée !</h1>
    <p style="font-size:14px;color:#7a7570;text-align:center;margin:0 0 20px">Bonjour ${safeName}, merci pour votre commande !</p>
    <table style="width:100%;border-collapse:collapse;margin-bottom:16px">
      <thead><tr style="background:#faf8f5">
        <th style="padding:8px 12px;text-align:left;font-size:12px;color:#7a7570">Produit</th>
        <th style="padding:8px 12px;text-align:center;font-size:12px;color:#7a7570">Qté</th>
        <th style="padding:8px 12px;text-align:right;font-size:12px;color:#7a7570">Prix</th>
      </tr></thead>
      <tbody>${itemsHtml}</tbody>
      <tfoot><tr>
        <td colspan="2" style="padding:12px;font-weight:700;color:#2c3e35">Total</td>
        <td style="padding:12px;font-weight:700;color:#c49a3c;text-align:right;font-size:18px">${parseFloat(total).toFixed(2)} €</td>
      </tr></tfoot>
    </table>
    ${mrHtml}
    <div style="background:#faf8f5;border-radius:10px;padding:16px;font-size:13px;color:#2c3e35;line-height:2;margin-top:12px">
  🎨 Votre commande est préparée sous 72 h maximum, le plus souvent dans les 24 h<br>
📦 Livraison ensuite en 3 à 5 jours ouvrés<br>
🚚 En point relais Mondial Relay
    </div>
    ${photosMissing > 0 ? `<div style="background:#fef2f2;border:1px solid #fca5a5;border-radius:10px;padding:16px;font-size:13px;color:#7f1d1d;margin-bottom:12px;line-height:1.6">
      📸 <strong>Il nous manque ${photosMissing > 1 ? 'des photos' : 'une photo'} !</strong> Un souci technique nous a empêchés de récupérer ${photosMissing > 1 ? `${photosMissing} de vos photos` : 'une de vos photos'}. Pas d'inquiétude : envoyez-les simplement sur WhatsApp au 06 46 29 17 45, en précisant le modèle de chaque coque. Nous lançons la fabrication dès réception.
    </div>` : ''}
    <div style="background:#fff7ed;border:1px solid #fde0b0;border-radius:10px;padding:16px;font-size:13px;color:#2c3e35;line-height:1.6;margin-top:12px">
      💡 <strong>L'aperçu vu en ligne n'est qu'indicatif.</strong> On retouche chaque photo à la main avant impression (cadrage, recentrage, qualité) pour un rendu optimal — ce n'est pas parce que l'aperçu semble imparfait que le résultat final le sera. Si votre photo nécessite un ajustement important, on vous recontacte avant de l'imprimer.
    </div>
  </div>
  <div style="background:#fff;border-radius:16px;padding:24px;text-align:center;border:1px solid #e8e4df;margin-bottom:16px">
    <h2 style="font-size:16px;font-weight:700;color:#2c3e35;margin:0 0 8px">⭐ Votre avis compte !</h2>
    <p style="font-size:13px;color:#7a7570;margin:0 0 16px">Une fois votre colis reçu, partagez votre expérience !</p>
    <a href="${process.env.FRONTEND_URL}/review.html" style="display:inline-block;background:#e05a45;color:#fff;text-decoration:none;padding:12px 28px;border-radius:10px;font-weight:600;font-size:14px">✍️ Laisser un avis</a>
        <p style="font-size:13px;color:#7a7570;margin:14px 0 0">Ou, si vous préférez, sur <a href="https://g.page/r/CS2f3L3i-0UtECE/review" style="color:#e05a45;font-weight:600">Google</a>.</p>
  </div>
  <div style="text-align:center;font-size:11px;color:#7a7570;padding-top:16px">
    <p>© 2026 L'Atelier Souvenirs · Atelier du sud de la France</p>
    <p style="margin-top:4px">Réf. : #${safeId.slice(-8).toUpperCase()}</p>
  </div>
</div></body></html>`
  });
  console.log(`📧 Email envoyé à ${email}`);
}

// ─── FICHE D'EXPÉDITION (tout ce que demande Boxtal, prêt à recopier) ─────────
function shippingSheetHtml({ prenom, nomFamille, name, email, phone, homeAddress, mrPoint, pays }) {
  let p = (prenom || '').trim(), n = (nomFamille || '').trim();
  if (!p && !n && name) { const parts = String(name).trim().split(/\s+/); p = parts.shift() || ''; n = parts.join(' '); }
  const row = (label, value) => value
    ? `<tr><td style="padding:3px 12px 3px 0;color:#7a7570;white-space:nowrap;vertical-align:top;font-size:13px">${label}</td><td style="padding:3px 0;color:#2c3e35;font-weight:600;font-size:14px">${escHtml(value)}</td></tr>` : '';
  const paysName = COUNTRY_NAMES[pays] || pays || '';
  const hasStreet = !!(homeAddress && homeAddress.street);
  const mode = mrPoint ? 'Mondial Relay — point relais' : (homeAddress ? 'Colissimo — domicile' : '');
  const contact = [phone ? `📞 ${escHtml(phone)}` : '', email ? `✉️ ${escHtml(email)}` : ''].filter(Boolean).join(' — ');
  const warn = (!hasStreet && pays === 'FR')
    ? `<div style="background:#fef2f2;border:1px solid #fca5a5;border-radius:8px;padding:10px 12px;margin-top:10px;font-size:13px;color:#b91c1c;line-height:1.5">⚠️ <strong>Adresse du client non renseignée</strong> (commande passée avec l'ancien formulaire). Demande-la avant d'éditer l'étiquette${contact ? ' : ' + contact : ''}.</div>` : '';
  return `<div style="background:#fffbeb;border:1px solid #f5d499;border-radius:10px;padding:14px 16px;margin:14px 0 0">
    <div style="font-size:11px;letter-spacing:1.5px;font-weight:700;color:#8a6a1a;margin-bottom:8px">📦 FICHE D'EXPÉDITION — À RECOPIER DANS BOXTAL</div>
    <table style="border-collapse:collapse"><tbody>
      ${row('Mode', mode)}
      ${row('Prénom', p)}
      ${row('Nom', n)}
      ${row('E-mail', email)}
      ${row('Téléphone', phone)}
      ${row('Adresse', hasStreet ? homeAddress.street : '')}
      ${row('Complément', hasStreet ? homeAddress.street2 : '')}
      ${row('Code postal', homeAddress ? homeAddress.cp : '')}
      ${row('Ville', homeAddress ? homeAddress.ville : '')}
      ${row('Pays', paysName)}
      ${mrPoint ? `<tr><td colspan="2" style="padding:10px 0 2px;font-size:11px;letter-spacing:1px;font-weight:700;color:#8a6a1a">POINT RELAIS CHOISI</td></tr>
      ${row('Code relais', mrPoint.id)}
      ${row('Nom', mrPoint.nom)}
      ${row('Adresse', mrPoint.adresse)}
      ${row('CP / Ville', [mrPoint.cp, mrPoint.ville].filter(Boolean).join(' '))}` : ''}
    </tbody></table>${warn}
  </div>`;
}


// ─── FICHE DE FABRICATION (réglages exacts de la création du client) ─────────
// Le site envoie, pour chaque coque, les réglages utilisés (photo, texte, police, taille,
// couleur, stickers…). On les valide ici (aucune confiance dans ce qui arrive du navigateur),
// puis on les affiche dans l'e-mail propriétaire pour refaire la création à l'identique.
const FICHE_COLOR_RE = /^#[0-9a-fA-F]{6}$/;
function ficheNum(v, min, max, def = 0) { const n = Number(v); return Number.isFinite(n) ? Math.min(max, Math.max(min, n)) : def; }
function ficheStr(v, max) { return cleanText(String(v == null ? '' : v), max); }
function ficheColor(v, def = '#ffffff') { return FICHE_COLOR_RE.test(String(v || '')) ? String(v).toLowerCase() : def; }
function sanitizeFichePhoto(ph) {
  ph = ph || {};
  const o = {
    x: ficheNum(ph.x, -5000, 5000), y: ficheNum(ph.y, -5000, 5000), zoom: ficheNum(ph.zoom, 0.001, 20, 1),
    rot: ficheNum(ph.rot, -360, 360), flip: ph.flip === -1 ? -1 : 1,
    filter: ficheStr(ph.filter || 'orig', 20), fk: ficheNum(ph.fk, 0, 1, 1),
  };
  if (ph.zr != null) o.zr = ficheNum(ph.zr, 0.01, 100, 1);
  if (ph.fl) o.fl = ficheStr(ph.fl, 30);
  if (ph.mmx != null) { o.mmx = ficheNum(ph.mmx, -500, 500); o.mmy = ficheNum(ph.mmy, -500, 500); }
  return o;
}
function sanitizeFicheText(t) {
  t = t || {}; const tx = t.txt || {};
  const o = { text: ficheStr(t.text, 200), font: ficheStr(t.font, 50), size: ficheNum(t.size, 4, 200, 18),
    txt: { color: ficheColor(tx.color), pos: ['top', 'center', 'bottom'].includes(tx.pos) ? tx.pos : 'bottom',
           x: tx.x == null ? null : ficheNum(tx.x, -5000, 5000), y: tx.y == null ? null : ficheNum(tx.y, -5000, 5000) } };
  if (tx.px != null) { o.txt.px = ficheNum(tx.px, -50, 150); o.txt.py = ficheNum(tx.py, -50, 150); }
  return o;
}
const FICHE_LAYOUTS = ['one', 'h2', 'v2', 't3', 'q4'];
const FICHE_FRAMES = { polaroid: 'Polaroïd', fin: 'Bordure fine', epais: 'Bordure épaisse', arrondi: 'Cadre arrondi', double: 'Double liseré', arche: 'Arche' };
function sanitizeFicheEdit(e) {
  if (!e || typeof e !== 'object') return null;
  const ph = e.photo || {}, tx = e.txt || {};
  const out = {
    v: 1,
    variant: ficheStr(e.variant, 80), imgName: ficheStr(e.imgName, 80),
    photo: sanitizeFichePhoto(ph),
    text: ficheStr(e.text, 200), font: ficheStr(e.font, 50), size: ficheNum(e.size, 4, 200, 18),
    txt: { color: ficheColor(tx.color), pos: ['top', 'center', 'bottom'].includes(tx.pos) ? tx.pos : 'bottom',
           x: tx.x == null ? null : ficheNum(tx.x, -5000, 5000), y: tx.y == null ? null : ficheNum(tx.y, -5000, 5000) },
    stickers: (Array.isArray(e.stickers) ? e.stickers : []).slice(0, 30).map(t => ({
      k: ficheStr(t && t.k, 30), x: ficheNum(t && t.x, -2, 3), y: ficheNum(t && t.y, -2, 3),
      s: ficheNum(t && t.s, 0.01, 3, 0.3), rot: ficheNum(t && t.rot, -360, 360), col: ficheColor(t && t.col),
      nm: ficheStr(t && t.nm, 30),
    })),
    note: ficheStr(e.note, 300),
  };
  // plusieurs textes (2 à 4) : chacun avec sa police, sa taille, sa couleur et sa position
  if (Array.isArray(e.texts) && e.texts.length > 1) {
    const tl = e.texts.slice(0, 4).map(sanitizeFicheText).filter(t => t.text);
    if (tl.length > 1) out.texts = tl;
  }
  // cadre plein format posé sur la photo (forme + couleur)
  if (e.frame && Object.prototype.hasOwnProperty.call(FICHE_FRAMES, e.frame.k)) out.frame = { k: e.frame.k, col: ficheColor(e.frame.col), nm: FICHE_FRAMES[e.frame.k] };
  // plusieurs photos (grille) : disposition, espace, et le cadrage de chaque case
  if (e.grid && FICHE_LAYOUTS.includes(e.grid.layout) && e.grid.layout !== 'one' && Array.isArray(e.cells)) {
    const want = { h2: 2, v2: 2, t3: 3, q4: 4 }[e.grid.layout];
    out.grid = { layout: e.grid.layout, gap: Math.round(ficheNum(e.grid.gap, 0, 2, 0)) };
    out.cells = e.cells.slice(0, want).map(c => ({ imgName: ficheStr(c && c.imgName, 80), photo: sanitizeFichePhoto(c && c.photo) }));
    if (out.cells.length !== want) { delete out.grid; delete out.cells; }
    else out.photo = out.cells[0].photo;
  }
  if (tx.px != null) { out.txt.px = ficheNum(tx.px, -50, 150); out.txt.py = ficheNum(tx.py, -50, 150); }
  // produit et sens (magnets, puzzles…) : nécessaires pour rouvrir la création dans le bon atelier
  if (['coque', 'magnet', 'puzzle', 'cadre-alu', 'sousverre', 'marque-page', 'mousepad'].includes(e.pid)) out.pid = e.pid;
  if (e.orient === 'portrait' || e.orient === 'landscape') out.orient = e.orient;
  if (e.format) out.format = ficheStr(e.format, 20);
  if (e.fc === 'noir' || e.fc === 'bois') out.fc = e.fc;
  return out;
}
function sanitizeFicheJson(str) {
  if (typeof str !== 'string' || !str) return '';
  try {
    const parsed = JSON.parse(str.slice(0, META_CHUNK * META_MAX_CHUNKS.fiche_json));
    if (!Array.isArray(parsed)) return '';
    const out = [];
    parsed.slice(0, 20).forEach(f => {
      const n = sanitizeNumber(f && f.n, 0, 49), e = sanitizeFicheEdit(f && f.e);
      if (n !== null && e) out.push({ n, e });
    });
    const cap = META_CHUNK * META_MAX_CHUNKS.fiche_json;
    while (out.length && JSON.stringify(out).length > cap) out.pop();   // jamais de JSON coupé en deux
    return out.length ? JSON.stringify(out) : '';
  } catch { return ''; }
}
function readFiches(md) {
  try {
    const arr = JSON.parse(readChunkedMetadata(md, 'fiche_json') || '[]');
    const map = new Map();
    (Array.isArray(arr) ? arr : []).forEach(f => { if (f && Number.isInteger(f.n) && f.e) map.set(f.n, f.e); });
    return map;
  } catch { return new Map(); }
}
const fNum = (n, d = 1) => String(Math.round(n * Math.pow(10, d)) / Math.pow(10, d)).replace('.', ',');
const POS_NAMES = { top: 'en haut', center: 'au centre', bottom: 'en bas' };
function colorSwatch(c) { return `<span style="display:inline-block;width:11px;height:11px;border:1px solid #999;border-radius:3px;background:${c};vertical-align:middle"></span> <strong>${c.toUpperCase()}</strong>${COLOR_NAMES[c] ? ` (${COLOR_NAMES[c]})` : ''}`; }
function ficheHtml(e) {
  if (!e) return '';
  const tx = e.txt, rows = [];
  rows.push(e.pid === 'magnet' ? ['Magnet', '7,5 × 10 cm · ' + (e.orient === 'landscape' ? 'paysage' : 'portrait')] : ['Modèle', escHtml(e.variant)]);
  const LAYOUT_NAMES = { h2: '2 photos côte à côte (gauche / droite)', v2: '2 photos l\u2019une sous l\u2019autre (haut / bas)', t3: '3 photos : 1 grande en haut, 2 en bas (gauche / droite)', q4: '4 photos en carré (haut gauche, haut droite, bas gauche, bas droite)' };
  const GAP_NAMES = ['photos collées, sans espace', 'espace fin (environ 1,5 mm de blanc)', 'espace moyen (environ 3 mm de blanc)'];
  const photoRows = (ph, label, unit) => {
    const dec = label
      ? (ph.mmx != null && Math.abs(ph.mmx) < 0.05 && Math.abs(ph.mmy) < 0.05 ? 'photo centrée dans sa case'
        : ph.mmx != null ? `${fNum(Math.abs(ph.mmx))} mm vers la ${ph.mmx >= 0 ? 'droite' : 'gauche'}, ${fNum(Math.abs(ph.mmy))} mm vers le ${ph.mmy >= 0 ? 'bas' : 'haut'}, depuis le centre de sa case`
        : 'voir le code de création')
      : ph.mmx != null
      ? `${fNum(Math.abs(ph.mmx))} mm vers la ${ph.mmx >= 0 ? 'droite' : 'gauche'}, ${fNum(Math.abs(ph.mmy))} mm vers le ${ph.mmy >= 0 ? 'bas' : 'haut'} (${fNum(ph.x)} / ${fNum(ph.y)} px)`
      : `${fNum(ph.x)} px horizontal, ${fNum(ph.y)} px vertical`;
    rows.push([`Cadrage${label}`, `zoom ${ph.zr != null ? `<strong>${Math.round(ph.zr * 100)} %</strong> (100 % = photo qui couvre juste ${unit}, comme dans l'éditeur)${ph.zr < 0.999 ? ' <strong>— photo entière : les bords sont complétés par un fond flou de la photo</strong>' : ''}` : Math.round(ph.zoom * 100) + ' %'} · rotation ${fNum(ph.rot, 0)}° · miroir : ${ph.flip === -1 ? 'oui' : 'non'} · décalage : ${dec}`]);
    rows.push([`Filtre${label}`, ph.filter && ph.filter !== 'orig' && ph.fk > 0 ? `${escHtml(ph.fl || ph.filter)} à ${Math.round(ph.fk * 100)} %` : 'aucun']);
  };
  if (e.grid && e.cells) {
    rows.push(['Disposition', `<strong>${LAYOUT_NAMES[e.grid.layout] || escHtml(e.grid.layout)}</strong> · ${GAP_NAMES[e.grid.gap] || ''}`]);
    rows.push(['Photos jointes', `${e.cells.length} fichiers d'origine, numérotés dans l'ordre des cases : photo-1 = case 1, photo-2 = case 2…`]);
    e.cells.forEach((c, i) => {
      if (c.imgName) rows.push([`Photo ${i + 1}`, `fichier d'origine « ${escHtml(c.imgName)} »`]);
      photoRows(c.photo, ` photo ${i + 1}`, 'sa case');
    });
  } else {
    if (e.imgName) rows.push(['Photo', `fichier d'origine « ${escHtml(e.imgName)} » (jointe)`]);
    photoRows(e.photo, '', 'la coque');
  }
  if (e.frame) rows.push(['Cadre', `<strong>${escHtml(e.frame.nm || e.frame.k)}</strong> ${colorSwatch(e.frame.col)} — bande de cette couleur posée par-dessus la photo (la photo reste visible dans la fenêtre du cadre)`]);
  const textList = e.texts || (e.text ? [{ text: e.text, font: e.font, size: e.size, txt: tx }] : []);
  if (!textList.length) rows.push(['Texte', 'aucun']);
  textList.forEach((T, i) => {
    const q = T.txt, lab = textList.length > 1 ? ` ${i + 1}` : '';
    const place = q.x == null ? POS_NAMES[q.pos] : `libre (${fNum(q.px != null ? q.px : q.x)} % de la largeur, ${fNum(q.py != null ? q.py : q.y)} % de la hauteur)`;
    rows.push([`Texte${lab}`, `« ${escHtml(T.text)} »`]);
    rows.push([`Police${lab}`, `${escHtml(T.font)} · gras · taille réglée à <strong>${T.size} px</strong>`]);
    rows.push([`Couleur${lab}`, colorSwatch(q.color)]);
    rows.push([`Position${lab}`, place]);
  });
  if (e.stickers.length) {
    rows.push(['Stickers', e.stickers.map((t, k) =>
      `${k + 1}. ${escHtml(t.nm || t.k)} ${colorSwatch(t.col)} · taille ${Math.round(t.s * 100)} % de la largeur · rotation ${fNum(t.rot, 0)}° · centre à ${fNum(t.x * 100)} % / ${fNum(t.y * 100)} %`).join('<br>')]);
  }
  if (e.note) rows.push(['Note du client', escHtml(e.note)]);
  const code = escHtml(JSON.stringify(e));
  // Lien « Ouvrir dans l'atelier » : le code de création voyage dans l'adresse (après le #, jamais envoyé à un serveur)
  let lien = '';
  try {
    const c64 = Buffer.from(JSON.stringify(e), 'utf8').toString('base64url');
    if (c64.length < 6000) lien = `<div style="margin-top:8px"><a href="https://lateliersouvenirs.fr/product?id=${e.pid === 'magnet' ? 'magnet' : 'coque'}&amp;atelier=1#c=${c64}" style="display:inline-block;background:#2c3e35;color:#ffffff;text-decoration:none;font-size:12px;font-weight:700;padding:7px 14px;border-radius:8px">${e.pid === 'magnet' ? 'Ouvrir ce magnet dans la planche' : 'Ouvrir cette coque dans l\'atelier'}</a></div>`;
  } catch (err) { lien = ''; }
  return `<table style="width:100%;border-collapse:collapse;margin-top:6px;font-size:12px;background:#fffdf7;border:1px solid #eadfc8">`
    + rows.map(([k, v]) => `<tr><td style="padding:3px 8px;vertical-align:top;color:#7a7570;white-space:nowrap">${k}</td><td style="padding:3px 8px;color:#2c3e35">${v}</td></tr>`).join('')
    + `</table>`
    + lien
    + `<details style="margin-top:4px;font-size:11px;color:#7a7570"><summary>Code de création (à coller dans l'Atelier du site pour recharger cette coque)</summary><div style="font-family:monospace;font-size:10px;word-break:break-all;background:#f4f1ea;padding:6px;border-radius:6px;margin-top:4px;user-select:all">${code}</div></details>`;
}

// ─── NOMS DES PIÈCES JOINTES : numéro d'article + produit ────────────────────
// Dans l'e-mail propriétaire, chaque photo porte le numéro de la ligne de commande et le
// nom du produit (ex. « 2-Coque-de-telephone-Galaxy-S24-photo.jpg »), pour ne jamais
// confondre deux téléphones ou deux produits d'une même commande.
function fileSlug(str) {
  return String(str || 'article').normalize('NFD').replace(/[\u0300-\u036f]/g, '')
    .replace(/[^a-zA-Z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 45) || 'article';
}
function extOf(entry) { return String(entry.mimeType || 'image/jpeg').split('/')[1] || 'jpg'; }

function buildOrderAttachments(items, photoIds, previewIds, store) {
  const attachments = [];
  const legacy = () => {
    photoIds.map(id => store.get(id)).filter(Boolean).forEach((e, i) =>
      attachments.push({ filename: `photo-client-${i + 1}.${extOf(e)}`, content: e.data, encoding: 'base64' }));
    previewIds.map(id => store.get(id)).filter(Boolean).forEach((e, i) =>
      attachments.push({ filename: `apercu-avec-texte-${i + 1}.${extOf(e)}`, content: e.data, encoding: 'base64' }));
    return attachments;
  };
  if (!Array.isArray(items)) return legacy();
  // Les listes photo_ids / preview_ids suivent l'ordre des articles : on les redécoupe selon le
  // nombre de photos de chaque article (indiqué dans items_json). Si les totaux ne collent pas
  // (ancienne commande, panier compacté), on garde les anciens noms plutôt que de risquer une erreur.
  const nPhotos = items.map(i => (i && Array.isArray(i.photoIds)) ? i.photoIds.length : 0);
  const nPrev   = items.map(i => (i && i.previewId) ? 1 : 0);
  const sum = a => a.reduce((x, y) => x + y, 0);
  if ((sum(nPhotos) === 0 && sum(nPrev) === 0) || sum(nPhotos) !== photoIds.length || sum(nPrev) !== previewIds.length) return legacy();
  let pc = 0, vc = 0;
  items.forEach((it, idx) => {
    const base = `${idx + 1}-${fileSlug(it && it.name)}`;
    const ids = photoIds.slice(pc, pc + nPhotos[idx]); pc += nPhotos[idx];
    const photos = ids.map(id => store.get(id)).filter(Boolean);
    photos.forEach((e, k) => attachments.push({ filename: `${base}-photo${ids.length > 1 ? '-' + (k + 1) : ''}.${extOf(e)}`, content: e.data, encoding: 'base64' }));
    if (nPrev[idx]) {
      const pv = store.get(previewIds[vc]); vc++;
      if (pv) attachments.push({ filename: `${base}-apercu-avec-texte.${extOf(pv)}`, content: pv.data, encoding: 'base64' });
    }
  });
  return attachments;
}

// ─── NOTIFICATION PROPRIÉTAIRE (nouvelle commande) ───────────────────────────
// Bloc d'avertissement photos de l'e-mail propriétaire.
function photoWarningHtml({ attachments, photosExpected, photosMissing, previewsMissing, phone, email }) {
  const contact = [phone ? `📞 ${sanitizeString(phone, 30)}` : '', email ? `✉️ ${sanitizeString(email, 150)}` : ''].filter(Boolean).join(' — ');
  const okLine = attachments.length
    ? `<p style="font-size:13px;color:#2c3e35;margin:8px 0 0">🖼️ ${attachments.length} photo(s) client jointe(s) à cet email, nommées « numéro de l'article - produit »</p>` : '';
  if (photosMissing > 0 || previewsMissing > 0) {
    const what = photosMissing > 0
      ? `${photosMissing} photo(s) sur ${photosExpected} n'ont pas pu être récupérées`
      : `${previewsMissing} aperçu(s) avec texte n'ont pas pu être récupérés`;
    return okLine + `<div style="background:#fef2f2;border:1px solid #fca5a5;border-radius:10px;padding:12px 14px;margin:10px 0 0;font-size:13px;color:#b91c1c;line-height:1.5">
      ⚠️ <strong>${what}</strong> (en général parce que le serveur s'est endormi ou a redémarré avant la commande).<br>
      Redemande-les au client avant de lancer la fabrication${contact ? ' : ' + contact : ''}.
    </div>`;
  }
  if (attachments.length) return okLine;
  return '<p style="font-size:13px;color:#b91c1c;margin:8px 0 0">⚠️ Aucune photo jointe — commande sans personnalisation image, ou photo non reçue</p>';
}

async function sendOwnerOrderNotification({ items, total, orderId, name, prenom, nomFamille, pays, email, phone, mrPoint, homeAddress, codePromo, clubCode = '', clubExpiry = '', attachments = [], photosExpected = 0, photosMissing = 0, previewsMissing = 0, priceWarning = '', fiches = new Map() }) {
  if (!process.env.OWNER_EMAIL) return;

  const safeName  = escHtml(cleanText(name, 100));
  const safeId    = sanitizeString(orderId, 50);
  const itemsHtml = items.map((i, n) => `
    <tr>
      <td style="padding:6px 10px;border-bottom:1px solid #eee"><strong>${n + 1}.</strong> ${sanitizeString(i.name, 100)}${i.customText ? `<br><span style="font-size:11px;color:#c49a3c">Texte : « ${sanitizeString(i.customText, 200)} »${i.customFont ? ` — police : <strong>${sanitizeString(i.customFont, 50)}</strong>` : ''}${colorTag(i)}</span>` : ''}${ficheHtml(fiches.get(n))}</td>
      <td style="padding:6px 10px;border-bottom:1px solid #eee;text-align:center">×${sanitizeNumber(i.quantity,1,99)||1}</td>
      <td style="padding:6px 10px;border-bottom:1px solid #eee;text-align:right">${(parseFloat(i.price)*parseInt(i.quantity)).toFixed(2)} €</td>
    </tr>`).join('');

  try {
    await sendEmailResend({
      to: process.env.OWNER_EMAIL,
      subject: `🛒 Nouvelle commande — ${parseFloat(total).toFixed(2)} €${codePromo ? ` (code ${codePromo})` : ''}`,
      html: `<div style="font-family:Arial,sans-serif;max-width:640px;margin:0 auto;padding:24px">
        <h2 style="color:#2c3e35">Nouvelle commande reçue !</h2>
        ${priceWarning ? `<p style="font-size:14px;color:#b91c1c;background:#fef2f2;border:1px solid #fecaca;border-radius:8px;padding:10px 12px;margin:0 0 12px">⚠️ <strong>${priceWarning}</strong></p>` : ''}
        <div style="background:#faf8f5;border-radius:12px;padding:20px;margin:16px 0">
          <p style="margin:0 0 8px"><strong>${safeName}</strong>${email ? ` — ${sanitizeString(email,150)}` : ''}${phone ? ` — 📞 ${sanitizeString(phone,30)}` : ''}</p>
          <table style="width:100%;border-collapse:collapse;margin:10px 0">
            <tbody>${itemsHtml}</tbody>
            <tfoot><tr>
              <td colspan="2" style="padding:8px 10px;font-weight:700">Total</td>
              <td style="padding:8px 10px;font-weight:700;text-align:right">${parseFloat(total).toFixed(2)} €</td>
            </tr></tfoot>
          </table>
          ${codePromo ? `<p style="font-size:13px;color:#c49a3c;margin:8px 0 0">🏷️ Code promo utilisé : <strong>${sanitizeString(codePromo,50)}</strong></p>` : ''}
          ${clubCode ? `<p style="font-size:14px;color:#2c3e35;background:#fff7ed;border:1px solid #fde0b0;border-radius:8px;padding:10px 12px;margin:12px 0 0">🎁 <strong>Code Club à écrire sur la carte du colis :</strong><br><span style="font-size:20px;font-weight:700;letter-spacing:1px">${clubCode}</span><br><span style="font-size:12px;color:#7a7570">−10 % sur la prochaine commande, valable jusqu'au ${clubExpiry}</span></p>` : ''}
          ${shippingSheetHtml({ prenom, nomFamille, name, email, phone, homeAddress, mrPoint, pays })}
          ${photoWarningHtml({ attachments, photosExpected, photosMissing, previewsMissing, phone, email })}
          <p style="font-size:12px;color:#7a7570;margin-top:12px">Réf. : #${safeId.slice(-8).toUpperCase()}</p>
        </div>
      </div>`,
      attachments,
    });
    console.log(`📧 Notification commande envoyée au propriétaire`);
  } catch(e) { console.error('Erreur notification propriétaire :', e.message); }
}

// ─── CODE « CLUB DES SOUVENIRS » ─────────────────────────────────────────────
// Après chaque commande payée, un code unique (-10 % sur la prochaine commande,
// valable 6 mois) est créé et enregistré dans le paiement Stripe. Il est envoyé
// dans l'e-mail de notification au propriétaire, pour être écrit sur la carte du colis.
const CLUB_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; // sans I, O, 0, 1 (faciles à confondre)
const CLUB_VALID_MS = 183 * 24 * 60 * 60 * 1000;          // environ 6 mois
function genClubCode() {
  const bytes = crypto.randomBytes(6);
  let s = '';
  for (let i = 0; i < 6; i++) s += CLUB_ALPHABET[bytes[i] % CLUB_ALPHABET.length];
  return 'CLUB-' + s;
}

// ─── EMAIL DE RELANCE J+10 (demande d'avis) ──────────────────────────────────
async function sendFollowupEmail({ email, name, orderId }) {
  const safeName = sanitizeString(name, 100);
  const safeId   = sanitizeString(orderId, 50);

  await sendEmailResend({
    to: email,
    subject: `Comment se passe votre création ? 💌`,
    html: `<!DOCTYPE html><html lang="fr"><head><meta charset="UTF-8"></head>
<body style="margin:0;padding:0;background:#faf8f5;font-family:Arial,sans-serif">
<div style="max-width:560px;margin:0 auto;padding:32px 16px">
  <div style="text-align:center;margin-bottom:32px">
    <div style="font-size:22px;font-weight:700;color:#2c3e35">L'Atelier <span style="color:#e05a45;font-style:italic">Souvenirs</span></div>
    <div style="font-size:12px;color:#7a7570;margin-top:4px">Atelier du sud de la France · Personnalisation par sublimation · Personnalisation instantanée</div>
  </div>
  <div style="background:#fff;border-radius:16px;padding:28px;text-align:center;border:1px solid #e8e4df;margin-bottom:16px">
    <h1 style="font-size:20px;font-weight:700;color:#2c3e35;margin:0 0 8px">Bonjour ${safeName} 👋</h1>
    <p style="font-size:14px;color:#7a7570;line-height:1.6;margin:0 0 20px">Votre création a normalement dû arriver ! On espère qu'elle vous plaît autant qu'à nous de l'avoir fabriquée.</p>
    <p style="font-size:14px;color:#7a7570;line-height:1.6;margin:0 0 20px">Un petit mot de votre part nous aide énormément — et une photo de votre création est toujours la bienvenue 📸</p>
    <a href="${process.env.FRONTEND_URL}/review.html" style="display:inline-block;background:#e05a45;color:#fff;text-decoration:none;padding:12px 28px;border-radius:10px;font-weight:600;font-size:14px">✍️ Laisser un avis</a>
        <p style="font-size:13px;color:#7a7570;margin:14px 0 0">Ou, si vous préférez, sur <a href="https://g.page/r/CS2f3L3i-0UtECE/review" style="color:#e05a45;font-weight:600">Google</a>.</p>
  </div>
  <div style="text-align:center;font-size:11px;color:#7a7570;padding-top:16px">
    <p>© 2026 L'Atelier Souvenirs · Atelier du sud de la France</p>
    <p style="margin-top:4px">Réf. : #${safeId.slice(-8).toUpperCase()}</p>
  </div>
</div></body></html>`
  });
  console.log(`📧 Email de relance envoyé à ${email}`);
}

// ─── WEBHOOKS STRIPE (raw body — doit être AVANT express.json) ───────────────
// Anti-doublon : Stripe peut renvoyer le même événement plusieurs fois
// (retry automatique si la réponse tarde). On garde en mémoire les
// commandes déjà traitées pour ne jamais envoyer les emails deux fois.
const processedOrders = new Set();

app.post('/webhook', express.raw({ type: 'application/json' }), async (req, res) => {
  const sig = req.headers['stripe-signature'];
  let event;
  try {
    event = stripe.webhooks.constructEvent(req.body, sig, process.env.STRIPE_WEBHOOK_SECRET);
  } catch (err) {
    return res.status(400).send(`Webhook Error: ${err.message}`);
  }

  // ── On répond à Stripe TOUT DE SUITE, avant l'envoi des emails ──────────────
  // Sinon, si l'envoi SMTP est lent (instance qui se réveille, Gmail lent...),
  // Stripe considère que le webhook a échoué et renvoie le même événement,
  // ce qui déclenche un envoi en double (et sature les connexions SMTP).
  res.json({ received: true });

  if (event.type === 'payment_intent.succeeded') {
    const pi = event.data.object;

    if (processedOrders.has(pi.id)) {
      console.log(`↪️  Commande ${pi.id} déjà traitée, événement ignoré (doublon Stripe)`);
      return;
    }
    processedOrders.add(pi.id);

    // Code Club : -10 % sur la prochaine commande, valable 6 mois
    let clubCode = '', clubExpiry = '';
    try {
      clubCode = genClubCode();
      await stripe.paymentIntents.update(pi.id, { metadata: { club_code: clubCode } });
      clubExpiry = new Date(Date.now() + CLUB_VALID_MS).toLocaleDateString('fr-FR', { day: 'numeric', month: 'long', year: 'numeric', timeZone: 'Europe/Paris' });
      console.log(`🎁 Code Club créé : ${clubCode} (jusqu'au ${clubExpiry})`);
    } catch (e) {
      console.error('Code Club non créé :', e.message);
      clubCode = ''; clubExpiry = '';
    }

    const clientEmail = sanitizeEmail(pi.metadata.client_email || '');
    console.log(`✅ Paiement reçu : ${(pi.amount/100).toFixed(2)}€ — ${clientEmail || 'N/A'}`);
    console.log(`   Client  : ${pi.metadata.client_nom || 'N/A'}`);
    console.log(`   Produit : ${pi.metadata.produit || 'N/A'}`);
    console.log(`   Pays    : ${COUNTRY_NAMES[pi.metadata.pays] || pi.metadata.pays || 'N/A'}`);
    console.log(`   Relais  : ${pi.metadata.mr_point_nom || 'N/A'} — ${pi.metadata.mr_point_ville || 'N/A'}`);
    if (pi.metadata.home_street) console.log(`   Adresse : ${pi.metadata.home_street}, ${pi.metadata.home_cp} ${pi.metadata.home_ville}`);
    if (pi.metadata.code_promo) console.log(`   Code    : ${pi.metadata.code_promo}`);

    if (clientEmail) {
      try {
        const items = JSON.parse(readItemsJson(pi.metadata));
        const mrPoint = pi.metadata.mr_point_nom ? {
          id:      pi.metadata.mr_point_id,
          nom:     pi.metadata.mr_point_nom,
          adresse: pi.metadata.mr_point_adr,
          cp:      pi.metadata.mr_point_cp,
          ville:   pi.metadata.mr_point_ville,
        } : null;
        const homeAddress = pi.metadata.home_street ? {
          street: pi.metadata.home_street,
          street2: pi.metadata.home_street2 || '',
          cp:     pi.metadata.home_cp,
          ville:  pi.metadata.home_ville,
          pays:   pi.metadata.pays,
        } : null;

        // Récupère les photos client stockées temporairement (si l'ID existe encore)
        const photoIds = readChunkedMetadata(pi.metadata, 'photo_ids').split(',').map(s => s.trim()).filter(Boolean);
        const previewIds = readChunkedMetadata(pi.metadata, 'preview_ids').split(',').map(s => s.trim()).filter(Boolean);
        // Photos annoncées par la commande mais introuvables sur le serveur (ex. serveur
        // redémarré entre l'envoi de la photo et le paiement) : on le signale clairement.
        const photosExpected = photoIds.length;                       // photos d'origine du client
        const photosMissing  = photoIds.filter(id => !photoStore.has(id)).length;
        const previewsMissing = previewIds.filter(id => !photoStore.has(id)).length;
        const attachments = buildOrderAttachments(items, photoIds, previewIds, photoStore);
        [...photoIds, ...previewIds].forEach(id => photoStoreDelete(id)); // nettoyage une fois utilisées

        await sendOrderConfirmationEmail({
          email: clientEmail,
          name:  pi.metadata.client_nom || 'Client',
          items,
          total: pi.amount / 100,
          orderId: pi.id,
          mrPoint,
          homeAddress,
          photosMissing,
        });
        await sendOwnerOrderNotification({
          items,
          total: pi.amount / 100,
          orderId: pi.id,
          name: pi.metadata.client_nom || 'Client',
          prenom: pi.metadata.client_prenom || '',
          nomFamille: pi.metadata.client_nom_famille || '',
          pays: pi.metadata.pays || '',
          email: clientEmail,
          phone: pi.metadata.client_tel || '',
          mrPoint,
          homeAddress,
          codePromo: pi.metadata.code_promo || '',
          clubCode, clubExpiry,
          attachments,
          photosExpected, photosMissing, previewsMissing,
          fiches: readFiches(pi.metadata),
          priceWarning: (() => {
            const chk = checkOrderAmount(readItemsJson(pi.metadata), pi.amount);
            if (chk.status === 'low') return `Montant payé (${(pi.amount/100).toFixed(2)} €) inférieur au minimum attendu pour ces articles (${(chk.minCents/100).toFixed(2)} €). Vérifie le paiement avant de fabriquer.`;
            if (chk.status === 'unreadable') return 'La liste des articles n\'a pas pu être relue : vérifie que le montant payé correspond bien à la commande.';
            return '';
          })(),
        });
      } catch(e) { console.error('Erreur email :', e.message); }
    }
  }
});

// ─── PHOTOS CLIENT (stockage temporaire en mémoire) ───────────────────────────
// Les photos uploadées lors de la personnalisation sont gardées en mémoire le
// temps que la commande se finalise (elles ne peuvent pas transiter par les
// metadata Stripe, limitées à 500 caractères par champ). Nettoyage automatique
// après 3h pour éviter toute accumulation si une commande n'aboutit jamais.
const photoStore = new Map(); // photoId -> { data, mimeType, createdAt }
const PHOTO_TTL_MS = 3 * 60 * 60 * 1000;
// Plafond de la mémoire occupée par les photos (le serveur gratuit a 512 Mo au total).
// Au-delà, on refuse les nouveaux envois plutôt que de laisser le serveur tomber.
const PHOTO_STORE_MAX_BYTES = 200 * 1024 * 1024;
let photoStoreBytes = 0;
const photoBytes = e => (e && e.data ? e.data.length : 0);
function photoStoreDelete(id) { const e = photoStore.get(id); if (e) { photoStoreBytes -= photoBytes(e); photoStore.delete(id); } }

setInterval(() => {
  const now = Date.now();
  for (const [id, entry] of photoStore) {
    if (now - entry.createdAt > PHOTO_TTL_MS) photoStoreDelete(id);
  }
}, 30 * 60 * 1000);

const photoUploadLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, max: 120,
  message: { error: 'Trop d\'envois de photos, réessayez dans quelques minutes.' },
});

// Le navigateur demande quelles photos de son panier existent encore ici : le serveur
// gratuit s'endort et redémarre, ce qui vide la mémoire. Celles qui manquent sont
// renvoyées par le navigateur (qui en garde une copie) juste avant le paiement.
const photoStatusLimiter = rateLimit({ windowMs: 10 * 60 * 1000, max: 60 });
app.post('/photos-status', photoStatusLimiter, express.json({ limit: '10kb' }), (req, res) => {
  const ids = Array.isArray(req.body && req.body.ids) ? req.body.ids.slice(0, 60) : [];
  const present = [];
  for (const id of ids) {
    if (typeof id !== 'string' || !UUID_RE.test(id)) continue;
    const entry = photoStore.get(id);
    if (entry) { entry.createdAt = Date.now(); present.push(id); } // repousse l'expiration
  }
  res.json({ present });
});

app.post('/upload-photo', photoUploadLimiter, express.json({ limit: '12mb' }), (req, res) => {
  const { imageDataUrl } = req.body;
  if (!imageDataUrl || typeof imageDataUrl !== 'string') {
    return res.status(400).json({ error: 'Image manquante' });
  }
  const match = imageDataUrl.match(/^data:(image\/(png|jpeg|jpg|webp));base64,(.+)$/);
  if (!match) return res.status(400).json({ error: 'Format d\'image invalide' });

  const mimeType = match[1];
  const base64Data = match[3];
  const sizeBytes = Math.ceil((base64Data.length * 3) / 4);
  if (sizeBytes > 10 * 1024 * 1024) {
    return res.status(400).json({ error: 'Image trop lourde (max 10 Mo)' });
  }

  if (photoStoreBytes + base64Data.length > PHOTO_STORE_MAX_BYTES) {
    console.warn(`⚠️ Mémoire des photos pleine (${(photoStoreBytes / 1048576).toFixed(0)} Mo) : envoi refusé`);
    return res.status(503).json({ error: 'Serveur très sollicité, réessayez dans quelques minutes.' });
  }
  const photoId = crypto.randomUUID();
  photoStore.set(photoId, { data: base64Data, mimeType, createdAt: Date.now() });
  photoStoreBytes += base64Data.length;
  console.log(`🖼️  Photo reçue et stockée temporairement : ${photoId} (${(sizeBytes/1024).toFixed(0)} Ko)`);
  res.json({ photoId });
});

// ─── JSON (limite taille body à 10kb) ────────────────────────────────────────
// L'envoi d'un avis peut contenir une photo (plusieurs Mo) : cette route a son propre analyseur plus large.
app.use((req, res, next) => req.path === '/submit-review' ? next() : express.json({ limit: '40kb' })(req, res, next));

// ─── PAYMENT INTENT ──────────────────────────────────────────────────────────
app.post('/create-payment-intent', stripeLimiter, async (req, res) => {
  const { amount, currency = 'eur', metadata = {} } = req.body;

  const safeAmount = sanitizeNumber(amount, 50, 999900);
  if (!safeAmount) return res.status(400).json({ error: 'Montant invalide' });
  if (!['eur'].includes(currency)) return res.status(400).json({ error: 'Devise non supportée' });

  // ── Sanitiser TOUTES les metadata (client + produit + point relais) ─────────
  const safeMetadata = {};
  const metaKeys = [
    'client_nom', 'client_prenom', 'client_nom_famille', 'client_email', 'client_tel', 'produit', 'nb_articles', 'livraison', 'items_json',
    'pays', 'mr_point_id', 'mr_point_nom', 'mr_point_adr', 'mr_point_cp', 'mr_point_ville',
    'home_street', 'home_street2', 'home_cp', 'home_ville',
    'code_promo', 'photo_ids', 'preview_ids', 'fiche_json',
  ];
  metaKeys.forEach(k => {
    if (!metadata[k]) return;
    if (k === 'fiche_json') { setChunkedMetadata(safeMetadata, k, sanitizeFicheJson(String(metadata[k]))); return; }
    if (k === 'items_json') setItemsMetadata(safeMetadata, sanitizeItemsJson(String(metadata[k])));
    else if (k === 'photo_ids' || k === 'preview_ids') setChunkedMetadata(safeMetadata, k, sanitizePhotoIds(metadata[k]));
    else safeMetadata[k] = TEXT_META_KEYS.has(k) ? cleanText(String(metadata[k]), 200) : sanitizeString(String(metadata[k]), 500);
  });

  // ── Garde-fou : le montant ne peut pas être inférieur au minimum des articles ──
  {
    // On contrôle la liste complète envoyée par le navigateur (et non la copie stockée chez Stripe,
    // tronquée si le panier est très gros) : un gros panier légitime ne doit jamais être refusé à tort.
    const chk = checkOrderAmount(sanitizeItemsJson(String(metadata.items_json || '')) || '[]', safeAmount);
    if (chk.status === 'low') {
      console.warn(`🚫 Montant refusé : ${(safeAmount/100).toFixed(2)}€ < minimum ${(chk.minCents/100).toFixed(2)}€ — ${sanitizeString(metadata.produit || '', 200)}`);
      return res.status(400).json({ error: 'Montant incohérent avec le panier' });
    }
    if (chk.status === 'unreadable') {
      // Sans liste d'articles lisible, le montant ne peut pas être vérifié : on refuse
      // (sinon un appel direct au serveur permettrait de « payer » 0,50 € pour n'importe quoi).
      console.warn(`🚫 Liste d'articles absente ou illisible, paiement refusé : ${(safeAmount/100).toFixed(2)}€`);
      return res.status(400).json({ error: 'Panier illisible, rechargez la page et réessayez.' });
    }
  }

  // ── Email client validé ────────────────────────────────────────────────────
  const clientEmail = sanitizeEmail(metadata.client_email || '');
  const clientNom   = sanitizeString(metadata.client_nom || '', 100);

  // ── Résumé produits pour la description Stripe ────────────────────────────
  const description = sanitizeString(metadata.produit || 'Commande L\'Atelier Souvenirs', 500);

  try {
    // ── Créer ou retrouver le Customer Stripe ─────────────────────────────────
    let customerId;
    if (clientEmail) {
      const existing = await stripe.customers.list({ email: clientEmail, limit: 1 });
      if (existing.data.length > 0) {
        customerId = existing.data[0].id;
        // Mettre à jour le nom si vide
        if (!existing.data[0].name && clientNom) {
          await stripe.customers.update(customerId, { name: clientNom });
        }
      } else {
        const customer = await stripe.customers.create({
          name:  clientNom || undefined,
          email: clientEmail,
        });
        customerId = customer.id;
      }
    }

    const pi = await stripe.paymentIntents.create({
      amount:   safeAmount,
      currency,
      payment_method_types: ['card'], // uniquement carte bancaire (pas de Klarna, Amazon Pay, etc.)
      customer:      customerId || undefined,   // ← lie le Customer
      receipt_email: clientEmail || undefined,  // ← envoie le reçu Stripe
      description,                              // ← visible dans le dashboard
      metadata: safeMetadata,                   // ← toutes les infos commande
    });

    console.log(`💳 PaymentIntent créé : ${(safeAmount/100).toFixed(2)}€ — ${clientEmail || 'invité'} — ${description}`);
    res.json({ clientSecret: pi.client_secret, paymentIntentId: pi.id });

  } catch (err) {
    console.error('Erreur PaymentIntent :', err.message);
    res.status(500).json({ error: 'Erreur lors de la création du paiement' });
  }
});

// ─── MISE À JOUR MONTANT (code promo appliqué après création du paiement) ────
app.post('/update-payment-intent', stripeLimiter, async (req, res) => {
  const { paymentIntentId, amount, metadata = {} } = req.body;

  if (!paymentIntentId || typeof paymentIntentId !== 'string' || !paymentIntentId.startsWith('pi_')) {
    return res.status(400).json({ error: 'Identifiant de paiement invalide' });
  }

  // Amount optionnel — on ne le valide/change que s'il est fourni
  let safeAmount;
  if (amount !== undefined) {
    safeAmount = sanitizeNumber(amount, 50, 999900);
    if (!safeAmount) return res.status(400).json({ error: 'Montant invalide' });
  }

  const metaKeys = [
    'client_nom', 'client_prenom', 'client_nom_famille', 'client_email', 'client_tel', 'produit', 'nb_articles', 'livraison', 'items_json',
    'pays', 'mr_point_id', 'mr_point_nom', 'mr_point_adr', 'mr_point_cp', 'mr_point_ville',
    'home_street', 'home_street2', 'home_cp', 'home_ville',
    'code_promo', 'photo_ids', 'preview_ids', 'fiche_json',
  ];
  const safeMetadata = {};
  metaKeys.forEach(k => {
    if (k === 'fiche_json') { if (metadata[k]) setChunkedMetadata(safeMetadata, k, sanitizeFicheJson(String(metadata[k])), true); return; }
    if (k === 'photo_ids' || k === 'preview_ids') {
      // Ici une chaîne vide est une vraie valeur : « plus aucune photo » efface l'ancienne liste.
      if (metadata[k] === undefined || metadata[k] === null) return;
      setChunkedMetadata(safeMetadata, k, sanitizePhotoIds(metadata[k]), true);
      return;
    }
    if (!metadata[k]) return;
    if (k === 'items_json') setItemsMetadata(safeMetadata, sanitizeItemsJson(String(metadata[k])));
    else safeMetadata[k] = TEXT_META_KEYS.has(k) ? cleanText(String(metadata[k]), 200) : sanitizeString(String(metadata[k]), 500);
  });

  const clientEmail = sanitizeEmail(metadata.client_email || '');

  try {
    // On vérifie que le paiement n'est pas déjà confirmé avant de le modifier
    const existing = await stripe.paymentIntents.retrieve(paymentIntentId);
    if (existing.status !== 'requires_payment_method' && existing.status !== 'requires_confirmation') {
      return res.status(400).json({ error: 'Ce paiement ne peut plus être modifié' });
    }

    // Garde-fou : on vérifie le nouveau montant avec les articles (nouveaux s'ils sont envoyés, sinon ceux déjà enregistrés)
    if (safeAmount !== undefined) {
      const itemsStr = metadata.items_json ? (sanitizeItemsJson(String(metadata.items_json)) || '[]') : readItemsJson(existing.metadata || {});
      const chk = checkOrderAmount(itemsStr, safeAmount);
      if (chk.status === 'low') {
        console.warn(`🚫 Mise à jour refusée : ${(safeAmount/100).toFixed(2)}€ < minimum ${(chk.minCents/100).toFixed(2)}€`);
        return res.status(400).json({ error: 'Montant incohérent avec le panier' });
      }
      if (chk.status === 'unreadable') {
        console.warn(`🚫 Mise à jour refusée : liste d'articles illisible (${(safeAmount/100).toFixed(2)}€)`);
        return res.status(400).json({ error: 'Panier illisible, rechargez la page et réessayez.' });
      }
    }

    const updateData = {};
    if (safeAmount !== undefined) updateData.amount = safeAmount;
    if (Object.keys(safeMetadata).length) updateData.metadata = { ...existing.metadata, ...safeMetadata };
    if (clientEmail) updateData.receipt_email = clientEmail;

    const updated = await stripe.paymentIntents.update(paymentIntentId, updateData);
    console.log(`🔄 PaymentIntent mis à jour${safeAmount !== undefined ? ` : ${(safeAmount/100).toFixed(2)}€` : ''}${clientEmail ? ` — ${clientEmail}` : ''}`);
    res.json({ success: true, amount: updated.amount });
  } catch (err) {
    console.error('Erreur update PaymentIntent :', err.message);
    res.status(500).json({ error: 'Erreur lors de la mise à jour du paiement' });
  }
});

// ─── VÉRIFICATION D'UN CODE CLUB (appelé par la page de paiement) ─────────────
app.post('/check-club-code', stripeLimiter, async (req, res) => {
  const code = String((req.body && req.body.code) || '').toUpperCase().trim();
  if (!/^CLUB-[A-HJ-NP-Z2-9]{6}$/.test(code)) return res.json({ valid: false, reason: 'invalid' });
  try {
    // 1) le code existe-t-il (a-t-il été émis par une commande payée) ?
    const issued = await stripe.paymentIntents.search({ query: `metadata['club_code']:'${code}'`, limit: 1 });
    const origin = issued.data[0];
    if (!origin) return res.json({ valid: false, reason: 'invalid' });
    // 2) est-il encore dans ses 6 mois ?
    if (Date.now() - origin.created * 1000 > CLUB_VALID_MS) return res.json({ valid: false, reason: 'expired' });
    // 3) a-t-il déjà servi sur une commande payée ?
    const used = await stripe.paymentIntents.search({ query: `status:'succeeded' AND metadata['code_promo']:'${code}'`, limit: 1 });
    if (used.data.length) return res.json({ valid: false, reason: 'used' });
    return res.json({ valid: true, percent: 10 });
  } catch (e) {
    console.error('Erreur vérification code Club :', e.message);
    return res.status(500).json({ valid: false, reason: 'error' });
  }
});

// ─── AVIS CLIENT ─────────────────────────────────────────────────────────────
app.post('/submit-review', reviewLimiter, express.json({ limit: '12mb' }), async (req, res) => {
  const { rating, name, product, text, email, orderRef, photo } = req.body;

  let photoBuffer = null;
  let photoMime = null;
  let photoB64 = null;
  if (photo && typeof photo === 'string' && photo.startsWith('data:image')) {
    const matches = photo.match(/^data:(image\/(jpeg|png|webp));base64,(.+)$/);
    if (matches && matches[3].length < 7 * 1024 * 1024) {
      photoMime = matches[1];
      photoB64 = matches[3];
      photoBuffer = Buffer.from(matches[3], 'base64');
    }
  }

  const safeRating  = sanitizeNumber(rating, 1, 5);
  const safeName    = sanitizeString(name, 50);
  // Un produit inconnu (ex. nouveau produit ajouté au formulaire) ne doit jamais faire perdre l'avis ni le mail
  const safeProduct = VALID_PRODUCTS.includes(product) ? product : 'Autre produit';
  const safeText    = sanitizeString(text, 500);
  const safeEmail   = email ? sanitizeEmail(email) : '';
  const safeRef     = orderRef ? sanitizeString(orderRef, 100) : '';

  if (!safeRating)  return res.status(400).json({ error: 'Note invalide' });
  if (!safeName)    return res.status(400).json({ error: 'Prénom invalide' });
  if (!safeProduct) return res.status(400).json({ error: 'Produit invalide' });
  if (!safeText || safeText.length < 10) return res.status(400).json({ error: 'Commentaire trop court' });

  console.log(`⭐ Avis reçu : ${safeRating}/5 — ${safeName} — ${safeProduct}`);

  if (process.env.OWNER_EMAIL) {
    try {
      const stars = '★'.repeat(safeRating) + '☆'.repeat(5 - safeRating);
      await sendEmailResend({
        to: process.env.OWNER_EMAIL,
        subject: `⭐ Nouvel avis — ${stars} — ${safeName}`,
        html: `<div style="font-family:Arial,sans-serif;max-width:480px;margin:0 auto;padding:24px">
          <h2 style="color:#2c3e35">Nouvel avis reçu !</h2>
          <div style="background:#faf8f5;border-radius:12px;padding:20px;margin:16px 0">
            <div style="font-size:22px;color:#f5c842">${stars}</div>
            <strong style="font-size:16px;color:#2c3e35">${safeName}</strong>
            <span style="background:#e8e4df;padding:3px 10px;border-radius:10px;font-size:12px;margin-left:8px">${safeProduct}</span>
            <p style="color:#444;margin-top:12px;line-height:1.6">« ${safeText} »</p>
            ${safeEmail ? `<p style="font-size:12px;color:#7a7570">Email : ${safeEmail}</p>` : ''}
            ${safeRef ? `<p style="font-size:12px;color:#7a7570">Commande : #${safeRef.slice(-8).toUpperCase()}</p>` : ''}
            ${photoB64 ? `<p style="font-size:12px;color:#7a7570">📎 Photo jointe à cet email</p>` : ''}
          </div>
        </div>`,
        attachments: photoB64 ? [{ filename: `avis-${safeName.replace(/[^a-zA-Z0-9]+/g, '-').slice(0, 30) || 'client'}.${photoMime.split('/')[1]}`, content: photoB64, encoding: 'base64' }] : [],
      });
    } catch(e) { console.error('Erreur email avis :', e.message); }
  }

  res.json({ success: true });
});

// ─── RELANCE AUTOMATIQUE J+10 ─────────────────────────────────────────────────
// À appeler une fois par jour (Render Cron Job, ou service externe type
// cron-job.org) sur : POST /run-followups?key=VOTRE_CLE
app.post('/run-followups', async (req, res) => {
  if (!keyOk(req)) {
    return res.status(403).json({ error: 'Non autorisé' });
  }

  const now = Math.floor(Date.now() / 1000);
  const DAY = 24 * 60 * 60;
  // Commandes payées il y a entre 10 et 11 jours, pas encore relancées —
  // laisse le temps de la fabrication (72h) + livraison (3-5 jours) avant
  // de demander un avis, pour ne pas relancer avant réception du colis.
  const gte = now - 11 * DAY;
  const lte = now - 10 * DAY;

  let sent = 0, checked = 0, errors = 0;
  try {
    const list = await stripe.paymentIntents.list({ created: { gte, lte }, limit: 100 });
    for (const pi of list.data) {
      checked++;
      if (pi.status !== 'succeeded') continue;
      if (pi.metadata.followup_sent === 'true') continue;
      const clientEmail = sanitizeEmail(pi.metadata.client_email || '');
      if (!clientEmail) continue;

      try {
        await sendFollowupEmail({
          email: clientEmail,
          name:  pi.metadata.client_nom || 'Client',
          orderId: pi.id,
        });
        await stripe.paymentIntents.update(pi.id, { metadata: { followup_sent: 'true' } });
        sent++;
      } catch (e) {
        console.error(`Erreur relance ${pi.id} :`, e.message);
        errors++;
      }
    }
    console.log(`🔁 Relances J+10 : ${sent} envoyée(s) / ${checked} commande(s) vérifiée(s)`);
    res.json({ checked, sent, errors });
  } catch (err) {
    console.error('Erreur /run-followups :', err.message);
    res.status(500).json({ error: 'Erreur lors du traitement des relances' });
  }
});

// ─── DIAGNOSTIC EMAIL ─────────────────────────────────────────────────────────
// Envoie un vrai email de test à OWNER_EMAIL via Resend, pour vérifier la
// configuration indépendamment d'une commande. Protégé par la même clé que
// /run-followups pour éviter les abus.
app.get('/test-email', async (req, res) => {
  if (!keyOk(req)) {
    return res.status(403).json({ error: 'Non autorisé' });
  }
  if (!process.env.RESEND_API_KEY) return res.status(500).json({ error: 'RESEND_API_KEY manquante' });
  if (!process.env.OWNER_EMAIL) return res.status(500).json({ error: 'OWNER_EMAIL manquante' });

  const started = Date.now();
  try {
    const result = await sendEmailResend({
      to: process.env.OWNER_EMAIL,
      subject: '🧪 Test email — L\'Atelier Souvenirs',
      html: '<p>Si tu reçois ceci, l\'envoi via Resend fonctionne correctement.</p>',
    });
    res.json({ ok: true, tempsMs: Date.now() - started, result });
  } catch (err) {
    res.status(500).json({ ok: false, tempsMs: Date.now() - started, erreur: err.message });
  }
});

// Envoie à OWNER_EMAIL un e-mail de commande FACTICE (une coque avec sa fiche de fabrication),
// construit avec le vrai modèle d'e-mail, sans paiement ni Stripe. Même clé que /test-email.
app.get('/test-commande', async (req, res) => {
  if (!keyOk(req)) {
    return res.status(403).json({ error: 'Non autorisé' });
  }
  if (!process.env.RESEND_API_KEY) return res.status(500).json({ error: 'RESEND_API_KEY manquante' });
  if (!process.env.OWNER_EMAIL) return res.status(500).json({ error: 'OWNER_EMAIL manquante' });
  const exemple = sanitizeFicheEdit({
    v: 1, variant: 'iPhone 15', imgName: 'photo-exemple.jpg',
    photo: { x: -14, y: 22, zoom: 0.45, zr: 1.3, rot: 5, flip: 1, filter: 'chaud', fk: 0.6, fl: 'Chaud', mmx: -5.4, mmy: 8.5 },
    text: 'Famille Martin', font: 'Pacifico', size: 26,
    txt: { color: '#e05a45', pos: 'bottom', x: 120, y: 300, px: 59.7, py: 76.1 },
    stickers: [{ k: 'coeur', nm: 'Cœur', x: 0.4972, y: 0.5756, s: 0.3, rot: 0, col: '#ffffff' }],
    frame: { k: 'polaroid', col: '#ffffff' },
    note: '',
  });
  const ph0 = { x: -0.9, y: -96.8, zoom: 0.28, zr: 1, rot: 0, flip: 1, filter: 'orig', fk: 1, mmx: 0, mmy: 0 };
  const exempleGrille = sanitizeFicheEdit({
    v: 1, variant: 'iPhone 15', imgName: 'plage.jpg', photo: ph0,
    grid: { layout: 't3', gap: 1 },
    cells: [
      { imgName: 'plage.jpg', photo: ph0 },
      { imgName: 'randonnee.jpg', photo: { ...ph0, zoom: 0.44, zr: 1.33, rot: 8, mmx: 3.2, mmy: -1.5 } },
      { imgName: 'tour-eiffel.jpg', photo: { ...ph0, filter: 'chaud', fk: 0.8, fl: 'Chaud' } },
    ],
    text: 'Amour', font: 'Pacifico', size: 26, txt: { color: '#ffffff', pos: 'top', x: null, y: null },
    texts: [
      { text: 'Amour', font: 'Pacifico', size: 26, txt: { color: '#ffffff', pos: 'top', x: null, y: null } },
      { text: '12 mai 2024', font: 'DM Sans', size: 16, txt: { color: '#f4a6b7', pos: 'bottom', x: 120, y: 330, px: 46.2, py: 82.5 } },
    ],
    stickers: [], note: '',
  });
  const phM = { x: 0, y: 0, zoom: 0.4, zr: 1.1, rot: 0, flip: 1, filter: 'orig', fk: 1, mmx: 0, mmy: 0 };
  const magPortrait = sanitizeFicheEdit({
    v: 1, pid: 'magnet', orient: 'portrait', variant: '', imgName: 'photo-exemple.jpg', photo: phM,
    text: 'La Seyne-sur-Mer', font: 'Pacifico', size: 22, txt: { color: '#ffffff', pos: 'bottom', x: null, y: null }, stickers: [], note: '',
  });
  const magPaysage = sanitizeFicheEdit({
    v: 1, pid: 'magnet', orient: 'landscape', variant: '', imgName: 'photo-exemple-2.jpg', photo: { ...phM, zoom: 0.5, zr: 1.3, mmx: 4, mmy: -2 },
    text: 'Vacances 2026', font: 'DM Sans', size: 20, txt: { color: '#f4d35e', pos: 'top', x: null, y: null }, stickers: [], note: '',
  });
  try {
    await sendOwnerOrderNotification({
      items: [{ name: 'Coque de téléphone — iPhone 15', price: 20, quantity: 1, customText: 'Famille Martin', customFont: 'Pacifico', customColor: '#e05a45' },
              { name: 'Coque de téléphone — iPhone 15 (3 photos)', price: 20, quantity: 1 },
              { name: 'Magnet frigo 7,5×10 cm (portrait)', price: 7, quantity: 1 },
              { name: 'Magnet frigo 7,5×10 cm (paysage)', price: 7, quantity: 1 }],
      total: 58.9, orderId: 'pi_TEST_COMMANDE', name: 'TEST Client', prenom: 'Test', nomFamille: 'Client', pays: 'FR',
      email: 'test@example.com', phone: '', mrPoint: null, homeAddress: null, codePromo: '',
      priceWarning: 'TEST : ceci n\u2019est pas une vraie commande, rien n\u2019a été payé.',
      fiches: new Map([[0, exemple], [1, exempleGrille], [2, magPortrait], [3, magPaysage]]),
    });
    res.json({ ok: true, message: 'E-mail de test envoyé à OWNER_EMAIL' });
  } catch (err) {
    res.status(500).json({ ok: false, erreur: err.message });
  }
});

// ─── SANTÉ ───────────────────────────────────────────────────────────────────
// ─── GESTION ERREURS ─────────────────────────────────────────────────────────
app.use((err, req, res, next) => {
  console.error('Erreur :', err.message);
  res.status(500).json({ error: 'Erreur interne du serveur' });
});

// ─── DÉMARRAGE ───────────────────────────────────────────────────────────────
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`🚀 Serveur démarré sur le port ${PORT}`);
  console.log(`   Stripe   : ${process.env.STRIPE_SECRET_KEY ? '✅' : '❌'}`);
  console.log(`   Email    : ${process.env.RESEND_API_KEY ? '✅ Resend' : '⚠️  RESEND_API_KEY non configurée'}`);
  console.log(`   Relances : ${process.env.FOLLOWUP_SECRET ? '✅ /run-followups actif' : '⚠️  FOLLOWUP_SECRET non défini'}`);
  console.log(`   Sécurité : ✅ Helmet + Rate Limiting + Sanitisation`);
});
