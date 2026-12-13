const authLifetime = 3600;
const encoder = new TextEncoder();
const statuses = [{ id: 'new', name: 'Новая' }];
const scheme = {
  statuses,
  fields: [
    { id: 'client_phone', name: 'Телефон клиента' },
    { id: 'client_email', name: 'Email клиента' },
  ],
  managers: [],
};

const schema = `CREATE TABLE IF NOT EXISTS deals (
  sequence INTEGER PRIMARY KEY,
  id TEXT NOT NULL UNIQUE,
  fingerprint TEXT NOT NULL,
  received_at INTEGER NOT NULL,
  payload TEXT NOT NULL
)`;

const json = (body, status = 200) =>
  Response.json(body, { status, headers: { 'cache-control': 'no-store' } });

function base64url(bytes) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

function equal(left, right) {
  let difference = left.length ^ right.length;
  for (let index = 0; index < right.length; index++) {
    difference |= (left.charCodeAt(index) || 0) ^ right.charCodeAt(index);
  }
  return difference === 0;
}

async function sign(secret, expiry) {
  const key = await crypto.subtle.importKey(
    'raw', encoder.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'],
  );
  const signature = await crypto.subtle.sign('HMAC', key, encoder.encode(`roistat-qa:${expiry}`));
  return `${expiry}.${base64url(signature)}`;
}

async function issueToken(request, env, now) {
  const form = await request.formData();
  let id = String(form.get('client_id') ?? '');
  let secret = String(form.get('client_secret') ?? '');
  const header = request.headers.get('authorization') ?? '';
  if (header.startsWith('Basic ')) {
    const clear = atob(header.slice(6));
    const separator = clear.indexOf(':');
    if (separator < 0) return json({ error: 'invalid_client' }, 401);
    id = decodeURIComponent(clear.slice(0, separator).replaceAll('+', ' '));
    secret = decodeURIComponent(clear.slice(separator + 1).replaceAll('+', ' '));
  }
  if (!equal(id, env.CLIENT_ID) || !equal(secret, env.CLIENT_SECRET)) {
    return json({ error: 'invalid_client' }, 401);
  }
  if (form.get('grant_type') !== 'client_credentials') {
    return json({ error: 'unsupported_grant_type' }, 400);
  }
  return json({ access_token: await sign(env.CLIENT_SECRET, now + authLifetime),
    token_type: 'Bearer', expires_in: authLifetime });
}

async function authorized(request, secret, now) {
  const token = (request.headers.get('authorization') ?? '').match(/^Bearer (\d{10})\.[\w-]{43}$/i);
  if (!token || Number(token[1]) <= now || Number(token[1]) > now + authLifetime) return false;
  const value = request.headers.get('authorization').slice(7);
  return equal(value, await sign(secret, token[1]));
}

function dateSeconds(value) {
  if (!value) return null;
  if (/^\d{1,10}$/.test(value)) return Number(value);
  let date = value.replace(' ', 'T');
  if (!/(Z|[+-]\d\d:\d\d)$/i.test(date)) date += 'Z';
  const millis = Date.parse(date);
  if (!Number.isFinite(millis)) throw new TypeError('Invalid created_date');
  return Math.floor(millis / 1000);
}

async function createDeal(request, query, db, now) {
  const params = request.method === 'POST' ? await request.formData() : query;
  const field = name => String(params.get(name) ?? '').trim();
  const data = JSON.parse(field('data') || '{}');
  if (!data || Array.isArray(data) || typeof data !== 'object') throw new TypeError('Invalid data');
  const created = dateSeconds(field('created_date'));
  const attribution = String(data.roistat || field('visit'));
  const title = field('title') || 'Новая заявка';
  const phone = field('phone');
  const email = field('email');
  const fields = {};
  if (phone) fields.client_phone = phone;
  if (email) fields.client_email = email;
  const amount = String(data.price ?? '').trim();
  const order = { id: crypto.randomUUID(), name: title, date_create: created ?? now,
    status: 'new', roistat: attribution, fields };
  if (/^-?\d+(\.\d+)?$/.test(amount)) order.price = amount;

  const normalizedData = Object.fromEntries(Object.entries(data).sort(([a], [b]) => a.localeCompare(b)));
  const fingerprint = base64url(await crypto.subtle.digest('SHA-256', encoder.encode(JSON.stringify([
    created, title, attribution, phone, email, field('name'), field('text'), field('manager_id'), normalizedData,
  ]))));
  const cutoff = created === null ? now - 600 : 0;
  const [, found] = await db.batch([
    db.prepare(`INSERT INTO deals (id, fingerprint, received_at, payload)
      SELECT ?, ?, ?, ? WHERE NOT EXISTS (
        SELECT 1 FROM deals WHERE fingerprint = ? AND received_at >= ?
      )`).bind(order.id, fingerprint, now, JSON.stringify({
      order, lead: { name: field('name'), text: field('text'), manager_id: field('manager_id'), data },
    }), fingerprint, cutoff),
    db.prepare(`SELECT id FROM deals WHERE fingerprint = ? AND received_at >= ?
      ORDER BY sequence DESC LIMIT 1`).bind(fingerprint, cutoff),
  ]);
  return json({ status: 'ok', order_id: found.results[0].id });
}

async function exportDeals(db, query, now) {
  const number = (name, fallback) => {
    const value = query.get(name);
    if (value === null) return fallback;
    if (!/^\d{1,10}$/.test(value)) throw new TypeError('Invalid pagination');
    return Number(value);
  };
  const date = number('date', now - 31 * 86400);
  const limit = Math.max(1, Math.min(number('limit', 1000), 1000));
  const offset = number('offset', 0);
  const [, , count, rows] = await db.batch([
    db.prepare('DELETE FROM export_windows WHERE expires_at <= ?').bind(now),
    db.prepare(`INSERT INTO export_windows (cutoff, last_sequence, expires_at)
      VALUES (?, (SELECT COALESCE(MAX(sequence), 0) FROM deals), ?)
      ON CONFLICT(cutoff) DO NOTHING`).bind(date, now + 300),
    db.prepare(`SELECT COUNT(*) AS count FROM deals WHERE received_at > ?
      AND sequence <= (SELECT last_sequence FROM export_windows WHERE cutoff = ?)`).bind(date, date),
    db.prepare(`SELECT payload FROM deals WHERE received_at > ?
      AND sequence <= (SELECT last_sequence FROM export_windows WHERE cutoff = ?)
      ORDER BY sequence LIMIT ? OFFSET ?`).bind(date, date, limit, offset),
  ]);
  return json({ ...scheme, orders: rows.results.map(row => JSON.parse(row.payload).order),
    pagination: { limit, total_count: count.results[0].count } });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === '/health' && request.method === 'GET') return json({ status: 'ok' });
    if (!env.CLIENT_ID || !env.CLIENT_SECRET || !env.DB) return json({ error: 'unconfigured' }, 503);
    const now = Math.floor(Date.now() / 1000);
    try {
      if (url.pathname === '/oauth/token' && request.method === 'POST') {
        return await issueToken(request, env, now);
      }
      if (url.pathname !== '/roistat') return json({ error: 'not_found' }, 404);
      if (!await authorized(request, env.CLIENT_SECRET, now)) return json({ error: 'unauthorized' }, 401);
      const action = url.searchParams.get('action');
      if (action === 'import_scheme' && request.method === 'GET') return json(scheme);
      if (action === 'export_clients' && request.method === 'GET') {
        return json({ clients: [], pagination: { limit: 1000, total_count: 0 } });
      }
      if (action === 'export_products' && request.method === 'GET') {
        return json({ products: [], pagination: { limit: 1000, total_count: 0 } });
      }
      await env.DB.batch([
        env.DB.prepare(schema),
        env.DB.prepare('CREATE INDEX IF NOT EXISTS deals_fingerprint ON deals(fingerprint, received_at)'),
        env.DB.prepare(`CREATE TABLE IF NOT EXISTS export_windows (
          cutoff INTEGER PRIMARY KEY, last_sequence INTEGER NOT NULL, expires_at INTEGER NOT NULL)`),
      ]);
      if (action === 'lead' && ['GET', 'POST'].includes(request.method)) {
        return await createDeal(request, url.searchParams, env.DB, now);
      }
      if (action === 'export' && request.method === 'GET') {
        return await exportDeals(env.DB, url.searchParams, now);
      }
      return json({ error: 'unsupported_action_or_method' }, 400);
    } catch (error) {
      if (error instanceof SyntaxError || error instanceof TypeError || error instanceof DOMException) {
        return json({ error: 'invalid_request' }, 400);
      }
      return json({ error: 'internal_error' }, 500);
    }
  },
};
