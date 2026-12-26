const JSON_HEADERS = {
  'Content-Type': 'application/json',
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET,POST,PUT,PATCH,DELETE,OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type,Authorization',
};

const json = (data, status = 200) =>
  new Response(JSON.stringify(data), { status, headers: JSON_HEADERS });

const uid = (prefix = '') =>
  prefix + crypto.randomUUID().replace(/-/g, '').slice(0, 12);

const nowIso = () => new Date().toISOString().replace('T', ' ').slice(0, 16);

const b64url = (buf) =>
  btoa(String.fromCharCode(...new Uint8Array(buf)))
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');

const fromB64url = (str) => {
  const pad = str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4);
  const bin = atob(pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
};

async function sha256Hex(text) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

async function signJwt(payload, secret) {
  const header = b64url(new TextEncoder().encode(JSON.stringify({ alg: 'HS256', typ: 'JWT' })));
  const body = b64url(
    new TextEncoder().encode(JSON.stringify({ ...payload, exp: Math.floor(Date.now() / 1000) + 60 * 60 * 24 * 7 }))
  );
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret || 'dev-secret-change-me'),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(`${header}.${body}`));
  return `${header}.${body}.${b64url(sig)}`;
}

async function verifyJwt(token, secret) {
  try {
    const parts = (token || '').split('.');
    if (parts.length !== 3) return null;
    const [header, body, sig] = parts;
    const key = await crypto.subtle.importKey(
      'raw',
      new TextEncoder().encode(secret || 'dev-secret-change-me'),
      { name: 'HMAC', hash: 'SHA-256' },
      false,
      ['verify']
    );
    const ok = await crypto.subtle.verify(
      'HMAC',
      key,
      fromB64url(sig),
      new TextEncoder().encode(`${header}.${body}`)
    );
    if (!ok) return null;
    const payload = JSON.parse(new TextDecoder().decode(fromB64url(body)));
    if (!payload.exp || payload.exp < Math.floor(Date.now() / 1000)) return null;
    return payload;
  } catch {
    return null;
  }
}

async function getAuth(request, env) {
  const auth = request.headers.get('Authorization') || '';
  if (!auth.startsWith('Bearer ')) return null;
  return verifyJwt(auth.slice(7).trim(), env.JWT_SECRET);
}

async function getSetting(db, key, fallback) {
  const row = await db.prepare('SELECT value_json FROM settings WHERE key = ?').bind(key).first();
  if (!row) return fallback;
  try {
    return JSON.parse(row.value_json);
  } catch {
    return fallback;
  }
}

async function setSetting(db, key, value) {
  await db
    .prepare('INSERT INTO settings (key, value_json) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json')
    .bind(key, JSON.stringify(value))
    .run();
}

async function runFirstCompatible(db, queries) {
  let lastErr = null;
  for (const [sql, binds] of queries) {
    try {
      return await db.prepare(sql).bind(...binds).run();
    } catch (e) {
      lastErr = e;
    }
  }
  throw lastErr;
}

function mapOrder(row, paySetting) {
  const lines = JSON.parse(row.lines_json || '[]');
  const items = JSON.parse(row.items_json || '[]');
  const payTo = row.pay_to_json ? JSON.parse(row.pay_to_json) : paySetting;
  return {
    id: row.id,
    uid: row.uid,
    customer: row.customer,
    phone: row.phone,
    address: row.address,
    area: row.area,
    lines,
    items,
    subtotal: Number(row.subtotal || 0),
    deliveryFee: row.delivery_fee === 'calculating' ? 'calculating' : Number(row.delivery_fee || 0),
    total: Number(row.total || 0),
    payTo,
    paymentClaimed: !!row.payment_claimed,
    paid: !!row.paid,
    status: row.status,
    hasNewCustomerMsg: !!row.has_new_customer_msg,
    hasNewAdminReply: !!row.has_new_admin_reply,
    createdAt: row.created_at,
  };
}

async function loadChatsMap(db) {
  const res = await db.prepare('SELECT * FROM order_chats ORDER BY rowid ASC').all();
  const map = {};
  for (const r of res.results || []) {
    if (!map[r.order_id]) map[r.order_id] = [];
    map[r.order_id].push({ from: r.sender, text: r.text, time: r.time });
  }
  return map;
}

export default {
  async fetch(request, env) {
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: JSON_HEADERS });
    }

    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;
    const db = env.DB;

    try {
      if (method === 'GET' && path === '/api/bootstrap') {
        const prods = await db.prepare('SELECT id, name, desc, price, old_price, cat, img, count FROM products ORDER BY rowid DESC').all();
        const banners = await db.prepare('SELECT * FROM banners ORDER BY rowid ASC').all();
        const anns = await db.prepare('SELECT * FROM announcements ORDER BY rowid DESC').all();
        const serviceNumber = await getSetting(db, 'service_number', '');
        const payment = await getSetting(db, 'payment', null);
        return json({
          products: (prods.results || []).map((p) => ({
            id: p.id,
            name: p.name,
            desc: p.desc,
            price: Number(p.price),
            old: Number(p.old_price),
            cat: p.cat,
            img: p.img,
            count: Number(p.count || 1),
          })),
          banners: (banners.results || []).map((b) => ({
            ...b,
            text: b.text ?? b.subtitle ?? '',
          })),
          announcements: (anns.results || []).map((a) => ({
            ...a,
            text: a.text ?? a.body ?? '',
            time: a.time ?? a.created_at ?? '',
          })),
          serviceNumber,
          payment,
        });
      }

      const imgMatch = path.match(/^\/api\/products\/([^/]+)\/images$/);
      if (method === 'GET' && imgMatch) {
        const row = await db.prepare('SELECT extra_images FROM products WHERE id = ?').bind(imgMatch[1]).first();
        return json({ images: row ? JSON.parse(row.extra_images || '[]') : [] });
      }

      if (method === 'POST' && path === '/api/auth/register') {
        const { phone, name, password } = await request.json();
        if (!phone || !name || !password || String(password).length < 6) {
          return json({ error: 'invalid_input' }, 400);
        }
        const existing = await db.prepare('SELECT uid FROM customers WHERE phone = ?').bind(phone).first();
        if (existing) return json({ error: 'phone_exists' }, 409);

        const uidVal = uid('u_');
        const salt = uid('s_');
        const passwordHash = await sha256Hex(`${salt}:${password}`);
        const joined = nowIso();
        await db
          .prepare('INSERT INTO customers (uid, phone, name, password_hash, salt, joined) VALUES (?, ?, ?, ?, ?, ?)')
          .bind(uidVal, phone, name, passwordHash, salt, joined)
          .run();

        const user = { uid: uidVal, phone, name };
        const token = await signJwt({ role: 'customer', ...user }, env.JWT_SECRET);
        return json({ token, user });
      }

      if (method === 'POST' && path === '/api/auth/login') {
        const { phone, password } = await request.json();
        const row = await db.prepare('SELECT * FROM customers WHERE phone = ?').bind(phone).first();
        if (!row) return json({ error: 'invalid_credentials' }, 401);
        const hash = await sha256Hex(`${row.salt}:${password}`);
        if (hash !== row.password_hash) return json({ error: 'invalid_credentials' }, 401);

        const user = { uid: row.uid, phone: row.phone, name: row.name };
        const token = await signJwt({ role: 'customer', ...user }, env.JWT_SECRET);
        return json({ token, user });
      }

      if (method === 'GET' && path === '/api/orders') {
        const auth = await getAuth(request, env);
        if (!auth || auth.role !== 'customer') return json({ error: 'unauthorized' }, 401);
        const paySetting = await getSetting(db, 'payment', null);
        const rows = await db.prepare('SELECT * FROM orders WHERE uid = ? ORDER BY rowid ASC').bind(auth.uid).all();
        const allChats = await loadChatsMap(db);
        const orders = (rows.results || []).map((r) => mapOrder(r, paySetting));
        const chats = {};
        for (const o of orders) chats[o.id] = allChats[o.id] || [];
        return json({ orders, chats });
      }

      if (method === 'POST' && path === '/api/orders') {
        const auth = await getAuth(request, env);
        if (!auth || auth.role !== 'customer') return json({ error: 'unauthorized' }, 401);
        const body = await request.json();
        const subtotal = Number(body.subtotal || 0);
        const id = uid('ord_');
        await db
          .prepare(
            `INSERT INTO orders (id, uid, customer, phone, address, area, lines_json, items_json, subtotal, delivery_fee, total, pay_to_json, payment_claimed, paid, status, has_new_customer_msg, has_new_admin_reply, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'calculating', ?, NULL, 0, 0, 'Awaiting Payment', 0, 0, ?)`
          )
          .bind(
            id,
            auth.uid,
            body.customer,
            body.phone,
            body.address,
            body.area,
            JSON.stringify(body.lines || []),
            JSON.stringify(body.items || []),
            subtotal,
            subtotal,
            nowIso()
          )
          .run();
        return json({ id, ok: true });
      }

      const claimMatch = path.match(/^\/api\/orders\/([^/]+)\/claim-payment$/);
      if (method === 'POST' && claimMatch) {
        const auth = await getAuth(request, env);
        if (!auth || auth.role !== 'customer') return json({ error: 'unauthorized' }, 401);
        await db
          .prepare("UPDATE orders SET payment_claimed = 1, status = 'Verifying Payment' WHERE id = ? AND uid = ?")
          .bind(claimMatch[1], auth.uid)
          .run();
        return json({ ok: true });
      }

      const custChatMatch = path.match(/^\/api\/orders\/([^/]+)\/chat$/);
      if (method === 'POST' && custChatMatch) {
        const auth = await getAuth(request, env);
        if (!auth || auth.role !== 'customer') return json({ error: 'unauthorized' }, 401);
        const { text } = await request.json();
        await db
          .prepare('INSERT INTO order_chats (order_id, sender, text, time) VALUES (?, ?, ?, ?)')
          .bind(custChatMatch[1], 'customer', text, nowIso())
          .run();
        await db
          .prepare('UPDATE orders SET has_new_customer_msg = 1 WHERE id = ? AND uid = ?')
          .bind(custChatMatch[1], auth.uid)
          .run();
        return json({ ok: true });
      }

      const readMatch = path.match(/^\/api\/orders\/([^/]+)\/read$/);
      if (method === 'POST' && readMatch) {
        const auth = await getAuth(request, env);
        if (!auth || auth.role !== 'customer') return json({ error: 'unauthorized' }, 401);
        await db
          .prepare('UPDATE orders SET has_new_admin_reply = 0 WHERE id = ? AND uid = ?')
          .bind(readMatch[1], auth.uid)
          .run();
        return json({ ok: true });
      }

      if (method === 'POST' && path === '/api/admin/login') {
        const { email, password } = await request.json();
        if (email !== env.ADMIN_EMAIL || password !== env.ADMIN_PASSWORD) {
          return json({ error: 'invalid_credentials' }, 401);
        }
        const token = await signJwt({ role: 'admin', email }, env.JWT_SECRET);
        return json({ token, admin: { email } });
      }

      if (path.startsWith('/api/admin/')) {
        const auth = await getAuth(request, env);
        if (!auth || auth.role !== 'admin') return json({ error: 'unauthorized' }, 401);

        if (method === 'GET' && path === '/api/admin/bootstrap') {
          const prods = await db.prepare('SELECT * FROM products ORDER BY rowid DESC').all();
          const orders = await db.prepare('SELECT * FROM orders ORDER BY rowid DESC').all();
          const banners = await db.prepare('SELECT * FROM banners ORDER BY rowid ASC').all();
          const anns = await db.prepare('SELECT * FROM announcements ORDER BY rowid DESC').all();
          const customers = await db.prepare('SELECT uid, phone, name, joined FROM customers ORDER BY rowid DESC').all();
          const payment = await getSetting(db, 'payment', { bank: '', acc: '', name: '' });
          const serviceNumber = await getSetting(db, 'service_number', '');
          const chats = await loadChatsMap(db);
          return json({
            products: (prods.results || []).map((p) => ({
              id: p.id,
              name: p.name,
              desc: p.desc,
              price: Number(p.price),
              old: Number(p.old_price),
              cat: p.cat,
              img: p.img,
              extraImages: JSON.parse(p.extra_images || '[]'),
              count: Number(p.count || 1),
            })),
            orders: (orders.results || []).map((r) => mapOrder(r, payment)),
            chats,
            banners: banners.results || [],
            announcements: anns.results || [],
            customers: customers.results || [],
            memberCount: (customers.results || []).length,
            payment,
            serviceNumber,
          });
        }

        if (method === 'GET' && path === '/api/admin/settings') {
          const payment = await getSetting(db, 'payment', { bank: '', acc: '', name: '' });
          const serviceNumber = await getSetting(db, 'service_number', '');
          const countRow = await db.prepare('SELECT COUNT(*) AS cnt FROM customers').first();
          return json({
            payment,
            serviceNumber,
            memberCount: Number(countRow?.cnt || 0),
          });
        }

        if (method === 'PUT' && path === '/api/admin/settings/service-number') {
          const b = await request.json();
          const serviceNumber = String(b.serviceNumber ?? '').trim();
          await setSetting(db, 'service_number', serviceNumber);
          return json({ ok: true, serviceNumber });
        }

        if (method === 'PUT' && path === '/api/admin/settings/payment') {
          const b = await request.json();
          const payment = {
            bank: String(b.bank ?? '').trim(),
            acc: String(b.acc ?? '').trim(),
            name: String(b.name ?? '').trim(),
          };
          await setSetting(db, 'payment', payment);
          return json({ ok: true, payment });
        }

        if (method === 'POST' && path === '/api/admin/settings') {
          const b = await request.json();
          if (b.payment !== undefined) await setSetting(db, 'payment', b.payment);
          if (b.serviceNumber !== undefined) await setSetting(db, 'service_number', b.serviceNumber);
          return json({ ok: true });
        }

        if (method === 'GET' && path === '/api/admin/orders') {
          const payment = await getSetting(db, 'payment', null);
          const rows = await db.prepare('SELECT * FROM orders ORDER BY rowid DESC').all();
          return json({ orders: (rows.results || []).map((r) => mapOrder(r, payment)) });
        }

        if (method === 'GET' && path === '/api/admin/requests') {
          return json({ requests: [] });
        }

        const feeMatch = path.match(/^\/api\/admin\/orders\/([^/]+)\/fee$/);
        if (method === 'POST' && feeMatch) {
          const b = await request.json();
          const row = await db.prepare('SELECT * FROM orders WHERE id = ?').bind(feeMatch[1]).first();
          if (!row) return json({ error: 'not_found' }, 404);
          const fee = Number(b.deliveryFee || 0);
          const total = Number(row.subtotal || 0) + fee;
          await db.prepare('UPDATE orders SET delivery_fee = ?, total = ? WHERE id = ?').bind(String(fee), total, feeMatch[1]).run();
          return json({ ok: true, deliveryFee: fee, total });
        }

        const statusMatch = path.match(/^\/api\/admin\/orders\/([^/]+)\/status$/);
        if (method === 'POST' && statusMatch) {
          const b = await request.json();
          await db.prepare('UPDATE orders SET status = ? WHERE id = ?').bind(String(b.status || ''), statusMatch[1]).run();
          return json({ ok: true });
        }

        const payConfMatch = path.match(/^\/api\/admin\/orders\/([^/]+)\/confirm-payment$/);
        if (method === 'POST' && payConfMatch) {
          await db.prepare("UPDATE orders SET paid = 1, status = 'Order Processing' WHERE id = ?").bind(payConfMatch[1]).run();
          return json({ ok: true });
        }

        const orderChatGetMatch = path.match(/^\/api\/admin\/orders\/([^/]+)\/chat$/);
        if (method === 'GET' && orderChatGetMatch) {
          const res = await db.prepare('SELECT * FROM order_chats WHERE order_id = ? ORDER BY rowid ASC').bind(orderChatGetMatch[1]).all();
          return json({ messages: (res.results || []).map((r) => ({ from: r.sender, text: r.text, time: r.time })) });
        }

        if (method === 'POST' && path === '/api/admin/products') {
          const p = await request.json();
          const id = p.id || uid('p_');
          await runFirstCompatible(db, [
            [
              `INSERT INTO products (id, name, desc, price, old_price, cat, img, extra_images, count)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(id) DO UPDATE SET name=excluded.name, desc=excluded.desc, price=excluded.price, old_price=excluded.old_price, cat=excluded.cat, img=excluded.img, extra_images=excluded.extra_images, count=excluded.count`,
              [id, p.name, p.desc || '', Number(p.price || 0), Number(p.old || 0), p.cat || '', p.img || '', JSON.stringify(p.extraImages || []), Number(p.count || 1)],
            ],
            [
              `INSERT INTO products (id, name, desc, price, old_price, cat, img, count)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(id) DO UPDATE SET name=excluded.name, desc=excluded.desc, price=excluded.price, old_price=excluded.old_price, cat=excluded.cat, img=excluded.img, count=excluded.count`,
              [id, p.name, p.desc || '', Number(p.price || 0), Number(p.old || 0), p.cat || '', p.img || '', Number(p.count || 1)],
            ],
          ]);
          return json({ ok: true, id });
        }

        const prodPatchMatch = path.match(/^\/api\/admin\/products\/([^/]+)$/);
        if (method === 'PATCH' && prodPatchMatch) {
          const p = await request.json();
          await db
            .prepare('UPDATE products SET price = ?, old_price = ? WHERE id = ?')
            .bind(Number(p.price || 0), Number(p.old || 0), prodPatchMatch[1])
            .run();
          return json({ ok: true });
        }

        const prodDelMatch = path.match(/^\/api\/admin\/products\/([^/]+)$/);
        if (method === 'DELETE' && prodDelMatch) {
          await db.prepare('DELETE FROM products WHERE id = ?').bind(prodDelMatch[1]).run();
          return json({ ok: true });
        }

        const orderPatchMatch = path.match(/^\/api\/admin\/orders\/([^/]+)$/);
        if (method === 'PATCH' && orderPatchMatch) {
          const b = await request.json();
          const row = await db.prepare('SELECT * FROM orders WHERE id = ?').bind(orderPatchMatch[1]).first();
          if (!row) return json({ error: 'not_found' }, 404);

          const deliveryFee = b.deliveryFee !== undefined ? String(b.deliveryFee) : row.delivery_fee;
          const total = b.total !== undefined ? Number(b.total) : Number(row.total);
          const paid = b.paid !== undefined ? (b.paid ? 1 : 0) : row.paid;
          const status = b.status !== undefined ? b.status : row.status;
          const payToJson = b.payTo !== undefined ? JSON.stringify(b.payTo) : row.pay_to_json;
          const hasNewCustomerMsg = b.clearCustomerMsg ? 0 : row.has_new_customer_msg;

          await db
            .prepare('UPDATE orders SET delivery_fee = ?, total = ?, paid = ?, status = ?, pay_to_json = ?, has_new_customer_msg = ? WHERE id = ?')
            .bind(deliveryFee, total, paid, status, payToJson, hasNewCustomerMsg, orderPatchMatch[1])
            .run();
          return json({ ok: true });
        }

        const adminChatMatch = path.match(/^\/api\/admin\/orders\/([^/]+)\/chat$/);
        if (method === 'POST' && adminChatMatch) {
          const { text } = await request.json();
          await db
            .prepare('INSERT INTO order_chats (order_id, sender, text, time) VALUES (?, ?, ?, ?)')
            .bind(adminChatMatch[1], 'admin', text, nowIso())
            .run();
          await db
            .prepare('UPDATE orders SET has_new_admin_reply = 1, has_new_customer_msg = 0 WHERE id = ?')
            .bind(adminChatMatch[1])
            .run();
          return json({ ok: true });
        }

        if (method === 'POST' && path === '/api/admin/banners') {
          const b = await request.json();
          const id = b.id || uid('b_');
          const subtitle = b.text || b.subtitle || '';
          const timeVal = b.time || nowIso();
          await runFirstCompatible(db, [
            [
              'INSERT INTO banners (id, title, subtitle, img) VALUES (?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET title=excluded.title, subtitle=excluded.subtitle, img=excluded.img',
              [id, b.title || '', subtitle, b.img || ''],
            ],
            [
              'INSERT INTO banners (id, title, text, img) VALUES (?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET title=excluded.title, text=excluded.text, img=excluded.img',
              [id, b.title || '', subtitle, b.img || ''],
            ],
            [
              'INSERT INTO banners (id, title, img) VALUES (?, ?, ?) ON CONFLICT(id) DO UPDATE SET title=excluded.title, img=excluded.img',
              [id, b.title || '', b.img || ''],
            ],
          ]);
          return json({ ok: true, id, time: timeVal });
        }

        const banPatchMatch = path.match(/^\/api\/admin\/banners\/([^/]+)$/);
        if (method === 'PATCH' && banPatchMatch) {
          const b = await request.json();
          const subtitle = b.text || b.subtitle || '';
          await runFirstCompatible(db, [
            ['UPDATE banners SET title = ?, subtitle = ?, img = ? WHERE id = ?', [b.title || '', subtitle, b.img || '', banPatchMatch[1]]],
            ['UPDATE banners SET title = ?, text = ?, img = ? WHERE id = ?', [b.title || '', subtitle, b.img || '', banPatchMatch[1]]],
            ['UPDATE banners SET title = ?, img = ? WHERE id = ?', [b.title || '', b.img || '', banPatchMatch[1]]],
          ]);
          return json({ ok: true });
        }

        const banDelMatch = path.match(/^\/api\/admin\/banners\/([^/]+)$/);
        if (method === 'DELETE' && banDelMatch) {
          await db.prepare('DELETE FROM banners WHERE id = ?').bind(banDelMatch[1]).run();
          return json({ ok: true });
        }

        if (method === 'POST' && path === '/api/admin/announcements') {
          const a = await request.json();
          const id = a.id || uid('a_');
          const textVal = a.text || a.body || '';
          const timeVal = a.time || nowIso();
          await runFirstCompatible(db, [
            [
              'INSERT INTO announcements (id, title, text, img, time) VALUES (?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET title=excluded.title, text=excluded.text, img=excluded.img',
              [id, a.title || '', textVal, a.img || '', timeVal],
            ],
            [
              'INSERT INTO announcements (id, title, body, created_at) VALUES (?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET title=excluded.title, body=excluded.body',
              [id, a.title || '', textVal, timeVal],
            ],
            [
              'INSERT INTO announcements (id, title, text, time) VALUES (?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET title=excluded.title, text=excluded.text',
              [id, a.title || '', textVal, timeVal],
            ],
          ]);
          return json({ ok: true, id });
        }

        const annDelMatch = path.match(/^\/api\/admin\/announcements\/([^/]+)$/);
        if (method === 'DELETE' && annDelMatch) {
          await db.prepare('DELETE FROM announcements WHERE id = ?').bind(annDelMatch[1]).run();
          return json({ ok: true });
        }
      }

      return json({ error: 'not_found' }, 404);
    } catch (err) {
      return json({ error: err.message || 'server_error' }, 500);
    }
  },
};
