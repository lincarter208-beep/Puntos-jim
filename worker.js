const CORS_HEADERS = {
  "Access-Control-Allow-Methods": "GET,POST,PUT,OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type,Authorization",
  "Access-Control-Max-Age": "86400"
};

function json(data, status = 200, origin = "*") {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      ...CORS_HEADERS,
      "Access-Control-Allow-Origin": origin
    }
  });
}

function fail(message, status = 400, origin = "*") {
  return json({ error: message }, status, origin);
}

function randomToken(bytes = 32) {
  const a = new Uint8Array(bytes);
  crypto.getRandomValues(a);
  return btoa(String.fromCharCode(...a))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

async function hashPassword(password, salt = randomToken(16)) {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits({
    name: "PBKDF2",
    salt: enc.encode(salt),
    iterations: 150000,
    hash: "SHA-256"
  }, key, 256);

  return {
    salt,
    hash: Array.from(new Uint8Array(bits))
      .map(x => x.toString(16).padStart(2, "0"))
      .join("")
  };
}

async function verifyPassword(password, salt, expected) {
  const got = await hashPassword(password, salt);
  return got.hash === expected;
}

async function body(req) {
  try {
    return await req.json();
  } catch {
    return {};
  }
}

function id(prefix = "id") {
  return prefix + "_" + randomToken(12);
}

function now() {
  return new Date().toISOString();
}

function originFor(req, env) {
  const allowed = (env.SITE_ORIGIN || "")
    .split(",")
    .map(x => x.trim())
    .filter(Boolean);

  const origin = req.headers.get("Origin") || "";

  if (!allowed.length) return origin || "*";
  return allowed.includes(origin) ? origin : allowed[0];
}

async function sha(value) {
  const b = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(value)
  );

  return Array.from(new Uint8Array(b))
    .map(x => x.toString(16).padStart(2, "0"))
    .join("");
}

async function auth(req, env) {
  const h = req.headers.get("Authorization") || "";
  const token = h.startsWith("Bearer ") ? h.slice(7) : "";

  if (!token) return null;

  const s = await env.DB.prepare(`
    SELECT
      sessions.user_id,
      sessions.expires_at,
      users.name,
      users.role,
      users.active
    FROM sessions
    JOIN users ON users.id = sessions.user_id
    WHERE sessions.token_hash = ?
  `).bind(await sha(token)).first();

  if (!s || s.active !== 1 || s.expires_at < now()) {
    return null;
  }

  return {
    id: s.user_id,
    name: s.name,
    role: s.role
  };
}

function requireRole(user, roles) {
  return !!user && roles.includes(user.role);
}

async function customerById(env, customerId) {
  return env.DB.prepare(`
    SELECT id,name,dni,points,qr_token,status
    FROM customers WHERE id=?
  `).bind(customerId).first();
}

function publicCustomer(c) {
  return {
    id: c.id,
    name: c.name,
    dni: c.dni,
    points: c.points,
    qr_token: c.qr_token,
    status: c.status
  };
}

async function getProducts(env) {
  const r = await env.DB.prepare(`
    SELECT id,name,points,active
    FROM products
    WHERE active=1
    ORDER BY points ASC
  `).all();

  return r.results || [];
}

/* =========================================
   CREACIÓN AUTOMÁTICA DEL ADMINISTRADOR
========================================= */

async function ensureAdmin(env) {
  const exists = await env.DB.prepare(`
    SELECT id FROM users
    WHERE role='admin'
    LIMIT 1
  `).first();

  // Si ya existe un administrador, no crea otro.
  if (exists) return;

  const password = "LinAdmin_2026!Puntos#92";
  const p = await hashPassword(password);

  await env.DB.prepare(`
    INSERT INTO users
    (id,name,role,password_salt,password_hash,active,created_at)
    VALUES(?,?,?,?,?,1,?)
  `).bind(
    id("usr"),
    "Administrador",
    "admin",
    p.salt,
    p.hash,
    now()
  ).run();

  await env.DB.prepare(`
    INSERT OR IGNORE INTO settings(key,value)
    VALUES
    ('unit_amount','1000'),
    ('unit_points','10'),
    ('program_name','Programa de Puntos')
  `).run();
}

/* =========================================
   MANEJO PRINCIPAL
========================================= */

async function handle(req, env) {
  const origin = originFor(req, env);

  if (req.method === "OPTIONS") {
    return new Response(null, {
      status: 204,
      headers: {
        ...CORS_HEADERS,
        "Access-Control-Allow-Origin": origin
      }
    });
  }

  const url = new URL(req.url);
  const path = url.pathname;

  if (!path.startsWith("/api/")) {
    return fail("Ruta no encontrada", 404, origin);
  }

  if (path === "/api/health" && req.method === "GET") {
    return json({
      ok: true,
      service: "Programa de Puntos"
    }, 200, origin);
  }

  /* CREAR ADMINISTRADOR MEDIANTE SETUP */

  if (path === "/api/setup" && req.method === "POST") {
    const b = await body(req);

    if (!env.ADMIN_SETUP_KEY || b.setup_key !== env.ADMIN_SETUP_KEY) {
      return fail("Clave de configuración incorrecta", 403, origin);
    }

    const exists = await env.DB.prepare(`
      SELECT id FROM users WHERE role='admin' LIMIT 1
    `).first();

    if (exists) {
      return fail("El administrador inicial ya fue creado", 409, origin);
    }

    const password = String(b.password || "");

    if (password.length < 10) {
      return fail(
        "La contraseña del administrador debe tener al menos 10 caracteres",
        400,
        origin
      );
    }

    const p = await hashPassword(password);
    const uid = id("usr");

    await env.DB.prepare(`
      INSERT INTO users
      (id,name,role,password_salt,password_hash,active,created_at)
      VALUES(?,?,?,?,?,1,?)
    `).bind(
      uid,
      String(b.name || "Administrador").slice(0, 100),
      "admin",
      p.salt,
      p.hash,
      now()
    ).run();

    await env.DB.prepare(`
      INSERT OR IGNORE INTO settings(key,value)
      VALUES
      ('unit_amount','1000'),
      ('unit_points','10'),
      ('program_name','Programa de Puntos')
    `).run();

    return json({
      ok: true,
      message: "Administrador creado. Ya puedes iniciar sesión."
    }, 201, origin);
  }

  /* INICIO DE SESIÓN */

  if (path === "/api/auth/login" && req.method === "POST") {

    // Si no existe administrador, se crea automáticamente.
    await ensureAdmin(env);

    const b = await body(req);
    const password = String(b.password || "");

    if (!password || password.length > 200) {
      return fail("Contraseña incorrecta", 401, origin);
    }

    const users = await env.DB.prepare(`
      SELECT id,name,role,password_salt,password_hash
      FROM users
      WHERE active=1
    `).all();

    let found = null;

    for (const u of (users.results || [])) {
      if (await verifyPassword(
        password,
        u.password_salt,
        u.password_hash
      )) {
        found = u;
        break;
      }
    }

    if (!found) {
      return fail(
        "Contraseña incorrecta o acceso desactivado",
        401,
        origin
      );
    }

    const token = randomToken(32);
    const tokenHash = await sha(token);

    await env.DB.prepare(`
      INSERT INTO sessions(token_hash,user_id,expires_at,created_at)
      VALUES(?,?,?,?)
    `).bind(
      tokenHash,
      found.id,
      new Date(Date.now() + 7 * 86400000).toISOString(),
      now()
    ).run();

    return json({
      token,
      role: found.role,
      name: found.name
    }, 200, origin);
  }

  /* CUENTA PÚBLICA DEL CLIENTE */

  if (path === "/api/client/account" && req.method === "GET") {
    const token = url.searchParams.get("token") || "";

    if (!token) {
      return fail("Enlace de cliente inválido", 401, origin);
    }

    const c = await env.DB.prepare(`
      SELECT id,name,dni,points,qr_token,status
      FROM customers
      WHERE client_token=?
    `).bind(token).first();

    if (!c || c.status !== "active") {
      return fail(
        "No se encontró la cuenta o está suspendida",
        404,
        origin
      );
    }

    const [products, movements, settings] = await Promise.all([
      getProducts(env),

      env.DB.prepare(`
        SELECT type,description,points,created_at
        FROM movements
        WHERE customer_id=?
        ORDER BY created_at DESC
        LIMIT 50
      `).bind(c.id).all(),

      env.DB.prepare(`
        SELECT value FROM settings
        WHERE key='program_name'
      `).first()
    ]);

    return json({
      customer: publicCustomer(c),
      products: products,
      movements: movements.results || [],
      program_name: settings?.value || "Programa de Puntos"
    }, 200, origin);
  }

  /* AUTENTICACIÓN */

  const user = await auth(req, env);

  if (path === "/api/auth/me" && req.method === "GET") {
    if (!user) return fail("Sesión vencida", 401, origin);

    return json({
      id: user.id,
      name: user.name,
      role: user.role
    }, 200, origin);
  }

  if (!user) {
    return fail("Debes iniciar sesión", 401, origin);
  }

  const admin = requireRole(user, ["admin"]);
  const staff = requireRole(user, ["admin", "seller"]);

  if (!staff) {
    return fail("Sin permisos", 403, origin);
  }

  /* PANEL PRINCIPAL */

  if (path === "/api/admin/overview" && req.method === "GET") {
    if (!admin) return fail("Solo administrador", 403, origin);

    const [cs, ps, rs, mv] = await Promise.all([
      env.DB.prepare(`
        SELECT COUNT(*) n
        FROM customers WHERE status='active'
      `).first(),

      env.DB.prepare(`
        SELECT COALESCE(SUM(points),0) n
        FROM customers
      `).first(),

      env.DB.prepare(`
        SELECT COUNT(*) n
        FROM products WHERE active=1
      `).first(),

      env.DB.prepare(`
        SELECT movements.*,
          customers.name customer_name,
          users.name seller_name
        FROM movements
        LEFT JOIN customers ON customers.id=movements.customer_id
        LEFT JOIN users ON users.id=movements.seller_id
        ORDER BY movements.created_at DESC
        LIMIT 10
      `).all()
    ]);

    return json({
      stats: {
        customers: cs.n,
        points: ps.n,
        prizes: rs.n
      },
      recent: mv.results || []
    }, 200, origin);
  }

  /* CLIENTES */

  if (path === "/api/admin/customers" && req.method === "GET") {
    if (!admin) return fail("Solo administrador", 403, origin);

    const r = await env.DB.prepare(`
      SELECT id,name,dni,points,status,client_token
      FROM customers
      ORDER BY created_at DESC
    `).all();

    return json({
      customers: (r.results || []).map(c => ({
        ...c,
        client_url:
          (env.PUBLIC_BASE_URL || "").replace(/\/$/, "") +
          "/?token=" +
          encodeURIComponent(c.client_token)
      }))
    }, 200, origin);
  }

  if (path === "/api/admin/customers" && req.method === "POST") {
    const b = await body(req);
    const name = String(b.name || "").trim();
    const dni = String(b.dni || "").trim();

    if (!name || !dni) {
      return fail("Completa nombre y DNI");
    }

    const duplicate = await env.DB.prepare(`
      SELECT id FROM customers WHERE dni=?
    `).bind(dni).first();

    if (duplicate) {
      return fail("Ya existe un cliente con ese DNI", 409, origin);
    }

    const cid = id("cus");
    const client_token = randomToken(32);
    const qr_token = randomToken(32);

    await env.DB.prepare(`
      INSERT INTO customers
      (id,name,dni,points,client_token,qr_token,status,created_at)
      VALUES(?,?,?,0,?,?, 'active',?)
    `).bind(
      cid,
      name,
      dni,
      client_token,
      qr_token,
      now()
    ).run();

    const client_url =
      (env.PUBLIC_BASE_URL || "").replace(/\/$/, "") +
      "/?token=" +
      encodeURIComponent(client_token);

    return json({
      customer: {
        id: cid,
        name,
        dni,
        points: 0,
        qr_token
      },
      client_token,
      client_url
    }, 201, origin);
  }

  /* COMPAÑEROS / VENDEDORES */

  if (path === "/api/admin/sellers" && req.method === "GET") {
    if (!admin) return fail("Solo administrador", 403, origin);

    const r = await env.DB.prepare(`
      SELECT id,name,active
      FROM users
      WHERE role='seller'
      ORDER BY created_at DESC
    `).all();

    return json({
      sellers: (r.results || []).map(s => ({
        id: s.id,
        name: s.name,
        status: s.active ? "Activo" : "Desactivado"
      }))
    }, 200, origin);
  }

  if (path === "/api/admin/sellers" && req.method === "POST") {
    if (!admin) return fail("Solo administrador", 403, origin);

    const b = await body(req);
    const name = String(b.name || "").trim();
    const password = String(b.password || "");

    if (!name || password.length < 8) {
      return fail(
        "Nombre requerido y contraseña de al menos 8 caracteres"
      );
    }

    const p = await hashPassword(password);

    await env.DB.prepare(`
      INSERT INTO users
      (id,name,role,password_salt,password_hash,active,created_at)
      VALUES(?,?, 'seller',?,?,1,?)
    `).bind(
      id("usr"),
      name,
      p.salt,
      p.hash,
      now()
    ).run();

    return json({ ok: true }, 201, origin);
  }

  /* PREMIOS */

  if (path === "/api/admin/products" && req.method === "GET") {
    if (!admin) return fail("Solo administrador", 403, origin);

    const r = await env.DB.prepare(`
      SELECT id,name,points,active
      FROM products
      ORDER BY created_at DESC
    `).all();

    return json({
      products: r.results || []
    }, 200, origin);
  }

  if (path === "/api/admin/products" && req.method === "POST") {
    if (!admin) return fail("Solo administrador", 403, origin);

    const b = await body(req);
    const name = String(b.name || "").trim();
    const points = Math.floor(Number(b.points));

    if (!name || !Number.isFinite(points) || points < 1) {
      return fail("Nombre y puntos válidos requeridos");
    }

    await env.DB.prepare(`
      INSERT INTO products(id,name,points,active,created_at)
      VALUES(?,?,?,1,?)
    `).bind(
      id("prd"),
      name,
      points,
      now()
    ).run();

    return json({ ok: true }, 201, origin);
  }

  /* CONFIGURACIÓN */

  if (path === "/api/admin/settings" && req.method === "GET") {
    if (!admin) return fail("Solo administrador", 403, origin);

    const r = await env.DB.prepare(`
      SELECT key,value FROM settings
    `).all();

    const s = {};

    for (const x of (r.results || [])) {
      s[x.key] = x.value;
    }

    return json({
      settings: {
        unit_amount: Number(s.unit_amount || 1000),
        unit_points: Number(s.unit_points || 10),
        program_name: s.program_name || "Programa de Puntos"
      }
    }, 200, origin);
  }

  if (path === "/api/admin/settings" && req.method === "PUT") {
    if (!admin) return fail("Solo administrador", 403, origin);

    const b = await body(req);
    const amount = Number(b.unit_amount);
    const points = Math.floor(Number(b.unit_points));
    const name = String(
      b.program_name || "Programa de Puntos"
    ).trim().slice(0, 70);

    if (
      !Number.isFinite(amount) ||
      amount <= 0 ||
      !Number.isFinite(points) ||
      points < 1
    ) {
      return fail("Regla de puntos inválida");
    }

    await env.DB.batch([
      env.DB.prepare(`
        INSERT INTO settings(key,value)
        VALUES('unit_amount',?)
        ON CONFLICT(key) DO UPDATE SET value=excluded.value
      `).bind(String(amount)),

      env.DB.prepare(`
        INSERT INTO settings(key,value)
        VALUES('unit_points',?)
        ON CONFLICT(key) DO UPDATE SET value=excluded.value
      `).bind(String(points)),

      env.DB.prepare(`
        INSERT INTO settings(key,value)
        VALUES('program_name',?)
        ON CONFLICT(key) DO UPDATE SET value=excluded.value
      `).bind(name)
    ]);

    return json({ ok: true }, 200, origin);
  }

  /* MOVIMIENTOS */

  if (path === "/api/admin/movements" && req.method === "GET") {
    const r = await env.DB.prepare(`
      SELECT movements.*,
        customers.name customer_name,
        users.name seller_name
      FROM movements
      LEFT JOIN customers ON customers.id=movements.customer_id
      LEFT JOIN users ON users.id=movements.seller_id
      ORDER BY movements.created_at DESC
      LIMIT 300
    `).all();

    return json({
      movements: r.results || []
    }, 200, origin);
  }

  /* BUSCAR CLIENTE */

  if (path === "/api/seller/search" && req.method === "POST") {
    const b = await body(req);

    const c = await env.DB.prepare(`
      SELECT id,name,dni,points,qr_token,status
      FROM customers WHERE dni=?
    `).bind(String(b.dni || "").trim()).first();

    if (!c || c.status !== "active") {
      return fail("No se encontró un cliente activo", 404, origin);
    }

    return json({
      customer: publicCustomer(c)
    }, 200, origin);
  }

  /* ESCANEAR QR */

  if (path === "/api/seller/scan" && req.method === "POST") {
    const b = await body(req);

    const c = await env.DB.prepare(`
      SELECT id,name,dni,points,qr_token,status
      FROM customers WHERE qr_token=?
    `).bind(String(b.qr_token || "")).first();

    if (!c || c.status !== "active") {
      return fail("QR inválido o cliente suspendido", 404, origin);
    }

    return json({
      customer: publicCustomer(c)
    }, 200, origin);
  }

  /* LISTAR PREMIOS PARA VENDEDORES */

  if (path === "/api/seller/products" && req.method === "GET") {
    const r = await getProducts(env);

    return json({
      products: r
    }, 200, origin);
  }

  /* REGISTRAR COMPRA Y SUMAR PUNTOS */

  if (path === "/api/seller/purchase" && req.method === "POST") {
    const b = await body(req);
    const amount = Number(b.amount);
    const c = await customerById(
      env,
      String(b.customer_id || "")
    );

    if (!c || c.status !== "active") {
      return fail("Cliente no encontrado", 404, origin);
    }

    if (!Number.isFinite(amount) || amount <= 0) {
      return fail("Importe inválido");
    }

    const [a, p] = await Promise.all([
      env.DB.prepare(`
        SELECT value FROM settings WHERE key='unit_amount'
      `).first(),

      env.DB.prepare(`
        SELECT value FROM settings WHERE key='unit_points'
      `).first()
    ]);

    const unitAmount = Number(a?.value || 1000);
    const unitPoints = Number(p?.value || 10);
    const added = Math.floor(amount / unitAmount) * unitPoints;

    if (added < 1) {
      return fail(
        "El importe no alcanza el mínimo para sumar puntos"
      );
    }

    await env.DB.batch([
      env.DB.prepare(`
        UPDATE customers
        SET points=points+?
        WHERE id=?
      `).bind(added, c.id),

      env.DB.prepare(`
        INSERT INTO purchases
        (id,customer_id,seller_id,amount,points,created_at)
        VALUES(?,?,?,?,?,?)
      `).bind(
        id("buy"),
        c.id,
        user.id,
        amount,
        added,
        now()
      ),

      env.DB.prepare(`
        INSERT INTO movements
        (id,customer_id,seller_id,type,description,points,created_at)
        VALUES(?,?,?,'purchase',?,?,?)
      `).bind(
        id("mov"),
        c.id,
        user.id,
        "Compra por $" + amount,
        added,
        now()
      )
    ]);

    const updated = await customerById(env, c.id);

    return json({
      ok: true,
      points_added: added,
      customer: publicCustomer(updated)
    }, 200, origin);
  }

  /* CANJEAR PREMIO */

  if (path === "/api/seller/redeem" && req.method === "POST") {
    const b = await body(req);

    const c = await customerById(
      env,
      String(b.customer_id || "")
    );

    if (!c || c.status !== "active") {
      return fail("Cliente no encontrado", 404, origin);
    }

    const p = await env.DB.prepare(`
      SELECT id,name,points
      FROM products
      WHERE id=? AND active=1
    `).bind(String(b.product_id || "")).first();

    if (!p) {
      return fail("Premio no encontrado", 404, origin);
    }

    if (c.points < p.points) {
      return fail("El cliente no tiene puntos suficientes");
    }

    const updated = await env.DB.prepare(`
      UPDATE customers
      SET points=points-?
      WHERE id=? AND points>=?
    `).bind(
      p.points,
      c.id,
      p.points
    ).run();

    if (!updated.meta.changes) {
      return fail(
        "Saldo insuficiente; actualiza la ficha",
        409,
        origin
      );
    }

    await env.DB.batch([
      env.DB.prepare(`
        INSERT INTO redemptions
        (id,customer_id,seller_id,product_id,points,created_at)
        VALUES(?,?,?,?,?,?)
      `).bind(
        id("red"),
        c.id,
        user.id,
        p.id,
        p.points,
        now()
      ),

      env.DB.prepare(`
        INSERT INTO movements
        (id,customer_id,seller_id,type,description,points,created_at)
        VALUES(?,?,?,'redemption',?,?,?)
      `).bind(
        id("mov"),
        c.id,
        user.id,
        "Canje: " + p.name,
        -p.points,
        now()
      )
    ]);

    const fresh = await customerById(env, c.id);

    return json({
      ok: true,
      customer: publicCustomer(fresh)
    }, 200, origin);
  }

  return fail("Ruta no encontrada", 404, origin);
}

/* =========================================
   WORKER
========================================= */

export default {
  async fetch(request, env) {
    try {
      return await handle(request, env);
    } catch (e) {
      return json({
        error: "Error interno del servidor",
        detail: env.ENVIRONMENT === "development"
          ? String(e)
          : undefined
      }, 500, originFor(request, env));
    }
  }
};
