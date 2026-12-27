require('dotenv').config();
const express = require('express');
const cors = require('cors');
const path = require('path');
const crypto = require('crypto');
const { Pool } = require('pg');

const app = express();
const PORT = process.env.PORT || 3001;

app.use(cors());
app.use(express.json());

// El panel de administración se sirve en la raíz (la URL base de tu servicio)
app.use(express.static(path.join(__dirname, 'admin')));

// ==================== POSTGRES (Supabase) ====================
// Los datos viven en una base de datos externa (Supabase Postgres), no en el
// disco del servicio: sobreviven a cada despliegue de Render.
// La cadena de conexión se configura como DATABASE_URL en Render
// (o en el archivo .env para desarrollo local).
const connectionString = process.env.DATABASE_URL;
if (!connectionString) {
  console.error('❌ Falta la variable DATABASE_URL (cadena de conexión a Supabase/Postgres).');
  console.error('   Configúrala en Render → servicio → Environment → DATABASE_URL.');
  process.exit(1);
}
const pool = new Pool({
  connectionString,
  max: 10,
  ssl: { rejectUnauthorized: false }, // Supabase exige TLS
});

// Atajos: q → filas, q1 → primera fila (o null)
async function q(sql, params = []) {
  return (await pool.query(sql, params)).rows;
}
async function q1(sql, params = []) {
  const rows = await q(sql, params);
  return rows[0] || null;
}

// ==================== ESQUEMA ====================
async function initSchema() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS orders (
      id TEXT PRIMARY KEY,
      folio TEXT UNIQUE NOT NULL,
      status TEXT NOT NULL DEFAULT 'pendiente',
      created_at TEXT NOT NULL,
      total DOUBLE PRECISION NOT NULL,
      subtotal DOUBLE PRECISION NOT NULL,
      shipping DOUBLE PRECISION NOT NULL DEFAULT 0,
      payment_method TEXT NOT NULL,
      payment_reference TEXT,
      customer_nombre TEXT NOT NULL,
      customer_dni TEXT NOT NULL,
      customer_email TEXT NOT NULL,
      customer_telefono TEXT NOT NULL,
      customer_direccion TEXT NOT NULL,
      customer_distrito TEXT NOT NULL,
      customer_ciudad TEXT NOT NULL,
      items JSONB NOT NULL,
      user_id INTEGER
    )
  `);

  // Usuarios de la tienda (clientes y admin)
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      nombre TEXT,
      role TEXT NOT NULL DEFAULT 'client',
      created_at TEXT NOT NULL
    )
  `);

  // Sesiones (tokens de acceso)
  await pool.query(`
    CREATE TABLE IF NOT EXISTS sessions (
      token TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL,
      expires_at TEXT NOT NULL
    )
  `);

  // Códigos de recuperación de contraseña (los emite el admin; 24 h de validez)
  await pool.query(`
    CREATE TABLE IF NOT EXISTS password_resets (
      token TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL,
      expires_at TEXT NOT NULL
    )
  `);

  // Solicitudes de eliminación de cuenta (las aprueba el admin)
  await pool.query(`
    CREATE TABLE IF NOT EXISTS deletion_requests (
      user_id INTEGER PRIMARY KEY,
      reason TEXT,
      requested_at TEXT NOT NULL
    )
  `);

  // Libro de Reclamaciones (D.Leg. N.º 21678 / Ley N.º 29571)
  await pool.query(`
    CREATE TABLE IF NOT EXISTS reclamaciones (
      id SERIAL PRIMARY KEY,
      folio TEXT UNIQUE NOT NULL,
      nombre TEXT NOT NULL,
      contacto TEXT NOT NULL,
      tipo TEXT NOT NULL DEFAULT 'Reclamo',
      descripcion TEXT NOT NULL,
      estado TEXT NOT NULL DEFAULT 'pendiente',
      respuesta TEXT,
      actualizado_at TEXT,
      created_at TEXT NOT NULL
    )
  `);

  // Productos
  await pool.query(`
    CREATE TABLE IF NOT EXISTS products (
      id TEXT PRIMARY KEY,
      nombre TEXT NOT NULL,
      categoria TEXT NOT NULL,
      precio DOUBLE PRECISION NOT NULL,
      descripcion TEXT,
      imagenes JSONB,
      tallas JSONB,
      variantes JSONB,
      disponible BOOLEAN DEFAULT TRUE,
      nuevo BOOLEAN DEFAULT FALSE,
      rating DOUBLE PRECISION DEFAULT 0,
      reviews INTEGER DEFAULT 0,
      stock INTEGER DEFAULT -1
    )
  `);
}

// ==================== AUTH (sin dependencias nuevas: crypto de Node) ====================

function makePasswordHash(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  return { salt, hash: crypto.scryptSync(password, salt, 64).toString('hex') };
}

function verifyPassword(password, stored) {
  const [salt, hash] = String(stored).split(':');
  const check = crypto.scryptSync(password, salt, 64).toString('hex');
  return crypto.timingSafeEqual(Buffer.from(check, 'hex'), Buffer.from(hash, 'hex'));
}

function getToken(req) {
  const h = req.headers.authorization || '';
  return h.startsWith('Bearer ') ? h.slice(7).trim() : null;
}

async function getSessionUser(req) {
  const token = getToken(req);
  if (!token) return null;
  try {
    return await q1(
      `SELECT u.id, u.email, u.nombre, u.role
       FROM sessions s JOIN users u ON u.id = s.user_id
       WHERE s.token = $1 AND s.expires_at > $2`,
      [token, new Date().toISOString()]
    );
  } catch (err) {
    console.error('Error consultando sesión:', err.message);
    return null;
  }
}

async function createSession(userId) {
  const token = crypto.randomBytes(32).toString('hex');
  const expires = new Date(Date.now() + 30 * 24 * 3600 * 1000).toISOString();
  await pool.query(
    'INSERT INTO sessions (token, user_id, expires_at) VALUES ($1, $2, $3)',
    [token, userId, expires]
  );
  return { token, user: userId };
}

async function requireUser(req, res, next) {
  req.user = await getSessionUser(req);
  if (!req.user) return res.status(401).json({ success: false, error: 'Sesión no válida o ausente' });
  next();
}

async function requireAdmin(req, res, next) {
  req.user = await getSessionUser(req);
  if (!req.user) return res.status(401).json({ success: false, error: 'No autorizado' });
  if (req.user.role !== 'admin') return res.status(403).json({ success: false, error: 'Solo administración' });
  next();
}

function mapOrderRow(r) {
  let items = r.items;
  if (typeof items === 'string') items = JSON.parse(items || '[]');
  return { ...r, items: items || [] };
}

// Col JSONB llegan ya parseadas; por si acaso, normaliza a arreglo
function asArray(v) {
  if (v == null) return [];
  if (Array.isArray(v)) return v;
  try { return JSON.parse(v); } catch (e) { return []; }
}

// ==================== RUTAS API ====================

// Estado del servicio (para comprobaciones de arranque)
app.get('/api/health', async (req, res) => {
  try {
    await pool.query('SELECT 1');
    res.json({ success: true, service: 'draxel-admin-api', time: new Date().toISOString() });
  } catch (err) {
    res.status(500).json({ success: false, error: 'Base de datos no disponible: ' + err.message });
  }
});

// Registro de cuenta de cliente
app.post('/api/auth/register', async (req, res) => {
  try {
    const { nombre, email, password } = req.body || {};
    const mail = String(email || '').trim().toLowerCase();
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    if (!mail || !emailRegex.test(mail)) {
      return res.status(400).json({ success: false, error: 'Correo inválido' });
    }
    if (typeof password !== 'string' || password.length < 6) {
      return res.status(400).json({ success: false, error: 'La contraseña debe tener al menos 6 caracteres' });
    }
    const nombreClean = String(nombre || '').trim() || null;

    const existing = await q1('SELECT id FROM users WHERE email = $1', [mail]);
    if (existing) return res.status(409).json({ success: false, error: 'Ya existe una cuenta con ese correo' });

    const { salt, hash } = makePasswordHash(password);
    const ins = await pool.query(
      'INSERT INTO users (email, password_hash, nombre, role, created_at) VALUES ($1, $2, $3, $4, $5) RETURNING id',
      [mail, `${salt}:${hash}`, nombreClean, 'client', new Date().toISOString()]
    );
    const uid = ins.rows[0].id;
    const s = await createSession(uid);
    res.json({
      success: true,
      token: s.token,
      user: { id: uid, email: mail, nombre: nombreClean, role: 'client' },
    });
  } catch (err) {
    if (err.code === '23505') return res.status(409).json({ success: false, error: 'Ya existe una cuenta con ese correo' });
    console.error(err);
    res.status(500).json({ success: false, error: err.message });
  }
});

// Login (cliente o admin)
app.post('/api/auth/login', async (req, res) => {
  try {
    const mail = String((req.body || {}).email || '').trim().toLowerCase();
    const password = (req.body || {}).password;
    if (!mail || typeof password !== 'string' || !password) {
      return res.status(400).json({ success: false, error: 'Correo y contraseña requeridos' });
    }
    const user = await q1('SELECT * FROM users WHERE email = $1', [mail]);
    if (!user || !verifyPassword(password, user.password_hash)) {
      return res.status(401).json({ success: false, error: 'Credenciales incorrectas' });
    }
    const s = await createSession(user.id);
    res.json({
      success: true,
      token: s.token,
      user: { id: user.id, email: user.email, nombre: user.nombre, role: user.role },
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, error: err.message });
  }
});

// Datos del usuario autenticado
app.get('/api/me', async (req, res) => {
  const user = await getSessionUser(req);
  if (!user) return res.status(401).json({ success: false, error: 'Sesión no válida' });
  res.json({ success: true, user });
});

// Cerrar sesión
app.post('/api/auth/logout', async (req, res) => {
  const token = getToken(req);
  if (token) {
    try { await pool.query('DELETE FROM sessions WHERE token = $1', [token]); } catch (e) { /* sin bloqueo */ }
  }
  res.json({ success: true });
});

// Pedidos del usuario autenticado
app.get('/api/me/orders', async (req, res) => {
  await requireUser(req, res, async () => {
    try {
      const rows = await q('SELECT * FROM orders WHERE user_id = $1 ORDER BY created_at DESC', [req.user.id]);
      res.json({ success: true, orders: rows.map(mapOrderRow) });
    } catch (err) {
      console.error(err);
      res.status(500).json({ success: false, error: err.message });
    }
  });
});

// ==================== GESTIÓN DE USUARIOS ====================

// Cambiar la contraseña del usuario autenticado (requiere la actual)
app.put('/api/auth/password', async (req, res) => {
  try {
    const user = await getSessionUser(req);
    if (!user) return res.status(401).json({ success: false, error: 'Sesión no válida o ausente' });
    const { currentPassword, newPassword } = req.body || {};
    if (typeof newPassword !== 'string' || newPassword.length < 6) {
      return res.status(400).json({ success: false, error: 'La nueva contraseña debe tener al menos 6 caracteres' });
    }
    const row = await q1('SELECT password_hash FROM users WHERE id = $1', [user.id]);
    if (!row || !verifyPassword(String(currentPassword || ''), row.password_hash)) {
      return res.status(400).json({ success: false, error: 'La contraseña actual no es correcta' });
    }
    const { salt, hash } = makePasswordHash(newPassword);
    await pool.query('UPDATE users SET password_hash = $1 WHERE id = $2', [`${salt}:${hash}`, user.id]);
    // Invalidar el resto de sesiones del usuario: solo queda la actual
    await pool.query('DELETE FROM sessions WHERE user_id = $1 AND token <> $2', [user.id, getToken(req)]);
    res.json({ success: true, message: 'Contraseña actualizada' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, error: err.message });
  }
});

// Cliente solicita la eliminación de su cuenta (la aprueba el admin)
app.post('/api/account/deletion-request', async (req, res) => {
  try {
    const user = await getSessionUser(req);
    if (!user) return res.status(401).json({ success: false, error: 'Sesión no válida o ausente' });
    const reason = String((req.body || {}).reason || '').slice(0, 500) || null;
    await pool.query(
      `INSERT INTO deletion_requests (user_id, reason, requested_at)
       VALUES ($1, $2, $3)
       ON CONFLICT (user_id) DO UPDATE SET reason = EXCLUDED.reason, requested_at = EXCLUDED.requested_at`,
      [user.id, reason, new Date().toISOString()]
    );
    res.json({ success: true, message: 'Solicitud enviada. La cuenta se eliminará cuando la admin la apruebe.' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, error: err.message });
  }
});

// Cliente consulta el estado de su solicitud de eliminación
app.get('/api/account/deletion-request', async (req, res) => {
  try {
    const user = await getSessionUser(req);
    if (!user) return res.status(401).json({ success: false, error: 'Sesión no válida o ausente' });
    const row = await q1('SELECT requested_at FROM deletion_requests WHERE user_id = $1', [user.id]);
    res.json({ success: true, pending: !!row, requested_at: row ? row.requested_at : null });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, error: err.message });
  }
});

// Admin: emitir código de recuperación para un usuario (6 dígitos, 24 h)
app.post('/api/users/:id/password-reset', requireAdmin, async (req, res) => {
  try {
    const code = String(crypto.randomInt(0, 900000) + 100000).toString();
    const expires = new Date(Date.now() + 24 * 3600 * 1000).toISOString();
    const user = await q1('SELECT id FROM users WHERE id = $1', [Number(req.params.id)]);
    if (!user) return res.status(404).json({ success: false, error: 'Usuario no encontrado' });
    await pool.query(
      `INSERT INTO password_resets (token, user_id, expires_at)
       VALUES ($1, $2, $3)
       ON CONFLICT (token) DO UPDATE SET user_id = EXCLUDED.user_id, expires_at = EXCLUDED.expires_at`,
      [code, Number(req.params.id), expires]
    );
    res.json({ success: true, code, expires_at: expires });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, error: err.message });
  }
});

// Redención del código de recuperación (público: email + código + nueva contraseña)
app.post('/api/auth/reset-password', async (req, res) => {
  try {
    const { email, code, newPassword } = req.body || {};
    const mail = String(email || '').trim().toLowerCase();
    const c = String(code || '').trim();
    if (!mail || !c) {
      return res.status(400).json({ success: false, error: 'Correo y código requeridos' });
    }
    if (typeof newPassword !== 'string' || newPassword.length < 6) {
      return res.status(400).json({ success: false, error: 'La nueva contraseña debe tener al menos 6 caracteres' });
    }
    // Verificar que el correo sea válido y corresponda a una cuenta real
    const emailValido = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(mail);
    const user = await q1('SELECT id FROM users WHERE email = $1', [mail]);
    if (!emailValido || !user) {
      return res.status(400).json({ success: false, error: 'Correo inválido o no existe' });
    }
    const reset = await q1(
      'SELECT user_id FROM password_resets WHERE token = $1 AND expires_at > $2',
      [c, new Date().toISOString()]
    );
    if (!reset) return res.status(400).json({ success: false, error: 'Código inválido o vencido' });
    const u2 = await q1('SELECT id, email FROM users WHERE email = $1', [mail]);
    if (!u2 || Number(u2.id) !== Number(reset.user_id)) {
      return res.status(400).json({ success: false, error: 'El código no corresponde a ese correo' });
    }
    const { salt, hash } = makePasswordHash(newPassword);
    await pool.query('UPDATE users SET password_hash = $1 WHERE id = $2', [`${salt}:${hash}`, u2.id]);
    // Consumir el código y dejar al usuario sin sesiones activas
    await pool.query('DELETE FROM password_resets WHERE token = $1', [c]);
    await pool.query('DELETE FROM sessions WHERE user_id = $1', [u2.id]);
    res.json({ success: true, message: 'Contraseña actualizada' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, error: err.message });
  }
});

// Admin: forzar nueva contraseña para un usuario (sin código)
app.post('/api/users/:id/set-password', requireAdmin, async (req, res) => {
  try {
    const { newPassword } = req.body || {};
    if (typeof newPassword !== 'string' || newPassword.length < 6) {
      return res.status(400).json({ success: false, error: 'La contraseña debe tener al menos 6 caracteres' });
    }
    const row = await q1('SELECT id FROM users WHERE id = $1', [Number(req.params.id)]);
    if (!row) return res.status(404).json({ success: false, error: 'Usuario no encontrado' });
    const { salt, hash } = makePasswordHash(newPassword);
    await pool.query('UPDATE users SET password_hash = $1 WHERE id = $2', [`${salt}:${hash}`, row.id]);
    // Todas las sesiones del usuario quedan invalidadas
    await pool.query('DELETE FROM sessions WHERE user_id = $1', [row.id]);
    res.json({ success: true, message: 'Contraseña restablecida' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, error: err.message });
  }
});

// Admin: ver clientes y sus accesos
app.get('/api/users', requireAdmin, async (req, res) => {
  try {
    const rows = await q(
      `SELECT u.id, u.email, u.nombre, u.role, u.created_at,
         (SELECT COUNT(*) FROM sessions s WHERE s.user_id = u.id AND s.expires_at > $1) AS active_sessions,
         (SELECT COUNT(*) FROM orders o WHERE o.user_id = u.id) AS order_count,
         dr.requested_at AS deletion_requested_at, dr.reason AS deletion_reason
       FROM users u
       LEFT JOIN deletion_requests dr ON dr.user_id = u.id
       ORDER BY CASE WHEN u.role = 'admin' THEN 0 ELSE 1 END, u.created_at DESC`,
      [new Date().toISOString()]
    );
    res.json({ success: true, users: rows.map((r) => ({
      id: Number(r.id),
      email: r.email,
      nombre: r.nombre,
      role: r.role,
      created_at: r.created_at,
      active_sessions: Number(r.active_sessions),
      order_count: Number(r.order_count),
      deletion_requested_at: r.deletion_requested_at,
      deletion_reason: r.deletion_reason,
    })) });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, error: err.message });
  }
});

// Admin: aprueba y ejecuta la eliminación de una cuenta
app.post('/api/users/:id/delete', requireAdmin, async (req, res) => {
  try {
    const uid = Number(req.params.id);
    if (uid === Number(req.user.id)) {
      return res.status(400).json({ success: false, error: 'No puedes eliminar tu propia cuenta de admin' });
    }
    const row = await q1('SELECT role FROM users WHERE id = $1', [uid]);
    if (!row) return res.status(404).json({ success: false, error: 'Usuario no encontrado' });
    if (row.role === 'admin') {
      return res.status(400).json({ success: false, error: 'No se puede eliminar una cuenta de admin desde aquí' });
    }
    // 1) desvincular pedidos (se conserva el historial, sin cuenta)
    await pool.query('UPDATE orders SET user_id = NULL WHERE user_id = $1', [uid]);
    // 2) borrar sus sesiones y peticiones (código + eliminación)
    await pool.query('DELETE FROM sessions WHERE user_id = $1', [uid]);
    await pool.query('DELETE FROM deletion_requests WHERE user_id = $1', [uid]);
    await pool.query('DELETE FROM users WHERE id = $1', [uid]);
    res.json({ success: true, message: 'Cuenta eliminada: sus pedidos se conservan sin vínculo' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, error: err.message });
  }
});

// Listar todos los pedidos (solo admin)
app.get('/api/orders', requireAdmin, async (req, res) => {
  try {
    const rows = await q('SELECT * FROM orders ORDER BY created_at DESC');
    res.json({ success: true, orders: rows.map(mapOrderRow) });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, error: err.message });
  }
});

// Obtener un pedido por folio: solo el dueño de la cuenta o el admin
app.get('/api/orders/:folio', async (req, res) => {
  try {
    const user = await getSessionUser(req);
    const row = await q1('SELECT * FROM orders WHERE folio = $1', [req.params.folio]);
    if (!row) return res.status(404).json({ success: false, error: 'Pedido no encontrado' });
    const isOwner = user && row.user_id != null && Number(user.id) === Number(row.user_id);
    const isAdmin = user && user.role === 'admin';
    if (!isOwner && !isAdmin) {
      // No revelar la existencia del pedido a terceros
      return res.status(404).json({ success: false, error: 'Pedido no encontrado' });
    }
    res.json({ success: true, order: mapOrderRow(row) });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, error: err.message });
  }
});

// Crear pedido (público: invitados o con cuenta; se asocia a la cuenta si hay sesión o user_id)
app.post('/api/orders', async (req, res) => {
  try {
    const {
      id, folio, status, createdAt, total, subtotal, shipping,
      paymentMethod, paymentReference, customer, items, user_id,
    } = req.body;

    if (!folio || !customer || !items || !Array.isArray(items)) {
      return res.status(400).json({ success: false, error: 'Datos incompletos' });
    }

    // Resolución del usuario: explicito (user_id) o por sesión
    let userId = user_id != null ? Number(user_id) : null;
    if (userId == null) {
      const sessionUser = await getSessionUser(req);
      if (sessionUser) userId = sessionUser.id;
    }
    if (userId != null) {
      const u = await q1('SELECT id FROM users WHERE id = $1', [userId]);
      userId = u ? Number(u.id) : null; // user_id inválido: se ignora el vínculo
    }

    const query = `
      INSERT INTO orders (
        id, folio, status, created_at, total, subtotal, shipping,
        payment_method, payment_reference,
        customer_nombre, customer_dni, customer_email, customer_telefono,
        customer_direccion, customer_distrito, customer_ciudad, items, user_id
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)
    `;

    const params = [
      id || `DRX-${Date.now()}`,
      folio,
      status || 'pendiente',
      createdAt || new Date().toISOString(),
      Number(total) || 0,
      Number(subtotal) || 0,
      Number(shipping) || 0,
      paymentMethod || 'efectivo',
      customer.nombre, customer.dni, customer.email, customer.telefono,
      customer.direccion, customer.distrito, customer.ciudad,
      JSON.stringify(items),
      userId,
    ];

    await pool.query(query, params);
    res.json({ success: true, folio, user_id: userId });
  } catch (err) {
    if (err.code === '23505') return res.status(409).json({ success: false, error: 'El folio ya existe' });
    console.error(err);
    res.status(500).json({ success: false, error: err.message });
  }
});

// Actualizar estado (solo admin)
app.patch('/api/orders/:folio/status', requireAdmin, async (req, res) => {
  try {
    const { status } = req.body;
    const valid = ['pendiente', 'pagado', 'verificado', 'enviado', 'entregado', 'cancelado'];
    if (!status || !valid.includes(status)) {
      return res.status(400).json({ success: false, error: 'Estado inválido' });
    }
    const result = await pool.query('UPDATE orders SET status = $1 WHERE folio = $2', [status, req.params.folio]);
    if (result.rowCount === 0) return res.status(404).json({ success: false, error: 'Pedido no encontrado' });
    res.json({ success: true, folio: req.params.folio, status });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, error: err.message });
  }
});

// Eliminar un pedido por folio (solo admin) — para limpiar pedidos de prueba
app.delete('/api/orders/:folio', requireAdmin, async (req, res) => {
  try {
    const result = await pool.query('DELETE FROM orders WHERE folio = $1', [req.params.folio]);
    if (result.rowCount === 0) return res.status(404).json({ success: false, error: 'Pedido no encontrado' });
    res.json({ success: true, folio: req.params.folio, message: 'Pedido eliminado' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, error: err.message });
  }
});

// Tabla de productos (se crea en initSchema); seeding de catálogo
async function seedProducts() {
  const row = await q1('SELECT COUNT(*) AS count FROM products');
  if (row.count > 0) return;

  // Catálogo inicial (sincronizado con draxel/src/data/products.ts)
  const px = (id, w = 1200) => `https://images.pexels.com/photos/${id}/pexels-photo-${id}.jpeg?auto=compress&cs=tinysrgb&w=${w}`;
  const productosIniciales = [
    // — GADGETS —
    { id: 'aurora-buds', nombre: 'Aurora Buds', categoria: 'gadgets', precio: 149, descripcion: 'Audífonos inalámbricos con cancelación activa de ruido, drivers de 11 mm y hasta 30 horas de reproducción con el estuche.', imagenes: [px('3861162'), px('3861162', 700)], tallas: null, variantes: ['Blanco', 'Negro'], disponible: true, nuevo: false, rating: 4.6, reviews: 863 },
    { id: 'pulse-speaker', nombre: 'Pulse Speaker 360', categoria: 'gadgets', precio: 229, descripcion: 'Altavoz portátil con sonido envolvente 360°, resistencia IP67 y emparejamiento estéreo para llenar cualquier espacio.', imagenes: [px('261131'), px('261131', 700)], tallas: null, variantes: null, disponible: true, nuevo: false, rating: 4.4, reviews: 402 },
    { id: 'vantage-35', nombre: 'Vantage 35', categoria: 'gadgets', precio: 899, descripcion: 'Cámara mirrorless de 24 MP con lente fijo 35 mm f/1.8, video 6K y sensor de captura con baja luz brutal.', imagenes: [px('4249165'), px('4249165', 700)], tallas: null, variantes: null, disponible: false, nuevo: true, rating: 4.9, reviews: 158 },
    { id: 'oneplus-buds-neon', nombre: 'OnePlus Buds Neon', categoria: 'gadgets', precio: 249, descripcion: 'Auriculares OnePlus con estuche en acabado neón, drivers de 10 mm, cancelación activa de ruido y hasta 32 horas de reproducción con el estuche.', imagenes: ['/media/oneplus-buds.png'], tallas: null, variantes: null, disponible: true, nuevo: true, rating: 4.7, reviews: 214 },
    { id: 'reloj-sport-shock-pastel', nombre: 'Reloj Digital Sport Shock Pastel', categoria: 'gadgets', precio: 25, descripcion: 'Reloj digital en tonos pastel y neón con esfera de alto contraste, correa de resina flexible, fecha, alarma, cronómetro y luz LED. Disponible en rosa, celeste, verde oliva, blanco y coral.', imagenes: ['/media/reloj-sport-shock-pastel.png'], tallas: null, variantes: ['Rosa', 'Celeste', 'Verde Oliva', 'Blanco', 'Coral'], disponible: true, nuevo: true, rating: 4.6, reviews: 187 },
    // — ROPA —
    { id: 'hoodie-static', nombre: "Hoodie 'Static'", categoria: 'ropa', precio: 89, descripcion: 'Hoodie oversize de 480 gsm con corte boxy, capucha estructurada y textura que se ve como estática. Corte unisex.', imagenes: [px('1028896'), px('1028896', 700)], tallas: ['S', 'M', 'L', 'XL'], variantes: null, disponible: true, nuevo: true, rating: 4.7, reviews: 640 },
    { id: 'tee-grid', nombre: "Oversized Tee 'Grid'", categoria: 'ropa', precio: 59, descripcion: 'Camiseta oversize de algodón peina 220 gsm con estampado tipo rejilla y caído amplio. Lavada en frío para un tacto suelto.', imagenes: [px('2431131'), px('2431131', 700)], tallas: ['S', 'M', 'L', 'XL'], variantes: null, disponible: true, nuevo: false, rating: 4.5, reviews: 987 },
    { id: 'cargo-urban', nombre: "Cargo 'Urban'", categoria: 'ropa', precio: 119, descripcion: 'Pantalón cargo con bolsillos de acceso rápido, pernera recta y tela técnica con 2% de elastano para movilidad real.', imagenes: [px('3408744'), px('3408744', 700)], tallas: ['S', 'M', 'L', 'XL'], variantes: null, disponible: true, nuevo: false, rating: 4.6, reviews: 512 },
    { id: 'jacket-neon', nombre: "Jacket 'Neon'", categoria: 'ropa', precio: 189, descripcion: 'Chaqueta shell impermeable con costuras reflectivas que se encienden bajo luz. Capa exterior para clima urbano.', imagenes: [px('4455430'), px('4455430', 700)], tallas: ['S', 'M', 'L', 'XL'], variantes: null, disponible: true, nuevo: true, rating: 4.8, reviews: 231 },
    { id: 'top-draxel', nombre: "Top 'Draxel'", categoria: 'ropa', precio: 79, descripcion: "Top crop de algodón premium con el logo DRAXEL bordado. Corte ceñido de hombro a hombro, tejido elástico que se adapta al movimiento.", imagenes: ['/media/top-draxel.png'], tallas: ['S', 'M', 'L', 'XL'], variantes: null, disponible: true, nuevo: true, rating: 4.9, reviews: 342 },
    // — ZAPATILLAS —
    { id: 'runner-a1', nombre: "Runner 'A1'", categoria: 'zapatillas', precio: 159, descripcion: 'Zapatilla de corrida con mediasuela de retorno alto y drop de 8 mm. Placa de carbono opcional para ritmos fuertes.', imagenes: ['/media/nb-530.png', '/media/nb-530.png', px('4236295', 700)], tallas: ['US 7', 'US 8', 'US 9', 'US 10', 'US 12'], variantes: null, disponible: true, nuevo: true, rating: 4.9, reviews: 1502 },
    { id: 'hightop-volt', nombre: "Hi-Top 'Volt'", categoria: 'zapatillas', precio: 139, descripcion: 'Silueta street de tobillo alto en gamuza con costuras contrastadas en verde ácido. Suela de goma vulcanizada.', imagenes: ['/media/nb-530.png', '/media/nb-530.png', px('4236295', 700)], tallas: ['US 7', 'US 8', 'US 9', 'US 10', 'US 12'], variantes: null, disponible: true, nuevo: false, rating: 4.7, reviews: 864 },
    { id: 'slide-drift', nombre: "Slide 'Drift'", categoria: 'zapatillas', precio: 79, descripcion: 'Pata de espuma de doble densidad para el día a día. Ultra liviana, antideslizante y fácil de limpiar.', imagenes: [px('15474540'), px('15474540', 700)], tallas: ['US 7', 'US 8', 'US 9', 'US 10', 'US 12'], variantes: null, disponible: false, nuevo: false, rating: 4.2, reviews: 318 },
    { id: 'trainer-zero', nombre: "Trainer 'Zero'", categoria: 'zapatillas', precio: 199, descripcion: 'Híbrida de gimnasio y calle: horma ancha, base estable y tope de agarre multidireccional. Tu entrenadora diaria.', imagenes: [px('1058179'), px('1058179', 700)], tallas: ['US 7', 'US 8', 'US 9', 'US 10', 'US 12'], variantes: null, disponible: true, nuevo: true, rating: 4.6, reviews: 470 },
    // — ACCESORIOS —
    { id: 'cap-acid', nombre: "Cap 'Acid'", categoria: 'accesorios', precio: 39, descripcion: 'Gorra 5-panel de algodón orgánico con visera curvada y cierre metálico. Lavada para un acabado gastado intencional.', imagenes: [px('2529686'), px('2529686', 700)], tallas: null, variantes: ['Negro', 'Gris', 'Verde'], disponible: true, nuevo: false, rating: 4.4, reviews: 1203 },
    { id: 'shades-x2', nombre: "Shades 'X2'", categoria: 'accesorios', precio: 99, descripcion: 'Lentes polarizados de cristal con montura de acetato y protección UV400. Incluye estuche rígido.', imagenes: [px('4462662'), px('4462662', 700)], tallas: null, variantes: ['Negro', 'Cian'], disponible: true, nuevo: true, rating: 4.7, reviews: 522 },
    { id: 'backpack-mod', nombre: "Backpack 'Mod'", categoria: 'accesorios', precio: 129, descripcion: 'Mochila 22 L con compartimento acolchado para portátil, bolsillo antirrobo y tela cortada al agua.', imagenes: [px('3197691'), px('3197691', 700)], tallas: null, variantes: null, disponible: true, nuevo: false, rating: 4.8, reviews: 735 },
    { id: 'tote-draxel', nombre: "Tote 'Draxel'", categoria: 'accesorios', precio: 69, descripcion: 'Tote de lona reforzada con interior forrado y asas largas. El tote para tu drop, tu gimnasio y tu oficina.', imagenes: [px('3427750'), px('3427750', 700)], tallas: null, variantes: null, disponible: true, nuevo: false, rating: 4.3, reviews: 288 },
    { id: 'set-chience', nombre: "Set de Cocina 'CHiENCE'", categoria: 'accesorios', precio: 299, descripcion: 'Set CHiENCE completo para la cocina: pava eléctrica, tostadora, tablas de cortar, utensilios y contenedores. Acabado moderno y compacto.', imagenes: ['/media/accesorios-real.png', '/media/accesorios-real.png'], tallas: null, variantes: null, disponible: true, nuevo: true, rating: 4.7, reviews: 156 }
  ];

  const ins = `
    INSERT INTO products (
      id, nombre, categoria, precio, descripcion, imagenes, tallas, variantes, disponible, nuevo, rating, reviews
    ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
    ON CONFLICT (id) DO NOTHING
  `;
  for (const p of productosIniciales) {
    await pool.query(ins, [
      p.id,
      p.nombre,
      p.categoria,
      p.precio,
      p.descripcion || '',
      JSON.stringify(p.imagenes || []),
      JSON.stringify(p.tallas || []),
      JSON.stringify(p.variantes || []),
      p.disponible ? 1 : 0,
      p.nuevo ? 1 : 0,
      p.rating || 0,
      p.reviews || 0
    ]);
  }
  console.log('✅ Productos iniciales insertados');
}

// Admin inicial (solo en la primera ejecución; configurable por variables de entorno)
async function ensureAdmin() {
  const row = await q1("SELECT COUNT(*) AS n FROM users WHERE role = 'admin'");
  if (row && row.n > 0) return;
  const adminEmail = process.env.ADMIN_EMAIL || 'admin@draxel.com';
  const adminPassword = process.env.ADMIN_PASSWORD || 'draxel-admin';
  const { salt, hash } = makePasswordHash(adminPassword);
  await pool.query(
    'INSERT INTO users (email, password_hash, nombre, role, created_at) VALUES ($1, $2, $3, $4, $5)',
    [adminEmail.toLowerCase(), `${salt}:${hash}`, 'DRAXEL Admin', 'admin', new Date().toISOString()]
  );
  console.log(`🔐 Admin inicial: ${adminEmail} (puedes cambiarlo con ADMIN_EMAIL / ADMIN_PASSWORD)`);
}

// Resumen rápido (solo admin)
app.get('/api/summary', requireAdmin, async (req, res) => {
  try {
    const rows = await q('SELECT status, COUNT(*) AS count FROM orders GROUP BY status');
    const summary = { total: 0, pendiente: 0, pagado: 0, verificado: 0, enviado: 0, entregado: 0, cancelado: 0 };
    rows.forEach(r => {
      summary.total += Number(r.count);
      if (summary[r.status] !== undefined) {
        summary[r.status] = Number(r.count);
      }
    });
    res.json({ success: true, summary });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, error: err.message });
  }
});

// =============== RUTAS DE PRODUCTOS ===============

// Obtener todos los productos (público)
app.get('/api/products', async (req, res) => {
  try {
    const rows = await q('SELECT * FROM products ORDER BY categoria, nombre');
    const productos = rows.map(row => ({
      ...row,
      imagenes: asArray(row.imagenes),
      tallas: asArray(row.tallas),
      variantes: asArray(row.variantes),
      disponible: !!row.disponible,
      nuevo: !!row.nuevo,
      rating: Number(row.rating || 0),
      reviews: Number(row.reviews || 0),
      stock: row.stock === undefined || row.stock === null ? -1 : Number(row.stock)
    }));
    res.json({ success: true, products: productos });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, error: err.message });
  }
});

// Obtener producto por ID (público)
app.get('/api/products/:id', async (req, res) => {
  try {
    const row = await q1('SELECT * FROM products WHERE id = $1', [req.params.id]);
    if (!row) return res.status(404).json({ success: false, error: 'Producto no encontrado' });
    const producto = {
      ...row,
      imagenes: asArray(row.imagenes),
      tallas: asArray(row.tallas),
      variantes: asArray(row.variantes),
      disponible: !!row.disponible,
      nuevo: !!row.nuevo,
      rating: Number(row.rating || 0),
      reviews: Number(row.reviews || 0),
      stock: row.stock === undefined || row.stock === null ? -1 : Number(row.stock)
    };
    res.json({ success: true, product: producto });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, error: err.message });
  }
});

// Validar categoría
const validateCategoria = (categoria) => {
  const validCategorias = ['gadgets', 'ropa', 'zapatillas', 'accesorios'];
  return validCategorias.includes(categoria);
};

// Normalizar stock: -1 = sin límite, 0 = agotado, n>0 = unidades disponibles
const normalizeStock = (stock) => {
  if (stock === undefined || stock === null || stock === '') return -1;
  const n = Number(stock);
  if (!Number.isFinite(n)) return -1;
  return Math.max(-1, Math.floor(n));
};

// Crear producto (solo admin)
app.post('/api/products', requireAdmin, async (req, res) => {
  try {
    const { id, nombre, categoria, precio, descripcion, imagenes, tallas, variantes, disponible, nuevo, stock } = req.body;

    // Validación
    if (!id || !nombre || !categoria || !precio) {
      return res.status(400).json({ success: false, error: 'ID, nombre, categoría y precio son requeridos' });
    }

    if (!validateCategoria(categoria)) {
      return res.status(400).json({ success: false, error: 'Categoría inválida' });
    }

    if (isNaN(precio) || precio < 0) {
      return res.status(400).json({ success: false, error: 'Precio inválido' });
    }

    // Verificar si ya existe
    const existing = await q1('SELECT id FROM products WHERE id = $1', [id]);
    if (existing) return res.status(409).json({ success: false, error: 'El ID ya existe' });

    await pool.query(
      `INSERT INTO products (id, nombre, categoria, precio, descripcion, imagenes, tallas, variantes, disponible, nuevo, stock)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
      [
        id,
        nombre,
        categoria,
        precio,
        descripcion || '',
        JSON.stringify(imagenes || []),
        JSON.stringify(tallas || []),
        JSON.stringify(variantes || []),
        disponible ? 1 : 0,
        nuevo ? 1 : 0,
        normalizeStock(stock)
      ]
    );
    res.json({ success: true, id, message: 'Producto creado' });
  } catch (err) {
    if (err.code === '23505') return res.status(409).json({ success: false, error: 'El ID ya existe' });
    console.error(err);
    res.status(500).json({ success: false, error: err.message });
  }
});

// Actualizar producto (solo admin)
app.put('/api/products/:id', requireAdmin, async (req, res) => {
  try {
    const { nombre, categoria, precio, descripcion, imagenes, tallas, variantes, disponible, nuevo, stock } = req.body;

    // Validación
    if (!nombre || !categoria || !precio) {
      return res.status(400).json({ success: false, error: 'Nombre, categoría y precio son requeridos' });
    }

    if (!validateCategoria(categoria)) {
      return res.status(400).json({ success: false, error: 'Categoría inválida' });
    }

    if (isNaN(precio) || precio < 0) {
      return res.status(400).json({ success: false, error: 'Precio inválido' });
    }

    const result = await pool.query(
      `UPDATE products SET
        nombre = $1,
        categoria = $2,
        precio = $3,
        descripcion = $4,
        imagenes = $5,
        tallas = $6,
        variantes = $7,
        disponible = $8,
        nuevo = $9,
        stock = $10
      WHERE id = $11`,
      [
        nombre,
        categoria,
        precio,
        descripcion || '',
        JSON.stringify(imagenes || []),
        JSON.stringify(tallas || []),
        JSON.stringify(variantes || []),
        disponible ? 1 : 0,
        nuevo ? 1 : 0,
        normalizeStock(stock),
        req.params.id
      ]
    );
    if (result.rowCount === 0) return res.status(404).json({ success: false, error: 'Producto no encontrado' });
    res.json({ success: true, id: req.params.id, message: 'Producto actualizado' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, error: err.message });
  }
});

// Eliminar producto (solo admin)
app.delete('/api/products/:id', requireAdmin, async (req, res) => {
  try {
    const result = await pool.query('DELETE FROM products WHERE id = $1', [req.params.id]);
    if (result.rowCount === 0) return res.status(404).json({ success: false, error: 'Producto no encontrado' });
    res.json({ success: true, id: req.params.id, message: 'Producto eliminado' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, error: err.message });
  }
});

// ==================== LIBRO DE RECLAMACIONES (D.Leg. N.º 21678 / Ley N.º 29571) ====================

const RECLAMACION_TIPOS = ['Reclamo', 'Sugerencia', 'Consulta', 'Queja'];
const RECLAMACION_ESTADOS = ['pendiente', 'en_proceso', 'resuelto', 'cerrado'];

// Registrar reclamación (público — la llena el cliente desde la tienda)
// El folio lo genera el servidor: REQ-AAAA-NNN (correlativo del año)
app.post('/api/reclamaciones', async (req, res) => {
  const { nombre, contacto, tipo, descripcion } = req.body || {};
  const nom = String(nombre || '').trim();
  const con = String(contacto || '').trim();
  const desc = String(descripcion || '').trim();
  const tip = String(tipo || '').trim();

  if (!nom || nom.length < 2) {
    return res.status(400).json({ success: false, error: 'El nombre es requerido' });
  }
  if (!con || con.length < 5) {
    return res.status(400).json({ success: false, error: 'El contacto (correo o WhatsApp) es requerido' });
  }
  if (!RECLAMACION_TIPOS.includes(tip)) {
    return res.status(400).json({ success: false, error: 'Tipo de registro no válido' });
  }
  if (!desc || desc.length < 10) {
    return res.status(400).json({ success: false, error: 'Describe tu caso con más detalle (mínimo 10 caracteres)' });
  }

  const year = new Date().getFullYear();
  try {
    const countRow = await q1('SELECT COUNT(*) AS n FROM reclamaciones WHERE folio LIKE $1', [`REQ-${year}-%`]);
    let base = Number(countRow ? countRow.n : 0) + 1;

    // Choque de folio (escritas concurrentes): reintentar con el siguiente número
    for (let i = 0; i < 50; i++) {
      const n = base + i;
      const folio = `REQ-${year}-${String(n).padStart(3, '0')}`;
      try {
        await pool.query(
          `INSERT INTO reclamaciones (folio, nombre, contacto, tipo, descripcion, estado, created_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7)`,
          [folio, nom, con, tip, desc, 'pendiente', new Date().toISOString()]
        );
        return res.status(201).json({
          success: true,
          folio,
          message: 'Reclamo registrado. Te contactaremos en un máximo de 24 horas hábiles.'
        });
      } catch (e) {
        if (e.code === '23505') continue; // folio tomado: siguiente número
        throw e;
      }
    }
    res.status(500).json({ success: false, error: 'No se pudo generar un folio disponible' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, error: err.message });
  }
});

// Último registro del libro (público, mínimo): la tienda lo consulta para
// re-mostrar la confirmación "Registro recibido · Folio …" al volver, sin
// depender de localStorage. Solo expone folio, estado y respuesta; nunca
// nombre, contacto ni descripción del cliente.
app.get('/api/reclamaciones/ultima', async (req, res) => {
  try {
    const row = await q1(
      'SELECT folio, estado, respuesta, created_at FROM reclamaciones ORDER BY created_at DESC, folio DESC LIMIT 1'
    );
    res.json({ success: true, ultima: row || null });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, error: err.message });
  }
});

// Listar reclamaciones (solo admin)
app.get('/api/reclamaciones', requireAdmin, async (req, res) => {
  try {
    const rows = await q('SELECT * FROM reclamaciones ORDER BY created_at DESC');
    res.json({ success: true, reclamaciones: rows });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, error: err.message });
  }
});

// Actualizar estado y respuesta de una reclamación (solo admin)
app.post('/api/reclamaciones/:folio/estado', requireAdmin, async (req, res) => {
  try {
    const { estado, respuesta } = req.body || {};
    const folio = String(req.params.folio || '').trim();
    const est = String(estado || '').trim();

    if (!RECLAMACION_ESTADOS.includes(est)) {
      return res.status(400).json({ success: false, error: `Estado inválido. Usa: ${RECLAMACION_ESTADOS.join(', ')}` });
    }

    const result = await pool.query(
      'UPDATE reclamaciones SET estado = $1, respuesta = $2, actualizado_at = $3 WHERE folio = $4',
      [est, String(respuesta || '').trim() || null, new Date().toISOString(), folio]
    );
    if (result.rowCount === 0) return res.status(404).json({ success: false, error: 'Reclamación no encontrada' });
    res.json({ success: true, folio, estado: est, message: 'Reclamación actualizada' });
  } catch (err) {
    console.error(err);
    res.status(500).json({ success: false, error: err.message });
  }
});

// ==================== ARRANQUE ====================
async function start() {
  try {
    await pool.query('SELECT 1'); // comprueba la conexión antes que nada
  } catch (err) {
    console.error('❌ No se pudo conectar a Postgres:', err.message);
    console.error('   Revisa la variable DATABASE_URL en Render.');
    process.exit(1);
  }
  console.log('📁 Conectado a Postgres (Supabase)');

  await initSchema();
  // await seedProducts();
  await ensureAdmin();

  // Limpieza de sesiones expiradas
  await pool.query('DELETE FROM sessions WHERE expires_at < $1', [new Date().toISOString()]);

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`🚀 DRAXEL Admin API corriendo en http://0.0.0.0:${PORT}`);
  });
}

start();
