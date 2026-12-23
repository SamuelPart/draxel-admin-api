require('dotenv').config();
const express = require('express');
const cors = require('cors');
const sqlite3 = require('sqlite3').verbose();
const path = require('path');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3001;

app.use(cors());
app.use(express.json());

// El panel de administración se sirve en la raíz (la URL base de tu servicio)
app.use(express.static(path.join(__dirname, 'admin')));

// Base de datos SQLite
const dbPath = path.join(__dirname, 'draxel.db');
const db = new sqlite3.Database(dbPath, (err) => {
  if (err) {
    console.error('Error al abrir la base de datos:', err.message);
  } else {
    console.log(`📁 Base de datos conectada en ${dbPath}`);
  }
});

// ==================== ESQUEMA ====================
db.run(`
  CREATE TABLE IF NOT EXISTS orders (
    id TEXT PRIMARY KEY,
    folio TEXT UNIQUE NOT NULL,
    status TEXT NOT NULL DEFAULT 'pendiente',
    created_at TEXT NOT NULL,
    total REAL NOT NULL,
    subtotal REAL NOT NULL,
    shipping REAL NOT NULL DEFAULT 0,
    payment_method TEXT NOT NULL,
    payment_reference TEXT,
    customer_nombre TEXT NOT NULL,
    customer_dni TEXT NOT NULL,
    customer_email TEXT NOT NULL,
    customer_telefono TEXT NOT NULL,
    customer_direccion TEXT NOT NULL,
    customer_distrito TEXT NOT NULL,
    customer_ciudad TEXT NOT NULL,
    items TEXT NOT NULL
  )
`);

// Tabla de usuarios de la tienda (clientes y admin)
db.run(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    nombre TEXT,
    role TEXT NOT NULL DEFAULT 'client',
    created_at TEXT NOT NULL
  )
`);

// Sesiones (tokens de acceso)
db.run(`
  CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    expires_at TEXT NOT NULL
  )
`);

// Migración: asociar pedidos a una cuenta (ignora si ya existe la columna)
db.exec('ALTER TABLE orders ADD COLUMN user_id INTEGER', (err) => {
  if (err && !/duplicate column/i.test(err.message)) {
    console.error('No se pudo migrar orders.user_id:', err.message);
  } else if (!err) {
    console.log('🔗 Columna user_id agregada a orders');
  }
});

// Limpieza de sesiones expiradas al arrancar
db.run('DELETE FROM sessions WHERE expires_at < ?', [new Date().toISOString()]);

// Admin inicial (solo en la primera ejecución; configurable por variables de entorno)
db.get('SELECT COUNT(*) AS n FROM users WHERE role = ?', ['admin'], (err, row) => {
  if (err || (row && row.n > 0)) return;
  const adminEmail = process.env.ADMIN_EMAIL || 'admin@draxel.com';
  const adminPassword = process.env.ADMIN_PASSWORD || 'draxel-admin';
  const { salt, hash } = makePasswordHash(adminPassword);
  db.run(
    'INSERT INTO users (email, password_hash, nombre, role, created_at) VALUES (?, ?, ?, ?, ?)',
    [adminEmail.toLowerCase(), `${salt}:${hash}`, 'DRAXEL Admin', 'admin', new Date().toISOString()],
    (e) => {
      if (e) console.error('No se pudo crear el admin inicial:', e.message);
      else console.log(`🔐 Admin inicial: ${adminEmail} (puedes cambiarlo con ADMIN_EMAIL / ADMIN_PASSWORD)`);
    }
  );
});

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

function getSessionUser(req) {
  const token = getToken(req);
  if (!token) return Promise.resolve(null);
  return new Promise((resolve) => {
    db.get(
      `SELECT u.id, u.email, u.nombre, u.role
       FROM sessions s JOIN users u ON u.id = s.user_id
       WHERE s.token = ? AND s.expires_at > ?`,
      [token, new Date().toISOString()],
      (err, row) => resolve(err || !row ? null : row)
    );
  });
}

function createSession(userId) {
  return new Promise((resolve, reject) => {
    const token = crypto.randomBytes(32).toString('hex');
    const expires = new Date(Date.now() + 30 * 24 * 3600 * 1000).toISOString();
    db.run('INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, ?)', [token, userId, expires], function(err) {
      if (err) return reject(err);
      resolve({ token, user: Number(this.lastID) });
    });
  });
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
  return { ...r, items: JSON.parse(r.items) };
}

// ==================== RUTAS API ====================

// Estado del servicio (para comprobaciones de arranque)
app.get('/api/health', (req, res) => {
  res.json({ success: true, service: 'draxel-admin-api', time: new Date().toISOString() });
});

// Registro de cuenta de cliente
app.post('/api/auth/register', (req, res) => {
  const { nombre, email, password } = req.body || {};
  const mail = String(email || '').trim().toLowerCase();
  if (!mail.includes('@')) {
    return res.status(400).json({ success: false, error: 'Correo inválido' });
  }
  if (typeof password !== 'string' || password.length < 6) {
    return res.status(400).json({ success: false, error: 'La contraseña debe tener al menos 6 caracteres' });
  }
  const nombreClean = String(nombre || '').trim() || null;

  db.get('SELECT id FROM users WHERE email = ?', [mail], (err, row) => {
    if (err) return res.status(500).json({ success: false, error: err.message });
    if (row) return res.status(409).json({ success: false, error: 'Ya existe una cuenta con ese correo' });

    const { salt, hash } = makePasswordHash(password);
    db.run(
      'INSERT INTO users (email, password_hash, nombre, role, created_at) VALUES (?, ?, ?, ?, ?)',
      [mail, `${salt}:${hash}`, nombreClean, 'client', new Date().toISOString()],
      function(e2) {
        if (e2) return res.status(500).json({ success: false, error: e2.message });
        const uid = Number(this.lastID);
        createSession(uid)
          .then((s) => res.json({
            success: true,
            token: s.token,
            user: { id: uid, email: mail, nombre: nombreClean, role: 'client' },
          }))
          .catch((e3) => res.status(500).json({ success: false, error: e3.message }));
      }
    );
  });
});

// Login (cliente o admin)
app.post('/api/auth/login', (req, res) => {
  const mail = String((req.body || {}).email || '').trim().toLowerCase();
  const password = (req.body || {}).password;
  if (!mail || typeof password !== 'string' || !password) {
    return res.status(400).json({ success: false, error: 'Correo y contraseña requeridos' });
  }
  db.get('SELECT * FROM users WHERE email = ?', [mail], (err, row) => {
    if (err) return res.status(500).json({ success: false, error: err.message });
    if (!row || !verifyPassword(password, row.password_hash)) {
      return res.status(401).json({ success: false, error: 'Credenciales incorrectas' });
    }
    createSession(row.id)
      .then((s) => res.json({
        success: true,
        token: s.token,
        user: { id: row.id, email: row.email, nombre: row.nombre, role: row.role },
      }))
      .catch((e) => res.status(500).json({ success: false, error: e.message }));
  });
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
  if (token) db.run('DELETE FROM sessions WHERE token = ?', [token]);
  res.json({ success: true });
});

// Pedidos del usuario autenticado
app.get('/api/me/orders', async (req, res) => {
  await requireUser(req, res, () => {
    db.all('SELECT * FROM orders WHERE user_id = ? ORDER BY created_at DESC', [req.user.id], (err, rows) => {
      if (err) return res.status(500).json({ success: false, error: err.message });
      res.json({ success: true, orders: rows.map(mapOrderRow) });
    });
  });
});

// Listar todos los pedidos (solo admin)
app.get('/api/orders', requireAdmin, (req, res) => {
  db.all('SELECT * FROM orders ORDER BY created_at DESC', [], (err, rows) => {
    if (err) {
      return res.status(500).json({ success: false, error: err.message });
    }
    res.json({ success: true, orders: rows.map(mapOrderRow) });
  });
});

// Obtener un pedido por folio: solo el dueño de la cuenta o el admin
app.get('/api/orders/:folio', async (req, res) => {
  const user = await getSessionUser(req);
  db.get('SELECT * FROM orders WHERE folio = ?', [req.params.folio], (err, row) => {
    if (err) return res.status(500).json({ success: false, error: err.message });
    if (!row) return res.status(404).json({ success: false, error: 'Pedido no encontrado' });
    const isOwner = user && row.user_id != null && Number(user.id) === Number(row.user_id);
    const isAdmin = user && user.role === 'admin';
    if (!isOwner && !isAdmin) {
      // No revelar la existencia del pedido a terceros
      return res.status(404).json({ success: false, error: 'Pedido no encontrado' });
    }
    res.json({ success: true, order: mapOrderRow(row) });
  });
});

// Crear pedido (público: invitados o con cuenta; se asocia a la cuenta si hay sesión o user_id)
app.post('/api/orders', async (req, res) => {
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
    userId = await new Promise((resolve) => {
      db.get('SELECT id FROM users WHERE id = ?', [userId], (err, row) => {
        resolve(!err && row ? Number(row.id) : null); // user_id inválido: se ignora el vínculo
      });
    });
  }

  const query = `
    INSERT INTO orders (
      id, folio, status, created_at, total, subtotal, shipping,
      payment_method, payment_reference,
      customer_nombre, customer_dni, customer_email, customer_telefono,
      customer_direccion, customer_distrito, customer_ciudad, items, user_id
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `;

  const params = [
    id || `DRX-${Date.now()}`,
    folio,
    status || 'pendiente',
    createdAt || new Date().toISOString(),
    total, subtotal, shipping,
    paymentMethod, paymentReference || null,
    customer.nombre, customer.dni, customer.email, customer.telefono,
    customer.direccion, customer.distrito, customer.ciudad,
    JSON.stringify(items),
    userId,
  ];

  db.run(query, params, function(err) {
    if (err) {
      if (err.message.includes('UNIQUE constraint failed')) {
        return res.status(409).json({ success: false, error: 'El folio ya existe' });
      }
      return res.status(500).json({ success: false, error: err.message });
    }
    res.json({ success: true, folio, user_id: userId });
  });
});

// Actualizar estado (solo admin)
app.patch('/api/orders/:folio/status', requireAdmin, (req, res) => {
  const { status } = req.body;
  const valid = ['pendiente', 'pagado', 'verificado', 'enviado', 'entregado', 'cancelado'];
  if (!status || !valid.includes(status)) {
    return res.status(400).json({ success: false, error: 'Estado inválido' });
  }

  db.run('UPDATE orders SET status = ? WHERE folio = ?', [status, req.params.folio], function(err) {
    if (err) return res.status(500).json({ success: false, error: err.message });
    if (this.changes === 0) return res.status(404).json({ success: false, error: 'Pedido no encontrado' });
    res.json({ success: true, folio: req.params.folio, status });
  });
});

// Resumen rápido (solo admin)
app.get('/api/summary', requireAdmin, (req, res) => {
  db.all('SELECT status, COUNT(*) as count FROM orders GROUP BY status', [], (err, rows) => {
    if (err) return res.status(500).json({ success: false, error: err.message });

    const summary = { total: 0, pendiente: 0, pagado: 0, verificado: 0, enviado: 0, entregado: 0, cancelado: 0 };
    rows.forEach(r => {
      summary.total += r.count;
      if (summary[r.status] !== undefined) {
        summary[r.status] = r.count;
      }
    });

    res.json({ success: true, summary });
  });
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`🚀 DRAXEL Admin API corriendo en http://0.0.0.0:${PORT}`);
});
