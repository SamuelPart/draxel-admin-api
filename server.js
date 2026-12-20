require('dotenv').config();
const express = require('express');
const cors = require('cors');
const sqlite3 = require('sqlite3').verbose();
const path = require('path');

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

// Inicializar tabla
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

// ==================== RUTAS API ====================

// Listar todos los pedidos
app.get('/api/orders', (req, res) => {
  db.all('SELECT * FROM orders ORDER BY created_at DESC', [], (err, rows) => {
    if (err) {
      return res.status(500).json({ success: false, error: err.message });
    }
    const orders = rows.map(r => ({
      ...r,
      items: JSON.parse(r.items),
    }));
    res.json({ success: true, orders });
  });
});

// Obtener un pedido por folio
app.get('/api/orders/:folio', (req, res) => {
  db.get('SELECT * FROM orders WHERE folio = ?', [req.params.folio], (err, row) => {
    if (err) return res.status(500).json({ success: false, error: err.message });
    if (!row) return res.status(404).json({ success: false, error: 'Pedido no encontrado' });
    res.json({ success: true, order: { ...row, items: JSON.parse(row.items) } });
  });
});

// Crear pedido
app.post('/api/orders', (req, res) => {
  const {
    id, folio, status, createdAt, total, subtotal, shipping,
    paymentMethod, paymentReference, customer, items,
  } = req.body;

  if (!folio || !customer || !items || !Array.isArray(items)) {
    return res.status(400).json({ success: false, error: 'Datos incompletos' });
  }

  const query = `
    INSERT INTO orders (
      id, folio, status, created_at, total, subtotal, shipping,
      payment_method, payment_reference,
      customer_nombre, customer_dni, customer_email, customer_telefono,
      customer_direccion, customer_distrito, customer_ciudad, items
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
  ];

  db.run(query, params, function(err) {
    if (err) {
      if (err.message.includes('UNIQUE constraint failed')) {
        return res.status(409).json({ success: false, error: 'El folio ya existe' });
      }
      return res.status(500).json({ success: false, error: err.message });
    }
    res.json({ success: true, folio });
  });
});

// Actualizar estado
app.patch('/api/orders/:folio/status', (req, res) => {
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

// Resumen rápido
app.get('/api/summary', (req, res) => {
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
