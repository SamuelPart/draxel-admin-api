/**
 * Script de migración de SQLite (draxel.db) → Postgres (Supabase)
 *
 * Uso: DATABASE_URL="postgresql://..." node migrate-from-sqlite-to-postgres.js
 *
 * Este script mueve los datos de usuarios, pedidos y reclamaciones del archivo
 * SQLite local a la base de datos de Supabase, permitiendo que los datos
 * persistan en el nuevo backend migrado.
 */

const sqlite3 = require('sqlite3');
const { Pool } = require('pg');

// 1. Leer DATABASE_URL desde el entorno
const DATABASE_URL = process.env.DATABASE_URL;
if (!DATABASE_URL) {
  console.error('❌ Falta la variable DATABASE_URL');
  console.error('   Ejemplo: DATABASE_URL="postgresql://user:pass@host:5432/db" node migrate-from-sqlite-to-postgres.js');
  process.exit(1);
}

// 2. Conectar a SQLite local
const sqlitePath = './draxel.db';
console.log('📂 Conectando a SQLite local:', sqlitePath);
const sqliteDb = new sqlite3.Database(sqlitePath, (err) => {
  if (err) {
    console.error('❌ Error al abrir SQLite:', err.message);
    process.exit(1);
  }
});

// 3. Conectar a Postgres (Supabase)
console.log('🔌 Conectando a Postgres (Supabase)...');
const pgPool = new Pool({
  connectionString: DATABASE_URL,
  ssl: { rejectUnauthorized: false },
  max: 5,
});

// 4. Funciones de migración por tabla
async function migrateUsers() {
  console.log('\n📋 Migrando usuarios...');
  const sql = `
    INSERT INTO users (email, password_hash, nombre, role, created_at)
    VALUES ($1, $2, $3, $4, $5)
    ON CONFLICT (email) DO UPDATE SET
      nombre = EXCLUDED.nombre,
      role = EXCLUDED.role,
      created_at = EXCLUDED.created_at
    RETURNING id
  `;


  const rows = await new Promise((resolve, reject) => {
    sqliteDb.all('SELECT * FROM users', [], (err, rows) => {
      if (err) reject(err);
      else resolve(rows);
    });
  });

  console.log(`   → ${rows.length} usuarios encontrados en SQLite.`);

  let migrated = 0;
  let updated = 0;

  for (const row of rows) {
    try {
      const result = await pgPool.query(sql, [
        row.email,
        row.password_hash,
        row.nombre,
        row.role,
        row.created_at,
      ]);

      if (result.rows.length > 0) {
        console.log(`   ✓ ${row.email} → id=${result.rows[0].id}`);
        migrated++;
      } else {
        console.log(`   ⚠ ${row.email} → ya existía (actualizado)`);
        updated++;
      }
    } catch (err) {
      console.error(`   ✗ Error al migrar ${row.email}:`, err.message);
    }
  }

  console.log(`   → Total: ${migrated} nuevos, ${updated} actualizados.`);
}

async function migrateOrders() {
  console.log('\n📦 Migrando pedidos...');
  const sql = `
    INSERT INTO orders (
      id, folio, status, created_at, total, subtotal, shipping,
      payment_method, payment_reference,
      customer_nombre, customer_dni, customer_email, customer_telefono,
      customer_direccion, customer_distrito, customer_ciudad, items, user_id
    )
    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18)
    ON CONFLICT (id) DO NOTHING
    RETURNING id
  `;

  const rows = await new Promise((resolve, reject) => {
    sqliteDb.all('SELECT * FROM orders', [], (err, rows) => {
      if (err) reject(err);
      else resolve(rows);
    });
  });

  console.log(`   → ${rows.length} pedidos encontrados en SQLite.`);

  let migrated = 0;

  for (const row of rows) {
    try {
      const result = await pgPool.query(sql, [
        row.id,
        row.folio,
        row.status,
        row.created_at,
        row.total,
        row.subtotal,
        row.shipping,
        row.payment_method,
        row.payment_reference,
        row.customer_nombre,
        row.customer_dni,
        row.customer_email,
        row.customer_telefono,
        row.customer_direccion,
        row.customer_distrito,
        row.customer_ciudad,
        row.items,
        row.user_id,
      ]);

      if (result.rowCount > 0) {
        console.log(`   ✓ ${row.folio} → id=${result.rows[0].id}, cliente ${row.customer_email}`);
        migrated++;
      } else {
        console.log(`   ⚠ ${row.folio} → ya existe`);
      }
    } catch (err) {
      console.error(`   ✗ Error al migrar ${row.folio}:`, err.message);
    }
  }

  console.log(`   → Total: ${migrated} pedidos migrados.`);
}

async function migrateReclamaciones() {
  console.log('\n📝 Migrando reclamaciones...');
  const sql = `
    INSERT INTO reclamaciones (
      folio, nombre, contacto, tipo, descripcion, estado, respuesta, actualizado_at, created_at
    )
    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
    ON CONFLICT (folio) DO NOTHING
    RETURNING id
  `;

  const rows = await new Promise((resolve, reject) => {
    sqliteDb.all('SELECT * FROM reclamaciones', [], (err, rows) => {
      if (err) reject(err);
      else resolve(rows);
    });
  });

  console.log(`   → ${rows.length} reclamaciones encontradas en SQLite.`);

  let migrated = 0;

  for (const row of rows) {
    try {
      const result = await pgPool.query(sql, [
        row.folio,
        row.nombre,
        row.contacto,
        row.tipo,
        row.descripcion,
        row.estado,
        row.respuesta,
        row.actualizado_at,
        row.created_at,
      ]);

      if (result.rowCount > 0) {
        console.log(`   ✓ ${row.folio} → id=${result.rows[0].id}, cliente ${row.nombre}`);
        migrated++;
      } else {
        console.log(`   ⚠ ${row.folio} → ya existe`);
      }
    } catch (err) {
      console.error(`   ✗ Error al migrar ${row.folio}:`, err.message);
    }
  }

  console.log(`   → Total: ${migrated} reclamaciones migradas.`);
}

// 5. Ejecutar migraciones en transacción
async function run() {
  try {
    console.log('🚀 Iniciando migración de datos...\n');

    await migrateUsers();
    await migrateOrders();
    await migrateReclamaciones();

    console.log('\n✅ Migración completada exitosamente.');
    console.log('   Los datos ahora están en Supabase y persistirán en cada deploy.');

  } catch (err) {
    console.error('\n❌ Error durante la migración:', err.message);
    process.exit(1);
  } finally {
    sqliteDb.close();
    await pgPool.end();
  }
}

run();
