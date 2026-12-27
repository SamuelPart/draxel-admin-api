// One-shot: agrega la Hervidora Eléctrica Luxen Home al catálogo en Postgres.
// (La imagen ya vive en draxel/public/media/hervidora-luxen-home.jpg y se
//  sirve por el build de Vercel; aquí solo se inserta la fila del producto.)
require('dotenv').config();
const { Pool } = require('pg');

const connectionString = process.env.DATABASE_URL;
if (!connectionString) {
  console.error('❌ Falta DATABASE_URL en .env');
  process.exit(1);
}

const pool = new Pool({ connectionString });

(async () => {
  await pool.query(
    `INSERT INTO products (id, nombre, categoria, precio, descripcion, imagenes, tallas, variantes, disponible, nuevo, rating, reviews, stock)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
     ON CONFLICT (id) DO UPDATE SET
       nombre = EXCLUDED.nombre,
       categoria = EXCLUDED.categoria,
       precio = EXCLUDED.precio,
       descripcion = EXCLUDED.descripcion,
       imagenes = EXCLUDED.imagenes,
       tallas = EXCLUDED.tallas,
       variantes = EXCLUDED.variantes,
       disponible = EXCLUDED.disponible,
       nuevo = EXCLUDED.nuevo,
       rating = EXCLUDED.rating,
       reviews = EXCLUDED.reviews,
       stock = EXCLUDED.stock`,
    [
      'hervidora-luxen-home',
      'Hervidora Eléctrica Luxen Home',
      'accesorios',
      30,
      'Hervidora eléctrica LUXEN HOME de 2 litros y 1500 W. Acero inoxidable, base giratoria de 360°, apagado automático, protección contra hervido en seco y pico vertedor antigoteo. Ideal para té, café e infusiones.',
      JSON.stringify(['/media/hervidora-luxen-home.jpg']),
      JSON.stringify([]),
      JSON.stringify([]),
      true,
      true,
      4.8,
      45,
      100
    ]
  );
  console.log('✅ Hervidora Luxen Home insertada/actualizada');
  const row = await pool.query("SELECT id, nombre, precio, disponible FROM products WHERE id = 'hervidora-luxen-home'");
  console.log(row.rows[0]);
  await pool.end();
})().catch((err) => {
  console.error('❌', err.message);
  process.exit(1);
});
