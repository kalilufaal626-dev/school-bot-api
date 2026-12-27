// Runs the whole portal on this computer:  npm run demo
// The database is kept in the data folder, so changes are still there next time.
// To start again with fresh sample data:  npm run demo -- --reset
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const express = require('express');
const { PGlite } = require('@electric-sql/pglite');

process.env.API_KEY = crypto.randomBytes(24).toString('hex');
process.env.JWT_SECRET = crypto.randomBytes(48).toString('hex');
process.env.N8N_ANNOUNCEMENT_WEBHOOK = ''; // never message real parents

const DATA = process.env.DEMO_DATA_DIR || path.join(__dirname, '..', 'data', 'school-db');
if (process.argv.includes('--reset') && fs.existsSync(DATA)) {
  // Kept, not deleted, in case something in it is still wanted
  fs.renameSync(DATA, `${DATA}-old-${new Date().toISOString().replace(/[:.]/g, '-')}`);
}
fs.mkdirSync(path.dirname(DATA), { recursive: true });
const db = new PGlite(DATA);
require('pg').Pool = class {
  async query(text, params) {
    const r = await db.query(text, params);
    return { rows: r.rows, rowCount: r.affectedRows || r.rows.length };
  }
};
const { app, pool } = require('../server');
const { readSchema, fillNewDatabase } = require('../db/setup');
const { fillAttendance } = require('./school');
const { seedDemo, WEBSITE } = require('./seed');

(async () => {
  await db.exec(readSchema());
  await pool.query('BEGIN');
  const isNew = !(await pool.query('SELECT 1 FROM teachers LIMIT 1')).rows.length;
  if (isNew) await fillNewDatabase(pool);
  else {
    await seedDemo(pool); // the home page logins always work, even if changed last time
    await fillAttendance(pool);
  }
  await pool.query('COMMIT');

  const port = process.env.PORT || 4000;
  const site = express();
  // Point the website at this computer instead of the online API
  site.get('/js/config.js', (_, res) => res.type('js').send("const API = '';\n"));
  site.use(express.static(WEBSITE, { dotfiles: 'ignore' }));
  site.use(app);
  site.listen(port, '127.0.0.1', () => console.log(`Demo ready: http://localhost:${port}`));
  for (const signal of ['SIGINT', 'SIGTERM'])
    process.on(signal, () => db.close().finally(() => process.exit(0)));
})().catch(err => { console.error(err); process.exit(1); });
