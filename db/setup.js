// Sets up a new database using the settings in .env
//   npm run db:setup              tables + the made-up school + the demo logins
//   npm run db:setup -- --empty   tables only, for real school data
// Never changes a database that already has people in it.
const fs = require('fs');
const path = require('path');

const readSchema = () => fs.readFileSync(path.join(__dirname, 'schema.sql'), 'utf8');

async function fillNewDatabase(db) {
  const { seedSchool } = require('../demo/school');
  const { seedDemo, demoLogins } = require('../demo/seed');
  await seedSchool(db, demoLogins());
  await seedDemo(db); // sets the passwords shown on the home page
}

module.exports = { readSchema, fillNewDatabase };

if (require.main === module) (async () => {
  const { pool } = require('../server');
  let db;
  try {
    db = await pool.connect();
    await db.query('BEGIN'); // all or nothing
    await db.query(readSchema());
    if (process.argv.includes('--empty')) {
      await db.query('COMMIT');
      console.log('Tables are ready. No data was added.');
      return;
    }
    const { rows } = await db.query('SELECT (SELECT COUNT(*) FROM students) + (SELECT COUNT(*) FROM teachers) + (SELECT COUNT(*) FROM student_accounts) AS n');
    if (Number(rows[0].n)) throw new Error('this database already has people in it, so nothing was changed.');
    await fillNewDatabase(db);
    await db.query('COMMIT');
    console.log('Database is ready, with the sample school and the demo logins.');
  } catch (err) {
    await db?.query('ROLLBACK').catch(() => {});
    console.error('Setup stopped:', err.message || err.code);
    process.exitCode = 1;
  } finally {
    db?.release();
    await pool.end();
  }
})();
