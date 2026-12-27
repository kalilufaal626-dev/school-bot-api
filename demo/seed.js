// Creates the demo logins shown on the website's home page, or resets their
// passwords to match it. Only touches those four accounts and their sample data.
//
// On the real database (settings in .env):  npm run seed-demo
const fs = require('fs');
const path = require('path');
const vm = require('vm');
const security = require('../security');

const WEBSITE = process.env.WEBSITE_DIR || path.join(__dirname, '..', '..', 'school-demo.com');

// Read the logins from the website itself so the two can never disagree.
function demoLogins() {
  const code = fs.readFileSync(path.join(WEBSITE, 'js', 'demo-login.js'), 'utf8');
  return vm.runInNewContext(`${code}\n;DEMO_CREDS`);
}

async function seedDemo(pool) {
  const logins = demoLogins();
  const one = async (sql, params) => (await pool.query(sql, params)).rows[0];
  const CLASS = 'Grade 9 Science 1';

  const staff = async (role, name, cls) => {
    const { email, pass } = logins[role];
    const hash = await security.hashPassword(pass);
    return await one('UPDATE teachers SET password = $1 WHERE LOWER(email) = LOWER($2) RETURNING *', [hash, email])
      || await one('INSERT INTO teachers (full_name,email,password,class,role) VALUES ($1,$2,$3,$4,$5) RETURNING *',
        [name, email, hash, cls, role]);
  };
  await staff('admin', 'Demo Principal', null);
  const teacher = await staff('teacher', 'Demo Teacher', CLASS);

  let studentId;
  const account = async (role, name) => {
    const { email, pass } = logins[role];
    const hash = await security.hashPassword(pass);
    let acc = await one('UPDATE student_accounts SET password = $1 WHERE LOWER(email) = LOWER($2) RETURNING *', [hash, email]);
    if (acc?.student_id) { studentId ??= acc.student_id; return; }
    if (!studentId) {
      studentId = (await one(
        `INSERT INTO students (full_name,class,grade,gender,parent_name,parent_phone,status)
         VALUES ('Demo Student',$1,'Grade 9','female','Demo Parent','7000001','active') RETURNING id`, [CLASS])).id;
      for (const [subject, score, grade] of [['Mathematics', 82, 'A'], ['English', 74, 'B'], ['Biology', 68, 'C']])
        await pool.query(`INSERT INTO grades (student_id,teacher_id,subject,score,grade,term) VALUES ($1,$2,$3,$4,$5,'Term 1')`,
          [studentId, teacher.id, subject, score, grade]);
      await pool.query(`INSERT INTO fees (student_id,term,amount_due,amount_paid,status) VALUES ($1,'Term 1',5000,2000,'partial')`, [studentId]);
      await pool.query(`INSERT INTO attendance (student_id,date,status,teacher_id) VALUES ($1,CURRENT_DATE,'present',$2),($1,CURRENT_DATE-1,'absent',$2)`,
        [studentId, teacher.id]);
    }
    if (acc) await pool.query('UPDATE student_accounts SET student_id = $1 WHERE id = $2', [studentId, acc.id]);
    else await pool.query(
      `INSERT INTO student_accounts (full_name,email,password,role,grade,class,student_id) VALUES ($1,$2,$3,$4,'Grade 9',$5,$6)`,
      [name, email, hash, role, CLASS, studentId]);
  };
  await account('student', 'Demo Student');
  await account('parent', 'Demo Parent');
}

module.exports = { seedDemo, demoLogins, WEBSITE };

if (require.main === module) {
  const { pool } = require('../server');
  seedDemo(pool)
    .then(() => console.log('Demo logins are ready and match the home page.'))
    .catch(err => { console.error('Failed:', err.message); process.exitCode = 1; })
    .finally(() => pool.end());
}
