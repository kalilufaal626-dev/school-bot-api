// Runs the real API against a throwaway in-memory Postgres.
const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');
const { PGlite } = require('@electric-sql/pglite');

process.env.API_KEY = 'test-api-key';
process.env.JWT_SECRET = 'test-only-secret-test-only-secret-123';
process.env.ALLOWED_ORIGINS = 'https://portal.test';
delete process.env.N8N_ANNOUNCEMENT_WEBHOOK;

const db = new PGlite();
require('pg').Pool = class {
  async query(text, params) {
    const r = await db.query(text, params);
    return { rows: r.rows, rowCount: r.affectedRows || r.rows.length };
  }
};
const { app, ensureAuditLogTable } = require('../server');

const old = (pw) => crypto.createHash('sha256').update(pw + 'test-api-key').digest('hex');
let server, base;
const tok = {};

async function call(method, url, { token, body, headers } = {}) {
  const res = await fetch(base + url, {
    method,
    headers: { 'Content-Type': 'application/json', ...(token && { Authorization: `Bearer ${token}` }), ...headers },
    body: body && JSON.stringify(body)
  });
  const text = await res.text();
  let data; try { data = JSON.parse(text); } catch { data = text; }
  return { status: res.status, data, headers: res.headers };
}
const login = (email, password) => call('POST', '/auth/login', { body: { email, password } });
const bot = { headers: { 'x-api-key': 'test-api-key' } };

before(async () => {
  await db.exec(fs.readFileSync(path.join(__dirname, '..', 'db', 'schema.sql'), 'utf8'));
  await ensureAuditLogTable();
  const T = 'INSERT INTO teachers (full_name,email,password,class,role) VALUES ($1,$2,$3,$4,$5)';
  await db.query(T, ['Admin', 'admin@s.test', old('adminpass'), null, 'admin']);
  await db.query(T, ['Teach A', 'ta@s.test', old('teachpass'), 'Grade 7', 'teacher']);
  await db.query(T, ['Teach B', 'tb@s.test', old('teachpass'), 'Grade 8', 'teacher']);
  await db.query(T, ['No Class', 'nc@s.test', old('teachpass'), null, 'teacher']);
  await db.exec(`
    INSERT INTO students (full_name,class,parent_phone) VALUES ('Awa','Grade 7','7001234'),('Binta','Grade 8','7005678');
    INSERT INTO fees (student_id,term,amount_due) VALUES (1,'Term 1',500),(2,'Term 1',600);
    INSERT INTO grades (student_id,teacher_id,subject,score) VALUES (1,2,'Maths',80),(2,3,'Maths',70);
    INSERT INTO attendance (student_id,date,status) VALUES (1,'2026-01-05','present'),(2,'2026-01-05','absent');`);
  const S = 'INSERT INTO student_accounts (full_name,email,password,role,student_id) VALUES ($1,$2,$3,$4,$5)';
  await db.query(S, ['Awa', 'awa@s.test', old('awapass'), 'student', 1]);
  await db.query(S, ['Mum', 'mum@s.test', old('mumpass'), 'parent', 1]);
  await new Promise(r => { server = app.listen(0, '127.0.0.1', r); });
  base = `http://127.0.0.1:${server.address().port}`;
  for (const [k, e, p] of [['admin', 'admin@s.test', 'adminpass'], ['ta', 'ta@s.test', 'teachpass'],
    ['tb', 'tb@s.test', 'teachpass'], ['nc', 'nc@s.test', 'teachpass'],
    ['student', 'awa@s.test', 'awapass'], ['parent', 'mum@s.test', 'mumpass']]) {
    const r = await login(e, p);
    assert.equal(r.status, 200, `${k} login: ${JSON.stringify(r.data)}`);
    tok[k] = r.data.token;
  }
});
after(async () => { server.closeAllConnections(); server.close(); await db.close(); });

test('old passwords still work and are upgraded', async () => {
  const { rows } = await db.query('SELECT password FROM teachers UNION ALL SELECT password FROM student_accounts');
  for (const r of rows) assert.match(r.password, /^s1\$/);
  assert.equal((await login('ADMIN@s.test', 'adminpass')).status, 200);
  assert.equal((await login('admin@s.test', 'wrong')).status, 401);
});

test('forged and unsigned tokens are rejected', async () => {
  const claims = { id: 1, role: 'admin', account_type: 'staff', sub: '1', exp: Date.now() + 1e9 };
  const b = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  for (const token of [Buffer.from(JSON.stringify(claims)).toString('base64'),
    `${b({ alg: 'none' })}.${b({ ...claims, iss: 'school-api' })}.`, tok.admin.slice(0, -4) + 'AAAA'])
    assert.equal((await call('GET', '/students', { token })).status, 401);
  assert.equal((await call('GET', '/students')).status, 401);
});

test('removed accounts lose access immediately', async () => {
  const r = await call('POST', '/teachers', { token: tok.admin, body: { full_name: 'Temp', email: 'tmp@s.test', password: 'temppass1' } });
  assert.equal(r.status, 201);
  const { data } = await login('tmp@s.test', 'temppass1');
  await call('DELETE', `/teachers/${r.data.id}`, { token: tok.admin });
  assert.equal((await call('GET', '/students', { token: data.token })).status, 401);
});

test('each role only sees its own students', async () => {
  const names = async (t, url = '/students') => (await call('GET', url, { token: tok[t] })).data.map(s => s.full_name);
  assert.deepEqual(await names('admin'), ['Awa', 'Binta']);
  assert.deepEqual(await names('ta'), ['Awa']);
  assert.deepEqual(await names('nc'), []);
  assert.deepEqual(await names('student'), ['Awa']);
  assert.deepEqual(await names('parent'), ['Awa']);
  for (const t of ['ta', 'student', 'parent']) {
    assert.deepEqual(await names(t, '/attendance'), ['Awa']);
    assert.equal((await call('GET', '/fees', { token: tok[t] })).data.length, 1);
    assert.equal((await call('GET', '/fees?student_id=2', { token: tok[t] })).data.length, 0);
    assert.equal((await call('GET', '/students/2', { token: tok[t] })).status, 403);
    assert.equal((await call('GET', '/report-card/2', { token: tok[t] })).status, 403);
    assert.equal((await call('GET', '/report-card/1', { token: tok[t] })).status, 200);
    assert.equal((await call('GET', '/grades', { token: tok[t] })).data.length, 1);
  }
  assert.equal((await call('GET', '/fees', bot)).data.length, 2);
});

test('students and parents cannot change records', async () => {
  for (const t of ['student', 'parent']) {
    const token = tok[t];
    assert.equal((await call('PATCH', '/fees/1/pay', { token, body: { amount_paid: 500 } })).status, 403);
    assert.equal((await call('POST', '/attendance', { token, body: { student_id: 1, status: 'present' } })).status, 403);
    assert.equal((await call('POST', '/grades', { token, body: { student_id: 1, subject: 'X' } })).status, 403);
    assert.equal((await call('GET', '/teachers/1/classes', { token })).status, 403);
  }
});

test('teachers cannot change other classes or other teachers\' grades', async () => {
  const token = tok.ta;
  assert.equal((await call('POST', '/attendance', { token, body: { student_id: 2 } })).status, 403);
  assert.equal((await call('POST', '/attendance/bulk', { token, body: { date: '2026-01-06', attendance: [{ student_id: 1 }, { student_id: 2 }] } })).status, 403);
  assert.equal((await call('POST', '/grades', { token, body: { student_id: 2, subject: 'X' } })).status, 403);
  assert.equal((await call('POST', '/notes', { token, body: { student_id: 2, note: 'x' } })).status, 403);
  assert.equal((await call('PATCH', '/students/2', { token, body: { full_name: 'X' } })).status, 403);
  assert.equal((await call('PATCH', '/grades/2', { token, body: { score: 1 } })).status, 403);
  assert.equal((await call('DELETE', '/grades/2', { token })).status, 403);
  assert.equal((await call('PATCH', '/fees/1/pay', { token, body: { amount_paid: 5 } })).status, 403);
});

test('normal staff work still succeeds', async () => {
  const token = tok.ta;
  assert.equal((await call('POST', '/attendance/bulk', { token, body: { date: '2026-01-06', attendance: [{ student_id: 1, status: 'present' }] } })).data.count, 1);
  const g = await call('POST', '/grades', { token, body: { student_id: 1, subject: 'Maths & English', score: 90 } });
  assert.equal(g.status, 201);
  assert.equal((await call('PATCH', `/grades/${g.data.id}`, { token, body: { score: 91 } })).status, 200);
  assert.equal((await call('DELETE', `/grades/${g.data.id}`, { token })).status, 200);
  const n = await call('POST', '/notes', { token, body: { student_id: 1, note: 'Says "hello"' } });
  assert.equal(n.status, 201);
  assert.equal((await call('DELETE', `/notes/${n.data.id}`, { token: tok.tb })).status, 404);
  assert.equal((await call('DELETE', `/notes/${n.data.id}`, { token })).status, 200);
  const a = tok.admin;
  for (const u of ['/stats', '/teachers', '/student-accounts', '/announcements', '/notes', '/audit-logs', '/teachers/2/classes'])
    assert.equal((await call('GET', u, { token: a })).status, 200, u);
  assert.equal((await call('POST', '/teachers/3/classes', { token: a, body: { class_name: 'grade9science1' } })).data.class_name, 'Grade 9 Science 1');
  assert.equal((await call('DELETE', '/teachers/3/classes/Grade%209%20Science%201', { token: a })).status, 200);
  assert.equal((await call('POST', '/students', { token: a, body: { full_name: "N'Dey O-K", class: 'Grade 7', date_of_birth: null, parent_email: '' } })).status, 201);
  assert.equal((await call('POST', '/announcements', { token: a, body: { title: 'Hi', message: 'It\'s "open" day' } })).status, 201);
  assert.equal((await call('POST', '/fees', { token: a, body: { student_id: 1, term: 'Term 2', amount_due: '100' } })).status, 201);
  assert.equal((await call('PATCH', '/fees/2/pay', { token: a, body: { amount_paid: -5 } })).status, 400);
  assert.equal((await call('PATCH', '/fees/2/pay', { token: a, body: { amount_paid: 600 } })).data.status, 'paid');
  assert.equal((await call('POST', '/subscribers', { ...bot, body: { phone: '7001234', student_id: 1 } })).status, 201);
  assert.equal((await call('GET', '/students/phone/7001234', bot)).data.length, 1);
  assert.equal((await call('GET', '/students/phone/%25%25%25%25%25%25', bot)).status, 400);
});

test('signing up cannot claim an existing child', async () => {
  const reg = (b) => call('POST', '/auth/register/student', { body: { password: 'longenough', class: 'Grade 7', grade: 'Grade 7', ...b } });
  const parent = await reg({ full_name: 'Stranger', email: 'x@s.test', role: 'parent', student_name: 'Awa' });
  assert.equal(parent.status, 201);
  assert.equal(parent.data.linked, false);
  assert.deepEqual((await call('GET', '/students', { token: parent.data.token })).data, []);
  const copy = await reg({ full_name: 'awa', email: 'y@s.test', role: 'student', parent_phone: '9999999' });
  assert.equal(copy.data.linked, false);
  const { rows } = await db.query('SELECT parent_phone, parent_name FROM students WHERE id = 1');
  assert.deepEqual(rows[0], { parent_phone: '7001234', parent_name: null });
  const fresh = await reg({ full_name: 'New Kid', email: 'z@s.test', role: 'student' });
  assert.equal(fresh.data.linked, true);
  assert.equal((await reg({ full_name: 'Dup', email: 'Z@s.test', role: 'student' })).status, 409);
  assert.equal((await reg({ full_name: 'Weak', email: 'w@s.test', role: 'student', password: 'short' })).status, 400);
  assert.equal((await reg({ full_name: 'Boss', email: 'b@s.test', role: 'admin' })).status, 400);
  // Admin approves the parent, and access starts without logging in again
  await call('PATCH', `/student-accounts/${parent.data.user.id}`, { token: tok.admin, body: { student_id: 1 } });
  assert.equal((await call('GET', '/students', { token: parent.data.token })).data.length, 1);
});

test('script injection is rejected', async () => {
  for (const full_name of ['<img src=x onerror=alert(1)>', 'a" onmouseover="alert(1)', "a\\'", 'a&#39;);alert(1)//',
    ['x onmouseover=alert(1)'], { message: 'x" y' }])
    assert.equal((await call('POST', '/students', { token: tok.admin, body: { full_name } })).status, 400, JSON.stringify(full_name));
  assert.equal((await call('POST', '/attendance/bulk', { token: tok.ta, body: { date: '2026-01-06', attendance: [{ student_id: 1, reason: '<b>' }] } })).status, 400);
});

test('password hashes never reach the audit log', async () => {
  await call('PATCH', '/teachers/3', { token: tok.admin, body: { full_name: 'Teach BB' } });
  await db.query(`INSERT INTO audit_logs (action,entity,old_value) VALUES ('update','teacher','{"password":"leaked"}')`);
  const { data } = await call('GET', '/audit-logs', { token: tok.admin });
  assert.ok(data.length > 1);
  assert.doesNotMatch(JSON.stringify(data), /"password"|leaked/);
});

test('admin setup is closed once an admin exists', async () => {
  const body = { full_name: 'E', email: 'e@s.test', password: 'longenough' };
  assert.equal((await call('POST', '/auth/setup', { body: { ...body, secret: 'no' } })).status, 401);
  assert.equal((await call('POST', '/auth/setup', { body })).status, 401);
  assert.equal((await call('POST', '/auth/setup', { body: { ...body, secret: 'test-api-key' } })).status, 403);
});

test('only the portal website may call the API from a browser', async () => {
  const o = async (origin) => (await call('GET', '/health', { headers: { Origin: origin } })).headers.get('access-control-allow-origin');
  assert.equal(await o('https://portal.test'), 'https://portal.test');
  assert.equal(await o('https://evil.test'), null);
});

test('bad JSON is a 400, not a crash', async () => {
  const r = await fetch(base + '/auth/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{oops' });
  assert.equal(r.status, 400);
});

test('repeated wrong passwords are blocked', async () => {
  let last;
  for (let i = 0; i < 11; i++) last = await login('victim@s.test', 'guess' + i);
  assert.equal(last.status, 429);
  assert.equal((await login('awa@s.test', 'awapass')).status, 200, 'other people can still log in');
});

test('fee reminders reach the student and parent, and only them', async () => {
  const send = (token, body) => call('POST', '/notifications', { token, body });
  const msg = { recipient_account_id: 1, student_id: 1, fee_id: 1, kind: 'fee_reminder', title: 'Fee Payment Reminder', message: 'Please pay D300 & thank you' };
  assert.equal((await send(tok.ta, msg)).status, 403, 'teachers cannot send');
  assert.equal((await send(tok.parent, msg)).status, 403, 'parents cannot send');
  assert.equal((await send(tok.admin, { ...msg, fee_id: 2 })).status, 400, 'fee must belong to the student');
  assert.equal((await send(tok.admin, { ...msg, message: ' ' })).status, 400);
  assert.equal((await send(tok.admin, { ...msg, student_id: 2, recipient_account_id: 0, fee_id: null })).status, 400, 'student without an account');
  const ok = await send(tok.admin, msg);
  assert.equal(ok.status, 201);
  const linked = (await db.query('SELECT COUNT(*)::int AS n FROM student_accounts WHERE student_id = 1')).rows[0].n;
  assert.ok(linked >= 2);
  assert.equal(ok.data.sent, linked, 'every account linked to the student gets it');

  for (const who of ['student', 'parent']) {
    assert.deepEqual((await call('GET', '/notifications/unread-count', { token: tok[who] })).data, { count: 1 });
    const list = (await call('GET', '/notifications', { token: tok[who] })).data;
    assert.equal(list.length, 1);
    assert.equal(list[0].message, 'Please pay D300 & thank you', 'message kept as written');
    assert.equal(list[0].sent_by_name, 'Admin');
  }
  const [mine] = (await call('GET', '/notifications', { token: tok.student })).data;
  const [mums] = (await call('GET', '/notifications', { token: tok.parent })).data;
  assert.equal((await call('PATCH', `/notifications/${mums.id}/read`, { token: tok.student })).status, 404, 'cannot touch someone else\'s');
  assert.equal((await call('PATCH', `/notifications/${mine.id}/read`, { token: tok.student })).status, 200);
  assert.deepEqual((await call('GET', '/notifications/unread-count', { token: tok.student })).data, { count: 0 });
  assert.deepEqual((await call('GET', '/notifications/unread-count', { token: tok.parent })).data, { count: 1 });
  assert.equal((await call('GET', '/notifications', { token: tok.admin })).status, 403);
  assert.equal((await call('GET', '/notifications')).status, 401);
});

test('the API refuses to start without its secrets', () => {
  const r = spawnSync(process.execPath, ['server.js'], {
    cwd: path.join(__dirname, '..'), env: { ...process.env, API_KEY: '', JWT_SECRET: '' }, encoding: 'utf8', timeout: 20000
  });
  assert.notEqual(r.status, 0);
  assert.match(r.stderr, /API_KEY is not set.*JWT_SECRET/);
});
