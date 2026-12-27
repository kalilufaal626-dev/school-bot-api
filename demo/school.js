// Fills an empty database with a made-up school. Every person here is invented,
// and the phone numbers (+220 000 ....) and .example emails cannot reach anyone.
const crypto = require('crypto');
const security = require('../security');

const YEAR = '2026/2027';
const TERM = 'Term 1';
const TERM_START = '2026-09-14';

// The same numbers every time, so the data is identical wherever it is set up
let seed = 20262027;
const rnd = () => {
  seed = (seed + 0x6D2B79F5) | 0;
  let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
};
const int = (a, b) => a + Math.floor(rnd() * (b - a + 1));
const pick = (list) => list[int(0, list.length - 1)];

const GIRLS = ['Awa', 'Fatou', 'Isatou', 'Mariama', 'Binta', 'Kaddy', 'Haddy', 'Sainabou', 'Ndey', 'Jainaba', 'Adama', 'Aminata', 'Rohey', 'Nyima', 'Fatoumata', 'Oumie', 'Yassin', 'Maimuna', 'Amie', 'Satou', 'Hawa', 'Khadijatou'];
const BOYS = ['Lamin', 'Modou', 'Ebrima', 'Ousman', 'Alieu', 'Musa', 'Omar', 'Bakary', 'Yankuba', 'Sulayman', 'Abdoulie', 'Buba', 'Saikou', 'Muhammed', 'Demba', 'Kebba', 'Amadou', 'Pa Modou', 'Ismaila', 'Foday', 'Baboucarr', 'Momodou'];
const SURNAMES = ['Ceesay', 'Jallow', 'Touray', 'Sanyang', 'Bah', 'Njie', 'Camara', 'Jobe', 'Darboe', 'Sowe', 'Manneh', 'Drammeh', 'Saidy', 'Fatty', 'Bojang', 'Colley', 'Badjie', 'Jatta', 'Conteh', 'Sarr', 'Faal', 'Keita', 'Danso', 'Kinteh', 'Janneh'];

const GENERAL = ['English Language', 'Mathematics', 'General Science', 'Social Studies', 'French', 'Religious Studies', 'Computer Studies'];
const STREAMS = {
  Science: ['English Language', 'Mathematics', 'Physics', 'Chemistry', 'Biology', 'Computer Studies'],
  Commerce: ['English Language', 'Mathematics', 'Economics', 'Financial Accounting', 'Business Management', 'Geography'],
  Arts: ['English Language', 'Mathematics', 'Literature in English', 'History', 'Government', 'Geography'],
};
const CLASSES = [
  ...[7, 8, 9].map(g => ({ name: `Grade ${g}`, grade: g, size: 28, subjects: GENERAL })),
  ...[10, 11, 12].flatMap(g => Object.keys(STREAMS).map(s =>
    ({ name: `Grade ${g} ${s} 1`, grade: g, size: s === 'Science' ? 20 : 17, subjects: STREAMS[s] }))),
];
const DEMO_CLASS = 'Grade 10 Science 1';
const HOLIDAYS = ['12-25', '01-01', '02-18', '05-01', '05-25']; // fixed public holidays, month-day
const all = CLASSES.map(c => c.name);
const lower = all.slice(0, 3);
const science = all.filter(c => c.includes('Science'));
const commerce = all.filter(c => c.includes('Commerce'));
const arts = all.filter(c => c.includes('Arts'));

// [name, subject, classes taught, class they are class teacher of]
const TEACHERS = [
  ['Isatou Ceesay-Bojang', 'Mathematics', science, DEMO_CLASS],
  ['Ousman Darboe', 'Mathematics', lower, 'Grade 7'],
  ['Kebba Sanyang', 'Mathematics', [...commerce, ...arts], 'Grade 10 Commerce 1'],
  ['Mariama Jobe', 'English Language', lower, 'Grade 8'],
  ['Haddy Njie', 'English Language', science, 'Grade 11 Science 1'],
  ['Lamin Conteh', 'English Language', [...commerce, ...arts], 'Grade 10 Arts 1'],
  ['Fatou Drammeh', 'General Science', lower, 'Grade 9'],
  ['Alieu Camara', 'Social Studies', lower, null],
  ['Rohey Sarr', 'French', lower, null],
  ['Sulayman Fatty', 'Religious Studies', lower, null],
  ['Buba Jatta', 'Computer Studies', [...lower, ...science], null],
  ['Musa Touray', 'Physics', science, 'Grade 12 Science 1'],
  ['Binta Badjie', 'Chemistry', science, null],
  ['Aminata Colley', 'Biology', science, null],
  ['Bakary Manneh', 'Economics', commerce, 'Grade 11 Commerce 1'],
  ['Sainabou Faal', 'Financial Accounting', commerce, 'Grade 12 Commerce 1'],
  ['Yankuba Danso', 'Business Management', commerce, null],
  ['Omar Kinteh', 'Geography', [...commerce, ...arts], null],
  ['Jainaba Sowe', 'Literature in English', arts, 'Grade 11 Arts 1'],
  ['Foday Janneh', 'History', arts, 'Grade 12 Arts 1'],
  ['Nyima Saidy', 'Government', arts, null],
];

const letter = (s) => s >= 90 ? 'A+' : s >= 80 ? 'A' : s >= 75 ? 'B+' : s >= 70 ? 'B' : s >= 65 ? 'C+' : s >= 55 ? 'C' : s >= 45 ? 'D' : 'F';
const comment = (s) => s >= 85 ? 'Excellent work this term.' : s >= 70 ? 'Good progress. Keep it up.'
  : s >= 55 ? 'Fair effort. More practice needed.' : 'Needs extra support next term.';
const day = (d) => d.toISOString().slice(0, 10);

const ANNOUNCEMENTS = [
  ['Welcome to the new school year', 'Welcome back to all students and parents. Classes for Term 1 begin on Monday 14 September at 8:00am.', '2026-09-10T09:00:00Z'],
  ['Term 1 school fees', 'Term 1 fees are due by 30 October. Payments can be made at the school office, Monday to Friday.', '2026-09-28T10:00:00Z'],
  ['Parent and teacher meeting', 'All parents are invited to meet class teachers on Saturday 7 November from 10:00am in the main hall.', '2026-10-29T11:00:00Z'],
  ['Inter-house sports day', 'Sports day is on Friday 20 November. Students should come in their house colours and bring water.', '2026-11-12T09:30:00Z'],
  ['End of term exams', 'Term 1 exams run from 30 November to 11 December. The timetable is available from class teachers.', '2026-11-20T12:00:00Z'],
  ['Term 1 results', 'Term 1 results are now in the portal. Please speak to the class teacher if you have any questions.', '2026-12-17T15:00:00Z'],
];

const insert = (db, table, columns, rows) => {
  const names = columns.map(c => c.split(' ')[0]).join(',');
  return db.query(
    `INSERT INTO ${table} (${names}) SELECT ${names} FROM json_to_recordset($1::json) AS r(${columns.join(',')}) RETURNING id`,
    [JSON.stringify(rows)]).then(r => r.rows.map(x => x.id));
};

// Marks the school days that have no attendance yet, up to and including `until`.
async function fillAttendance(db, until = new Date()) {
  const last = (await db.query('SELECT MAX(date)::text AS d FROM attendance')).rows[0].d;
  const from = new Date(`${last || TERM_START}T00:00:00Z`);
  if (last) from.setUTCDate(from.getUTCDate() + 1);
  const { rows: students } = await db.query(
    `SELECT s.id, (SELECT t.id FROM teachers t WHERE t.class = s.class ORDER BY t.id LIMIT 1) AS teacher_id
     FROM students s WHERE s.status = 'active' ORDER BY s.id`);
  const rows = [];
  for (const d = from; day(d) <= day(until); d.setUTCDate(d.getUTCDate() + 1)) {
    if ([0, 6].includes(d.getUTCDay()) || HOLIDAYS.includes(day(d).slice(5))) continue;
    for (const s of students) {
      const absent = rnd() < 0.02 + (s.id * 7 % 10) / 100; // some pupils miss more days than others
      rows.push({ student_id: s.id, date: day(d), teacher_id: s.teacher_id, status: absent ? 'absent' : 'present',
        reason: absent ? pick(['Sick', 'Family matter', 'Travelled', 'Medical appointment', null]) : null });
    }
  }
  for (let i = 0; i < rows.length; i += 2000)
    await insert(db, 'attendance', ['student_id int', 'date date', 'status text', 'reason text', 'teacher_id int'], rows.slice(i, i + 2000));
  return rows.length;
}

async function seedSchool(db, logins) {
  // Nobody can log in with these; the demo passwords are set afterwards by seedDemo
  const noLogin = await security.hashPassword(crypto.randomBytes(32).toString('hex'));
  const mail = (name) => `${name.toLowerCase().replace(/[^a-z]+/g, '.')}@lumina.example`;

  const teacherIds = await insert(db, 'teachers',
    ['full_name text', 'email text', 'password text', 'class text', 'role text', 'created_at timestamptz'], [
      { full_name: 'Ebrima Keita', email: logins.admin.email, role: 'principal' },
      ...TEACHERS.map(([full_name, , , cls], i) => ({ full_name, class: cls, role: 'teacher',
        email: i === 0 ? logins.teacher.email : mail(full_name) })),
    ].map(t => ({ ...t, password: noLogin, created_at: '2026-08-24T09:00:00Z' })));
  const staff = TEACHERS.map(([, subject, classes], i) => ({ id: teacherIds[i + 1], subject, classes }));
  await insert(db, 'teacher_classes', ['teacher_id int', 'class_name text'],
    staff.flatMap(t => t.classes.map(class_name => ({ teacher_id: t.id, class_name }))));

  // Students. About one in six has an older brother or sister at the school.
  const students = [], used = new Set();
  let parents = 0;
  for (const cls of CLASSES) for (let i = 0; i < cls.size; i++) {
    const demo = cls.name === DEMO_CLASS && i === 0;
    const sibling = !demo && students.length > 20 && rnd() < 0.17 ? pick(students.filter(s => s.klass.grade < cls.grade)) : null;
    let girl, surname, full_name;
    do {
      girl = demo || rnd() < 0.52;
      surname = demo ? 'Ceesay' : sibling ? sibling.surname : pick(SURNAMES);
      full_name = `${demo ? 'Awa' : pick(girl ? GIRLS : BOYS)} ${surname}`;
    } while (used.has(full_name) && !demo);
    used.add(full_name);
    const parent = sibling
      ? { parent_name: sibling.parent_name, parent_phone: sibling.parent_phone, parent_email: sibling.parent_email }
      : { parent_name: `${demo ? 'Lamin' : pick(rnd() < 0.5 ? GIRLS : BOYS)} ${surname}`,
          parent_phone: `+220 000 ${String(++parents).padStart(4, '0')}`, parent_email: demo ? logins.parent.email : `parent${parents}@lumina.example` };
    students.push({ full_name, surname, klass: cls, class: cls.name, grade: `Grade ${cls.grade}`, gender: girl ? 'female' : 'male',
      date_of_birth: `${2026 - cls.grade - 6}-${String(int(1, 12)).padStart(2, '0')}-${String(int(1, 28)).padStart(2, '0')}`,
      ...parent, status: 'active', created_at: '2026-09-01T09:00:00Z', demo, ability: demo ? 78 : int(48, 88) });
  }
  const ids = await insert(db, 'students', ['full_name text', 'class text', 'grade text', 'gender text', 'date_of_birth date',
    'parent_name text', 'parent_email text', 'parent_phone text', 'status text', 'created_at timestamptz'], students);
  students.forEach((s, i) => { s.id = ids[i]; });

  const grades = students.flatMap(s => s.klass.subjects.map(subject => {
    const score = Math.max(22, Math.min(98, s.ability + int(-13, 12)));
    return { student_id: s.id, subject, score, grade: letter(score), term: TERM, academic_year: YEAR, notes: comment(score),
      teacher_id: staff.find(t => t.subject === subject && t.classes.includes(s.class)).id,
      created_at: `2026-12-${int(14, 17)}T${int(10, 15)}:${int(10, 59)}:00Z` };
  }));
  await insert(db, 'grades', ['student_id int', 'teacher_id int', 'subject text', 'score numeric', 'grade text',
    'term text', 'academic_year text', 'notes text', 'created_at timestamptz'], grades);

  await insert(db, 'fees', ['student_id int', 'term text', 'academic_year text', 'amount_due numeric', 'amount_paid numeric',
    'due_date date', 'paid_date timestamptz', 'status text', 'created_at timestamptz'], students.map(s => {
    const due = { 7: 7500, 8: 7500, 9: 8000, 10: 9500, 11: 9500, 12: 11000 }[s.klass.grade];
    const r = s.demo ? 0.7 : rnd();
    const paid = r < 0.58 ? due : r < 0.85 ? Math.round(due * int(3, 8) / 10 / 500) * 500 : 0;
    return { student_id: s.id, term: TERM, academic_year: YEAR, amount_due: due, amount_paid: paid, due_date: '2026-10-30',
      paid_date: paid === due ? `2026-10-${int(10, 30)}T11:00:00Z` : null,
      status: paid === due ? 'paid' : paid ? 'partial' : 'unpaid', created_at: '2026-09-14T09:00:00Z' };
  }));

  // A note from the class teacher for the strongest and weakest pupils
  const classTeacher = new Map(TEACHERS.map((t, i) => [t[3], teacherIds[i + 1]]));
  await insert(db, 'teacher_notes', ['student_id int', 'teacher_id int', 'note text', 'created_at timestamptz'],
    students.filter(s => s.demo || s.ability >= 85 || s.ability <= 51).map(s => ({
      student_id: s.id, teacher_id: classTeacher.get(s.class), created_at: '2026-12-15T13:00:00Z',
      note: s.ability >= 70 ? 'Takes an active part in class and helps other students.'
        : 'Is finding some topics hard. Extra lessons after school are recommended.' })));

  await insert(db, 'announcements', ['title text', 'message text', 'target text', 'created_at timestamptz'],
    ANNOUNCEMENTS.map(([title, message, created_at]) => ({ title, message, target: 'all', created_at })));

  const demo = students.find(s => s.demo);
  await insert(db, 'student_accounts', ['full_name text', 'email text', 'password text', 'role text', 'grade text', 'class text', 'student_id int'],
    [['student', demo.full_name], ['parent', demo.parent_name]].map(([role, full_name]) => ({ full_name, role,
      email: logins[role].email, password: noLogin, grade: demo.grade, class: demo.class, student_id: demo.id })));

  await fillAttendance(db);
}

module.exports = { seedSchool, fillAttendance };
