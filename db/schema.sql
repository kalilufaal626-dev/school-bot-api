-- Tables for the school portal. Safe to run more than once: it only adds what is missing.
-- Set up a new database with:  npm run db:setup

CREATE TABLE IF NOT EXISTS teachers (
  id          SERIAL PRIMARY KEY,
  full_name   TEXT NOT NULL,
  email       TEXT NOT NULL UNIQUE,
  password    TEXT NOT NULL,              -- scrambled, never the real password
  class       TEXT,
  role        TEXT NOT NULL DEFAULT 'teacher' CHECK (role IN ('teacher','principal','admin')),
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS students (
  id            SERIAL PRIMARY KEY,
  full_name     TEXT NOT NULL,
  class         TEXT,
  grade         TEXT,
  gender        TEXT,
  date_of_birth DATE,
  parent_name   TEXT,
  parent_email  TEXT,
  parent_phone  TEXT,
  status        TEXT DEFAULT 'active',
  created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Logins for students and parents
CREATE TABLE IF NOT EXISTS student_accounts (
  id          SERIAL PRIMARY KEY,
  full_name   TEXT NOT NULL,
  email       TEXT NOT NULL UNIQUE,
  password    TEXT NOT NULL,
  role        TEXT NOT NULL CHECK (role IN ('student','parent')),
  grade       TEXT,
  class       TEXT,
  student_id  INTEGER REFERENCES students(id) ON DELETE SET NULL,
  courses     TEXT,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS teacher_classes (
  id          SERIAL PRIMARY KEY,
  teacher_id  INTEGER NOT NULL REFERENCES teachers(id) ON DELETE CASCADE,
  class_name  TEXT NOT NULL,
  UNIQUE (teacher_id, class_name)
);

CREATE TABLE IF NOT EXISTS attendance (
  id          SERIAL PRIMARY KEY,
  student_id  INTEGER NOT NULL REFERENCES students(id) ON DELETE CASCADE,
  date        DATE NOT NULL,
  status      TEXT NOT NULL,
  reason      TEXT,
  teacher_id  INTEGER REFERENCES teachers(id) ON DELETE SET NULL,
  UNIQUE (student_id, date)
);

-- Grades and notes stay when a teacher leaves
CREATE TABLE IF NOT EXISTS grades (
  id            SERIAL PRIMARY KEY,
  student_id    INTEGER NOT NULL REFERENCES students(id) ON DELETE CASCADE,
  teacher_id    INTEGER REFERENCES teachers(id) ON DELETE SET NULL,
  subject       TEXT NOT NULL,
  score         NUMERIC CHECK (score BETWEEN 0 AND 100),
  grade         TEXT,
  term          TEXT,
  academic_year TEXT,
  notes         TEXT,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS teacher_notes (
  id          SERIAL PRIMARY KEY,
  student_id  INTEGER NOT NULL REFERENCES students(id) ON DELETE CASCADE,
  teacher_id  INTEGER REFERENCES teachers(id) ON DELETE SET NULL,
  note        TEXT NOT NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS fees (
  id            SERIAL PRIMARY KEY,
  student_id    INTEGER NOT NULL REFERENCES students(id) ON DELETE CASCADE,
  term          TEXT,
  academic_year TEXT,
  amount_due    NUMERIC NOT NULL CHECK (amount_due >= 0),
  amount_paid   NUMERIC NOT NULL DEFAULT 0 CHECK (amount_paid >= 0),
  due_date      DATE,
  paid_date     TIMESTAMPTZ,
  status        TEXT NOT NULL DEFAULT 'unpaid' CHECK (status IN ('unpaid','partial','paid')),
  created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS announcements (
  id          SERIAL PRIMARY KEY,
  title       TEXT,
  message     TEXT NOT NULL,
  target      TEXT,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Messages from the school to one student's portal accounts (e.g. fee reminders)
CREATE TABLE IF NOT EXISTS notifications (
  id            SERIAL PRIMARY KEY,
  account_id    INTEGER NOT NULL REFERENCES student_accounts(id) ON DELETE CASCADE,
  student_id    INTEGER REFERENCES students(id) ON DELETE SET NULL,
  fee_id        INTEGER REFERENCES fees(id) ON DELETE SET NULL,
  kind          TEXT NOT NULL DEFAULT 'message',
  title         TEXT,
  message       TEXT NOT NULL,
  sent_by       INTEGER REFERENCES teachers(id) ON DELETE SET NULL,
  sent_by_name  TEXT,
  is_read       BOOLEAN NOT NULL DEFAULT FALSE,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS notifications_account_idx ON notifications (account_id, is_read);

-- Parents who get WhatsApp messages from the bot
CREATE TABLE IF NOT EXISTS school_subscribers (
  id          SERIAL PRIMARY KEY,
  phone       TEXT NOT NULL UNIQUE,
  parent_name TEXT,
  student_id  INTEGER REFERENCES students(id) ON DELETE SET NULL,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Who changed what
CREATE TABLE IF NOT EXISTS audit_logs (
  id          SERIAL PRIMARY KEY,
  action      TEXT NOT NULL,
  entity      TEXT NOT NULL,
  entity_id   INTEGER,
  actor_id    INTEGER,
  actor_name  TEXT,
  actor_role  TEXT,
  old_value   JSONB,
  new_value   JSONB,
  description TEXT,
  created_at  TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_students_class     ON students (LOWER(TRIM(class)));
CREATE INDEX IF NOT EXISTS idx_accounts_student   ON student_accounts (student_id);
CREATE INDEX IF NOT EXISTS idx_attendance_date    ON attendance (date);
CREATE INDEX IF NOT EXISTS idx_grades_student     ON grades (student_id);
CREATE INDEX IF NOT EXISTS idx_grades_teacher     ON grades (teacher_id);
CREATE INDEX IF NOT EXISTS idx_notes_student      ON teacher_notes (student_id);
CREATE INDEX IF NOT EXISTS idx_fees_student       ON fees (student_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_entity  ON audit_logs (entity, entity_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs (created_at DESC);
