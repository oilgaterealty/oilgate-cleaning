"""Synthetic tests for local SQLite backup, restore, integrity verification, and atomic rollback.

Validates:
1. Online atomic backup creation while data is populated.
2. Backup metadata, SHA-256 verification, and PRAGMA integrity check.
3. Restoration of backup into repository with complete fidelity.
4. Path safety: refusal of backup or restore targets inside static asset trees.
5. Corruption resistance: rejection of non-SQLite files, corrupt headers, and schema mismatches.
6. Atomic failure safety: live database data remains intact when a restore fails.
7. CLI entry points for offline operator maintenance (--backup and --restore).
"""
import hashlib
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from backend.server import Repository, Config, ROOT


class TestBackupRestore(unittest.TestCase):
    def setUp(self):
        self.temp_dir = Path(tempfile.mkdtemp(prefix='cleaning_test_backup_'))
        self.db_path = self.temp_dir / 'live.sqlite3'
        self.repo = Repository(self.db_path)

    def tearDown(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def _seed_data(self):
        with self.repo.connect() as db:
            # Seed inquiry
            db.execute(
                """INSERT INTO inquiries (id, name, email, service, size, location, timeframe, notes, status, version, created_at)
                   VALUES ('inq-1', 'Alice User', 'alice@example.com', 'House cleaning', '2 bed', 'Phoenix', 'Within the next few weeks', 'Test notes', 'New', 1, '2026-11-04T12:00:00Z')"""
            )
            # Seed cleaner
            db.execute(
                """INSERT INTO cleaners (id, name, user_id, version, created_at)
                   VALUES ('c-1', 'Cleaner Bob', '00000000-0000-0000-0000-000000000001', 1, '2026-11-04T12:00:00Z')"""
            )
            # Seed job
            db.execute(
                """INSERT INTO jobs (id, space, type, date, cleaner_id, inquiry_id, status, version, created_at)
                   VALUES ('job-1', 'Apartment', 'House', '2026-11-10', 'c-1', 'inq-1', 'Planned', 1, '2026-11-04T12:00:00Z')"""
            )
            # Seed outbox
            db.execute(
                """INSERT INTO outbox (id, inquiry_id, status, attempts, next_attempt, lease_until, last_code, created_at)
                   VALUES ('out-1', 'inq-1', 'pending', 0, 0.0, 0.0, '', '2026-11-04T12:00:00Z')"""
            )

    def test_backup_and_restore_cycle_preserves_fidelity(self):
        self._seed_data()
        backup_target = self.temp_dir / 'snapshots' / 'backup_valid.sqlite3'

        # Create online backup
        info = self.repo.backup(backup_target)
        self.assertTrue(backup_target.is_file())
        self.assertEqual(info['path'], str(backup_target.resolve()))
        self.assertTrue(len(info['sha256']) == 64)
        self.assertEqual(info['bytes'], backup_target.stat().st_size)

        # Mutate live database with an additional record
        with self.repo.connect() as db:
            db.execute(
                """INSERT INTO inquiries (id, name, email, service, size, location, timeframe, notes, status, version, created_at)
                   VALUES ('inq-2', 'Bob Second', 'bob@example.com', 'House cleaning', '3 bed', 'Tempe', 'Just exploring', '', 'New', 1, '2026-11-04T13:00:00Z')"""
            )
            count = db.execute("SELECT COUNT(*) FROM inquiries").fetchone()[0]
            self.assertEqual(count, 2)

        # Restore from backup
        restore_info = self.repo.restore(backup_target)
        self.assertEqual(restore_info['status'], 'restored')
        self.assertEqual(restore_info['sha256'], info['sha256'])

        # Verify live database restored to exact backup state
        with self.repo.connect() as db:
            inquiries = db.execute("SELECT id, name FROM inquiries ORDER BY id").fetchall()
            self.assertEqual(len(inquiries), 1)
            self.assertEqual(inquiries[0]['id'], 'inq-1')
            self.assertEqual(inquiries[0]['name'], 'Alice User')

            cleaners = db.execute("SELECT id, name FROM cleaners").fetchall()
            self.assertEqual(len(cleaners), 1)
            self.assertEqual(cleaners[0]['id'], 'c-1')

            jobs = db.execute("SELECT id, cleaner_id, inquiry_id FROM jobs").fetchall()
            self.assertEqual(len(jobs), 1)
            self.assertEqual(jobs[0]['cleaner_id'], 'c-1')
            self.assertEqual(jobs[0]['inquiry_id'], 'inq-1')

    def test_backup_refuses_static_asset_trees(self):
        for static_tree in ('public', 'private', 'management'):
            target = ROOT / static_tree / 'forbidden_backup.sqlite3'
            with self.assertRaises(ValueError) as ctx:
                self.repo.backup(target)
            self.assertIn('outside static asset trees', str(ctx.exception))

    def test_restore_refuses_static_asset_trees(self):
        for static_tree in ('public', 'private', 'management'):
            src = ROOT / static_tree / 'forbidden_src.sqlite3'
            with self.assertRaises(ValueError) as ctx:
                self.repo.restore(src)
            self.assertIn('outside static asset trees', str(ctx.exception))

    def test_restore_refuses_missing_or_empty_files(self):
        # Missing file
        missing_path = self.temp_dir / 'does_not_exist.sqlite3'
        with self.assertRaises(ValueError) as ctx:
            self.repo.restore(missing_path)
        self.assertIn('not found', str(ctx.exception))

        # Empty / undersized file
        empty_path = self.temp_dir / 'empty.sqlite3'
        empty_path.write_bytes(b'too small')
        with self.assertRaises(ValueError) as ctx:
            self.repo.restore(empty_path)
        self.assertIn('too small', str(ctx.exception))

    def test_restore_refuses_invalid_header_and_corrupt_data(self):
        corrupt_path = self.temp_dir / 'corrupt.sqlite3'
        corrupt_path.write_bytes(b'NOT_A_SQLITE_HEADER_1234567890_PADDING_DATA_HERE' * 10)
        with self.assertRaises(ValueError) as ctx:
            self.repo.restore(corrupt_path)
        self.assertIn('missing SQLite header', str(ctx.exception))

    def test_restore_refuses_foreign_schema(self):
        # Valid SQLite database but lacking Oilgate Cleaning tables
        foreign_db_path = self.temp_dir / 'foreign.sqlite3'
        with sqlite3.connect(foreign_db_path) as db:
            db.execute("CREATE TABLE blog_posts (id INT PRIMARY KEY, title TEXT)")
            db.execute("INSERT INTO blog_posts VALUES (1, 'Hello World')")

        with self.assertRaises(ValueError) as ctx:
            self.repo.restore(foreign_db_path)
        self.assertIn('missing required tables', str(ctx.exception))

    def test_restore_refuses_foreign_key_violations(self):
        # Valid schema but foreign key violation inside backup
        self._seed_data()
        backup_target = self.temp_dir / 'fk_broken.sqlite3'
        self.repo.backup(backup_target)

        # Deliberately corrupt FK inside backup
        with sqlite3.connect(backup_target) as db:
            db.execute("PRAGMA foreign_keys=OFF")
            db.execute("UPDATE jobs SET cleaner_id='c-nonexistent' WHERE id='job-1'")

        with self.assertRaises(ValueError) as ctx:
            self.repo.restore(backup_target)
        self.assertIn('foreign key violations', str(ctx.exception))

    def test_atomic_restore_failure_preserves_live_state(self):
        self._seed_data()
        bad_backup = self.temp_dir / 'bad_file.sqlite3'
        bad_backup.write_bytes(b'Random invalid text payload' * 20)

        with self.assertRaises(ValueError):
            self.repo.restore(bad_backup)

        # Verify live database is completely intact and functional
        with self.repo.connect() as db:
            inquiry = db.execute("SELECT id, name FROM inquiries WHERE id='inq-1'").fetchone()
            self.assertIsNotNone(inquiry)
            self.assertEqual(inquiry['name'], 'Alice User')

    def test_cli_backup_and_restore(self):
        self._seed_data()
        cli_backup = self.temp_dir / 'cli_backup.sqlite3'

        # Test CLI --backup
        cmd_backup = [
            sys.executable, '-m', 'backend.server',
            '--backup', str(cli_backup)
        ]
        env = dict(sys.modules['os'].environ)
        env['CLEANING_DB_PATH'] = str(self.db_path)
        res_backup = subprocess.run(cmd_backup, cwd=str(ROOT), env=env, capture_output=True, text=True)
        self.assertEqual(res_backup.returncode, 0)
        self.assertIn('Backup created:', res_backup.stdout)
        self.assertTrue(cli_backup.is_file())

        # Test CLI --restore
        cmd_restore = [
            sys.executable, '-m', 'backend.server',
            '--restore', str(cli_backup)
        ]
        res_restore = subprocess.run(cmd_restore, cwd=str(ROOT), env=env, capture_output=True, text=True)
        self.assertEqual(res_restore.returncode, 0)
        self.assertIn('Database restored from:', res_restore.stdout)


if __name__ == '__main__':
    unittest.main()
