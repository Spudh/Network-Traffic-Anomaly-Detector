"""Local SQLite persistence for monitoring sessions and packet metadata."""

import atexit
from collections import defaultdict
from contextlib import contextmanager
from datetime import datetime, timedelta
import json
import logging
import os
import queue
import sqlite3
import threading

from config_manager import Config


logger = logging.getLogger('security_camera.session_store')


class SessionStore:
    def __init__(self, config: Config = None):
        self.config = config or Config()
        configured_path = self.config.get('storage', 'database_path', default='data/sessions.sqlite3')
        if not os.path.isabs(configured_path):
            configured_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), configured_path)
        self.database_path = configured_path
        self.max_packet_events = max(
            1, self.config.get('storage', 'max_packet_events_per_session', default=100000)
        )
        queue_size = max(100, self.config.get('storage', 'write_queue_size', default=5000))
        self._write_queue = queue.Queue(maxsize=queue_size)
        self._queue_dropped = defaultdict(int)
        self._queue_dropped_lock = threading.Lock()
        self._worker_lock = threading.Lock()
        self._worker = None
        self._closed = False
        self._initialize_database()
        atexit.register(self.close)

    def _connect(self):
        connection = sqlite3.connect(
            self.database_path,
            timeout=30,
            check_same_thread=False
        )
        connection.row_factory = sqlite3.Row
        connection.execute('PRAGMA foreign_keys = ON')
        connection.execute('PRAGMA busy_timeout = 30000')
        return connection

    @contextmanager
    def _connection(self):
        connection = self._connect()
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def _initialize_database(self):
        os.makedirs(os.path.dirname(self.database_path), exist_ok=True)
        with self._connection() as connection:
            connection.execute('PRAGMA journal_mode = WAL')
            connection.executescript("""
                CREATE TABLE IF NOT EXISTS sessions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    started_at TEXT NOT NULL,
                    ended_at TEXT,
                    status TEXT NOT NULL,
                    packet_count INTEGER NOT NULL DEFAULT 0,
                    captured_bytes INTEGER NOT NULL DEFAULT 0,
                    stored_packet_events INTEGER NOT NULL DEFAULT 0,
                    dropped_packet_events INTEGER NOT NULL DEFAULT 0,
                    summary_json TEXT NOT NULL DEFAULT '{}'
                );
                CREATE TABLE IF NOT EXISTS packet_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
                    captured_at TEXT NOT NULL,
                    src_ip TEXT NOT NULL,
                    dst_ip TEXT NOT NULL,
                    protocol TEXT NOT NULL,
                    src_port INTEGER,
                    dst_port INTEGER,
                    tcp_flags INTEGER,
                    packet_length INTEGER NOT NULL,
                    dns_is_response INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_packet_events_session_id
                    ON packet_events(session_id, id DESC);
            """)
            now = datetime.now().astimezone().isoformat(timespec='seconds')
            connection.execute(
                "UPDATE sessions SET status = 'interrupted', ended_at = ? WHERE status = 'recording'",
                (now,)
            )
            retention_days = max(1, self.config.get('storage', 'retention_days', default=30))
            cutoff = (datetime.now().astimezone() - timedelta(days=retention_days)).isoformat(timespec='seconds')
            connection.execute(
                'DELETE FROM sessions WHERE ended_at IS NOT NULL AND ended_at < ?',
                (cutoff,)
            )

    def start_session(self):
        started_at = datetime.now().astimezone().isoformat(timespec='milliseconds')
        with self._connection() as connection:
            cursor = connection.execute(
                "INSERT INTO sessions (started_at, status) VALUES (?, 'recording')",
                (started_at,)
            )
            return cursor.lastrowid

    def _ensure_worker(self):
        with self._worker_lock:
            if self._closed:
                raise RuntimeError('Session store is closed')
            if self._worker is None:
                connection = self._connect()
                worker = threading.Thread(
                    target=self._writer_loop,
                    args=(connection,),
                    daemon=True
                )
                try:
                    worker.start()
                except Exception:
                    connection.close()
                    raise
                self._worker = worker

    def record_packet(self, session_id, packet_info):
        if session_id is None or self._closed:
            return False
        try:
            self._ensure_worker()
        except Exception:
            logger.exception('Could not start the session database writer')
            with self._queue_dropped_lock:
                self._queue_dropped[session_id] += 1
            return False
        flags = packet_info.get('flags')
        event = (
            session_id,
            packet_info.get('captured_at') or datetime.now().astimezone().isoformat(timespec='milliseconds'),
            packet_info['src_ip'],
            packet_info['dst_ip'],
            packet_info['protocol'],
            packet_info.get('src_port'),
            packet_info.get('dst_port'),
            int(flags) if flags is not None else None,
            int(packet_info.get('length', 0)),
            int(bool(packet_info.get('dns_is_response', False))),
        )
        try:
            self._write_queue.put_nowait(event)
            return True
        except queue.Full:
            with self._queue_dropped_lock:
                self._queue_dropped[session_id] += 1
            return False

    def _writer_loop(self, connection):
        try:
            while True:
                first = self._write_queue.get()
                if first is None:
                    self._write_queue.task_done()
                    break
                batch = [first]
                should_stop = False
                while len(batch) < 500:
                    try:
                        item = self._write_queue.get_nowait()
                    except queue.Empty:
                        break
                    if item is None:
                        self._write_queue.task_done()
                        should_stop = True
                        break
                    batch.append(item)
                try:
                    self._write_batch(connection, batch)
                except Exception:
                    connection.rollback()
                    logger.exception('Could not persist a packet batch')
                    with self._queue_dropped_lock:
                        for session_id, *_ in batch:
                            self._queue_dropped[session_id] += 1
                finally:
                    for _ in batch:
                        self._write_queue.task_done()
                if should_stop:
                    break
        finally:
            connection.close()

    def _write_batch(self, connection, batch):
        grouped = defaultdict(list)
        for event in batch:
            grouped[event[0]].append(event)

        for session_id, events in grouped.items():
            session = connection.execute(
                'SELECT stored_packet_events FROM sessions WHERE id = ?',
                (session_id,)
            ).fetchone()
            if session is None:
                continue
            previous_count = session['stored_packet_events']
            new_count = previous_count + len(events)
            dropped = max(0, new_count - self.max_packet_events)
            connection.executemany("""
                INSERT INTO packet_events (
                    session_id, captured_at, src_ip, dst_ip, protocol,
                    src_port, dst_port, tcp_flags, packet_length, dns_is_response
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, events)
            if dropped:
                connection.execute("""
                    DELETE FROM packet_events
                    WHERE id IN (
                        SELECT id FROM packet_events
                        WHERE session_id = ? ORDER BY id ASC LIMIT ?
                    )
                """, (session_id, dropped))
            connection.execute("""
                UPDATE sessions
                SET packet_count = packet_count + ?,
                    captured_bytes = captured_bytes + ?,
                    stored_packet_events = stored_packet_events + ?,
                    dropped_packet_events = dropped_packet_events + ?
                WHERE id = ?
            """, (
                len(events),
                sum(event[8] for event in events),
                min(self.max_packet_events, new_count) - previous_count,
                dropped,
                session_id,
            ))
        connection.commit()

    def finish_session(self, session_id, summary, status='stopped'):
        if session_id is None:
            return
        if self._worker is not None:
            self._write_queue.join()
        with self._queue_dropped_lock:
            queue_dropped = self._queue_dropped.pop(session_id, 0)
        finished_at = datetime.now().astimezone().isoformat(timespec='milliseconds')
        summary_json = json.dumps(summary, ensure_ascii=False)
        with self._connection() as connection:
            connection.execute("""
                UPDATE sessions
                SET ended_at = ?, status = ?,
                    packet_count = ?, captured_bytes = ?,
                    dropped_packet_events = dropped_packet_events + ?,
                    summary_json = ?
                WHERE id = ?
            """, (
                finished_at,
                status,
                int(summary.get('packet_count', 0)),
                int(summary.get('captured_bytes', 0)),
                queue_dropped,
                summary_json,
                session_id,
            ))

    def list_sessions(self, limit=30):
        limit = max(1, min(100, int(limit)))
        with self._connection() as connection:
            rows = connection.execute("""
                SELECT id, started_at, ended_at, status, packet_count,
                       captured_bytes, stored_packet_events, dropped_packet_events
                FROM sessions ORDER BY id DESC LIMIT ?
            """, (limit,)).fetchall()
        return [dict(row) for row in rows]

    def get_session(self, session_id):
        with self._connection() as connection:
            row = connection.execute(
                'SELECT * FROM sessions WHERE id = ?', (session_id,)
            ).fetchone()
        if row is None:
            return None
        session = dict(row)
        session['summary'] = json.loads(session.pop('summary_json'))
        return session

    def get_packet_events(self, session_id, limit=100, offset=0):
        limit = max(1, min(500, int(limit)))
        offset = max(0, int(offset))
        with self._connection() as connection:
            rows = connection.execute("""
                SELECT captured_at, src_ip, dst_ip, protocol, src_port, dst_port,
                       tcp_flags, packet_length, dns_is_response
                FROM packet_events WHERE session_id = ?
                ORDER BY id DESC LIMIT ? OFFSET ?
            """, (session_id, limit, offset)).fetchall()
        return [dict(row) for row in rows]

    def delete_session(self, session_id):
        with self._connection() as connection:
            connection.execute(
                "DELETE FROM sessions WHERE id = ? AND status != 'recording'",
                (session_id,)
            )

    def close(self):
        with self._worker_lock:
            if self._closed:
                return
            self._closed = True
            worker = self._worker
        if worker is not None:
            self._write_queue.join()
            self._write_queue.put(None)
            worker.join(timeout=5)