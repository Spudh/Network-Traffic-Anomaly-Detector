import copy
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from config_manager import Config, DEFAULTS
from session_store import SessionStore


class SessionStoreTests(unittest.TestCase):
    def setUp(self):
        self.config = Config()
        self.original_config = copy.deepcopy(self.config._config)
        self.temp_dir = tempfile.TemporaryDirectory()
        self.config._config = copy.deepcopy(DEFAULTS)
        self.config._config['storage'].update({
            'database_path': f'{self.temp_dir.name}/sessions.sqlite3',
            'max_packet_events_per_session': 2,
            'write_queue_size': 100,
        })
        self.store = SessionStore(self.config)

    def tearDown(self):
        self.store.close()
        self.config._config = self.original_config
        self.temp_dir.cleanup()

    def test_completed_session_and_packet_metadata_survive_reopen(self):
        session_id = self.store.start_session()
        packet = {
            'captured_at': '2026-12-25T10:00:00.000+00:00',
            'src_ip': '192.0.2.10',
            'dst_ip': '8.8.8.8',
            'protocol': 'UDP',
            'src_port': 53000,
            'dst_port': 53,
            'flags': None,
            'length': 74,
            'dns_is_response': False,
        }
        self.assertTrue(self.store.record_packet(session_id, packet))
        self.store.finish_session(session_id, {
            'packet_count': 1,
            'captured_bytes': 74,
            'protocol_stats': {'UDP': 1},
            'alerts': [],
        })
        self.store.close()

        reopened = SessionStore(self.config)
        try:
            saved = reopened.get_session(session_id)
            events = reopened.get_packet_events(session_id)
            self.assertEqual(saved['status'], 'stopped')
            self.assertEqual(saved['summary']['protocol_stats'], {'UDP': 1})
            self.assertEqual(events[0]['src_ip'], '192.0.2.10')
            self.assertEqual(events[0]['packet_length'], 74)
        finally:
            reopened.close()

    def test_per_session_event_cap_counts_omitted_rows(self):
        session_id = self.store.start_session()
        packet = {
            'src_ip': '192.0.2.10',
            'dst_ip': '8.8.8.8',
            'protocol': 'UDP',
            'length': 64,
        }
        for last_octet in range(1, 4):
            self.store.record_packet(session_id, {**packet, 'src_ip': f'192.0.2.{last_octet}'})
        self.store.finish_session(session_id, {'packet_count': 3, 'captured_bytes': 192})

        saved = self.store.get_session(session_id)
        self.assertEqual(saved['packet_count'], 3)
        self.assertEqual(saved['stored_packet_events'], 2)
        self.assertEqual(saved['dropped_packet_events'], 1)
        retained = self.store.get_packet_events(session_id)
        self.assertEqual([event['src_ip'] for event in retained], ['192.0.2.3', '192.0.2.2'])

    def test_unfinished_session_is_marked_interrupted_after_reopen(self):
        session_id = self.store.start_session()
        self.store.close()

        reopened = SessionStore(self.config)
        try:
            self.assertEqual(reopened.get_session(session_id)['status'], 'interrupted')
        finally:
            reopened.close()

    def test_writer_start_failure_is_counted_without_hanging_finish(self):
        session_id = self.store.start_session()
        packet = {
            'src_ip': '192.0.2.10',
            'dst_ip': '8.8.8.8',
            'protocol': 'UDP',
            'length': 64,
        }

        with patch.object(self.store, '_connect', side_effect=sqlite3.OperationalError('database unavailable')):
            self.assertFalse(self.store.record_packet(session_id, packet))

        self.store.finish_session(session_id, {'packet_count': 1, 'captured_bytes': 64})
        self.assertEqual(self.store.get_session(session_id)['dropped_packet_events'], 1)


if __name__ == '__main__':
    unittest.main()