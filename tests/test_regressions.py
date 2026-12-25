import copy
import json
import os
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta
from types import SimpleNamespace
from unittest.mock import patch

from scapy.all import DNS, IP, UDP
from streamlit.testing.v1 import AppTest

from config_manager import Config, DEFAULTS
from detector import ThreatDetector, is_public_ip
from sniffer import NetworkSniffer


class RegressionTests(unittest.TestCase):
    def setUp(self):
        self.config = Config()
        self.original_config = copy.deepcopy(self.config._config)
        self.config._config = copy.deepcopy(DEFAULTS)
        self.config._config['geoip']['enabled'] = False
        self.config._config['pcap']['enabled'] = False

    def tearDown(self):
        self.config._config = self.original_config

    def test_public_ip_detection_uses_actual_address_ranges(self):
        self.assertTrue(is_public_ip('172.200.1.1'))
        self.assertFalse(is_public_ip('172.20.1.1'))
        self.assertFalse(is_public_ip('192.168.1.1'))
        self.assertFalse(is_public_ip('not-an-ip'))

    def test_geoip_map_locations_can_be_scoped_to_current_session(self):
        detector = ThreatDetector(self.config)
        detector.ip_locations.update({
            '8.8.8.8': {'ip': '8.8.8.8', 'latitude': 1.0, 'longitude': 1.0},
            '1.1.1.1': {'ip': '1.1.1.1', 'latitude': 2.0, 'longitude': 2.0},
        })
        detector.ip_location_cache_times.update({
            '8.8.8.8': time.time(),
            '1.1.1.1': time.time(),
        })

        locations = detector.get_ip_locations_for(['8.8.8.8'])

        self.assertEqual([location['ip'] for location in locations], ['8.8.8.8'])

    def test_sniffer_preserves_dns_query_response_flag(self):
        sniffer = NetworkSniffer(self.config)
        query = IP(src='192.0.2.10', dst='8.8.8.8') / UDP(sport=53000, dport=53) / DNS(qr=0)
        response = IP(src='8.8.8.8', dst='192.0.2.10') / UDP(sport=53, dport=53000) / DNS(qr=1)

        sniffer.packet_handler(query)
        sniffer.packet_handler(response)
        packets = sniffer.get_recent_packets()

        self.assertEqual([packet['dns_is_response'] for packet in packets], [False, True])

    def test_detector_counts_dns_replies_but_not_queries(self):
        detector = ThreatDetector(self.config)
        query = {'src_ip': '8.8.8.8', 'protocol': 'DNS', 'flags': None, 'dns_is_response': False}
        response = {**query, 'dns_is_response': True}

        detector.analyze_packet(query)
        self.assertEqual(detector.ip_activity['8.8.8.8']['dns_response_count'], 0)
        detector.analyze_packet(response)
        self.assertEqual(detector.ip_activity['8.8.8.8']['dns_response_count'], 1)

    def test_detector_snapshots_are_safe_during_concurrent_ingest(self):
        detector = ThreatDetector(self.config)
        errors = []

        def ingest():
            try:
                for index in range(200):
                    detector.analyze_packet({
                        'src_ip': f'198.51.{index // 256}.{index % 256}',
                        'protocol': 'UDP',
                        'flags': None,
                    })
            except Exception as error:
                errors.append(error)

        thread = threading.Thread(target=ingest)
        thread.start()
        while thread.is_alive():
            detector.get_ip_activity_ips()
            detector.get_blacklist()
            detector.get_alerts()
        thread.join()

        self.assertEqual(errors, [])
        self.assertEqual(len(detector.get_ip_activity_ips()), 200)

    def test_detector_session_reset_preserves_user_ip_lists(self):
        detector = ThreatDetector(self.config)
        detector.add_to_blacklist('192.0.2.20', 'Manual block')
        detector.add_to_whitelist('192.0.2.21')
        detector.analyze_packet({'src_ip': '198.51.100.20', 'protocol': 'UDP', 'flags': None})

        detector.reset_session()

        self.assertIn('192.0.2.20', detector.get_blacklist())
        self.assertIn('192.0.2.21', detector.get_whitelist())
        self.assertEqual(detector.get_ip_activity_ips(), [])
        self.assertEqual(detector.get_alert_count(), 0)

    def test_concurrent_geoip_calls_respect_request_spacing(self):
        self.config._config['geoip']['rate_limit_seconds'] = 0.05
        detector = ThreatDetector(self.config)
        request_times = []

        class FakeResponse:
            status_code = 200

            @staticmethod
            def json():
                return {'status': 'success', 'city': 'Test', 'country': 'Test', 'lat': 1, 'lon': 1}

        def fake_get(*args, **kwargs):
            request_times.append(time.monotonic())
            return FakeResponse()

        with patch('detector.requests.get', side_effect=fake_get):
            threads = [
                threading.Thread(target=detector.get_ip_location, args=(ip,))
                for ip in ('8.8.8.8', '1.1.1.1')
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=2)

        self.assertEqual(len(request_times), 2)
        self.assertGreaterEqual(request_times[1] - request_times[0], 0.045)

    def test_geoip_cache_expires_at_configured_ttl(self):
        self.config._config['geoip'].update({'cache_ttl_hours': 0, 'rate_limit_seconds': 0})
        detector = ThreatDetector(self.config)

        class FakeResponse:
            status_code = 200

            @staticmethod
            def json():
                return {'status': 'success', 'city': 'Test', 'country': 'Test', 'lat': 1, 'lon': 1}

        with patch('detector.requests.get', return_value=FakeResponse()) as get_mock:
            detector.get_ip_location('8.8.8.8')
            detector.get_ip_location('8.8.8.8')

        self.assertEqual(get_mock.call_count, 2)

    def test_geoip_worker_processes_queued_ips(self):
        self.config._config['geoip'].update({
            'enabled': True,
            'cache_ttl_hours': 24,
            'rate_limit_seconds': 0,
        })
        detector = ThreatDetector(self.config)

        class FakeResponse:
            status_code = 200

            @staticmethod
            def json():
                return {'status': 'success', 'city': 'Test', 'country': 'Test', 'lat': 1, 'lon': 1}

        with patch('detector.requests.get', return_value=FakeResponse()) as get_mock:
            self.assertTrue(detector.queue_ip_location('8.8.8.8'))
            self.assertTrue(detector.queue_ip_location('1.1.1.1'))
            detector.geoip_queue.join()

        self.assertEqual(get_mock.call_count, 2)
        self.assertEqual(len(detector.get_all_ip_locations()), 2)
        self.assertEqual(detector.geoip_pending, set())

    def test_packet_flood_detects_a_burst_after_initial_window(self):
        self.config._config['thresholds']['packet_flood_count'] = 2
        self.config._config['thresholds']['packet_flood_time'] = 1
        detector = ThreatDetector(self.config)
        packet = {'src_ip': '198.51.100.10', 'protocol': 'UDP', 'flags': None}
        detector.analyze_packet(packet)
        detector.ip_activity[packet['src_ip']]['first_seen'] -= timedelta(seconds=10)

        detector.analyze_packet(packet)
        threat = detector.analyze_packet(packet)

        self.assertEqual(threat['type'], 'PACKET_FLOOD')

    def test_port_scan_uses_only_ports_seen_inside_window(self):
        self.config._config['thresholds']['port_scan_port_count'] = 2
        self.config._config['thresholds']['port_scan_time_window'] = 1
        detector = ThreatDetector(self.config)
        packet = {'src_ip': '198.51.100.11', 'protocol': 'TCP', 'flags': 0x02, 'dst_port': 10}
        detector.analyze_packet(packet)
        detector.ip_activity[packet['src_ip']]['first_seen'] -= timedelta(seconds=10)

        detector.analyze_packet({**packet, 'dst_port': 80})
        threat = detector.analyze_packet({**packet, 'dst_port': 443})

        self.assertEqual(threat['type'], 'PORT_SCAN')

    def test_repeated_flood_alerts_are_deduplicated(self):
        self.config._config['thresholds']['packet_flood_count'] = 1
        self.config._config['thresholds']['packet_flood_time'] = 10
        detector = ThreatDetector(self.config)
        packet = {'src_ip': '198.51.100.12', 'protocol': 'UDP', 'flags': None}

        for _ in range(6):
            detector.analyze_packet(packet)

        self.assertEqual(len(detector.alerts), 1)

    def test_suppressed_repeat_keeps_the_active_alert_fresh(self):
        self.config._config['thresholds']['packet_flood_count'] = 1
        self.config._config['thresholds']['packet_flood_time'] = 10
        detector = ThreatDetector(self.config)
        packet = {'src_ip': '198.51.100.13', 'protocol': 'UDP', 'flags': None}
        detector.analyze_packet(packet)
        detector.analyze_packet(packet)
        detector.alerts[-1]['timestamp'] = (datetime.now() - timedelta(seconds=70)).strftime(
            '%Y-%m-%d %H:%M:%S'
        )
        detector._last_alert_times[(packet['src_ip'], 'PACKET_FLOOD')] = datetime.now() - timedelta(seconds=10)

        detector.analyze_packet(packet)

        self.assertEqual(len(detector.alerts), 1)
        self.assertEqual(detector.get_threat_level(), 'SUSPICIOUS')

    def test_packet_callback_analyzes_every_captured_packet(self):
        analyzed = []
        sniffer = NetworkSniffer(self.config, packet_callback=analyzed.append)
        packet = IP(src='192.0.2.10', dst='8.8.8.8') / UDP(sport=53000, dport=53)

        for _ in range(3):
            sniffer.packet_handler(packet)

        self.assertEqual(len(analyzed), 3)
        self.assertEqual([item['packet_id'] for item in analyzed], [1, 2, 3])

    def test_pcap_pending_buffer_obeys_configured_size_limit(self):
        with tempfile.TemporaryDirectory() as output_dir:
            self.config._config['pcap'].update({'enabled': True, 'output_dir': output_dir, 'max_file_size_mb': 0.00005})
            sniffer = NetworkSniffer(self.config)
            packet = IP(src='192.0.2.10', dst='8.8.8.8') / UDP(sport=53000, dport=53)

            sniffer.packet_handler(packet)
            sniffer.packet_handler(packet)

            self.assertEqual(len(sniffer._pcap_packets), 1)
            self.assertEqual(sniffer._pcap_dropped_packets, 1)
            self.assertEqual(sniffer.get_pcap_status()['dropped_since_export'], 1)
            self.assertTrue(sniffer.export_pcap())
            status = sniffer.get_pcap_status()
            self.assertEqual(status['dropped_since_export'], 0)
            self.assertEqual(status['dropped_packets'], 1)

    def test_dashboard_protocol_pie_contains_captured_protocol_data(self):
        dashboard_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'dashboard.py')
        app = AppTest.from_file(dashboard_path).run()
        app.session_state['is_running'] = True
        app.session_state['auto_refresh'] = False
        app.session_state['sniffer'].packet_handler(
            IP(src='192.0.2.10', dst='8.8.8.8') / UDP(sport=53000, dport=53)
        )

        app.run()
        charts = app.get('plotly_chart')
        chart_spec = json.loads(charts[0].proto.spec)

        self.assertFalse(app.exception)
        self.assertEqual(chart_spec['data'][0]['type'], 'pie')
        self.assertEqual(chart_spec['data'][0]['labels'], ['UDP'])

    def test_dashboard_shows_a_persisted_stopped_session(self):
        dashboard_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'dashboard.py')
        app = AppTest.from_file(dashboard_path).run()
        store = app.session_state['session_store']
        session_id = store.start_session()
        sniffer = app.session_state['sniffer']
        sniffer.storage_session_id = session_id
        sniffer.packet_handler(
            IP(src='192.0.2.10', dst='8.8.8.8') / UDP(sport=53000, dport=53)
        )
        stats = sniffer.get_statistics()
        store.finish_session(session_id, {
            'packet_count': stats['total_packets'],
            'captured_bytes': stats['bytes_captured'],
            'protocol_stats': stats['protocol_stats'],
            'top_talkers': sniffer.get_top_talkers(),
            'alerts': [],
        })

        app.session_state['is_running'] = False
        app.run()

        self.assertFalse(app.exception)
        self.assertIn(session_id, [item['id'] for item in store.list_sessions()])
        self.assertTrue(any('Recent Packet Metadata' in item.value for item in app.markdown))
        store.delete_session(session_id)

    def test_dashboard_migrates_legacy_detector_session_state(self):
        dashboard_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'dashboard.py')
        app = AppTest.from_file(dashboard_path).run()
        app.session_state['detector'] = SimpleNamespace(
            whitelist={'192.0.2.30'},
            blacklist={'192.0.2.31'},
        )
        app.session_state['app_state_version'] = 0

        app.run()

        detector = app.session_state['detector']
        self.assertFalse(app.exception)
        self.assertTrue(hasattr(detector, 'get_whitelist'))
        self.assertIn('192.0.2.30', detector.get_whitelist())
        self.assertIn('192.0.2.31', detector.get_blacklist())

    def test_dashboard_start_stop_saves_the_capture_session(self):
        dashboard_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'dashboard.py')
        app = AppTest.from_file(dashboard_path).run()
        app.session_state['auto_refresh'] = False
        sniffer = app.session_state['sniffer']
        packet_seen = threading.Event()

        def fake_capture(**kwargs):
            sniffer.is_running = True
            sniffer.packet_handler(
                IP(src='192.0.2.10', dst='8.8.8.8') / UDP(sport=53000, dport=53)
            )
            packet_seen.set()
            time.sleep(1.8)
            sniffer.is_running = False

        sniffer.start_sniffing = fake_capture
        start_button = next(button for button in app.sidebar.button if button.key == 'start_btn')
        start_button.click().run()
        self.assertTrue(packet_seen.wait(timeout=1))
        session_id = app.session_state['current_session_id']

        stop_button = next(button for button in app.sidebar.button if button.key == 'stop_btn')
        stop_button.click().run()

        saved = app.session_state['session_store'].get_session(session_id)
        events = app.session_state['session_store'].get_packet_events(session_id)
        self.assertFalse(app.exception)
        self.assertEqual(saved['status'], 'stopped')
        self.assertEqual(saved['packet_count'], 1)
        self.assertEqual(events[0]['protocol'], 'UDP')
        app.session_state['session_store'].delete_session(session_id)

    def test_packet_rate_is_reported_from_recent_packets(self):
        sniffer = NetworkSniffer(self.config)
        packet = IP(src='192.0.2.10', dst='8.8.8.8') / UDP(sport=53000, dport=53)

        for _ in range(3):
            sniffer.packet_handler(packet)

        self.assertGreater(sniffer.get_statistics()['packets_per_second'], 0)

    def test_sniffer_uses_timeout_to_stop_when_traffic_is_idle(self):
        sniffer = NetworkSniffer(self.config)

        def finish_after_one_poll(**kwargs):
            sniffer.is_running = False

        with patch('sniffer.sniff', side_effect=finish_after_one_poll) as sniff_mock:
            sniffer.start_sniffing()

        self.assertEqual(sniff_mock.call_args.kwargs['timeout'], 1)


if __name__ == '__main__':
    unittest.main()