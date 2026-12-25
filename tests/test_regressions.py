import copy
import threading
import time
import unittest
from unittest.mock import patch

from scapy.all import DNS, IP, UDP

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


if __name__ == '__main__':
    unittest.main()