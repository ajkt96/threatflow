"""Tests for ThreatFlow"""

import unittest
from src.core.event_processor import ThreatFlowProcessor, SecurityEvent


class TestThreatFlow(unittest.TestCase):

      def setUp(self):
                self.processor = ThreatFlowProcessor()

      def test_event_addition(self):
                event = SecurityEvent(
                              timestamp="2024-01-15T08:14:32Z",
                              event_type="process",
                              source_ip="192.168.1.100",
                              destination_ip="192.168.1.50",
                              user="admin",
                              action="PowerShell execution",
                              resource="powershell.exe"
                )
                self.processor.add_event(event)
                self.assertEqual(len(self.processor.events), 1)

      def test_mitre_mapping(self):
                mapping = self.processor.map_to_mitre("Credential dumping")
                self.assertIn('technique', mapping)

      def test_attack_chain_detection(self):
                self.processor.add_event(SecurityEvent(
                              timestamp="2024-01-15T08:14:32Z",
                              event_type="process",
                              source_ip="192.168.1.100",
                              destination_ip="192.168.1.50",
                              user="admin",
                              action="Credential dumping",
                              resource="lsass.exe"
                ))
                self.processor.add_event(SecurityEvent(
                    timestamp="2024-01-15T08:14:45Z",
                    event_type="network",
                    source_ip="192.168.1.100",
                    destination_ip="192.168.1.50",
                    user="admin",
                    action="SMB lateral movement",
                    resource="C$"
                ))
                chains = self.processor.detect_attack_chains()
                self.assertGreater(len(chains), 0)


if __name__ == '__main__':
      unittest.main()
  
