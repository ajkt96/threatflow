"""
THREATFLOW Event Processor
Correlates events into MITRE ATT&CK attack chains
"""

import json
from typing import List, Dict, Any
from dataclasses import dataclass
from datetime import datetime
from enum import Enum


class TacticEnum(Enum):
    RECONNAISSANCE = "Reconnaissance"
    RESOURCE_DEVELOPMENT = "Resource Development"
    INITIAL_ACCESS = "Initial Access"
    EXECUTION = "Execution"
    PERSISTENCE = "Persistence"
    PRIVILEGE_ESCALATION = "Privilege Escalation"
    DEFENSE_EVASION = "Defense Evasion"
    CREDENTIAL_ACCESS = "Credential Access"
    DISCOVERY = "Discovery"
    LATERAL_MOVEMENT = "Lateral Movement"
    COLLECTION = "Collection"
    COMMAND_CONTROL = "Command & Control"
    EXFILTRATION = "Exfiltration"
    IMPACT = "Impact"


@dataclass
class SecurityEvent:
    timestamp: str
    event_type: str
    source_ip: str
    destination_ip: str
    user: str
    action: str
    resource: str


class ThreatFlowProcessor:
    """Process events and detect attack chains"""

    def __init__(self):
        self.events = []
        self.attack_chains = []
        self.mitre_mapping = self._load_mitre_mapping()

    def _load_mitre_mapping(self) -> Dict[str, Dict]:
        """Load MITRE ATT&CK mappings"""
        return {
            "PowerShell execution": {"tactic": TacticEnum.EXECUTION, "technique": "T1059"},
            "Credential dumping": {"tactic": TacticEnum.CREDENTIAL_ACCESS, "technique": "T1003"},
            "SMB lateral movement": {"tactic": TacticEnum.LATERAL_MOVEMENT, "technique": "T1021"},
            "C2 callback": {"tactic": TacticEnum.COMMAND_CONTROL, "technique": "T1071"},
            "Reconnaissance": {"tactic": TacticEnum.RECONNAISSANCE, "technique": "T1046"},
        }

    def add_event(self, event: SecurityEvent):
        """Add security event"""
        self.events.append(event)

    def detect_attack_chains(self) -> List[Dict[str, Any]]:
        """Detect multi-stage attack chains"""
        chains = []
        event_types = [e.action for e in self.events]

        if "Credential dumping" in event_types and "SMB lateral movement" in event_types:
            chain = {
                'chain_id': 'chain_001',
                'name': 'Credential Theft + Lateral Movement',
                'stages': [
                    {'stage': 1, 'action': 'Credential dumping', 'technique': 'T1003'},
                    {'stage': 2, 'action': 'SMB lateral movement', 'technique': 'T1021'},
                    {'stage': 3, 'action': 'C2 callback', 'technique': 'T1071'},
                ],
                'confidence': 0.95,
                'severity': 'CRITICAL'
            }
            chains.append(chain)

        return chains

    def map_to_mitre(self, action: str) -> Dict:
        """Map event to MITRE ATT&CK"""
        return self.mitre_mapping.get(action, {
            'tactic': 'Unknown',
            'technique': 'Unknown'
        })

    def generate_timeline(self) -> List[Dict]:
        """Generate attack timeline"""
        timeline = []
        for event in sorted(self.events, key=lambda e: e.timestamp):
            mitre_mapping = self.map_to_mitre(event.action)
            timeline.append({
                'timestamp': event.timestamp,
                'action': event.action,
                'user': event.user,
                'source': event.source_ip,
                'destination': event.destination_ip,
                'tactic': str(mitre_mapping.get('tactic', 'Unknown')),
                'technique': mitre_mapping.get('technique', 'Unknown')
            })
        return timeline


if __name__ == "__main__":
    processor = ThreatFlowProcessor()

    processor.add_event(SecurityEvent(
        timestamp="2024-01-15T08:14:32Z",
        event_type="process_execution",
        source_ip="192.168.1.100",
        destination_ip="192.168.1.50",
        user="admin",
        action="PowerShell execution",
        resource="powershell.exe"
    ))

    processor.add_event(SecurityEvent(
        timestamp="2024-01-15T08:14:45Z",
        event_type="credential_access",
        source_ip="192.168.1.100",
        destination_ip="192.168.1.50",
        user="admin",
        action="Credential dumping",
        resource="lsass.exe"
    ))

    processor.add_event(SecurityEvent(
        timestamp="2024-01-15T08:15:10Z",
        event_type="network",
        source_ip="192.168.1.100",
        destination_ip="192.168.1.50",
        user="admin",
        action="SMB lateral movement",
        resource="C$"
    ))

    chains = processor.detect_attack_chains()
    print(json.dumps(chains, indent=2))
    timeline = processor.generate_timeline()
    print(json.dumps(timeline, indent=2))
