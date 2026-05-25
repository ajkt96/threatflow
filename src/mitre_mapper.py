"""MITRE ATT&CK Framework Mapper"""


class MitreFramework:
    """Maps events to MITRE ATT&CK tactics and techniques"""

        tactics = {
                'T1566': {'name': 'Phishing', 'tactic': 'Initial Access'},
                        'T1059': {'name': 'Command and Scripting Interpreter', 'tactic': 'Execution'},
                                'T1110': {'name': 'Brute Force', 'tactic': 'Credential Access'},
                                        'T1021': {'name': 'Remote Service Session Initiation', 'tactic': 'Lateral Movement'},
                                                'T1071': {'name': 'Application Layer Protocol', 'tactic': 'Command and Control'},
                                                        'T1041': {'name': 'Exfiltration Over C2 Channel', 'tactic': 'Exfiltration'},
                                                            }

                                                                def get_technique(self, technique_id: str):
                                                                        return self.tactics.get(technique_id, {'name': 'Unknown', 'tactic': 'Unknown'})

                                                                            def list_all_tactics(self):
                                                                                    tactics = set()
                                                                                            for info in self.tactics.values():
                                                                                                        tactics.add(info['tactic'])
                                                                                                                return sorted(tactics)
                                                                                                                
                                                                                                                
                                                                                                                if __name__ == "__main__":
                                                                                                                    mitre = MitreFramework()
                                                                                                                        print("Available Tactics:")
                                                                                                                            for tactic in mitre.list_all_tactics():
                                                                                                                                    print(f"  - {tactic}")
                                                                                                                                    
