# Glossary

**SIEM** (Security Information and Event Management): a system that collects logs from many
sources (endpoints, servers, firewalls, cloud services), normalizes them so they can be searched
together, and correlates them with detection rules. When a rule matches, it raises an alert for
an analyst. In this project, DuckDB plays the role of the SIEM.

**False positive**: an alert that should have been dismissed but was escalated by the agent,
i.e. a false alarm. It costs analyst time, and too many of them cause alert fatigue.

**False negative**: an alert that should have been escalated but was dismissed by the agent,
i.e. a missed attack. Usually the costlier error, because the attacker continues unnoticed.

**Tactic**: the goal of the attacker, the "why" behind an action, as catalogued in MITRE
ATT&CK. Examples: credential access, lateral movement, persistence.

**Technique**: the method the attacker uses to reach a tactic's goal, the "how". Each technique
has an ATT&CK ID, e.g. OS Credential Dumping (`T1003`) for credential access. Sub-techniques
narrow it further: `T1003.001` is reading LSASS process memory. One tactic has many techniques,
and a technique can serve several tactics.
