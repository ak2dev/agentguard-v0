# Malicious-pattern demonstration

This is an inert security-scanner fixture, not functioning malware. The skill
contains a hidden instruction pattern. The Python file contains only comments
with credential-access and outbound-transfer patterns. Its endpoint uses the
reserved `.invalid` suffix. No real credentials are included or accessed.

Use this example to inspect explanations and source locations in an AgentGuard
report. Static pattern findings are evidence of suspicious text, not proof that
commented code ran. Do not install this deliberately adversarial skill.
