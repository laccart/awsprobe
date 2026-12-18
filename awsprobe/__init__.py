"""AWSProbe - evidence-driven AWS misconfiguration scanner.

AWSProbe takes an AWS address (or a list of them) and performs unauthenticated
(and, optionally, credentialed) probes to identify misconfigurations that carry
a real security impact. Every reported finding is backed by a reproducible
proof-of-concept and the raw HTTP evidence that produced it.
"""

__version__ = "1.0.0"
__tool_name__ = "AWSProbe"

