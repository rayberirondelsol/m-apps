# SPDX-License-Identifier: MIT
"""apps/hubcheck on the computer (tests/hubcheck_host.rs): the crypto's test vectors, the certificate chain refused when
tampered with, HTTP's framings and the catalog's entries found, with overflow checks and debug assertions. With
HUBCHECK_LIVE=1 it also reads the hub's catalog over a real TLS connection."""
from pathlib import Path
import subprocess
import sys
sys.path.insert(0, str(Path(__file__).resolve().parent))
from host import build  # noqa: E402

host = build('hubcheck_host')
result = subprocess.run([host], capture_output=True, text=True, timeout=600, cwd=Path(__file__).resolve().parents[1])
print(result.stdout, end='')
if result.returncode:
    sys.exit(result.stderr or 'hubcheck FAILED')
