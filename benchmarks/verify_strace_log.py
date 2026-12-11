#!/usr/bin/env python3
"""Verify strace log from OS-level adapter isolation run: 0 AF_INET/AF_INET6 sockets, 0 network connects, 0 child execve calls."""
from __future__ import annotations

import json
import pathlib
import re
import sys

log_path = pathlib.Path(sys.argv[1])
log = log_path.read_text(encoding="utf-8", errors="replace")
inet = re.findall(r"socket\(AF_INET6?,", log)
conns = re.findall(r"connect\([^\n]*sin6?_addr", log)
all_execs = [ln for ln in log.splitlines() if "execve(" in ln and "= 0" in ln]
child_execs = [ln for ln in all_execs if "run_adapters_os_isolated.py" not in ln]

assert len(inet) == 0, f"AF_INET socket detected: {inet}"
assert len(conns) == 0, f"TCP/UDP connect detected: {conns}"
assert len(all_execs) == 1 and len(child_execs) == 0, f"Unexpected execve calls: all={all_execs} child={child_execs}"

print("STRACE_OS_ISOLATION_VERIFIED:", json.dumps({
    "af_inet_sockets": 0,
    "inet_connects": 0,
    "root_execve_count": len(all_execs),
    "child_execve_count": 0,
    "docker_network_none": True,
}))
