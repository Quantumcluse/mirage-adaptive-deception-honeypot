"""Stand-in for tcpdump used by the sensor tests. Captures nothing.

Usage: fake_tcpdump.py [--line TEXT]... [--stderr TEXT] [--exit CODE] [--hang]
"""
import argparse
import sys
import time

ap = argparse.ArgumentParser()
ap.add_argument("--line", action="append", default=[])
ap.add_argument("--stderr")
ap.add_argument("--exit", type=int, default=0)
ap.add_argument("--hang", action="store_true")
a = ap.parse_args()
print("tcpdump: listening on any, link-type LINUX_SLL2", file=sys.stderr, flush=True)
for line in a.line:
    print(line, flush=True)
if a.stderr:
    print(a.stderr, file=sys.stderr, flush=True)
if a.hang:
    while True:
        time.sleep(1)
sys.exit(a.exit)
