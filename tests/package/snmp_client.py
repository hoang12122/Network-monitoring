#!/usr/bin/env python3
"""The packaged program reads a simulated switch over SNMPv2c and SNMPv3.

Usage: snmp_client.py <eye_horus>   (needs "pip install snmpsim cryptography" and UDP port 161)
"""
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time

app = os.path.abspath(sys.argv[1])
record = pathlib.Path(__file__).resolve().parent / "switch.snmprec"
scripts = pathlib.Path(sys.executable).parent
candidates = [scripts, scripts / "Scripts"]
name = "snmpsim-command-responder" + (".exe" if os.name == "nt" else "")
responder = next(str(d / name) for d in candidates if (d / name).exists())
env = dict(
    os.environ,
    NETMON_SNMP_ALLOW_LEGACY="1",
    NETMON_SNMP_COMMUNITY="public",
    NETMON_SNMP_USER="labuser",
    NETMON_SNMP_AUTH="labauthpass",
    NETMON_SNMP_PRIV="labprivpass",
)
with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as work:
    records = pathlib.Path(work, "records")
    records.mkdir()
    for context in ("public", "self"):  # the v2c community, and v3 without a context name
        shutil.copy(record, records / f"{context}.snmprec")
    command = [responder, f"--data-dir={records}", f"--cache-dir={work}/cache",
               "--agent-udpv4-endpoint=127.0.0.1:161", "--v3-user=labuser",
               "--v3-auth-key=labauthpass", "--v3-auth-proto=SHA256",
               "--v3-priv-key=labprivpass", "--v3-priv-proto=AES"]
    if os.name != "nt" and os.geteuid() == 0:
        command += ["--process-user=root", "--process-group=root"]
    with open(os.path.join(work, "log"), "w") as log:
        agent = subprocess.Popen(command, stdout=log, stderr=log)
    failed = False
    try:
        for version in ("2c", "3"):
            for attempt in range(10):
                result = subprocess.run(
                    [app, "--field", "snmp", "127.0.0.1", version, os.path.join(work, version)],
                    env=env, capture_output=True, text=True, timeout=120)
                if result.returncode == 0 or agent.poll() is not None:
                    break
                time.sleep(2)
            print(result.stdout, result.stderr)
            good = "sw1 [Gi0/1]" in result.stdout and "sw2 [Gi0/2]" in result.stdout
            print(f"SNMPv{version}: {'OK' if good else 'FAIL'}")
            failed = failed or not good
    finally:
        agent.kill()
        agent.wait()
    if failed:
        print(open(os.path.join(work, "log")).read()[-4000:])
sys.exit(failed)
