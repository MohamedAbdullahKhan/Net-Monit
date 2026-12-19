"""Test helper: copy the project to a temp dir (big geo files symlinked) so tests never touch real data/config.yaml."""
import os, shutil, sys, tempfile

def make_copy():
    src = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    dst = os.path.join(tempfile.mkdtemp(prefix="nm_test_"), "app")
    def ignore(d, names):
        return [n for n in names if n in (".git", "__pycache__", "venv", "logs") or n.endswith(".zip")]
    shutil.copytree(src, dst, ignore=ignore, symlinks=True)
    for f in ("data/monitor.db", "data/monitor.db-wal", "data/monitor.db-shm", "data/secret.key", "data/security.json"):
        try: os.remove(os.path.join(dst, f))
        except OSError: pass
    with open(os.path.join(dst, "config.yaml"), "w", encoding="utf-8") as fh:
        fh.write("smtp:\n  enabled: false\n  host: localhost\n  port: 25\n  use_tls: false\n  username: ''\n  password: ''\n  from_address: ''\n  admin_emails: []\n  support_emails: []\n  manager_emails: []\n  to_addresses: []\n  resend_interval_minutes: 30\ndefaults:\n  poll_interval_seconds: 30\ndevices: []\n")
    os.chdir(dst); sys.path.insert(0, dst)
    return dst
