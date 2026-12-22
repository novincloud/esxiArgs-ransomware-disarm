#!/usr/bin/env python3
"""
esxi_fast.py — Fast ESXi '.51b73ia' ransomware disarm. One connection, 2 round-trips.

Usage:
    python esxi_fast.py <host> <user> <passfile> [--check-only]
    (passfile = text file containing the password; avoids shell quoting issues)

Root:      removes cron line, quarantines /var/run/run.sh + update, clears motd.
system:    overwrites world-writable /var/run/update with stub if possible
           (cron line needs root to remove - reported in output).
"""
import sys, time, os
import paramiko

REPORT_FILE = r'C:\Users\aref\ir_report.log'

def log(host, user, affected, enc, fixed, details):
    ts = time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime())
    with open(REPORT_FILE, 'a', encoding='utf-8') as f:
        f.write(f"[{ts} UTC] host={host} user={user} | AFFECTED={'YES' if affected else 'NO'} | FIXED={'YES' if fixed else 'NO'} | encrypted_files={enc}\n    {details}\n")

def main():
    a = [x for x in sys.argv[1:] if not x.startswith('--')]
    if len(a) < 3:
        print(__doc__); sys.exit(2)
    host, user, passfile = a
    check_only = '--check-only' in sys.argv
    password = open(passfile).read().strip()

    c = paramiko.SSHClient()
    c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        try:
            c.connect(host, username=user, password=password, timeout=15,
                      allow_agent=False, look_for_keys=False)
        except paramiko.ssh_exception.BadAuthenticationType:
            # host only allows publickey/keyboard-interactive -> use keyboard-interactive
            t = paramiko.Transport((host, 22))
            t.start_client(timeout=15)
            t.auth_interactive(user, lambda title, instr, pl: [password for _ in pl])
            c._transport = t
    except Exception as e:
        print(f"[FATAL] {host}: {e}")
        log(host, user, None, 0, False, f"UNREACHABLE/AUTH-FAILED: {e}")
        sys.exit(1)

    def run(cmd, t=120):
        _, o, e = c.exec_command(cmd, timeout=t)
        return o.read().decode(errors='replace').strip()

    # ---- ONE batched check ----
    chk = run("""
echo CRON:$(grep -c 'var/run/run.sh' /var/spool/cron/crontabs/root 2>/dev/null; true)
echo FILES:$(ls -d /var/run/run.sh /var/run/update 2>/dev/null | wc -l)
echo PERMS:$(ls -la /var/run/update 2>/dev/null | awk '{print $1}')
echo NOTES:$(find /vmfs/volumes -maxdepth 2 -name help.txt 2>/dev/null | wc -l)
echo ENCRYPTED:$(find /vmfs/volumes -name '*.51b73ia' 2>/dev/null | wc -l)
echo PROC:$(ps | grep -w update | grep -v grep | wc -l)
echo MOTD:$(grep -qi 'tox' /etc/motd 2>/dev/null && echo 1 || echo 0)
echo HOST:$(hostname)
""")
    d = dict(l.split(':', 1) for l in chk.splitlines() if ':' in l)
    enc = int(d.get('ENCRYPTED', '0') or 0)
    infected = (int(d.get('CRON') or 0) > 0) or (int(d.get('FILES') or 0) > 0) or int(d.get('PROC', 0) or 0) > 0 or d.get('MOTD') == '1' or enc > 0
    print(f"[*] {host} ({d.get('HOST','?')}): cron={d.get('CRON')} files={d.get('FILES') or 'none'} perms={d.get('PERMS')} notes={d.get('NOTES')} encrypted={enc} proc={d.get('PROC')} motd={d.get('MOTD')}")

    if not infected:
        print("=== CLEAN - no action ===")
        log(host, user, False, enc, True, "clean, no action needed")
        c.close(); return
    if check_only:
        log(host, user, True, enc, False, f"check-only: cron={d.get('CRON')} files={d.get('FILES')} encrypted={enc} - NOT disarmed")
        c.close(); return

    # ---- ONE batched disarm ----
    if user == 'root':
        act = run("""
for p in $(ps | grep -w update | grep -v grep | awk '{print $1}'); do kill -9 $p 2>/dev/null; done
mkdir -p /root/ir_evidence
cp /var/spool/cron/crontabs/root /root/ir_evidence/crontab.bak.$(date +%s) 2>/dev/null
chmod u+w /var/spool/cron/crontabs/root 2>/dev/null
sed -i '/var\\/run\\/run.sh/d' /var/spool/cron/crontabs/root
chmod 444 /var/spool/cron/crontabs/root
mv /var/run/run.sh /root/ir_evidence/run.sh.quar.$(date +%s) 2>/dev/null
mv /var/run/update /root/ir_evidence/update.bin.quar.$(date +%s) 2>/dev/null
: > /etc/motd 2>/dev/null
esxcli system welcomemsg set -m '' >/dev/null 2>&1
echo CRON_NOW:$(grep -c 'var/run/run.sh' /var/spool/cron/crontabs/root 2>/dev/null || echo ?)
echo FILES_NOW:$(ls /var/run/run.sh /var/run/update 2>/dev/null | wc -l)
echo MOTD_NOW:$(wc -c < /etc/motd 2>/dev/null)
""")
        fixed = 'CRON_NOW:0' in act and 'FILES_NOW:0' in act
    else:
        # system account: neutralize the world-writable encryptor binary
        act = run("""
for p in $(ps | grep -w update | grep -v grep | awk '{print $1}'); do kill -9 $p 2>/dev/null; done 2>/dev/null
if [ -w /var/run/update ]; then
  cp /var/run/update /tmp/update.evidence 2>/dev/null
  printf '#!/bin/sh\\necho disabled-by-IR $(date)\\nexit 0\\n' > /var/run/update
  chmod 644 /var/run/update 2>/dev/null
  echo STUBBED:yes
else
  echo STUBBED:no-not-writable
fi
echo CRON_NOW:$(grep -c 'var/run/run.sh' /var/spool/cron/crontabs/root 2>/dev/null || echo ?)
echo FILES_NOW:$(ls /var/run/run.sh /var/run/update 2>/dev/null | wc -l)
""")
        fixed = 'STUBBED:yes' in act
        if not fixed:
            print("[WARN] system account could not neutralize update binary - root needed")

    print(act)
    print(f"=== {host}: {'DISARMED' if fixed else 'PARTIAL/FAILED - manual action needed'} ===")
    log(host, user, True, enc, fixed, f"disarm output: {act.replace(chr(10), ' | ')}" + ("" if user=='root' else " (system acct - cron line remains, needs root)"))
    c.close()

if __name__ == '__main__':
    main()
