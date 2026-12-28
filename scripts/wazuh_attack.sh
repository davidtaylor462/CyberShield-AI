#!/bin/sh
# Runs inside the Wazuh manager container: a password-guessing attack that succeeds.
set -eu
LOG=/var/ossec/logs/lab/auth.log
say() {
  echo "$(date '+%b %e %H:%M:%S') fs-finance-02 sshd[$1]: $2 password for mreyes from 198.51.100.23 port $3 ssh2" >> "$LOG"
}
i=0
while [ "$i" -lt 10 ]; do
  say 1001 Failed 40022
  sleep 1
  i=$((i + 1))
done
say 1002 Accepted 40023
echo "wrote 10 failed logins and 1 success"
