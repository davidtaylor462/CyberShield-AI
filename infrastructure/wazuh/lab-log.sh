#!/usr/bin/with-contenv sh
# The manager only follows a file that exists when it starts.
mkdir -p /var/ossec/logs/lab
touch /var/ossec/logs/lab/auth.log
