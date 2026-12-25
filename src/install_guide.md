# SSH monitor

## Install (run from this folder)

    sudo apt install python3-requests
    sudo useradd --system --user-group --groups adm --no-create-home --shell /usr/sbin/nologin sshmon
    sudo install -d /opt/ssh-monitor
    sudo install -m 644 ssh_monitor.py allowed_ips.txt userlist.txt /opt/ssh-monitor/
    sudo install -m 640 -g sshmon .env.example /opt/ssh-monitor/.env
    sudo nano /opt/ssh-monitor/.env              # add your webhook URL
    sudo nano /opt/ssh-monitor/allowed_ips.txt   # add YOUR IPs first
    sudo cp systemd/ssh-monitor.service systemd/ssh-report.service systemd/ssh-report.timer /etc/systemd/system/
    sudo systemctl daemon-reload
    sudo systemctl enable --now ssh-monitor.service ssh-report.timer

## Test

    sudo -u sshmon python3 /opt/ssh-monitor/ssh_monitor.py test
    sudo -u sshmon python3 /opt/ssh-monitor/ssh_monitor.py report --dry-run
    journalctl -u ssh-monitor -f
    systemctl list-timers ssh-report.timer

Then log in once from an IP that is not on the list to confirm the alert arrives.

## Notes

- 23:59 is server local time. Check with `timedatectl`.
- Set `LogLevel VERBOSE` in /etc/ssh/sshd_config and restart ssh, otherwise
  some failed publickey attempts are not logged.
- The report covers the previous 24 hours.
