# SSH Authentication Log Monitor

**Python-based SSH security monitoring and Discord alerting system**

## 1. Overview

The SSH Authentication Log Monitor is a Python-based security monitoring tool designed to detect suspicious SSH activity and notify administrators through Discord webhooks.

The application provides two primary monitoring capabilities:

- **Real-time monitoring:** Continuously monitors SSH authentication logs and generates critical alerts when a successful login originates from an IP address that is not present in the configured allow-list.
- **Daily reporting:** Analyzes the previous 24 hours of SSH activity, identifies IP addresses exceeding a configurable failed-connection threshold, and sends a detailed security report to Discord.

Unlike a basic failed-login counter, the reporting component also considers SSH connections that terminate during the pre-authentication phase. This provides additional visibility into suspicious connection activity that might never reach the authentication stage.

### Key Features

- Real-time SSH authentication monitoring.
- Detection of successful logins from unknown IP addresses.
- Detection of failed authentication attempts.
- Detection of SSH pre-authentication disconnects.
- Connection-level event aggregation using source IP addresses and ports.
- Configurable IP allow-list supporting individual addresses and CIDR ranges.
- Discord webhook integration with retry handling.
- Optional GeoIP country identification.
- Persistent monitoring state across restarts.
- Log rotation and truncation handling.
- Daily security reports with detailed authentication statistics.

---

## 2. Architecture

The application is divided into several functional components.

| Component              | Responsibility                                                      |
| ---------------------- | ------------------------------------------------------------------- |
| Configuration          | Loads environment variables and application settings.               |
| IP Validation          | Normalizes IP addresses and checks them against the allow-list.     |
| Log Parser             | Extracts SSH authentication and connection events from system logs. |
| Connection Aggregation | Groups related log entries using source IP addresses and ports.     |
| Discord Integration    | Sends alerts and reports through Discord webhooks.                  |
| GeoIP                  | Resolves public IP addresses to their associated countries.         |
| Daily Reporting        | Aggregates connection and authentication statistics.                |
| Real-time Monitoring   | Monitors new log entries and queues security alerts.                |
| State Management       | Persists file offsets, inode information, and pending alerts.       |
| CLI                    | Handles application commands and arguments.                         |

### Processing overview

**Real-time monitoring**

1. Load the persistent monitoring state.
2. Check the SSH authentication log for new entries.
3. Detect log rotation or truncation.
4. Parse new SSH events.
5. Identify successful authentication attempts.
6. Check the source IP against the allow-list.
7. Queue alerts for successful logins from unknown IP addresses.
8. Deliver queued alerts to Discord.
9. Persist the updated monitoring state.
10. Repeat every two seconds.

**Daily reporting**

1. Read the current and rotated authentication logs.
2. Extract events from the previous 24 hours.
3. Group connection events using source IP addresses and ports.
4. Identify successful and unsuccessful connections.
5. Aggregate authentication and pre-authentication statistics.
6. Identify IP addresses exceeding the configured threshold.
7. Perform optional GeoIP lookups.
8. Generate a summary and detailed report.
9. Send the report to Discord or print it locally in dry-run mode.

---

## 3. Requirements and Dependencies

### Software requirements

- Python 3.8 or newer.
- Linux system with SSH authentication logging.
- Access to the SSH authentication log.
- Discord webhook.
- Internet connectivity for Discord notifications and optional GeoIP lookups.

### Python dependencies

The script uses the following external library:

| Library    | Purpose                                              |
| ---------- | ---------------------------------------------------- |
| `requests` | HTTP requests to Discord webhooks and the GeoIP API. |

All other imports belong to the Python standard library.

Install the external dependency:

```bash
pip install requests
```

---

## 4. Installation and Directory Structure

**See [installation guide](src/install_guide.md)**

## 5. Configuration

Configuration is loaded from environment variables.

The application first attempts to load a `.env` file located in the same directory as the script.

Existing environment variables take precedence over values defined in `.env`.

### Environment variables

| Variable              | Default             | Description                                                                      |
| --------------------- | ------------------- | -------------------------------------------------------------------------------- |
| `DISCORD_WEBHOOK_URL` | None                | Discord webhook URL used for notifications.                                      |
| `DISCORD_ROLE_ID`     | Empty               | Discord role ID mentioned in critical alerts.                                    |
| `THRESHOLD`           | `10`                | Minimum number of failed connections required to flag an IP in the daily report. |
| `LOG_FILE`            | `/var/log/auth.log` | Path to the SSH authentication log.                                              |
| `ALLOWED_IPS_FILE`    | `allowed_ips.txt`   | Path to the trusted IP allow-list.                                               |
| `STATE_FILE`          | `state.json`        | Path to the persistent monitoring state.                                         |
| `GEOIP`               | `true`              | Enables or disables GeoIP country lookups.                                       |
| `SERVER_NAME`         | System hostname     | Custom server identifier displayed in Discord notifications.                     |

`THRESHOLD` must be a positive integer. Invalid values cause the application to terminate.

### Example `.env`

```ini
DISCORD_WEBHOOK_URL=https://discord.com/api/webhooks/...
DISCORD_ROLE_ID=123456789012345678

THRESHOLD=10

LOG_FILE=/var/log/auth.log
ALLOWED_IPS_FILE=allowed_ips.txt
STATE_FILE=state.json

GEOIP=true
SERVER_NAME=Production-VPS
```

**Security note:** The `.env` file contains sensitive information, particularly the Discord webhook URL. Restrict its permissions and avoid committing it to version control.

Recommended permissions:

```bash
chown root:sshmon /opt/ssh-monitor/.env
chmod 640 /opt/ssh-monitor/.env
```

---

## 6. IP Allow-list

The allow-list defines IP addresses and networks considered trusted by the monitoring system.

It supports:

- Individual IPv4 addresses.
- Individual IPv6 addresses.
- IPv4 CIDR networks.
- IPv6 CIDR networks.
- Comments using `#`.

### Example `allowed_ips.txt`

```text
# Trusted management IPs

192.168.1.100
203.0.113.10

# Trusted networks

192.168.1.0/24
10.0.0.0/8

# IPv6

2001:db8::/32
```

The application uses Python's `ipaddress` module to validate and compare addresses.

### Important behavior

The allow-list is re-read every time an IP check is performed.

Changes to `allowed_ips.txt` therefore take effect immediately without restarting the monitoring process.

The validation mechanism also fails closed:

- If the allow-list cannot be read, the IP is considered untrusted.
- Invalid entries generate warnings but do not terminate the application.
- IPv4-mapped IPv6 addresses are normalized before comparison.

---

## 7. Log Parsing and Event Classification

The application processes SSH authentication messages generated by `sshd`.

It supports two timestamp formats:

- Traditional syslog timestamps, such as `Dec 08 10:15:30`.
- ISO 8601 timestamps.

The parser identifies authentication and connection events using regular expressions.

### Supported event types

| Event              | Internal classification | Description                                                         |
| ------------------ | ----------------------- | ------------------------------------------------------------------- |
| Accepted           | `accepted`              | Successful SSH authentication.                                      |
| Failed             | `denied`                | Failed SSH authentication.                                          |
| Partial            | `partial`               | Partially completed authentication.                                 |
| Invalid user       | `invalid_user`          | Authentication attempt involving an invalid username.               |
| Blocked            | `blocked`               | Login rejected by SSH access policy.                                |
| Pre-authentication | `preauth`               | Connection terminated or rejected before successful authentication. |

### Pre-authentication detection

The parser recognizes several types of SSH pre-authentication events, including:

- Connections closed or reset before authentication.
- Disconnections involving authenticating or invalid users.
- Missing SSH identification strings.
- Invalid SSH protocol version identification.
- SSH protocol negotiation failures.
- Banner exchange connection failures.
- Authentication timeouts.
- Received disconnect messages during pre-authentication.

These events are important because not every suspicious connection generates a conventional failed authentication message.

For example, a client that connects to the SSH service but disconnects before providing authentication credentials may never generate a `Failed password` entry.

By recognizing these events, the monitoring system can account for a broader range of unsuccessful SSH connection activity.

### Source port extraction

The parser also extracts the remote source port when available.

An event contains the following information:

```python
{
    "port": source_port,
    "time": timestamp,
    "ip": source_ip,
    "kind": event_type,
    "method": authentication_method,
    "user": username
}
```

The source port is subsequently used by the aggregation component to associate multiple log entries with the same connection.

For events without an identifiable source port, individual log entries are counted separately.

### Repeated syslog messages

The parser also recognizes repeated syslog messages in the following format:

```text
message repeated N times: [ ... ]
```

These messages are expanded into individual events for reporting purposes.

Unrecognized messages are ignored.

---

## 8. Connection Aggregation

One of the important features of the current implementation is connection-level aggregation.

A single SSH connection can generate multiple log entries. Counting every log entry as an independent connection would inflate the reported activity.

To avoid this, the aggregation component groups events by:

- Source IP address.
- Source port.

For each IP address, the application maintains three sets:

| Set   | Purpose                                                 |
| ----- | ------------------------------------------------------- |
| `all` | All observed connection source ports.                   |
| `ok`  | Source ports associated with successful authentication. |
| `pre` | Source ports associated with pre-authentication events. |

The application then calculates two connection-level metrics.

### Failed connections

```python
failed_conn = len(all - ok)
```

This represents the number of observed connections that did not have a corresponding successful authentication event.

It is important to distinguish this from the number of failed authentication attempts.

A connection can contain multiple failed authentication attempts but still count as one failed connection.

### Pre-authentication disconnects

```python
preauth = len(pre - ok)
```

This represents the number of observed pre-authentication connections that did not subsequently have a successful authentication event.

Pre-authentication disconnects are included in the failed-connection metric.

This prevents them from being treated as an entirely separate category of failed connections while still allowing their individual contribution to be reported.

### Why connection aggregation matters

Consider the following example:

```text
Connection from 203.0.113.50

Failed password for root
Failed password for admin
Failed password for test
Connection closed
```

These entries represent multiple authentication-related events belonging to one connection.

The reporting system counts the connection once rather than treating every log entry as a separate failed connection.

This provides a more meaningful measure of connection activity.

---

## 9. Real-time Monitoring

The `watch` command continuously monitors the SSH authentication log.

### Detection logic

The primary real-time detection mechanism focuses on successful SSH authentication attempts.

When a successful login is detected:

1. The source IP is extracted.
2. The address is checked against the allow-list.
3. If the IP is trusted, no alert is generated.
4. If the IP is not trusted, an alert is added to the pending queue.

The real-time watcher does not generate alerts for individual pre-authentication disconnects or failed authentication attempts. Those events are included in the daily reporting mechanism.

### Critical Discord alert

An example notification:

```text
🚨 CRITICAL ALERT: SSH login from unknown IP

Server: Production-VPS
IP: 203.0.113.50 (United States)
User: root
Method: password
Time: 2026-12-08 10:15:30
```

If configured, a Discord role is also mentioned.

### Polling interval

The monitoring loop checks for new log entries every two seconds.

### Persistent state

The application stores its monitoring state in `state.json`.

| Property  | Description                                   |
| --------- | --------------------------------------------- |
| `inode`   | Inode number of the monitored log file.       |
| `offset`  | Last processed byte position in the log file. |
| `pending` | Queue of alerts waiting to be delivered.      |

Example:

```json
{
  "inode": 123456,
  "offset": 987654,
  "pending": []
}
```

Persisting the state allows monitoring to resume after application restarts without processing the entire log again.

On the first execution, the application initializes its state at the current end of the log file. Existing historical entries are therefore not processed as new real-time events.

### Log rotation handling

The monitoring component uses inode information to detect log rotation.

When the inode changes:

- The application checks whether the previous log file is available as `.1`.
- If its inode matches the previously monitored file, the remaining unread entries are processed.
- Monitoring then continues from the beginning of the new log file.

The application also detects log truncation by comparing the current file size with the previously stored offset.

---

## 10. Daily Reporting

The `report` command analyzes the previous 24 hours of SSH activity.

### Log sources

The reporting component reads:

```text
/var/log/auth.log
/var/log/auth.log.1
/var/log/auth.log.2.gz
```

The paths are derived from the configured `LOG_FILE`.

The rotated `.2.gz` file is decompressed automatically using Python's `gzip` module.

### Threshold detection

The application aggregates authentication and connection events by source IP.

An IP is flagged when:

```python
failed_conn >= THRESHOLD
```

The threshold applies to failed connections, not individual failed authentication attempts.

This includes connections that terminate during the pre-authentication phase.

### Report contents

The generated report contains:

**Summary:**

- Reporting period.
- Number of IP addresses exceeding the threshold.
- Source IP addresses.
- Associated countries, when available.
- Number of failed connections per flagged IP.

**Detailed report:**

- Individual IP addresses.
- GeoIP country.
- Allow-list status.
- Total failed connections.
- Total authentication attempts.
- Accepted, denied, and partial authentication counts.
- Invalid username attempts.
- Connections blocked by SSH policy.
- Pre-authentication disconnects.
- Authentication methods.
- Attempted usernames.

The detailed report also includes aggregated statistics across all IP addresses.

### Understanding report metrics

| Metric              | Meaning                                                                                 |
| ------------------- | --------------------------------------------------------------------------------------- |
| Failed connections  | Observed connections without a corresponding successful authentication event.           |
| Auth attempts       | Sum of accepted and denied authentication attempts.                                     |
| Accepted            | Successful authentication events.                                                       |
| Denied              | Failed authentication events.                                                           |
| Partial             | Partially completed authentication events.                                              |
| Invalid user        | Attempts involving invalid usernames.                                                   |
| Blocked by policy   | Connections rejected by SSH access policy.                                              |
| Preauth disconnects | Pre-authentication connections without a corresponding successful authentication event. |

**Note:** Authentication events and connection events are different measurements. A single connection can generate multiple authentication events but is generally counted only once in the connection-level statistics.

### Discord delivery

The summary is sent as a Discord message.

The detailed report is attached as a text file named:

```text
ssh_report.txt
```

If no IP reaches the configured threshold, no report is sent.

---

## 11. GeoIP Integration

The application optionally uses the public `ip-api.com` service to associate public IP addresses with countries.

The lookup is performed using:

```text
http://ip-api.com/batch
```

Only globally routable addresses are submitted.

Private and local addresses are identified as:

```text
private/local
```

### Batch processing

The API accepts batches of up to 100 IP addresses.

The script processes larger lists in multiple batches and observes the API's rate-limit response headers.

If GeoIP is disabled:

```ini
GEOIP=false
```

Country information is omitted for public addresses.

**Privacy consideration:** Public IP addresses are transmitted to an external GeoIP provider when this feature is enabled. The API connection uses HTTP rather than HTTPS, so the lookup is not encrypted in transit.

GeoIP information should be treated as contextual information rather than definitive attribution of an attacker.

---

## 12. Discord Integration and Error Handling

Discord notifications are delivered using HTTP POST requests.

The application supports two message types:

- Standard JSON webhook messages.
- Multipart requests containing a message and a text-file attachment.

### Retry mechanism

Failed requests are retried up to three times.

| Condition                        | Behavior                                                                   |
| -------------------------------- | -------------------------------------------------------------------------- |
| Successful HTTP response         | Message considered delivered.                                              |
| HTTP 429                         | Waits according to Discord's `retry_after` response, capped at 60 seconds. |
| Other unsuccessful HTTP response | Logs the HTTP status code and retries.                                     |
| Network/request exception        | Logs the exception type and retries.                                       |

For general failures, the retry delay follows exponential backoff:

```python
time.sleep(2 ** attempt)
```

The application intentionally avoids printing complete request exception messages because they could contain the sensitive webhook URL.

### Pending alert delivery

Real-time alerts are stored in a persistent queue.

If Discord delivery fails, the alert remains queued and the application attempts delivery again during subsequent monitoring iterations.

Successfully delivered alerts are removed from the queue and the updated state is saved.

---

## 13. Command-Line Interface

The application provides three commands.

### Watch

Starts continuous real-time monitoring.

```bash
sudo -u sshmon python3 /opt/ssh-monitor/ssh_monitor.py watch
```

The process runs indefinitely until terminated.

### Report

Generates and sends a report covering the previous 24 hours.

```bash
sudo -u sshmon python3 /opt/ssh-monitor/ssh_monitor.py report
```

### Report dry-run

Generates the report without sending it to Discord.

```bash
sudo -u sshmon python3 /opt/ssh-monitor/ssh_monitor.py report --dry-run
```

The output is printed directly to the terminal, allowing the report to be inspected before enabling automated delivery.

### Test

Sends a test message to the configured Discord webhook.

```bash
sudo -u sshmon python3 /opt/ssh-monitor/ssh_monitor.py test
```

Example notification:

```text
✅ SSH monitor test from `Production-VPS`
```

### Command reference

| Command            | Description                                       |
| ------------------ | ------------------------------------------------- |
| `watch`            | Start real-time SSH monitoring.                   |
| `report`           | Generate and send the daily report.               |
| `report --dry-run` | Generate and print the report without sending it. |
| `test`             | Test Discord webhook connectivity.                |

---

## 14. Security Considerations and Limitations

The application is designed as a detection and alerting mechanism, not an intrusion prevention system.

### Security considerations

- Protect the Discord webhook URL as a secret.
- Restrict access to the `.env` configuration file.
- Ensure the monitoring process has sufficient permissions to read the SSH authentication log.
- Protect `state.json` against unauthorized modification.
- Review allow-list entries regularly.
- Treat GeoIP results as approximate information.
- Ensure Discord notifications are delivered to an appropriately restricted channel.

### Known limitations

**1. No automatic remediation**

The application does not block IP addresses, modify firewall rules, or terminate SSH sessions.

**2. Detection depends on SSH log availability**

Only events recognized by the configured log parser are processed.

**3. Connection identification**

Connection aggregation relies on source IP addresses and source ports. It does not use a unique SSH connection identifier. Source-port reuse during the reporting period can therefore affect aggregation accuracy.

Events without an identifiable source port are counted individually.

**4. Log rotation support**

The real-time watcher checks the previous `.1` log during rotation. The daily report additionally reads `.2.gz`. More complex rotation scenarios are not explicitly handled.

**5. First-run behavior**

The watcher skips historical entries when initializing its state. This prevents old successful logins from generating alerts immediately after installation.

**6. GeoIP accuracy**

Country identification does not establish the identity or physical location of an attacker.

**7. Reporting scope**

The daily report uses the current log and two rotated files. If older entries have already been rotated beyond these files, they will not be included.

**8. No authentication anomaly correlation**

The application does not correlate events across multiple servers or identify attack patterns using advanced behavioral analysis.

---

## 15. Operational Usage

A typical deployment consists of two independently running processes.

| Process            | Responsibility                                                      |
| ------------------ | ------------------------------------------------------------------- |
| Real-time watcher  | Continuously monitors SSH authentication and sends critical alerts. |
| Scheduled reporter | Periodically generates authentication and connection statistics.    |

The watcher should run as a persistent service to ensure continuous monitoring.

Both processes should use the same configuration. The watcher additionally requires access to its persistent state file.

---

## 16. Summary

The SSH Authentication Log Monitor provides lightweight SSH security monitoring through log analysis and Discord notifications.

Its detection capabilities combine two complementary approaches:

- Real-time identification of successful SSH logins originating from untrusted IP addresses.
- Historical analysis of failed connections, including authentication failures and pre-authentication disconnects.

By grouping related log entries using source IP addresses and ports, the reporting component provides a more meaningful representation of connection activity than a simple failed-login counter.

The combination of real-time detection, IP allow-listing, connection-level aggregation, persistent state management, and historical reporting provides a basic security monitoring layer suitable for a small Linux server or VPS.

The application is intended to complement existing security controls rather than replace them.
