# Python Honeypot Toolkit

A small, educational honeypot project made of three scripts:

| File | Role |
|------|------|
| `honeypot.py` | Listens on fake FTP, SSH, HTTP and HTTPS ports, sends believable banners, and logs everything clients send |
| `simulator.py` | Generates fake attacker traffic (port scans, brute-force attempts) so you can test the honeypot |
| `log_analyzer.py` | Reads the honeypot's logs and prints a report on attackers, ports, timing, and payloads |

The honeypot does not run real services. It only pretends to, records what visitors send, and replies with a generic error message.

## How it fits together

```
 simulator.py ──(fake attacks)──▶ honeypot.py ──(writes)──▶ honeypot_logs/honeypot_YYYYMMDD.json
                                                                        │
                                                                        ▼
                                                               log_analyzer.py ──▶ report
```

## Requirements

- Python 3.7+ (3.7 is needed for `datetime.fromisoformat`)
- No third-party packages, only the standard library

## Quick start

### 1. Run the honeypot

```bash
python honeypot.py
```

By default it listens on `0.0.0.0` on ports **21, 22, 80, 443**. You'll see one `[*] Listening on ...` line per port. Press `Ctrl+C` to stop.

> **Ports below 1024 usually need elevated privileges** on Linux and macOS (`sudo python honeypot.py`, or use the venv interpreter explicitly: `sudo ./venv/bin/python honeypot.py`). If a port is already in use, for example by a real SSH server on 22, that listener will fail with an error while the others keep running. To avoid both problems, edit the `ports` list (e.g. `[2121, 2222, 8080, 8443]`) while testing.

### 2. Generate test traffic

In a second terminal:

```bash
python simulator.py --target 127.0.0.1 --intensity low --duration 60
```

| Option | Default | Description |
|--------|---------|-------------|
| `--target` | `127.0.0.1` | IP address to send simulated traffic to |
| `--intensity` | `medium` | `low`, `medium`, or `high`. Controls thread count and delay between actions |
| `--duration` | `300` | How long to run, in seconds |

The simulator randomly picks between a port scan, an FTP brute-force run, an SSH brute-force run, and a single HTTP connection.

### 3. Analyze the logs

`log_analyzer.py` defines the function `analyze_logs()` but has no command-line entry point. Either add this to the bottom of the file:

```python
if __name__ == "__main__":
    import sys
    analyze_logs(sys.argv[1])
```

and run:

```bash
python log_analyzer.py honeypot_logs/honeypot_20260101.json
```

or call it directly:

```bash
python -c "from log_analyzer import analyze_logs; analyze_logs('honeypot_logs/honeypot_20260101.json')"
```

Replace the date with the one in your log filename.

## Log format

Logs go to `honeypot_logs/honeypot_YYYYMMDD.json`, one file per day. Despite the `.json` extension, the file is **JSON Lines**: one JSON object per line.

```json
{"timestamp": "2026-01-01T14:32:10.123456", "remote_ip": "203.0.113.5", "port": 21, "data": "USER admin\r\n"}
```

| Field | Description |
|-------|-------------|
| `timestamp` | When the data was received (local time, ISO 8601) |
| `remote_ip` | The client's IP address |
| `port` | The honeypot port that received the data |
| `data` | The data the client sent, decoded as UTF-8 (invalid bytes dropped) |

Only data sent by the client is logged. A connection that connects and sends nothing leaves no log entry.

## What the analyzer reports

1. **Top 10 most active IPs**: attempt count, active duration, unique ports targeted, unique payloads
2. **Port targeting**: attempts, unique attackers, and unique payloads per port
3. **Hourly distribution**: attacks per hour of the day
4. **Sophistication score**: a simple heuristic: `0.4 × unique ports + 0.6 × unique payloads`
5. **Top 10 payloads**: the most frequently seen payloads (truncated to 50 characters)

## Emulated services

| Port | Banner sent on connect |
|------|------------------------|
| 21 | `220 FTP server ready` |
| 22 | `SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.1` |
| 80 | `HTTP/1.1 200 OK` with an Apache 2.4.41 (Ubuntu) header |
| 443 | Same as 80 (plain text, no real TLS) |

After the banner, every message the client sends gets logged and answered with `Command not recognized.`

## Known limitations

- **No real protocol emulation.** The honeypot doesn't handle authentication, TLS, or real SSH key exchange. Real SSH or HTTPS clients will fail the handshake, though anything they send is still captured.
- **Simulator ports don't all match.** The simulator also probes ports 23, 25, 3306, and 5432, which the honeypot doesn't listen on, so those show "connection refused".
- **Local testing shows one attacker.** Simulated traffic from the same machine always comes from `127.0.0.1`, so the per-IP analysis will show a single IP.
- **Brute-force runs are long.** The simulator tries every username/password combination (over 2,000 connections per run) with small delays, so a single run can take several minutes.
- **No log rotation or size limits.** A busy honeypot can fill the disk.
- **Unused analyzer field.** `session_count` is tracked but never updated, and the sophistication score is a rough heuristic, not a real threat assessment.

## Safety and legal notes

- **Do not run the honeypot on a machine that holds real data or services.** Run it in a VM, container, or isolated network segment, and don't reuse real credentials anywhere near it.
- Anything attackers send is stored in plain text, and it may include malicious content or other people's credentials. Treat the log files as sensitive.
- Check that running a honeypot on your network is allowed by your ISP, employer, or hosting provider.
- **Only point `simulator.py` at systems you own or have written permission to test.** By default it targets `127.0.0.1`, which is safe.

## Project layout

```
.
├── honeypot.py
├── simulator.py
├── log_analyzer.py
├── honeypot_logs/          # created automatically on first run
│   └── honeypot_YYYYMMDD.json
└── README.md
```

## Ideas for next steps

- Add a command-line entry point to the analyzer
- Make ports and bind address configurable via `argparse`
- Log connection events (not just payloads), including empty connections
- Add IP geolocation or reputation lookups to the report
- Export analysis results to JSON or CSV
- Add log rotation