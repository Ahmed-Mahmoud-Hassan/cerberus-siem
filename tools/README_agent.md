# Cerberus agent

`cerberus_agent.py` sends logs from another machine to a Cerberus SIEM remote listener over HTTPS.
It is one file that needs only the Python standard library (3.9 or newer). It reads **Linux text
logs** (`/var/log/auth.log`, `/var/log/syslog`, ...) and, with `pywin32` installed, **Windows
event-log channels**. It does not import anything from the Cerberus source tree, and it is not
part of the Cerberus `.exe`. Copy the file to each machine you want to monitor.

## 1. Prepare the listener (on the Cerberus machine)

1. Open **Settings → Collection & Remote Agent → Remote Listener**.
2. Set **Bind Address**:
   - `127.0.0.1` accepts only agents on the same machine.
   - This machine's LAN address, or `0.0.0.0`, accepts other machines. Cerberus asks you to confirm.
3. Choose a certificate and its private key. To test, **Create Self-Signed Certificate** writes
   `certs/listener.crt` and `certs/listener.key`.
   Without that button, run OpenSSL:

   ```
   openssl req -x509 -newkey rsa:2048 -sha256 -days 825 -nodes -keyout listener.key -out listener.crt \
     -subj "/CN=cerberus-listener" -addext "subjectAltName=DNS:localhost,IP:127.0.0.1,IP:<LAN address>"
   ```

   The certificate must name the address the agents connect to.
4. Click **Generate Token** and copy the token. It is shown only once.
5. Click **Start Listener**. On Windows, allow the port (8443 by default) in the firewall for
   your agents only.

## 2. Run the agent (on the monitored machine)

Copy `cerberus_agent.py` and `listener.crt` to the monitored machine. Save the token in a file
that only the agent's account can read.

```bash
# Linux (reading auth.log usually needs root or the adm group)
sudo python3 cerberus_agent.py --url https://10.0.0.5:8443/api/v1/logs \
  --token-file /etc/cerberus/token --cafile /etc/cerberus/listener.crt \
  --syslog /var/log/auth.log --syslog /var/log/syslog --state /var/lib/cerberus-agent.json
```

```bat
:: Windows (py -m pip install pywin32; the Security channel needs an elevated prompt)
py cerberus_agent.py --url https://10.0.0.5:8443/api/v1/logs ^
  --token-file C:\cerberus\token.txt --cafile C:\cerberus\listener.crt ^
  --windows Security --windows System --state C:\cerberus\agent-state.json
```

Check the connection first: `--self-test` checks the token and sends one test event. The event
appears in Log Explorer under **Ingest: Remote Agents**.

| Option | Meaning |
| --- | --- |
| `--url` | Listener endpoint (`https://host:port/api/v1/logs`) |
| `--token-file` / `--token` / `CERBERUS_AGENT_TOKEN` | Agent token. Prefer the file: a token on the command line can be seen by other users. |
| `--cafile` | Certificate to trust (needed for a self-signed listener) |
| `--syslog PATH` | Text log to follow (repeatable). Follows rotation. |
| `--windows CHANNEL` | Event-log channel to forward (repeatable). Needs pywin32. |
| `--from-start` | Also send what is already in the file or channel |
| `--state FILE` | Remember offsets and record IDs, so a restart neither resends nor skips |
| `--once` | Read and send once, then exit (for cron or Task Scheduler) |
| `--interval` | Seconds between reads (default 2) |

## How delivery works

- Events go in batches of up to 500 (under 1 MiB).
- The listener accepts or refuses each batch as a whole:
  - **202** accepted;
  - **400** one event is invalid. The agent drops that event and resends the rest.
  - **401** wrong token. The agent stops.
  - **503** the SIEM is busy. The agent retries with a growing back-off of up to 60 s.
- While the listener can't be reached, up to 20,000 events wait in memory. After that, the
  oldest are dropped, and the agent logs a warning.
- With `--state`, offsets are saved only after the events were delivered.

## Event format (for your own senders)

`POST /api/v1/logs` with `Authorization: Bearer <token>` takes one object, an array, or
`{"events": [...]}`. Each event takes one of these forms:

- A Windows-style record: `EventID`, `SystemTime`, `Channel`, `Provider`, `Computer` and
  `EventData` (an object). This is what the agent sends.
- A Linux syslog line: `{"timestamp": ..., "os_source": "Linux", "raw": "<the line>"}`.
- A normalized event:
  - required: `timestamp` (ISO 8601 or epoch), `os_source` (`Windows` or `Linux`), and
    `summary` or `message`;
  - optional: `severity`, `category`, `host`, `user`, `src_ip`, `dst_ip`, `pid`, `process`,
    `file_path`, `command_line`, `event_id`.

Any other `os_source` is refused with 400.
