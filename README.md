# PacketAtlas v0.1

Same request, two runs, and the second one feels slower. Was it DNS or the TCP handshake? Drop both captures into PacketAtlas to see where the extra time went. Click a timing to see the exact packets behind it.

## Try it

You'll need Go 1.22+ and Wireshark's TShark. From the repo root on Windows, run:

```powershell
go build -o packetatlas.exe .
.\packetatlas.exe ui
```

Open [the local app](http://127.0.0.1:8765/). The slowdown demo is already loaded. Click **DNS lookup** to see what changed, then try **Ambiguous pairing** in the sidebar to see what happens when two exchanges look equally likely. To use your own files, pick a baseline and a candidate and hit **Compare**. Both files stay on your machine.

Prefer the terminal? Run the same demo there:

```powershell
.\packetatlas.exe compare --baseline fixtures/baseline.pcap --candidate fixtures/candidate.pcap
```

Add `--html report.html` for an offline report or `--json` for machine-readable output. On Linux or macOS, build with `go build -o packetatlas .` and run `./packetatlas`.

## What the demo shows

| Exchange | Baseline | Candidate | Extra time |
| --- | --- | --- | --- |
| DNS lookup | 20 ms (#1 → #2) | 400 ms (#1 → #2) | +380 ms |
| TCP handshake | 30 ms (#3 → #4 → #5) | 32 ms (#3 → #4 → #5) | +2 ms |

DNS accounts for 380 of the extra 382 ms. To check it yourself, open either capture in Wireshark. Packet #1 asks for `api.example.test` and #2 answers. For TCP, #3 is the first SYN, #4 is the SYN-ACK, and #5 is the ACK that finishes the handshake.

## How matching works

```mermaid
flowchart LR
  A[Saved captures] --> B[TShark]
  B --> C[Rebuild exchanges per capture]
  C --> D[Match across captures]
  D --> E[UI / CLI / JSON / HTML]
```

Retries keep their packet numbers and the clock starts at the first attempt. Across captures, DNS matches by question name, type, and class. TCP matches by server IP and port. Client ports, transaction IDs, and timestamps can all change between runs.

PacketAtlas gives you a delta when there's one complete exchange on each side. Multiple plausible pairings show up as **ambiguous**, a missing counterpart as **unmatched**, and a missing query, reply, or handshake step as **incomplete**.

v0.1 reads saved PCAP and PCAPNG files with single-question IPv4 UDP DNS or ordinary IPv4 TCP handshakes. These timings cover what happened at the capture point. TLS and application response time are outside that window.

## Reproduce the demo

```sh
python fixtures/generate.py
go test ./...
docker build -t packetatlas:0.1 .
docker run --rm --network none packetatlas:0.1
```

The [expected timings and packet numbers](fixtures/expected.json) are hand-written so you can check the results independently. Local tests and the offline Docker demo passed. The hosted GitHub Actions run is still pending.

One warm CLI run took **1.246 s** for two 434-byte captures, including both TShark launches. That was on Windows 11 with an i5-12450H, Go 1.27.4, and TShark 4.6.9. To repeat it, run the terminal demo once, then time the same command with PowerShell's `Measure-Command`.
