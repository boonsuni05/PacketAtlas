# PacketAtlas v0.1

A developer sees a request slow down between two test runs. Did the extra time appear while resolving the hostname or while opening the TCP connection? PacketAtlas compares saved captures and prints the exact frame numbers for each measurement.

In the bundled scenario, DNS increases by **380 ms** and the full TCP handshake increases by **2 ms**. Open either capture in Wireshark and filter with `frame.number == 2` to inspect the response that ends the DNS measurement.

## Quickstart

Install Go 1.22 or newer and Wireshark's TShark. Put `tshark` on PATH or use the standard Windows Wireshark installation. Run these commands from the repository root. Reading saved captures requires no capture privileges.

```powershell
go build -o packetatlas.exe .
.\packetatlas.exe compare --baseline fixtures/baseline.pcap --candidate fixtures/candidate.pcap
.\packetatlas.exe compare --baseline fixtures/baseline.pcap --candidate fixtures/candidate.pcap --html report.html --json > comparison.json
```

On Linux or macOS, build with `go build -o packetatlas .` and invoke `./packetatlas`. Use a UTF-8 shell when redirecting JSON. Open the HTML file directly in a browser. Its summary links jump to the exchange groups, and the packet details expand offline. Capture labels use Go's contextual HTML escaping.

### Terminal demo

```text
Baseline  fixtures/baseline.pcap
Candidate fixtures/candidate.pcap

DNS  api.example.test type=1 class=0x0001  [matched]  delta +380 ms
  baseline   20 ms [#1 query, #2 response]
  candidate  400 ms [#1 query, #2 response]

TCP  192.0.2.53:443  [matched]  delta +2 ms
  baseline   30 ms [#3 SYN, #4 SYN-ACK, #5 ACK]
  candidate  32 ms [#3 SYN, #4 SYN-ACK, #5 ACK]

DNS accounts for most of the measured increase in these two exchanges.
```

## From capture to evidence

```mermaid
flowchart LR
  B[Baseline capture] --> T1[TShark fields]
  C[Candidate capture] --> T2[TShark fields]
  T1 --> B1[Baseline exchanges]
  T2 --> C1[Candidate exchanges]
  B1 --> M[Group by stable key]
  C1 --> M
  M --> R[Comparison result]
  R --> Terminal
  R --> JSON
  R --> HTML
```

1. **Decode.** `internal/decode` starts TShark directly with `-n -r` and a field list. Each capture gets its own process. Frame numbers refer to the original file, including frames excluded by the display filter.
2. **Reconstruct.** `internal/atlas` processes frames in file order. For DNS it uses the client and resolver IPv4 endpoints, UDP ports, transaction ID, question, type and class. The interval runs from the first query to the first matching response. Identical pending queries and repeated responses are retained as evidence. If the full transaction key reappears after completion, PacketAtlas records the possible new attempt and withholds its duration because a delayed duplicate could look identical.
3. **Validate the handshake.** Within a TShark TCP stream, track endpoint direction and raw sequence numbers. A SYN-ACK must acknowledge the client's initial sequence plus one. The completing ACK must carry the client's next sequence and acknowledge the server's initial sequence plus one. The interval spans the original SYN to that ACK. Repeated SYNs and SYN-ACKs keep their frame numbers and preserve the start. A reset or close before completion leaves a partial exchange.
4. **Match across captures.** DNS uses the case-normalized question name, type and class. TCP uses the server IPv4 address and port. Each key needs exactly one complete exchange on each side for a delta. More than one choice on either side with a counterpart is **ambiguous**, even if file order looks convincing. A missing side is **unmatched**. Each partial exchange lists its missing or conflicting evidence, including inside ambiguous groups. Ports belonging to the client, DNS IDs, TCP stream numbers and absolute timestamps play no part in cross-capture pairing.
5. **Report.** Terminal, JSON and HTML consume the same result. Each exchange carries its local packet evidence. A group's signed delta is candidate minus baseline in milliseconds. JSON uses `null` for unavailable timings. The attribution sentence requires exactly one matched DNS group and one matched TCP group.

## Reproduce and verify

```sh
python fixtures/generate.py
git diff --exit-code -- fixtures
go vet ./...
go test -v ./...
docker build -t packetatlas:0.1 .
docker run --rm --network none packetatlas:0.1
```

The generator uses Python's standard library and writes deterministic Ethernet/IPv4 PCAPs. The hand-authored oracle in [fixtures/expected.json](fixtures/expected.json) supplies the main test's durations, deltas and ordered packet numbers independently of the generator and reconstruction code. Both captures run the same scripted transaction with different epochs, ports, DNS IDs and initial TCP sequence numbers.

| Candidate fixture | What to look for against baseline |
| --- | --- |
| `candidate.pcap` | DNS +380 ms, TCP +2 ms |
| `unchanged.pcap` | Both deltas zero despite changed capture-local values |
| `retries.pcap` | DNS #1 and #2 are one query attempt answered at #3. TCP #4 and #5 are repeated SYNs. #6 is the SYN-ACK. The final ACK is missing. |
| `ambiguous.pcap` | Two complete candidates for each baseline key. All four candidates remain inspectable. |

Real-decoder tests exercise the CLI with all five captures, convert one to PCAPNG using Wireshark's `editcap`, and check invalid and empty files. Set `PACKETATLAS_REQUIRE_TSHARK=1` to make a missing decoder fail the suite. GitHub Actions sets this flag, checks fixture regeneration, runs vet and tests, and runs the Docker demo with networking disabled. The hosted workflow awaits publication.

### Runtime measurement

The Windows CLI and the Docker demo both produced the sample timings and packet references above. The container ran on Docker Engine 29.10.1 under WSL with `--network none`.

One warm invocation of the prebuilt Windows CLI took **1.246 s** wall time for two 434-byte captures (five frames each, 868 bytes total). This includes two TShark process launches and text rendering. The test machine ran Windows 11 Home x86-64 on an Intel Core i5-12450H with 16 GB RAM, Go 1.27.4 and TShark 4.6.9. Reproduce in PowerShell after one warm-up run:

```powershell
(Measure-Command { .\packetatlas.exe compare --baseline fixtures/baseline.pcap --candidate fixtures/candidate.pcap | Out-Null }).TotalMilliseconds
```

## Interpretation and limits

- Measurements describe elapsed time at the capture point. DNS time includes transport and resolver processing. A TCP duration includes observed retransmission delays. Neither figure identifies a particular host as the cause or measures TLS, application processing, or the full request.
- v0.1 handles single-question IPv4 UDP DNS and ordinary IPv4 TCP three-way handshakes in saved PCAP and PCAPNG files. A lone ACK in midstream traffic cannot identify a handshake. TCP Fast Open, simultaneous opens, tunnel disambiguation, multi-interface clock reconciliation, and DNS responses that omit the question are outside scope.
- Packet loss, reordering, overlapping retries with identical DNS keys, and port or ID reuse can limit what one observation point establishes. A changed server address yields separate unmatched TCP endpoints. The DNS key can group requests to different resolvers. Review the endpoint and packet evidence when interpreting that comparison.
- Memory grows with observed exchanges and retained evidence. No live capture, packet replay, decryption, web server, or remote lookup is part of the comparison.
