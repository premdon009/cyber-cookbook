# Wireshark

**What:** capture and dissect network traffic packet-by-packet · **Team:** both · **Platforms:** Linux / Windows / macOS · **Docs:** <https://www.wireshark.org/docs/> · **Licence:** free, open source (GPLv2)

## When to reach for it
- You need ground truth about what actually crossed the wire.
- You are triaging a PCAP from an IDS alert or a malware sandbox.

## Core commands
```text
# Display filters (not capture filters)
http.request and ip.addr == 10.0.0.5
tls.handshake.extensions_server_name contains "example"   # SNI
dns.qry.name.len > 50                                      # long names -> tunnelling
tcp.flags.syn == 1 and tcp.flags.ack == 0                 # bare SYNs -> scan
# CLI sibling
tshark -r capture.pcap -Y "http.request" -T fields -e http.host -e http.request.uri
```

## Output: how to read it
Follow a TCP/TLS stream (right-click → Follow) to reassemble a conversation. Statistics →
Conversations ranks talkers; Expert Info surfaces retransmits and resets.

## Detection / footprint
Analysis tool, offline on a PCAP. Live capture needs a tap/SPAN or `NIC` promiscuous mode — which itself is observable on a host.

## Gotchas
- **Display** filters (post-capture) differ from **capture** (BPF) filters — don't mix syntax.
- TLS payloads need the session keys (`SSLKEYLOGFILE`) to decrypt; you see SNI/cert, not content.

See the recipe: [Packet analysis](../00-foundations/packet-analysis.md).
