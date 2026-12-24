# bgp-watch

[BGP](https://datatracker.ietf.org/doc/html/rfc4271) has no built-in way to check who owns an address. On 27 June 2024 a Brazilian network announced `1.1.1.1/32`, Cloudflare's public DNS address, and another passed Cloudflare's own routes to a network that should never have had them. Some users lost 1.1.1.1 for hours.

`bgp-watch` reads public BGP data, finds hijacks and leaks of the prefixes you list, and says which network caused them. It is written in Go with no dependencies, and decodes the BGP and MRT formats itself.

I tested it by replaying that incident from the public archives, then a normal half day before it.

## Results

**The incident** (27 June 18:00 to 28 June 03:00 UTC, 5 collectors): 25,076,876 updates in 81 seconds, 0 malformed. It found 10 incidents. [Cloudflare's report](https://blog.cloudflare.com/cloudflare-1111-incident-on-june-27-2024/) gives the times on the left.

| Cloudflare's report (UTC) | bgp-watch, in replay |
|---|---|
| 18:51 AS267613 starts announcing 1.1.1.1/32 | 18:52:57 hijack by AS267613, confirmed by a second network at 18:53:08 |
| 18:52 AS262504 leaks 1.1.1.0/24 | 18:49:02 leak by AS262504, confirmed 18:49:06 |
| 20:03 Cloudflare raises an internal incident | |
| 20:10 leak continues on a new path | 20:11:15 leak on that path, blamed on AS53072 |
| | 21:53:07 second hijack of 1.1.1.1/32, gone at 22:15:53 |
| 02:28 leak resolved | 02:26:53 last leaked route gone |

It also flagged `1.0.0.0/24` and `1.0.0.1/32`, the other half of the same service, within seconds to two minutes.

**A normal period** (26 June, 00:00 to 12:00 UTC): 32,900,257 updates in 128 seconds, 218 relevant announcements, 0 alerts.

**Live** (RIPE's real-time feed, 60 seconds, 24 December 2026): 263,636 updates, 0 malformed, 0 alerts.

**Checking every prefix is too noisy.** With `-all`, which checks all of AS13335's prefixes for leaks, one normal hour gave 120 alerts, and only 14 were seen by a second network. I have not proved each one false, but large networks buy local transit in many countries, and from outside that looks like a leak. So by default it checks only the prefixes you list.

## How it works

```mermaid
flowchart LR
  A[Route Views and RIPE RIS archives] -->|MRT files| M[MRT reader]
  L[RIS Live stream] -->|raw BGP messages| P
  M --> P[BGP parser]
  P --> O{Origin and length<br>match the ROA?}
  O -->|no| H[Hijack]
  O -->|yes| V{Path goes up, across,<br>then only down?}
  C[CAIDA relationships] --> V
  V -->|no| K[Leak]
  H --> I[Incident: opened, confirmed, ended]
  K --> I
```

- **Hijack:** the origin network or prefix length does not match the ROAs in the watch file. This is the same test as RPKI origin validation.
- **Leak:** a normal route goes up from customer to provider, crosses at most one peering link, then goes only down. A route that goes down or across and then up again was passed on by someone who should have kept it ([RFC 7908](https://datatracker.ietf.org/doc/html/rfc7908)). RPKI origin validation cannot see this, because the origin is correct.
- **Incident:** reports of the same problem are grouped. A second network must see it before it is confirmed, and it must be gone for 5 minutes before it ends.

## Run it

You need Go 1.27. The first run downloads a 2 MB relationship file. This example streams 33 MB and stores none of it.

```sh
go run ./cmd/bgp-watch replay -start 2024-06-27T18:45 -end 2024-06-27T19:15
go run ./cmd/bgp-watch live -for 5m
```

To watch another network, copy [watch/cloudflare-dns.json](watch/cloudflare-dns.json) and pass it with `-watch`. The commands for the results above are:

```sh
go run ./cmd/bgp-watch replay -start 2024-06-27T18:00 -end 2024-06-28T03:00 -json results/replay-incident.json
go run ./cmd/bgp-watch replay -start 2024-06-26T00:00 -end 2024-06-26T12:00 -json results/replay-quiet.json
go run ./cmd/bgp-watch replay -all -quiet -start 2024-06-26T00:00 -end 2024-06-26T01:00 -json results/replay-all-prefixes.json
go run ./cmd/bgp-watch live -for 60s -json results/live.json
```

`make check` runs the tests offline. They compare the parser with RIPE's own decoding of 300 real messages, and find the 2024 incident in a small extract of real data. `make fuzz` feeds the parser broken messages.

## Limits

- **I knew the answer.** I chose the five collectors after seeing which ones recorded the hijack. One incident and one quiet half day do not give a detection rate.
- **Replay is not live.** Archive files are published minutes after the fact, so the times show when the evidence existed, not when an alert would have reached someone.
- **It sees only what collectors see.** Most networks drop prefixes longer than /24, so only two of the networks it heard from showed the /32.
- **Blame for leaks can be wrong.** CAIDA infers relationships, and some are missing. The tool then guesses from customer counts and marks the result "likely". For the 20:10 path it blames AS53072, while Cloudflare's report names AS262504.
- **A forged path can pass.** If an attacker puts the real owner at the end of the path and keeps the prefix length, the origin test sees nothing wrong.
- **It only detects.** It sends no pages and changes no routers.
- **The ROAs are typed in** from today's RPKI data. They are not updated automatically, and may differ from those of June 2024.

[bgp-lakehouse](https://github.com/HarishSingaravelan/bgp-lakehouse) takes the same data further: it checks every route, not only a watch list, against the real RPKI records of that day, on Databricks.

Next steps: read ROAs from an RPKI validator, use [ASPA](https://datatracker.ietf.org/doc/draft-ietf-sidrops-aspa-verification/) records instead of guessed relationships, and test on more incidents.

## Data

- [Route Views](https://www.routeviews.org/), University of Oregon, CC BY 4.0. A small extract is in `cmd/bgp-watch/testdata`.
- [RIPE RIS and RIS Live](https://ris.ripe.net/), RIPE NCC. 300 messages are in `internal/bgp/testdata`.
- The CAIDA AS Relationships Dataset, 2024-06-01, https://www.caida.org/catalog/datasets/as-relationships/. It is downloaded when needed and is not in this repository.
