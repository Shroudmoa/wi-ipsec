# wi-ipsec

![Rust](https://img.shields.io/badge/Rust-1.85%2B-000?style=flat-square&logo=rust&logoColor=white)
![TUI](https://img.shields.io/badge/TUI-ratatui-2ea44f?style=flat-square)
![IPsec](https://img.shields.io/badge/IPsec-IKEv2%20%2F%20ESP-0a7ea4?style=flat-square)
![Mode](https://img.shields.io/badge/data-example--driven-6f42c1?style=flat-square)

Minimal terminal dashboard for learning **IPsec/IKEv2** by doing/seeing — practical, example-driven, no live packet capture.

## Run

```bash
cd wi-ipsec
cargo run
```

## Panels

- **Flow** — IKEv2/ESP walkthroughs with real config + payload field examples
- **Packet Lab** — embedded hex samples decoded by `ipsec-parser` (header/payload tree + packet map)
- **SA / State** — interactive IKE lifecycle (what keys/SAs exist, what’s encrypted, why)
- **Config Match** — strongSwan vs Libreswan side-by-side + must-match checklist
- **Failure Lab** — real break cases (NO_PROPOSAL_CHOSEN, AUTH_FAILED, TS_UNACCEPTABLE...) + logs/fixes

## Controls

- `Tab` / `1-9` — switch panel focus
- `n` / `p` (or arrows) — step / next-prev sample
- `[` / `]` — scenario/case
- `q` — quit

> Example data: `assets/ipsec_examples.toml` (extendable). Decoder uses embedded synthetic samples.
