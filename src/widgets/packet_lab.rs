//! Packet Lab: decode embedded IKEv2 sample bytes with ipsec-parser.

use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Wrap};

use crate::frame::Binding;
use crate::panel::{KeyOutcome, Panel, RenderContext};

struct Sample {
    name: &'static str,
    note: &'static str,
    hex: &'static str,
}

const SAMPLES: &[Sample] = &[
    Sample {
        name: "IKE_SA_INIT request (synthetic)",
        note: "Initiator SPI set, responder SPI zero. Contains Nonce + VendorID payloads.",
        hex: "1122334455667788 0000000000000000 28202208 00000000 00000044 2b000018 6578616d706c65206e6f6e636520313233343536 00000010 77692d69707365632d6c6162",
    },
    Sample {
        name: "IKE_SA_INIT response (synthetic)",
        note: "Responder SPI set, Response flag set. Contains a Nonce payload.",
        hex: "1122334455667788 aabbccddeeff0011 28202220 00000000 00000034 00000018 726573706f6e646572206e6f6e63652031323334",
    },
    Sample {
        name: "IKE_AUTH request (synthetic, encrypted SK)",
        note: "IKE_AUTH is encrypted (SK payload). Parser shows Encrypted content (undecrypted by design).",
        hex: "1122334455667788 aabbccddeeff0011 2e202308 00000001 00000040 00000024 00112233445566778899aabbccddeeff 00112233445566778899aabbccddeeff",
    },
    Sample {
        name: "INFORMATIONAL response (synthetic, encrypted SK)",
        note: "INFORMATIONAL (DPD/DELETE/keepalive) is usually encrypted; here shown as SK payload.",
        hex: "1122334455667788 aabbccddeeff0011 2e202520 00000002 00000040 00000024 a0a1a2a3a4a5a6a7a8a9aaabacadaeaf b0b1b2b3b4b5b6b7b8b9babbbcbdbebf",
    },
];

#[derive(Debug)]
pub struct PacketLabPanel {
    idx: usize,
}

impl PacketLabPanel {
    pub fn new(_config: crate::config::PacketLabConfig) -> Self {
        Self { idx: 0 }
    }

    fn bytes(&self) -> Vec<u8> {
        let hex: String = SAMPLES[self.idx].hex.chars().filter(|c| !c.is_whitespace()).collect();
        let mut out = Vec::new();
        let mut i = 0;
        let b = hex.as_bytes();
        while i + 1 < b.len() {
            if let (Some(h), Some(l)) = (val(b[i]), val(b[i + 1])) {
                out.push((h << 4) | l);
            }
            i += 2;
        }
        out
    }
}

fn val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn push_kv(lines: &mut Vec<Line<'static>>, k: &str, v: String, theme: &crate::theme::Theme) {
    lines.push(Line::from(vec![
        Span::styled(format!("{k}: "), Style::default().fg(theme.muted)),
        Span::styled(v, Style::default().fg(theme.text)),
    ]));
}

fn code(lines: &mut Vec<Line<'static>>, s: impl Into<String>, theme: &crate::theme::Theme) {
    lines.push(Line::from(Span::styled(format!("    {}", s.into()), Style::default().fg(theme.text))));
}

impl Panel for PacketLabPanel {
    fn title(&self) -> String { "Packet Lab".to_string() }
    fn counter(&self) -> Option<String> { Some(format!("{}/{}", self.idx + 1, SAMPLES.len())) }
    fn bindings(&self) -> &[Binding] {
        const B: &[Binding] = &[
            Binding::primary("]", "next sample"),
            Binding::primary("[", "prev sample"),
        ];
        B
    }
    fn handle_key(&mut self, key: KeyEvent) -> KeyOutcome {
        match key.code {
            KeyCode::Char(']') | KeyCode::Char('j') | KeyCode::Down | KeyCode::Right | KeyCode::Char('n') => {
                self.idx = (self.idx + 1) % SAMPLES.len();
                KeyOutcome::Consumed
            }
            KeyCode::Char('[') | KeyCode::Char('k') | KeyCode::Up | KeyCode::Left | KeyCode::Char('p') => {
                if self.idx == 0 { self.idx = SAMPLES.len() - 1; } else { self.idx -= 1; }
                KeyOutcome::Consumed
            }
            _ => KeyOutcome::Ignored,
        }
    }

    fn render(&mut self, frame: &mut ratatui::Frame, area: Rect, ctx: RenderContext<'_>) {
        let sample = &SAMPLES[self.idx];
        let bytes = self.bytes();
        let chunks = Layout::horizontal([Constraint::Percentage(55), Constraint::Percentage(45)]).split(area);

        // Left: decoded
        let mut lines: Vec<Line<'static>> = Vec::new();
        lines.push(Line::from(vec![
            Span::styled("Sample: ", Style::default().fg(ctx.theme.muted)),
            Span::styled(sample.name, Style::default().fg(ctx.theme.accent).add_modifier(Modifier::BOLD)),
        ]));
        lines.push(Line::from(Span::styled(sample.note, Style::default().fg(ctx.theme.muted))));
        lines.push(Line::from(""));

        match ipsec_parser::parse_ikev2_message(&bytes) {
            Ok((_, (hdr, payloads))) => {
                lines.push(Line::from(Span::styled("IKEv2 Header", Style::default().fg(ctx.theme.label).add_modifier(Modifier::BOLD))));
                push_kv(&mut lines, "  initiator_spi", format!("{:016x}", hdr.init_spi), ctx.theme);
                push_kv(&mut lines, "  responder_spi", format!("{:016x}", hdr.resp_spi), ctx.theme);
                push_kv(&mut lines, "  version", format!("{}.{}", hdr.maj_ver, hdr.min_ver), ctx.theme);
                push_kv(&mut lines, "  exchange", format!("{:?}", hdr.exch_type), ctx.theme);
                push_kv(&mut lines, "  flags", format!("0x{:02x} (I={} R={})", hdr.flags, hdr.flags & 0x08 != 0, hdr.flags & 0x20 != 0), ctx.theme);
                push_kv(&mut lines, "  msg_id", hdr.msg_id.to_string(), ctx.theme);
                push_kv(&mut lines, "  length", hdr.length.to_string(), ctx.theme);
                push_kv(&mut lines, "  next_payload", format!("{:?}", hdr.next_payload), ctx.theme);

                lines.push(Line::from(""));
                lines.push(Line::from(Span::styled("Payloads", Style::default().fg(ctx.theme.label).add_modifier(Modifier::BOLD))));
                match payloads {
                    Ok(list) => {
                        for (i, p) in list.iter().enumerate() {
                            lines.push(Line::from(vec![
                                Span::styled(format!("  [{}] ", i), Style::default().fg(ctx.theme.accent)),
                                Span::styled(format!("{:?}", p.hdr.next_payload_type), Style::default().fg(ctx.theme.title)),
                                Span::styled(format!("  len={}", p.hdr.payload_length), Style::default().fg(ctx.theme.muted)),
                            ]));
                            match &p.content {
                                ipsec_parser::IkeV2PayloadContent::SA(proposals) => {
                                    code(&mut lines, format!("proposals: {}", proposals.len()), ctx.theme);
                                    for prop in proposals {
                                        code(&mut lines, format!("proposal #{} proto={:?} spi_size={} transforms={}", prop.proposal_num, prop.protocol_id, prop.spi_size, prop.num_transforms), ctx.theme);
                                        for t in &prop.transforms {
                                            code(&mut lines, format!("  transform type={:?} id={:?}", t.transform_type, t.transform_id), ctx.theme);
                                        }
                                    }
                                }
                                ipsec_parser::IkeV2PayloadContent::KE(ke) => {
                                    code(&mut lines, format!("DH group: {:?}  key bytes: {}", ke.dh_group, ke.kex_data.len()), ctx.theme);
                                }
                                ipsec_parser::IkeV2PayloadContent::Nonce(n) => {
                                    code(&mut lines, format!("nonce bytes: {}", n.nonce_data.len()), ctx.theme);
                                }
                                ipsec_parser::IkeV2PayloadContent::Notify(n) => {
                                    code(&mut lines, format!("notify: {:?}  proto={:?} spi_size={}", n.notify_type, n.protocol_id, n.spi_size), ctx.theme);
                                    if let Some(data) = n.notify_data { code(&mut lines, format!("  notify_data: {} bytes", data.len()), ctx.theme); }
                                }
                                ipsec_parser::IkeV2PayloadContent::VendorID(v) => {
                                    let as_text = String::from_utf8(v.vendor_id.to_vec()).unwrap_or_else(|_| "<binary>".into());
                                    code(&mut lines, format!("vendor: {} ({} bytes)", as_text, v.vendor_id.len()), ctx.theme);
                                }
                                ipsec_parser::IkeV2PayloadContent::IDi(id) => {
                                    code(&mut lines, format!("IDi type: {:?}  data bytes: {}", id.id_type, id.ident_data.len()), ctx.theme);
                                }
                                ipsec_parser::IkeV2PayloadContent::IDr(id) => {
                                    code(&mut lines, format!("IDr type: {:?}  data bytes: {}", id.id_type, id.ident_data.len()), ctx.theme);
                                }
                                ipsec_parser::IkeV2PayloadContent::TSi(ts) => {
                                    code(&mut lines, format!("TSi selectors: {}", ts.num_ts), ctx.theme);
                                }
                                ipsec_parser::IkeV2PayloadContent::TSr(ts) => {
                                    code(&mut lines, format!("TSr selectors: {}", ts.num_ts), ctx.theme);
                                }
                                ipsec_parser::IkeV2PayloadContent::Encrypted(_) => {
                                    code(&mut lines, "encrypted (SK payload) - contents hidden until decrypted", ctx.theme);
                                }
                                other => {
                                    code(&mut lines, format!("{:?}", other), ctx.theme);
                                }
                            }
                        }
                    }
                    Err(e) => {
                        lines.push(Line::from(Span::styled(format!("  payload parse error: {e:?}"), Style::default().fg(ctx.theme.error))));
                    }
                }
            }
            Err(e) => {
                lines.push(Line::from(Span::styled(format!("Parse error: {e:?}"), Style::default().fg(ctx.theme.error))));
                lines.push(Line::from(Span::styled("Raw bytes are still shown on the right.", Style::default().fg(ctx.theme.muted))));
            }
        }

        let left = Paragraph::new(lines).wrap(Wrap { trim: false }).block(
            Block::default().borders(Borders::ALL).title(" Decoded ").border_style(Style::default().fg(if ctx.focused { ctx.theme.border_focused } else { ctx.theme.border }))
        );
        frame.render_widget(left, chunks[0]);

        // Right: hex + packet map
        let mut right: Vec<Line<'static>> = Vec::new();
        right.push(Line::from(Span::styled("Packet map", Style::default().fg(ctx.theme.label).add_modifier(Modifier::BOLD))));
        code(&mut right, "+---------------- IKEv2 Header (28B) ----------------+", ctx.theme);
        code(&mut right, "| SPIi(8) | SPIr(8) | Np Ver Exch Flags MsgID Len |", ctx.theme);
        code(&mut right, "+---------------- Payload 1 (hdr 4B + body) --------+", ctx.theme);
        code(&mut right, "| Next | Flags | Payload Length | Payload Data ...  |", ctx.theme);
        code(&mut right, "+---------------- Payload N ... --------------------+", ctx.theme);
        right.push(Line::from(""));
        right.push(Line::from(Span::styled("Raw hex (embedded sample)", Style::default().fg(ctx.theme.label).add_modifier(Modifier::BOLD))));
        // show hex in rows of 16 bytes
        for (row, chunk) in bytes.chunks(16).enumerate() {
            let hexs: Vec<String> = chunk.iter().map(|b| format!("{b:02x}")).collect();
            let ascii: String = chunk.iter().map(|b| { let c = *b as char; if c.is_ascii_graphic() || c == ' ' { c } else { '.' } }).collect();
            code(&mut right, format!("{:04x}: {:48}  {}", row * 16, hexs.join(" "), ascii), ctx.theme);
        }
        right.push(Line::from(""));
        right.push(Line::from(Span::styled("Tip: replace/add samples in code to decode more captures.", Style::default().fg(ctx.theme.muted))));

        let rightw = Paragraph::new(right).wrap(Wrap { trim: false }).block(
            Block::default().borders(Borders::ALL).title(" Hex / Map ").border_style(Style::default().fg(if ctx.focused { ctx.theme.border_focused } else { ctx.theme.border }))
        );
        frame.render_widget(rightw, chunks[1]);
    }
}
