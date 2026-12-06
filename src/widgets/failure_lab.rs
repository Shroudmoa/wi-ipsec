//! Failure lab: common IPsec/IKEv2 breakages, symptoms, and fixes.

use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, List, ListItem, Paragraph, Wrap};

use crate::frame::Binding;
use crate::panel::{KeyOutcome, Panel, RenderContext};

struct Case {
    name: &'static str,
    symptom: &'static str,
    cause: &'static str,
    must_match: &'static [&'static str],
    strongswan: &'static [&'static str],
    libreswan: &'static [&'static str],
    fix: &'static [&'static str],
}

const CASES: &[Case] = &[
    Case {
        name: "NO_PROPOSAL_CHOSEN",
        symptom: "IKE_SA_INIT or CHILD_SA negotiation fails; peers can't agree on crypto.",
        cause: "Proposal mismatch (cipher/PRF/DH/ESN) or ESP proposal mismatch.",
        must_match: &["IKE proposal (ENCR/PRF/DH/AEAD)", "ESP/Child proposal (ENCR/INTEG or AEAD, DH/PFS if used)", "IKE version (IKEv2)"],
        strongswan: &["charon: received NO_PROPOSAL_CHOSEN notify", "no matching proposal found, trying alternative config"],
        libreswan: &["NO_PROPOSAL_CHOSEN error", "packet rejected: ... no acceptable proposal / algorithm mismatch"],
        fix: &["Align proposals on both ends (same AEAD/DH/PRF family).", "Start simple: aes256gcm16-prfsha256-ecp256 on both.", "Check IKE vs ESP proposals separately (they differ)."],
    },
    Case {
        name: "INVALID_KE_PAYLOAD (DH group mismatch)",
        symptom: "INIT fails; responder asks for a different DH group.",
        cause: "Initiator proposed KE for group X, responder expects group Y.",
        must_match: &["DH group (e.g. 14 / 19 / 20 / 31)", "KE payload group == negotiated proposal group"],
        strongswan: &["peer didn't accept DH group MODP_2048, it requested ECP_256", "sending INVALID_KE_PAYLOAD notify"],
        libreswan: &["INVALID_KE_PAYLOAD / requesting DH group change", "state transition fails during IKE_SA_INIT"],
        fix: &["Set same DH group on both peers.", "Prefer modern groups: ecp256 (19), ecp384 (20), curve25519 (31) if supported.", "If interoperability issue, allow responder's requested group."],
    },
    Case {
        name: "AUTHENTICATION_FAILED",
        symptom: "IKE_AUTH fails after INIT succeeded.",
        cause: "PSK mismatch, wrong identity, cert trust/signature issue, or EAP credential failure.",
        must_match: &["PSK secret (for the right IDs)", "IDi/IDr as configured/expected", "CA trust + cert validity + key/signature", "EAP method/user/password (road warrior)"],
        strongswan: &["authentication of 'gw-b' with pre-shared key failed", "constraint check failed: identity 'x' required", "EAP method EAP_MSCHAPV2 failed for user"],
        libreswan: &["AUTHENTICATION_FAILED", "FATAL: authby=secret but no secret found / mismatch", "certificate rejected / ID mismatch"],
        fix: &["Verify PSK and IDs map to same secret.", "Check cert CN/SAN matches configured ID; verify CA/expiry/clock.", "For EAP-MSCHAPv2: confirm user/pass and server cert validation on client."],
    },
    Case {
        name: "TS_UNACCEPTABLE",
        symptom: "IKE SA comes up but child/tunnel fails, or only one side installs SA.",
        cause: "Traffic selectors (local/remote subnets/proto/ports) don't match policy.",
        must_match: &["TSi/TSr networks (mirror on peers)", "Protocol/port selectors if narrowed", "Child SA mode/policy (tunnel/pass)"],
        strongswan: &["traffic selectors 10.1.0.0/24 === 10.2.0.0/24 unacceptable", "failed to establish CHILD_SA, keeping IKE_SA"],
        libreswan: &["TS_UNACCEPTABLE", "cannot respond to IPsec SA request because no connection is known"],
        fix: &["Make subnets mirror: A local=10.1.0.0/24 remote=10.2.0.0/24; B local=10.2.0.0/24 remote=10.1.0.0/24.", "Check narrow vs wide TS and overlapping policies.", "Confirm proto/port selectors if used."],
    },
    Case {
        name: "NAT / firewall blocked",
        symptom: "No response, timeout, or works only one way; ESP fails behind NAT.",
        cause: "UDP 500/4500 blocked, ESP protocol blocked without NAT-T, or NAT mapping drops.",
        must_match: &["UDP 500 reachable", "UDP 4500 reachable when NAT detected", "ESP (proto 50) or NAT-T encapsulation allowed"],
        strongswan: &["retransmit ... giving up", "NAT detected, UDP encapsulation required", "DPD timeout / deleting half open IKE_SA"],
        libreswan: &["connection ... timed out", "no IKE msg received / retransmits", "NAT-T enabled but packets dropped by firewall"],
        fix: &["Allow UDP 500 and UDP 4500 both directions.", "If NAT present, ensure NAT-T is active (UDP encap).", "Enable liveness/DPD keepalives for NAT mappings."],
    },
    Case {
        name: "ID / cert validation mismatch",
        symptom: "Cert is presented but peer rejects identity or trust chain.",
        cause: "Configured ID doesn't match cert SAN/CN, wrong CA, expired cert, bad clock.",
        must_match: &["Peer ID == cert SAN/CN policy", "Trusted CA chain", "Valid time window (not before/after)", "Key usage/EKU as required"],
        strongswan: &["no trusted RSA public key found for 'gw-b'", "constraint check failed", "certificate expired / not valid yet"],
        libreswan: &["certificate verification failed", "ID_DER_ASN1_DN does not match expected ID", "CRL/OCSP or trust anchor issue (deployment dependent)"],
        fix: &["Set ID to the cert value (e.g. CN=... or FQDN SAN).", "Install correct CA/intermediate; check expiry and system clock.", "For EAP clients, pin/require server cert validation."],
    },
];

#[derive(Debug)]
pub struct FailureLabPanel { idx: usize }

impl FailureLabPanel {
    pub fn new(_config: crate::config::FailureLabConfig) -> Self { Self { idx: 0 } }
}

fn section(theme: &crate::theme::Theme, title: &str) -> Line<'static> {
    Line::from(Span::styled(title.to_string(), Style::default().fg(theme.label).add_modifier(Modifier::BOLD)))
}
fn bullet(theme: &crate::theme::Theme, sym: &str, color: ratatui::style::Color, text: &str) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("  {sym} "), Style::default().fg(color)),
        Span::styled(text.to_string(), Style::default().fg(theme.text)),
    ])
}
fn code(theme: &crate::theme::Theme, text: &str) -> Line<'static> {
    Line::from(Span::styled(format!("    {text}"), Style::default().fg(theme.text)))
}

impl Panel for FailureLabPanel {
    fn title(&self) -> String { "Failure Lab".to_string() }
    fn counter(&self) -> Option<String> { Some(format!("{}/{}", self.idx + 1, CASES.len())) }
    fn bindings(&self) -> &[Binding] {
        const B: &[Binding] = &[
            Binding::primary("j/]", "next case"),
            Binding::primary("k/[", "prev case"),
        ];
        B
    }
    fn handle_key(&mut self, key: KeyEvent) -> KeyOutcome {
        match key.code {
            KeyCode::Char(']') | KeyCode::Char('j') | KeyCode::Down | KeyCode::Right | KeyCode::Char('n') => { self.idx = (self.idx + 1) % CASES.len(); KeyOutcome::Consumed }
            KeyCode::Char('[') | KeyCode::Char('k') | KeyCode::Up | KeyCode::Left | KeyCode::Char('p') => { if self.idx == 0 { self.idx = CASES.len()-1; } else { self.idx -= 1; } KeyOutcome::Consumed }
            _ => KeyOutcome::Ignored,
        }
    }

    fn render(&mut self, frame: &mut ratatui::Frame, area: Rect, ctx: RenderContext<'_>) {
        let c = &CASES[self.idx];
        let cols = Layout::horizontal([Constraint::Percentage(30), Constraint::Percentage(70)]).split(area);

        let items: Vec<ListItem> = CASES.iter().enumerate().map(|(i, case)| {
            let sel = i == self.idx;
            let style = if sel { Style::default().fg(ctx.theme.accent).add_modifier(Modifier::BOLD) } else { Style::default().fg(ctx.theme.text) };
            let mark = if sel { "▸ " } else { "  " };
            ListItem::new(Line::from(Span::styled(format!("{mark}{}", case.name), style)))
        }).collect();
        let list = List::new(items).block(Block::default().borders(Borders::ALL).title(" Cases ").border_style(Style::default().fg(if ctx.focused { ctx.theme.border_focused } else { ctx.theme.border })));
        frame.render_widget(list, cols[0]);

        let mut lines: Vec<Line<'static>> = Vec::new();
        lines.push(Line::from(Span::styled(c.name, Style::default().fg(ctx.theme.error).add_modifier(Modifier::BOLD))));
        lines.push(Line::from(vec![Span::styled("Symptom: ", Style::default().fg(ctx.theme.muted)), Span::styled(c.symptom, Style::default().fg(ctx.theme.text))]));
        lines.push(Line::from(vec![Span::styled("Cause:   ", Style::default().fg(ctx.theme.muted)), Span::styled(c.cause, Style::default().fg(ctx.theme.text))]));
        lines.push(Line::from(""));
        lines.push(section(ctx.theme, "Must match"));
        for m in c.must_match { lines.push(bullet(ctx.theme, "✓", ctx.theme.success, m)); }
        lines.push(Line::from(""));
        lines.push(section(ctx.theme, "Log clues (strongSwan)"));
        for l in c.strongswan { lines.push(code(ctx.theme, l)); }
        lines.push(Line::from(""));
        lines.push(section(ctx.theme, "Log clues (Libreswan)"));
        for l in c.libreswan { lines.push(code(ctx.theme, l)); }
        lines.push(Line::from(""));
        lines.push(section(ctx.theme, "Fix"));
        for f in c.fix { lines.push(bullet(ctx.theme, "→", ctx.theme.accent, f)); }

        let detail = Paragraph::new(lines).wrap(Wrap { trim: false }).block(Block::default().borders(Borders::ALL).title(" Diagnosis ").border_style(Style::default().fg(if ctx.focused { ctx.theme.border_focused } else { ctx.theme.border })));
        frame.render_widget(detail, cols[1]);
    }
}
