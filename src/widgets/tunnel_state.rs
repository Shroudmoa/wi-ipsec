//! Tunnel/SA state simulator - see what exists at each phase.

use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Wrap};

use crate::frame::Binding;
use crate::panel::{KeyOutcome, Panel, RenderContext};

struct Phase {
    name: &'static str,
    ike: &'static str,
    child: &'static str,
    encrypted: &'static str,
    keys: &'static [&'static str],
    has: &'static [&'static str],
    notes: &'static [&'static str],
}

const PHASES: &[Phase] = &[
    Phase {
        name: "0. Idle / policy match",
        ike: "none",
        child: "none",
        encrypted: "nothing (no tunnel yet)",
        keys: &["(no SAs, no keys)"],
        has: &["Traffic selector/policy matches interesting traffic", "Peer addresses known from config"],
        notes: &["Why: IPsec is policy-driven; matching traffic triggers IKE.", "Praxis: check SPD/policy and routes when nothing happens."],
    },
    Phase {
        name: "1. IKE_SA_INIT sent",
        ike: "INIT in progress",
        child: "none",
        encrypted: "nothing (IKE_SA_INIT is plaintext)",
        keys: &["Ni (nonce, generated)", "KEi (DH private+public, generated)", "Proposals offered (SAi1)"],
        has: &["Initiator SPI chosen", "Responder SPI = 0", "NAT_DETECTION payloads included"],
        notes: &["Why plaintext: keys don't exist yet.", "DH secret not computed until KEr/Nr received."],
    },
    Phase {
        name: "2. IKE_SA_INIT complete",
        ike: "IKE SA key material derived",
        child: "none",
        encrypted: "next messages (IKE_AUTH) will be encrypted/integrity-protected",
        keys: &["SKEYSEED derived from Ni/Nr + DH shared secret", "SK_d (child key derivation)", "SK_ai/SK_ar (IKE integrity)", "SK_ei/SK_er (IKE encryption)", "SK_pi/SK_pr (AUTH proof material)"],
        has: &["Both nonces + both DH shares known", "Selected proposal agreed", "NAT detected? decides UDP encapsulation (4500)"],
        notes: &["Soul of IKE: DH gives shared secret without sending it.", "But identities are NOT authenticated yet."],
    },
    Phase {
        name: "3. IKE_AUTH in progress",
        ike: "authenticating",
        child: "negotiating first Child SA",
        encrypted: "YES (SK_e/SK_a protect IKE_AUTH payloads)",
        keys: &["Using SK_ei/SK_ai to protect request", "AUTH payload proves identity (PSK/cert/EAP)", "TSi/TSr + SAi2 proposed for Child SA"],
        has: &["IDi/IDr asserted", "AUTH computed", "Traffic selectors proposed"],
        notes: &["Why encrypted: identity/certs/config can be protected.", "This is where PSK mismatch / cert ID mismatch / TS mismatch fails."],
    },
    Phase {
        name: "4. Established (IKE SA + Child SA)",
        ike: "ESTABLISHED",
        child: "ESP SA INSTALLED",
        encrypted: "IKE: SK_e/SK_a; Data: ESP keys (AEAD or ENCR+INTEG)",
        keys: &["IKE SA: SPIi/SPIr + SK_* active", "Child SA: ESP SPI(s) + KEYMAT", "KEYMAT derived from SK_d (+ Ni/Nr, + DH if PFS)"],
        has: &["Inbound/outbound ESP SAs in kernel (XFRM/SADB)", "Policies/selectors installed", "Rekey/lifetime timers running"],
        notes: &["Data path is ESP now (not IKE). IKE is control plane.", "Tunnel mode: inner IP packet encrypted inside outer IP."],
    },
    Phase {
        name: "5. Rekey / maintenance",
        ike: "ESTABLISHED (or rekeying)",
        child: "rekey/create/delete as needed",
        encrypted: "all control messages encrypted (INFORMATIONAL/CREATE_CHILD_SA)",
        keys: &["New Child SA keys (KEYMAT') on rekey", "Optional fresh DH for PFS", "Old SA kept briefly then deleted"],
        has: &["CREATE_CHILD_SA for rekey", "INFORMATIONAL for DPD/DELETE/notify", "NAT keepalives if NAT-T"],
        notes: &["PFS: rekey with DH means old key compromise doesn't expose new traffic.", "Praxis: watch lifetimes/rekey collisions in logs."],
    },
];

#[derive(Debug)]
pub struct TunnelStatePanel {
    idx: usize,
}

impl TunnelStatePanel {
    pub fn new(_config: crate::config::TunnelStateConfig) -> Self { Self { idx: 0 } }
}

fn line_kv(theme: &crate::theme::Theme, k: &str, v: &str, val_style: Style) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("{k}: "), Style::default().fg(theme.muted)),
        Span::styled(v.to_string(), val_style),
    ])
}

impl Panel for TunnelStatePanel {
    fn title(&self) -> String { "SA / State".to_string() }
    fn counter(&self) -> Option<String> { Some(format!("{}/{}", self.idx + 1, PHASES.len())) }
    fn bindings(&self) -> &[Binding] {
        const B: &[Binding] = &[
            Binding::primary("n", "next phase"),
            Binding::primary("p", "prev phase"),
        ];
        B
    }
    fn handle_key(&mut self, key: KeyEvent) -> KeyOutcome {
        match key.code {
            KeyCode::Char('n') | KeyCode::Right | KeyCode::Down | KeyCode::Char('j') | KeyCode::Char(']') => {
                self.idx = (self.idx + 1) % PHASES.len();
                KeyOutcome::Consumed
            }
            KeyCode::Char('p') | KeyCode::Left | KeyCode::Up | KeyCode::Char('k') | KeyCode::Char('[') => {
                if self.idx == 0 { self.idx = PHASES.len() - 1; } else { self.idx -= 1; }
                KeyOutcome::Consumed
            }
            _ => KeyOutcome::Ignored,
        }
    }

    fn render(&mut self, frame: &mut ratatui::Frame, area: Rect, ctx: RenderContext<'_>) {
        let p = &PHASES[self.idx];
        let chunks = Layout::horizontal([Constraint::Percentage(45), Constraint::Percentage(55)]).split(area);

        let mut left: Vec<Line<'static>> = Vec::new();
        left.push(Line::from(Span::styled("IKEv2 lifecycle", Style::default().fg(ctx.theme.label).add_modifier(Modifier::BOLD))));
        for (i, ph) in PHASES.iter().enumerate() {
            let active = i == self.idx;
            let marker = if active { "●" } else { "○" };
            let style = if active { Style::default().fg(ctx.theme.accent).add_modifier(Modifier::BOLD) } else { Style::default().fg(ctx.theme.muted) };
            left.push(Line::from(Span::styled(format!(" {marker} {}", ph.name), style)));
        }
        left.push(Line::from(""));
        left.push(Line::from(Span::styled("Mental model", Style::default().fg(ctx.theme.label).add_modifier(Modifier::BOLD))));
        left.push(Line::from(Span::styled("  IKE = control plane (builds SAs)", Style::default().fg(ctx.theme.text))));
        left.push(Line::from(Span::styled("  ESP = data plane (protects packets)", Style::default().fg(ctx.theme.text))));
        left.push(Line::from(Span::styled("  SA = agreed state + keys + SPI + algorithms", Style::default().fg(ctx.theme.text))));

        let leftw = Paragraph::new(left).wrap(Wrap { trim: false }).block(
            Block::default().borders(Borders::ALL).title(" Phases ").border_style(Style::default().fg(if ctx.focused { ctx.theme.border_focused } else { ctx.theme.border }))
        );
        frame.render_widget(leftw, chunks[0]);

        let mut right: Vec<Line<'static>> = Vec::new();
        right.push(Line::from(Span::styled(p.name, Style::default().fg(ctx.theme.accent).add_modifier(Modifier::BOLD))));
        right.push(line_kv(ctx.theme, "IKE SA", p.ike, Style::default().fg(ctx.theme.title)));
        right.push(line_kv(ctx.theme, "Child/ESP SA", p.child, Style::default().fg(ctx.theme.title)));
        right.push(line_kv(ctx.theme, "Encrypted", p.encrypted, Style::default().fg(ctx.theme.success)));
        right.push(Line::from(""));
        right.push(Line::from(Span::styled("Keys / material present", Style::default().fg(ctx.theme.label).add_modifier(Modifier::BOLD))));
        for k in p.keys { right.push(Line::from(vec![Span::styled("  • ", Style::default().fg(ctx.theme.accent)), Span::styled(*k, Style::default().fg(ctx.theme.text))])); }
        right.push(Line::from(""));
        right.push(Line::from(Span::styled("What exists now", Style::default().fg(ctx.theme.label).add_modifier(Modifier::BOLD))));
        for h in p.has { right.push(Line::from(vec![Span::styled("  • ", Style::default().fg(ctx.theme.accent)), Span::styled(*h, Style::default().fg(ctx.theme.text))])); }
        right.push(Line::from(""));
        right.push(Line::from(Span::styled("Why / praxis", Style::default().fg(ctx.theme.label).add_modifier(Modifier::BOLD))));
        for n in p.notes { right.push(Line::from(vec![Span::styled("  → ", Style::default().fg(ctx.theme.success)), Span::styled(*n, Style::default().fg(ctx.theme.text))])); }

        let rightw = Paragraph::new(right).wrap(Wrap { trim: false }).block(
            Block::default().borders(Borders::ALL).title(" State ").border_style(Style::default().fg(if ctx.focused { ctx.theme.border_focused } else { ctx.theme.border }))
        );
        frame.render_widget(rightw, chunks[1]);
    }
}
