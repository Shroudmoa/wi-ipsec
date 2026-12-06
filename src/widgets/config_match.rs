//! Config playground: strongSwan vs Libreswan, with "must match" checklist.

use ratatui::crossterm::event::{KeyCode, KeyEvent};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Wrap};

use crate::frame::Binding;
use crate::panel::{KeyOutcome, Panel, RenderContext};

struct Case {
    name: &'static str,
    strongswan: &'static [&'static str],
    libreswan: &'static [&'static str],
    must_match: &'static [&'static str],
    breaks: &'static [&'static str],
}

const CASES: &[Case] = &[
    Case {
        name: "Site-to-site PSK (IKEv2)",
        strongswan: &[
            "# /etc/swanctl/swanctl.conf",
            "connections { net-net {",
            "  local_addrs=198.51.100.1  remote_addrs=203.0.113.1",
            "  local { auth=psk id=gw-a.example }",
            "  remote{ auth=psk id=gw-b.example }",
            "  children { net {",
            "    local_ts=10.1.0.0/24  remote_ts=10.2.0.0/24",
            "    esp_proposals=aes256gcm16-prfsha256-ecp256",
            "  } }",
            "  version=2  proposals=aes256gcm16-prfsha256-ecp256",
            "} }",
        ],
        libreswan: &[
            "# /etc/ipsec.conf",
            "conn net-net",
            "  keyexchange=ikev2  ikev2=insist",
            "  left=198.51.100.1  leftid=@gw-a.example",
            "  leftsubnet=10.1.0.0/24",
            "  right=203.0.113.1 rightid=@gw-b.example",
            "  rightsubnet=10.2.0.0/24",
            "  authby=secret",
            "  ike=aes_gcm256-sha2_256;dh19",
            "  phase2alg=aes_gcm256;dh19",
            "  type=tunnel  auto=start",
        ],
        must_match: &[
            "IKE version/proposals (ENCR/PRF/DH) compatible",
            "IDs match what peer expects (gw-a.example / gw-b.example)",
            "PSK secret matches for those IDs",
            "Traffic selectors (subnets) mirror correctly",
            "ESP proposal compatible (AEAD or ENCR+INTEG)",
        ],
        breaks: &[
            "DH/proposal mismatch -> NO_PROPOSAL_CHOSEN / INVALID_KE",
            "Bad PSK/ID -> AUTHENTICATION_FAILED",
            "TS mismatch -> TS_UNACCEPTABLE / child fails",
            "Firewall blocks UDP 500/4500 -> negotiation timeout",
        ],
    },
    Case {
        name: "Road warrior (EAP-MSCHAPv2)",
        strongswan: &[
            "# strongSwan gateway",
            "connections { rw {",
            "  local { auth=pubkey certs=gw.pem id=vpn.example }",
            "  remote { auth=eap-mschapv2 eap_id=%any }",
            "  children { rw { local_ts=10.10.0.0/16 } }",
            "  pools=rw_pool  send_certreq=no",
            "} }",
            "secrets { eap-alice { id=alice secret=\"StrongPass!\" } }",
        ],
        libreswan: &[
            "# Libreswan (conceptually similar, syntax varies)",
            "conn rw",
            "  keyexchange=ikev2",
            "  left=%any  leftid=@vpn.example",
            "  leftcert=gw.pem  leftsubnet=10.10.0.0/16",
            "  right=%any  rightid=%any",
            "  rightauth=eap-mschapv2",
            "  eap_identity=%identity",
            "  auto=add",
            "# auth backend often via RADIUS/pluto helper (deployment-specific)",
        ],
        must_match: &[
            "Client validates server cert (name/SAN/CA trust)",
            "EAP method supported on both sides",
            "User creds (or RADIUS) correct",
            "Assigned virtual IP/pool routes consistent with local_ts",
        ],
        breaks: &[
            "Client skips server cert validation -> MITM risk",
            "Wrong user/pass -> EAP auth failure",
            "Missing CA on client -> cert validation fails",
            "Split tunnel/TS confusion -> traffic not routed into VPN",
        ],
    },
    Case {
        name: "Cert-based site-to-site",
        strongswan: &[
            "local { auth=pubkey certs=gwA.pem id=\"CN=gw-a\" }",
            "remote{ auth=pubkey id=\"CN=gw-b\" }",
            "# CA cert installed; peer cert trusted by CA",
            "# swanctl --load-creds; swanctl --list-certs",
        ],
        libreswan: &[
            "leftcert=\"gw-a\"",
            "leftid=\"CN=gw-a\"",
            "rightid=\"CN=gw-b\"",
            "# certs in NSS: certutil -L -d sql:/etc/ipsec.d",
            "# import with pk12util/certutil",
        ],
        must_match: &[
            "CA trust chain valid (not expired/revoked)",
            "Peer ID matches cert subject/SAN policy",
            "Signature algorithm acceptable",
            "Clocks sane (cert validity window)",
        ],
        breaks: &[
            "Expired cert -> AUTH/validation failure",
            "ID mismatch -> identity constraint failure",
            "Missing intermediate CA -> trust chain fails",
        ],
    },
];

#[derive(Debug)]
pub struct ConfigMatchPanel { idx: usize }

impl ConfigMatchPanel {
    pub fn new(_config: crate::config::ConfigMatchConfig) -> Self { Self { idx: 0 } }
}

fn code_line(theme: &crate::theme::Theme, s: &str) -> Line<'static> {
    Line::from(Span::styled(format!("  {s}"), Style::default().fg(theme.text)))
}

impl Panel for ConfigMatchPanel {
    fn title(&self) -> String { "Config Match".to_string() }
    fn counter(&self) -> Option<String> { Some(format!("{}/{}", self.idx + 1, CASES.len())) }
    fn bindings(&self) -> &[Binding] {
        const B: &[Binding] = &[
            Binding::primary("]", "next case"),
            Binding::primary("[", "prev case"),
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
        let cols = Layout::horizontal([Constraint::Percentage(34), Constraint::Percentage(33), Constraint::Percentage(33)]).split(area);

        let mut left: Vec<Line<'static>> = Vec::new();
        left.push(Line::from(Span::styled(c.name, Style::default().fg(ctx.theme.accent).add_modifier(Modifier::BOLD))));
        left.push(Line::from(Span::styled("strongSwan", Style::default().fg(ctx.theme.label).add_modifier(Modifier::BOLD))));
        for l in c.strongswan { left.push(code_line(ctx.theme, l)); }
        let lw = Paragraph::new(left).wrap(Wrap { trim: false }).block(Block::default().borders(Borders::ALL).title(" strongSwan ").border_style(Style::default().fg(if ctx.focused { ctx.theme.border_focused } else { ctx.theme.border })));
        frame.render_widget(lw, cols[0]);

        let mut mid: Vec<Line<'static>> = Vec::new();
        mid.push(Line::from(Span::styled("Same tunnel, other stack", Style::default().fg(ctx.theme.muted))));
        mid.push(Line::from(Span::styled("Libreswan", Style::default().fg(ctx.theme.label).add_modifier(Modifier::BOLD))));
        for l in c.libreswan { mid.push(code_line(ctx.theme, l)); }
        let mw = Paragraph::new(mid).wrap(Wrap { trim: false }).block(Block::default().borders(Borders::ALL).title(" Libreswan ").border_style(Style::default().fg(if ctx.focused { ctx.theme.border_focused } else { ctx.theme.border })));
        frame.render_widget(mw, cols[1]);

        let mut right: Vec<Line<'static>> = Vec::new();
        right.push(Line::from(Span::styled("Must match", Style::default().fg(ctx.theme.label).add_modifier(Modifier::BOLD))));
        for m in c.must_match { right.push(Line::from(vec![Span::styled("  ✓ ", Style::default().fg(ctx.theme.success)), Span::styled(*m, Style::default().fg(ctx.theme.text))])); }
        right.push(Line::from(""));
        right.push(Line::from(Span::styled("Common breaks / symptoms", Style::default().fg(ctx.theme.label).add_modifier(Modifier::BOLD))));
        for b in c.breaks { right.push(Line::from(vec![Span::styled("  ! ", Style::default().fg(ctx.theme.warning)), Span::styled(*b, Style::default().fg(ctx.theme.text))])); }
        let rw = Paragraph::new(right).wrap(Wrap { trim: false }).block(Block::default().borders(Borders::ALL).title(" Checklist ").border_style(Style::default().fg(if ctx.focused { ctx.theme.border_focused } else { ctx.theme.border })));
        frame.render_widget(rw, cols[2]);
    }
}
