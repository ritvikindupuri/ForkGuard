"""Render the ForkGuard architecture diagram (docs/assets/architecture.png). Requires cairosvg."""

import os

import cairosvg

from diagram_kit import CARD_H, CARD_W, FONT, arrow, card, defs, legend, pill

HERE = os.path.dirname(os.path.abspath(__file__))
FLOW, SEC, DATA = "#64748B", "#DC2626", "#7C3AED"

ICON = {
    "user": '<circle cx="12" cy="8" r="4" fill="none" stroke="#4C1D95" stroke-width="1.8"/>'
            '<path d="M4 21c0-4.4 3.6-7 8-7s8 2.6 8 7" fill="none" stroke="#4C1D95" stroke-width="1.8" stroke-linecap="round"/>',
    "api": '<rect x="2.5" y="4" width="19" height="16" rx="2.5" fill="none" stroke="#4C1D95" stroke-width="1.8"/>'
           '<path d="M6 9l3.5 3L6 15M11.5 15h5" fill="none" stroke="#F59E0B" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>',
    "db": '<ellipse cx="12" cy="6" rx="7" ry="3" fill="none" stroke="#475569" stroke-width="1.7"/>'
          '<path d="M5 6v12c0 1.7 3.1 3 7 3s7-1.3 7-3V6M5 12c0 1.7 3.1 3 7 3s7-1.3 7-3" fill="none" stroke="#475569" stroke-width="1.7"/>',
    "sandbox": '<path d="M12 2l8 3v6c0 5-3.5 9-8 11-4.5-2-8-6-8-11V5z" fill="none" stroke="#4C1D95" stroke-width="1.8" stroke-linejoin="round"/>'
               '<rect x="8.5" y="9" width="7" height="6" rx="1" fill="none" stroke="#F59E0B" stroke-width="1.7"/>',
    "layers": '<path d="M12 3l9 4.5-9 4.5-9-4.5z" fill="none" stroke="#4C1D95" stroke-width="1.7" stroke-linejoin="round"/>'
              '<path d="M3 12l9 4.5 9-4.5M3 16.5L12 21l9-4.5" fill="none" stroke="#7C3AED" stroke-width="1.7" stroke-linejoin="round"/>',
    "proxy": '<path d="M4 12h16" stroke="#475569" stroke-width="1.7"/>'
             '<rect x="8" y="5" width="8" height="14" rx="2" fill="#fff" stroke="#4C1D95" stroke-width="1.8"/>'
             '<path d="M10.5 12h3M12 10.5v3" stroke="#16A34A" stroke-width="1.6" stroke-linecap="round"/>'
             '<path d="M17 9l3 3-3 3M7 9l-3 3 3 3" fill="none" stroke="#475569" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/>',
    "canary": '<path d="M12 3l10 18H2z" fill="none" stroke="#DC2626" stroke-width="1.8" stroke-linejoin="round"/>'
              '<path d="M12 10v5" stroke="#DC2626" stroke-width="2" stroke-linecap="round"/><circle cx="12" cy="18" r="1.2" fill="#DC2626"/>',
    "report": '<rect x="4" y="3" width="16" height="18" rx="2" fill="none" stroke="#475569" stroke-width="1.6"/>'
              '<path d="M8 8h8M8 12h8M8 16h5" stroke="#F59E0B" stroke-width="1.8" stroke-linecap="round"/>',
    "cloud": '<path d="M7 18h10a4 4 0 0 0 .5-8A6 6 0 0 0 6 9a4.5 4.5 0 0 0 1 9z" fill="none" stroke="#475569" stroke-width="1.7" stroke-linejoin="round"/>',
}


def gi(name, color=None):
    return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">{ICON[name]}</svg>'


W, H = 1700, 1130
# centers
A = (200, 190)    # analyst
B = (640, 190)    # api
C = (1080, 190)   # lifecycle store
S = (640, 560)    # sandbox
K = (1080, 560)   # cow snapshots
P = (640, 930)    # egress proxy
U = (200, 930)    # upstream
T = (1080, 930)   # tripwire
R = (1500, 930)   # report

hw, hh = CARD_W / 2, CARD_H / 2
parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}">',
         f'<rect width="{W}" height="{H}" fill="#FFFFFF"/>',
         defs({"flow": FLOW, "sec": SEC, "data": DATA})]

# arrows first (under cards)
arrows = [
    # analyst -> api
    ([(A[0] + hw, A[1]), (B[0] - hw, B[1])], "flow", FLOW, False, (A[0] + hw + B[0] - hw) / 2, A[1] - 22, "sample + policy"),
    # api -> store
    ([(B[0] + hw, B[1]), (C[0] - hw, C[1])], "data", DATA, False, (B[0] + hw + C[0] - hw) / 2, B[1] - 22, "state + idempotency keys"),
    # api -> sandbox
    ([(B[0], B[1] + hh), (S[0], S[1] - hh)], "flow", FLOW, False, B[0] + 118, (B[1] + hh + S[1] - hh) / 2, "create / exec / pause"),
    # sandbox -> snapshots
    ([(S[0] + hw, S[1] - 30), (K[0] - hw, K[1] - 30)], "data", DATA, False, (S[0] + hw + K[0] - hw) / 2, S[1] - 52, "CoW snapshot layers"),
    # snapshots -> sandbox (fork)
    ([(K[0] - hw, K[1] + 40), (S[0] + hw, S[1] + 40)], "data", DATA, False, (S[0] + hw + K[0] - hw) / 2, S[1] + 64, "instant fork"),
    # sandbox -> proxy
    ([(S[0], S[1] + hh), (P[0], P[1] - hh)], "flow", FLOW, False, S[0] + 122, (S[1] + hh + P[1] - hh) / 2 + 10, "all egress via bridge"),
    # proxy -> upstream
    ([(P[0] - hw, P[1]), (U[0] + hw, U[1])], "flow", FLOW, False, (P[0] - hw + U[0] + hw) / 2, P[1] - 22, "real secret injected"),
    # proxy -> tripwire
    ([(P[0] + hw, P[1]), (T[0] - hw, T[1])], "sec", SEC, False, (P[0] + hw + T[0] - hw) / 2, P[1] - 22, "canary or deny events"),
    # tripwire -> sandbox (quarantine) routed up right side
    ([(T[0], T[1] + hh), (T[0], 1046), (40, 1046), (40, S[1]), (S[0] - hw, S[1])], "sec", SEC, True, 300, 1046, "freeze + quarantine"),
    # tripwire -> report
    ([(T[0] + hw, T[1] + 30), (R[0] - hw, R[1] + 30)], "sec", SEC, False, (T[0] + hw + R[0] - hw) / 2, T[1] + 8, "forensic diff + IOCs"),
]
labels = []
for pts, acc, col, dashed, lx, ly, label in arrows:
    parts.append(arrow(pts, accent=acc, color=col, dashed=dashed))
    labels.append(pill(lx, ly, label, color=col))

cards = [
    (A, "user", "Security Analyst", "SOC, AppSec, AI security", "#CBD5E1"),
    (B, "api", "API, CLI & SDK", "Idempotent lifecycle requests", "#CBD5E1"),
    (C, "db", "Lifecycle Store", "SQLite WAL state machine", "#C4B5FD"),
    (S, "sandbox", "Isolated Sandbox", "bwrap namespaces, no direct network", "#A78BFA"),
    (K, "layers", "CoW Snapshots", "Overlay layers, forks, diffs", "#C4B5FD"),
    (U, "cloud", "Allowed Upstream", "Mock, mirror or approved API", "#CBD5E1"),
    (P, "proxy", "Egress Proxy", "Policy checks, credential swap", "#CBD5E1"),
    (T, "canary", "Canary Tripwire", "Auto-quarantine on key theft", "#FCA5A5"),
    (R, "report", "IOC Report", "Canaries, domains, file diff", "#FCA5A5"),
]
for (cx, cy), ic, title, sub, border in cards:
    parts.append(card(cx, cy, gi(ic), title, sub, border=border))
parts.extend(labels)

lg, _ = legend(200, 1095, [
    ("line", (FLOW, False, "flow"), "Requests and egress"),
    ("line", (DATA, False, "data"), "Durable state and snapshots"),
    ("line", (SEC, False, "sec"), "Detection"),
    ("line", (SEC, True, "sec"), "Automatic containment"),
])
parts.append(lg)
parts.append("</svg>")
svg = "".join(parts)
with open(os.path.join(HERE, "architecture.svg"), "w") as f:
    f.write(svg)
cairosvg.svg2png(bytestring=svg.encode(), write_to=os.path.join(HERE, "architecture.png"), output_width=W, output_height=H)
print("wrote architecture.png")
