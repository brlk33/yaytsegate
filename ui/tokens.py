"""Design tokens of the new interface (docs/design/CONCEPT.md): colours, type, spacing, radii, motion.

Every screen takes sizes and colours from here; no module invents its own values.
"""
from dataclasses import dataclass

# Яйцегейт 2 (docs/design/v2/HANDOFF.md, section 2): a neutral background, white surfaces; green, orange and red
# only for status; gradients only in the egg. The older keys (canvas, sidebar, raised…) stay as names for the same
# values, so every window keeps one palette.
def _palette(v):
    return {
        # the handoff's tokens
        "bg": v["bg"], "side": v["side"], "surface": v["surface"], "sunken": v["sunken"], "hover": v["hover"],
        "line": v["line"], "line2": v["line2"], "focus": v["focus"], "text": v["text"], "text2": v["text2"],
        "text3": v["text3"], "accent": v["accent"], "ok": v["ok"], "ok_soft": v["ok_soft"], "warn": v["warn"],
        "warn_soft": v["warn_soft"], "bad": v["bad"], "bad_soft": v["bad_soft"], "steel": v["steel"],
        "steel_soft": v["steel_soft"], "app_bg": v["app_bg"], "app_tx": v["app_tx"], "priv_bg": v["priv_bg"],
        "priv_tx": v["priv_tx"], "sw_off": v["sw_off"], "yolk": "#F2B233", "toast": v["toast"],
        # older names of the same values
        "canvas": v["bg"], "raised": v["surface"], "sidebar": v["side"], "line_strong": v["line2"],
        "selected": v["hover"], "accent_text": "#FFFFFF", "accent_soft": v["accent_soft"],
        "egg": "#F2B233", "egg_shell": "#F8F0E2", "egg_shade": "#DCC9AC",
        "attention": v["warn"], "attention_soft": v["warn_soft"], "danger": v["bad"], "danger_soft": v["bad_soft"],
        "shadow": v["shadow"], "glow1": "rgba(0,0,0,0)", "glow2": "rgba(0,0,0,0)",
        "grad_top": v["accent"], "grad_bottom": v["accent"], "grad_top_hover": v["accent_hover"],
        "grad_bottom_hover": v["accent_hover"], "pill": v["surface"], "dialog": v["surface"], "solid": v["surface"],
    }


LIGHT = _palette({
    "bg": "#F4F4F2", "side": "#ECEBE8", "surface": "#FFFFFF", "sunken": "#F5F5F3", "hover": "rgba(0,0,0,0.045)",
    "line": "rgba(28,28,30,0.09)", "line2": "rgba(28,28,30,0.14)", "focus": "rgba(28,28,30,0.28)",
    "text": "#2C2C31", "text2": "#66666D", "text3": "#8A8A91", "accent": "#0A64D6", "accent_hover": "#0B59BE",
    "accent_soft": "rgba(10,100,214,0.12)",
    "ok": "#1F7F47", "ok_soft": "#E5F3EA", "warn": "#A45C05", "warn_soft": "#FBF0E1", "bad": "#B8322A",
    "bad_soft": "#FBE8E6", "steel": "#566270", "steel_soft": "#E9EDF1", "app_bg": "#EEF0FA", "app_tx": "#3D4A9E",
    "priv_bg": "#F2ECF8", "priv_tx": "#6A3F96", "sw_off": "#D1D1D6", "toast": "#2C2C2E",
    "shadow": "rgba(0,0,0,0.06)",
})
DARK = _palette({
    "bg": "#1B1B1D", "side": "#222224", "surface": "#2A2A2D", "sunken": "#323236", "hover": "rgba(255,255,255,0.06)",
    "line": "rgba(255,255,255,0.08)", "line2": "rgba(255,255,255,0.14)", "focus": "rgba(255,255,255,0.34)",
    "text": "#E9E9EC", "text2": "#A6A6AD", "text3": "#86868E", "accent": "#4C8DFF", "accent_hover": "#6A9FFF",
    "accent_soft": "rgba(76,141,255,0.18)",
    "ok": "#4CC27A", "ok_soft": "#1D3326", "warn": "#F0A23A", "warn_soft": "#3A2C17", "bad": "#FF6B60",
    "bad_soft": "#3D201E", "steel": "#A7B3C0", "steel_soft": "#2D3339", "app_bg": "#262B45", "app_tx": "#B4BEFF",
    "priv_bg": "#33283F", "priv_tx": "#D3B2F2", "sw_off": "#4A4A50", "toast": "#3A3A3E",
    "shadow": "rgba(0,0,0,0.35)",
})
# Pastel tints for category icons: (background, symbol) per theme. Decorative only, never a status.
TINTS = {
    "light": {"mint": ("#DDF3EA", "#23936A"), "sky": ("#DDEBFB", "#2F6FEB"), "peach": ("#FCE6D8", "#D2672A"),
              "lavender": ("#ECE4FA", "#7A55D3"), "butter": ("#FBF0D2", "#B7861A"), "rose": ("#FBE3E8", "#C94467"),
              "sage": ("#E6EEDF", "#5D8A48"), "stone": ("#ECE9E3", "#6B665E")},
    "dark": {"mint": ("#173A2F", "#5ED1A2"), "sky": ("#1B2E4C", "#7CA8F5"), "peach": ("#40271A", "#F29B66"),
             "lavender": ("#2C2443", "#B39AF0"), "butter": ("#3A3118", "#EBC45E"), "rose": ("#3E1F28", "#F089A4"),
             "sage": ("#24301E", "#97C47F"), "stone": ("#2B2A28", "#A8A29A")},
}

FONT = "Segoe UI Variable"   # Windows 11 system font: full Cyrillic, optical sizes; falls back to Segoe UI
TYPE = {  # role: (pixel size, weight) — screen title 26/600, egg title 22/600, settings group 20/600
    "largeTitle": (26, 600), "title": (22, 600), "group": (20, 600), "headline": (15, 600), "body": (14, 400),
    "callout": (13, 400), "caption": (12.5, 400), "small": (12, 400), "number": (28, 650),
}
SPACE = (0, 4, 8, 12, 16, 20, 24, 32, 40, 56)
RADIUS = {"control": 8, "group": 12, "card": 16, "hero": 22}
HEIGHT = {"row": 52, "row_tall": 64, "button": 34, "button_large": 44, "nav": 34, "icon_button": 32}
MOTION = {"micro": 120, "switch": 260, "expand": 300, "page": 370, "plate": 340, "thumb": 300, "fade": 240}
EASE = (.2, .7, .2, 1)          # cubic-bezier of every move
SIDEBAR_WIDTH = 232
SIDEBAR_COMPACT = 64
COMPACT_BELOW = 720             # narrower than this, the sidebar folds to icons
CONTENT_MAX = 860
NAV_TILES = {"home": "#E0A325", "sites": "#2F7FE0", "servers": "#3C8F8A", "conn": "#3E7CB1", "protect": "#566270",
             "check": "#1F7F47", "browsers": "#D9772B", "mydata": "#B8783A", "windows": "#2F7FE0",
             "history": "#8A6FC4", "app": "#7A7F88", "help": "#C8372D"}


@dataclass
class Theme:
    name: str

    @property
    def c(self):
        return LIGHT if self.name == "light" else DARK

    def tint(self, key):
        return TINTS[self.name][key]


THEME = Theme("light")


def use(name):
    THEME.name = name
    return THEME


def color(key):
    return THEME.c[key]
