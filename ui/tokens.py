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
        "soft": v["soft"], "plate": v["plate"], "soft_hover": v["soft_hover"], "line": v["line"], "line2": v["line2"], "focus": v["focus"], "text": v["text"], "text2": v["text2"],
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


# The light palette follows the macOS settings window: a warm grey page, a lighter sidebar, hairlines instead of shadows.
LIGHT = _palette({
    "bg": "#F4EFEE", "side": "#F9F4F3", "surface": "#FDFBFA", "sunken": "#F4EFEE", "hover": "rgba(70,50,46,0.055)",
    "soft": "#EFE9E8", "soft_hover": "#E7E0DF", "plate": "#E6DFDE",
    "line": "rgba(70,50,46,0.085)", "line2": "rgba(70,50,46,0.15)", "focus": "rgba(40,30,30,0.26)",
    "text": "#2B2829", "text2": "#686264", "text3": "#878083", "accent": "#0A66D8", "accent_hover": "#0B5BC0",
    "accent_soft": "rgba(10,102,216,0.12)",
    "ok": "#1F7F47", "ok_soft": "#E4F1E8", "warn": "#A45C05", "warn_soft": "#FAEEDF", "bad": "#B8322A",
    "bad_soft": "#FAE7E5", "steel": "#5C6672", "steel_soft": "#E8EBEE", "app_bg": "#ECEDF8", "app_tx": "#3D4A9E",
    "priv_bg": "#F1EAF7", "priv_tx": "#6A3F96", "sw_off": "#D8D2D2", "toast": "#2C2C2E",
    "shadow": "rgba(0,0,0,0.05)",
})
DARK = _palette({
    "bg": "#1E1C1D", "side": "#252324", "surface": "#2B292A", "sunken": "#333132", "soft": "#3B393A",
    "soft_hover": "#464344", "hover": "rgba(255,250,248,0.055)", "plate": "#3B393A",
    "line": "rgba(255,250,248,0.075)", "line2": "rgba(255,250,248,0.13)", "focus": "rgba(255,255,255,0.32)",
    "text": "#EBE8E8", "text2": "#ABA6A7", "text3": "#8A8586", "accent": "#4C8DFF", "accent_hover": "#6A9FFF",
    "accent_soft": "rgba(76,141,255,0.18)",
    "ok": "#4CC27A", "ok_soft": "#1F3427", "warn": "#F0A23A", "warn_soft": "#3A2D1A", "bad": "#FF6B60",
    "bad_soft": "#3D2220", "steel": "#A7B3C0", "steel_soft": "#2F3439", "app_bg": "#292D45", "app_tx": "#B4BEFF",
    "priv_bg": "#352A40", "priv_tx": "#D3B2F2", "sw_off": "#4C494A", "toast": "#3A3A3E",
    "shadow": "rgba(0,0,0,0.3)",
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

FONT = "Segoe UI Variable Display"     # what Notion uses on Windows; part of Windows 11, Segoe UI on Windows 10
SEMIBOLD = ("Segoe UI Variable Display Semib", "Segoe UI Variable Display Semibold")
TYPE = {  # role: (pixel size, weight) — screen title 26/600, egg title 22/600, settings group 20/600
    "largeTitle": (26, 600), "title": (22, 600), "group": (20, 600), "headline": (15, 600), "body": (14, 400),
    "callout": (13, 400), "caption": (12.5, 400), "small": (12, 400), "number": (28, 650),
}
SPACE = (0, 4, 8, 12, 16, 20, 24, 32, 40, 56)
RADIUS = {"control": 12, "group": 18, "card": 20, "hero": 26}
HEIGHT = {"row": 52, "row_tall": 64, "button": 34, "button_large": 44, "nav": 34, "icon_button": 32}
MOTION = {"micro": 120, "switch": 260, "expand": 340, "page": 320, "plate": 320, "thumb": 300, "fade": 240}
SIDEBAR_WIDTH = 232
SIDEBAR_COMPACT = 64
COMPACT_BELOW = 720             # narrower than this, the sidebar folds to icons
CONTENT_MAX = 860
NAV_TILES = {"home": "#E0A325", "sites": "#2F7FE0", "servers": "#3C8F8A", "conn": "#3E7CB1", "protect": "#566270",
             "check": "#1F7F47", "browsers": "#D9772B", "mydata": "#B8783A", "windows": "#2F7FE0",
             "history": "#8A6FC4", "app": "#7A7F88", "help": "#4F8F86"}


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
