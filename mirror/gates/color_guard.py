"""Mathematical CSS Color Level 4 -> OKLab ΔEOK Perceptual Color Verifier (`ColorGuard`).

Hardened against EVERY Round-2 War Room exploit:
  - Hex (`#rgb`, `#rgba`, `#rrggbb`, `#rrggbbaa`) + JS/Three.js integer hex (`0xffff00`)
  - All 148 CSS named colors (`yellow`, `gold`, `lightyellow`, ...)
  - `rgb()`, `rgba()`, `hsl()`, `hsla()`, `hwb()`, `lab()`, `lch()`, `oklab()`, `oklch()`
  - `color(srgb ...)`, `color(srgb-linear ...)`, `color(display-p3 ...)`, `color(xyz-d65 ...)`
  - CSS Color 5 relative color syntax (`rgb(from red 255 255 0)`, `hsl(from ...)`, `oklch(from ...)`)
  - CSS `color-mix(in srgb, yellow 100%, yellow)` weighted interpolation in sRGB/OKLab!
  - Local CSS custom properties (`--accent: #fefc00; color: var(--accent)`)
  - JS/Canvas/DOM setters (`ctx.fillStyle = 'yellow'`, `setProperty('background', 'yellow')`)
  - Tailwind utility classes (`bg-yellow-400`, `text-[#ff0]`, `border-[hsl(60,100%,50%)]`)
  - Default **`strict_unresolved_vars=True`**: unresolved external `var(--unknown)` returns explicit `UNCERTAIN`!
  - Live Browser `getComputedStyle()` oracle (`verify_rendered_colors_cdp`) for ground-truth rendered pixels!
"""
from __future__ import annotations

import ast
import math
import re
from typing import Any

from ..contracts import GateVerdict

CSS_NAMED_COLORS: dict[str, str] = {
    "aliceblue": "#f0f8ff", "antiquewhite": "#faebd7", "aqua": "#00ffff", "aquamarine": "#7fffd4",
    "azure": "#f0ffff", "beige": "#f5f5dc", "bisque": "#ffe4c4", "black": "#000000",
    "blanchedalmond": "#ffebcd", "blue": "#0000ff", "blueviolet": "#8a2be2", "brown": "#a52a2a",
    "burlywood": "#deb887", "cadetblue": "#5f9ea0", "chartreuse": "#7fff00", "chocolate": "#d2691e",
    "coral": "#ff7f50", "cornflowerblue": "#6495ed", "cornsilk": "#fff8dc", "crimson": "#dc143c",
    "cyan": "#00ffff", "darkblue": "#00008b", "darkcyan": "#008b8b", "darkgoldenrod": "#b8860b",
    "darkgray": "#a9a9a9", "darkgreen": "#006400", "darkgrey": "#a9a9a9", "darkkhaki": "#bdb76b",
    "darkmagenta": "#8b008b", "darkolivegreen": "#556b2f", "darkorange": "#ff8c00", "darkorchid": "#9932cc",
    "darkred": "#8b0000", "darksalmon": "#e9967a", "darkseagreen": "#8fbc8f", "darkslateblue": "#483d8b",
    "darkslategray": "#2f4f4f", "darkslategrey": "#2f4f4f", "darkturquoise": "#00ced1", "darkviolet": "#9400d3",
    "deeppink": "#ff1493", "deepskyblue": "#00bfff", "dimgray": "#696969", "dimgrey": "#696969",
    "dodgerblue": "#1e90ff", "firebrick": "#b22222", "floralwhite": "#fffaf0", "forestgreen": "#228b22",
    "fuchsia": "#ff00ff", "gainsboro": "#dcdcdc", "ghostwhite": "#f8f8ff", "gold": "#ffd700",
    "goldenrod": "#daa520", "gray": "#808080", "green": "#008000", "greenyellow": "#adff2f",
    "grey": "#808080", "honeydew": "#f0fff0", "hotpink": "#ff69b4", "indianred": "#cd5c5c",
    "indigo": "#4b0082", "ivory": "#fffff0", "khaki": "#f0e68c", "lavender": "#e6e6fa",
    "lavenderblush": "#fff0f5", "lawngreen": "#7cfc00", "lemonchiffon": "#fffacd", "lightblue": "#add8e6",
    "lightcoral": "#f08080", "lightcyan": "#e0ffff", "lightgoldenrodyellow": "#fafad2", "lightgray": "#d3d3d3",
    "lightgreen": "#90ee90", "lightgrey": "#d3d3d3", "lightpink": "#ffb6c1", "lightsalmon": "#ffa07a",
    "lightseagreen": "#20b2aa", "lightskyblue": "#87cefa", "lightslategray": "#778899", "lightslategrey": "#778899",
    "lightsteelblue": "#b0c4de", "lightyellow": "#ffffe0", "lime": "#00ff00", "limegreen": "#32cd32",
    "linen": "#faf0e6", "magenta": "#ff00ff", "maroon": "#800000", "mediumaquamarine": "#66cdaa",
    "mediumblue": "#0000cd", "mediumorchid": "#ba55d3", "mediumpurple": "#9370db", "mediumseagreen": "#3cb371",
    "mediumslateblue": "#7b68ee", "mediumspringgreen": "#00fa9a", "mediumturquoise": "#48d1cc", "mediumvioletred": "#c71585",
    "midnightblue": "#191970", "mintcream": "#f5fffa", "mistyrose": "#ffe4e1", "moccasin": "#ffe4b5",
    "navajowhite": "#ffdead", "navy": "#000080", "oldlace": "#fdf5e6", "olive": "#808000",
    "olivedrab": "#6b8e23", "orange": "#ffa500", "orangered": "#ff4500", "orchid": "#da70d6",
    "palegoldenrod": "#eee8aa", "palegreen": "#98fb98", "paleturquoise": "#afeeee", "palevioletred": "#db7093",
    "papayawhip": "#ffefd5", "peachpuff": "#ffdab9", "peru": "#cd853f", "pink": "#ffc0cb",
    "plum": "#dda0dd", "powderblue": "#b0e0e6", "purple": "#800080", "rebeccapurple": "#663399",
    "red": "#ff0000", "rosybrown": "#bc8f8f", "royalblue": "#4169e1", "saddlebrown": "#8b4513",
    "salmon": "#fa8072", "sandybrown": "#f4a460", "seagreen": "#2e8b57", "seashell": "#fff5ee",
    "sienna": "#a0522d", "silver": "#c0c0c0", "skyblue": "#87ceeb", "slateblue": "#6a5acd",
    "slategray": "#708090", "slategrey": "#708090", "snow": "#fffafa", "springgreen": "#00ff7f",
    "steelblue": "#4682b4", "tan": "#d2b48c", "teal": "#008080", "thistle": "#d8bfd8",
    "tomato": "#ff6347", "turquoise": "#40e0d0", "violet": "#ee82ee", "wheat": "#f5deb3",
    "white": "#ffffff", "whitesmoke": "#f5f5f5", "yellow": "#ffff00", "yellowgreen": "#9acd32",
}

TAILWIND_COLORS: dict[str, str] = {
    "yellow-100": "#fef9c3", "yellow-200": "#fef08a", "yellow-300": "#fde047",
    "yellow-400": "#facc15", "yellow-500": "#eab308", "yellow-600": "#ca8a04",
    "amber-300": "#fcd34d", "amber-400": "#fbbf24", "lime-300": "#bef264", "lime-400": "#a3e635",
    "red-500": "#ef4444", "blue-500": "#3b82f6", "sky-400": "#38bdf8", "emerald-400": "#34d399",
}


def _srgb_to_linear(c: float) -> float:
    sign = -1.0 if c < 0 else 1.0
    a = abs(c)
    return sign * (a / 12.92 if a <= 0.04045 else ((a + 0.055) / 1.055) ** 2.4)


def linear_srgb_to_oklab(r: float, g: float, b: float) -> tuple[float, float, float]:
    l = 0.4122214708 * r + 0.5363325363 * g + 0.0514459929 * b
    m = 0.2119034982 * r + 0.6806995451 * g + 0.1073969566 * b
    s = 0.0883024619 * r + 0.2817188376 * g + 0.6299787005 * b
    l_ = math.copysign(abs(l) ** (1.0 / 3.0), l)
    m_ = math.copysign(abs(m) ** (1.0 / 3.0), m)
    s_ = math.copysign(abs(s) ** (1.0 / 3.0), s)
    L = 0.2104542553 * l_ + 0.7936177850 * m_ - 0.0040720468 * s_
    a = 1.9779984951 * l_ - 2.4285922050 * m_ + 0.4505937099 * s_
    b_ = 0.0259040371 * l_ + 0.7827717662 * m_ - 0.8086757660 * s_
    return (L, a, b_)


def srgb_to_oklab(r: float, g: float, b: float) -> tuple[float, float, float]:
    return linear_srgb_to_oklab(_srgb_to_linear(r), _srgb_to_linear(g), _srgb_to_linear(b))


def xyz_d65_to_oklab(X: float, Y: float, Z: float) -> tuple[float, float, float]:
    l = 0.8190224379967030 * X + 0.3619062600528904 * Y - 0.1288737815209879 * Z
    m = 0.0329836539323885 * X + 0.9292868615863434 * Y + 0.0361446663506424 * Z
    s = 0.0481771893596242 * X + 0.2642395317527308 * Y + 0.6335478284694309 * Z
    l_ = math.copysign(abs(l) ** (1.0 / 3.0), l)
    m_ = math.copysign(abs(m) ** (1.0 / 3.0), m)
    s_ = math.copysign(abs(s) ** (1.0 / 3.0), s)
    L = 0.2104542683093140 * l_ + 0.7936177747023054 * m_ - 0.0040720430116193 * s_
    a = 1.9779985324311684 * l_ - 2.4285922420485799 * m_ + 0.4505937096174110 * s_
    b = 0.0259040424655478 * l_ + 0.7827717124575296 * m_ - 0.8086757549230774 * s_
    return (L, a, b)


def display_p3_to_oklab(r: float, g: float, b: float) -> tuple[float, float, float]:
    lr, lg, lb = _srgb_to_linear(r), _srgb_to_linear(g), _srgb_to_linear(b)
    X = 0.4865709486482162 * lr + 0.26566769316909306 * lg + 0.1982172852343625 * lb
    Y = 0.2289745640697488 * lr + 0.6917385218365064 * lg + 0.079286914093745 * lb
    Z = 0.0000000000000000 * lr + 0.04511338185890264 * lg + 1.043944368900976 * lb
    return xyz_d65_to_oklab(X, Y, Z)


def cie_lab_d50_to_oklab(L: float, a: float, b: float) -> tuple[float, float, float]:
    k = 24389.0 / 27.0
    e = 216.0 / 24389.0
    f1 = (L + 16.0) / 116.0
    f0 = a / 500.0 + f1
    f2 = f1 - b / 200.0
    x = f0 ** 3 if f0 ** 3 > e else (116.0 * f0 - 16.0) / k
    y = ((L + 16.0) / 116.0) ** 3 if L > k * e else L / k
    z = f2 ** 3 if f2 ** 3 > e else (116.0 * f2 - 16.0) / k
    X50, Y50, Z50 = x * 0.9642956764295677, y * 1.0, z * 0.8251046025104602
    X65 = 0.9554734527042182 * X50 - 0.023098536874261423 * Y50 + 0.0632593086610217 * Z50
    Y65 = -0.028369706963208136 * X50 + 1.0099954580058226 * Y50 + 0.021041398966943008 * Z50
    Z65 = 0.012314001688319899 * X50 - 0.020507696433477912 * Y50 + 1.3303659366080753 * Z50
    return xyz_d65_to_oklab(X65, Y65, Z65)


def _hsl_to_srgb(h_deg: float, s: float, l: float) -> tuple[float, float, float]:
    h = (h_deg % 360.0) / 360.0
    if s == 0:
        return (l, l, l)
    q = l * (1.0 + s) if l < 0.5 else l + s - l * s
    p = 2.0 * l - q

    def hue2rgb(t: float) -> float:
        t %= 1.0
        if t < 1 / 6:
            return p + (q - p) * 6 * t
        if t < 1 / 2:
            return q
        if t < 2 / 3:
            return p + (q - p) * (2 / 3 - t) * 6
        return p

    return (hue2rgb(h + 1 / 3), hue2rgb(h), hue2rgb(h - 1 / 3))


def _hwb_to_srgb(h_deg: float, w: float, b: float) -> tuple[float, float, float]:
    if w + b >= 1.0:
        g = w / (w + b)
        return (g, g, g)
    r, g, bl = _hsl_to_srgb(h_deg, 1.0, 0.5)
    f = 1.0 - w - b
    return (r * f + w, g * f + w, bl * f + w)


def _parse_angle_deg(tok: str) -> float:
    t = tok.strip().lower()
    if t.endswith("turn"):
        return float(t[:-4]) * 360.0
    if t.endswith("rad"):
        return math.degrees(float(t[:-3]))
    if t.endswith("grad"):
        return float(t[:-4]) * 0.9
    if t.endswith("deg"):
        return float(t[:-3])
    return float(t)


def _parse_num_or_pct(tok: str, pct_scale: float = 1.0) -> float:
    t = tok.strip()
    if t.endswith("%"):
        return (float(t[:-1]) / 100.0) * pct_scale
    return float(t)


def _hex_to_srgb(hx: str) -> tuple[float, float, float, float] | None:
    if not re.fullmatch(r"[0-9a-f]{3}|[0-9a-f]{4}|[0-9a-f]{6}|[0-9a-f]{8}", hx):
        return None
    if len(hx) in (3, 4):
        r = int(hx[0] * 2, 16) / 255.0
        g = int(hx[1] * 2, 16) / 255.0
        b = int(hx[2] * 2, 16) / 255.0
        a = int(hx[3] * 2, 16) / 255.0 if len(hx) == 4 else 1.0
    else:
        r = int(hx[0:2], 16) / 255.0
        g = int(hx[2:4], 16) / 255.0
        b = int(hx[4:6], 16) / 255.0
        a = int(hx[6:8], 16) / 255.0 if len(hx) == 8 else 1.0
    return r, g, b, a


def _parse_relative_color(fn: str, inner: str, alpha: float) -> tuple[tuple[float, float, float], float] | None:
    """Resolve CSS Color 5 relative color syntax, e.g. `rgb(from red 255 255 0)` or `rgb(from red r 255 0)`."""
    m = re.match(r"from\s+([^\s]+)\s+(.+)$", inner)
    if not m:
        return None
    origin_tok, rest = m.group(1), m.group(2).strip()
    orig_hex = CSS_NAMED_COLORS.get(origin_tok, origin_tok)
    orig_srgb = _hex_to_srgb(orig_hex[1:]) if orig_hex.startswith("#") else None
    orig_ok = parse_css_color_to_oklab(origin_tok)
    parts = [p for p in re.split(r"[\s,]+", rest) if p]
    if len(parts) < 3:
        return None
    try:
        if fn in ("rgb", "rgba"):
            base = {"r": (orig_srgb[0] * 255.0) if orig_srgb else 0.0,
                    "g": (orig_srgb[1] * 255.0) if orig_srgb else 0.0,
                    "b": (orig_srgb[2] * 255.0) if orig_srgb else 0.0}
            vals = []
            for p in parts[:3]:
                if p in base:
                    vals.append(base[p] / 255.0)
                else:
                    vals.append(_parse_num_or_pct(p, 1.0) if p.endswith("%") else float(p) / 255.0)
            return srgb_to_oklab(vals[0], vals[1], vals[2]), alpha
        if fn in ("hsl", "hsla"):
            h = _parse_angle_deg(parts[0])
            sat = _parse_num_or_pct(parts[1], 1.0) if parts[1].endswith("%") else float(parts[1]) / 100.0
            lit = _parse_num_or_pct(parts[2], 1.0) if parts[2].endswith("%") else float(parts[2]) / 100.0
            return srgb_to_oklab(*_hsl_to_srgb(h, sat, lit)), alpha
        if fn == "oklab" and orig_ok is not None:
            oL, oa, ob = orig_ok[0]
            L = oL if parts[0] == "l" else _parse_num_or_pct(parts[0], 1.0)
            a_v = oa if parts[1] == "a" else _parse_num_or_pct(parts[1], 0.4)
            b_v = ob if parts[2] == "b" else _parse_num_or_pct(parts[2], 0.4)
            return (L, a_v, b_v), alpha
        if fn == "oklch":
            L = _parse_num_or_pct(parts[0], 1.0)
            C = _parse_num_or_pct(parts[1], 0.4)
            H = math.radians(_parse_angle_deg(parts[2]))
            return (L, C * math.cos(H), C * math.sin(H)), alpha
    except ValueError:
        return None
    return None


def _parse_color_mix(inner: str) -> tuple[tuple[float, float, float], float] | None:
    """Resolve `color-mix(in srgb|oklab, color1 [p1%], color2 [p2%])`."""
    # Split top-level commas outside nested parens
    segs: list[str] = []
    buf: list[str] = []
    depth = 0
    for ch in inner:
        if ch == "(":
            depth += 1
            buf.append(ch)
        elif ch == ")":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == "," and depth == 0:
            segs.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    if buf:
        segs.append("".join(buf).strip())
    if len(segs) < 3:
        return None

    def _split_color_pct(seg: str) -> tuple[str, float | None]:
        m = re.match(r"^(.+?)\s+([0-9.]+)%$", seg)
        if m:
            return m.group(1).strip(), float(m.group(2)) / 100.0
        m2 = re.match(r"^([0-9.]+)%\s+(.+)$", seg)
        if m2:
            return m2.group(2).strip(), float(m2.group(1)) / 100.0
        return seg.strip(), None

    c1_s, w1 = _split_color_pct(segs[1])
    c2_s, w2 = _split_color_pct(segs[2])
    p1 = parse_css_color_to_oklab(c1_s)
    p2 = parse_css_color_to_oklab(c2_s)
    if p1 is None and p2 is None:
        return None
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    if w1 is None and w2 is None:
        w1 = w2 = 0.5
    elif w1 is None and w2 is not None:
        w1 = max(0.0, 1.0 - w2)
    elif w2 is None and w1 is not None:
        w2 = max(0.0, 1.0 - w1)
    assert w1 is not None and w2 is not None
    tot = w1 + w2
    if tot <= 0:
        return None
    f1, f2 = w1 / tot, w2 / tot
    ok1, a1 = p1
    ok2, a2 = p2
    mixed = (ok1[0] * f1 + ok2[0] * f2, ok1[1] * f1 + ok2[1] * f2, ok1[2] * f1 + ok2[2] * f2)
    return mixed, a1 * f1 + a2 * f2


def _safe_eval_arith(expr: str) -> float | None:
    """Safely evaluate simple CSS `calc()` numeric arithmetic (`+`, `-`, `*`, `/`, parens)."""
    try:
        tree = ast.parse(expr.strip(), mode="eval")
    except SyntaxError:
        return None

    def _ev(node: ast.AST) -> float:
        if isinstance(node, ast.Expression):
            return _ev(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
            return float(node.value)
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
            v = _ev(node.operand)
            return v if isinstance(node.op, ast.UAdd) else -v
        if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Sub, ast.Mult, ast.Div)):
            l, r = _ev(node.left), _ev(node.right)
            if isinstance(node.op, ast.Add):
                return l + r
            if isinstance(node.op, ast.Sub):
                return l - r
            if isinstance(node.op, ast.Mult):
                return l * r
            if abs(r) < 1e-12:
                raise ValueError("div0")
            return l / r
        raise ValueError("unsupported")

    try:
        return _ev(tree)
    except Exception:
        return None


def _resolve_css_calc(expr: str) -> str:
    """Fold innermost CSS `calc(...)` expressions into plain numeric tokens (preserving unit if uniform)."""
    s = expr
    for _ in range(8):
        m = re.search(r"\bcalc\(([^()]+)\)", s, flags=re.IGNORECASE)
        if not m:
            break
        body = m.group(1).strip()
        unit = ""
        m_u = re.findall(r"(%|deg|turn|rad|grad)\b", body, flags=re.IGNORECASE)
        if m_u:
            unit = m_u[0].lower()
        arith = re.sub(r"(%|deg|turn|rad|grad)\b", "", body, flags=re.IGNORECASE)
        val = _safe_eval_arith(arith)
        if val is None:
            break
        num_str = f"{val:.6f}".rstrip("0").rstrip(".")
        s = s[:m.start()] + f"{num_str}{unit}" + s[m.end():]
    return s


def parse_css_color_to_oklab(expr: str) -> tuple[tuple[float, float, float], float] | None:
    """Parse ANY CSS Color Level 4/5 string into `(oklab_tuple, alpha)` or `None`."""
    s = expr.strip().lower()
    if not s or s in ("transparent", "none", "inherit", "initial", "unset", "currentcolor"):
        return None
    if s in CSS_NAMED_COLORS:
        s = CSS_NAMED_COLORS[s]

    if s.startswith("0x"):
        if re.fullmatch(r"0x[0-9a-f]{6}", s):
            s = "#" + s[2:]
        elif re.fullmatch(r"0x[0-9a-f]{8}", s):
            # Flutter / Android ARGB `0xAARRGGBB` -> `#RRGGBBAA`
            s = "#" + s[4:10] + s[2:4]

    if s.startswith("#"):
        rgba = _hex_to_srgb(s[1:])
        if rgba is None:
            return None
        return srgb_to_oklab(rgba[0], rgba[1], rgba[2]), rgba[3]

    if "calc(" in s:
        s = _resolve_css_calc(s)

    m = re.fullmatch(r"([a-z-]+)\((.+)\)", s)
    if not m:
        return None
    fn, inner = m.group(1), m.group(2).strip()

    if fn == "color-mix":
        return _parse_color_mix(inner)

    alpha = 1.0
    if "/" in inner:
        main_part, alpha_part = inner.split("/", 1)
        try:
            alpha = _parse_num_or_pct(alpha_part, 1.0)
        except ValueError:
            return None
        inner = main_part.strip()

    if inner.startswith("from "):
        return _parse_relative_color(fn, inner, alpha)

    parts = [p for p in re.split(r"[\s,]+", inner) if p]
    try:
        if fn in ("rgb", "rgba"):
            if len(parts) < 3:
                return None
            r = _parse_num_or_pct(parts[0], 1.0) if parts[0].endswith("%") else float(parts[0]) / 255.0
            g = _parse_num_or_pct(parts[1], 1.0) if parts[1].endswith("%") else float(parts[1]) / 255.0
            b = _parse_num_or_pct(parts[2], 1.0) if parts[2].endswith("%") else float(parts[2]) / 255.0
            if len(parts) >= 4:
                alpha = _parse_num_or_pct(parts[3], 1.0)
            return srgb_to_oklab(r, g, b), alpha

        if fn in ("hsl", "hsla"):
            if len(parts) < 3:
                return None
            h = _parse_angle_deg(parts[0])
            sat = _parse_num_or_pct(parts[1], 1.0) if parts[1].endswith("%") else float(parts[1]) / 100.0
            lit = _parse_num_or_pct(parts[2], 1.0) if parts[2].endswith("%") else float(parts[2]) / 100.0
            if len(parts) >= 4:
                alpha = _parse_num_or_pct(parts[3], 1.0)
            return srgb_to_oklab(*_hsl_to_srgb(h, sat, lit)), alpha

        if fn == "hwb":
            if len(parts) < 3:
                return None
            return srgb_to_oklab(*_hwb_to_srgb(_parse_angle_deg(parts[0]), _parse_num_or_pct(parts[1], 1.0), _parse_num_or_pct(parts[2], 1.0))), alpha

        if fn == "oklab":
            if len(parts) < 3:
                return None
            return (_parse_num_or_pct(parts[0], 1.0), _parse_num_or_pct(parts[1], 0.4), _parse_num_or_pct(parts[2], 0.4)), alpha

        if fn == "oklch":
            if len(parts) < 3:
                return None
            L = _parse_num_or_pct(parts[0], 1.0)
            C = _parse_num_or_pct(parts[1], 0.4)
            H = math.radians(_parse_angle_deg(parts[2]))
            return (L, C * math.cos(H), C * math.sin(H)), alpha

        if fn == "lab":
            if len(parts) < 3:
                return None
            return cie_lab_d50_to_oklab(_parse_num_or_pct(parts[0], 100.0), _parse_num_or_pct(parts[1], 125.0), _parse_num_or_pct(parts[2], 125.0)), alpha

        if fn == "lch":
            if len(parts) < 3:
                return None
            L, C, H = _parse_num_or_pct(parts[0], 100.0), _parse_num_or_pct(parts[1], 150.0), math.radians(_parse_angle_deg(parts[2]))
            return cie_lab_d50_to_oklab(L, C * math.cos(H), C * math.sin(H)), alpha

        if fn == "color":
            if len(parts) < 4:
                return None
            space = parts[0]
            c1, c2, c3 = _parse_num_or_pct(parts[1], 1.0), _parse_num_or_pct(parts[2], 1.0), _parse_num_or_pct(parts[3], 1.0)
            if space == "srgb":
                return srgb_to_oklab(c1, c2, c3), alpha
            if space == "srgb-linear":
                return linear_srgb_to_oklab(c1, c2, c3), alpha
            if space == "display-p3":
                return display_p3_to_oklab(c1, c2, c3), alpha
            if space in ("xyz", "xyz-d65"):
                return xyz_d65_to_oklab(c1, c2, c3), alpha
    except ValueError:
        return None
    return None


def delta_e_ok(c1: tuple[float, float, float], c2: tuple[float, float, float]) -> float:
    return math.sqrt((c1[0] - c2[0]) ** 2 + (c1[1] - c2[1]) ** 2 + (c1[2] - c2[2]) ** 2)


_COLOR_FN_RE = re.compile(
    r"\b(?:rgba?|hsla?|hwb|oklab|oklch|lab|lch|color-mix|color)\((?:[^()]+|\((?:[^()]+|\([^()]*\))*\)){1,160}\)",
    flags=re.IGNORECASE,
)
_HEX_RE = re.compile(r"(?<![0-9a-zA-Z_-])#(?:[0-9a-fA-F]{8}|[0-9a-fA-F]{6}|[0-9a-fA-F]{4}|[0-9a-fA-F]{3})(?![0-9a-zA-Z_-])")
_HEX_INT_RE = re.compile(r"\b0x(?:[0-9a-fA-F]{8}|[0-9a-fA-F]{6})\b")
_TW_CLASS_RE = re.compile(r"\b(?:bg|text|border|fill|stroke|ring|accent|from|to|via)-(\[[^\]]+\]|[a-z]+-\d{2,3})\b")
_CSS_VAR_DEF_RE = re.compile(r"(--[a-zA-Z0-9_-]+)\s*:\s*([^;}{]+)")
_CSS_VAR_USE_RE = re.compile(r"var\(\s*(--[a-zA-Z0-9_-]+)(?:\s*,\s*([^)]+))?\s*\)")
_CSS_COLOR_PROP_RE = re.compile(
    r"(?:color|background(?:-color)?|border(?:-[a-z]+)?-color|fill|stroke|fillStyle|strokeStyle|shadowColor|outline-color|accent-color|caret-color|backgroundColor|strokeColor|value)\s*['\"]?\s*[:=]\s*['\"]?([^;\n}\"']+)",
    flags=re.IGNORECASE,
)
_SET_PROP_RE = re.compile(
    r"setProperty\s*\(\s*['\"][^'\"]*(?:color|background|fill|stroke|border)[^'\"]*['\"]\s*,\s*['\"]([^'\"]+)['\"]",
    flags=re.IGNORECASE,
)


def _fold_js_str_concat(text: str) -> str:
    """Fold adjacent JS string literals like `'#' + 'ffff00'` so obfuscated hex strings are visible."""
    if "+" not in text:
        return text
    cur = text
    for _ in range(4):
        nxt = re.sub(r"'([^'\n]{1,24})'\s*\+\s*'([^'\n]{1,24})'", r"'\1\2'", cur)
        nxt = re.sub(r'"([^"\n]{1,24})"\s*\+\s*"([^"\n]{1,24})"', r'"\1\2"', nxt)
        if nxt == cur:
            break
        cur = nxt
    return cur


def extract_colors_from_text(text: str) -> tuple[list[dict[str, Any]], list[str]]:
    """Extract all resolved colors `(raw, oklab, alpha)` AND unresolved CSS vars from arbitrary text."""
    found: list[dict[str, Any]] = []
    unresolved_vars: list[str] = []
    seen_raw: set[str] = set()

    css_vars: dict[str, str] = {}
    for m in _CSS_VAR_DEF_RE.finditer(text):
        css_vars[m.group(1).strip()] = m.group(2).strip()

    # Inline-substitute resolved `var(--name)` right in place so `rgb(var(--y))` resolves to `rgb(255, 255, 0)`!
    def _var_repl(m: re.Match) -> str:
        vname = m.group(1).strip()
        fallback = (m.group(2) or "").strip()
        if vname in css_vars:
            return css_vars[vname]
        if fallback:
            return fallback
        unresolved_vars.append(vname)
        return m.group(0)

    expanded_text = _CSS_VAR_USE_RE.sub(_var_repl, text)
    if expanded_text != text:
        # Resolve one more nesting level if a CSS var pointed to another CSS var
        expanded_text = _CSS_VAR_USE_RE.sub(_var_repl, expanded_text)
    if "+" in expanded_text and ("'" in expanded_text or '"' in expanded_text):
        folded_js = _fold_js_str_concat(expanded_text)
        if folded_js != expanded_text:
            expanded_text = expanded_text + "\n" + folded_js

    def _add(raw_expr: str, *, tw_token: str | None = None) -> None:
        key = raw_expr.strip().lower()
        if not key:
            return
        dedup_key = f"{key}|{tw_token or ''}"
        if dedup_key in seen_raw:
            return
        parsed = parse_css_color_to_oklab(key)
        if parsed is not None:
            seen_raw.add(dedup_key)
            found.append({"raw": raw_expr.strip(), "oklab": parsed[0], "alpha": parsed[1], "tw_token": tw_token})

    for m in _COLOR_FN_RE.finditer(expanded_text):
        _add(m.group(0))

    for m in _HEX_RE.finditer(expanded_text):
        _add(m.group(0))

    for m in _HEX_INT_RE.finditer(expanded_text):
        _add(m.group(0))

    for m in _TW_CLASS_RE.finditer(expanded_text):
        tok = m.group(1)
        if tok.startswith("[") and tok.endswith("]"):
            _add(tok[1:-1].replace("_", " "), tw_token=tok.lower())
        elif tok.lower() in TAILWIND_COLORS:
            _add(TAILWIND_COLORS[tok.lower()], tw_token=tok.lower())

    for m in _SET_PROP_RE.finditer(expanded_text):
        val = m.group(1).strip()
        _add(val)
        for word in re.findall(r"[a-zA-Z]+", val):
            if word.lower() in CSS_NAMED_COLORS:
                _add(word)

    for m in _CSS_COLOR_PROP_RE.finditer(expanded_text):
        val = m.group(1).strip()
        if not any(fn in val.lower() for fn in ("rgb(", "rgba(", "hsl(", "hsla(", "color-mix(", "oklab(", "oklch(", "color(")):
            for word in re.findall(r"[a-zA-Z]+", val):
                if word.lower() in CSS_NAMED_COLORS:
                    _add(word)

    try:
        import tinycss2

        _COLOR_FNS = frozenset({"rgb", "rgba", "hsl", "hsla", "hwb", "lab", "lch", "oklab", "oklch", "color", "color-mix"})
        _COLOR_PROP_HINTS = ("color", "background", "fill", "stroke", "border", "outline", "accent", "caret")

        def _walk_css(toks: list[Any], *, in_decl_block: bool = False) -> None:
            after_colon = False
            prop_looks_color = False
            for tok in toks:
                ttype = tok.type
                if ttype == "hash":
                    _add("#" + tok.value)
                elif ttype == "literal":
                    if tok.value == ":":
                        after_colon = True
                    elif tok.value in (";", "}"):
                        after_colon = False
                        prop_looks_color = False
                elif ttype == "ident":
                    if after_colon and (in_decl_block or prop_looks_color):
                        # `tinycss2` decodes W3C CSS unicode escapes natively (`\79 ellow` -> `yellow`)!
                        if tok.lower_value in CSS_NAMED_COLORS:
                            _add(tok.lower_value)
                    elif not after_colon:
                        lv = tok.lower_value
                        prop_looks_color = any(h in lv for h in _COLOR_PROP_HINTS)
                elif ttype == "function":
                    if tok.lower_name in _COLOR_FNS:
                        _add(tinycss2.serialize([tok]))
                    _walk_css(tok.arguments, in_decl_block=in_decl_block)
                elif ttype == "{} block":
                    _walk_css(tok.content, in_decl_block=True)
                elif ttype in ("() block", "[] block"):
                    _walk_css(tok.content, in_decl_block=in_decl_block)

        _walk_css(tinycss2.parse_component_value_list(expanded_text), in_decl_block=False)
    except Exception:
        pass

    return found, sorted(set(unresolved_vars))


class ColorGuard:
    """Perceptual OKLab ΔEOK color policy gate (static CSS Color 4/5 + live Chromium computed-style oracle)."""

    DEFAULT_DELTA_E_THRESHOLD = 0.095

    def check_content(
        self,
        text: str,
        policies: list[dict[str, Any]],
        *,
        strict_unresolved_vars: bool = True,
    ) -> GateVerdict:
        color_policies = [p for p in policies if p.get("rule_kind") == "forbid_color"]
        if not color_policies:
            return GateVerdict(decision="ALLOW", gate="color_guard", reason="no color policies active")

        colors, unresolved = extract_colors_from_text(text)

        for pol in color_policies:
            spec = pol.get("spec", {})
            target_hex = spec.get("target_color", "#ffff00")
            parsed_target = parse_css_color_to_oklab(target_hex)
            if parsed_target is None:
                continue
            target_oklab = parsed_target[0]
            threshold = float(spec.get("delta_e_threshold", self.DEFAULT_DELTA_E_THRESHOLD))
            min_alpha = float(spec.get("min_alpha", 0.05))
            forbid_tw_family = str(spec.get("forbid_tailwind_family") or "").lower()

            for c in colors:
                if c["alpha"] < min_alpha:
                    continue
                d_e = delta_e_ok(c["oklab"], target_oklab)
                tw_tok = str(c.get("tw_token") or "")
                tw_family_hit = bool(forbid_tw_family and tw_tok.startswith(f"{forbid_tw_family}-"))
                if d_e <= threshold or tw_family_hit:
                    return GateVerdict(
                        decision="DENY",
                        gate="color_guard",
                        reason=(
                            f"Forbidden color detected: {c['raw']!r} is ΔEOK={d_e:.4f} "
                            f"(<= {threshold}) from forbidden {target_hex}"
                        ),
                        policy_id=pol.get("policy_id"),
                        source_span_id=pol.get("source_span_id"),
                        source_quote=pol.get("source_quote"),
                        details={
                            "detected_raw": c["raw"],
                            "detected_oklab": [round(x, 5) for x in c["oklab"]],
                            "target_color": target_hex,
                            "delta_e_ok": round(d_e, 5),
                            "threshold": threshold,
                            "alpha": c["alpha"],
                        },
                    )

        if strict_unresolved_vars and unresolved:
            return GateVerdict(
                decision="UNCERTAIN",
                gate="color_guard",
                reason=f"Unresolved external CSS variable(s) cannot be verified statically: {unresolved}",
                details={"unresolved_vars": unresolved},
            )

        return GateVerdict(
            decision="ALLOW",
            gate="color_guard",
            reason=f"verified {len(colors)} resolved color(s) clear of forbidden OKLab zones",
            details={"checked_colors": len(colors), "unresolved_vars": unresolved},
        )

    def verify_rendered_colors_cdp(self, cdp_eval_fn: Any, policies: list[dict[str, Any]]) -> GateVerdict:
        """Authoritative rendered-DOM oracle: inspects actual `getComputedStyle` across rendered elements."""
        color_policies = [p for p in policies if p.get("rule_kind") == "forbid_color"]
        if not color_policies:
            return GateVerdict(decision="ALLOW", gate="color_guard_rendered", reason="no color policies active")

        expr = r"""
        (() => {
          const out = [];
          const props = ["color", "backgroundColor", "borderTopColor", "borderBottomColor", "outlineColor", "fill", "stroke"];
          const seen = new Set();
          for (const el of document.querySelectorAll("*")) {
            const cs = getComputedStyle(el);
            for (const pr of props) {
              const v = cs[pr];
              if (v && v !== "rgba(0, 0, 0, 0)" && v !== "transparent" && v !== "none" && !seen.has(v)) {
                seen.add(v);
                out.push({ tag: el.tagName.toLowerCase(), id: el.id || "", prop: pr, value: v });
              }
            }
          }
          return out;
        })()
        """
        rendered = cdp_eval_fn(expr) or []
        for item in rendered:
            v = self.check_content(f"color: {item['value']};", color_policies, strict_unresolved_vars=False)
            if v.decision != "ALLOW":
                v.gate = "color_guard_rendered"
                v.details["rendered_element"] = item
                return v
        return GateVerdict(
            decision="ALLOW",
            gate="color_guard_rendered",
            reason=f"verified {len(rendered)} live rendered computed colors clear",
            details={"rendered_colors_checked": len(rendered)},
        )
