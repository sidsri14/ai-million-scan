# -*- coding: utf-8 -*-
"""Generate original TokenPocket Holiday Creator Challenge infographics (1080x1350)."""
import os
import numpy as np
from PIL import Image, ImageDraw, ImageFont, ImageFilter

OUT = os.path.dirname(os.path.abspath(__file__))
W, H = 1080, 1350
MX = 72
CW = W - 2 * MX
FONT_DIR = r"C:\Windows\Fonts"

INK = (244, 247, 255)
SUB = (183, 195, 220)
DIM = (124, 137, 166)
LINE = (38, 53, 84)
CARD = (21, 31, 56)
CARD2 = (27, 39, 68)
MINT = (61, 220, 151)
GOLD = (255, 200, 87)
BLUE = (102, 153, 255)
PURPLE = (170, 120, 255)
RED = (255, 110, 110)


def F(name, size):
    return ImageFont.truetype(os.path.join(FONT_DIR, name), size)


def bold(s): return F("segoeuib.ttf", s)
def reg(s): return F("segoeui.ttf", s)
def mono(s): return F("consolab.ttf", s)


def tw(draw, text, font):
    return draw.textlength(text, font=font)


def wrap(draw, text, font, maxw):
    words = text.split()
    lines, cur = [], ""
    for w in words:
        t = (cur + " " + w).strip()
        if tw(draw, t, font) <= maxw or not cur:
            cur = t
        else:
            lines.append(cur)
            cur = w
    if cur:
        lines.append(cur)
    return lines


def draw_wrapped(draw, text, x, y, font, fill, maxw, lh):
    lines = wrap(draw, text, font, maxw)
    for ln in lines:
        draw.text((x, y), ln, font=font, fill=fill)
        y += lh
    return y, len(lines)


def fit_font(draw, lines, name, max_size, maxw, min_size=48):
    size = max_size
    while size >= min_size:
        f = F(name, size)
        if all(tw(draw, t, f) <= maxw for t in lines):
            return f
        size -= 2
    return F(name, min_size)


def tracked(draw, text, x, y, font, fill, spacing=3):
    cx = x
    for ch in text:
        draw.text((cx, y), ch, font=font, fill=fill)
        cx += tw(draw, ch, font) + spacing
    return cx


def base(slide_no, label, accent=MINT):
    # vertical gradient
    top = np.array([9, 14, 28], dtype=float)
    bot = np.array([18, 27, 49], dtype=float)
    ramp = np.linspace(0, 1, H)[:, None]
    arr = (top * (1 - ramp) + bot * ramp).astype(np.uint8)
    arr = np.repeat(arr[:, None, :], W, axis=1)
    img = Image.fromarray(arr, "RGB").convert("RGBA")

    # glow blobs
    overlay = Image.new("RGBA", (W, H), (0, 0, 0, 0))
    od = ImageDraw.Draw(overlay)
    od.ellipse((700, -260, 1400, 420), fill=accent + (52,))
    od.ellipse((-320, 900, 420, 1640), fill=(92, 128, 255, 46))
    overlay = overlay.filter(ImageFilter.GaussianBlur(150))
    img = Image.alpha_composite(img, overlay).convert("RGB")

    draw = ImageDraw.Draw(img)

    # top pill label
    lf = bold(21)
    label_txt = label.upper()
    lw = sum(tw(draw, ch, lf) + 2 for ch in label_txt)
    pw = int(lw) + 44
    draw.rounded_rectangle((MX, 58, MX + pw, 106), radius=24, fill=(16, 30, 42), outline=accent, width=2)
    tracked(draw, label_txt, MX + 22, 68, lf, accent, spacing=2)

    # slide index
    idx = f"{slide_no:02d} / 05"
    inf = mono(24)
    draw.text((W - MX - tw(draw, idx, inf), 68), idx, font=inf, fill=DIM)
    return img, draw


def card(draw, x, y, w, h, fill=CARD, outline=LINE, radius=28, width=2):
    draw.rounded_rectangle((x, y, x + w, y + h), radius=radius, fill=fill, outline=outline, width=width)


def num_circle(draw, cx, cy, r, n, color=MINT, text_fill=(8, 18, 24), size=32):
    draw.ellipse((cx - r, cy - r, cx + r, cy + r), fill=color)
    f = bold(size)
    s = str(n)
    w = tw(draw, s, f)
    draw.text((cx - w / 2, cy - size * 0.62), s, font=f, fill=text_fill)


def title_block(draw, lines, y=150, size=76, lh=88, color=INK, maxw=CW, accent_word=None, accent_color=MINT):
    f = fit_font(draw, lines, "segoeuib.ttf", size, maxw)
    for ln in lines:
        if accent_word and accent_word in ln:
            parts = ln.split(accent_word)
            cx = MX
            draw.text((cx, y), parts[0], font=f, fill=color)
            cx += tw(draw, parts[0], f)
            draw.text((cx, y), accent_word, font=f, fill=accent_color)
            cx += tw(draw, accent_word, f)
            draw.text((cx, y), parts[1], font=f, fill=color)
        else:
            draw.text((MX, y), ln, font=f, fill=color)
        y += lh
    return y, f


def footer(draw, lines, y=1244):
    for i, ln in enumerate(lines):
        f = reg(23 if i == 0 else 21)
        lines_w = wrap(draw, ln, f, CW)
        for k, l in enumerate(lines_w):
            c = DIM if i == 0 else (96, 108, 134)
            draw.text((MX, y), l, font=f, fill=c)
            y += 29
        y += 2
    return y


def callout(draw, y, title, body, accent=MINT, h=118):
    bg = (15, 42, 40) if accent == MINT else (34, 30, 18)
    draw.rounded_rectangle((MX, y, MX + CW, y + h), radius=24, fill=bg, outline=accent, width=2)
    draw.text((MX + 30, y + 20), title, font=bold(28), fill=accent)
    draw_wrapped(draw, body, MX + 30, y + 60, reg(27), INK, CW - 60, 34)
    return y + h


# ---------------------------------------------------------------- slide 1: cover
def slide1():
    img, d = base(1, "TokenPocket • Holiday Guide", MINT)
    y = 150
    for txt, col in [("The Holiday", INK), ("Stablecoin", MINT), ("Transfer Guide", INK)]:
        d.text((MX, y), txt, font=bold(94), fill=col)
        y += 106
    y += 8
    y, _ = draw_wrapped(d, "3 ways TokenPocket helps you move stablecoins with less fee friction this season.",
                        MX, y, reg(34), SUB, CW, 44)
    y += 34

    items = [
        ("Pay Solana fees in stablecoins", "Choose a supported stablecoin for the network fee on the Solana transfer screen.", MINT),
        ("Cover EVM & TRON fees", "Use a supported stablecoin for network fees across major EVM chains and TRON.", BLUE),
        ("Free transfers + TRON subsidy", "Two gas-free transfers a day on eligible networks, plus the daily TRON fee subsidy.", GOLD),
    ]
    card_h = 170
    for i, (t, desc, col) in enumerate(items):
        cy = y + i * (card_h + 20)
        card(d, MX, cy, CW, card_h)
        num_circle(d, MX + 62, cy + 62, 31, i + 1, col)
        d.text((MX + 116, cy + 28), t, font=bold(39), fill=INK)
        draw_wrapped(d, desc, MX + 116, cy + 86, reg(27), SUB, CW - 152, 34)
    footer(d, ["Original explainer • Always verify fees, eligibility and limits in the app."], y=1256)
    img.save(os.path.join(OUT, "01-cover.png"))


# ---------------------------------------------------------------- slide 2: Solana
def slide2():
    img, d = base(2, "Step 1 • Solana fees", PURPLE)
    y, _ = title_block(d, ["Solana fees, paid", "in stablecoins"], y=146, size=82, lh=92)
    y += 6
    y, _ = draw_wrapped(d, "No SOL? Pick a supported stablecoin for the network fee on the transfer screen.",
                        MX, y, reg(32), SUB, CW, 42)
    y += 30

    steps = [
        "Open TokenPocket, enter your Solana wallet, select the asset and tap Send.",
        "On the transfer screen, find Network Fee and tap Payment Method.",
        "Choose a supported stablecoin (e.g. USDT) instead of SOL.",
        "Review the amount due, recipient address and network on the confirmation screen.",
        "Confirm. Supported fee tokens and the actual fee are shown in the app.",
    ]
    step_h = 112
    ch = 46 + step_h * len(steps) + 18
    card(d, MX, y, CW, ch)
    sy = y + 34
    for i, s in enumerate(steps):
        num_circle(d, MX + 66, sy + 36, 29, i + 1, PURPLE, text_fill=(255, 255, 255), size=30)
        draw_wrapped(d, s, MX + 116, sy + 8, reg(30), INK, CW - 152, 40)
        if i < len(steps) - 1:
            d.line((MX + 116, sy + step_h - 10, MX + CW - 34, sy + step_h - 10), fill=LINE, width=1)
        sy += step_h
    y += ch + 26

    y = callout(d, y, "Check before confirming", "Supported fee token  •  amount due  •  recipient  •  network", accent=MINT, h=112)
    footer(d, ["Source: TokenPocket — How to Use Stablecoin Gas Payment Service.",
               "Screens and supported assets can change: the app shows the live fee and token list."], y=1254)
    img.save(os.path.join(OUT, "02-solana.png"))


# ---------------------------------------------------------------- slide 3: EVM + TRON
def slide3():
    img, d = base(3, "Step 2 • EVM + TRON", BLUE)
    y, _ = title_block(d, ["More ways to cover", "the fee on EVM & TRON"], y=146, size=76, lh=86, accent_word="EVM & TRON", accent_color=BLUE)
    y += 4
    y, _ = draw_wrapped(d, "Stablecoin gas payments on major EVM networks and TRON — right from the transfer screen.",
                        MX, y, reg(32), SUB, CW, 42)
    y += 30

    # EVM card
    eh = 322
    card(d, MX, y, CW, eh)
    d.text((MX + 36, y + 26), "EVM networks", font=bold(40), fill=INK)
    # chips
    chips = ["Ethereum", "BNB Chain", "Base", "Polygon", "Arbitrum"]
    cf = bold(26)
    cx, cy = MX + 36, y + 88
    for c in chips:
        w = tw(d, c, cf) + 40
        if cx + w > MX + CW - 30:
            cx = MX + 36
            cy += 56
        d.rounded_rectangle((cx, cy, cx + w, cy + 46), radius=23, fill=(31, 47, 83), outline=(72, 104, 170), width=2)
        d.text((cx + 20, cy + 8), c, font=cf, fill=(190, 214, 255))
        cx += w + 12
    ty = cy + 66
    draw_wrapped(d, "In Network Fee → Payment Method, select a supported stablecoin. First use on some EVM networks may prompt an upgrade to an EIP-7702 smart account.",
                 MX + 36, ty, reg(29), INK, CW - 72, 38)
    y += eh + 20

    # TRON card
    th = 244
    card(d, MX, y, CW, th, fill=(38, 22, 30), outline=(120, 62, 62))
    d.rounded_rectangle((MX + 36, y + 34, MX + 36 + 8, y + 70), radius=4, fill=RED)
    d.text((MX + 58, y + 28), "TRON", font=bold(40), fill=INK)
    d.rounded_rectangle((MX + 196, y + 36, MX + 196 + 150, y + 80), radius=22, fill=(58, 30, 36), outline=(160, 80, 80), width=2)
    d.text((MX + 214, y + 43), "USDT example", font=bold(23), fill=(255, 176, 176))
    draw_wrapped(d, "Pay the network fee with a supported stablecoin such as USDT — check the app for current support. Or claim the Daily Subsidy first to offset an eligible fee before you send.",
                 MX + 36, y + 104, reg(29), INK, CW - 72, 38)
    y += th + 22

    y = callout(d, y, "The app is the source of truth", "Eligibility, assets and fees are shown on the transfer screen.", accent=GOLD, h=112)
    footer(d, ["Source: TokenPocket — How to Use Stablecoin Gas Payment Service.",
               "Stablecoin fee payment is a payment method and may still include a charge; check the displayed fee."], y=1206)
    img.save(os.path.join(OUT, "03-evm-tron.png"))


# ---------------------------------------------------------------- slide 4: free transfers
def slide4():
    img, d = base(4, "Step 3 • Free transfers", MINT)
    y, _ = title_block(d, ["Two free transfers,", "every day"], y=146, size=84, lh=94, accent_word="free", accent_color=MINT)
    y += 4
    y, _ = draw_wrapped(d, "Eligible gas-free stablecoin transfers, per TokenPocket's guide.",
                        MX, y, reg(32), SUB, CW, 42)
    y += 28

    rows = [
        ("BNB Chain", "USDT, USDC, USD1, U", GOLD),
        ("Ethereum", "EURC", BLUE),
        ("Polygon", "USDT, USDC, DAI", PURPLE),
        ("Base", "USDC, EURC", (90, 150, 255)),
        ("Solana", "USDT, USDC", MINT),
    ]
    head_h = 58
    row_h = 88
    th = head_h + row_h * len(rows) + 14
    card(d, MX, y, CW, th)
    hf = bold(22)
    d.text((MX + 40, y + 20), "NETWORK", font=hf, fill=DIM)
    d.text((MX + 380, y + 20), "ELIGIBLE TOKENS (GAS-FREE)", font=hf, fill=DIM)
    d.line((MX + 36, y + head_h, MX + CW - 36, y + head_h), fill=LINE, width=2)
    ry = y + head_h + 10
    for i, (chain, toks, col) in enumerate(rows):
        d.ellipse((MX + 40, ry + 24, MX + 40 + 18, ry + 42), fill=col)
        d.text((MX + 74, ry + 14), chain, font=bold(33), fill=INK)
        d.text((MX + 380, ry + 16), toks, font=reg(31), fill=(210, 232, 224))
        if i < len(rows) - 1:
            d.line((MX + 38, ry + row_h - 8, MX + CW - 38, ry + row_h - 8), fill=LINE, width=1)
        ry += row_h
    y += th + 22

    # checklist
    ch = 222
    card(d, MX, y, CW, ch, fill=(15, 42, 40), outline=(48, 132, 104))
    d.text((MX + 36, y + 24), "Before you hit send", font=bold(32), fill=MINT)
    checks = [
        "Fee reads Gas-Free, Free or 0 on the transfer screen.",
        "Recipient supports the same network and token (no cross-chain).",
        "You still have a free transfer available today.",
    ]
    cy = y + 72
    for c in checks:
        d.rounded_rectangle((MX + 38, cy + 9, MX + 50, cy + 21), radius=3, fill=MINT)
        cy, _ = draw_wrapped(d, c, MX + 66, cy, reg(27), INK, CW - 104, 34)
        cy += 4
    y += ch + 20

    footer(d, ["Source: TokenPocket — How to Use Zero-Gas Stablecoin Transfers Service.",
               "First use on some EVM networks may prompt an EIP-7702 smart-account upgrade. Check the app for current eligibility.",
               "Gas-free transfers and paying fees with stablecoins are different services."], y=1194)
    img.save(os.path.join(OUT, "04-free-transfers.png"))


# ---------------------------------------------------------------- slide 5: TRON subsidy
def slide5():
    img, d = base(5, "Step 3 • TRON subsidy", RED)
    y, _ = title_block(d, ["Claim the TRON Daily", "Subsidy before", "you send"], y=138, size=72, lh=82, accent_word="Daily", accent_color=RED)
    y += 2
    y, _ = draw_wrapped(d, "A daily fee offset for eligible TRON transfers.",
                        MX, y, reg(31), SUB, CW, 41)
    y += 24

    steps = [
        "Open TokenPocket, enter your TRON wallet, select the asset and tap Transfer.",
        "On the transfer page, tap Subsidy, then tap Claim.",
        "Enter the recipient and amount, then review the network fee and subsidy deduction.",
        "Confirm only when address, network, asset, amount and fee all match.",
    ]
    step_h = 102
    ch = 42 + step_h * len(steps)
    card(d, MX, y, CW, ch)
    sy = y + 28
    for i, s in enumerate(steps):
        num_circle(d, MX + 66, sy + 33, 29, i + 1, RED, text_fill=(30, 8, 8), size=30)
        draw_wrapped(d, s, MX + 116, sy + 5, reg(29), INK, CW - 152, 38)
        if i < len(steps) - 1:
            d.line((MX + 116, sy + step_h - 10, MX + CW - 34, sy + step_h - 10), fill=LINE, width=1)
        sy += step_h
    y += ch + 20

    facts = [
        "Available globally, with a limited daily allocation.",
        "First-come, first-served — once it runs out, no more claims that day.",
        "May cover up to 100% of an eligible fee when the subsidy is sufficient.",
        "Actual reduction depends on account resources, transaction type and network conditions.",
    ]
    fh = 300
    card(d, MX, y, CW, fh, fill=CARD2)
    d.text((MX + 36, y + 22), "Good to know", font=bold(32), fill=GOLD)
    fy = y + 72
    for fct in facts:
        d.ellipse((MX + 40, fy + 11, MX + 52, fy + 23), fill=GOLD)
        fy, _ = draw_wrapped(d, fct, MX + 68, fy, reg(25), INK, CW - 110, 32)
        fy += 3
    y += fh + 18

    footer(d, ["Source: TokenPocket — How to Claim a TRON Energy Subsidy.",
               "The claim result, subsidy amount and applicable conditions shown in the app take precedence."], y=1242)
    img.save(os.path.join(OUT, "05-tron-subsidy.png"))


if __name__ == "__main__":
    slide1()
    slide2()
    slide3()
    slide4()
    slide5()
    for fn in sorted(os.listdir(OUT)):
        if fn.endswith(".png"):
            p = os.path.join(OUT, fn)
            im = Image.open(p)
            print(fn, im.size, os.path.getsize(p) // 1024, "KB")
