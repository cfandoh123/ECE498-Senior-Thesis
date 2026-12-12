from pathlib import Path
from PIL import Image, ImageDraw, ImageFont


OUT = Path(__file__).parent / "authenticated-dns-policy-flow.png"
WIDTH, HEIGHT = 1900, 1240
NAVY = "#17364D"
BLUE = "#276783"
TEXT = "#20313D"
MUTED = "#526675"
BOX = "#F3F7F9"
BORDER = "#8AA7B7"
WHITE = "#FFFFFF"

font_path = Path(r"C:\Windows\Fonts\arial.ttf")
bold_path = Path(r"C:\Windows\Fonts\arialbd.ttf")
head_font = ImageFont.truetype(str(bold_path), 36)
body_font = ImageFont.truetype(str(font_path), 28)
note_font = ImageFont.truetype(str(font_path), 23)

image = Image.new("RGB", (WIDTH, HEIGHT), WHITE)
draw = ImageDraw.Draw(image)

steps = [
    ("1. Operator policy", "DNS identity, endpoint address, required DoT or DoQ, and trust anchor"),
    ("2. Validate and retain identity  |  recursor/mod.rs", "Reject malformed policy, then keep the complete endpoint identity and trust context"),
    ("3. Select approved recursive endpoints  |  recursor/handle.rs", "Apply the policy at root hints, referrals, CNAME targets, and nameserver-address dependencies"),
    ("4. Authenticate the required transport  |  connection_provider.rs", "Use the endpoint verifier for TLS/DoT or QUIC/TLS/DoQ; do not downgrade on failure"),
    ("5. Guard connection pools, retries, and caches  |  name_server.rs / name_server_pool.rs", "Reuse only matching authenticated sessions, retry only approved endpoints, and isolate trust contexts"),
    ("6. Return the DNS result", "Accept a positive or negative DNS answer only after the configured policy succeeds"),
]

left, right = 115, WIDTH - 115
box_h = 138
top, step_y = 40, 190
for index, (heading, detail) in enumerate(steps):
    y = top + index * step_y
    draw.rounded_rectangle((left, y, right, y + box_h), radius=24, fill=BOX, outline=BORDER, width=3)
    head_box = draw.textbbox((0, 0), heading, font=head_font)
    head_w = head_box[2] - head_box[0]
    draw.text(((WIDTH - head_w) / 2, y + 20), heading, font=head_font, fill=NAVY)
    detail_box = draw.textbbox((0, 0), detail, font=body_font)
    detail_w = detail_box[2] - detail_box[0]
    draw.text(((WIDTH - detail_w) / 2, y + 78), detail, font=body_font, fill=TEXT)
    if index < len(steps) - 1:
        x = WIDTH // 2
        y0 = y + box_h + 5
        y1 = y + step_y - 8
        draw.line((x, y0, x, y1 - 15), fill=BLUE, width=6)
        draw.polygon([(x - 17, y1 - 21), (x + 17, y1 - 21), (x, y1)], fill=BLUE)

draw.text((left, HEIGHT - 42), "Conceptual implementation map; the resolver may perform several recursive queries for one client lookup.", font=note_font, fill=MUTED)
image.save(OUT, dpi=(300, 300), optimize=True)
print(OUT)
