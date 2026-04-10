"""
Generates simple shield icons for the Chrome extension.
Run once: python generate_icons.py

Requires Pillow: pip install Pillow
"""

from PIL import Image, ImageDraw, ImageFont
import os

ICON_DIR = os.path.join(os.path.dirname(__file__), "chrome_extension", "icons")
os.makedirs(ICON_DIR, exist_ok=True)

SIZES = [16, 48, 128]

def draw_shield_icon(size):
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    # Background circle
    margin = max(1, size // 10)
    draw.ellipse(
        [margin, margin, size - margin, size - margin],
        fill=(26, 115, 232, 255)  # Google blue
    )

    # Shield shape (simplified as a rounded rectangle)
    s = size // 4
    draw.rounded_rectangle(
        [s, s, size - s, size - s],
        radius=max(2, size // 8),
        fill=(255, 255, 255, 200)
    )

    return img


for sz in SIZES:
    icon = draw_shield_icon(sz)
    path = os.path.join(ICON_DIR, f"icon{sz}.png")
    icon.save(path, "PNG")
    print(f"Saved: {path}")

print("Icons generated.")
