"""Render desktop and Android icons from the bundled full-color logo."""
from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter


root = Path(__file__).resolve().parent.parent
logo = Image.open(root / "apps/local-ui/src/assets/pigeon-logo.png").convert("RGB")
desktop = root / "apps/desktop/assets"
native = root / "apps/mobile-android/native/src/main/res/drawable-nodpi"
usb = root / "apps/mobile-android/app/src/main/res/drawable-nodpi"
for directory in (native, usb):
    directory.mkdir(parents=True, exist_ok=True)

resampling = Image.Resampling.LANCZOS
windows = logo.resize((512, 512), resampling).convert("RGBA")
corners = Image.new("L", windows.size)
ImageDraw.Draw(corners).rounded_rectangle((0, 0, 511, 511), radius=100, fill=255)
windows.putalpha(corners)
windows.save(desktop / "pigeon.png", optimize=True)
windows.save(
    desktop / "pigeon.ico",
    sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)],
)
windows.resize((256, 256), resampling).save(usb / "pigeon_brand.png", optimize=True)

# The launcher can crop either layer to a circle, squircle, or vendor mask.
# Frame the bird inside Android's adaptive icon safe area.
content_size = 336
offset = (512 - content_size) // 2
content = logo.resize((content_size, content_size), resampling)
edge = Image.new("L", content.size)
ImageDraw.Draw(edge).rectangle((12, 12, content_size - 13, content_size - 13), fill=255)
edge = edge.filter(ImageFilter.GaussianBlur(6))
layer = Image.new("RGB", (512, 512), "#090A12")
layer.paste(content, (offset, offset), edge)
layer.save(native / "pigeon_launcher_layer.png", optimize=True)

# Match the supplied mark when Android derives a tinted themed icon.
blue = content.getchannel("B")
mark = blue.point([min(255, max(0, (value - 195) * 19)) for value in range(256)])
mask = Image.new("L", (512, 512))
mask.paste(mark, (offset, offset))
monochrome = Image.new("RGBA", (512, 512), "white")
monochrome.putalpha(mask)
monochrome.save(native / "pigeon_monochrome_layer.png", optimize=True)

print("Rendered Windows, Android adaptive, themed and legacy launcher icons.")
