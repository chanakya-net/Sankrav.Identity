"""Sync Identity-owned shared design assets for standalone .NET builds."""
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[2]
web = root / "src/frontend"
ui = web / "shared/ui"
dest = root / "src/backend/sankrav-identity/Sankrav.Identity.Host/wwwroot"
assets = {
    ui / "styles/tokens.css": "theme/tokens.css",
    ui / "styles/fonts.css": "theme/fonts.css",
    ui / "bootstrap/ib-theme-startup.v1.js": "theme/ib-theme-startup.v1.js",
}
for font in (ui / "fonts").glob("*.woff2"):
    assets[font] = "fonts/" + font.name
for name in ["brand/logo.svg", "brand/logo-on-dark.svg", "favicon.svg", "icons/apple-touch-icon.png"]:
    assets[web / "identity-admin/public" / name] = name
for source, target in assets.items():
    path = dest / target
    if "--check" in sys.argv:
        if not path.is_file() or path.read_bytes() != source.read_bytes():
            raise SystemExit(f"Stale account portal asset: {target}")
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(source.read_bytes())
