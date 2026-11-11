# The Kount look's files (plan bulk-access-and-polish D13)

`build/build.sh` copies every file in this directory except this README over the built web vault, at the same path, directly
after it lays the web vault into the image's tree — and refuses to build (`BUILD_FAIL reason=asset-target-missing`) when a file
here has no file of the same path in the built web vault, so a mistyped path, or one upstream renamed, can never copy silently;
it refuses any link too — here, at the target, or on a directory between (`reason=asset-source-unsafe` /
`asset-target-unsafe`) — and checks every path before it copies any. A file here must be a regular file.
`apply.sh` never copies this directory (it lays `overlay/` into the server's tree but skips `overlay/web/`), and
`build/web-vault.Dockerfile` copies only `*.patch`. The colours and the hiding of the inline logos are in
`hunks/0005-kount-theme.patch` (the vault's custom-CSS hook); these files are what that CSS and the page's own links point at.

| File | Where the vault shows it | Made how |
|---|---|---|
| `images/logo.svg` | the sign-in page's logo in the light theme (the theme hunk draws it in place of the inline Vaultwarden logo) and upstream's light "frontend" logo | by hand: the Kount Protect mark of `apps/kount-protect/src/render/brand.ts` at a quarter scale, and "Kount Protect" in navy |
| `images/logo-white.svg` | the sign-in page's logo in the dark theme, the navigation's logo in both themes | the same, the words in white |
| `images/icon-white.svg` | the collapsed navigation's icon (upstream's own CSS draws this file there) | the mark alone, exactly `brand.ts`'s drawing |
| `images/favicon-16x16.png`, `images/favicon-32x32.png`, `images/apple-touch-icon.png` (180 px) | the icons `index.html` links (`images/…`, not `images/icons/…` — spike P7) | rendered from `images/icon-white.svg` (below) |
| `favicon.ico` | `/favicon.ico` | the 16, 32 and 48 px renders in one `.ico` of PNG images (below) |

The look hides no version, About, licence or attribution text (plan Critical Constraint 8): the sign-in footer's "Vaultwarden
Web", its version and the disclaimer stay as upstream draws them.

## Rendering the raster files

One tool, the pinned Playwright container of `apps/vaultwarden-kount/README.md` § The browser proofs (Chromium draws the SVG at
each size with a transparent background; `build/render-icons.cjs` assembles the `.ico`). From the repository root, with the
repository's absolute path in place of `<repo>`:

```bash
docker run --rm --ipc=host --init --network host --user 1000:1000 -e HOME=/tmp \
  -v <repo>/apps/vaultwarden-kount:/vwk:ro \
  -v <repo>/apps/vaultwarden-kount/overlay/web/assets:/out \
  -e PLAYWRIGHT_DIR=/tmp/pw -e PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 \
  mcr.microsoft.com/playwright:v1.64.1-noble@sha256:2f05f8a734509a7b3f26a912639488ee08f58a7b292d14d62271bcff9038768f \
  sh -c 'npm install --prefix /tmp/pw --no-audit --no-fund playwright@1.64.1 && node /vwk/build/render-icons.cjs'
```

It prints each file's sha256. A re-render is needed only when the mark changes; a different Chromium may differ by a few pixels,
so the files below are the committed ones, not a reproducible build output.

## sha256 (2026-11-11, `sha256sum` from this directory)

```text
18c0263a25c606f1ec67976021203a07ba1c428562e29fabf1072a06371b2855  favicon.ico
02c176553fc76e519379dc84dcfe3b66b03f5f7077e40b6321e137b77c91d75d  images/apple-touch-icon.png
b02cdbbed0216e0208b0c99fcc72f7e35ba7ffa116cb7f627d505863da9a91a8  images/favicon-16x16.png
8feb61766ecff6f543d26e906451b6c48208725282d3274ef680675c34241d08  images/favicon-32x32.png
888843ccbc30fbe67fb84fafd45d0d1219fceecffea0b2386cfeec3d57f5abe9  images/icon-white.svg
36d391e1ee8a77cb24c6b33f842e719ed8136b467df82f1ae6db9b6f17bba2d3  images/logo.svg
9f03a8b4aec326de7d80930f82c8751e64060a7041edf8a2ee9ae191386f6b4f  images/logo-white.svg
```

The browser proof `theme-favicon` reads each served icon and compares it byte for byte with the file here.
