#!/usr/bin/env bash
# Makes Playwright's headless Chromium run on this box without system packages.
#
#   scripts/headless-chromium.sh                  prints the export line for LD_LIBRARY_PATH, if one is needed
#   scripts/headless-chromium.sh node shots.mjs   runs the command with it set
#
# It installs Playwright's chromium-headless-shell for the pinned
# playwright-core when it is missing. When the host lacks libnspr4 and libnss3,
# which Chromium links, it downloads the two Ubuntu packages with
# `apt-get download` (no root) and unpacks them into a cache directory.
# It pins the fonts (C292): Chromium gets DejaVu Sans and DejaVu Sans Mono
# 2.37 alone, checked by hash, so a layout check measures the same text on
# every runner image, whichever fonts the host has.
# agent_docs/browser.md explains it.
set -euo pipefail

# playwright-core 1.65.1 drives chromium-headless-shell revision 1255 (Chromium 159).
PLAYWRIGHT_CORE_VERSION=1.65.1
CHROMIUM_REVISION=1255
LIBS="${SCRO_GATE_CHROMIUM_LIBS:-$HOME/.cache/scro/chromium-libs}"
LIB_DIR="$LIBS/usr/lib/x86_64-linux-gnu"

# A no-op when the browser for this playwright-core is already in ~/.cache/ms-playwright.
bunx "playwright-core@$PLAYWRIGHT_CORE_VERSION" install chromium-headless-shell >&2
shell="$HOME/.cache/ms-playwright/chromium_headless_shell-$CHROMIUM_REVISION/chrome-headless-shell-linux64/chrome-headless-shell"

# The pinned fonts, and a fontconfig file that offers Chromium nothing else.
# Only Linux's Chromium reads fontconfig; on a Mac it takes the system fonts.
if [ "$(uname -s)" = Linux ]; then
  FONTS="${SCRO_GATE_CHROMIUM_FONTS:-$HOME/.cache/scro/chromium-fonts}"
  DEJAVU=dejavu-fonts-ttf-2.37
  DEJAVU_SHA256=fa9ca4d13871dd122f61258a80d01751d603b4d3ee14095d65453b4e846e17d7
  if [ ! -e "$FONTS/fonts.conf" ]; then
    mkdir -p "$FONTS/ttf" "$FONTS/cache"
    curl -fsSL -o "$FONTS/$DEJAVU.tar.bz2" "https://github.com/dejavu-fonts/dejavu-fonts/releases/download/version_2_37/$DEJAVU.tar.bz2"
    echo "$DEJAVU_SHA256  $FONTS/$DEJAVU.tar.bz2" | sha256sum -c - >&2
    tar -xjf "$FONTS/$DEJAVU.tar.bz2" -C "$FONTS" "$DEJAVU/ttf"
    cp "$FONTS/$DEJAVU"/ttf/DejaVuSans.ttf "$FONTS/$DEJAVU"/ttf/DejaVuSans-Bold.ttf "$FONTS/$DEJAVU"/ttf/DejaVuSans-Oblique.ttf \
      "$FONTS/$DEJAVU"/ttf/DejaVuSansMono.ttf "$FONTS/$DEJAVU"/ttf/DejaVuSansMono-Bold.ttf "$FONTS/ttf/"
    cat > "$FONTS/fonts.conf" <<CONF
<?xml version="1.0"?>
<!DOCTYPE fontconfig SYSTEM "urn:fontconfig:fonts.dtd">
<fontconfig>
  <dir>$FONTS/ttf</dir>
  <cachedir>$FONTS/cache</cachedir>
  <alias><family>sans-serif</family><prefer><family>DejaVu Sans</family></prefer></alias>
  <alias><family>serif</family><prefer><family>DejaVu Sans</family></prefer></alias>
  <alias><family>system-ui</family><prefer><family>DejaVu Sans</family></prefer></alias>
  <alias><family>monospace</family><prefer><family>DejaVu Sans Mono</family></prefer></alias>
</fontconfig>
CONF
  fi
  export FONTCONFIG_FILE="$FONTS/fonts.conf"
fi

# A host with the libraries, such as a CI runner, needs none unpacked.
if [ -z "$(ldd "$shell" | grep "not found" || true)" ]; then
  if [ $# -eq 0 ]; then exit 0; fi
  exec "$@"
fi

if [ ! -e "$LIB_DIR/libnss3.so" ] || [ ! -e "$LIB_DIR/libnspr4.so" ]; then
  mkdir -p "$LIBS/debs"
  (cd "$LIBS/debs" && apt-get download libnspr4 libnss3 >&2)
  for deb in "$LIBS"/debs/*.deb; do dpkg-deb -x "$deb" "$LIBS"; done
fi

missing=$(LD_LIBRARY_PATH="$LIB_DIR" ldd "$shell" | grep "not found" || true)
if [ -n "$missing" ]; then
  echo "Chromium still misses libraries:" >&2
  echo "$missing" >&2
  exit 1
fi

if [ $# -eq 0 ]; then
  echo "export LD_LIBRARY_PATH=$LIB_DIR\${LD_LIBRARY_PATH:+:\$LD_LIBRARY_PATH}"
else
  LD_LIBRARY_PATH="$LIB_DIR${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" exec "$@"
fi
