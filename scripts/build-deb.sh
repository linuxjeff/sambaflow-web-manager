#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

PKG_NAME="sambaguard-web"
PKG_VERSION="${DEB_VERSION:-$(node -p "require('./package.json').version")}"
BUILD_DIR="$ROOT_DIR/dist-deb"
STAGE_DIR="$BUILD_DIR/${PKG_NAME}_${PKG_VERSION}_all"
OUTPUT_DEB="$BUILD_DIR/${PKG_NAME}_${PKG_VERSION}_all.deb"

echo "==> [1/5] Compilando frontend (Vite) e backend (esbuild)..."
npm run build:prod

echo "==> [2/5] Preparando arvore de empacotamento Debian em $STAGE_DIR..."
rm -rf "$BUILD_DIR"
mkdir -p \
  "$STAGE_DIR/DEBIAN" \
  "$STAGE_DIR/opt/sambaguard-web/dist" \
  "$STAGE_DIR/usr/lib/sambaguard-web" \
  "$STAGE_DIR/usr/lib/systemd/system" \
  "$STAGE_DIR/etc/avahi/services" \
  "$STAGE_DIR/etc/sambaguard" \
  "$STAGE_DIR/etc/sudoers.d" \
  "$STAGE_DIR/usr/share/sambaguard-web" \
  "$STAGE_DIR/usr/share/doc/${PKG_NAME}"

echo "==> [3/5] Copiando artefatos da aplicacao e dependencias de producao..."
cp -a "$ROOT_DIR/dist/." "$STAGE_DIR/opt/sambaguard-web/dist/"

# Manifesto minimo de producao (sem devDependencies nem addons nativos)
node -e '
  const pkg = require("./package.json");
  const prodPkg = {
    name: pkg.name,
    version: pkg.version,
    private: true,
    type: "module",
    dependencies: {
      dotenv: pkg.dependencies.dotenv,
      express: pkg.dependencies.express,
      ws: pkg.dependencies.ws
    }
  };
  const fs = require("fs");
  fs.writeFileSync(process.argv[1], JSON.stringify(prodPkg, null, 2) + "\n");
' "$STAGE_DIR/opt/sambaguard-web/package.json"

(cd "$STAGE_DIR/opt/sambaguard-web" && npm install --omit=dev --no-audit --no-fund)

echo "==> [4/5] Instalando unidades systemd, sudoers, helper, docs e scripts Debian..."
install -m 0755 "$ROOT_DIR/packaging/scripts/sambaguard-syshelper" \
  "$STAGE_DIR/usr/lib/sambaguard-web/sambaguard-syshelper"
install -m 0644 "$ROOT_DIR/packaging/systemd/sambaguard-web.service" \
  "$STAGE_DIR/usr/lib/systemd/system/sambaguard-web.service"
install -m 0440 "$ROOT_DIR/packaging/sudoers/sambaguard" \
  "$STAGE_DIR/etc/sudoers.d/sambaguard"
install -m 0644 "$ROOT_DIR/packaging/avahi/sambaguard.service" \
  "$STAGE_DIR/etc/avahi/services/sambaguard.service"
install -m 0644 "$ROOT_DIR/packaging/env/sambaguard.env.default" \
  "$STAGE_DIR/usr/share/sambaguard-web/sambaguard.env.default"

if [ -f "$ROOT_DIR/README.md" ]; then
  install -m 0644 "$ROOT_DIR/README.md" "$STAGE_DIR/usr/share/doc/${PKG_NAME}/README.md"
fi

install -m 0644 "$ROOT_DIR/packaging/debian/conffiles" "$STAGE_DIR/DEBIAN/conffiles"
install -m 0755 "$ROOT_DIR/packaging/debian/postinst" "$STAGE_DIR/DEBIAN/postinst"
install -m 0755 "$ROOT_DIR/packaging/debian/prerm" "$STAGE_DIR/DEBIAN/prerm"
install -m 0755 "$ROOT_DIR/packaging/debian/postrm" "$STAGE_DIR/DEBIAN/postrm"

INSTALLED_SIZE="$(du -sk "$STAGE_DIR" | awk '{print $1}')"
sed \
  -e "s/@VERSION@/${PKG_VERSION}/g" \
  -e "s/@INSTALLED_SIZE@/${INSTALLED_SIZE}/g" \
  "$ROOT_DIR/packaging/debian/control.in" > "$STAGE_DIR/DEBIAN/control"

echo "==> [5/5] Gerando pacote .deb e checksum SHA256..."
dpkg-deb --build --root-owner-group "$STAGE_DIR" "$OUTPUT_DEB"
(cd "$BUILD_DIR" && sha256sum "$(basename "$OUTPUT_DEB")" > "$(basename "$OUTPUT_DEB").sha256")

echo "Pacote gerado com sucesso: $OUTPUT_DEB"
dpkg-deb --info "$OUTPUT_DEB"
