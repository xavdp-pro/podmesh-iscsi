#!/usr/bin/env bash
# =============================================================================
# PodMesh RFC 3720 / SBC-3 iSCSI Target Gateway v2.5.6 — Debian 13 Package Builder
# Packaging & Security Invariants:
#  - Enforces 0755 on ./ and OS directories; 0700 on /etc/meshfs
#  - Debian 13 usrmerge compliance (/usr/lib/systemd/system/podmesh-iscsi.service)
#  - Ships /usr/bin/podmesh-iscsi (RFC 3720 / SBC-3 iSCSI Target for ESXi/Hyper-V/XCP-ng)
#  - Reproducible SHA-256 build via SOURCE_DATE_EPOCH
# =============================================================================
set -euo pipefail
umask 0022

PKG_NAME="podmesh-iscsi"
PKG_VERSION="2.5.6"
PKG_ARCH="amd64"
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BUILD_DIR="$(mktemp -d /tmp/build-${PKG_NAME}.XXXXXX)"
DIST_DIR="${ROOT_DIR}/dist"
RUST_BIN="${ROOT_DIR}/target/release/podmesh-iscsi"

echo "=== [PodMesh-iSCSI] Packaging Debian 13 (Trixie): ${PKG_NAME}_${PKG_VERSION}_${PKG_ARCH}.deb ==="

echo "Compiling release binary for podmesh-iscsi v${PKG_VERSION}..."
cargo build --release --manifest-path "${ROOT_DIR}/Cargo.toml"

trap 'rm -rf "${BUILD_DIR}"' EXIT

chmod 0755 "${BUILD_DIR}"
mkdir -p -m 0755 "${BUILD_DIR}/DEBIAN"
mkdir -p -m 0755 "${BUILD_DIR}/usr" "${BUILD_DIR}/usr/bin" "${BUILD_DIR}/usr/lib" \
  "${BUILD_DIR}/usr/lib/systemd" "${BUILD_DIR}/usr/lib/systemd/system"
mkdir -p -m 0755 "${BUILD_DIR}/etc"
mkdir -p -m 0700 "${BUILD_DIR}/etc/meshfs"

install -m 0755 "${RUST_BIN}" "${BUILD_DIR}/usr/bin/podmesh-iscsi"

cat <<'EOF' > "${BUILD_DIR}/usr/lib/systemd/system/podmesh-iscsi.service"
[Unit]
Description=PodMesh MeshFS RFC 3720 / SBC-3 iSCSI Target Gateway v2.5.6
After=network-online.target meshfs.service
Wants=network-online.target meshfs.service
ConditionFileNotEmpty=/etc/meshfs/iscsi.env
Documentation=https://github.com/xavdp-pro/podmesh-iscsi

[Service]
Type=simple
User=root
Group=root
UMask=0077
EnvironmentFile=-/etc/meshfs/iscsi.env
ExecStart=/usr/bin/podmesh-iscsi serve
Restart=on-failure
RestartSec=3
LimitNOFILE=1048576
NoNewPrivileges=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
EOF
chmod 0644 "${BUILD_DIR}/usr/lib/systemd/system/podmesh-iscsi.service"

INSTALLED_SIZE=$(du -sk "${BUILD_DIR}" | awk '{print $1}')

cat <<EOF > "${BUILD_DIR}/DEBIAN/control"
Package: ${PKG_NAME}
Version: ${PKG_VERSION}
Section: admin
Priority: optional
Architecture: ${PKG_ARCH}
Installed-Size: ${INSTALLED_SIZE}
Depends: libc6 (>= 2.38)
Recommends: podmesh-meshfs (>= 2.5.6)
Maintainer: Xavier de Poorter <xavier@xavdp.pro>
Homepage: https://github.com/xavdp-pro/podmesh-iscsi
Description: Sovereign RFC 3720 / SBC-3 iSCSI Target Gateway for MeshFS Block Volumes (v2.5.6)
 Pure-Rust userspace iSCSI Target gateway exposing MeshFS nbd+unix:// and
 64 KiB sparse block volumes over TCP :3260 with RFC 1994 One-Way/Mutual CHAP,
 Thin-Provisioning UNMAP / WRITE SAME, ALUA, and sub-millisecond lease fencing
 for VMware ESXi VMFS, Windows Hyper-V CSV, and XCP-ng.
EOF
chmod 0644 "${BUILD_DIR}/DEBIAN/control"

cat <<'EOF' > "${BUILD_DIR}/DEBIAN/postinst"
#!/bin/sh
set -e
if [ "$1" = "configure" ]; then
    install -d -m 0700 -o root -g root /etc/meshfs
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl daemon-reload >/dev/null 2>&1 || true
        systemctl enable podmesh-iscsi.service >/dev/null 2>&1 || true
    fi
fi
exit 0
EOF
chmod 0755 "${BUILD_DIR}/DEBIAN/postinst"

cat <<'EOF' > "${BUILD_DIR}/DEBIAN/prerm"
#!/bin/sh
set -e
if [ "$1" = "remove" ] || [ "$1" = "deconfigure" ]; then
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
        systemctl stop podmesh-iscsi.service >/dev/null 2>&1 || true
        systemctl disable podmesh-iscsi.service >/dev/null 2>&1 || true
    fi
fi
exit 0
EOF
chmod 0755 "${BUILD_DIR}/DEBIAN/prerm"

mkdir -p "${DIST_DIR}"
DEB_OUT="${DIST_DIR}/${PKG_NAME}_${PKG_VERSION}_${PKG_ARCH}.deb"
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-1761609600}" dpkg-deb --root-owner-group -Zxz --build "${BUILD_DIR}" "${DEB_OUT}"

ROOT_PERM=$(dpkg-deb -c "${DEB_OUT}" | awk '$6 == "./" {print $1}')
if [ "${ROOT_PERM}" != "drwxr-xr-x" ]; then
    echo "FATAL: Archive root ./ has permissions ${ROOT_PERM} instead of drwxr-xr-x (0755)!" >&2
    exit 1
fi

echo "[PodMesh-iSCSI] Debian 13 package built & verified: ${DEB_OUT}"
sha256sum "${DEB_OUT}" | tee "${DIST_DIR}/SHA256SUMS"
