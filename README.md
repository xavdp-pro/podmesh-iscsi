# `podmesh-iscsi` — Sovereign RFC 3720 / SBC-3 iSCSI Target Gateway for MeshFS

[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](https://www.gnu.org/licenses/agpl-3.0)

`podmesh-iscsi` exposes MeshFS crash-consistent block volumes (`nbd+unix://` or `64 KiB`-aligned sparse block volumes) over standard **RFC 3720 TCP iSCSI (`:3260`)**, enabling **Microsoft Hyper-V, VMware ESXi, Citrix XenServer / XCP-ng, Windows 11 / Windows Server, and Linux (`open-iscsi`)** to boot and run virtual machines or mount raw block LUNs with **zero proprietary hypervisor plugins**.

## Key Capabilities (`v2.5.6`)

- **Universal Hypervisor Compatibility**: Implements SPC-4 / SBC-3 (`INQUIRY` VPD `0x00`, `0x80` Serial, `0x83` IEEE NAA 16-byte WWN, `0xB0` `64 KiB` Block Limits, `0xB2` Thin Provisioning, `READ/WRITE 6/10/16` with `FUA`, `SYNCHRONIZE CACHE 10/16`, `UNMAP`, `WRITE SAME 10/16`, `PERSISTENT RESERVE IN/OUT`).
- **RFC 1994 CHAP Authentication (Fail-Closed)**: Mandatory One-Way & Mutual `CHAP_A=5` verification in constant time (`--chap-user` + `MESHFS_ISCSI_CHAP_SECRET` or `--chap-secret-file` — zero plaintext secrets in `ps` / `argv`).
- **Deterministic `< 1 ms` Anti-Split-Brain Lease Fencing**: Connects directly to `meshfs`'s `nbd+unix://` socket and/or validates `lease.json` (`fencing_epoch`, `holder_id`, `expires_at_ms`, `!fenced`) on every command, returning `CHECK CONDITION` (`Sense Key 0x03 MEDIUM ERROR`) immediately when a lease is superseded so hypervisors fail over cleanly instead of stalling in `120 s` TCP timeouts.
- **Cross-Platform Pure Rust**: Compiles cleanly on Linux (`x86_64` / `aarch64`), Windows (`podmesh-iscsi.exe`), and macOS (`arm64`).

## Quick Start

```bash
# 1. Start podmesh-iscsi backed by a live MeshFS NBD socket (or --backing-file)
export MESHFS_ISCSI_CHAP_SECRET="SovereignMeshChapSecret2026!"
podmesh-iscsi serve \
  --listen 198.51.100.10:3260 \
  --target-iqn iqn.2026-11.pro.xavdp.meshfs:vm-hyperv-01 \
  --nbd-socket /run/meshfs/nbd.sock \
  --nbd-export vm-hyperv-01 \
  --chap-user hyperv-host-a

# 2. Connect from Linux (open-iscsi), Hyper-V (iscsicli), or VMware ESXi (esxcli storage core adapter)
iscsiadm -m node -T iqn.2026-11.pro.xavdp.meshfs:vm-hyperv-01 -p 198.51.100.10:3260 -o new
iscsiadm -m node -T iqn.2026-11.pro.xavdp.meshfs:vm-hyperv-01 -p 198.51.100.10:3260 -o update -n node.session.auth.authmethod -v CHAP
iscsiadm -m node -T iqn.2026-11.pro.xavdp.meshfs:vm-hyperv-01 -p 198.51.100.10:3260 -o update -n node.session.auth.username -v hyperv-host-a
iscsiadm -m node -T iqn.2026-11.pro.xavdp.meshfs:vm-hyperv-01 -p 198.51.100.10:3260 -o update -n node.session.auth.password -v "$MESHFS_ISCSI_CHAP_SECRET"
iscsiadm -m node -T iqn.2026-11.pro.xavdp.meshfs:vm-hyperv-01 -p 198.51.100.10:3260 --login
```

## License

Copyright (C) 2026 Xavier de Poorter — Distributed under the **GNU Affero General Public License v3.0 or later (`AGPL-3.0-or-later`)**. See [LICENSE](./LICENSE) and [DEDICATION.md](./DEDICATION.md).

## Work with Xavier de Poorter

I design and build infrastructure, custom applications and SaaS products. If you’re starting a project or need help with an existing system, email me directly at [xavier@xavdp.pro](mailto:xavier@xavdp.pro). A few lines about what you want to build or improve are enough. [Explore my work](https://xavdp.pro/).

---

## Support

If you find this project useful and would like to support its development, you can buy me a coffee:

[![Buy Me A Coffee](https://img.shields.io/badge/Buy%20Me%20A%20Coffee-support-FFDD00?style=for-the-badge&logo=buy-me-a-coffee&logoColor=black)](https://buymeacoffee.com/xavdp)
