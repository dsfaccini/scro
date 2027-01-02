# The scro VM image

The recipe for the scro VM image: one raw disk image per release, built from one commit
of this repo.

```sh
image/build-image.sh <commit> <out dir>   # writes scro-vm.raw, manifest.json and the verification files
image/test/boot.sh <out dir>              # boots it twice under QEMU with UEFI firmware and checks it from outside
```

Both need Docker. The boot test uses KVM when the machine has it.

## What the image holds

- **Disk:** GPT with an EFI system partition that boots under UEFI (GRUB) and BIOS (syslinux), and a read-only
  squashfs root with its dm-verity hash tree appended. The kernel command line carries the root hash
  (`scro.verity`), so a root that does not verify never mounts.
- **Root:** the gate image of `gate/apps/web/Dockerfile`, the proxy binary of `proxy/Dockerfile`, the static
  `scro-config` and `claim-relay` binaries built from `image/cmd/`, and the pinned Caddy binary from `build-image.sh`,
  with apt, dpkg, login, su, getty and passwd removed. There is no sshd and no guest agent.
- **First boot:** the initrd (`initrd/init`) takes a DHCP lease, adds a data
  partition over the disk's free space, formats it ext4 and mounts it at `/data`; later boots keep it. When built
  with `SCRO_SB_KEY` and `SCRO_SB_CERT` (mounted read-only at `/sb`, never baked into the image), the ESP holds
  only a signed Unified Kernel Image (`BOOTX64.EFI`, embedding `scro.verity` and `scro.seal=tpm`) and `initrd/init`
  requires `/dev/tpmrm0`, creating an 8 MiB `SCROKEY` partition and a LUKS2-encrypted `SCRODATA` partition whose
  random 256-bit key is sealed to TPM2 PCR policy `sha256:0,4,7,15` (`fixedtpm|fixedparent|adminwithpolicy`).
  Before `switch_root`, `initrd/init` unmounts `SCROKEY` (failing closed), zeroes and removes `/run/data.key`, and
  extends PCR 15 with a fixed domain-separated SHA-256 digest so the sealed key cannot be unsealed after boot.
- **Metadata & hosted settings:** `rootfs/sbin/scro-init` reads cloud metadata `user_data` from `/v1.json`
  (or IMDSv2 on HTTP `401`), validates it with `scro-config`, renders `/run/Caddyfile`, writes the control-plane CA
  when present, and configures `SCRO_PROXY_HOSTED_CLAIM*`, `SCRO_PROXY_REQUIRE_PROXY_PROTOCOL_V2`,
  `SCRO_PROXY_TRUSTED_ROUTERS`, and `SCRO_PROXY_ATTESTATION_*` bindings. It falls back to `.invalid` placeholders only
  when no metadata service responds (such as local QEMU boot tests) and refuses to start on malformed settings.
- **Processes:** `rootfs/sbin/scro-init` supervises `scro-proxy` (as `scro-proxy`), `scro-gate` (as `node`), and
  (when configured) Caddy TLS (as `scro-caddy` with only `net_bind_service`) and the mTLS `claim-relay` (as
  `scro-relay`), restarting any exited process after 5 s. It creates the seam secret once per tenant on `/data` and
  runs certificate export loops for attestation and relay fallback. All process logs stay root-only in `/data/log/`
  (`proxy.log`, `gate.log`, `caddy.log`, `claim-relay.log`, `claim-relay-cert.log`, `public-cert-export.log`), never
  on the serial console, which is readable from outside the guest: in local placeholder mode the proxy logs its
  first-boot setup code. The boot test checks both.
- **Boot report:** one line on TCP 8090, `SCRO-VM-BOOT version mode net ip data verity proxy gate`, with no secret,
  served only in local placeholder mode (`SCRO_USERDATA_PRESENT=0`) and disabled when hosted `user_data` is present.
  The boot test reads it as boot and root evidence.
- **Manifest:** `manifest.json` names the version, the commit, the image's byte length and SHA-256, the verity root,
  `secureBoot`, `seal`, `pcrPolicy`, and the boot report's port.

## Open

- Tailscale client integration is not included in the image.
- Process 1 is a shell script; a static init would let the root drop its shells.
- Reproducibility: two builds on one machine with the same inputs produce the same verity root and raw disk image (`mkfs.vfat --invariant` and `mcopy -m`). Across machines it is not checked yet.
