# The scro VM image

The recipe for the scro VM image: one raw disk image per release, built from one commit
of this repo. It is version 0: it boots and serves, and the open choices below are still under review.

```sh
image/build-image.sh <commit> <out dir>   # writes scro-vm.raw, manifest.json and the verification files
image/test/boot.sh <out dir>              # boots it twice under QEMU with UEFI firmware and checks it from outside
```

Both need Docker. The boot test uses KVM when the machine has it.

## What the image holds

- **Disk:** GPT with an EFI system partition that boots under UEFI (GRUB) and BIOS (syslinux), and a read-only
  squashfs root with its dm-verity hash tree appended. The kernel command line carries the root hash
  (`scro.verity`), so a root that does not verify never mounts.
- **Root:** the gate image of `gate/apps/web/Dockerfile` and the proxy binary of `proxy/Dockerfile`, both built at
  the commit, with apt, dpkg, login, su, getty and passwd removed. There is no sshd and no guest agent.
- **First boot:** the initrd (`initrd/init`) takes a DHCP lease, adds a data
  partition over the disk's free space, formats it ext4 and mounts it at `/data`; later boots keep it. When built
  with `SCRO_SB_KEY` and `SCRO_SB_CERT` (mounted read-only at `/sb`, never baked into the image), the ESP holds
  only a signed Unified Kernel Image (`BOOTX64.EFI`, embedding `scro.verity` and `scro.seal=tpm`) and `initrd/init`
  requires `/dev/tpmrm0`, creating an 8 MiB `SCROKEY` partition and a LUKS2-encrypted `SCRODATA` partition whose
  random 256-bit key is sealed to TPM2 PCR policy `sha256:0,4,7,15` (`fixedtpm|fixedparent|adminwithpolicy`).
  Before `switch_root`, `initrd/init` unmounts `SCROKEY` (failing closed), zeroes and removes `/run/data.key`, and
  extends PCR 15 with a fixed domain-separated SHA-256 digest so the sealed key cannot be unsealed after boot.
- **Processes:** `rootfs/sbin/scro-init` runs the proxy as `scro-proxy` and the gate as `node`, restarts either one
  5 s after it exits, and makes the seam secret once per tenant on the data partition. Their output goes to
  `/data/log/proxy.log` and `/data/log/gate.log`, readable by root only, never to the serial console, which is
  readable from outside the guest: the proxy logs its first-boot setup code. The boot test checks both.
- **Boot report:** one line on TCP 8090, `SCRO-VM-BOOT version mode net ip data verity proxy gate`, with no secret,
  served only in local placeholder mode (`SCRO_USERDATA_PRESENT=0`) and disabled when hosted `user_data` is present.
  The boot test reads it as boot and root evidence.
- **Manifest:** `manifest.json` names the version, the commit, the image's byte length and SHA-256, the verity root,
  `secureBoot`, `seal`, `pcrPolicy`, and the boot report's port.

## Open

- How the control plane passes the tenant's settings (the image uses placeholder names under `.invalid`).
- Caddy and the tenant's TLS certificates, and the Tailscale client: not in version 0.
- Process 1 is a shell script; a static init would let the root drop its shells.
- Reproducibility: two builds on one machine with the same inputs produce the same verity root and raw disk image (`mkfs.vfat --invariant` and `mcopy -m`). Across machines it is not checked yet.
