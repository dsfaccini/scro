- C-deploy-bundle [deploy] A self-hosted deployment runs from its release's deploy bundle, `scro-deploy-<tag>.tar.gz`, which pins the published proxy and gate images by digest and holds no source; a tree with `gate/deploy/compose.build.yml` builds instead — installing needs neither git nor a compiler on a small VM, and one checksum covers the files and the images they name.

- `scripts/build-deploy-bundle.mjs` packs a fixed file list with fixed order,
  owners, modes and times. Its test fails when a file of `gate/deploy/` is
  neither bundled nor left out for a stated reason.
- `compose.yml` in the repo names the tag `unreleased`, which is never
  published. The script replaces it, so a checkout cannot run images of another
  version by accident.
- `release.json` carries the tag, the images, the gate migrations and the proxy
  `stateVersion`. `scro-host` reads them for `status` and `upgrade --rollback`,
  and the Fly script reads the images.
- The proxy image carries `/scro-ingress-fence`. The host kit copies it out, so
  the VM needs no Go toolchain for the host ingress.
- The tailnet model still builds Caddy with its DNS module on the VM.
- The bundle keeps the tree's paths below `scro/`, so a kit older than the
  bundle can stage one. That kit's `--apply` does not pull, so
  `upgrade --finish` gets missing images before it stops a container.
- `images-release.yml` and `cli-release.yml` add to one GitHub release. The
  first to run creates it, `images-release.yml` as a draft that
  `cli-release.yml` publishes, and a shared concurrency group orders them.
- Each release has its own proxy image, so an upgrade from one bundle to
  another always restarts the proxy process and locks the vault. That replaces
  C201's aim of no lock when the proxy source did not change, which an upgrade
  between source trees keeps. `upgrade` still says so before `--apply` (C124).
