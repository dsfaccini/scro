# Deploy on Google Cloud

The public ports model (`vm.md`) on one Compute Engine VM. Cloud Run does
not fit (`unsupported.md`). On Google Cloud the VM, its disk and its static
address run free\*.

\* In the default region, `us-central1`, with one of these credits, by
Google's pages on 2026-12-09; without one, Google bills the project. The claim
leaves out traffic the VM sends to the internet, such as the proxy's answers
to your agents, which Google bills by the gigabyte
([network pricing](https://cloud.google.com/vpc/network-pricing)). The credits:

- **New to Google Cloud:** the
  [Free Trial](https://cloud.google.com/free/docs/free-cloud-features)
  credit covers them for the whole trial. When the trial ends or its credit
  runs out, Google stops the project, which locks the vault, unless you
  upgraded to a paid billing account first.
- **Google AI Ultra:** the plan's monthly Google Cloud credit
  ([benefits](https://developers.google.com/profile/help/benefits)) covers
  them each month that nothing else on the billing account spends it.
  Unverified: the check ran on a Free Trial.
  1. Join the Google Developer Program with the plan's Google account.
     Credits are not granted for months before you join.
  2. Claim each credit at https://me.developers.google.com/benefits into the
     billing account you link in "The project, the network and the VM", with
     **Always use this billing account**.

<details id="how-this-guide-was-checked">
<summary>How this guide was checked</summary>

On 2026-12-10 an `e2-medium` made by step 1 in Cloud Shell, on a Free Trial
account, ran scro from `main` plus this guide's host kit change. `install`
removed Google's guest environment, and the VM came back from a reboot.
`scro-proxy-testkit bootstrap` set up the vault and made a token bound to
the `/32` of the machine the agents work on, its software passkey standing in for the phone.
The canary (`gate/agent_docs/canary.md`) agreed on 118 items; the 8 the
gate's fetch budget refused agreed when run again. Not run: an Ultra credit, a
phone's passkey, a machine with real agents, and "Operate".

</details>

## What Google Cloud changes

- **Addresses.** The external address reaches the VM through NAT, so
  `install` takes it with `--self-addrs`. Clients keep their own address.
- **Custodians.** Everyone with a role on the project that can change the
  VM is a custodian. Google's
  [guest environment](https://docs.cloud.google.com/compute/docs/images/guest-environment)
  gives sudo to every SSH key in metadata
  ([access](https://docs.cloud.google.com/compute/docs/instances/access-overview)),
  runs startup and shutdown scripts as root, and logs Google accounts in.
  `install` removes it, so `gcloud compute ssh` and metadata keys stop
  working: the admin key is the only way in. A project member can still read
  the disk or move the static address, so give no other person a role on
  the project, and revoke an agent's access (`README.md`, "The custody
  transfer").
- **No service account.** The default one may hold Editor on the project
  ([service accounts](https://docs.cloud.google.com/compute/docs/access/service-accounts)),
  and any container could fetch its token from the metadata server.

## 1. The project, the network and the VM

In Cloud Shell (https://shell.cloud.google.com/?show=terminal), as the
billing account's owner (`gcloud billing accounts list` prints its id). Set
`ADMIN_KEY` to your admin key's public half (`vm.md`, step 1) and paste:

```sh
ADMIN_KEY='ecdsa-sha2-nistp384 AAAA… you@laptop'
BILLING=0X0X0X-0X0X0X-0X0X0X
PROJECT=scro-$(openssl rand -hex 3)
REGION=us-central1
ZONE=us-central1-a
gcloud projects create "$PROJECT"
gcloud billing projects link "$PROJECT" --billing-account="$BILLING"
gcloud services enable compute.googleapis.com --project "$PROJECT"
gcloud compute networks create scro --project "$PROJECT" --subnet-mode=auto
gcloud compute firewall-rules create scro-in --project "$PROJECT" --network scro \
  --direction INGRESS --allow tcp:22,tcp:80,tcp:443,tcp:8080,udp:443
gcloud compute addresses create scro --project "$PROJECT" --region "$REGION"
cat > user-data.yaml <<EOF
#cloud-config
users:
  - name: scroadmin
    shell: /bin/bash
    lock_passwd: true
    sudo: "ALL=(ALL) NOPASSWD:ALL"
    ssh_authorized_keys:
      - $ADMIN_KEY
disable_root: true
ssh_pwauth: false
package_update: true
runcmd:
  - passwd -l root
EOF
gcloud compute instances create scro --project "$PROJECT" --zone "$ZONE" \
  --machine-type e2-medium --image-family ubuntu-2404-lts-amd64 \
  --image-project ubuntu-os-cloud --boot-disk-size 20GB \
  --network scro --address scro --no-service-account --no-scopes \
  --metadata-from-file user-data=user-data.yaml \
  --metadata block-project-ssh-keys=TRUE,enable-oslogin=FALSE,enable-osconfig=FALSE
gcloud compute addresses describe scro --project "$PROJECT" --region "$REGION" --format='value(address)'
echo "$PROJECT"
```

- `e2-medium` has the 2 vCPU and 4 GB `README.md` asks for. For another
  region, change `REGION` and `ZONE` together.
- The user data is `deploy/host/cloud-init.yaml` with your key.
- The new network lets in only what `scro-in` opens, `vm.md` step 1's list
  ([VPC](https://docs.cloud.google.com/vpc/docs/vpc)). To limit 8080 to your
  machines, move it to a rule with `--source-ranges`.

## 2. DNS, install and the rest

Follow `vm.md` from step 2, deploy bundle included, with the static address as
`VM_IP`, and add
`--self-addrs "$VM_IP"` to `install`. `check` lists Google's guest packages
as absent.

## Operate

Unverified on a live VM. `vm.md`, "Operate", applies, and:

- Stopping, resetting or resizing the VM locks the vault. Host maintenance
  live-migrates most machine types
  ([maintenance](https://docs.cloud.google.com/compute/docs/instances/host-maintenance-overview)).
- A snapshot or machine image holds the whole disk, as a provider's backup
  does (`vm.md`, "Operate").
- `gcloud projects delete "$PROJECT"` deletes everything.
