/**
 * What a grant or a rule that covers any request of an action lets the agent
 * do, in words that go before its target: `deploy any code to` the Worker api.
 * Write each from every operation the action takes, deletes included, and not from
 * the action's description: the words must never say less than the yes allows.
 * A pair adds the words for a yes with no one target. An action with none reads `run any <action> operation on`.
 */
import type { ReachChip, ReachPhrase } from "../sentence"
import type { AwsActionName } from "./actions"

export const awsReachWords: Partial<Readonly<Record<AwsActionName, ReachPhrase>>> = {
  read: "read any metadata of",
  "object.read": ["read", "read any object"],
  "secret.read": ["read", "read any secret value"],
  "parameter.read": ["read", "read any parameter"],
  "bedrock.invoke": "send any request to",
  "bedrock.async_invoke": "start any asynchronous request to",
  "object.put": ["put, replace, restore or change the tags or annotations of", "put, replace, restore or change the tags or annotations of any object"],
  "object.delete": ["delete, or set the retention or legal hold of,", "delete any object, or set its retention or legal hold,"],
  // The one EC2 target a rule condition names is an instance, and only four of these actions read one:
  // `data_read`, `instance_write`, `network_write` and `storage_write`.
  "ec2.data_read": [
    "read, secrets included, any password, console, startup script, launch settings or firmware data of",
    "read, secrets included, any instance's password, console, startup script, launch settings or firmware data, any launch template, Spot request, bundle task or import task, or any VPN or Verified Access configuration",
  ],
  "ec2.instance_write": [
    "start, stop, reboot, terminate, monitor or copy the disk of, or change any setting, startup script, security group or IAM role of,",
    "start, launch with any code, stop, reboot, terminate, monitor, copy the disk of or change any instance, its startup script, security groups or IAM role, change any event window or Instance Connect endpoint, cancel any bundle task, or create, change or delete any fleet, Spot request or launch template",
  ],
  "ec2.network_write": [
    "attach any IP address, public ones included, or any network interface to, or route any traffic through",
    "open any port to the internet, create, change or delete any VPC, subnet, security group, network ACL, route, internet or NAT gateway, network interface, Elastic IP, flow log or Verified Access trust provider, create or change any VPN connection, and read the keys these return",
  ],
  "ec2.storage_write": [
    "attach any volume to, detach any volume from, fail over volumes on, or reboot and create any machine image of",
    "create, attach, detach, fail over, change, copy, import, export to S3, archive, restore or delete any volume, snapshot or machine image, or create any instance from an imported disk",
  ],
  "ec2.key_pair_write": ["import or delete", "import or delete any SSH key pair"],
  "ec2.key_pair_mint": ["create and read the private key of", "create any SSH key pair and read its private key"],
  "ec2.tag_write": ["add, change or remove any tag of", "add, change or remove any tag of any EC2 resource"],
  "ec2.policy_write": [
    "share with anyone, or stop sharing,",
    "share with anyone, the public included, or stop sharing any machine image, snapshot, network interface or endpoint service, change any machine image's settings, or turn the block on public images or snapshots on or off",
  ],
}

/** Short inline chips (`<= 3` words, `<= 36` chars) with full `scopeDetail` subtitles and `joins` for wide AWS reach phrases. */
export const awsReachChips: Partial<Readonly<Record<AwsActionName, ReachChip>>> = {
  "secret.read": {
    chip: "read",
    joins: "",
    anywhere: {
      chip: "read secrets",
      joins: "",
      scopeDetail: "Covers reading any secret value.",
    },
  },
  "bedrock.async_invoke": {
    chip: "start async request",
    joins: " to",
    scopeDetail: "Covers starting any asynchronous Bedrock request.",
  },
  "object.put": {
    chip: "put or update",
    joins: " in",
    scopeDetail: "Covers putting, replacing, restoring, or changing the tags or annotations of any object.",
    anywhere: {
      chip: "put or update",
      joins: "",
      scopeDetail: "Covers putting, replacing, restoring, or changing the tags or annotations of any object.",
    },
  },
  "object.delete": {
    chip: "delete or retain",
    joins: " in",
    scopeDetail: "Covers deleting, or setting the retention or legal hold of any object.",
    anywhere: {
      chip: "delete or retain",
      joins: "",
      scopeDetail: "Covers deleting any object, or setting its retention or legal hold.",
    },
  },
  "ec2.data_read": {
    chip: "read instance data",
    joins: " of",
    scopeDetail: "Covers reading, secrets included, any password, console, startup script, launch settings or firmware data.",
    anywhere: {
      chip: "read EC2 data",
      joins: "",
      scopeDetail: "Covers reading, secrets included, any instance's password, console, startup script, launch settings or firmware data, any launch template, Spot request, bundle task or import task, or any VPN or Verified Access configuration.",
    },
  },
  "ec2.instance_write": {
    chip: "manage",
    joins: "",
    scopeDetail: "Covers starting, stopping, rebooting, terminating, monitoring or copying the disk of, or changing any setting, startup script, security group or IAM role.",
    anywhere: {
      chip: "manage instances",
      joins: "",
      scopeDetail: "Covers starting, launching with any code, stopping, rebooting, terminating, monitoring, copying the disk of or changing any instance, its startup script, security groups or IAM role, changing any event window or Instance Connect endpoint, canceling any bundle task, or creating, changing or deleting any fleet, Spot request or launch template.",
    },
  },
  "ec2.network_write": {
    chip: "manage networking",
    joins: " of",
    scopeDetail: "Covers attaching any IP address (public included) or network interface, or routing any traffic.",
    anywhere: {
      chip: "manage networking",
      joins: "",
      scopeDetail: "Covers opening any port to the internet, creating, changing or deleting any VPC, subnet, security group, network ACL, route, internet or NAT gateway, network interface, Elastic IP, flow log or Verified Access trust provider, creating or changing any VPN connection, and reading the keys these return.",
    },
  },
  "ec2.storage_write": {
    chip: "manage storage",
    joins: " on",
    scopeDetail: "Covers attaching, detaching or failing over volumes, or rebooting and creating any machine image.",
    anywhere: {
      chip: "manage storage",
      joins: "",
      scopeDetail: "Covers creating, attaching, detaching, failing over, changing, copying, importing, exporting to S3, archiving, restoring or deleting any volume, snapshot or machine image, or creating any instance from an imported disk.",
    },
  },
  "ec2.key_pair_write": {
    chip: "import or delete",
    joins: "",
    anywhere: {
      chip: "manage key pairs",
      joins: "",
      scopeDetail: "Covers importing or deleting any SSH key pair.",
    },
  },
  "ec2.key_pair_mint": {
    chip: "mint key pair",
    joins: "",
    scopeDetail: "Covers creating a key pair and reading its private key.",
    anywhere: {
      chip: "mint key pairs",
      joins: "",
      scopeDetail: "Covers creating any SSH key pair and reading its private key.",
    },
  },
  "ec2.tag_write": {
    chip: "manage tags",
    joins: " of",
    scopeDetail: "Covers adding, changing or removing any tag.",
    anywhere: {
      chip: "manage tags",
      joins: "",
      scopeDetail: "Covers adding, changing or removing any tag of any EC2 resource.",
    },
  },
  "ec2.policy_write": {
    chip: "change sharing",
    joins: " of",
    scopeDetail: "Covers sharing with anyone (the public included) or stopping sharing.",
    anywhere: {
      chip: "change sharing",
      joins: "",
      scopeDetail: "Covers sharing with anyone (the public included) or stopping sharing any machine image, snapshot, network interface or endpoint service, changing any machine image's settings, or turning the block on public images or snapshots on or off.",
    },
  },
}
