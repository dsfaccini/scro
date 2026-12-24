/**
 * What a grant or a rule that covers any request of an action lets the agent
 * do, in words that go before its target: `deploy any code to` the Worker api.
 * Write each from every operation the action takes, deletes included, and not from
 * the action's description: the words must never say less than the yes allows.
 * A pair adds the words for a yes with no one target. An action with none reads `run any <action> operation on`.
 */
import type { ReachPhrase } from "../sentence"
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
  // The one target scro reads from an EC2 request is an instance: the named words say what each action does to one.
  "ec2.data_read": [
    "read any password, console, launch settings or UEFI data of",
    "read any instance's password, console, launch settings or UEFI data, any launch template, Spot request, bundle task or import task, or any VPN or Verified Access configuration, secrets included,",
  ],
  "ec2.instance_write": [
    "start, stop, reboot, terminate, bundle or monitor, or change any setting or IAM role of,",
    "start, launch, stop, reboot, terminate, bundle or monitor any instance, change any instance's settings or IAM role, create, change, cancel or delete any fleet, Spot request or launch template, or change any event window or Instance Connect endpoint",
  ],
  "ec2.network_write": [
    "attach any IP address or network interface to, or route any traffic through",
    "create, change, attach, detach or delete any VPC, subnet, security group, network ACL, route, gateway, network interface, Elastic IP, flow log or Verified Access trust provider, or create or change any VPN connection",
  ],
  "ec2.storage_write": [
    "attach any volume to, detach any volume from, or create any machine image of",
    "create, attach, detach, change, copy, import, export, archive, restore or delete any volume, snapshot or machine image, or import any instance",
  ],
  "ec2.key_pair_write": ["import or delete", "import or delete any SSH key pair"],
  "ec2.key_pair_mint": ["create and read the private key of", "create any SSH key pair and read its private key"],
  "ec2.tag_write": ["add, change or remove any tag of", "add, change or remove any tag of any EC2 resource"],
  "ec2.policy_write": [
    "change who may use",
    "share any machine image, snapshot, network interface or endpoint service with anyone, or stop sharing it, change any machine image's settings, or turn the block on public machine images or snapshots on or off",
  ],
}
