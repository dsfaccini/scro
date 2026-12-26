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
  // The one target scro reads from an EC2 request is an instance, and only four of these actions read one:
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
