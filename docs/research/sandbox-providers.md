# Sandbox network and identity requirements

An agent sandbox needs a route to the scro proxy and a way to trust its
CA. Check the sandbox's outbound port restrictions, DNS behavior and
egress addresses before choosing a deployment. When an allowlist only
accepts addresses, use an address the deployment can keep stable.

For short-lived sandboxes, the fleet also needs a way to authenticate
each instance. Verify that a platform identity token is available
inside the sandbox and can be scoped to the intended audience. The
[ephemeral agents design](../design/ephemeral-agents.md) describes
network placement, workload identity and the remaining design checks.
