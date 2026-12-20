# Verification reviews

Use the manifest's review keys. Bound findings to the exact diff and read
accepted implementation for context. Record missing provenance, truncated
patches and unavailable sources as gaps. Check run conclusions are observations.
A matching SHA alone does not establish checker provenance.

## Common

Trace the changed behavior through the normal user workflow and across the gate
and proxy. Check approval state, signed scope, replay, fail-closed decisions,
audit correspondence and request-path work. Review shared and unmapped paths.
For each new surface, decide whether it needs a TLA+ model or model extension.
Name the invariant and schedule, or identify the deterministic check that covers
it. For changes to models and tests, check assumptions, bounds, witness
reachability, negative controls and implementation replay. Flag duplicate or
low-signal tests that grow CI without protecting distinct behavior. Identify
additional request-path operations and user-visible delays supported by the diff.

## AWS

Check account, region and ARN scope, including unresolved resources and
specificity when broad and narrow rules both match.

## Cloudflare

Check account, zone and record selection. Check that target resolution and
signing agree on the selected resource.

## Fly

Check organization slug, app name and resource scope across classification,
matching and the approval display.

## GCP

Check project and location scope, resource sets and output prefixes. Check that
an operation over multiple resources covers every member.

## GitHub

Check repository specificity, owner and repository globs, and requests that
identify multiple repositories. Check that the UI presents the effective scope.

## Hetzner

Check server-name exact and prefix globs and unresolved servers. Check that
discovery failures cannot satisfy a specific rule.

## Railway

Check creation with missing service identity and environment binding once the
service is known. Check that the approval's named scope matches the mutation.

## Route

Check the fixed empty policy, destination, method and path binding, including
normalization and redirect handling. Check the route the person sees.
