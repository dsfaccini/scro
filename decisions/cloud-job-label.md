- C-cloud-job-label [approvals, ui] An approval labels its `agentId` "Cloud job" when the request's instance id is one the proxy process verified for a cloud job (`jwt:<trust_id>:<key>`), else "Machine name" — a person who approves should see at once that no machine of theirs sent the request.

- `agentIdLabel` and `isCloudJobInstance` (`gate/packages/core/src/grant.ts`) decide it for every gate's presenter, the request's facts and a bundle activation. The label is unsigned display text; the signed bytes keep `agentId` and `instanceId`.
- A forwarder session group (`fw:…`) is a machine's, so it stays "Machine name".
- History's filter lists names of both kinds, so it reads "Machine or cloud job". Policy rules match the name whatever sent it, so their fields keep "Machine".
- The vault page's branch unfreeze keeps "Machine name": a freeze records no instance id.
