- C-grants-cover-their-request [grants] The GitHub gate offers and accepts a timed grant only when it covers the request being approved: a force push, a fork's PR, a sensitive path, a tag's run, or a fact scro could not read gets approve once and the reason — so no person signs a grant that lets nothing through.

`offeredGrantWidths` and `grantScopeFor` in `gate/packages/core/src/github/grant.ts` check the exclusions a grant would carry (`grantExclusions`) against the request's own facts, and `noGrantReason` names the exclusion on the approval page. An unread fact counts as met, as it does in `grantCovers`. So a push whose changes scro cannot compare, such as the first push of a new branch or of commits GitHub does not have yet, gets no grant.

`grantCovers` keeps checking a stored grant by the exclusions it carries. A grant an older approval page signed without `sensitive: false` still passes `checkedGrant` and still covers sensitive paths until it ends (C-sentence-approval-form).

An any-PR merge grant also needs a request that names its PR.

The test tables in `gate/packages/core/src/github/grant.test.ts` and `gate/apps/web/src/server/github/grant-offer.test.ts` run every action through every offered width and require `grantCovers` for the same request. A new exclusion or width joins those tables.
