- C-draft-failure-in-bar [ui] A JSON policy editor shows a review that failed in its sticky draft bar, above Review changes: a policy that changed under the draft offers Reload, which keeps the draft. A draft that is not a policy stays the JSON field's error; never both. — The person sees what failed where they tapped, often on a phone, and an error stays until they act.

The editors are `JsonPolicyPanel` (Google Cloud, Cloudflare, Railway, Fly.io,
Hetzner Cloud) and `AwsPolicyPanel`; `DraftBarFailure` is the bar's banner.
A `409` from `POST /api/policy/review` is the policy in force changing under
the draft (`stalePolicy`): the bar says "The policy changed since you opened
it." and Reload reads the policy again without touching the draft. Any other
failure shows its own message (`errorMessage`). The bar's failure clears on the
next edit, Review or Discard, and marks no field invalid. The bar grows upward,
so nothing behind it moves. The GitHub policy editor already shows its errors
in its draft bar, without Reload.

A failed review of a Hetzner Cloud draft showed only as a banner at the top
of the page, far above the button on a phone, so the tap seemed to do nothing.
The bar wins over a toast, which leaves before the person acts, and over a
line under the buttons, which lands in the phone's home-indicator zone. The
cause of that failure, a review answer the page could not decode, is fixed in
the same change, and `gate-review.test.ts` decodes every gate's review with
the page's own schema.
