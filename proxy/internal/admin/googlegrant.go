package admin

import (
	"context"
	"errors"
	"time"

	"github.com/dsfaccini/scro/proxy/internal/gcp"
	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/dsfaccini/scro/proxy/internal/workspace"
)

// otherGrant refuses a sealed Google root whose account or scopes are not
// those the credential offer showed the person.
const otherGrant = "Google names another account or other scopes for this sign-in than the offer shows; run scro key add google-workspace again"

// googleGrant is the account and scopes of a secret for gate, a Google root of
// the gate googleworkspace, as Google answers them by readBy; nil for any
// other gate. The scopes bound what the credential can do and the account is
// shown on every request, so the proxy process reads both itself and stores
// no root it cannot read them for.
func (h *Handler) googleGrant(gate string, secret []byte, readBy time.Time) (*store.GoogleGrant, error) {
	if gate != workspace.Gate {
		return nil, nil
	}
	root, err := gcp.ParseRoot(secret)
	if err != nil {
		return nil, err
	}
	if root.Kind != gcp.KindAuthorizedUser {
		return nil, errors.New("the preset google-workspace takes an authorized_user file, from a person's own sign-in, not a service account key")
	}
	if h.o.HintClient == nil {
		return nil, errors.New("the proxy process cannot ask Google for the account of this sign-in")
	}
	ctx, cancel := context.WithDeadline(context.Background(), readBy)
	defer cancel()
	g, err := gcp.NewExchanger(h.o.HintClient, time.Now).Inspect(ctx, root)
	switch {
	case errors.Is(err, gcp.ErrRootRefused):
		return nil, errors.New("Google refused this sign-in; sign in again with scro key add google-workspace")
	case err != nil:
		return nil, errors.New("the proxy process could not ask Google for the account of this sign-in; try again in a minute")
	case g.Account == "" || len(g.Scopes) == 0:
		return nil, errors.New("Google named no verified email address for this sign-in; sign in again with the scopes openid and email beside the others")
	}
	grant := &store.GoogleGrant{Account: g.Account, Scopes: g.Scopes}
	return grant, store.ValidateGoogleGrant(grant)
}

// checkSameAccount refuses to give stored a sign-in of another account: its
// policy and grants were given for the account it names.
func checkSameAccount(stored store.Credential, g *store.GoogleGrant) error {
	if stored.GoogleGrant == nil || g == nil || stored.GoogleGrant.Account == g.Account {
		return nil
	}
	return badRequest("this sign-in is of " + g.Account + ", and the stored credential is of " + stored.GoogleGrant.Account + "; add it as a new credential")
}
