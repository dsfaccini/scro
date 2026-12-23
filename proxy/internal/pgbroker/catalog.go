package pgbroker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"

	"github.com/dsfaccini/scro/proxy/internal/store"
	"github.com/jackc/pgx/v5"
)

// verifyCatalog checks runtime role separation, owner, SECURITY DEFINER search_path,
// and exact pg_get_viewdef / pg_get_functiondef SHA-256 inside SET LOCAL search_path = pg_catalog.
func verifyCatalog(ctx context.Context, tx pgx.Tx, target store.PGTarget, obj store.PGTargetObject, expectedUser, otherUser string) error {
	if _, err := tx.Exec(ctx, "SET LOCAL search_path = pg_catalog"); err != nil {
		return MapPgError(err)
	}
	var currentUser string
	var rolSuper, rolBypassRLS, memberOf, usageOf bool
	err := tx.QueryRow(ctx, `
		SELECT
			current_user,
			r.rolsuper,
			r.rolbypassrls,
			EXISTS (SELECT 1 FROM pg_catalog.pg_roles o WHERE o.rolname = $1 AND pg_catalog.pg_has_role(current_user, o.oid, 'MEMBER')),
			EXISTS (SELECT 1 FROM pg_catalog.pg_roles o WHERE o.rolname = $1 AND pg_catalog.pg_has_role(current_user, o.oid, 'USAGE'))
		FROM pg_catalog.pg_roles r
		WHERE r.rolname = current_user
	`, otherUser).Scan(&currentUser, &rolSuper, &rolBypassRLS, &memberOf, &usageOf)
	if err != nil {
		return MapPgError(err)
	}
	if currentUser != expectedUser || rolSuper || rolBypassRLS || memberOf || usageOf {
		return safeErr(CodeForbidden, "database role separation or least-privilege check failed")
	}

	switch obj.Kind {
	case "view":
		var owner, viewDef string
		err := tx.QueryRow(ctx, `
			SELECT r.rolname, pg_catalog.pg_get_viewdef(c.oid, true)
			FROM pg_catalog.pg_class c
			JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
			JOIN pg_catalog.pg_roles r ON r.oid = c.relowner
			WHERE n.nspname = $1 AND c.relname = $2 AND c.relkind = 'v'
		`, obj.Schema, obj.Name).Scan(&owner, &viewDef)
		if err != nil {
			return safeErr(CodeTargetDrift, "declared view not found in pg_catalog")
		}
		if owner != obj.ExpectedOwner {
			return safeErr(CodeTargetDrift, "declared view owner mismatch")
		}
		sum := sha256.Sum256([]byte(viewDef))
		if hex.EncodeToString(sum[:]) != obj.ExpectedObjectSHA256 {
			return safeErr(CodeTargetDrift, "view definition digest drifted from signed contract")
		}
	case "function":
		var owner, fnDef string
		var secDef bool
		var proConfig []string
		sig := obj.Schema + "." + obj.Name + "(" + strings.Join(obj.ArgTypes, ", ") + ")"
		err := tx.QueryRow(ctx, `
			SELECT r.rolname, p.prosecdef, COALESCE(p.proconfig, ARRAY[]::text[]), pg_catalog.pg_get_functiondef(p.oid)
			FROM pg_catalog.pg_proc p
			JOIN pg_catalog.pg_roles r ON r.oid = p.proowner
			WHERE p.oid = pg_catalog.to_regprocedure($1)
		`, sig).Scan(&owner, &secDef, &proConfig, &fnDef)
		if err != nil {
			return safeErr(CodeTargetDrift, "declared function not found in pg_catalog")
		}
		if owner != obj.ExpectedOwner {
			return safeErr(CodeTargetDrift, "declared function owner mismatch")
		}
		if obj.RequireSecurityDefiner && !secDef {
			return safeErr(CodeTargetDrift, "declared function must be SECURITY DEFINER")
		}
		if obj.ExpectedSearchPath != "" {
			want := "search_path=" + obj.ExpectedSearchPath
			if !slices.Contains(proConfig, want) {
				return safeErr(CodeTargetDrift, "declared function search_path does not match signed contract")
			}
		}
		sum := sha256.Sum256([]byte(fnDef))
		if hex.EncodeToString(sum[:]) != obj.ExpectedObjectSHA256 {
			return safeErr(CodeTargetDrift, "function definition digest drifted from signed contract")
		}
	default:
		return safeErr(CodeTargetDrift, "unsupported target object kind")
	}
	return nil
}
