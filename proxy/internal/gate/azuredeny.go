package gate

import (
	"fmt"
	"net/http"
	"slices"

	"github.com/dsfaccini/scro/proxy/internal/azure"
)

// azureCodes are the error codes a deny of the gate azure may carry.
var azureCodes = []string{azure.CodeDenied, azure.CodeLocked, azure.CodeApprovalPending}

// checkAzureDeny accepts a deny for a call of the gate azure only in Azure's
// error shape, as azure.ErrorBody writes it (codeMessageError): status 403,
// which the Azure SDKs never retry, and a code of azureCodes. Any other deny
// is invalid.
func checkAzureDeny(d Decision) error {
	if d.Status != http.StatusForbidden {
		return fmt.Errorf("Azure deny status %d is not 403", d.Status)
	}
	code, err := codeMessageError("Azure", d)
	if err != nil {
		return err
	}
	if !slices.Contains(azureCodes, code) {
		return fmt.Errorf("Azure deny code %q is not one of %v", code, azureCodes)
	}
	return nil
}
