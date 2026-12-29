package auth

import (
	"context"
	"database/sql"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

// MaxBrowsers and the functions are for the tests of package auth_test.
const MaxBrowsers = maxBrowsers

func KnownBrowser(s *Service, userID, token string) string {
	return s.knownBrowser(context.Background(), userID, token)
}

// StorePasskeyUse is the last step of a passkey sign-in or step-up: the
// answer for the passkey rowID was verified, the transaction follows.
func StorePasskeyUse(ctx context.Context, tx *sql.Tx, rowID string) error {
	return storeAssertion(ctx, tx, &assertionResult{rowID: rowID, cred: &webauthn.Credential{}, sealed: "x"}, time.Now())
}
