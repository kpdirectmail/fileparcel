package auth

import "context"

// MaxBrowsers and KnownBrowser are for the tests of package auth_test.
const MaxBrowsers = maxBrowsers

func KnownBrowser(s *Service, userID, token string) string {
	return s.knownBrowser(context.Background(), userID, token)
}
