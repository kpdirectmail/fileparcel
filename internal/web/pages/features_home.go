package pages

import (
	"slices"
	"strings"

	"fileparcel/internal/app"
	"fileparcel/internal/core"
	"fileparcel/internal/homepage"
	"fileparcel/internal/web/mw"
)

// homeFeatures adds "home": there is a home screen (home.enabled).
func homeFeatures(d *app.Deps, f map[string]bool) {
	f["home"] = boolSetting(d, homepage.SettingEnabled, true)
}

// landing is the page a signed-in account starts on: the home screen, or
// without one its files (people without a personal space: what was shared
// with them).
func landing(d *app.Deps, p *core.Principal) string {
	switch {
	case boolSetting(d, homepage.SettingEnabled, true):
		return "/home"
	case p != nil && p.Role == core.RoleGuest:
		return "/shared"
	}
	return "/files"
}

// publicSettings are the settings whose values every signed-in account sees
// anyway, in Features, on the home screen or in the theme.
var publicSettings = []string{"messages.enabled", "messages.public_chat", "auth.passkeys", "sharing.links_enabled",
	"sharing.requests_enabled", "sharing.require_password", "sharing.allow_guests_share", "storage.thumbnails",
	settingZipLegacyEncryption, "mtls.self_service", mw.KeyMaintenanceEnabled}

// PublicSettings returns those of keys that an account without any server
// permission may be told about, so that its open pages can follow the change
// (settings.changed in opsapi/sse.go).
func PublicSettings(keys []string) []string {
	var out []string
	for _, k := range keys {
		if strings.HasPrefix(k, "ui.") || strings.HasPrefix(k, "home.") || slices.Contains(publicSettings, k) {
			out = append(out, k)
		}
	}
	return out
}
