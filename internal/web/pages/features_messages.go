package pages

import "fileparcel/internal/app"

// messageFeatures adds "messages": people may write to each other
// (messages.enabled). Announcements do not depend on it.
func messageFeatures(d *app.Deps, f map[string]bool) {
	f["messages"] = boolSetting(d, "messages.enabled", true)
}
