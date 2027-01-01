// Package homepage is the home screen (DESIGN §8c): what the administrators
// chose to show on it, and the notifications of each person, which are read
// from what the server records anyway.
package homepage

import (
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"fileparcel/internal/settings"
)

// Setting keys of the home section (DESIGN §11.2).
const (
	SettingEnabled   = "home.enabled"
	SettingTitle     = "home.title"
	SettingMessage   = "home.message"
	SettingSections  = "home.sections"
	SettingFunctions = "home.functions"
)

// Limits of the texts.
const (
	MaxTitle   = 80
	MaxMessage = 2000
)

// Blocks of the page.
const (
	SectionAnnouncements = "announcements"
	SectionNotifications = "notifications"
	SectionFunctions     = "functions"
	SectionRecent        = "recent"
	SectionStarred       = "starred"
	SectionStorage       = "storage"
)

// Sections are the blocks there are; Functions the tiles of the functions
// block, named like the navigation entries of the app ("teams" is a tile per
// team folder).
var (
	Sections = []string{SectionAnnouncements, SectionNotifications, SectionFunctions, SectionRecent, SectionStarred,
		SectionStorage}
	Functions = []string{"upload", "files", "teams", "shared", "messages", "announcements", "links", "requests",
		"recent", "starred", "trash", "activity", "settings", "admin"}
)

// DefaultSections are shown until somebody chooses others.
var DefaultSections = []string{SectionAnnouncements, SectionNotifications, SectionFunctions}

func init() {
	settings.Register(settings.Def{
		Key: SettingEnabled, Section: "home", Order: 10, Type: settings.TypeBool, Default: true,
		Label:       "Home screen",
		Description: "The first page after signing in. When it is off, people start in their files.",
	})
	settings.Register(settings.Def{
		Key: SettingTitle, Section: "home", Order: 20, Type: settings.TypeString, Default: "",
		Label:       "Title",
		Description: "Shown at the top. Leave empty to greet each person by name.", Validate: validateTitle,
	})
	settings.Register(settings.Def{
		Key: SettingMessage, Section: "home", Order: 30, Type: settings.TypeString, Default: "",
		Label:       "Text under the title",
		Description: "Plain text for everybody who signs in, for example who to ask for help. Web addresses become links.", Validate: validateMessage,
	})
	settings.Register(settings.Def{
		Key: SettingSections, Section: "home", Order: 40, Type: settings.TypeStrings, Enum: Sections, Default: DefaultSections,
		Label:       "Blocks",
		Description: "What the home screen shows, in this order.",
	})
	settings.Register(settings.Def{
		Key: SettingFunctions, Section: "home", Order: 50, Type: settings.TypeStrings, Enum: Functions, Default: Functions,
		Label:       "Functions",
		Description: "The tiles of the functions block, in this order. People only see what their role and the server allow.",
	})
}

func validateTitle(v any) error {
	s, _ := v.(string)
	switch {
	case s != strings.TrimSpace(s):
		return errors.New("must not start or end with spaces")
	case utf8.RuneCountInString(s) > MaxTitle:
		return errors.New("must be at most 80 characters")
	case strings.ContainsFunc(s, unicode.IsControl):
		return errors.New("must not contain control characters")
	}
	return nil
}

func validateMessage(v any) error {
	s, _ := v.(string)
	switch {
	case utf8.RuneCountInString(s) > MaxMessage:
		return errors.New("must be at most 2000 characters")
	case strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t' }):
		return errors.New("must not contain control characters")
	}
	return nil
}
