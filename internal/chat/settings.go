package chat

import "fileparcel/internal/settings"

// Setting keys of the messages section (DESIGN §11.2).
const (
	SettingEnabled       = "messages.enabled"
	SettingPublicChat    = "messages.public_chat"
	SettingRetentionDays = "messages.retention_days"
)

func init() {
	settings.Register(settings.Def{
		Key: SettingEnabled, Section: "messages", Order: 10, Type: settings.TypeBool, Default: true,
		Label:       "Messages",
		Description: "People may write to each other, in their groups and in the public chat. Turning this off hides what was written and deletes nothing. Announcements stay.",
	})
	settings.Register(settings.Def{
		Key: SettingPublicChat, Section: "messages", Order: 20, Type: settings.TypeBool, Default: true,
		Label:       "Public chat",
		Description: "One conversation for everyone in the public workspace: who may view the workspace can read it, who may edit there can write, who manages it can delete messages.",
	})
	settings.Register(settings.Def{
		Key: SettingRetentionDays, Section: "messages", Order: 30, Type: settings.TypeInt, Default: 0, Min: 0, Max: 3650,
		Label:       "Delete messages after (days)",
		Description: "Older messages are deleted every night, in every conversation. 0 = keep them. Backups keep what they hold.",
	})
}
