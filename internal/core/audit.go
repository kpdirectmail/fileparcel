package core

// Audit actions (DESIGN §9.6). Use these constants for AuditEntry.Action.
const (
	ActAuthLogin   = "auth.login"
	ActAuthLogout  = "auth.logout"
	ActAuthMFA     = "auth.mfa"
	ActAuthLockout = "auth.lockout"
	ActAuthElevate = "auth.elevate"
	ActAuthSetup   = "auth.setup"

	ActUserCreate         = "user.create"
	ActUserUpdate         = "user.update"
	ActUserDelete         = "user.delete"
	ActUserDisable        = "user.disable"
	ActUserEnable         = "user.enable"
	ActUserUnlock         = "user.unlock"
	ActUserPasswordChange = "user.password_change"
	ActUserPasswordReset  = "user.password_reset"
	ActUserMFAReset       = "user.mfa_reset"

	ActMFATOTPEnable         = "mfa.totp_enable"
	ActMFATOTPDisable        = "mfa.totp_disable"
	ActMFARecoveryRegenerate = "mfa.recovery_regenerate"
	ActPasskeyAdd            = "passkey.add"
	ActPasskeyRemove         = "passkey.remove"
	ActTokenCreate           = "token.create"
	ActTokenRevoke           = "token.revoke"
	ActSessionRevoke         = "session.revoke"

	ActInviteCreate = "invite.create"
	ActInviteRevoke = "invite.revoke"
	ActInviteAccept = "invite.accept"

	ActGroupCreate       = "group.create"
	ActGroupUpdate       = "group.update"
	ActGroupDelete       = "group.delete"
	ActGroupMemberSet    = "group.member_set"
	ActGroupMemberRemove = "group.member_remove"
	ActGroupRoleSet      = "group.role_set"    // a custom role became a member (or manager) of a group
	ActGroupRoleRemove   = "group.role_remove" // a custom role was removed from a group
	// ActGroupWorkspaceAccess: what a role may do in the public workspace changed.
	ActGroupWorkspaceAccess = "group.workspace_access"

	ActRoleCreate = "role.create"
	ActRoleUpdate = "role.update"
	ActRoleDelete = "role.delete"

	ActFileUpload         = "file.upload"
	ActFileDownload       = "file.download"
	ActFileRename         = "file.rename"
	ActFileMove           = "file.move"
	ActFileCopy           = "file.copy"
	ActFileTrash          = "file.trash"
	ActFileRestore        = "file.restore"
	ActFilePurge          = "file.purge"
	ActFileVersionRestore = "file.version_restore"
	ActFileLock           = "file.lock"        // a password was put on a file or folder
	ActFileLockOpen       = "file.lock_open"   // the password was entered
	ActFileLockFail       = "file.lock_fail"   // a wrong password was entered
	ActFileLockChange     = "file.lock_change" // the password or its hint changed
	ActFileLockRemove     = "file.lock_remove" // the password was removed
	ActFolderCreate       = "folder.create"
	ActGrantSet           = "grant.set"
	ActGrantRemove        = "grant.remove"
	ActArchiveDownload    = "archive.download"

	ActShareCreate       = "share.create"
	ActShareUpdate       = "share.update"
	ActShareRevoke       = "share.revoke"
	ActSharePasswordFail = "share.password_fail"
	ActRequestUpload     = "request.upload"

	// Messages and announcements: who changed keys, deleted somebody else's
	// message or published what where; never a text.
	ActChatKeysCreate     = "chat.keys_create"
	ActChatKeysReplace    = "chat.keys_replace"
	ActChatKeysPassword   = "chat.keys_password" // another message password or recovery key
	ActChatUnlockFail     = "chat.unlock_fail"
	ActChatMessageDelete  = "chat.message_delete" // by a manager; deleting one's own is not recorded
	ActAnnouncementCreate = "announcement.create"
	ActAnnouncementUpdate = "announcement.update"
	ActAnnouncementDelete = "announcement.delete"

	ActSettingsChange = "settings.change"
	ActNetworkPolicy  = "network.policy"
	ActNetworkFunnel  = "network.funnel" // Tailscale Funnel turned on/off or changed
	ActNetworkServe   = "network.serve"  // Tailscale Serve turned on/off or changed

	ActCertRenew        = "cert.renew"
	ActCertCustomSet    = "cert.custom_set"
	ActCertCustomClear  = "cert.custom_clear"
	ActCertACME         = "cert.acme"
	ActCertTailscale    = "cert.tailscale"
	ActCARegenerate     = "ca.regenerate"
	ActClientCertIssue  = "client_cert.issue"
	ActClientCertRevoke = "client_cert.revoke"

	ActKeysUnlock         = "keys.unlock"
	ActKeysLock           = "keys.lock"
	ActKeysSeal           = "keys.seal"
	ActKeysUnseal         = "keys.unseal"
	ActKeysPassphrase     = "keys.passphrase"
	ActKeysRotate         = "keys.rotate"
	ActKeysRecoveryExport = "keys.recovery_export"

	ActBackupCreate   = "backup.create"
	ActBackupVerify   = "backup.verify"
	ActBackupDelete   = "backup.delete"
	ActBackupDownload = "backup.download"
	ActBackupImport   = "backup.import"
	ActBackupRestore  = "backup.restore"

	ActSystemStart     = "system.start"
	ActSystemStop      = "system.stop"
	ActSystemRestart   = "system.restart"
	ActAdminFileAccess = "admin.file_access"
	ActJobRun          = "job.run"
	// ActAuditReseal is recorded by the audit log itself when an unlock
	// sealed rows that were written while the keys were unavailable but not
	// by the sealing process, so their origin is not authenticated.
	ActAuditReseal = "audit.reseal"
)

// Job kinds (DESIGN §9.7).
const (
	JobUploadZip       = "upload.zip"
	JobThumbsGenerate  = "thumbs.generate"
	JobBackupCreate    = "backup.create"
	JobBackupVerify    = "backup.verify"
	JobBackupPrune     = "backup.prune"
	JobKeysRotateKEK   = "keys.rotate_kek"
	JobKeysReencrypt   = "keys.reencrypt"
	JobMaintSessions   = "maintenance.sessions"
	JobMaintUploads    = "maintenance.uploads"
	JobMaintTrash      = "maintenance.trash"
	JobMaintBlobGC     = "maintenance.blob_gc"
	JobMaintAuditPrune = "maintenance.audit_prune"
	JobMaintDBOptimize = "maintenance.db_optimize"
	JobMaintVersions   = "maintenance.versions"
	JobMaintMessages   = "maintenance.messages"
	JobCertsRenewCheck = "certs.renew_check"
)

// AllJobKinds are all the kinds of §9.7, in the order they are shown,
// including the ones an operation starts by itself.
var AllJobKinds = []string{
	JobBackupCreate, JobBackupVerify, JobBackupPrune, JobUploadZip, JobThumbsGenerate, JobKeysRotateKEK, JobKeysReencrypt,
	JobMaintSessions, JobMaintUploads, JobMaintTrash, JobMaintBlobGC, JobMaintAuditPrune, JobMaintDBOptimize,
	JobMaintVersions, JobMaintMessages, JobCertsRenewCheck,
}

// RunnableJobKinds are the kinds an administrator may start by hand
// (POST /admin/jobs/run, GET /admin/jobs/kinds, "fileparcel jobs run"). The
// other kinds of §9.7 are started by the operation that needs them:
// upload.zip by a zip-mode upload batch, thumbs.generate after an image
// upload, keys.rotate_kek and keys.reencrypt by POST /admin/keys/rotate.
var RunnableJobKinds = []string{
	JobBackupCreate, JobBackupVerify, JobBackupPrune,
	JobMaintSessions, JobMaintUploads, JobMaintTrash, JobMaintBlobGC,
	JobMaintAuditPrune, JobMaintDBOptimize, JobMaintVersions, JobMaintMessages, JobCertsRenewCheck,
}
