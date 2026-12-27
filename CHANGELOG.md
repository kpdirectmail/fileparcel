# Changelog

What changed in each version, newest first. To upgrade, see
[Upgrade to a new version](docs/INSTALL.md#upgrade-to-a-new-version).

## v2 (2026-12-27)

### Read this before you upgrade

- **Administrators can now open everyone's files.** Owners and admins see every person's files and every team folder.
  Until now this was off unless you switched it on. Every access is recorded in the audit log. What is locked with a
  password stays closed to them. If you do not want this, set `auth.admin_can_access_files` to `false`
  (Admin → Settings → Sign-in & security). If you had set it yourself before, your choice is kept.
- **Uploads to team folders count toward the storage limit** of the person who uploaded them, also the files that are
  there already. Someone who is over their limit after the upgrade keeps everything, but cannot add files until they
  delete some or you raise the limit.
- **Everyone gets a public workspace.** Members can add and edit files in it, guests can look. Change this in
  Admin → Groups → Public workspace; "No access" for every role closes it.
- **Public links of administrators**: a link that ended because its creator left the group stays ended. The new access to
  everyone's files counts only for links made from now on.
- The database is updated when v2 starts for the first time. Going back to v1 afterwards needs the backup that the
  upgrade makes first. A minute after that start the database is rewritten once, so that no old keys stay in it; with a very
  large database, changes wait for some seconds then.

### New

- **Password locks on files and folders.** Put a password on any file, folder or `.zip` that is already stored, without
  packing it again: right-click → *Lock with a password…*. The content is encrypted with the password, so nobody opens it
  without, not even an administrator or someone with a copy of the disk. You can lock what is in *My files*; in team
  folders and the public workspace, group managers and administrators can. A forgotten password cannot be recovered.
  ([manual](docs/FILEPARCEL.md#lock-files-and-folders-with-a-password))
- **Public workspace**: one folder for everyone on the server, with no access, view, edit or manage per role, and more
  for people you choose. ([manual](docs/FILEPARCEL.md#the-public-workspace))
- **Admin → All files**: every person's files and every team folder in one list, with their size.
- **Drop-down lists** when you choose people, groups or roles (sharing, group members and more): click the field to see
  everyone, or type to narrow the list. Before, nothing showed until you had typed two letters.
- Command line: `files lock` (set, open, close, edit, remove, show) and `group workspace`.
- API: `/nodes/{id}/lock` and `/admin/workspace`; an answer of 423 `node_locked` means the item is locked with a password.
  For administrators `GET /spaces` now lists everyone's spaces, their own first; `member` is `false` for those of others.

### Fixed

- Administrators could not see team folders or open the files in them while the members could.
- The storage limit did not count files uploaded to team folders, so the limit could be passed that way.
- A power failure or crash in the middle of restoring a backup could leave the server with an empty installation, the data set
  aside in `pre-restore-…`. The next start now puts everything back.

### Security

- Built with Go 1.27.5 and current versions of the network and compression libraries. They fix 22 known vulnerabilities
  that affected v1, several of which let a visitor crash the server or use up its memory over HTTP/2.
- Fixed problems that mattered most on servers that are open to the internet with Tailscale Funnel:
  - Codes of the second factor could be guessed without a limit per account by someone who knew the password. They are
    limited now, like passwords; so are the password checks of a session that is signed in over Funnel.
  - Password guesses for a share link that were sent at the same time could pass its limit.
  - A visitor with an upload link could reserve disk space without sending anything until no one else could upload, could
    create any number of empty files, and could cause a flood of e-mails to the owner. Announced uploads take no space now, a
    link takes at most 50,000 files, and further uploads are reported together every 10 minutes.
  - A few slow connections could take all places for visitors and keep everyone else out.
  - A flood of requests could cancel other people's passkey sign-ins, or make the server forget wrong guesses.

### Changed

- *Settings → Profile* and the account page show how much of someone's storage is in team folders.
- New setting `storage.lock_idle_min` (30 minutes): when an opened password lock closes by itself.

## v1 (2026-10-02)

First public version.
