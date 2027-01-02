# Changelog

What changed in each version, newest first. To upgrade, see
[Upgrade to a new version](docs/INSTALL.md#upgrade-to-a-new-version).

## v14 (2027-01-02)

A review of the whole code of v13: every function and every setting. Nothing was found that lets a stranger in.

### After the upgrade

- **Reload every FileParcel page that is still open in a browser.** Until then it goes on running v13, without these fixes.
- **A page that is left open is now signed out after 12 hours without use**, also with *Keep me signed in*. The setting *Session
  idle timeout* always said so, but it had no effect on an open page. If 12 hours is too short for you, choose another time in
  Admin → Settings (`auth.session_idle_min`).
- Nothing else to do: files, accounts, messages and settings stay as they are, and the database does not change.

### Fixed: security

- **The time limit for unused sessions had no effect while a page was open.** The page kept its own session alive by itself. Now only
  what somebody does counts, and uploads and downloads that are running.
- **A browser that was signed out from another device** kept its live connection, and the page on its screen, for up to half an hour.
  It now ends within half a minute and shows the sign-in page.
- **Changes that weaken an account were not reported.** The owner now gets a security e-mail, and a notification on the home screen,
  when the password is changed, a passkey is removed, the authenticator app is turned off, or new recovery codes or new keys for
  messages are made.
- Restoring a backup brings back passwords, API tokens, client certificates and links that were cancelled since. The documentation
  said so; the restore dialog and the command line now say it too.

### Fixed: faults

- **The server could fail to start after a setting was changed** if `fileparcel.toml` contained repeated sections (`[[…]]`) that
  FileParcel does not know. They were written back in a form that cannot be read.
- `fileparcel config edit` overwrote what the server had changed in the file meanwhile. It now saves nothing, and keeps your copy.
- On touch screens, a double tap on a picture zoomed in and straight out again.
- Uploads through a public link gave up when the server asked them to wait a while. They now wait as long as it says.
- The job that deletes old messages was missing in the list of jobs, in the filters and in the command line, which called it unknown.
- The filter of the audit log lacked zip downloads, jobs and the log's own entries, and the entry about a removed passkey did not name it.
- The *Activity* page said that only you can see the list. People who may read the audit log see the same events.
- The settings and the documentation did not say that *Keep me signed in* also ends after the idle timeout.
- `fileparcel db stats` left out the newer tables, and two messages in the command line were wrong or incomplete.

## v13 (2027-01-02)

A review of v12. One of the faults showed a name to somebody who should no longer see it.

### After the upgrade

- **Reload every FileParcel page that is still open in a browser.** Until then it goes on running v12, without these fixes.
- Nothing else to do: files, accounts, messages and settings stay as they are, and the database does not change.

### Fixed: security

- **The home screen showed names of files and folders people can no longer open.** Somebody who had made a link to a team folder and
  was then taken out of the team still saw the folder's name in their notifications, also a new name it was given later. The content
  was never accessible. They now see *a folder you can no longer open*.

### Fixed: faults

- Cleared notifications came back, and the theme or other preferences changed back, when a second device or tab still had an older
  copy open. Every page now saves only what you changed.
- **An installation that was cut off** (a power failure, a closed terminal) left a half-made folder that the next try took for a
  complete installation. It then failed, or ended without an owner account or without ever showing the password. The installer now
  starts again, or finishes the job and says how to set a new password. This also applies to `fileparcel init` and Docker.
- Open pages of ordinary accounts did not notice when maintenance mode or the older zip encryption was switched on or off.
- A notification about an upload to a locked folder had a garbled sentence.
- If deleting everything with `uninstall --purge` was cut off, the rest was no longer recognised as an installation, and the
  uninstaller refused to finish. It can be run again now.
- An upgrade now removes the temporary copies that an interrupted installation or upgrade left behind in `bin/`.

## v12 (2027-01-01)

A home screen, and messages can be switched on and off for everybody at once.

### After the upgrade

- **People start on the new home screen** instead of *My files*. To keep it as it was, turn it off:
  Admin → Settings → Home screen, or `fileparcel config set home.enabled false`.
- On phones, *Home* takes the place of *Shared* in the bar at the bottom. *Shared with me* is now under *More*.
- **Reload every FileParcel page that is still open in a browser.** Until then it goes on running v11, without the home screen, and
  does not notice when messages are switched off.
- Nothing else to do: files, accounts, messages and settings stay as they are, and the database does not change.

### New

- **Home screen** with the newest announcements, your notifications and a button for everything you can use.
- **Notifications**: files that came in through your links, what others shared with you, unread messages, wrong passwords for your
  links, changes to your account and a storage that is nearly full. Administrators also see the warnings about the server.
- **Administrators set it up** under Admin → Settings → Home screen: a title, a text for everybody, which blocks and functions
  appear, and their order. A function appears only for people who may use it.
- **Messages on or off** is now there as well. When you switch them off, they disappear at once for everybody who is signed in, also
  on pages that are open. Before, those pages went on showing them until they were reloaded. Nothing is deleted.
- `g` then `h` goes to the home screen.

### Changed

- Open pages also follow other settings that decide what people see, for example when share links are switched off.

## v11 (2027-01-01)

A second look at the messages and announcements of v10. The server part is unchanged; all of this is in the web app.

### After the upgrade

- **Reload every FileParcel page that is still open in a browser.** Until then it goes on running v10, without these fixes.
- Nothing else to do: messages, keys, files, accounts and settings stay as they are, and the database does not change.

### Fixed: security of messages

- **The security code trusted the server with your own public key.** A server that had been tampered with could have exchanged the
  keys of both people and still shown them matching codes. Each browser now checks the code against the keys it really uses.
- A third person that a tampered server adds to a conversation of two is no longer accepted. Before, the first message of a new
  conversation could have gone to them without a notice.
- After you compared a security code, messages in that person's name that were signed with other keys are marked.
- When keys changed twice in a short time, the warning *The security code changed* could disappear again. It stays now.
- **Locking your messages and signing out now reach every open tab.** Other tabs went on showing what they had open.
- A web address in a message cannot be made to look like another one with characters that reverse the direction of writing.

### Fixed: faults

- After you changed your message password, the new one was refused until you reloaded the page, in every tab that was open.
- If the connection broke off while you made a recovery key, the old key could have stopped working without the new one being shown.
- While messages came in, a click on a conversation in the list could do nothing, and the keyboard focus was lost.
- Messages that were deleted while your browser had no connection stayed visible until you reloaded the page.
- A message that failed while you were on another page said *Sending…* for ever when you came back.
- With more than 50 announcements, one could be missing after *Load more*, and a change to an older one did not show.

## v10 (2027-01-01)

People can now write to each other: in private, in their groups and in a public chat. Private and group messages are end-to-end
encrypted, so not even the administrator of the server can read them. New are announcements for everyone or for a group, too. The
whole project was also checked for faults once more. Your files, accounts and settings stay as they are.

### Read this before you upgrade

- **Messages are on after the upgrade**, and everyone who can see the public workspace sees the public chat. To switch either off:
  Admin → Settings → Messages, or `fileparcel config set messages.enabled false` (`messages.public_chat false`).
- The database gets new tables. To go back to v9 you need the backup that the upgrade makes before it starts.
- On phones, *Messages* takes the place of *Links* in the bar at the bottom. Your links are now under *More*.

### New: messages

- **Write to a person, in a group, or to everyone** under *Messages*. New messages appear at once, and the menu counts unread ones.
- **End-to-end encryption** for messages between people and in groups. They are encrypted in the browser of who writes them. The server
  stores what it cannot read, and a stolen disk or backup does not help either.
- Everybody chooses a **message password** once, and gets a **recovery key**. If you lose both, your old messages cannot be recovered.
- Who joins a group reads only what is written from then on. Everybody in the conversation sees that somebody can read along, also when
  an administrator added themselves. A message that is on its way at that moment is held back until its writer has seen it.
- Two people can compare a **security code** to be sure that nobody is in between, and are told when it changes.
- The public chat is encrypted on the disk, but the server can read it.
- It uses standard encryption of the browser, but no independent expert has reviewed it. The details, and what this does not
  protect, are in [ENCRYPTION.md](docs/ENCRYPTION.md#12-private-messages-end-to-end) and
  [SECURITY.md](docs/SECURITY.md#private-messages).

### New: announcements

- Owners and administrators can announce something to everyone or to a group, and managers of a group to their group. *Important* ones
  show on every page until they are read.
- On the server: `fileparcel announcement create "Title" "Text" --group Design --important`, and `list` and `delete`.

### Fixed

- **An upgrade that was killed half-way** (a power failure, for example) left the server stopped, and the next upgrade did not start it
  again. It now does, and can still go back to the previous version.
- An upgrade failed when the service was running although it had been disabled.
- **Deleting an account threw away a `.zip` that was just being made** from its uploads in a folder of a group. Deleting now waits for it.
- A group you were added to or removed from only showed after the page was loaded again.
- The activity list and the audit log said that somebody "failed to enter a wrong password" when a folder or link password was wrong, and
  that they were "refused: was locked out".
- Certificates from Let's Encrypt were listed without a name.
- The help for disabling an account did not say that its API tokens work again when it is enabled.

### Checked

- Automatic certificates ran against the test server of Let's Encrypt for the first time, with the HTTP and the TLS-ALPN challenge.

## v9 (2026-12-31)

A fourth review, right after v8, with other methods: the disk was filled and the program stopped at every step, thousands of random
actions were compared with a model, every page and command was tried with every kind of account, and the pages also ran in Firefox and
in the engine of Safari. Nobody could get in without signing in. About 30 faults are fixed; the worst of them could cost you files when
something else had gone wrong first. **Please upgrade, above all when your files or the database are on a separate disk, or when other
people may upload.** Your files, accounts and settings stay as they are, and the database is not changed.

### Read this before you upgrade

- A few settings that would shut everybody out, or keep the server from starting again, are now refused (see "Fixed: settings"). A
  script that sets them needs `--force`, or another value.
- An upload as `.zip` that meets a full disk is no longer thrown away: it waits, and is tried again every hour until uploads expire
  (`storage.upload_expiry_hours`).

### Fixed: files and backups

- **`fileparcel gc` could delete every stored file** when the database was lost or its disk was not mounted: an empty database lists no
  files, so all of them counted as garbage. It now refuses, and the server says that the database is missing instead of the key.
- **A good backup could be deleted as damaged** when the disk was full while it was verified.
- **Emptying the trash could delete files of a folder** that was put into the trash later.
- **A disk that was full for a moment failed an upload as `.zip`** and deleted everything that had been uploaded for it.
- Deleting an upload link threw away a `.zip` that was just being made from the files of a visitor.
- In an upload with a file `BUILD` and a folder `build`, the file was left out or failed.
- A restore of the metadata that was stopped at its very end lost what you need to undo it. After any interrupted restore, commands said
  that there is no installation and advised to make a new one.
- On a full disk, commands said that a verification or another job had succeeded when it had failed, and a backup could stay "running"
  until the next start.
- An import of a backup that was cut short could leave the whole archive on the disk, where no list showed it.
- A backup with a date in the future hid that the backups made since then fail.
- `fileparcel doctor` and Admin → System now look whether the stored files are there. When the disk with them was not mounted, they said
  that everything is in order.

### Fixed: security

- **Anybody who may upload could fill the disk beyond their quota.** Files deleted for good, or uploaded into a folder that was then
  deleted, stayed on the disk for up to two days without being counted while their upload was not finished.
- One visitor could keep all places for long upload lists busy, so that nobody else could start a large upload.
- In a terminal, `fileparcel audit export` and `fileparcel ca export` let names in their output control the terminal.
- After a download that a database error had refused, the rest of that download was missing in the access log for six hours.

### Fixed: settings

- **Requiring client certificates while nobody has one shut every device out**, yours too. This is now refused.
- An address that the computer does not have, or a port that another program uses, was accepted, and the server then did not start again.
- Encryption of backups with a passphrase could be turned on without a passphrase; every backup then failed. You now get a warning.
- Replacing the local certificate authority could leave one that cannot sign when the disk was full or the power failed half-way. Every
  device then had to trust a new one.

### Fixed: web pages

- **In the engine of Safari (WebKit), the pages for settings, certificates, the system and the profile stood still for 4 to 14
  seconds.** They now open without the wait. This was measured with WebKit on Linux, not on a Mac or iPhone.
- A part of a file that arrived while its upload was deleted was answered with an internal error.

### Fixed: installation and command line

- An upgrade to v8 was rolled back when a lost `fileparcel` command could not be made again. It now finishes with a warning.
- With `--json`, a mistyped option gave plain text, and `fileparcel audit export -o FILE` printed no JSON.
- The hint for a missing path named a command that failed in the same way.

## v8 (2026-12-30)

A third review, right after v7: of the changes in v7 themselves, and of accounts, storage, backups, the web pages and the installer.
Nobody could get in without signing in, but one fix of v7 could be got around, and a full backup could lack old versions of files.
About 25 faults are fixed. **Please upgrade, above all when you give people links to upload files, or rely on full backups.** Your
files, accounts and settings stay as they are, and the database is not changed.

### Read this before you upgrade

- **Make a new full backup after the upgrade** if files were replaced or deleted for good while the last one was running. It may list
  such a file without its content (see "Fixed: files and backups").
- Changing the settings for the audit log and for the request limits now asks you to confirm your identity, like the other settings
  that matter for security. A script that changes them with an API token needs an elevated token.

### Fixed: security

- **One message could still use up the memory of the server.** v7 counts long upload lists before it reads them, but a list with a
  few more characters after its end was not counted.
- **A stolen administrator session could shorten the audit log** and lift the limits for wrong passwords without the password.
- Trusting every address as a reverse proxy (`server.trusted_proxies = 0.0.0.0/0`) was accepted without a word, although strangers
  behind a proxy can then claim any address and pass the access policy. FileParcel now warns when you set it, in
  `fileparcel doctor`, in `fileparcel network` and in Admin → Network & VPN.
- An API token without the right for files could read the names of its owner's files in the list of activities.
- Very deeply nested folders could still slow down the server for everybody when they were shared, or when many items in them were
  moved or deleted at once.

### Fixed: files and backups

- **A full backup could lack the content of a file** that was replaced or deleted for good while the backup was running. The backup
  counted as good. The space of such files is now freed when the backup has copied them.
- **Emptying the trash could delete more than was in it**: what somebody else put there at that moment was gone for good as well. It
  could also stop half-way.
- **After the clock of the server was wrong**, the wrong old version of a file could be deleted, and each new full backup could be
  deleted right after it was made.
- When a file has the name of a folder that you upload, files of that upload could replace each other or be left out. With *skip*, a
  file with a name like `a (1).txt` could be left out, too.
- `fileparcel doctor` said that the backups are on the same disk as the files, although `backups/` was a link to another one.

### Fixed: web pages

- Canceling one file of an upload while the connection was down could make the whole upload fail.
- A folder could stay on "loading", or say that an item is gone, when something changed while it was opened.
- A quota of "1,000 GB" was saved as 1 GB. Such a number is now refused with a hint.
- On phones, the page of a link, the profile and the page of a group scrolled sideways when a name or description was long and had
  no spaces.
- The page for certificates from the internet refused domains such as `….xn--p1ai`. The name of a pasted screenshot had the wrong
  time. Leaving the audit log while searching left its address in the address bar.

### Fixed: installation and upgrade

- **An upgrade that was interrupted near its end could not be finished**: running it again said that there was nothing to do. It now
  does the missing steps, and also restores a lost `fileparcel` command or service, as the guide always said.
- In a folder with a quote, a backslash or a `$` in its name, the service never started, and `install.sh` could call a good download
  damaged.
- After `fileparcel service install` in a home below a symbolic link, the service could not be stopped, upgraded or removed.
- `uninstall.sh --purge` on Alpine Linux could delete the folder under a running server.
- The advice for the firewall firewalld could leave out the port.

## v7 (2026-12-30)

A second security release, right after v6. The changes of v6 were reviewed by fresh eyes, and so were the parts that v6 hardly touched:
certificates, the network, background jobs and the web pages. Again nobody could get in without signing in; about 30 smaller faults are
fixed. **Please upgrade, above all when you give people links to upload files, or use the fish shell.** Your files, accounts and settings
stay as they are, and the database is not changed.

### Read this before you upgrade

- **Did you set up Tab completion in fish?** Save the completion script again after the upgrade
  ([how](docs/COMMANDS.md#shell-completion)). The old script stays unsafe until you do.

### New

- `fileparcel doctor` and Admin → System say when your backups exist only on the disk that also holds your files, and how to
  keep a second copy.
- `uninstall --purge` names files that FileParcel did not make before it deletes them with the rest. Until now, a document of your own in
  the FileParcel folder was deleted without a word.

### Fixed: links for uploads

- **One message could use up the memory of the server.** Someone with an upload link could send a list of millions of empty entries, or
  many long lists at once, and make the server take more than 1 GB. Such lists are now counted first, and only a few long ones are taken
  at a time.
- An upload that was held open could still be stored after the link was disabled or got a password. The same goes for an account that was
  disabled, and for the import of a backup.
- Downloading all but the first byte of a file left no trace in the access log of a link, nor in the audit log. It does now.
- The access log of a link was not always cut to its newest 50,000 entries when several links were in use.

### Fixed: the command line

- **The name of a file could still run a command on your computer** in the fish shell, and in Bash with a completion script from before v6
  that ignores upper and lower case. v6 fixed this only for Bash.
- `fileparcel files get` with the id of a file no longer saves it under a name like `.bash_profile` that somebody else chose. Give the
  local name if you want that.
- On system installations, `sudo fileparcel …` refuses to follow a link that the service account put in place of the database or a folder.
  If you moved a folder to another disk yourself and get this message, it tells you the command that settles it.
- With `--json` and in the help of the Tab key, text from a server could still control the terminal.

### Fixed: certificates and network

- When replacing your own certificate failed half-way (disk full, power cut), the old key was lost and the certificate no longer worked.
- A certificate with a key that browsers cannot use is refused, instead of breaking every connection.
- The built-in name service (used where Avahi is not running) answered requests from any network, and could be misused to flood others.
- A new entry in the deny list could take seconds to work when Tailscale did not answer.
- On a server published with the TCP mode of Funnel, a user of the same computer could forge the address in the logs.

### Fixed: files, backups and jobs

- A certificate renewal at the wrong moment made a backup fail.
- Searching in very deeply nested folders took seconds, and so did packing many files with one long name into a .zip.
- With a full disk, a waiting job was tried again thousands of times. Canceling a job that had just finished threw away its result.
- With *skip*, a file whose name differs from an earlier one only in upper and lower case could be left out.
- An API token without the right for files could read the names of uploaded .zip files.
- Recovery codes could still be replaced from a session that a password reset was ending at that moment.

### Fixed: web pages

- The page for access from the internet reported success also when Tailscale did not publish the entry.
- A canceled upload could turn into a failed one; "My files" stayed visible after an account had lost it; holding `d` in the preview
  started one download after another.

## v6 (2026-12-29)

A security release. The whole program was reviewed again, this time with the eyes of an attacker: strangers on the internet,
people with a link, users with few rights, and a stolen session. Nobody could get in without signing in, but the review found
more than 30 smaller holes and faults. **Please upgrade, above all when your server can be reached from the internet or when you give
people links to upload files.** Your files, accounts and settings stay as they are, and the database is not changed.

### Read this before you upgrade

- **Did you set up Tab completion in Bash?** Save the completion script again after the upgrade
  ([how](docs/COMMANDS.md#shell-completion)). The new version protects old scripts too, but completion
  works better with the new one.
- **Look at the allow list** when your internet provider changed your IPv6 network since the installation:
  `fileparcel doctor` now tells you (see "New").

### New

- **A warning about old IPv6 networks in the allow list.** The installer allows the IPv6 network of your home. Many providers
  assign another one from time to time; the old one may then belong to a stranger, who could connect. `fileparcel doctor`,
  `fileparcel network` and Admin → Network & VPN now report this with the commands that correct it.

### Fixed: the command line

- **The name of a file could run a command on your computer.** Somebody could upload files with specially made names, also with
  only an upload link. When you then completed a path with the Tab key in Bash, a command in the name was run.
- **An upgrade could leave the server switched off** when the terminal was closed or the SSH connection was lost at the wrong
  moment. It now puts the server back, as it does with Ctrl-C.
- Text from a server can no longer control the terminal, and a server can no longer choose a name like `.bash_profile` for a
  downloaded certificate or backup.
- `uninstall --purge` deleted only the link when the home folder was given as a symbolic link, and said that all was deleted.
- On system installations, `sudo fileparcel …` could be led by the service account to write to files outside the home folder.

### Fixed: sign-in and accounts

- **Taking away access did not stop what had already begun.** Someone could begin a request, hold it open for minutes, and finish
  it after the account was disabled, demoted or signed out: for example create another administrator, or an API token that
  outlived a password reset. The rights are now checked again at the end.
- A sign-in or a password change that ran at the moment of a password reset could survive the reset. The same goes for a passkey
  that was removed at that moment.
- **Restoring a backup signed browsers in again** that had been signed out since the backup was made. Now everyone signs in again
  after a restore, as the dialog always said.
- An API token could read the addresses its owner signs in from, and without the right for links it was told who opened them.
- When two people use one browser, an old tab of the first could go on working as the second.

### Fixed: links for uploads

- Someone with an upload link could slow down or block the server for everyone: with thousands of files of one name, by reading an
  answer very slowly, or by announcing files that never came, which used up your storage limit.
- The limit of unfinished uploads per visitor could be passed from the internet with IPv6, and the size limit of a link with a .zip.
- The access log of a link keeps its newest 50,000 entries, so that nobody can fill the disk with it.

### Fixed: files, backups and keys

- **A damaged backup counted as a good one** after a deep check had found the damage, and could push out good backups.
- When changing the master key failed at the last step, trying again could delete the only copy of the current key. A backup made
  in that state was refused although it was fine.
- Uploading `a.txt`, `A.txt` and `a (1).txt` together with *replace* or *skip* could replace or leave out one of them.
- The list of jobs named a .zip in a folder that was locked later.

### Fixed: web pages

- Holding Ctrl+Backspace moved one file after another to the trash (v4 fixed this for the Delete key only).
- Saving the backup schedule in a page that was open for long put back old encryption keys for backups.
- When the server could not be reached, a locked file seemed to have no password any more.
- Names with `$` were shown wrongly in the activity list.

### Changed

- Newer versions of the libraries for passkeys, images, certificates, mDNS and D-Bus.

## v5 (2026-12-27)

A small release: it finds and explains a common problem with Tailscale names, and the `fileparcel` command is easier to
read. Nothing in your files, accounts or settings changes, and the database stays as it is.

### New: help with Tailscale names

- **"The Tailscale address works on my phone but not on this computer."** On Linux another program (often NetworkManager)
  can replace the file with the DNS settings. The computer then no longer asks Tailscale for names, and
  `https://<machine>.<tailnet>.ts.net:8443/` fails with an unexplained TLS error. `fileparcel doctor`, `fileparcel network`
  and Admin → Network & VPN now notice this on the server, say what the cause is and which commands fix it.
- A command with `--server https://….ts.net:8443` that fails for this reason on another computer says so.
- The installation guide has a new section with the fix for each kind of device:
  [The Tailscale address opens on some devices but not on this one](docs/INSTALL.md#the-tailscale-address-opens-on-some-devices-but-not-on-this-one).

### Better: the fileparcel command

- **`fileparcel` alone fits on one screen**: the everyday commands with an explanation, the names of the others and a few
  examples. `fileparcel --help` explains all of them.
- Commands are listed in the order of importance instead of the alphabet, in every help page. Global flags have shorter
  explanations and say what they expect (`--as USER` instead of `--as string`).
- On a terminal, headings and command names stand out and long texts wrap at the width of the window.
- **`fileparcel doctor`** lists what is fine first and what needs attention last, right above the summary.
- **`fileparcel status`** is divided into blocks and says what each address is.

Scripts: `--json`, exit codes and command names are the same. Only the text for people changed; a script that searches the
output of `doctor` for `[FAIL]` or `[warn]` should use `fileparcel doctor --json` instead.

## v4 (2026-12-27)

A release of fixes. The whole program was checked again: file access, uploads, the network, backups, the command line, the
installer and the web pages.

### Read this before you upgrade

- **Look at shared and locked folders that somebody moved into a team folder or the public workspace.** Before v4, a person
  could share or lock a folder of their own and then move it there, although they may not share or lock anything in that place
  (see the first fix). The upgrade changes nothing about folders that are there already.
- The database is updated when v4 starts for the first time. Going back to v3 afterwards needs the backup that the upgrade
  makes first.

### Fixed: access

- **Moving a folder could give people access that they must not have.** A shared or locked folder kept its access list, links
  and password when it was moved into a team folder. What others put into it later was open to outsiders, or locked for its
  owners. Such a move is now refused unless you may share or lock there.
- **The trash moved along with a folder.** People at the new place could see and restore what the old owner had deleted. It now
  stays in the trash of the old place.
- **"Can edit" could become "can manage"** by moving an item within a space to a folder where the person has more rights.
- People who may only view a folder could still open its deleted files if they knew the id.
- The names of items in locked folders showed in some error messages and in the list of jobs.
- Live updates of an account end at once when it is disabled or deleted.
- An API token could read the internet addresses and browsers in its owner's activity list.
- *My links* showed the current name of an item that you may not see any more.

### Fixed: uploads and downloads

- **An upload gave up after about 8 seconds without a connection**, or while the server restarted. It now waits and continues
  by itself.
- **Resuming with a file that was changed meanwhile** could store a mix of the old and the new version when both had the same
  size. It is now refused.
- A connection error while you resumed an upload made FileParcel forget the upload. A second tab offered to discard an upload
  that was still running in the first.
- Two files whose names differ only in upper and lower case replaced each other when they were uploaded together with
  *replace*, or one was left out with *skip*. Both are kept now.
- When your storage limit was reached at the end of an upload, the uploaded data was thrown away. Now you can make room and
  finish it.
- `files put` says what is stored when it ends early. `files get` sees a folder in the way before it downloads.

### Fixed: backups and server

- **A deep check of a backup could fill the disk**, because it copied every file first. It needs no extra space now.
- **A backup that missed files looked fine.** When stored files are missing on the disk, the backup, the dashboard and
  `fileparcel doctor` say so, and such a backup never pushes out a good one. They also warn when the full backups fail or are
  old, and when the copy to another drive failed.
- When the drive for the copies was not connected, the copy went into its empty folder on the system disk.
- After a power cut, a file that had just been uploaded or replaced could be lost, because the database was not on the disk
  yet. Uploading many small files takes a little longer because of this.
- A schedule could stop for long when the disk was full or the clock was wrong at the start.
- A small, specially made image could keep the server busy for hours.
- An account or a group with very deeply nested folders could not be deleted.
- Deleting files and opening folders is faster on servers with many files.

### Fixed: network

- After a start, Tailscale Serve and Funnel could stay off until you switched them on again.
- The server gave itself a new certificate each time Wi-Fi or Tailscale connected late.
- After a name clash, `fileparcel.local` stayed `fileparcel-2.local` until a restart. The server takes the name back now.
- The list of addresses showed some that cannot work.

### Fixed: installer

- **An upgrade that failed or was stopped halfway could leave the server switched off.** It now starts the old version again.
  When that is not possible, it names the backup and the command to restore it.
- The upgrade checks that the new program fits on the disk before it stops the server.

### Fixed: web pages

- Holding the Delete key moved one file after another to the trash.
- Moving, restoring or deleting more than 1,000 items at once failed, and so did starring some hundred.
- A move that skipped files said that they were moved.
- Resetting one setting, or saving one part of a user's page, threw away what you had typed in the others.
- *Show in folder* now scrolls to the item in long folders.

## v3 (2026-12-27)

### Read this before you upgrade

- **The first sign-in from the internet counts.** If you use FileParcel over Tailscale Funnel, sign in there once with each
  of your browsers after the upgrade. From then on, nobody can keep these browsers out by typing wrong passwords.
- The database is updated when v3 starts for the first time. Going back to v2 afterwards needs the backup that the
  upgrade makes first.
- Nothing else changes by itself: no backup is deleted and no API token is cancelled unless you ask for it.

### Fixed

- **Strangers could block your sign-in over the internet.** Whoever knew a username could use up the wrong passwords
  that the account may make over Tailscale Funnel. Now a browser that signed in there before has its own tries, one address
  can use up only part of an account's tries, and codes of the second factor are counted apart from passwords. A browser that
  never signed in there can still be refused during an attack from many addresses; your own network always works.
- **API tokens kept working after a password change.** The form now offers to cancel them, and does unless you switch that
  off. (API: `revoke_tokens` in `POST /me/password`; without it the tokens stay, as before.)
- **The names of files in locked folders showed in some places**: the activity list, the audit log with its search and
  exports, the dashboard and the lists of links. They now say "in a locked folder", also after the folder was deleted. Names
  in locked folders that were deleted for good *before* this upgrade stay in the audit log.

### New

- **Backups that can open locked files are marked.** A backup made before you put a password on something can still open it
  without the password. Admin → Backups and `fileparcel backup list` mark these backups, and you see how many there are when you
  set a password. They are not deleted by themselves.
- **A limit for full backups** (Admin → Backups, `backup.keep_full`): full backups hold every file and could fill the disk
  under the other rules. It is off until you set it.
- **A warning when the next full backup does not fit** on the disk, on the Backups page, on the dashboard and in
  `fileparcel doctor`.

### Good to know

- Names, sizes and dates of locked files are still readable in the server's database file, for whoever runs the server. To
  hide the names too, pack the folder into one `.zip` and lock that.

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
