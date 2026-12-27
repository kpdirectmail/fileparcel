package shares

import (
	"context"
	"database/sql"
	"slices"
	"time"

	"fileparcel/internal/core"
)

// E-mails to the owner about uploads through a link (notify_owner).
//
// Anybody with a file-request link can upload as often as they like, and
// every finished upload would be an e-mail: a script could fill the owner's
// mailbox and the server's mail queue. So the first upload is announced at
// once, and what follows within noticeEvery is collected and announced in
// one message at its end. An upload that stored nothing (empty folders) is
// not announced.

// noticeEvery is the shortest time between two e-mails about one link.
const noticeEvery = 10 * time.Minute

// uploadNotices is the e-mail state of one link while its interval runs.
type uploadNotices struct {
	timer   *time.Timer
	to      string        // address of the owner at the last upload
	pending *UploadNotice // uploads since the last e-mail, nil = none
}

// notifyUpload e-mails the owner of a share with notify_owner after an
// upload (asynchronously; failures are logged). It respects notify.events
// ("share.upload") when that setting exists.
func (svc *Service) notifyUpload(ctx context.Context, shareID string, a core.ShareAccess) {
	if svc.notify == nil || !svc.notify.Enabled() || (a.Files == 0 && a.Bytes == 0) {
		return
	}
	if svc.env.Settings != nil {
		if _, err := svc.env.Settings.Raw(settingNotifyEvents); err == nil &&
			!slices.Contains(svc.env.Settings.Strings(settingNotifyEvents), NotifyTemplate) {
			return
		}
	}
	var (
		notifyOwner            bool
		title, folder, nodeID  sql.NullString
		email, uname, dispName sql.NullString
	)
	err := svc.env.DB.QueryRow(ctx, `SELECT s.notify_owner, s.title, s.node_id, n.name, u.email, u.username, u.display_name
		FROM shares s LEFT JOIN nodes n ON n.id = s.node_id LEFT JOIN users u ON u.id = s.created_by WHERE s.id = ?`, shareID).
		Scan(&notifyOwner, &title, &nodeID, &folder, &email, &uname, &dispName)
	if err != nil || !notifyOwner || email.String == "" {
		return
	}
	// The request's own folder, not a.NodeID: a zip upload records the
	// extracted node, which may be deeper in the tree.
	data := UploadNotice{ShareID: shareID, Title: title.String, Folder: folder.String, Uploader: a.Uploader,
		Bytes: a.Bytes, Files: a.Files, Uploads: 1, At: a.At, OwnerName: dispName.String, URL: svc.folderLink(nodeID.String)}
	if data.OwnerName == "" {
		data.OwnerName = uname.String
	}

	svc.noticeMu.Lock()
	defer svc.noticeMu.Unlock()
	if st := svc.notices[shareID]; st != nil {
		st.to = email.String
		if p := st.pending; p != nil {
			data.Files += p.Files
			data.Bytes += p.Bytes
			data.Uploads += p.Uploads
			if data.Uploader != p.Uploader {
				data.Uploader = ""
			}
		}
		st.pending = &data
		return
	}
	if !svc.noticesClosed {
		if svc.notices == nil {
			svc.notices = map[string]*uploadNotices{}
		}
		svc.notices[shareID] = &uploadNotices{to: email.String,
			timer: time.AfterFunc(svc.noticeEvery, func() { svc.noticeDue(shareID) })}
	}
	svc.sendNotice(email.String, data)
}

// noticeDue runs when the interval of a link ends: what was collected goes
// out and starts the next interval; without anything the link is forgotten.
func (svc *Service) noticeDue(shareID string) {
	svc.noticeMu.Lock()
	defer svc.noticeMu.Unlock()
	st := svc.notices[shareID]
	if st == nil {
		return
	}
	if st.pending == nil {
		delete(svc.notices, shareID)
		return
	}
	svc.sendNotice(st.to, *st.pending)
	st.pending = nil
	st.timer.Reset(svc.noticeEvery)
}

// closeNotices sends what was collected and stops the timers.
func (svc *Service) closeNotices() {
	svc.noticeMu.Lock()
	defer svc.noticeMu.Unlock()
	svc.noticesClosed = true
	for id, st := range svc.notices {
		st.timer.Stop()
		if st.pending != nil {
			svc.sendNotice(st.to, *st.pending)
		}
		delete(svc.notices, id)
	}
}

// sendNotice hands one e-mail to the notification service in the
// background. svc.noticeMu must be held (Close waits for svc.bg after
// closeNotices took it, so no send can start behind its back).
func (svc *Service) sendNotice(to string, data UploadNotice) {
	svc.bg.Add(1)
	go func() {
		defer svc.bg.Done()
		ctx, cancel := context.WithTimeout(context.Background(), notifyTimeout)
		defer cancel()
		if err := svc.notify.Send(ctx, []string{to}, NotifyTemplate, data); err != nil {
			svc.log.Warn("notify share owner", "share", data.ShareID, "err", err)
		}
	}()
}
