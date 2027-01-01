// @ts-check
/**
 * What the home screen can show (the settings home.sections and home.functions), with the names and icons the page and
 * its settings use. The ids are those of internal/homepage.
 * @module components/home-parts
 */

/** @typedef {{label: string, icon: string, hint?: string}} Part */

/** @type {Record<string, Part>} */
export const SECTIONS = {
  announcements: { label: 'Announcements', icon: 'megaphone' },
  notifications: { label: 'Notifications', icon: 'bell' },
  functions: { label: 'Functions', icon: 'grid' },
  recent: { label: 'Recent files', icon: 'clock' },
  starred: { label: 'Starred', icon: 'star' },
  storage: { label: 'Storage', icon: 'hard-drive' },
};

/** @type {Record<string, Part>} */
export const FUNCTIONS = {
  upload: { label: 'Upload files', icon: 'upload', hint: 'From this device' },
  files: { label: 'My files', icon: 'folder', hint: 'Your own files and folders' },
  teams: { label: 'Team folders', icon: 'users', hint: 'Shared by the group' },
  shared: { label: 'Shared with me', icon: 'folder-shared', hint: 'What others gave you' },
  messages: { label: 'Messages', icon: 'message', hint: 'Write to people and groups' },
  announcements: { label: 'Announcements', icon: 'megaphone', hint: 'News for everybody' },
  links: { label: 'My links', icon: 'link', hint: 'Share with a link' },
  requests: { label: 'File requests', icon: 'inbox', hint: 'Let others send you files' },
  recent: { label: 'Recent', icon: 'clock', hint: 'Changed lately' },
  starred: { label: 'Starred', icon: 'star', hint: 'What you marked' },
  trash: { label: 'Trash', icon: 'trash', hint: 'Get deleted files back' },
  activity: { label: 'Activity', icon: 'activity', hint: 'What you did here' },
  settings: { label: 'Settings', icon: 'settings', hint: 'Your account and devices' },
  admin: { label: 'Admin', icon: 'shield', hint: 'Look after this server' },
};
