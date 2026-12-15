# QA Vault

A local-first Chrome extension for organizing bookmarks into folders, with optional encrypted credentials per link — synced through your own cloud drive (OneDrive, Google Drive, etc.), no external server involved.

## Features

- **Folders & links** — organize bookmarks into custom folders, tag and search across all of them
- **Cloud sync without a backend** — data lives in a single `.json` file inside your OneDrive/Google Drive folder; the extension reads/writes it directly via the File System Access API, and your existing cloud client handles the sync
- **Encrypted credentials (optional)** — attach a username/password to any link, protected with AES-256-GCM, key derived from a master password via PBKDF2 (250,000 iterations). The master password is never stored; only a verifier is kept to check it on unlock
- **Import / Export** — load or download the data file as portable JSON at any time
- **Persistent file link** — the saved file handle is remembered (IndexedDB) across sessions; after a browser restart the first click in the window reopens it (choose "Allow on every visit" in Chrome's prompt to skip that)
- **Drag-and-drop folder ordering** — drag folders to reorder them, or use Alt+Up/Down on a focused folder; All links stays fixed.
- **Favicon lookup, autosave, dark UI**

## Installation

1. Download or clone this repo
2. Open `chrome://extensions`
3. Enable **Developer mode** (top right)
4. Click **Load unpacked** and select the project folder
5. Pin the extension icon to your toolbar

Clicking the icon opens a dedicated window (not the limited Chrome popup) so there's room to work with folders and links comfortably.

## Usage

- **Profiles** — one vault file holds several profiles (e.g. Perso, QA), each with its own folders and links. Pick one in the list at the top of the sidebar; **+** adds, **✎** renames, **×** deletes a profile
- **Save** — the first time, asks where to save the `.json` file (e.g. in your OneDrive); after that every change is saved to it automatically, and the file is reopened on the next launch
- **Import…** — pick a `.json` file; if no file is connected yet, that file becomes the vault's file (saved automatically). Then choose **Merge** (adds its profiles, folders and links; an older single-profile file goes into the current profile) or **Replace everything** (also overwrites the saved file). Credentials encrypted with another master password are re-encrypted with yours after you enter the other file's password
- **Export** — download the whole vault as `Rep.json`
- **+ Lien** — add a link, optionally with a username/password (creates a master password on first use)
- **🔑 Identifiants** — decrypt and reveal a link's saved credentials on demand
- **Lock / Unlock** — lock clears the decryption key from memory; unlock requests the master password. Only the applicable button is shown. Before a master password is configured, neither button is shown.

## Data format

A single JSON file with `profiles` (each with `folders` and `links`), `activeProfileId`, and an optional `security` block shared by all profiles (PBKDF2 salt + encrypted verifier) used only when at least one credential has been saved. Credentials are stored as `{iv, data}` AES-GCM ciphertext — unreadable without the master password.

## Security notes

- All encryption/decryption happens client-side via the Web Crypto API; nothing is transmitted anywhere
- The master password is never written to disk or synced — losing it means losing access to saved credentials (links themselves stay readable)
- No analytics, no remote requests other than favicon lookups (`google.com/s2/favicons`)

## Browser support

Requires the File System Access API (Chrome/Edge and other Chromium-based browsers). Not available in Firefox or Safari.

## License

MIT
