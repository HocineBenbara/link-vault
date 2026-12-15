# Privacy Policy — Vault

_Last updated: December 15, 2026_

Vault is a Chrome extension for organizing links into profiles and folders, with optional encrypted login credentials. This policy explains what data the extension handles and how.

## Summary

- Vault **does not collect, transmit, sell or share** any personal data.
- There is **no account, no server and no analytics**.
- Your data stays in the `.json` files you choose on your own computer and in your browser's local storage.

## Data handled by the extension

### Data you enter
Links (titles, URLs, tags, notes), folders, profiles and, optionally, usernames and passwords for your links.

- This data is saved **only in the `.json` files you choose** with the Save or Import buttons. Each profile has its own file.
- If you put these files in a cloud-synced folder (OneDrive, Google Drive, etc.), that sync is done by your own cloud client, not by Vault.

### Credentials and master password
- Saved usernames and passwords are encrypted **locally** with AES-256-GCM. The key is derived from your master password (PBKDF2, 250,000 iterations).
- The master password itself is **never stored or transmitted**. Only a random salt and an encrypted check value are kept, so that the password can be verified when you unlock the vault.
- Credentials imported from another file stay unencrypted in your file until you click "Encrypt imported credentials". This happens only on your computer.

### Local browser storage
Vault uses the browser's IndexedDB, on your device only, to remember:
- the list of profile names and which profile was last selected;
- a reference to each profile's file, so it can reopen it at the next launch;
- the salt and encrypted check value of the master password.

None of this leaves your browser.

## Network requests

The only network requests Vault makes are favicon lookups, used to show the small icon next to each link:

`https://www.google.com/s2/favicons?domain=<link domain>`

These requests send the **domain name** of your links (for example `example.com`) to Google. They contain no username, password, note or other personal data. Google's handling of these requests is governed by [Google's Privacy Policy](https://policies.google.com/privacy).

## Permissions

| Permission | Why it is needed |
|---|---|
| `scripting`, `activeTab` | To fill the username and password fields of the page you are on, **only when you click "⚡ Fill"** on a link. |
| Access to all sites (`<all_urls>`) | So that "⚡ Fill" also works after the page has changed and on internal addresses (for example `192.168.x.x`). The extension reads or changes a page only when you click "⚡ Fill", and only on the active tab. |

Vault does not read your browsing history, does not track the pages you visit, and does not run in the background on websites.

## Data sharing

Vault does not share any data with third parties. The only exception is the domain names sent to Google for favicons, described above.

## Chrome Web Store User Data Policy

The use of information received by Vault complies with the [Chrome Web Store User Data Policy](https://developer.chrome.com/docs/webstore/program-policies/policies), including the Limited Use requirements.

## Your control over your data

- You can open, move, back up or delete your `.json` files at any time.
- Deleting a profile in Vault leaves its file on your disk.
- Uninstalling the extension removes its local browser storage (IndexedDB).

## Children

Vault is not directed at children and does not knowingly collect data from anyone.

## Changes to this policy

If this policy changes, the updated version will be published on this page with a new "Last updated" date.

## Contact

For questions about this policy: [your contact]
