# Vault

A free, private password manager that runs in the browser and installs like an app on PC, Android and iPhone.

## How it keeps your passwords safe

- Your master password never leaves your device and is never stored.
- An encryption key is made from it with PBKDF2-SHA256 (600,000 rounds) and a random salt.
- The whole vault is encrypted with AES-256-GCM before it is saved on the device.
- There is no server and no account. Nobody but you can open your vault.
- Backups are the same encrypted file, locked with your master password.
- The only network request is the optional "check for leaked passwords" button, which uses the
  [Have I Been Pwned](https://haveibeenpwned.com/Passwords) k-anonymity API: only the first 5 characters
  of each password's SHA-1 hash are sent, never the password.

**There is no password recovery.** If you forget your master password, the vault cannot be opened.

## Features

- **Simple view**: logins (name, email/username, password, website) with one-tap copy.
- **Advanced view**: adds 2FA codes (TOTP), payment cards, personal info, secure notes, folders,
  password generator, password health (weak, reused, old, leaked) and password history.
- Auto-lock, clipboard auto-clear after 30 seconds, search, favorites.
- Encrypted backup download and restore (merge or replace), for moving between devices.
- Import from CSV exports of Chrome, Edge, Firefox, NordPass, Bitwarden and others.
- English and Danish.
- Works offline once opened.

## Installing

- **Android / Chrome / Edge**: open the site, then Settings → Install app (or the install icon in the address bar).
- **iPhone / iPad**: open the site in Safari, tap Share → Add to Home Screen. Do this so iOS keeps the vault stored.

## Android app and autofill

The `android/` folder wraps the same web app in a small Android app (no internet needed, no dependencies)
and adds an Android autofill service, so logins can be filled in other apps and in browsers that support
third-party autofill. The autofill service only ever stores the encrypted vault; it asks for the master
password and keeps the unlocked logins in memory for 5 minutes at most.

Every push to `main` builds a signed APK with GitHub Actions and publishes it as a release:
<https://github.com/mrburnsdissposable-star/Vault/releases/latest/download/Vault.apk>

Signing needs two repository secrets: `ANDROID_KEYSTORE_B64` (the keystore, base64) and
`ANDROID_KEYSTORE_PASSWORD`. Without them the workflow only checks that the app builds.

## PC browser extension (Chrome / Edge)

The `extension/` folder is a Manifest V3 extension. Its popup unlocks the vault and fills logins into the
current page (or press Ctrl+Shift+L). Unlocked logins live only in `chrome.storage.session` (memory) and
lock automatically. "Open full Vault" opens the complete app inside the extension. Each release includes
`Vault-extension.zip`: unzip it, open `chrome://extensions`, turn on Developer mode and choose Load unpacked.

## Sync

Settings → Sync lets each device use one encrypted sync file, for example in a Google Drive folder.
On a computer this uses Chrome/Edge's file access; on Android it uses the system file picker, which
includes Google Drive. Changes are merged item by item, newest wins, and deletions carry over.

## Moving passwords between devices

On the first device: Settings → Download encrypted backup. Send the file to the other device
(email, cloud drive, USB). On the other device: Settings → Restore from backup file → Merge.

## Development

Plain HTML, CSS and JavaScript with no build step and no dependencies. Serve the folder over HTTPS
(or `python3 -m http.server` for localhost) and open `index.html`.
