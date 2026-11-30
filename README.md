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

## Moving passwords between devices

On the first device: Settings → Download encrypted backup. Send the file to the other device
(email, cloud drive, USB). On the other device: Settings → Restore from backup file → Merge.

## Development

Plain HTML, CSS and JavaScript with no build step and no dependencies. Serve the folder over HTTPS
(or `python3 -m http.server` for localhost) and open `index.html`.
