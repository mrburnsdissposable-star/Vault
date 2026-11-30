/* Vault: a private, zero-knowledge password manager that runs entirely in the browser.
 *
 * Security model
 * - The master password never leaves the device and is never stored.
 * - A 256-bit AES-GCM key is derived from it with PBKDF2-SHA256 (600,000 iterations, random 16-byte salt).
 * - The whole vault is encrypted as one blob with a fresh random 12-byte IV on every save.
 * - Only the encrypted blob is written to storage; backups are the same encrypted blob.
 * - Wrong passwords are detected by AES-GCM authentication failure.
 * - Strict Content-Security-Policy, no third-party code, no network requests.
 */
'use strict';

(() => {
  const STORE_KEY = 'vault.v1';
  const PREFS_KEY = 'vault.prefs';
  const KDF_ITERATIONS = 600000;
  const FORMAT = 'homevault';
  const CLIPBOARD_CLEAR_MS = 30000;
  // Present when running inside the Android app (see android/.../MainActivity.java).
  const NATIVE = typeof window.AndroidBridge === 'object' ? window.AndroidBridge : null;
  // Present when the full app runs inside the Chrome/Edge extension (extension/app/index.html).
  // (globalThis: this file has its own function named chrome() for the page layout.)
  const EXT = (() => { const c = globalThis.chrome; return c && c.runtime && c.runtime.id && c.storage ? c : null; })();
  const EXT_URL = 'https://github.com/mrburnsdissposable-star/Vault/releases/latest/download/Vault-extension.zip';
  const APK_URL = 'https://github.com/mrburnsdissposable-star/Vault/releases/latest/download/Vault.apk';

  // ---------- i18n ----------
  const STR = {
    en: {
      appName: 'Vault',
      tagline: 'Your passwords, encrypted on this device.',
      createTitle: 'Create your vault',
      createLead: 'Choose one master password. It unlocks everything, so make it long and memorable.',
      masterPw: 'Master password',
      confirmPw: 'Repeat master password',
      createBtn: 'Create vault',
      noRecovery: 'Important: there is no "forgot password". If you lose your master password, nobody can open the vault, not even the person who made this app. Write it down and keep it somewhere safe.',
      pwTooShort: 'Use at least 10 characters.',
      pwMismatch: 'The passwords do not match.',
      unlockTitle: 'Welcome back',
      unlockLead: 'Enter your master password to unlock.',
      unlockBtn: 'Unlock',
      wrongPw: 'Wrong master password. Try again.',
      working: 'Working…',
      restoreInstead: 'Restore from a backup file instead',
      vault: 'Vault', generator: 'Generator', settings: 'Settings',
      search: 'Search',
      all: 'All', logins: 'Logins', notes: 'Notes', favorites: 'Favorites',
      emptyTitle: 'Nothing here yet',
      emptyText: 'Tap + to add your first password.',
      noResults: 'No matches.',
      newItem: 'Add new', login: 'Password', note: 'Secure note',
      title: 'Name', titlePh: 'e.g. Gmail, Netflix, Bank',
      username: 'Username or email', password: 'Password', website: 'Website',
      notesField: 'Notes', save: 'Save', cancel: 'Cancel', edit: 'Edit', delete: 'Delete',
      generate: 'Generate', copy: 'Copy', show: 'Show', hide: 'Hide', open: 'Open',
      favorite: 'Favorite', unfavorite: 'Remove favorite',
      copied: 'Copied. Clipboard clears in 30 seconds.',
      copyFailed: 'Could not copy. Select the text and copy it manually.',
      deleteQ: 'Delete this item?', deleteText: 'This cannot be undone.',
      saved: 'Saved', deleted: 'Deleted',
      titleRequired: 'Please give it a name.',
      updated: 'Last changed',
      length: 'Length', upper: 'Capital letters (A-Z)', lower: 'Small letters (a-z)', digits: 'Numbers (0-9)',
      symbols: 'Symbols (!@#$)', avoidAmbiguous: 'Avoid look-alikes (l, 1, O, 0)',
      newPassword: 'New password', useThis: 'Use this password',
      security: 'Security', autoLock: 'Lock automatically', autoLockDesc: 'After this long without use',
      min: 'min', lockNow: 'Lock now', changePw: 'Change master password',
      backup: 'Backup', exportBackup: 'Download encrypted backup', exportDesc: 'Save this file somewhere safe (e.g. email it to yourself or a USB stick). It is locked with your master password.',
      importBackup: 'Restore from backup file', importCsv: 'Import passwords from another app (CSV)',
      importCsvDesc: 'Works with exports from Chrome, Edge, Firefox, NordPass, Bitwarden and more. Delete the CSV file afterwards, it is not encrypted.',
      language: 'Language', about: 'About',
      aboutText: 'Everything is encrypted on this device with AES-256. Nothing is sent anywhere (the optional leak check never sends your passwords). Download a backup now and then, and move it to your other devices to keep them up to date.',
      deleteVault: 'Delete vault from this device', deleteVaultQ: 'Delete the whole vault?',
      deleteVaultText: 'All passwords on this device will be erased. Make sure you have a backup. Type DELETE to confirm.',
      currentPw: 'Current master password', newPw: 'New master password', repeatNewPw: 'Repeat new master password',
      pwChanged: 'Master password changed. Download a new backup, old backups still use the old password.',
      backupPwQ: 'Unlock backup', backupPwText: 'Enter the master password that was used when this backup was made.',
      backupBad: 'That file is not a valid backup.',
      mergeQ: 'How should the backup be added?',
      mergeText: 'Merge keeps everything and uses the newest version of each item. Replace makes this device an exact copy of the backup.',
      merge: 'Merge (recommended)', replace: 'Replace everything',
      imported: (n) => `Imported ${n} item${n === 1 ? '' : 's'}.`,
      restored: 'Backup restored.',
      csvNone: 'No passwords found in that file.',
      exported: 'Backup downloaded.',
      lastBackup: 'Last backup', never: 'never',
      backupReminder: 'You have not made a backup in a while. Tap here to download one.',
      install: 'Install app', installDesc: 'Add Vault to your home screen or desktop.',
      installIos: 'On iPhone/iPad: tap the Share button, then "Add to Home Screen".',
      strength: ['Very weak', 'Weak', 'OK', 'Strong', 'Very strong'],
      mode: 'View', modeDesc: 'Simple shows only passwords. Advanced adds 2FA codes, cards, personal info, folders and password health.',
      simple: 'Simple', advanced: 'Advanced',
      chooseMode: 'How do you want it?',
      simpleDesc: 'Just passwords and email logins. Easiest to use.',
      advancedDesc: 'All features: 2FA codes, cards, personal info, folders, password health.',
      card: 'Payment card', identity: 'Personal info', cards: 'Cards', identities: 'Personal',
      cardholder: 'Name on card', cardNumber: 'Card number', expiry: 'Expiry (MM/YY)', cvc: 'Security code (CVC)', pin: 'PIN',
      fullName: 'Full name', email: 'Email', phone: 'Phone', address: 'Address', birthday: 'Birthday', idNumber: 'ID / CPR number',
      totp: '2FA code', totpSecret: '2FA secret key (optional)', totpHint: 'Paste the setup key or otpauth:// link shown when you turn on two-factor login. Vault will then show the 6-digit codes, like an authenticator app.',
      totpBad: 'That 2FA key is not valid.',
      folder: 'Folder', noFolder: 'No folder', allFolders: 'All folders', folderPh: 'e.g. Work, Shopping',
      health: 'Health', healthTitle: 'Password health',
      weak: 'Weak passwords', reused: 'Reused passwords', old: 'Older than 1 year', breached: 'Found in data leaks',
      healthGood: 'Nothing to fix here.',
      healthScore: 'Score',
      checkBreaches: 'Check for leaked passwords',
      checkBreachesDesc: 'Checks your passwords against the Have I Been Pwned leak database. Only the first 5 characters of a scrambled (SHA-1) fingerprint of each password are sent, never the password itself.',
      breachChecking: 'Checking…', breachDone: (n) => n ? `${n} password${n === 1 ? '' : 's'} found in leaks. Change them!` : 'None of your passwords were found in leaks.',
      breachFail: 'Could not reach the leak database. Check your internet connection.',
      pwHistory: 'Previous passwords', showHistory: 'Show previous passwords',
      untitled: 'Untitled',
      autofill: 'Autofill', autofillDesc: 'Lets Vault fill in your logins in other apps and in browsers.',
      autofillOn: 'Vault is your autofill service.', autofillOff: 'Autofill is turned off.', autofillBtn: 'Turn on autofill',
      autofillChrome: 'If you use Chrome, also open Chrome\'s settings, tap Autofill services and choose to autofill using another service.',
      extTitle: 'Browser extension', extDesc: 'Fill in your passwords on websites in Chrome or Edge. Unzip the file, open chrome://extensions, turn on Developer mode and choose "Load unpacked".',
      androidApp: 'Android app', androidAppDesc: 'Get the Android app to fill in your passwords automatically in other apps.', download: 'Download',
      sync: 'Sync', syncOn: 'Syncing with', syncNow: 'Sync now', syncOff: 'Stop syncing on this device',
      syncDesc: 'Keep your phone and computer up to date automatically. Pick one sync file in your Google Drive (or OneDrive/Dropbox) folder on each device. The file is encrypted with your master password, just like a backup.',
      syncNew: 'Create sync file', syncExisting: 'Use existing file',
      syncing: 'Syncing…', syncedAt: 'Last synced at', syncFailed: 'Sync failed. Check that the file is still there.',
      syncBadFile: 'That file is not a Vault sync file.',
      syncNeedsPw: 'The sync file uses a different master password. Tap here to enter it.',
      syncNeedsPermission: 'Tap here to let Vault open your sync file again.',
      syncPwQ: 'Unlock sync file', syncPwText: 'This sync file was saved with a different master password. Enter it to sync. From then on, this device uses that master password too.',
      bioTitle: 'Fingerprint or face unlock', bioDesc: 'Unlock with your fingerprint or face instead of typing your master password.',
      bioEnableText: 'Enter your master password once to turn this on.', bioOn: 'Fingerprint unlock is on.', bioOff: 'Fingerprint unlock is off.',
      bioUnlock: 'Unlock with fingerprint', bioReenable: 'Turn fingerprint unlock on again with your new master password.',
      esTitle: 'Vault emergency sheet', esCreated: 'Made on', esMenu: 'Print emergency sheet', esMenuDesc: 'A paper sheet with everything needed to get back into your vault.',
      esIntro: 'Keep this sheet somewhere safe at home, for example with your important papers. With it, you or someone you trust can get back into your passwords.',
      esWhere: 'Where to open Vault', esWhereNote: 'On Android you can also use the Vault app.',
      esPwNote: 'Write your master password by hand. Never save it in a file or email it.',
      esBackups: 'Where my backup files are', esHowTitle: 'How to get back in',
      esHow: ['Open the Vault address above on a phone or computer.', 'If the vault is already there, enter the master password.', 'On a new device, tap "Restore from a backup file instead" and pick your newest backup file.', 'Enter the master password from this sheet.'],
      esKeep: 'Anyone with this sheet and a backup file can open the vault, so store it like you would store a house key.',
      esPrint: 'Print',
      saveLoginQ: 'Save this login in Vault?', updateLoginQ: 'Update the password in Vault?', notNow: 'Not now', update: 'Update',
      breachAlerts: 'Leak alerts', breachAlertsDesc: 'Check once a week if any of your passwords show up in known data leaks.',
      breachBanner: (n) => `${n} of your passwords ${n === 1 ? 'has' : 'have'} shown up in a data leak. Tap to see which.`,
      backupRemind: 'Backup reminder', backupRemindDesc: 'Remind me to download a backup', never2: 'Never', days: (n) => n === 7 ? 'Every week' : n === 14 ? 'Every 2 weeks' : 'Every month',
      attachments: 'Attachments', addFile: 'Add file', fileTooBig: (m) => `Files can be at most ${m}.`, filesFull: (m) => `Attachments can take up at most ${m} in total.`,
      storageFull: 'Your vault is too big to save on this device. Remove some attachments.',
      locked: 'Locked',
      confirm: 'Confirm',
      items: (n) => `${n} item${n === 1 ? '' : 's'}`,
    },
    da: {
      appName: 'Vault',
      tagline: 'Dine adgangskoder, krypteret på denne enhed.',
      createTitle: 'Opret din boks',
      createLead: 'Vælg én hovedadgangskode. Den låser det hele op, så gør den lang, men nem at huske.',
      masterPw: 'Hovedadgangskode',
      confirmPw: 'Gentag hovedadgangskoden',
      createBtn: 'Opret boks',
      noRecovery: 'Vigtigt: Der findes ingen "Glemt adgangskode". Hvis du mister din hovedadgangskode, kan ingen åbne boksen, heller ikke den, der har lavet appen. Skriv den ned, og gem den et sikkert sted.',
      pwTooShort: 'Brug mindst 10 tegn.',
      pwMismatch: 'De to adgangskoder er ikke ens.',
      unlockTitle: 'Velkommen tilbage',
      unlockLead: 'Skriv din hovedadgangskode for at låse op.',
      unlockBtn: 'Lås op',
      wrongPw: 'Forkert hovedadgangskode. Prøv igen.',
      working: 'Et øjeblik…',
      restoreInstead: 'Gendan fra en backupfil i stedet',
      vault: 'Boks', generator: 'Generator', settings: 'Indstillinger',
      search: 'Søg',
      all: 'Alle', logins: 'Logins', notes: 'Noter', favorites: 'Favoritter',
      emptyTitle: 'Her er tomt indtil videre',
      emptyText: 'Tryk på + for at tilføje din første adgangskode.',
      noResults: 'Ingen resultater.',
      newItem: 'Tilføj', login: 'Login', note: 'Sikker note',
      title: 'Navn', titlePh: 'f.eks. Gmail, Netflix eller Netbank',
      username: 'Brugernavn eller e-mail', password: 'Adgangskode', website: 'Hjemmeside',
      notesField: 'Noter', save: 'Gem', cancel: 'Annuller', edit: 'Rediger', delete: 'Slet',
      generate: 'Lav ny', copy: 'Kopiér', show: 'Vis', hide: 'Skjul', open: 'Åbn',
      favorite: 'Gør til favorit', unfavorite: 'Fjern fra favoritter',
      copied: 'Kopieret. Udklipsholderen bliver tømt om 30 sekunder.',
      copyFailed: 'Det lykkedes ikke at kopiere. Markér teksten, og kopiér den selv.',
      deleteQ: 'Vil du slette det her?', deleteText: 'Det kan ikke fortrydes.',
      saved: 'Gemt', deleted: 'Slettet',
      titleRequired: 'Giv den et navn.',
      updated: 'Sidst ændret',
      length: 'Længde', upper: 'Store bogstaver (A-Z)', lower: 'Små bogstaver (a-z)', digits: 'Tal (0-9)',
      symbols: 'Specialtegn (!@#$)', avoidAmbiguous: 'Undgå tegn, der ligner hinanden (l, 1, O, 0)',
      newPassword: 'Ny adgangskode', useThis: 'Brug denne adgangskode',
      security: 'Sikkerhed', autoLock: 'Lås automatisk', autoLockDesc: 'Når appen ikke har været brugt i',
      min: 'min.', lockNow: 'Lås nu', changePw: 'Skift hovedadgangskode',
      backup: 'Backup', exportBackup: 'Download en krypteret backup', exportDesc: 'Gem filen et sikkert sted, f.eks. ved at sende den til dig selv på mail eller lægge den på et USB-stik. Den er låst med din hovedadgangskode.',
      importBackup: 'Gendan fra en backupfil', importCsv: 'Hent adgangskoder fra et andet program (CSV)',
      importCsvDesc: 'Virker med eksportfiler fra Chrome, Edge, Firefox, NordPass, Bitwarden og mange andre. Slet CSV-filen bagefter, for den er ikke krypteret.',
      language: 'Sprog', about: 'Om appen',
      aboutText: 'Alt bliver krypteret på denne enhed med AES-256, og intet bliver sendt nogen steder hen (det valgfrie læktjek sender aldrig dine adgangskoder). Download en backup en gang imellem, og flyt den over på dine andre enheder, så de også er opdaterede.',
      deleteVault: 'Slet boksen fra denne enhed', deleteVaultQ: 'Vil du slette hele boksen?',
      deleteVaultText: 'Alle adgangskoder på denne enhed bliver slettet. Sørg for, at du har en backup. Skriv SLET for at bekræfte.',
      currentPw: 'Nuværende hovedadgangskode', newPw: 'Ny hovedadgangskode', repeatNewPw: 'Gentag den nye hovedadgangskode',
      pwChanged: 'Hovedadgangskoden er ændret. Download en ny backup, for ældre backups skal stadig åbnes med den gamle adgangskode.',
      backupPwQ: 'Lås backuppen op', backupPwText: 'Skriv den hovedadgangskode, du brugte, da backuppen blev lavet.',
      backupBad: 'Filen er ikke en gyldig backup.',
      mergeQ: 'Hvordan skal backuppen indlæses?',
      mergeText: '"Flet" beholder det hele og bruger den nyeste udgave af hvert login. "Erstat" gør denne enhed til en nøjagtig kopi af backuppen.',
      merge: 'Flet (anbefales)', replace: 'Erstat det hele',
      imported: (n) => `${n} ${n === 1 ? 'login' : 'logins'} blev hentet ind.`,
      restored: 'Backuppen er gendannet.',
      csvNone: 'Der blev ikke fundet nogen adgangskoder i filen.',
      exported: 'Backuppen er downloadet.',
      lastBackup: 'Seneste backup', never: 'aldrig',
      backupReminder: 'Det er et stykke tid siden, du har lavet en backup. Tryk her for at downloade en.',
      install: 'Installér appen', installDesc: 'Føj Vault til din hjemmeskærm eller dit skrivebord.',
      installIos: 'På iPhone og iPad: Tryk på Del-knappen og derefter på "Føj til hjemmeskærm".',
      strength: ['Meget svag', 'Svag', 'Middel', 'Stærk', 'Meget stærk'],
      mode: 'Visning', modeDesc: 'Enkel viser kun dine logins. Avanceret giver dig også 2FA-koder, betalingskort, personlige oplysninger, mapper og adgangskodetjek.',
      simple: 'Enkel', advanced: 'Avanceret',
      chooseMode: 'Hvilken visning vil du bruge?',
      simpleDesc: 'Kun adgangskoder og logins. Den nemmeste at gå til.',
      advancedDesc: 'Alle funktioner: 2FA-koder, betalingskort, personlige oplysninger, mapper og adgangskodetjek.',
      card: 'Betalingskort', identity: 'Personlige oplysninger', cards: 'Kort', identities: 'Personligt',
      cardholder: 'Navn på kortet', cardNumber: 'Kortnummer', expiry: 'Udløbsdato (MM/ÅÅ)', cvc: 'Kontrolcifre (CVC)', pin: 'Pinkode',
      fullName: 'Fulde navn', email: 'E-mail', phone: 'Telefon', address: 'Adresse', birthday: 'Fødselsdag', idNumber: 'CPR-nummer',
      totp: '2FA-kode', totpSecret: '2FA-nøgle (valgfri)', totpHint: 'Indsæt den opsætningsnøgle eller det otpauth://-link, du får, når du slår totrinsbekræftelse til. Så viser Vault de sekscifrede koder, præcis som en authenticator-app.',
      totpBad: 'Den 2FA-nøgle er ikke gyldig.',
      folder: 'Mappe', noFolder: 'Ingen mappe', allFolders: 'Alle mapper', folderPh: 'f.eks. Arbejde eller Shopping',
      health: 'Tjek', healthTitle: 'Adgangskodetjek',
      weak: 'Svage adgangskoder', reused: 'Genbrugte adgangskoder', old: 'Ældre end et år', breached: 'Fundet i datalæk',
      healthGood: 'Der er ikke noget at rette her.',
      healthScore: 'Score',
      checkBreaches: 'Tjek, om dine adgangskoder er lækket',
      checkBreachesDesc: 'Sammenligner dine adgangskoder med databasen Have I Been Pwned. Der bliver kun sendt de første 5 tegn af et hashet (SHA-1) fingeraftryk af hver adgangskode, aldrig selve adgangskoden.',
      breachChecking: 'Tjekker…', breachDone: (n) => n ? `${n} ${n === 1 ? 'adgangskode er' : 'adgangskoder er'} fundet i datalæk. Skift ${n === 1 ? 'den' : 'dem'} hurtigst muligt!` : 'Ingen af dine adgangskoder er fundet i datalæk.',
      breachFail: 'Kunne ikke få forbindelse til databasen. Tjek din internetforbindelse.',
      pwHistory: 'Tidligere adgangskoder', showHistory: 'Vis tidligere adgangskoder',
      untitled: 'Uden navn',
      autofill: 'Autoudfyld', autofillDesc: 'Lader Vault udfylde dine logins i andre apps og i browsere.',
      autofillOn: 'Vault udfylder dine logins automatisk.', autofillOff: 'Autoudfyld er slået fra.', autofillBtn: 'Slå autoudfyld til',
      autofillChrome: 'Bruger du Chrome, skal du også åbne Chromes indstillinger og vælge, at der skal autoudfyldes med en anden tjeneste.',
      extTitle: 'Browserudvidelse', extDesc: 'Udfyld dine adgangskoder på hjemmesider i Chrome eller Edge. Pak filen ud, åbn chrome://extensions, slå Udviklertilstand til, og vælg "Indlæs upakket".',
      androidApp: 'Android-app', androidAppDesc: 'Hent Android-appen, så dine adgangskoder kan blive udfyldt automatisk i andre apps.', download: 'Hent',
      sync: 'Synkronisering', syncOn: 'Synkroniserer med', syncNow: 'Synkronisér nu', syncOff: 'Stop synkronisering på denne enhed',
      syncDesc: 'Hold din telefon og din computer opdateret automatisk. Vælg én synkroniseringsfil i din Google Drev-mappe (eller OneDrive/Dropbox) på hver enhed. Filen er krypteret med din hovedadgangskode, præcis som en backup.',
      syncNew: 'Opret synkroniseringsfil', syncExisting: 'Brug en eksisterende fil',
      syncing: 'Synkroniserer…', syncedAt: 'Sidst synkroniseret kl.', syncFailed: 'Synkroniseringen mislykkedes. Tjek, at filen stadig findes.',
      syncBadFile: 'Filen er ikke en Vault-synkroniseringsfil.',
      syncNeedsPw: 'Synkroniseringsfilen bruger en anden hovedadgangskode. Tryk her for at skrive den.',
      syncNeedsPermission: 'Tryk her for at give Vault lov til at åbne din synkroniseringsfil igen.',
      syncPwQ: 'Lås synkroniseringsfilen op', syncPwText: 'Synkroniseringsfilen er gemt med en anden hovedadgangskode. Skriv den for at synkronisere. Derefter bruger denne enhed også den hovedadgangskode.',
      bioTitle: 'Lås op med fingeraftryk eller ansigt', bioDesc: 'Lås op med dit fingeraftryk eller ansigt i stedet for at skrive din hovedadgangskode.',
      bioEnableText: 'Skriv din hovedadgangskode én gang for at slå det til.', bioOn: 'Oplåsning med fingeraftryk er slået til.', bioOff: 'Oplåsning med fingeraftryk er slået fra.',
      bioUnlock: 'Lås op med fingeraftryk', bioReenable: 'Slå oplåsning med fingeraftryk til igen med din nye hovedadgangskode.',
      esTitle: 'Vault-nødark', esCreated: 'Lavet den', esMenu: 'Udskriv nødark', esMenuDesc: 'Et ark papir med alt, hvad der skal til for at komme ind i din boks igen.',
      esIntro: 'Opbevar arket et sikkert sted derhjemme, f.eks. sammen med dine vigtige papirer. Med det kan du eller en, du stoler på, komme ind til dine adgangskoder igen.',
      esWhere: 'Her åbner du Vault', esWhereNote: 'På Android kan du også bruge Vault-appen.',
      esPwNote: 'Skriv din hovedadgangskode i hånden. Gem den aldrig i en fil, og send den aldrig på mail.',
      esBackups: 'Her ligger mine backupfiler', esHowTitle: 'Sådan kommer du ind igen',
      esHow: ['Åbn Vault-adressen ovenfor på en telefon eller computer.', 'Hvis boksen allerede er der, skal du skrive hovedadgangskoden.', 'På en ny enhed trykker du på "Gendan fra en backupfil i stedet" og vælger den nyeste backupfil.', 'Skriv hovedadgangskoden fra dette ark.'],
      esKeep: 'Alle med dette ark og en backupfil kan åbne boksen, så pas på det, ligesom du passer på din husnøgle.',
      esPrint: 'Udskriv',
      saveLoginQ: 'Vil du gemme dette login i Vault?', updateLoginQ: 'Vil du opdatere adgangskoden i Vault?', notNow: 'Ikke nu', update: 'Opdater',
      breachAlerts: 'Advarsler om læk', breachAlertsDesc: 'Tjek en gang om ugen, om nogle af dine adgangskoder er dukket op i kendte datalæk.',
      breachBanner: (n) => `${n} af dine adgangskoder er dukket op i et datalæk. Tryk for at se hvilke.`,
      backupRemind: 'Påmindelse om backup', backupRemindDesc: 'Mind mig om at downloade en backup', never2: 'Aldrig', days: (n) => n === 7 ? 'Hver uge' : n === 14 ? 'Hver 14. dag' : 'Hver måned',
      attachments: 'Vedhæftede filer', addFile: 'Tilføj fil', fileTooBig: (m) => `En fil må højst fylde ${m}.`, filesFull: (m) => `Vedhæftede filer må højst fylde ${m} i alt.`,
      storageFull: 'Din boks er for stor til at blive gemt på denne enhed. Fjern nogle vedhæftede filer.',
      locked: 'Låst',
      confirm: 'Bekræft',
      items: (n) => `${n} ${n === 1 ? 'element' : 'elementer'}`,
    },
  };

  // ---------- prefs (unencrypted, non-sensitive UI settings only) ----------
  const prefs = Object.assign(
    { lang: (navigator.language || 'en').toLowerCase().startsWith('da') ? 'da' : 'en' },
    safeJson(localStorage.getItem(PREFS_KEY)) || {}
  );
  function savePrefs() { try { localStorage.setItem(PREFS_KEY, JSON.stringify(prefs)); } catch (_) {} }
  const t = (k, ...a) => { const v = (STR[prefs.lang] || STR.en)[k] ?? STR.en[k] ?? k; return typeof v === 'function' ? v(...a) : v; };

  // ---------- helpers ----------
  function safeJson(s) { try { return s ? JSON.parse(s) : null; } catch (_) { return null; } }
  const enc = new TextEncoder();
  const dec = new TextDecoder();
  const b64 = (buf) => { const b = new Uint8Array(buf); let s = ''; for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000)); return btoa(s); };
  const unb64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  const rand = (n) => crypto.getRandomValues(new Uint8Array(n));
  const uid = () => Array.from(rand(12), (b) => b.toString(16).padStart(2, '0')).join('');
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  // ---------- crypto ----------
  async function deriveKey(password, salt, iterations) {
    const base = await crypto.subtle.importKey('raw', enc.encode(password.normalize('NFC')), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', hash: 'SHA-256', salt, iterations },
      base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']
    );
  }
  async function sealWith(key, salt, iterations, obj) {
    const iv = rand(12);
    const header = { format: FORMAT, v: 1, kdf: 'PBKDF2-SHA256', iterations, salt: b64(salt), iv: b64(iv) };
    // Header is bound as additional authenticated data so it cannot be tampered with.
    const aad = enc.encode(JSON.stringify(header));
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, key, enc.encode(JSON.stringify(obj)));
    return { ...header, data: b64(ct) };
  }
  async function openWith(key, blob) {
    const { data, ...header } = blob;
    const aad = enc.encode(JSON.stringify({ format: header.format, v: header.v, kdf: header.kdf, iterations: header.iterations, salt: header.salt, iv: header.iv }));
    const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(header.iv), additionalData: aad }, key, unb64(data));
    return JSON.parse(dec.decode(pt));
  }
  function validBlob(b) {
    return b && b.format === FORMAT && b.v === 1 && b.kdf === 'PBKDF2-SHA256' &&
      Number.isInteger(b.iterations) && b.iterations >= 100000 && b.iterations <= 10000000 &&
      typeof b.salt === 'string' && typeof b.iv === 'string' && typeof b.data === 'string';
  }
  async function unlockBlob(password, blob) {
    const salt = unb64(blob.salt);
    const key = await deriveKey(password, salt, blob.iterations);
    const data = await openWith(key, blob); // throws on wrong password
    return { key, salt, iterations: blob.iterations, data };
  }

  // ---------- vault state ----------
  let S = null; // { key, salt, iterations, data: { items: [], settings: {} } } when unlocked
  const ui = { view: 'list', filter: 'all', folder: '', query: '', itemId: null, revealed: false, gen: null, breaches: null };

  const storedBlob = () => safeJson(localStorage.getItem(STORE_KEY));
  function emptyData() { return { items: [], settings: { autoLockMin: 5 }, created: Date.now(), lastBackup: 0 }; }
  async function persist({ fromSync = false } = {}) {
    const blob = await sealWith(S.key, S.salt, S.iterations, S.data);
    const json = JSON.stringify(blob);
    try { localStorage.setItem(STORE_KEY, json); }
    catch (e) { toast(t('storageFull')); throw e; }
    if (NATIVE) { try { NATIVE.vaultUpdated(json); } catch (_) {} }
    if (EXT) { try { EXT.storage.local.set({ vault: json }); } catch (_) {} }
    if (!fromSync) scheduleSync();
  }
  function lock() {
    S = null;
    clearInterval(totpTimer);
    ui.view = 'list'; ui.itemId = null; ui.query = ''; ui.revealed = false; ui.breaches = null; ui.gen = null;
    closeModal();
    sync.needsPassword = false; sync.altKeys = [];
    document.body.classList.remove('show-sheet');
    render();
  }

  // ---------- auto lock ----------
  let lastActive = Date.now();
  let hiddenAt = 0;
  ['pointerdown', 'keydown', 'touchstart', 'scroll'].forEach((e) => addEventListener(e, () => { lastActive = Date.now(); }, { passive: true, capture: true }));
  function lockTimeoutMs() { return (S?.data.settings.autoLockMin ?? 5) * 60000; }
  setInterval(() => { if (S && Date.now() - lastActive > lockTimeoutMs()) lock(); }, 5000);
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) hiddenAt = Date.now();
    else if (S && hiddenAt && Date.now() - Math.max(hiddenAt, lastActive) > lockTimeoutMs()) lock();
  });

  // ---------- clipboard ----------
  let clipTimer = null;
  async function copyText(text) {
    if (NATIVE) { NATIVE.copy(String(text ?? '')); toast(t('copied')); return; }
    try {
      await navigator.clipboard.writeText(text);
      toast(t('copied'));
      clearTimeout(clipTimer);
      clipTimer = setTimeout(async () => {
        try { if ((await navigator.clipboard.readText()) === text) await navigator.clipboard.writeText(''); }
        catch (_) { try { await navigator.clipboard.writeText(''); } catch (_) {} }
      }, CLIPBOARD_CLEAR_MS);
    } catch (_) { toast(t('copyFailed')); }
  }

  // ---------- password generator ----------
  const SETS = {
    upper: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', lower: 'abcdefghijklmnopqrstuvwxyz',
    digits: '0123456789', symbols: '!@#$%^&*()-_=+[]{};:,.?/~',
  };
  const AMBIG = /[Il1O0o|]/g;
  function randInt(max) { // unbiased
    const lim = Math.floor(0x100000000 / max) * max;
    const buf = new Uint32Array(1);
    do crypto.getRandomValues(buf); while (buf[0] >= lim);
    return buf[0] % max;
  }
  function generatePassword(o) {
    let sets = ['upper', 'lower', 'digits', 'symbols'].filter((k) => o[k]).map((k) => o.avoidAmbiguous ? SETS[k].replace(AMBIG, '') : SETS[k]);
    if (!sets.length) sets = [SETS.lower];
    const all = sets.join('');
    const len = Math.max(o.length, sets.length);
    const out = sets.map((s) => s[randInt(s.length)]); // at least one from each chosen set
    while (out.length < len) out.push(all[randInt(all.length)]);
    for (let i = out.length - 1; i > 0; i--) { const j = randInt(i + 1); [out[i], out[j]] = [out[j], out[i]]; }
    return out.join('');
  }
  const genOpts = Object.assign({ length: 20, upper: true, lower: true, digits: true, symbols: true, avoidAmbiguous: false }, prefs.gen || {});

  // ---------- strength estimate ----------
  const COMMON = /(password|passw0rd|qwert|asdf|zxcv|12345|111111|abc123|iloveyou|letmein|admin|welcome|monkey|dragon|kode|adgang|sommer|vinter)/i;
  function strength(pw) {
    if (!pw) return 0;
    let pool = 0;
    if (/[a-z]/.test(pw)) pool += 26;
    if (/[A-Z]/.test(pw)) pool += 26;
    if (/\d/.test(pw)) pool += 10;
    if (/[^a-zA-Z0-9]/.test(pw)) pool += 30;
    const uniq = new Set(pw).size;
    let bits = Math.log2(Math.max(pool, 1)) * Math.min(pw.length, uniq * 2);
    if (COMMON.test(pw)) bits *= 0.5;
    if (/^(.)\1+$/.test(pw)) bits = 4;
    return bits < 28 ? 0 : bits < 45 ? 1 : bits < 60 ? 2 : bits < 80 ? 3 : 4;
  }
  const METER_COLORS = ['#dc2626', '#ea580c', '#d97706', '#16a34a', '#0f766e'];
  function meterHtml(id) { return `<div class="meter"><i id="${id}-bar"></i></div><div class="meter-label" id="${id}-label">&nbsp;</div>`; }
  function updateMeter(id, pw) {
    const s = strength(pw); const bar = $(`#${id}-bar`); const lab = $(`#${id}-label`);
    if (!bar) return;
    bar.style.width = pw ? `${(s + 1) * 20}%` : '0';
    bar.style.background = METER_COLORS[s];
    lab.textContent = pw ? t('strength')[s] : ' ';
  }

  // ---------- icons ----------
  const I = {
    lock: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>',
    key: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="8" cy="15" r="4"/><path d="m10.8 12.2 9.2-9.2M17 6l3 3M14 9l2 2"/></svg>',
    dice: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="18" height="18" rx="3"/><circle cx="8.5" cy="8.5" r="1" fill="currentColor"/><circle cx="15.5" cy="15.5" r="1" fill="currentColor"/><circle cx="15.5" cy="8.5" r="1" fill="currentColor"/><circle cx="8.5" cy="15.5" r="1" fill="currentColor"/><circle cx="12" cy="12" r="1" fill="currentColor"/></svg>',
    gear: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.8l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-1.8-.3 1.7 1.7 0 0 0-1 1.5V21a2 2 0 1 1-4 0v-.1a1.7 1.7 0 0 0-1.1-1.5 1.7 1.7 0 0 0-1.8.3l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1a1.7 1.7 0 0 0 .3-1.8 1.7 1.7 0 0 0-1.5-1H3a2 2 0 1 1 0-4h.1a1.7 1.7 0 0 0 1.5-1.1 1.7 1.7 0 0 0-.3-1.8l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1a1.7 1.7 0 0 0 1.8.3H9a1.7 1.7 0 0 0 1-1.5V3a2 2 0 1 1 4 0v.1a1.7 1.7 0 0 0 1 1.5 1.7 1.7 0 0 0 1.8-.3l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0-.3 1.8V9a1.7 1.7 0 0 0 1.5 1H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/></svg>',
    search: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>',
    plus: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round"><path d="M12 5v14M5 12h14"/></svg>',
    back: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"><path d="m15 18-6-6 6-6"/></svg>',
    copy: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15H4a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v1"/></svg>',
    eye: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg>',
    eyeOff: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M9.9 4.2A10 10 0 0 1 12 4c6.5 0 10 8 10 8a17 17 0 0 1-2.2 3.2M6.6 6.6C3.9 8.4 2 12 2 12s3.5 8 10 8a9.7 9.7 0 0 0 5.4-1.6M3 3l18 18M9.9 9.9a3 3 0 0 0 4.2 4.2"/></svg>',
    star: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linejoin="round"><path d="m12 3 2.8 5.7 6.2.9-4.5 4.4 1 6.2L12 17.3 6.5 20.2l1-6.2L3 9.6l6.2-.9z"/></svg>',
    starFill: '<svg viewBox="0 0 24 24" fill="#f59e0b" stroke="#f59e0b" stroke-width="2" stroke-linejoin="round"><path d="m12 3 2.8 5.7 6.2.9-4.5 4.4 1 6.2L12 17.3 6.5 20.2l1-6.2L3 9.6l6.2-.9z"/></svg>',
    note: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"/><path d="M14 3v6h6M8 13h8M8 17h5"/></svg>',
    link: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14 4h6v6M20 4 10 14M18 14v5a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V7a1 1 0 0 1 1-1h5"/></svg>',
    refresh: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 1 1-3-6.7L21 8"/><path d="M21 3v5h-5"/></svg>',
    download: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3v12M7 10l5 5 5-5M5 21h14"/></svg>',
    upload: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 21V9M7 14l5-5 5 5M5 3h14"/></svg>',
    trash: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 7h16M10 11v6M14 11v6M5 7l1 13a1 1 0 0 0 1 1h10a1 1 0 0 0 1-1l1-13M9 7V4h6v3"/></svg>',
    edit: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20h9M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4z"/></svg>',
    phone: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="6" y="2" width="12" height="20" rx="2"/><path d="M11 18h2"/></svg>',
    card: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="2" y="5" width="20" height="14" rx="2"/><path d="M2 10h20M6 15h4"/></svg>',
    user: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="8" r="4"/><path d="M4 21a8 8 0 0 1 16 0"/></svg>',
    shield: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3 4 6v6c0 5 3.5 8 8 9 4.5-1 8-4 8-9V6z"/><path d="m9 12 2 2 4-4"/></svg>',
    finger: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 11v3a7 7 0 0 1-1 3.5M8.5 7.5A5 5 0 0 1 17 11v2M7 11a5 5 0 0 1 .3-1.7M7 14.5V11M17 16.5c-.3 1.3-.8 2.5-1.5 3.5M12 7a4 4 0 0 0-4 4v3a10 10 0 0 1-1 4.5M5 5.5A9 9 0 0 1 21 11v1"/></svg>',
    clip: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m21 11-8.5 8.5a5 5 0 0 1-7-7L14 4a3.5 3.5 0 0 1 5 5l-8.5 8.5a2 2 0 0 1-3-3L15 7"/></svg>',
    globe: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/></svg>',
  };
  const LOGO = '<svg class="logo" viewBox="0 0 96 96" aria-hidden="true"><rect width="96" height="96" rx="24" fill="#0f766e"/><rect x="26" y="42" width="44" height="34" rx="7" fill="#fff"/><path d="M34 42V33a14 14 0 0 1 28 0v9" fill="none" stroke="#fff" stroke-width="7" stroke-linecap="round"/><circle cx="48" cy="57" r="5" fill="#0f766e"/><rect x="45.5" y="58" width="5" height="10" rx="2.5" fill="#0f766e"/></svg>';

  const PALETTE = ['#0f766e', '#2563eb', '#7c3aed', '#db2777', '#ea580c', '#16a34a', '#0891b2', '#4f46e5', '#b45309', '#be123c'];
  function avatar(item, lg) {
    const cls = `avatar${lg ? ' lg' : ''}`;
    if (item.type === 'note') return `<div class="${cls}" style="background:#64748b">${I.note}</div>`;
    if (item.type === 'card') return `<div class="${cls}" style="background:#1e293b">${I.card}</div>`;
    if (item.type === 'identity') return `<div class="${cls}" style="background:#7c3aed">${I.user}</div>`;
    const name = (item.title || '?').trim();
    let h = 0; for (const c of name.toLowerCase()) h = (h * 31 + c.charCodeAt(0)) >>> 0;
    return `<div class="${cls}" style="background:${PALETTE[h % PALETTE.length]}">${esc([...name][0] || '?')}</div>`;
  }
  function hostOf(url) { try { return new URL(/^[a-z]+:\/\//i.test(url) ? url : `https://${url}`).hostname.replace(/^www\./, ''); } catch (_) { return url || ''; } }
  function safeHref(url) {
    if (!url) return null;
    try { const u = new URL(/^[a-z]+:\/\//i.test(url) ? url : `https://${url}`); return /^https?:$/.test(u.protocol) ? u.href : null; } catch (_) { return null; }
  }

  // ---------- toast / modal ----------
  let toastTimer;
  function toast(msg) {
    const el = $('#toast'); el.textContent = msg; el.classList.add('show');
    clearTimeout(toastTimer); toastTimer = setTimeout(() => el.classList.remove('show'), 2600);
  }
  function closeModal() { $('#modal-root').innerHTML = ''; }
  function modal(html, onMount) {
    const root = $('#modal-root');
    root.innerHTML = `<div class="modal-backdrop"><div class="modal" role="dialog" aria-modal="true">${html}</div></div>`;
    const bd = $('.modal-backdrop', root);
    bd.addEventListener('click', (e) => { if (e.target === bd) closeModal(); });
    onMount && onMount($('.modal', root));
    const first = $('input', root); first && first.focus();
  }
  function confirmModal({ title, text, okText, danger, typeToConfirm }) {
    return new Promise((resolve) => {
      modal(`<h3>${esc(title)}</h3><p>${esc(text)}</p>
        ${typeToConfirm ? '<div class="field"><div class="input-wrap"><input id="m-type" autocomplete="off" autocapitalize="characters"></div></div>' : ''}
        <div class="btn-row"><button class="btn secondary" id="m-cancel">${t('cancel')}</button>
        <button class="btn ${danger ? 'danger' : ''}" id="m-ok" ${typeToConfirm ? 'disabled' : ''}>${esc(okText || t('confirm'))}</button></div>`, (m) => {
        $('#m-cancel', m).onclick = () => { closeModal(); resolve(false); };
        $('#m-ok', m).onclick = () => { closeModal(); resolve(true); };
        if (typeToConfirm) $('#m-type', m).oninput = (e) => { $('#m-ok', m).disabled = e.target.value.trim().toUpperCase() !== typeToConfirm; };
      });
    });
  }
  // ---------- rendering ----------
  const app = $('#app');
  function render() {
    document.documentElement.lang = prefs.lang;
    if (!S) return storedBlob() ? renderUnlock() : renderSetup();
    if (ui.view === 'item') return renderItem();
    if (ui.view === 'edit') return renderEdit();
    if (!isAdv() && (ui.view === 'generator' || ui.view === 'health')) ui.view = 'list';
    if (ui.view === 'generator') return renderGenerator();
    if (ui.view === 'health') return renderHealth();
    if (ui.view === 'settings') return renderSettings();
    return renderList();
  }
  function go(view, extra = {}) { Object.assign(ui, { view, revealed: false }, extra); render(); window.scrollTo(0, 0); }

  function pwField(id, label, { value = '', autocomplete = 'new-password', meter = false, gen = false, inputmode = '', mono = true } = {}) {
    return `<div class="field"><label for="${id}">${esc(label)}</label>
      <div class="input-wrap"><input id="${id}" type="password" ${mono ? 'class="mono"' : ''} value="${esc(value)}" autocomplete="${autocomplete}" ${inputmode ? `inputmode="${inputmode}"` : ''} autocapitalize="off" autocorrect="off" spellcheck="false">
      <button type="button" class="icon-btn" data-toggle="${id}" aria-label="${t('show')}">${I.eye}</button>
      ${gen ? `<button type="button" class="icon-btn" data-gen="${id}" aria-label="${t('generate')}">${I.refresh}</button>` : ''}
      </div>${meter ? meterHtml(id) : ''}</div>`;
  }
  function bindPwToggles(root = app) {
    $$('[data-toggle]', root).forEach((b) => b.onclick = () => {
      const inp = $(`#${b.dataset.toggle}`); const show = inp.type === 'password';
      inp.type = show ? 'text' : 'password'; b.innerHTML = show ? I.eyeOff : I.eye; b.setAttribute('aria-label', show ? t('hide') : t('show'));
    });
  }
  function busy(btn, on) { btn.disabled = on; btn.innerHTML = on ? `<span class="spinner"></span> ${t('working')}` : btn.dataset.label; }

  function renderSetup() {
    app.innerHTML = `<div class="center"><div class="panel">${LOGO}
      <h1>${t('createTitle')}</h1><p class="lead">${t('createLead')}</p>
      <form class="card" id="f">
        <div class="warnbox">${t('noRecovery')}</div>
        ${pwField('pw1', t('masterPw'), { meter: true })}
        ${pwField('pw2', t('confirmPw'))}
        <div class="field"><label>${t('chooseMode')}</label>${modeChoice()}</div>
        <p class="error" id="err"></p>
        <button class="btn block" id="go" data-label="${t('createBtn')}">${t('createBtn')}</button>
      </form>
      <button class="btn ghost block" id="restore">${t('restoreInstead')}</button>
      ${langPicker()}</div></div>`;
    bindPwToggles(); bindLang(); bindModeChoice(false);
    $('#pw1').oninput = (e) => updateMeter('pw1', e.target.value);
    $('#restore').onclick = () => pickFile('.json,application/json', restoreFromFileFresh);
    $('#f').onsubmit = async (e) => {
      e.preventDefault();
      const p1 = $('#pw1').value, p2 = $('#pw2').value, err = $('#err');
      if (p1.length < 10) return (err.textContent = t('pwTooShort'));
      if (p1 !== p2) return (err.textContent = t('pwMismatch'));
      const btn = $('#go'); busy(btn, true);
      const salt = rand(16);
      const key = await deriveKey(p1, salt, KDF_ITERATIONS);
      S = { key, salt, iterations: KDF_ITERATIONS, data: emptyData() };
      await persist();
      requestPersistentStorage();
      if (!prefs.mode) { prefs.mode = 'simple'; savePrefs(); }
      afterUnlock();
      go('list');
    };
  }

  function modeChoice() {
    const m = prefs.mode || 'simple';
    return `<div class="modes" role="radiogroup">
      <label class="mode ${m === 'simple' ? 'on' : ''}"><input type="radio" name="mode" value="simple" ${m === 'simple' ? 'checked' : ''}><strong>${t('simple')}</strong><span>${t('simpleDesc')}</span></label>
      <label class="mode ${m === 'advanced' ? 'on' : ''}"><input type="radio" name="mode" value="advanced" ${m === 'advanced' ? 'checked' : ''}><strong>${t('advanced')}</strong><span>${t('advancedDesc')}</span></label></div>`;
  }
  function bindModeChoice(rerender) {
    $$('input[name=mode]').forEach((r) => r.onchange = () => {
      prefs.mode = r.value; savePrefs();
      if (rerender) { toast(t('saved')); render(); }
      else $$('.mode').forEach((l) => l.classList.toggle('on', $('input', l).checked));
    });
  }
  function langPicker() {
    return `<div style="text-align:center;margin-top:12px"><select id="lang" aria-label="Language" style="width:auto">
      <option value="en"${prefs.lang === 'en' ? ' selected' : ''}>English</option>
      <option value="da"${prefs.lang === 'da' ? ' selected' : ''}>Dansk</option></select></div>`;
  }
  function bindLang() { const s = $('#lang'); if (s) s.onchange = () => { prefs.lang = s.value; savePrefs(); render(); }; }

  function renderUnlock() {
    app.innerHTML = `<div class="center"><div class="panel">${LOGO}
      <h1>${t('unlockTitle')}</h1><p class="lead">${t('unlockLead')}</p>
      <form class="card" id="f">
        <input type="text" name="username" value="vault" autocomplete="username" hidden>
        ${pwField('pw', t('masterPw'), { autocomplete: 'current-password' })}
        <p class="error" id="err"></p>
        <button class="btn block" id="go" data-label="${t('unlockBtn')}">${t('unlockBtn')}</button>
        ${bio && bio.enabled() ? `<button type="button" class="btn secondary block" id="bio" style="margin-top:10px">${I.finger} ${t('bioUnlock')}</button>` : ''}
      </form>${langPicker()}</div></div>`;
    bindPwToggles(); bindLang();
    const bb = $('#bio');
    if (bb) {
      const viaBio = async () => {
        const secret = await bio.unlock(); if (!secret) return;
        $('#pw').value = secret; $('#f').requestSubmit();
      };
      bb.onclick = viaBio;
      if (!ui.bioTried) { ui.bioTried = true; setTimeout(viaBio, 250); }
    }
    const pw = $('#pw'); pw.focus();
    $('#f').onsubmit = async (e) => {
      e.preventDefault();
      const btn = $('#go'); busy(btn, true); $('#err').textContent = '';
      try {
        const blob = storedBlob();
        if (!validBlob(blob)) throw new Error('corrupt');
        S = await unlockBlob(pw.value, blob);
        afterUnlock();
        go('list');
      } catch (_) {
        busy(btn, false); $('#err').textContent = t('wrongPw'); pw.select();
      }
    };
  }

  function chrome(title, body, { back = false, actions = '', nav = true, fab = false } = {}) {
    app.innerHTML = `<div class="shell">
      <header class="topbar">${back ? `<button class="icon-btn" id="back" aria-label="Back">${I.back}</button>` : ''}
        <h1>${title}</h1>${actions}
        ${!back ? `<button class="icon-btn" id="lockbtn" aria-label="${t('lockNow')}" title="${t('lockNow')}">${I.lock}</button>` : ''}</header>
      <main class="content">${body}</main>
      ${fab ? `<button class="fab" id="fab" aria-label="${t('newItem')}">${I.plus}</button>` : ''}
      ${nav ? `<nav class="bottomnav"><div class="inner">
        <button data-nav="list" class="${['list', 'item', 'edit'].includes(ui.view) ? 'active' : ''}">${I.key}<span>${t('vault')}</span></button>
        ${isAdv() ? `<button data-nav="generator" class="${ui.view === 'generator' ? 'active' : ''}">${I.dice}<span>${t('generator')}</span></button>
        <button data-nav="health" class="${ui.view === 'health' ? 'active' : ''}">${I.shield}<span>${t('health')}</span></button>` : ''}
        <button data-nav="settings" class="${ui.view === 'settings' ? 'active' : ''}">${I.gear}<span>${t('settings')}</span></button>
      </div></nav>` : ''}</div>`;
    $$('[data-nav]').forEach((b) => b.onclick = () => go(b.dataset.nav));
    const lb = $('#lockbtn'); if (lb) lb.onclick = lock;
  }

  // ---------- item types ----------
  // kind: text | secret | url | textarea | totp | email | tel | folder
  const TYPES = {
    login: { icon: 'key', fields: [
      { k: 'username', kind: 'text', label: 'username' },
      { k: 'password', kind: 'secret', label: 'password', gen: true, meter: true, mono: true },
      { k: 'url', kind: 'url', label: 'website' },
      { k: 'totp', kind: 'totp', label: 'totpSecret', adv: true },
    ] },
    note: { icon: 'note', fields: [] },
    card: { icon: 'card', adv: true, fields: [
      { k: 'cardholder', kind: 'text', label: 'cardholder' },
      { k: 'number', kind: 'secret', label: 'cardNumber', mono: true, inputmode: 'numeric' },
      { k: 'expiry', kind: 'text', label: 'expiry', inputmode: 'numeric', ph: '08/29' },
      { k: 'cvc', kind: 'secret', label: 'cvc', mono: true, inputmode: 'numeric' },
      { k: 'pin', kind: 'secret', label: 'pin', mono: true, inputmode: 'numeric' },
    ] },
    identity: { icon: 'user', adv: true, fields: [
      { k: 'fullName', kind: 'text', label: 'fullName' },
      { k: 'email', kind: 'email', label: 'email' },
      { k: 'phone', kind: 'tel', label: 'phone' },
      { k: 'address', kind: 'textarea', label: 'address' },
      { k: 'birthday', kind: 'text', label: 'birthday' },
      { k: 'idNumber', kind: 'secret', label: 'idNumber', mono: true },
    ] },
  };
  const isAdv = () => prefs.mode === 'advanced';
  const typeLabel = (type) => t({ login: 'login', note: 'note', card: 'card', identity: 'identity' }[type] || 'login');
  function subtitle(it) {
    if (it.type === 'note') return t('note');
    if (it.type === 'card') return it.number ? `•••• ${String(it.number).replace(/\s/g, '').slice(-4)}` : t('card');
    if (it.type === 'identity') return it.fullName || it.email || t('identity');
    return it.username || hostOf(it.url);
  }

  // ---------- TOTP (RFC 6238) ----------
  function parseTotp(input) {
    if (!input) return null;
    let secret = input.trim(), digits = 6, period = 30, algo = 'SHA-1';
    if (/^otpauth:\/\//i.test(secret)) {
      try {
        const u = new URL(secret);
        secret = u.searchParams.get('secret') || '';
        digits = parseInt(u.searchParams.get('digits') || '6', 10);
        period = parseInt(u.searchParams.get('period') || '30', 10);
        const a = (u.searchParams.get('algorithm') || 'SHA1').toUpperCase();
        algo = a === 'SHA256' ? 'SHA-256' : a === 'SHA512' ? 'SHA-512' : 'SHA-1';
      } catch (_) { return null; }
    }
    secret = secret.replace(/[\s-]/g, '').toUpperCase().replace(/=+$/, '');
    if (!/^[A-Z2-7]{8,}$/.test(secret) || ![6, 7, 8].includes(digits) || !(period >= 10 && period <= 120)) return null;
    const bytes = []; let bits = 0, val = 0;
    for (const c of secret) { val = (val << 5) | 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c); bits += 5; if (bits >= 8) { bytes.push((val >>> (bits - 8)) & 255); bits -= 8; } }
    return { key: new Uint8Array(bytes), digits, period, algo };
  }
  async function totpCode(cfg, now = Date.now()) {
    const counter = Math.floor(now / 1000 / cfg.period);
    const msg = new ArrayBuffer(8); const dv = new DataView(msg);
    dv.setUint32(0, Math.floor(counter / 0x100000000)); dv.setUint32(4, counter >>> 0);
    const k = await crypto.subtle.importKey('raw', cfg.key, { name: 'HMAC', hash: cfg.algo }, false, ['sign']);
    const h = new Uint8Array(await crypto.subtle.sign('HMAC', k, msg));
    const o = h[h.length - 1] & 15;
    const bin = ((h[o] & 127) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
    return String(bin % 10 ** cfg.digits).padStart(cfg.digits, '0');
  }
  let totpTimer = null;

  // ---------- list ----------
  function folders() { return [...new Set(S.data.items.map((i) => i.folder).filter(Boolean))].sort((a, b) => a.localeCompare(b)); }
  function filteredItems() {
    const q = ui.query.trim().toLowerCase();
    const adv = isAdv();
    return S.data.items
      .filter((it) => !adv || ui.filter === 'all' || (ui.filter === 'fav' ? it.favorite : it.type === ui.filter))
      .filter((it) => !adv || !ui.folder || it.folder === ui.folder)
      .filter((it) => !q || [it.title, it.username, it.url, it.email, it.fullName, it.cardholder, it.folder].join(' ').toLowerCase().includes(q))
      .sort((a, b) => (b.favorite - a.favorite) || a.title.localeCompare(b.title, prefs.lang, { sensitivity: 'base' }));
  }
  function backupOverdue() {
    const d = S.data; if (!d.items.length) return false;
    const days = d.settings.backupDays ?? 14;
    if (!days) return false;
    // A working sync file is an up-to-date encrypted copy, so no reminder is needed.
    if (sync.last && !sync.error) return false;
    const ref = d.lastBackup || d.created || 0;
    return Date.now() - ref > days * 864e5;
  }
  function renderList() {
    const adv = isAdv();
    const chips = [['all', t('all')], ['login', t('logins')], ['note', t('notes')], ['card', t('cards')], ['identity', t('identities')], ['fav', t('favorites')]];
    const fl = folders();
    chrome(t('vault'), `
      ${syncBannerHtml()}
      ${breachedItems().length ? `<button class="warnbox danger-box" id="breach" style="width:100%;text-align:left;border:0">${esc(t('breachBanner', breachedItems().length))}</button>` : ''}
      ${backupOverdue() ? `<button class="warnbox" id="bk" style="width:100%;text-align:left;border:0">${t('backupReminder')}</button>` : ''}
      <label class="search">${I.search}<span class="sr-only">${t('search')}</span><input id="q" type="search" placeholder="${t('search')}" value="${esc(ui.query)}" autocomplete="off"></label>
      ${adv ? `<div class="chips">${chips.map(([k, l]) => `<button class="chip ${ui.filter === k ? 'active' : ''}" data-f="${k}">${l}</button>`).join('')}</div>
      ${fl.length ? `<select id="folder" style="margin-bottom:12px" aria-label="${t('folder')}"><option value="">${t('allFolders')}</option>${fl.map((f) => `<option${ui.folder === f ? ' selected' : ''}>${esc(f)}</option>`).join('')}</select>` : ''}` : ''}
      <div id="items"></div>`, { fab: true });
    const bk = $('#bk'); if (bk) bk.onclick = exportBackup;
    const br = $('#breach'); if (br) br.onclick = () => { if (!isAdv()) { prefs.mode = 'advanced'; savePrefs(); } go('health'); };
    bindSyncBanner();
    $('#fab').onclick = () => adv ? newItemChooser() : go('edit', { itemId: null, newType: 'login' });
    $$('[data-f]').forEach((b) => b.onclick = () => { ui.filter = b.dataset.f; renderList(); });
    const fs = $('#folder'); if (fs) fs.onchange = () => { ui.folder = fs.value; drawItems(); };
    if (ui.folder && !fl.includes(ui.folder)) ui.folder = '';
    const q = $('#q');
    q.oninput = () => { ui.query = q.value; drawItems(); };
    drawItems();
  }
  function drawItems() {
    const list = filteredItems(); const box = $('#items');
    if (!S.data.items.length) { box.innerHTML = `<div class="empty">${I.key}<h3>${t('emptyTitle')}</h3><p>${t('emptyText')}</p></div>`; return; }
    if (!list.length) { box.innerHTML = `<div class="empty"><p>${t('noResults')}</p></div>`; return; }
    box.innerHTML = `<div class="list">${list.map((it) => `
      <div class="row" data-id="${esc(it.id)}" tabindex="0" role="button">
        ${avatar(it)}
        <div class="meta"><div class="title">${esc(it.title)}${it.favorite ? ' <span aria-hidden="true" style="color:#f59e0b">★</span>' : ''}</div>
        <div class="sub">${esc(subtitle(it))}</div></div>
        ${it.type === 'login' && it.username ? `<button class="icon-btn" data-cu="${esc(it.id)}" aria-label="${t('copy')} ${t('username')}" title="${t('copy')} ${t('username')}">${I.user}</button>` : ''}
        ${it.type === 'login' && it.password ? `<button class="icon-btn" data-cp="${esc(it.id)}" aria-label="${t('copy')} ${t('password')}" title="${t('copy')} ${t('password')}">${I.key}</button>` : ''}
      </div>`).join('')}</div>`;
    const byId = (id) => S.data.items.find((x) => x.id === id);
    $$('.row', box).forEach((r) => {
      const open = () => go('item', { itemId: r.dataset.id });
      r.onclick = open; r.onkeydown = (e) => { if (e.key === 'Enter') open(); };
    });
    $$('[data-cu]', box).forEach((b) => b.onclick = (e) => { e.stopPropagation(); copyText(byId(b.dataset.cu).username); });
    $$('[data-cp]', box).forEach((b) => b.onclick = (e) => { e.stopPropagation(); copyText(byId(b.dataset.cp).password); });
  }

  function newItemChooser() {
    modal(`<h3>${t('newItem')}</h3><div style="height:8px"></div>
      ${Object.entries(TYPES).map(([k, v]) => `<button class="linkrow" data-new="${k}">${I[v.icon]}<span>${typeLabel(k)}</span></button>`).join('')}`, (m) => {
      $$('[data-new]', m).forEach((b) => b.onclick = () => { closeModal(); go('edit', { itemId: null, newType: b.dataset.new }); });
    });
  }

  // ---------- item detail ----------
  function renderItem() {
    clearInterval(totpTimer);
    const it = S.data.items.find((x) => x.id === ui.itemId);
    if (!it) return go('list');
    const adv = isAdv();
    const def = TYPES[it.type] || TYPES.login;
    const rev = ui.revealed instanceof Set ? ui.revealed : (ui.revealed = new Set());
    const rows = [];
    for (const f of def.fields) {
      const v = it[f.k];
      if (!v) continue;
      if (f.kind === 'totp') {
        if (!adv) continue;
        rows.push(`<div class="kv"><div class="grow"><div class="k">${t('totp')}</div><div class="v mono totp" id="totp">······</div></div>
          <svg class="ring" viewBox="0 0 36 36" aria-hidden="true"><circle cx="18" cy="18" r="15" fill="none" stroke="var(--line)" stroke-width="4"/><circle id="ring" cx="18" cy="18" r="15" fill="none" stroke="var(--accent)" stroke-width="4" stroke-dasharray="94.25" stroke-linecap="round" transform="rotate(-90 18 18)"/></svg>
          <button class="icon-btn" id="copytotp" aria-label="${t('copy')}">${I.copy}</button></div>`);
        continue;
      }
      const secret = f.kind === 'secret';
      const shown = !secret || rev.has(f.k);
      const href = f.kind === 'url' ? safeHref(v) : null;
      rows.push(`<div class="kv"><div class="grow"><div class="k">${t(f.label === 'totpSecret' ? 'totp' : f.label)}</div>
        <div class="v ${f.mono ? 'mono' : ''} ${f.kind === 'textarea' ? 'notes-v' : ''}">${shown ? esc(v) : '••••••••••••'}</div></div>
        ${secret ? `<button class="icon-btn" data-rev="${f.k}" aria-label="${shown ? t('hide') : t('show')}">${shown ? I.eyeOff : I.eye}</button>` : ''}
        ${href ? `<a class="icon-btn" href="${esc(href)}" target="_blank" rel="noopener noreferrer" aria-label="${t('open')}">${I.link}</a>` : ''}
        <button class="icon-btn" data-copy="${f.k}" aria-label="${t('copy')}">${I.copy}</button></div>`);
    }
    if (it.notes) rows.push(`<div class="kv"><div class="grow"><div class="k">${t('notesField')}</div><div class="v notes-v">${esc(it.notes)}</div></div>
      <button class="icon-btn" data-copy="notes" aria-label="${t('copy')}">${I.copy}</button></div>`);
    const hist = adv && Array.isArray(it.history) && it.history.length ? it.history : null;
    const sub = [typeLabel(it.type), adv && it.folder ? it.folder : ''].filter(Boolean).join(' · ');
    chrome('', `
      <div class="detail-head">${avatar(it, true)}<div><h2>${esc(it.title)}</h2><div class="sub">${esc(it.type === 'login' && it.url ? hostOf(it.url) : sub)}</div></div></div>
      ${rows.length ? `<div class="card">${rows.join('')}</div>` : ''}
      ${it.type === 'login' && it.password ? `<div class="card"><div class="k" style="font-size:12px;font-weight:600;color:var(--muted)">${t('password').toUpperCase()}</div>${meterHtml('det')}
        ${isReused(it) ? `<p class="hint" style="color:var(--warn)">⚠ ${t('reused')}</p>` : ''}</div>` : ''}
      ${adv && it.files && it.files.length ? `<div class="card"><div class="k" style="font-size:12px;font-weight:600;color:var(--muted);text-transform:uppercase">${t('attachments')}</div>
        ${it.files.map((f, i) => `<div class="kv"><span style="color:var(--muted)">${I.clip}</span><div class="grow"><div class="v">${esc(f.name)}</div><div class="hint" style="margin:0">${fmtSize(f.size || 0)}</div></div>
          <button class="icon-btn" data-file="${i}" aria-label="${t('download')}">${I.download}</button></div>`).join('')}</div>` : ''}
      ${hist ? `<details class="card"><summary>${t('pwHistory')} (${hist.length})</summary>${hist.map((h, i) => `<div class="kv"><div class="grow"><div class="v mono">${esc(h.pw)}</div><div class="hint" style="margin:0">${new Date(h.date).toLocaleDateString(locale())}</div></div><button class="icon-btn" data-hist="${i}" aria-label="${t('copy')}">${I.copy}</button></div>`).join('')}</details>` : ''}
      <div class="btn-row"><button class="btn secondary" id="edit">${I.edit} ${t('edit')}</button><button class="btn danger" id="del">${I.trash} ${t('delete')}</button></div>
      <p class="small-meta">${t('updated')}: ${new Date(it.updated).toLocaleString(locale())}</p>`,
    { back: true, actions: `<button class="icon-btn" id="fav" aria-label="${it.favorite ? t('unfavorite') : t('favorite')}">${it.favorite ? I.starFill : I.star}</button>` });
    if (it.type === 'login' && it.password) updateMeter('det', it.password);
    $('#back').onclick = () => go('list');
    $$('[data-copy]').forEach((b) => b.onclick = () => copyText(it[b.dataset.copy]));
    $$('[data-rev]').forEach((b) => b.onclick = () => { const k = b.dataset.rev; rev.has(k) ? rev.delete(k) : rev.add(k); renderItem(); });
    $$('[data-hist]').forEach((b) => b.onclick = () => copyText(hist[+b.dataset.hist].pw));
    $$('[data-file]').forEach((b) => b.onclick = () => downloadAttachment(it.files[+b.dataset.file]));
    $('#edit').onclick = () => go('edit', { itemId: it.id });
    $('#fav').onclick = async () => { it.favorite = !it.favorite; it.updated = Date.now(); await persist(); renderItem(); };
    $('#del').onclick = async () => {
      if (!(await confirmModal({ title: t('deleteQ'), text: t('deleteText'), okText: t('delete'), danger: true }))) return;
      S.data.items = S.data.items.filter((x) => x.id !== it.id);
      (S.data.deleted ||= {})[it.id] = Date.now();
      await persist(); toast(t('deleted')); go('list');
    };
    const cfg = adv && it.totp ? parseTotp(it.totp) : null;
    if (cfg) {
      let current = '';
      const tick = async () => {
        const el = $('#totp'); if (!el || !S) return clearInterval(totpTimer);
        current = await totpCode(cfg);
        el.textContent = current.length === 6 ? `${current.slice(0, 3)} ${current.slice(3)}` : current;
        const left = cfg.period - (Math.floor(Date.now() / 1000) % cfg.period);
        $('#ring').style.strokeDashoffset = String(94.25 * (1 - left / cfg.period));
      };
      tick(); totpTimer = setInterval(tick, 1000);
      $('#copytotp').onclick = () => copyText(current);
    } else if ($('#totp')) $('#totp').textContent = t('totpBad');
  }
  const locale = () => (prefs.lang === 'da' ? 'da-DK' : undefined);
  function isReused(it) { return it.password && S.data.items.some((x) => x !== it && x.type === 'login' && x.password === it.password); }

  // ---------- item edit ----------
  function renderEdit() {
    clearInterval(totpTimer);
    const existing = S.data.items.find((x) => x.id === ui.itemId);
    const type = existing ? existing.type : (ui.newType || 'login');
    const def = TYPES[type] || TYPES.login;
    const it = existing || { type };
    const adv = isAdv();
    const fieldHtml = (f) => {
      if (f.adv && !adv) return '';
      const v = it[f.k] || '';
      const id = `f-${f.k}`;
      if (f.kind === 'secret') return pwField(id, t(f.label), { value: v, autocomplete: 'off', meter: f.meter, gen: f.gen, inputmode: f.inputmode, mono: f.mono });
      if (f.kind === 'textarea') return `<div class="field"><label for="${id}">${t(f.label)}</label><div class="input-wrap"><textarea id="${id}" style="min-height:80px">${esc(v)}</textarea></div></div>`;
      const inputType = f.kind === 'email' ? 'email' : f.kind === 'tel' ? 'tel' : 'text';
      const extra = f.kind === 'url' ? 'inputmode="url" placeholder="example.com"' : f.inputmode ? `inputmode="${f.inputmode}"` : '';
      return `<div class="field"><label for="${id}">${t(f.label)}</label><div class="input-wrap"><input id="${id}" type="${inputType}" value="${esc(v)}" ${extra} ${f.ph ? `placeholder="${esc(f.ph)}"` : ''} autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false" ${f.mono || f.kind === 'totp' ? 'class="mono"' : ''}></div>
        ${f.kind === 'totp' ? `<p class="hint">${t('totpHint')}</p>` : ''}</div>`;
    };
    chrome(existing ? t('edit') : typeLabel(type), `
      <form class="card" id="f" novalidate>
        <div class="field"><label for="title">${t('title')}</label><div class="input-wrap"><input id="title" value="${esc(it.title || '')}" placeholder="${type === 'login' ? t('titlePh') : ''}" autocomplete="off"></div></div>
        ${def.fields.map(fieldHtml).join('')}
        <div class="field"><label for="notes">${t('notesField')}</label><div class="input-wrap"><textarea id="notes" ${type === 'note' ? 'style="min-height:220px"' : ''}>${esc(it.notes || '')}</textarea></div></div>
        ${adv ? `<div class="field"><label for="folder">${t('folder')}</label><div class="input-wrap"><input id="folder" list="folderlist" value="${esc(it.folder || '')}" placeholder="${t('folderPh')}" autocomplete="off"></div>
          <datalist id="folderlist">${folders().map((f) => `<option value="${esc(f)}">`).join('')}</datalist></div>
        <div class="field"><label>${t('attachments')}</label><div id="files"></div>
          <button type="button" class="btn secondary" id="addfile">${I.clip} ${t('addFile')}</button></div>` : ''}
        <p class="error" id="err"></p>
        <div class="btn-row"><button type="button" class="btn secondary" id="cancel">${t('cancel')}</button><button class="btn" id="save">${t('save')}</button></div>
      </form>`, { back: true, nav: false });
    bindPwToggles();
    const back = () => existing ? go('item', { itemId: existing.id }) : go('list');
    $('#back').onclick = back; $('#cancel').onclick = back;
    const pw = $('#f-password');
    if (pw) {
      pw.oninput = () => updateMeter('f-password', pw.value); updateMeter('f-password', pw.value);
      $('[data-gen]').onclick = () => { pw.value = generatePassword(genOpts); pw.type = 'text'; updateMeter('f-password', pw.value); };
    }
    const draftFiles = (it.files || []).slice();
    const drawFiles = () => {
      const box = $('#files'); if (!box) return;
      box.innerHTML = draftFiles.map((f, i) => `<div class="kv"><span style="color:var(--muted)">${I.clip}</span><div class="grow"><div class="v">${esc(f.name)}</div><div class="hint" style="margin:0">${fmtSize(f.size || 0)}</div></div>
        <button type="button" class="icon-btn" data-rmfile="${i}" aria-label="${t('delete')}">${I.trash}</button></div>`).join('');
      $$('[data-rmfile]', box).forEach((b) => b.onclick = () => { draftFiles.splice(+b.dataset.rmfile, 1); drawFiles(); });
    };
    drawFiles();
    const af = $('#addfile');
    if (af) af.onclick = () => {
      const inp = document.createElement('input'); inp.type = 'file';
      inp.onchange = async () => {
        const file = inp.files[0]; if (!file) return;
        if (file.size > MAX_FILE) { $('#err').textContent = t('fileTooBig', fmtSize(MAX_FILE)); return; }
        const others = totalAttachmentBytes() - (it.files || []).reduce((n, f) => n + (f.size || 0), 0);
        if (others + draftFiles.reduce((n, f) => n + f.size, 0) + file.size > MAX_TOTAL) { $('#err').textContent = t('filesFull', fmtSize(MAX_TOTAL)); return; }
        draftFiles.push({ id: uid(), name: file.name, type: file.type, size: file.size, data: await readFileB64(file) });
        $('#err').textContent = ''; drawFiles();
      };
      inp.click();
    };
    if (!existing) $('#title').focus();
    $('#f').onsubmit = async (e) => {
      e.preventDefault();
      const title = $('#title').value.trim();
      if (!title) { $('#err').textContent = t('titleRequired'); return; }
      const totpEl = $('#f-totp');
      if (totpEl && totpEl.value.trim() && !parseTotp(totpEl.value)) { $('#err').textContent = t('totpBad'); return; }
      const now = Date.now();
      const rec = existing || { id: uid(), type, created: now, favorite: false };
      rec.title = title;
      rec.notes = $('#notes').value;
      for (const f of def.fields) {
        const el = $(`#f-${f.k}`); if (!el) continue;
        const val = f.kind === 'secret' || f.kind === 'textarea' ? el.value : el.value.trim();
        if (f.k === 'password' && existing && existing.password && existing.password !== val) {
          rec.history = [{ pw: existing.password, date: existing.updated || now }, ...(existing.history || [])].slice(0, 10);
        }
        rec[f.k] = val;
      }
      const fe = $('#folder'); if (fe) rec.folder = fe.value.trim();
      if ($('#files')) rec.files = draftFiles;
      rec.updated = now;
      if (!existing) S.data.items.push(rec);
      await persist(); toast(t('saved')); go('item', { itemId: rec.id });
    };
  }

  // ---------- password health ----------
  async function sha1Hex(s) { const h = await crypto.subtle.digest('SHA-1', enc.encode(s)); return Array.from(new Uint8Array(h), (b) => b.toString(16).padStart(2, '0')).join('').toUpperCase(); }
  async function checkBreaches(logins) {
    const cache = new Map(); const found = {};
    for (const it of logins) {
      const h = await sha1Hex(it.password); const pre = h.slice(0, 5), suf = h.slice(5);
      if (!cache.has(pre)) {
        const r = await fetch(`https://api.pwnedpasswords.com/range/${pre}`, { headers: { 'Add-Padding': 'true' }, referrerPolicy: 'no-referrer', credentials: 'omit' });
        if (!r.ok) throw new Error('hibp');
        cache.set(pre, await r.text());
      }
      const line = cache.get(pre).split('\n').find((l) => l.startsWith(suf));
      const n = line ? parseInt(line.split(':')[1], 10) : 0;
      if (n > 0) found[it.id] = n;
    }
    return found;
  }
  function renderHealth() {
    const logins = S.data.items.filter((i) => i.type === 'login' && i.password);
    const counts = new Map(); logins.forEach((i) => counts.set(i.password, (counts.get(i.password) || 0) + 1));
    const weak = logins.filter((i) => strength(i.password) <= 1);
    const reused = logins.filter((i) => counts.get(i.password) > 1);
    const old = logins.filter((i) => Date.now() - (i.updated || 0) > 365 * 864e5);
    if (!ui.breaches && S.data.breach && S.data.breach.checked) ui.breaches = Object.fromEntries(breachedItems().map((i) => [i.id, 1]));
    const breached = ui.breaches ? logins.filter((i) => ui.breaches[i.id]) : [];
    const bad = new Set([...weak, ...reused, ...breached].map((i) => i.id));
    const score = logins.length ? Math.round(100 * (logins.length - bad.size) / logins.length) : 100;
    const group = (title, list, color) => `<div class="section-title">${title} <span style="color:${color}">(${list.length})</span></div>
      ${list.length ? `<div class="list">${list.map((it) => `<div class="row" data-id="${esc(it.id)}" role="button" tabindex="0">${avatar(it)}<div class="meta"><div class="title">${esc(it.title)}</div><div class="sub">${esc(it.username || hostOf(it.url))}</div></div></div>`).join('')}</div>`
        : `<div class="card hint" style="margin:0">${t('healthGood')}</div>`}`;
    chrome(t('healthTitle'), `
      <div class="card" style="display:flex;align-items:center;gap:16px">
        <div class="score" style="--p:${score};--c:${score >= 80 ? 'var(--ok)' : score >= 50 ? 'var(--warn)' : 'var(--danger)'}"><span>${score}</span></div>
        <div><div style="font-weight:600">${t('healthScore')}</div><div class="hint" style="margin:0">${t('items', logins.length)}</div></div></div>
      <div class="card"><button class="btn secondary block" id="hibp">${t('checkBreaches')}</button><p class="hint">${t('checkBreachesDesc')}</p><p class="hint" id="hibp-res">${ui.breaches ? esc(t('breachDone', breached.length)) : ''}</p></div>
      ${ui.breaches ? group(t('breached'), breached, 'var(--danger)') : ''}
      ${group(t('weak'), weak, 'var(--danger)')}
      ${group(t('reused'), reused, 'var(--warn)')}
      ${group(t('old'), old, 'var(--muted)')}`);
    $$('.row').forEach((r) => { const open = () => go('item', { itemId: r.dataset.id }); r.onclick = open; r.onkeydown = (e) => { if (e.key === 'Enter') open(); }; });
    $('#hibp').onclick = async (e) => {
      const b = e.currentTarget; b.dataset.label = b.textContent; busy(b, true);
      try {
        ui.breaches = await checkBreaches(logins);
        const ids = {}; for (const it of logins) if (ui.breaches[it.id]) ids[it.id] = it.updated || 0;
        S.data.breach = { checked: Date.now(), ids }; await persist();
        renderHealth();
      }
      catch (_) { busy(b, false); $('#hibp-res').textContent = t('breachFail'); }
    };
  }

  function renderGenerator() {
    if (!ui.gen) ui.gen = generatePassword(genOpts);
    const sw = (k) => `<label class="opt"><span>${t(k)}</span><span class="switch"><input type="checkbox" data-o="${k}" ${genOpts[k] ? 'checked' : ''}><span></span></span></label>`;
    chrome(t('generator'), `
      <div class="card"><div class="gen-out" id="out"></div>${meterHtml('g')}
        <div class="btn-row" style="margin-top:12px"><button class="btn secondary" id="regen">${I.refresh} ${t('generate')}</button><button class="btn" id="copy">${I.copy} ${t('copy')}</button></div></div>
      <div class="card">
        <div class="opt" style="display:block"><div style="display:flex;justify-content:space-between"><span>${t('length')}</span><strong id="lenv">${genOpts.length}</strong></div>
        <input type="range" id="len" min="8" max="64" value="${genOpts.length}" aria-label="${t('length')}"></div>
        ${sw('upper')}${sw('lower')}${sw('digits')}${sw('symbols')}${sw('avoidAmbiguous')}
      </div>`);
    const draw = () => {
      $('#out').innerHTML = [...ui.gen].map((c) => /\d/.test(c) ? `<span class="d">${esc(c)}</span>` : /[^a-zA-Z]/.test(c) ? `<span class="s">${esc(c)}</span>` : esc(c)).join('');
      updateMeter('g', ui.gen);
    };
    const regen = () => { ui.gen = generatePassword(genOpts); prefs.gen = genOpts; savePrefs(); draw(); };
    draw();
    $('#regen').onclick = regen;
    $('#copy').onclick = () => copyText(ui.gen);
    $('#len').oninput = (e) => { genOpts.length = +e.target.value; $('#lenv').textContent = genOpts.length; regen(); };
    $$('[data-o]').forEach((c) => c.onchange = () => {
      genOpts[c.dataset.o] = c.checked;
      if (!['upper', 'lower', 'digits', 'symbols'].some((k) => genOpts[k])) { genOpts.lower = true; $('[data-o="lower"]').checked = true; }
      regen();
    });
  }

  // ---------- install prompt ----------
  let deferredInstall = null;
  addEventListener('beforeinstallprompt', (e) => { e.preventDefault(); deferredInstall = e; if (S && ui.view === 'settings') render(); });
  const isStandalone = () => matchMedia('(display-mode: standalone)').matches || navigator.standalone === true;
  const isIos = () => /iphone|ipad|ipod/i.test(navigator.userAgent) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);

  function renderSettings() {
    const st = S.data.settings;
    const lb = S.data.lastBackup ? new Date(S.data.lastBackup).toLocaleDateString(prefs.lang === 'da' ? 'da-DK' : undefined) : t('never');
    const showInstall = !isStandalone() && (deferredInstall || isIos());
    chrome(t('settings'), `
      ${showInstall ? `<div class="section-title">${t('install')}</div><div class="card">
        <div class="setting"><span style="color:var(--accent)">${I.phone}</span><div class="grow"><div>${t('installDesc')}</div>${isIos() && !deferredInstall ? `<div class="desc">${t('installIos')}</div>` : ''}</div>
        ${deferredInstall ? `<button class="btn" id="install">${t('install')}</button>` : ''}</div></div>` : ''}
      ${NATIVE ? autofillCard() : ''}
      <div id="sync-card"></div>
      ${!NATIVE && !EXT && !/android|iphone|ipad|ipod/i.test(navigator.userAgent) && !isIos() ? `<div class="section-title">${t('extTitle')}</div><div class="card">
        <div class="setting"><span style="color:var(--accent)">${I.globe}</span><div class="grow"><div class="desc">${t('extDesc')}</div></div>
        <a class="btn" href="${EXT_URL}" rel="noopener">${t('download')}</a></div></div>` : ''}
      ${!NATIVE && /android/i.test(navigator.userAgent) ? `<div class="section-title">${t('androidApp')}</div><div class="card">
        <div class="setting"><span style="color:var(--accent)">${I.phone}</span><div class="grow">${t('androidAppDesc')}</div>
        <a class="btn" href="${APK_URL}" rel="noopener">${t('download')}</a></div></div>` : ''}
      <div class="section-title">${t('mode')}</div>
      <div class="card">${modeChoice()}</div>
      <div class="section-title">${t('security')}</div>
      <div class="card">
        <div class="setting"><div class="grow"><div>${t('autoLock')}</div><div class="desc">${t('autoLockDesc')}</div></div>
          <select id="al">${[1, 2, 5, 10, 15, 30].map((m) => `<option value="${m}"${st.autoLockMin === m ? ' selected' : ''}>${m} ${t('min')}</option>`).join('')}</select></div>
        ${bio && bio.available() ? `<label class="setting"><span style="color:var(--muted)">${I.finger}</span><div class="grow"><div>${t('bioTitle')}</div><div class="desc">${t('bioDesc')}</div></div>
          <span class="switch"><input type="checkbox" id="bio-t" ${bio.enabled() ? 'checked' : ''}><span></span></span></label>` : ''}
        ${isAdv() ? `<label class="setting"><span style="color:var(--muted)">${I.shield}</span><div class="grow"><div>${t('breachAlerts')}</div><div class="desc">${t('breachAlertsDesc')}</div></div>
          <span class="switch"><input type="checkbox" id="ba-t" ${st.breachAlerts ? 'checked' : ''}><span></span></span></label>` : ''}
        <button class="linkrow" id="chpw">${I.key}<span>${t('changePw')}</span></button>
        <button class="linkrow" id="es">${I.note}<span class="grow">${t('esMenu')}<div class="desc" style="color:var(--muted);font-size:13px">${t('esMenuDesc')}</div></span></button>
        <button class="linkrow" id="lk">${I.lock}<span>${t('lockNow')}</span></button>
      </div>
      <div class="section-title">${t('backup')}</div>
      <div class="card">
        <button class="linkrow" id="exp">${I.download}<span class="grow">${t('exportBackup')}<div class="desc" style="color:var(--muted);font-size:13px">${t('lastBackup')}: ${esc(lb)}</div></span></button>
        <p class="hint" style="margin:0 0 8px">${t('exportDesc')}</p>
        <div class="setting"><div class="grow"><div>${t('backupRemind')}</div><div class="desc">${t('backupRemindDesc')}</div></div>
          <select id="bd">${[7, 14, 30, 0].map((d) => `<option value="${d}"${(st.backupDays ?? 14) === d ? ' selected' : ''}>${d ? t('days', d) : t('never2')}</option>`).join('')}</select></div>
        <button class="linkrow" id="imp">${I.upload}<span>${t('importBackup')}</span></button>
        <button class="linkrow" id="csv">${I.upload}<span class="grow">${t('importCsv')}<div class="desc" style="color:var(--muted);font-size:13px">${t('importCsvDesc')}</div></span></button>
      </div>
      <div class="section-title">${t('language')}</div>
      <div class="card"><div class="setting"><span style="color:var(--muted)">${I.globe}</span><div class="grow">${t('language')}${prefs.lang === 'da' ? ' / Language' : ' / Sprog'}</div>
        <select id="lang"><option value="en"${prefs.lang === 'en' ? ' selected' : ''}>English</option><option value="da"${prefs.lang === 'da' ? ' selected' : ''}>Dansk</option></select></div></div>
      <div class="section-title">${t('about')}</div>
      <div class="card"><p style="margin:0 0 8px">${t('aboutText')}</p><p class="hint" style="margin:0">${t('items', S.data.items.length)}</p>
        <button class="linkrow danger" id="wipe">${I.trash}<span>${t('deleteVault')}</span></button></div>`);
    bindLang(); bindModeChoice(true);
    const af = $('#autofill'); if (af) af.onclick = () => NATIVE.openAutofillSettings();
    const ib = $('#install'); if (ib) ib.onclick = async () => { deferredInstall.prompt(); await deferredInstall.userChoice; deferredInstall = null; render(); };
    $('#al').onchange = async (e) => { st.autoLockMin = +e.target.value; await persist(); toast(t('saved')); };
    $('#bd').onchange = async (e) => { st.backupDays = +e.target.value; await persist(); toast(t('saved')); };
    $('#es').onclick = emergencySheet;
    const bt = $('#bio-t'); if (bt) bt.onchange = async () => { if (bt.checked) await enableBiometric(); else { bio.disable(); toast(t('bioOff')); render(); } };
    const ba = $('#ba-t'); if (ba) ba.onchange = async () => { st.breachAlerts = ba.checked; await persist(); toast(t('saved')); if (ba.checked) maybeAutoBreachCheck(); };
    syncCardHtml().then((html) => { const c = $('#sync-card'); if (c) { c.innerHTML = html; bindSyncCard(); } });
    $('#lk').onclick = lock;
    $('#chpw').onclick = changeMasterPassword;
    $('#exp').onclick = exportBackup;
    $('#imp').onclick = () => pickFile('.json,application/json', restoreIntoOpenVault);
    $('#csv').onclick = () => pickFile('.csv,text/csv', importCsv);
    $('#wipe').onclick = async () => {
      const word = prefs.lang === 'da' ? 'SLET' : 'DELETE';
      if (!(await confirmModal({ title: t('deleteVaultQ'), text: t('deleteVaultText'), okText: t('delete'), danger: true, typeToConfirm: word }))) return;
      localStorage.removeItem(STORE_KEY); if (NATIVE) NATIVE.vaultUpdated(''); if (bio) bio.disable();
      if (EXT) { try { EXT.storage.local.remove('vault'); } catch (_) {} }
      S = null; render();
    };
  }

  function autofillCard() {
    let on = false; try { on = NATIVE.isAutofillEnabled(); } catch (_) {}
    return `<div class="section-title">${t('autofill')}</div><div class="card">
      <div class="setting"><span style="color:${on ? 'var(--ok)' : 'var(--muted)'}">${I.key}</span>
        <div class="grow"><div>${on ? t('autofillOn') : t('autofillOff')}</div><div class="desc">${t('autofillDesc')}</div></div>
        ${on ? '' : `<button class="btn" id="autofill">${t('autofillBtn')}</button>`}</div>
      <p class="hint" style="margin:0 0 6px">${t('autofillChrome')}</p></div>`;
  }

  function changeMasterPassword() {
    modal(`<h3>${t('changePw')}</h3><form id="m-f">
      ${pwField('cp0', t('currentPw'), { autocomplete: 'current-password' })}
      ${pwField('cp1', t('newPw'), { meter: true })}
      ${pwField('cp2', t('repeatNewPw'))}
      <p class="error" id="m-err"></p>
      <div class="btn-row"><button type="button" class="btn secondary" id="m-cancel">${t('cancel')}</button><button class="btn" id="m-ok" data-label="${t('save')}">${t('save')}</button></div></form>`, (m) => {
      bindPwToggles(m);
      $('#cp1', m).oninput = (e) => updateMeter('cp1', e.target.value);
      $('#m-cancel', m).onclick = closeModal;
      $('#m-f', m).onsubmit = async (e) => {
        e.preventDefault();
        const err = $('#m-err', m), p0 = $('#cp0', m).value, p1 = $('#cp1', m).value, p2 = $('#cp2', m).value;
        if (p1.length < 10) return (err.textContent = t('pwTooShort'));
        if (p1 !== p2) return (err.textContent = t('pwMismatch'));
        const btn = $('#m-ok', m); busy(btn, true);
        try { await unlockBlob(p0, storedBlob()); } catch (_) { busy(btn, false); err.textContent = t('wrongPw'); return; }
        // Remember the old key so the sync file (still locked with it) can be re-encrypted.
        sync.altKeys = [{ key: S.key, salt: S.salt, iterations: S.iterations }];
        const salt = rand(16);
        S.key = await deriveKey(p1, salt, KDF_ITERATIONS); S.salt = salt; S.iterations = KDF_ITERATIONS;
        await persist(); closeModal(); toast(t('pwChanged'));
        if (bio && bio.enabled()) { bio.disable(); setTimeout(() => toast(t('bioReenable')), 2800); }
      };
    });
  }

  // ---------- backup / restore ----------
  async function exportBackup() {
    S.data.lastBackup = Date.now();
    await persist();
    const blob = await sealWith(S.key, S.salt, S.iterations, S.data);
    const d = new Date();
    const name = `vault-backup-${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}.json`;
    if (NATIVE) { NATIVE.saveFile(name, JSON.stringify(blob)); if (ui.view === 'settings' || ui.view === 'list') render(); return; }
    const file = new Blob([JSON.stringify(blob)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(file); a.download = name;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 4000);
    toast(t('exported'));
    if (ui.view === 'settings' || ui.view === 'list') render();
  }
  function pickFile(accept, cb) {
    const inp = document.createElement('input');
    inp.type = 'file'; inp.accept = accept;
    inp.onchange = async () => { const f = inp.files[0]; if (f) cb(await f.text()); };
    inp.click();
  }
  // Ask for a backup's password; re-opens the prompt after a wrong attempt.
  async function unlockBackupBlob(blob, { title = t('backupPwQ'), text = t('backupPwText') } = {}) {
    let error = '';
    for (;;) {
      const res = await new Promise((resolve) => {
        modal(`<h3>${esc(title)}</h3><p>${esc(text)}</p>
          <form id="m-form"><div class="field"><div class="input-wrap"><input id="m-pw" type="password" autocomplete="off"></div>
          <p class="error" id="m-err">${esc(error)}</p></div>
          <div class="btn-row"><button type="button" class="btn secondary" id="m-cancel">${t('cancel')}</button>
          <button class="btn" id="m-ok" data-label="${t('unlockBtn')}">${t('unlockBtn')}</button></div></form>`, (m) => {
          $('#m-cancel', m).onclick = () => { closeModal(); resolve(null); };
          $('#m-form', m).onsubmit = async (e) => {
            e.preventDefault(); busy($('#m-ok', m), true);
            const pw = $('#m-pw', m).value;
            try { const r = await unlockBlob(pw, blob); closeModal(); resolve({ ...r, password: pw }); }
            catch (_) { closeModal(); resolve(false); }
          };
        });
      });
      if (res === null) return null;
      if (res) return res;
      error = t('wrongPw');
    }
  }
  function parseBackup(text) { const b = safeJson(text); if (!validBlob(b)) { toast(t('backupBad')); return null; } return b; }

  async function restoreFromFileFresh(text) {
    const blob = parseBackup(text); if (!blob) return;
    const r = await unlockBackupBlob(blob); if (!r) return;
    // Re-key with a fresh salt so this device's copy is independent of the file.
    const salt = rand(16);
    S = { key: await deriveKey(r.password, salt, KDF_ITERATIONS), salt, iterations: KDF_ITERATIONS, data: r.data };
    await persist(); requestPersistentStorage(); afterUnlock();
    toast(t('restored')); go('list');
  }
  async function restoreIntoOpenVault(text) {
    const blob = parseBackup(text); if (!blob) return;
    const r = await unlockBackupBlob(blob); if (!r) return;
    const choice = await new Promise((resolve) => {
      modal(`<h3>${t('mergeQ')}</h3><p>${t('mergeText')}</p>
        <div style="display:grid;gap:10px"><button class="btn" id="m-merge">${t('merge')}</button>
        <button class="btn danger" id="m-replace">${t('replace')}</button>
        <button class="btn ghost" id="m-cancel">${t('cancel')}</button></div>`, (m) => {
        $('#m-merge', m).onclick = () => { closeModal(); resolve('merge'); };
        $('#m-replace', m).onclick = () => { closeModal(); resolve('replace'); };
        $('#m-cancel', m).onclick = () => { closeModal(); resolve(null); };
      });
    });
    if (!choice) return;
    if (choice === 'replace') {
      S.data.items = r.data.items || [];
      S.data.deleted = r.data.deleted || {};
    } else {
      S.data = mergeData(S.data, r.data);
    }
    await persist(); toast(t('restored')); go('list');
  }
  function mergeData(a, b) {
    const deleted = { ...(a.deleted || {}) };
    for (const [id, ts] of Object.entries(b.deleted || {})) deleted[id] = Math.max(deleted[id] || 0, ts);
    const map = new Map();
    for (const it of [...(a.items || []), ...(b.items || [])]) {
      const cur = map.get(it.id);
      if (!cur || (it.updated || 0) > (cur.updated || 0)) map.set(it.id, it);
    }
    const items = [...map.values()].filter((it) => !(deleted[it.id] && deleted[it.id] >= (it.updated || 0)));
    return { ...a, items, deleted };
  }

  // ---------- CSV import ----------
  function parseCsv(text) {
    const rows = []; let row = []; let field = ''; let q = false;
    text = text.replace(/^﻿/, '');
    for (let i = 0; i < text.length; i++) {
      const c = text[i];
      if (q) {
        if (c === '"') { if (text[i + 1] === '"') { field += '"'; i++; } else q = false; }
        else field += c;
      } else if (c === '"') q = true;
      else if (c === ',') { row.push(field); field = ''; }
      else if (c === '\n' || c === '\r') { if (c === '\r' && text[i + 1] === '\n') i++; row.push(field); rows.push(row); row = []; field = ''; }
      else field += c;
    }
    if (field || row.length) { row.push(field); rows.push(row); }
    return rows.filter((r) => r.some((x) => x.trim()));
  }
  async function importCsv(text) {
    const rows = parseCsv(text);
    if (rows.length < 2) return toast(t('csvNone'));
    const head = rows[0].map((h) => h.trim().toLowerCase());
    const col = (...names) => head.findIndex((h) => names.includes(h));
    const ci = {
      title: col('name', 'title', 'account', 'item name'),
      url: col('url', 'website', 'login_uri', 'web site', 'uri', 'hostname'),
      user: col('username', 'login', 'login_username', 'user name', 'email', 'user'),
      pass: col('password', 'login_password', 'pass'),
      notes: col('note', 'notes', 'extra', 'comments'),
      type: col('type'),
    };
    if (ci.pass < 0 && ci.notes < 0) return toast(t('csvNone'));
    const now = Date.now(); let n = 0;
    const exists = new Set(S.data.items.map((x) => [x.title, x.username, x.password].join('\u0000')));
    for (const r of rows.slice(1)) {
      const g = (i) => (i >= 0 ? (r[i] || '').trim() : '');
      const password = ci.pass >= 0 ? (r[ci.pass] || '') : '';
      const url = g(ci.url), username = g(ci.user), notes = ci.notes >= 0 ? (r[ci.notes] || '') : '';
      const isNote = !password && !username && notes && (!url || /note/i.test(g(ci.type)));
      const title = g(ci.title) || hostOf(url) || username || t('untitled');
      if (!password && !username && !notes) continue;
      const sig = [title, username, password].join('\u0000');
      if (exists.has(sig)) continue;
      exists.add(sig);
      S.data.items.push({ id: uid(), type: isNote ? 'note' : 'login', title, username, password, url, notes, favorite: false, created: now, updated: now });
      n++;
    }
    await persist(); toast(n ? t('imported', n) : t('csvNone')); go('list');
  }

  // ---------- after unlock ----------
  function afterUnlock() {
    S.data.settings = Object.assign({ autoLockMin: 5, backupDays: 14 }, S.data.settings);
    lastActive = Date.now();
    if (EXT) { try { EXT.storage.local.set({ vault: localStorage.getItem(STORE_KEY) }); } catch (_) {} }
    setTimeout(() => { syncNow({ auto: true }); maybeAutoBreachCheck(); handlePendingSave(); }, 300);
  }

  // ---------- sync (one encrypted file in the user's Google Drive / OneDrive / Dropbox folder) ----------
  const sync = { busy: false, status: '', error: '', needsPassword: false, needsPermission: false, timer: null, last: 0 };
  const IDB = {
    open() { return new Promise((ok, no) => { const r = indexedDB.open('vault-sync', 1); r.onupgradeneeded = () => r.result.createObjectStore('h'); r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error); }); },
    async get(k) { const db = await IDB.open(); return new Promise((ok) => { const q = db.transaction('h').objectStore('h').get(k); q.onsuccess = () => ok(q.result); q.onerror = () => ok(null); }); },
    async set(k, v) { const db = await IDB.open(); return new Promise((ok) => { const tx = db.transaction('h', 'readwrite'); v === undefined ? tx.objectStore('h').delete(k) : tx.objectStore('h').put(v, k); tx.oncomplete = () => ok(); tx.onerror = () => ok(); }); },
  };
  // Adapter for the Android app: the file is picked with Android's file picker (Google Drive works there).
  const nativeSync = NATIVE && typeof NATIVE.syncPick === 'function' ? {
    name: 'android',
    async connected() { return NATIVE.syncConnected(); },
    pick(create) { return new Promise((resolve) => { window.__syncPicked = (ok) => resolve(!!ok); NATIVE.syncPick(!!create); }); },
    async read() { const txt = NATIVE.syncRead(); if (txt === '\u0000ERR') throw new Error(t('syncFailed')); return txt; },
    async write(text) { if (!NATIVE.syncWrite(text)) throw new Error('write'); },
    async disconnect() { NATIVE.syncDisconnect(); },
    async fileName() { return NATIVE.syncFileName(); },
    async ensurePermission() { return true; },
  } : null;
  // Adapter for Chrome/Edge on a computer (File System Access API).
  const fsSync = !NATIVE && 'showSaveFilePicker' in window ? {
    name: 'fs',
    async connected() { return !!(await IDB.get('file')); },
    async pick(create) {
      try {
        const opts = { types: [{ description: 'Vault sync file', accept: { 'application/json': ['.json'] } }] };
        const h = create ? await window.showSaveFilePicker({ ...opts, suggestedName: 'vault-sync.json' }) : (await window.showOpenFilePicker(opts))[0];
        await IDB.set('file', h);
        return true;
      } catch (_) { return false; }
    },
    async handle() { return IDB.get('file'); },
    async ensurePermission(interactive) {
      const h = await this.handle(); if (!h) return false;
      if ((await h.queryPermission({ mode: 'readwrite' })) === 'granted') return true;
      if (!interactive) return false;
      return (await h.requestPermission({ mode: 'readwrite' })) === 'granted';
    },
    async read() { const h = await this.handle(); return (await h.getFile()).text(); },
    async write(text) { const h = await this.handle(); const w = await h.createWritable(); await w.write(text); await w.close(); },
    async disconnect() { await IDB.set('file', undefined); },
    async fileName() { const h = await this.handle(); return h ? h.name : ''; },
  } : null;
  const syncer = nativeSync || fsSync;

  const contentKey = (d) => JSON.stringify([(d.items || []).map((i) => [i.id, i.updated || 0]).sort(), Object.entries(d.deleted || {}).sort()]);

  async function syncNow({ auto = false, interactive = false } = {}) {
    if (!S || !syncer || sync.busy || !(await syncer.connected())) return;
    if (!(await syncer.ensurePermission(interactive))) { sync.needsPermission = true; refreshSyncUi(); return; }
    sync.needsPermission = false;
    if (auto && sync.needsPassword) return;
    sync.busy = true; refreshSyncUi();
    try {
      const text = await syncer.read();
      const remote = text ? safeJson(text) : null;
      if (text && !validBlob(remote)) throw new Error(t('syncBadFile'));
      let remoteData = null;
      if (remote) {
        for (const k of [{ key: S.key, salt: S.salt, iterations: S.iterations }, ...(sync.altKeys || [])]) {
          if (remoteData || remote.salt !== b64(k.salt) || remote.iterations !== k.iterations) continue;
          try { remoteData = await openWith(k.key, remote); } catch (_) { remoteData = null; }
        }
        if (!remoteData) {
          // The file was saved with another master password (or from another device's setup).
          if (!interactive) { sync.needsPassword = true; return; }
          sync.busy = false;
          const r = await unlockBackupBlob(remote, { title: t('syncPwQ'), text: t('syncPwText') });
          sync.busy = true;
          if (!r) { sync.needsPassword = true; return; }
          // Adopt the file's key so all devices share the same master password from now on.
          S.key = r.key; S.salt = r.salt; S.iterations = r.iterations;
          remoteData = r.data;
        }
      }
      sync.needsPassword = false;
      const before = contentKey(S.data);
      const merged = remoteData ? mergeData(S.data, remoteData) : S.data;
      merged.lastBackup = Math.max(S.data.lastBackup || 0, remoteData?.lastBackup || 0);
      const changedLocal = contentKey(merged) !== before;
      S.data = merged;
      await persist({ fromSync: true });
      if (!remoteData || contentKey(remoteData) !== contentKey(merged) || remote.salt !== b64(S.salt)) {
        await syncer.write(JSON.stringify(await sealWith(S.key, S.salt, S.iterations, S.data)));
      }
      sync.last = Date.now(); sync.error = '';
      if (changedLocal && ['list', 'health'].includes(ui.view)) render();
    } catch (e) {
      sync.error = e && e.message && e.message.length < 120 ? e.message : t('syncFailed');
    } finally {
      sync.busy = false; refreshSyncUi();
    }
  }
  function scheduleSync() { clearTimeout(sync.timer); sync.timer = setTimeout(() => syncNow({ auto: true }), 2500); }
  setInterval(() => { if (S && !document.hidden) syncNow({ auto: true }); }, 60000);
  document.addEventListener('visibilitychange', () => { if (S && !document.hidden) syncNow({ auto: true }); });
  function refreshSyncUi() {
    const el = $('#sync-status'); if (el) el.innerHTML = syncStatusHtml();
    const bn = $('#sync-banner'); if (bn) bn.outerHTML = syncBannerHtml();
    bindSyncBanner();
  }
  function syncStatusHtml() {
    if (sync.busy) return t('syncing');
    if (sync.needsPermission) return t('syncNeedsPermission');
    if (sync.needsPassword) return t('syncNeedsPw');
    if (sync.error) return `<span style="color:var(--danger)">${esc(sync.error)}</span>`;
    return sync.last ? `${t('syncedAt')} ${new Date(sync.last).toLocaleTimeString(locale(), { hour: '2-digit', minute: '2-digit' })}` : '';
  }
  function syncBannerHtml() {
    if (!(sync.needsPassword || sync.needsPermission)) return '<span id="sync-banner"></span>';
    return `<button class="warnbox" id="sync-banner" style="width:100%;text-align:left;border:0">${sync.needsPassword ? t('syncNeedsPw') : t('syncNeedsPermission')}</button>`;
  }
  function bindSyncBanner() { const b = $('#sync-banner'); if (b && b.tagName === 'BUTTON') b.onclick = () => syncNow({ interactive: true }); }

  async function syncCardHtml() {
    if (!syncer) return '';
    const on = await syncer.connected();
    const name = on ? await syncer.fileName() : '';
    return `<div class="section-title">${t('sync')}</div><div class="card">
      ${on ? `<div class="setting"><span style="color:var(--ok)">${I.refresh}</span><div class="grow"><div>${t('syncOn')}${name ? ` <span class="mono">${esc(name)}</span>` : ''}</div><div class="desc" id="sync-status">${syncStatusHtml()}</div></div>
          <button class="btn secondary" id="sync-now">${t('syncNow')}</button></div>
        <button class="linkrow danger" id="sync-off">${I.trash}<span>${t('syncOff')}</span></button>`
      : `<p class="hint" style="margin:0 0 10px">${t('syncDesc')}</p>
        <div class="btn-row"><button class="btn" id="sync-new">${t('syncNew')}</button><button class="btn secondary" id="sync-existing">${t('syncExisting')}</button></div>`}
    </div>`;
  }
  function bindSyncCard() {
    const n = $('#sync-new'), x = $('#sync-existing'), now = $('#sync-now'), off = $('#sync-off');
    const connect = async (create) => { if (await syncer.pick(create)) { await syncNow({ interactive: true }); render(); } };
    if (n) n.onclick = () => connect(true);
    if (x) x.onclick = () => connect(false);
    if (now) now.onclick = () => syncNow({ interactive: true });
    if (off) off.onclick = async () => { await syncer.disconnect(); sync.last = 0; sync.error = ''; sync.needsPassword = false; render(); };
  }

  // ---------- breach alerts (Have I Been Pwned, k-anonymity) ----------
  async function maybeAutoBreachCheck() {
    const st = S && S.data.settings;
    if (!st || !st.breachAlerts || !navigator.onLine) return;
    const last = (S.data.breach && S.data.breach.checked) || 0;
    if (Date.now() - last < 7 * 864e5) return;
    const logins = S.data.items.filter((i) => i.type === 'login' && i.password);
    try {
      const found = await checkBreaches(logins);
      if (!S) return;
      const ids = {};
      for (const it of logins) if (found[it.id]) ids[it.id] = it.updated || 0;
      S.data.breach = { checked: Date.now(), ids };
      await persist();
      if (ui.view === 'list') render();
    } catch (_) {}
  }
  function breachedItems() {
    const b = S.data.breach; if (!b || !b.ids) return [];
    return S.data.items.filter((i) => i.type === 'login' && b.ids[i.id] !== undefined && b.ids[i.id] === (i.updated || 0));
  }

  // ---------- emergency sheet ----------
  function emergencySheet() {
    const url = /\.github\.io$/.test(location.hostname) ? location.origin + location.pathname : 'https://mrburnsdissposable-star.github.io/Vault/';
    const root = $('#print-root');
    root.innerHTML = `<div class="sheet">
      <div class="sheet-head">${LOGO}<div><h1>${t('esTitle')}</h1><p>${t('esCreated')} ${new Date().toLocaleDateString(locale())}</p></div></div>
      <p>${t('esIntro')}</p>
      <h2>${t('esWhere')}</h2><p class="big mono">${esc(url)}</p><p>${t('esWhereNote')}</p>
      <h2>${t('masterPw')}</h2><div class="line"></div><p class="small">${t('esPwNote')}</p>
      <h2>${t('esBackups')}</h2><div class="line"></div><div class="line"></div>
      <h2>${t('esHowTitle')}</h2><ol>${t('esHow').map((s) => `<li>${esc(s)}</li>`).join('')}</ol>
      <p class="small">${t('esKeep')}</p>
      <div class="sheet-actions"><button class="btn" id="es-print">${t('esPrint')}</button><button class="btn secondary" id="es-close">${t('cancel')}</button></div>
    </div>`;
    document.body.classList.add('show-sheet');
    $('#es-close').onclick = () => { document.body.classList.remove('show-sheet'); root.innerHTML = ''; };
    $('#es-print').onclick = () => { if (NATIVE && NATIVE.print) NATIVE.print(); else window.print(); };
  }

  // ---------- save logins offered by Android autofill ----------
  window.__pendingSave = (json) => {
    const d = typeof json === 'string' ? safeJson(json) : json;
    if (!d || !(d.username || d.password)) return;
    ui.pendingSave = d;
    if (S) handlePendingSave();
  };
  function handlePendingSave() {
    const d = ui.pendingSave; if (!d || !S) return;
    ui.pendingSave = null;
    const host = hostOf(d.url || '');
    const existing = S.data.items.find((i) => i.type === 'login' && i.username === (d.username || '') &&
      ((host && hostOf(i.url) === host) || (!host && d.title && i.title.toLowerCase() === d.title.toLowerCase())));
    if (existing && existing.password === d.password) return;
    const title = existing ? existing.title : (d.title || host || t('untitled'));
    modal(`<h3>${existing ? t('updateLoginQ') : t('saveLoginQ')}</h3><p><strong>${esc(title)}</strong><br>${esc(d.username || '')}</p>
      <div class="btn-row"><button class="btn secondary" id="m-no">${t('notNow')}</button><button class="btn" id="m-yes">${existing ? t('update') : t('save')}</button></div>`, (m) => {
      $('#m-no', m).onclick = closeModal;
      $('#m-yes', m).onclick = async () => {
        const now = Date.now();
        if (existing) {
          existing.history = [{ pw: existing.password, date: existing.updated || now }, ...(existing.history || [])].slice(0, 10);
          existing.password = d.password; existing.updated = now;
        } else {
          S.data.items.push({ id: uid(), type: 'login', title, username: d.username || '', password: d.password || '', url: d.url || '', notes: '', favorite: false, created: now, updated: now });
        }
        await persist(); closeModal(); toast(t('saved')); if (ui.view === 'list') render();
      };
    });
  }

  // ---------- fingerprint / face unlock (Android app) ----------
  const bio = NATIVE && typeof NATIVE.biometricAvailable === 'function' ? {
    available() { try { return NATIVE.biometricAvailable(); } catch (_) { return false; } },
    enabled() { try { return NATIVE.biometricEnabled(); } catch (_) { return false; } },
    enroll(pw) { return new Promise((ok) => { window.__bioEnrolled = (r) => ok(!!r); NATIVE.biometricEnroll(pw); }); },
    unlock() { return new Promise((ok) => { window.__bioResult = (pw) => ok(pw || null); NATIVE.biometricUnlock(); }); },
    disable() { try { NATIVE.biometricDisable(); } catch (_) {} },
  } : null;
  async function enableBiometric() {
    const r = await new Promise((resolve) => {
      modal(`<h3>${t('bioTitle')}</h3><p>${t('bioEnableText')}</p>
        <form id="m-form"><div class="field"><div class="input-wrap"><input id="m-pw" type="password" autocomplete="current-password"></div><p class="error" id="m-err"></p></div>
        <div class="btn-row"><button type="button" class="btn secondary" id="m-cancel">${t('cancel')}</button><button class="btn" id="m-ok" data-label="${t('confirm')}">${t('confirm')}</button></div></form>`, (m) => {
        $('#m-cancel', m).onclick = () => { closeModal(); resolve(null); };
        $('#m-form', m).onsubmit = async (e) => {
          e.preventDefault(); const pw = $('#m-pw', m).value; busy($('#m-ok', m), true);
          try { await unlockBlob(pw, storedBlob()); closeModal(); resolve(pw); }
          catch (_) { busy($('#m-ok', m), false); $('#m-err', m).textContent = t('wrongPw'); }
        };
      });
    });
    if (!r) return;
    if (await bio.enroll(r)) toast(t('bioOn'));
    render();
  }

  // ---------- attachments ----------
  const MAX_FILE = 500 * 1024, MAX_TOTAL = 1024 * 1024;
  const totalAttachmentBytes = () => S.data.items.reduce((n, i) => n + (i.files || []).reduce((m, f) => m + (f.size || 0), 0), 0);
  function fmtSize(n) { return n < 1024 ? `${n} B` : n < 1048576 ? `${Math.round(n / 1024)} KB` : `${(n / 1048576).toFixed(1)} MB`; }
  function readFileB64(file) {
    return new Promise((ok, no) => { const r = new FileReader(); r.onload = () => ok(String(r.result).split(',')[1] || ''); r.onerror = () => no(r.error); r.readAsDataURL(file); });
  }
  function downloadAttachment(f) {
    if (NATIVE && NATIVE.saveFileBase64) { NATIVE.saveFileBase64(f.name, f.type || 'application/octet-stream', f.data); return; }
    const bytes = unb64(f.data);
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([bytes], { type: f.type || 'application/octet-stream' }));
    a.download = f.name; document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 4000);
  }

  // ---------- storage persistence ----------
  function requestPersistentStorage() { if (navigator.storage && navigator.storage.persist) navigator.storage.persist().catch(() => {}); }

  // ---------- service worker ----------
  if (!NATIVE && !EXT && 'serviceWorker' in navigator && location.protocol !== 'file:') {
    addEventListener('load', () => navigator.serviceWorker.register('sw.js').catch(() => {}));
  }

  // Keep the encrypted vault in sync if another tab changes it.
  addEventListener('storage', (e) => { if (e.key === STORE_KEY && S) lock(); });

  // Android back button: close dialogs and step back before leaving the app.
  window.__androidBack = () => {
    if ($('#modal-root').innerHTML) { closeModal(); return true; }
    if (S && ui.view === 'edit') { const b = $('#back'); if (b) { b.click(); return true; } }
    if (S && ui.view !== 'list') { go('list'); return true; }
    return false;
  };
  if (NATIVE) { const raw = localStorage.getItem(STORE_KEY); if (raw) { try { NATIVE.vaultUpdated(raw); } catch (_) {} } }
  if (EXT) { const raw = localStorage.getItem(STORE_KEY); if (raw) { try { EXT.storage.local.set({ vault: raw }); } catch (_) {} } }
  // Refresh the autofill status when coming back from Android settings.
  document.addEventListener('visibilitychange', () => { if (!document.hidden && NATIVE && S && ui.view === 'settings') render(); });

  render();
})();
