# Security Policy

Pakra works entirely on your device. It sends no file or personal data
anywhere.

- All-files access is requested only so Pakra can browse, copy, archive
  and edit files you choose. You grant or revoke it in system Settings.
- Archive extraction refuses entries that would escape the destination
  folder (zip-slip protection).
- APK editing writes a modified copy beside the original; the original
  file is never overwritten.
- Files opened in other apps are shared read-only through Pakra's own
  content provider, only for the file you opened.
- Signing keys and secrets are never stored in this repository.

Report security issues through the repository's issue tracker without
including personal files or credentials.
