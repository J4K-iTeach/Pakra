# Pakra release signing

Pakra releases are permanently signed. The release build fails without
the signing secrets; there is no other-signature fallback, so every
update installs over the previous version.

The keystore is generated once, backed up privately by the owner, and
provided to CI only through GitHub Actions secrets:

- `PAKRA_KEYSTORE_BASE64` - base64 of the PKCS12 keystore file
- `KEYSTORE_PASSWORD` - keystore password
- `KEY_ALIAS` - key alias
- `KEY_PASSWORD` - key password

Never commit the keystore or its passwords to this repository, and
never share them in chat or issues. Losing the keystore means future
releases cannot install over existing installs.
