# LenaBrowser on Windows

Status 1 Jan 2027: shell code is the same Rust binary
(minifb window, tabs/menus in the shell); host TLS is
Schannel via native-tls on Windows. Sandbox restrictions
are Linux-only so far — the Windows render worker is a
separate process without AppContainer/job-object limits
yet, stated plainly. Update signature verification fails
closed on Windows until CNG Ed25519 verify lands.

Build (needs mingw-w64 linker + windows-gnu target):
  rustup target add x86_64-pc-windows-gnu
  cargo build --release --target x86_64-pc-windows-gnu
Installer (needs NSIS):
  makensis packaging/windows/lenabrowser.nsi

Default browser: installer registers capability only
(RegisteredApplications + URLAssociations). The user
chooses in Windows Settings > Default apps. LenaBrowser
never sets itself default.

Signing route (Jeff's gate, nothing signed/published):
1. Authenticode certificate (OV or EV) in Jeff's name, or
   Azure Trusted Signing if eligible.
2. signtool sign /fd SHA256 /tr <timestamp-url> /td SHA256
   on lenabrowser.exe and LenaBrowser-Setup.exe.
3. Ed25519 release key for update manifests:
   packaging/sign-update.sh; embed public half in
   src/update.rs RELEASE_PUBKEY_HEX.
Unsigned builds will trigger SmartScreen; that is why
signing is a release gate, not an afterthought.
