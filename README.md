# [Sideloader](https://github.com/Dadoum/Sideloader) TEST BUILD

*The broken open-source iOS sideloader.*

Sideloader is an application made to install third-party applications on iOS devices.

You can see it as an open-source replacement of _Cydia Impactor_.

## This fork (sideloader-nonint (branch 12-23-26))

# TEST BUILD - I HAVE NO IDEA WHAT I'M DOING

Rebased recently on [the SpaceGrey fork](https://github.com/SpaceGrey/Sideloader)
(macOS 15 CLI fork of [Dadoum/Sideloader](https://github.com/Dadoum/Sideloader).)
The macOS portion of everything here is untested. Refer to the original fork or below 

What changed relative to upstream:

- The first `-i` login is remembered (`account.plist` and `cert.pem` under `~/Library/Preferences/Sideloader/`). Later installs skip the password and reuse a matching Apple development certificate.
- Install no longer crashes at ~99% (`SandboxingApplication`) or while restoring a saved session.
- Signing defaults to a single thread (parallel botan hashing SIGSEGV on macOS 15 + LDC 1.41).
- botan 1.13.6 and Provision are vendored with LDC 1.41 compile fixes.
- [Fixes](https://github.com/ALI-remote/Sideloader/commits/main/) cherry-picked due to the recent Sep 2026 Apple signing infrastructure changes. 
- [More bloody fixes](https://github.com/tsukii12/Sideloader/commits/fix/apple-platform-claims) that I tried to cherry pick tonight.

Build the macOS CLI:

```sh
curl -fsS https://dlang.org/install.sh | bash -s ldc-1.41.0
./build-macos-cli.sh
./sideloader --help
```

Install an IPA:

```sh
./sideloader install -i --udid <udid> app.ipa   # first time
./sideloader install --udid <udid> app.ipa      # afterwards
```

Support the original creator! [Sponsor Dadoum.](https://github.com/sponsors/Dadoum)

[View the original README](https://github.com/Dadoum/Sideloader?tab=readme-ov-file#sideloader)
