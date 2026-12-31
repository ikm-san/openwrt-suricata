# Installing the four packages

First read [compatibility](compatibility.md). If the full 270101 image is
already installed, go to [configuration](configuration.md).

Download the four APKs, `SHA256SUMS`, `public-key.pem`, `integration.pem` and
`matching-source.tar.gz` from the same release to an empty directory on
your computer. Check the release and both keys against a trusted copy of
this guide. The engine uses public-key.pem. The service, LuCI app and translation use integration.pem. Verify these SHA-256 digests.

```text
493d31d870affbf71a464e6a44503b703afa6d6fb998f09da192a8f36be8653c  public-key.pem
8b7b97fa8928a9a1859456562305f023adaaba8f6463d42f713a6ae158645069  integration.pem
```

```sh
sha256sum public-key.pem integration.pem
sha256sum -c SHA256SUMS
```

Stop on any mismatch. Back up your router settings and keep wired access.
Transfer the four verified APKs and both verified keys over a trusted
connection to an empty directory on the router. From that directory,
use a temporary key directory with OpenWrt apk-tools v3.

```sh
set -e
keys=$(mktemp -d)
trap 'rm -f "$keys/public-key.pem" "$keys/integration.pem" && rmdir "$keys"' EXIT
cp public-key.pem integration.pem "$keys/"
apk --keys-dir "$keys" verify ./*.apk
apk --no-network --keys-dir "$keys" add --simulate ./*.apk
```

Only proceed in the same shell if the plan adds the four expected packages
and leaves existing packages intact. Stop if a dependency is missing.
Use a compatible system with matching dependencies already installed.

```sh
apk --no-network --keys-dir "$keys" add ./*.apk
```

Sign in to LuCI again and follow [configuration](configuration.md).
