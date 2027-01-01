#!/usr/bin/env bash
# Build a local signed APT repository of synthetic packages. Nothing is downloaded.
set -euo pipefail
repo=/srv/apt
mkdir -p "$repo" /etc/apt/keyrings
deb() { # name version [postinst] [depends]
  local dir; dir=$(mktemp -d)
  mkdir -p "$dir/DEBIAN" "$dir/usr/share/$1"
  printf 'Package: %s\nVersion: %s\nArchitecture: all\nMaintainer: fixture <fixture@example.invalid>\nDescription: synthetic\n' "$1" "$2" > "$dir/DEBIAN/control"
  if [ -n "${4:-}" ]; then printf 'Depends: %s\n' "$4" >> "$dir/DEBIAN/control"; fi
  if [ -n "${3:-}" ]; then printf '#!/bin/sh\n%s\n' "$3" > "$dir/DEBIAN/postinst"; chmod 0755 "$dir/DEBIAN/postinst"; fi
  printf '%s %s\n' "$1" "$2" > "$dir/usr/share/$1/version"
  dpkg-deb --root-owner-group --build "$dir" "$repo/$1_$2_all.deb" >/dev/null
  rm -rf "$dir"
}
deb mcpz-demo-lib 1.0
deb mcpz-demo 1.0 '' mcpz-demo-lib
deb mcpz-broken 1.0 'exit 1'
export GNUPGHOME=/root/fixture-gnupg
mkdir -m 0700 "$GNUPGHOME"
gpg --batch --quiet --passphrase '' --quick-generate-key 'fixture repository' ed25519 sign never
gpg --batch --armor --export > /etc/apt/keyrings/fixture.asc
cat > /usr/local/bin/fixture-publish <<'P'
#!/usr/bin/env bash
set -euo pipefail
export GNUPGHOME=/root/fixture-gnupg
cd "$1"
apt-ftparchive packages . > Packages
apt-ftparchive release . > /tmp/Release && mv /tmp/Release Release
rm -f InRelease && gpg --batch --quiet --clearsign -o InRelease Release
P
chmod 0755 /usr/local/bin/fixture-publish
fixture-publish "$repo"
rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*
echo 'deb [signed-by=/etc/apt/keyrings/fixture.asc] file:/srv/apt ./' > /etc/apt/sources.list.d/fixture.list
# Stand-in for the vendor repository: same package names, separate signed source.
mkdir -p /srv/apt-docker
docker_stub='mkdir -p /usr/bin; printf "#!/bin/sh\\ncase \"\$*\" in \"compose version --short\") echo 2.0;; version*) echo 28.0;; *) exit 64;; esac\\n" > /usr/bin/docker; chmod 0755 /usr/bin/docker; python3 -I /usr/bin/systemctl start docker.service'
for package in containerd.io docker-buildx-plugin docker-ce-cli docker-compose-plugin; do repo=/srv/apt-docker deb "$package" 1.0; done
repo=/srv/apt-docker deb docker-ce 28.0 "$docker_stub" 'containerd.io, docker-ce-cli'
fixture-publish /srv/apt-docker
install -d -m 0755 /etc/mcpz
install -m 0644 /etc/apt/keyrings/fixture.asc /etc/mcpz/docker-archive-keyring.asc
gpg --batch --with-colons --list-keys | awk -F: '$1=="fpr"{print $10; exit}' > /etc/mcpz/fixture-fingerprint
# A newer version appears only after the approved index refresh is exercised.
mkdir -p /srv/apt-next
repo=/srv/apt-next deb mcpz-demo 1.1 '' mcpz-demo-lib
