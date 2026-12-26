#!/bin/sh
# Builds packages for Debian and Red Hat like systems into target/packages.
# Needs: cargo install cargo-deb cargo-generate-rpm
# Usage: packaging/build.sh [target]     Without one, static programs that run on every distribution
# Set RPM_KEY to a file with your secret OpenPGP key to sign the rpm packages.
set -eu
cd "$(dirname "$0")/.."
target=${1:-$(uname -m)-unknown-linux-musl}
mkdir -p target/packaging target/packages
sed -e 's|^data_dir: data |data_dir: /var/lib/nabasiem |' -e 's|^rules_dir: rules|rules_dir: /etc/nabasiem/rules|' -e 's|^parsers_dir: parsers|parsers_dir: /etc/nabasiem/parsers|' \
    nabasiem.example.yml > target/packaging/nabasiem.yml
[ "$(grep -c '^[a-z]*_dir: /' target/packaging/nabasiem.yml)" = 3 ] || { echo "nabasiem.example.yml has changed, and this script does not fit it any more" >&2; exit 1; }
sed -n '/^\[Unit\]/,$s|/usr/local/bin/|/usr/bin/|;/^\[Unit\]/,$p' packaging/nabasiem.service > target/packaging/nabasiem.service
cargo build --release --locked --target "$target"
for p in nabasiem:server nabasiem-agent:agent; do
    cargo deb --no-build --target "$target" -p "${p%:*}" -o target/packages/
    cargo generate-rpm --target "$target" -p "${p#*:}" -o target/packages/ ${RPM_KEY:+--signing-key "$RPM_KEY"}
done
ls -l target/packages
