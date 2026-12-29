#!/usr/bin/bash
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
dest=/usr/local/libexec/multitool-mt-capture
src=target/release/mt-capture
if (( EUID == 0 )); then
    echo "Запустите без sudo. Скрипт сам запросит права для установки." >&2
    exit 1
fi
if grep -Eq '^NoNewPrivs:[[:space:]]*1' /proc/self/status; then
    echo "NoNewPrivs=1. Запустите из обычного терминала Fedora." >&2
    exit 1
fi
for tool in sudo install setfacl setcap getcap restorecon python3 cargo; do
    command -v "$tool" >/dev/null || { echo "Не найден $tool" >&2; exit 1; }
done
if [[ -L $dest || ( -e $dest && ! -f $dest ) ]]; then
    echo "Недопустимый путь установки: $dest" >&2
    exit 1
fi
cargo build --locked --release --bins
"$src" --list >/dev/null || { echo "Проверьте libpcap и доступ к интерфейсам." >&2; exit 1; }
# A separate root-owned inode. The GUI and build tree stay unprivileged.
digest=$(sha256sum "$src" | cut -d ' ' -f1)
sudo /usr/bin/install -o root -g root -m 0700 -T -- "$src" "$dest"
sudo /usr/bin/restorecon "$dest"
sudo /usr/bin/setfacl -b "$dest"
sudo /usr/bin/setfacl -m "u:$UID:rx,g::---,o::---" "$dest"
[[ $(stat -c %u "$dest") == 0 && ! -w $dest && -x $dest ]]
printf '%s  %s\n' "$digest" "$dest" | sha256sum --check
sudo /usr/bin/setcap cap_net_raw=ep "$dest"
getcap "$dest"
[[ $(getcap "$dest") == "$dest cap_net_raw=ep" ]]
[[ -z $(getcap target/release/multitool) ]]
python3 scripts/check-loopback.py
