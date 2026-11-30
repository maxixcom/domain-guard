#!/bin/bash
set -euo pipefail

app=/Applications/DomainGuard.app
if [[ ! -d "$app" ]]; then
    printf '%s\n' "DomainGuard.app не найден в /Applications."
    exit 1
fi
version=$(/usr/bin/plutil -extract CFBundleVersion raw -o - "$app/Contents/Info.plist")
if [[ ! "$version" =~ ^[0-9]+$ ]] || (( version < 14 )); then
    printf '%s\n' "Обновите DomainGuard до сборки 14 или новее, чтобы воспользоваться этим удалением."
    exit 1
fi
if /usr/bin/pgrep -x DomainGuard >/dev/null; then
    printf '%s\n' "DomainGuard уже открыт. Выберите «Удалить DomainGuard…» в меню щита."
    /usr/bin/open "$app"
else
    /usr/bin/open "$app" --args --uninstall
fi
