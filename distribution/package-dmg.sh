#!/bin/bash
set -euo pipefail

usage() {
    printf '%s\n' "Usage: $0 --local APP_PATH" \
        "       $0 --release APP_PATH DEVELOPER_ID_APPLICATION NOTARY_KEYCHAIN_PROFILE" >&2
    exit 2
}

fail() {
    printf '%s\n' "$*" >&2
    exit 1
}

case "${1:-}" in
    --local) [[ $# == 2 ]] || usage ;;
    --release) [[ $# == 4 && -n $3 && -n $4 ]] || usage ;;
    *) usage ;;
esac

mode=$1
app=$2
project="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
extension="$app/Contents/Library/SystemExtensions/com.posiflora.DomainGuard.Filter.systemextension"
app_info="$app/Contents/Info.plist"
extension_info="$extension/Contents/Info.plist"

[[ -f "$app_info" && -f "$extension_info" ]] || fail "Expected DomainGuard.app with its embedded system extension."
[[ $(/usr/bin/plutil -extract CFBundleIdentifier raw -o - "$app_info") == com.posiflora.DomainGuard ]] ||
    fail "Unexpected application bundle identifier."
[[ $(/usr/bin/plutil -extract CFBundleIdentifier raw -o - "$extension_info") == com.posiflora.DomainGuard.Filter ]] ||
    fail "Unexpected extension bundle identifier."
version=$(/usr/bin/plutil -extract CFBundleVersion raw -o - "$app_info")
[[ "$version" =~ ^[0-9]+$ ]] && (( version >= 14 )) || fail "Build 14 or newer is required."
[[ $(/usr/bin/plutil -extract CFBundleVersion raw -o - "$extension_info") == "$version" ]] ||
    fail "The app and extension must have the same build number."
/usr/bin/codesign --verify --deep --strict "$app"
/usr/bin/codesign --verify --strict "$extension"

output="$project/build/distribution"
mkdir -p "$output"
work=$(mktemp -d "$output/.domain-guard.XXXXXX")
trap '/bin/rm -rf "$work"' EXIT

if [[ "$mode" == --release ]]; then
    for bundle in "$app" "$extension"; do
        details=$(/usr/bin/codesign -dv --verbose=4 "$bundle" 2>&1)
        [[ "$details" == *"Authority=Developer ID Application:"* && "$details" == *"(runtime)"* ]] ||
            fail "Developer ID Application and Hardened Runtime are required for $bundle."
        [[ -f "$bundle/Contents/embedded.provisionprofile" ]] ||
            fail "Missing embedded Developer ID provisioning profile in $bundle."
        /usr/bin/codesign -d --entitlements :- "$bundle" > "$work/entitlements.plist"
        entitlement=$(/usr/libexec/PlistBuddy -c 'Print :com.apple.developer.networking.networkextension:0' "$work/entitlements.plist")
        [[ "$entitlement" == content-filter-provider-systemextension ]] ||
            fail "Incorrect Network Extension entitlement in $bundle."
    done
    filename="DomainGuard-$version.dmg"
else
    filename="DomainGuard-$version-local.dmg"
fi
destination="$output/$filename"
if [[ -e "$destination" || -L "$destination" ]]; then
    [[ "$mode" == --local && "${DOMAIN_GUARD_REPLACE_LOCAL_DMG:-0}" == 1 && -f "$destination" && ! -L "$destination" ]] ||
        fail "Already exists: $destination"
fi

stage="$work/stage"
mkdir "$stage"
/usr/bin/ditto "$app" "$stage/DomainGuard.app"
/bin/ln -s /Applications "$stage/Applications"
/usr/bin/install -m 755 "$project/distribution/Uninstall-DomainGuard.command" "$stage/Uninstall-DomainGuard.command"
/usr/bin/hdiutil create -srcfolder "$stage" -volname DomainGuard -format UDZO "$work/$filename"

if [[ "$mode" == --release ]]; then
    /usr/bin/codesign --sign "$3" --timestamp --identifier com.posiflora.DomainGuard.dmg "$work/$filename"
    /usr/bin/codesign --verify --strict "$work/$filename"
    if ! /usr/bin/xcrun notarytool submit "$work/$filename" --keychain-profile "$4" --wait --output-format json > "$work/notary.json"; then
        /bin/cat "$work/notary.json" >&2
        fail "Apple notarization did not complete."
    fi
    /bin/cat "$work/notary.json"
    [[ $(/usr/bin/plutil -extract status raw -o - "$work/notary.json") == Accepted ]] ||
        fail "Apple did not accept the disk image. Use notarytool log with the submission ID shown above."
    /usr/bin/xcrun stapler staple "$work/$filename"
    /usr/bin/xcrun stapler validate "$work/$filename"
fi

/usr/bin/hdiutil verify "$work/$filename"
/bin/mv "$work/$filename" "$destination"
printf '%s\n' "$destination"
