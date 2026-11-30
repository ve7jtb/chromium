# Chromium IWA Lab macOS signing

The fork uses bundle ID `org.ve7jtb.ChromiumIWALab` and Developer ID team
`35355537MZ`. The team ID in Chromium branding must match the signing identity;
it also determines the keychain groups compiled into the Touch ID backend.
Changing only the signature cannot repair an executable built with a blank team ID.

## Obtain the provisioning profile

Register an explicit macOS App ID for the bundle ID under the signing team.
Create a Developer ID distribution provisioning profile for that App ID and the
Developer ID Application certificate used for signing. It must authorize the
application ID and these keychain access groups (or the team's wildcard):

- `35355537MZ.org.ve7jtb.ChromiumIWALab.webauthn`
- `35355537MZ.org.ve7jtb.ChromiumIWALab.webauthn-uvk`

A profile with these grants enables the local Touch ID backend. Apple Passwords
and iCloud Keychain additionally require the managed
`com.apple.developer.web-browser.public-key-credential` capability. The Account
Holder of an organization membership must request it at:
https://developer.apple.com/contact/request/macos-browsers-passkeys/

Apple requires HTTP and HTTPS URL handlers, a URL field/search/bookmarks on
launch, and normal navigation and rendering of requested websites. IWA Lab is a
Chromium browser; describe and demonstrate those browser features in the request.
Do not describe it solely as an IWA launcher. The source Info.plist declares both
schemes; demonstrate the actual signed build's launch and navigation behavior.

If the current membership is Individual, arrange an Organization membership with
Apple before applying. Approval and its timing are controlled by Apple.
After approval, enable the additional capability on the explicit App ID and
regenerate/download the Developer ID profile. Merely editing a plist does not
obtain authorization. Keep the profile outside Git.

References:
- https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.web-browser.public-key-credential
- https://developer.apple.com/help/account/reference/provisioning-with-managed-capabilities

## Configure and build

In the macOS release output directory's `args.gn`, add:

```gn
iwa_lab_mac_provisioning_profile = "/absolute/path/IWALab.provisionprofile"
# Set true only after Apple's approved capability is in the profile.
iwa_lab_mac_browser_passkeys = true
```

Use `false` for Touch ID-only signing before browser passkey approval. With no
profile configured, development builds omit profile-restricted entitlements.
The configuration validates the profile's expiration, macOS distribution type,
team, exact app ID, keychain grants, and requested browser capability. It does
not replace Apple's CMS and signing-certificate checks. Use the same certificate
selected when creating the profile, and revalidate/regenerate expired profiles.

From the source root, rebuild the browser and packaging, not just the signature:

```sh
buildtools/mac/gn gen out/Release
third_party/ninja/ninja -C out/Release chrome chrome/installer/mac
```

The build generates fork-specific entitlements and copies the profile to
`out/Release/Chromium IWA Lab Packaging/iwa-lab.provisionprofile`. The normal
signing driver then embeds it as `Contents/embedded.provisionprofile`. It adds
no Google-owned keychain groups or unrelated Chrome capabilities.

Use Chromium's `sign_chrome.py` in the generated Packaging directory with the
team's Developer ID Application identity, a fresh output directory, and
`--notarize=staple`. The existing Apple notarization keychain profile may be
supplied with `--notary-arg=--keychain-profile --notary-arg=notary-profile`.
Do not use `--development`, which can omit the required provisioning profile.
Keep signature verification enabled. Notarization is separate from Apple's
passkey-capability approval.

Before signing, remove `com.apple.FinderInfo` and `com.apple.ResourceFork`
attributes from the disposable signing copy if present; strict verification of
the previous release found FinderInfo on `app_mode_loader`. Do not modify a
finished signed app or strip arbitrary extended attributes indiscriminately.

## Verify the signed artifact

Inspect the final signed app, not the unsigned `out/Release` app:

```sh
codesign -dvv --entitlements - "/path/Chromium IWA Lab.app"
security cms -D -i "/path/Chromium IWA Lab.app/Contents/embedded.provisionprofile"
codesign --verify --deep --strict --verbose=2 "/path/Chromium IWA Lab.app"
spctl --assess --type execute --verbose=2 "/path/Chromium IWA Lab.app"
```

Confirm the team ID, application ID, keychain groups and optional browser passkey
entitlement. Fully quit old browser processes before testing. Use a controlled
HTTPS relying party to verify create/get with required user verification, first
with the local Touch ID provider and then with Apple Passwords. Check browser
authorization to use passkeys when prompted. Test PRF separately if needed by
the vault. IWA RP-origin support is a separate browser feature; this signing
configuration alone does not change its validation rules.
