#!/usr/bin/env python3
# Copyright 2026 The Chromium Authors
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Check an IWA Lab Developer ID profile and generate minimal entitlements."""

import argparse
import datetime
import pathlib
import plistlib
import subprocess

BROWSER_PASSKEYS = 'com.apple.developer.web-browser.public-key-credential'


def entitlements_for_profile(profile, team_id, bundle_id, browser_passkeys,
                             now=None):
    """Reject profiles that cannot authorize the requested release features.

    This checks profile contents; macOS still validates the CMS signature and
    signing-certificate authorization when the signed application runs.
    """
    now = now or datetime.datetime.now(datetime.timezone.utc)
    expiry = profile.get('ExpirationDate')
    if not isinstance(expiry, datetime.datetime):
        raise ValueError('Profile is missing ExpirationDate')
    if expiry.tzinfo is None:
        expiry = expiry.replace(tzinfo=datetime.timezone.utc)
    if expiry <= now:
        raise ValueError('Provisioning profile has expired')
    if team_id not in profile.get('TeamIdentifier', []):
        raise ValueError('Profile does not belong to the configured team')
    if 'OSX' not in profile.get('Platform', []):
        raise ValueError('A macOS provisioning profile is required')
    if profile.get('ProvisionsAllDevices') is not True:
        raise ValueError('A Developer ID distribution profile is required')

    allowed = profile.get('Entitlements', {})
    app_id = team_id + '.' + bundle_id
    if allowed.get('com.apple.application-identifier') != app_id:
        raise ValueError('Profile must authorize the exact fork application ID')
    if allowed.get('com.apple.developer.team-identifier') != team_id:
        raise ValueError('Profile entitlement team ID does not match')
    if allowed.get('get-task-allow') or allowed.get('com.apple.security.get-task-allow'):
        raise ValueError('Development profiles cannot be used for release signing')

    # Do not grant Google's groups or unrelated fork capabilities.
    groups = [app_id + '.webauthn', app_id + '.webauthn-uvk']
    permitted_groups = allowed.get('keychain-access-groups', [])
    for group in groups:
        if not any(group == permitted or
                   (permitted.endswith('.*') and
                    group.startswith(permitted[:-1]))
                   for permitted in permitted_groups):
            raise ValueError('Profile does not authorize keychain group: ' + group)

    result = {
        'com.apple.application-identifier': app_id,
        'com.apple.developer.team-identifier': team_id,
        'keychain-access-groups': groups,
    }
    if browser_passkeys:
        if allowed.get(BROWSER_PASSKEYS) is not True:
            raise ValueError('Profile lacks Apple browser passkey approval')
        result[BROWSER_PASSKEYS] = True
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', required=True)
    parser.add_argument('--team-id', required=True)
    parser.add_argument('--bundle-id', required=True)
    parser.add_argument('--output', required=True)
    parser.add_argument('--browser-passkeys', action='store_true')
    args = parser.parse_args()
    profile = plistlib.loads(subprocess.check_output(
        ['/usr/bin/security', 'cms', '-D', '-i', args.profile]))
    entitlements = entitlements_for_profile(
        profile, args.team_id, args.bundle_id, args.browser_passkeys)
    output = pathlib.Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_bytes(plistlib.dumps(entitlements))


if __name__ == '__main__':
    main()
