# Copyright 2026 The Chromium Authors
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

import copy
import datetime
import unittest

from prepare_iwa_lab_entitlements import BROWSER_PASSKEYS, entitlements_for_profile

TEAM = '35355537MZ'
BUNDLE = 'org.ve7jtb.ChromiumIWALab'
APP = TEAM + '.' + BUNDLE
NOW = datetime.datetime(2026, 11, 29, tzinfo=datetime.timezone.utc)


class ProfileTest(unittest.TestCase):
    def setUp(self):
        self.profile = {
            'ExpirationDate': datetime.datetime(2027, 11, 29),
            'TeamIdentifier': [TEAM],
            'Platform': ['OSX'],
            'ProvisionsAllDevices': True,
            'Entitlements': {
                'com.apple.application-identifier': APP,
                'com.apple.developer.team-identifier': TEAM,
                'keychain-access-groups': [TEAM + '.*'],
            },
        }

    def generate(self, browser=False):
        return entitlements_for_profile(self.profile, TEAM, BUNDLE, browser, NOW)

    def test_touch_id_without_browser_approval(self):
        result = self.generate()
        self.assertNotIn(BROWSER_PASSKEYS, result)
        self.assertEqual(result['keychain-access-groups'],
                         [APP + '.webauthn', APP + '.webauthn-uvk'])

    def test_browser_requires_approval(self):
        with self.assertRaisesRegex(ValueError, 'passkey approval'):
            self.generate(browser=True)
        self.profile['Entitlements'][BROWSER_PASSKEYS] = True
        self.assertTrue(self.generate(browser=True)[BROWSER_PASSKEYS])

    def test_exact_groups_are_accepted(self):
        self.profile['Entitlements']['keychain-access-groups'] = [
            APP + '.webauthn', APP + '.webauthn-uvk']
        self.generate()

    def test_reject_unauthorized_profiles(self):
        original = copy.deepcopy(self.profile)
        cases = [
            ('ExpirationDate', datetime.datetime(2025, 1, 1)),
            ('TeamIdentifier', ['OTHERTEAM']),
            ('Platform', ['iOS']),
            ('ProvisionsAllDevices', False),
        ]
        for key, value in cases:
            with self.subTest(key=key):
                self.profile = copy.deepcopy(original)
                self.profile[key] = value
                with self.assertRaises(ValueError):
                    self.generate()

    def test_reject_wrong_entitlements(self):
        original = copy.deepcopy(self.profile)
        cases = [
            ('com.apple.application-identifier', TEAM + '.*'),
            ('com.apple.developer.team-identifier', 'OTHERTEAM'),
            ('keychain-access-groups', [TEAM + '.unrelated.*']),
            ('get-task-allow', True),
            ('com.apple.security.get-task-allow', True),
        ]
        for key, value in cases:
            with self.subTest(key=key):
                self.profile = copy.deepcopy(original)
                self.profile['Entitlements'][key] = value
                with self.assertRaises(ValueError):
                    self.generate()


if __name__ == '__main__':
    unittest.main()
