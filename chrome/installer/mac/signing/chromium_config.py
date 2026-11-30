# Copyright 2019 The Chromium Authors
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

from signing.build_props_config import BuildPropsCodeSignConfig


class ChromiumCodeSignConfig(BuildPropsCodeSignConfig):
    """A CodeSignConfig used for signing non-official Chromium builds.

    Development builds do not embed provisioning profiles. IWA Lab release
    builds can supply a validated profile through the GN signing configuration.
    """

    @property
    def provisioning_profile_basename(self):
        return self.iwa_lab_provisioning_profile_basename or None
