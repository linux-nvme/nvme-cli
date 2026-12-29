# SPDX-License-Identifier: GPL-2.0-or-later

if have_mock_nvme
    test('innogrit - get-eventlog and get-cdump',
         python3,
         args: [files('innogrit_mock_test.py'), nvme_exe,
                mock_nvme_lib],
         env: cli_test_env,
         depends: nvme_runtime + [mock_nvme_lib],
         suite: 'mock')
endif
