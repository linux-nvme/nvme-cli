# SPDX-License-Identifier: GPL-2.0-or-later
#
# Hardware-free Seagate plugin tests.

if have_mock_nvme and json_c_dep.found()
    test('seagate - mock',
         python3,
         args: [files('seagate_mock_test.py'), nvme_exe, mock_nvme_lib],
         env: cli_test_env,
         depends: nvme_runtime + [mock_nvme_lib],
         suite: 'mock')
    test('seagate - vs-smart-add-log',
         python3,
         args: [files('seagate_vs_smart_add_log_mock_test.py'), nvme_exe,
                mock_nvme_lib],
         env: cli_test_env,
         depends: nvme_runtime + [mock_nvme_lib],
         suite: 'mock')
    test('seagate - vs-temperature-stats',
         python3,
         args: [files('seagate_vs_temperature_stats_mock_test.py'), nvme_exe,
                mock_nvme_lib],
         env: cli_test_env,
         depends: nvme_runtime + [mock_nvme_lib],
         suite: 'mock')
endif
