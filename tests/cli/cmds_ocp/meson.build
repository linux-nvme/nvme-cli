# SPDX-License-Identifier: GPL-2.0-or-later
#
# Copyright (c) 2026 Micron Technology, Inc.
#
# Hardware-free ocp plugin tests.

# Most of these suites go through -o json, and the ocp JSON printer
# (ocp-print-json.c) is only built with json-c. Without it, internal-log
# decodes to normal text by default, which has a suite of its own.
if json_c_dep.found()
    ocp_mock_tests = [
        'ocp_device_capability_log_mock_test.py',
        'ocp_error_recovery_log_mock_test.py',
        'ocp_fw_activation_history_mock_test.py',
        'ocp_hwcomp_log_mock_test.py',
        'ocp_internal_log_event_fifo_mock_test.py',
        'ocp_internal_log_mock_test.py',
        'ocp_latency_monitor_log_mock_test.py',
        'ocp_persistent_event_log_mock_test.py',
        'ocp_smart_add_log_mock_test.py',
        'ocp_tcg_configuration_log_mock_test.py',
        'ocp_telemetry_string_log_mock_test.py',
        'ocp_unsupported_reqs_log_mock_test.py',
    ]
else
    ocp_mock_tests = [
        'ocp_internal_log_no_json_mock_test.py',
    ]
endif

# Text output only
ocp_mock_tests += [
    'ocp_clear_pcie_correctable_errors_mock_test.py',
    'ocp_clear_pcie_uncorrectable_errors_mock_test.py',
    'ocp_dssd_async_event_config_mock_test.py',
    'ocp_dssd_power_state_mock_test.py',
    'ocp_eol_plp_failure_mode_mock_test.py',
    'ocp_error_injection_mock_test.py',
    'ocp_idle_wakeup_time_mock_test.py',
    'ocp_ieee1667_silo_mock_test.py',
    'ocp_latency_monitor_feature_mock_test.py',
    'ocp_plp_health_check_interval_mock_test.py',
    'ocp_telemetry_profile_mock_test.py',
]

if have_mock_nvme
    foreach t : ocp_mock_tests
        name = t.split('.')[0].replace('ocp_', '')
        name = name.replace('_mock_test', '').replace('_', '-')
        test('ocp - ' + name,
             python3,
             args: [files(t), nvme_exe, mock_nvme_lib],
             env: cli_test_env,
             depends: nvme_runtime + [mock_nvme_lib],
             timeout: 120,
             suite: 'mock')

        sandbox_env = cli_test_env
        sandbox_env.set('NVME_SANDBOX', '1')
        test('ocp - ' + name + '-sandbox',
             python3,
             args: [files(t), nvme_exe, mock_nvme_lib],
             env: sandbox_env,
             depends: nvme_runtime + [mock_nvme_lib],
             timeout: 120,
             suite: 'mock')
    endforeach
endif
