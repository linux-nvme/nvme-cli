# SPDX-License-Identifier: LGPL-2.1-or-later
#
# This file is part of libnvme.
# Copyright (c) 2021 Dell Inc.
#
# Authors: Martin Belanger <Martin.Belanger@dell.com>

python3_prog = find_program('python3', required: false)
if python3_prog.found()
    test(
        'libnvme - check-public-symbols',
        python3_prog,
        args: [
            files('../tools/check-public-symbols.py'),
            meson.project_source_root() / 'libnvme',
        ],
        suite: 'check',
    )
    _ld_args = ['--ld', nvme_ld, '--ld', accessors_ld, '--ld', attr_accessors_ld]
    if want_fabrics
        _ld_args += ['--ld', nvmf_ld, '--ld', nvmf_accessors_ld]
    endif
    if want_privsep
        _ld_args += ['--ld', privsep_ld]
    endif
    _hdr_args = []
    foreach hdr : headers + generated_headers + privsep_headers
        _hdr_args += ['--header', meson.project_source_root() / 'libnvme' / 'src' / hdr]
    endforeach
    test(
        'libnvme - check-public-headers',
        python3_prog,
        args: [files('../tools/check-public-headers.py')] + _ld_args + _hdr_args,
        suite: 'check',
    )
endif

# These tests all require interaction with a real NVMe device, so we don't
# define as meson unit-tests, and therefore get run as part of the 'test'
# target. However, they're available for developer use, when hardware is
# available.
main = executable(
    'main-test',
    ['test.c'],
    dependencies: [
        config_dep,
        ccan_dep,
        libnvme_test_dep,
    ],
)

if cxx_available
    cpp = executable(
        'test-cpp',
        ['cpp.cc'],
        dependencies: [
            config_dep,
            ccan_dep,
            libnvme_dep,
        ],
    )

    test('libnvme - cpp-dump', cpp, suite: 'unit')

    misc = executable(
        'test-misc',
        ['misc.cc'],
        dependencies: [
            config_dep,
            ccan_dep,
            libnvme_dep,
        ],
    )
    test('libnvme - cpp-misc', misc, suite: 'unit')

endif

if host_system != 'windows'
    register = executable(
        'test-register',
        ['register.c'],
        dependencies: [
            config_dep,
            ccan_dep,
            libnvme_dep,
        ],
    )

    zns = executable(
        'test-zns',
        ['zns.c'],
        dependencies: [
            config_dep,
            ccan_dep,
            libnvme_test_dep,
        ],
    )
endif # host_system != 'windows'

if want_mi
    mi = executable(
        'test-mi',
        ['mi.c', 'utils.c'],
        dependencies: [
            config_dep,
            ccan_dep,
            libnvme_test_dep,
        ],
    )

    test('libnvme - mi', mi, suite: 'unit')

    mi_mctp = executable(
        'test-mi-mctp',
        ['mi-mctp.c', 'utils.c'],
        dependencies: [
            config_dep,
            ccan_dep,
            libnvme_test_dep,
        ],
    )

    test('libnvme - mi-mctp', mi_mctp, suite: 'unit')
endif

uuid = executable(
    'test-uuid',
    ['uuid.c'],
    dependencies: [
        config_dep,
        ccan_dep,
        libnvme_dep,
    ],
)

test('libnvme - uuid', uuid, suite: 'unit')

if host_system == 'linux' and (not is_static)
    mem = executable(
        'test-mem',
        ['mem.c'],
        dependencies: [
            config_dep,
            ccan_dep,
            libnvme_dep,
            dl_dep,
        ],
    )

    test('libnvme - mem', mem, suite: 'unit')
endif

tree = executable(
    'test-tree',
    ['tree.c'],
    dependencies: [
        config_dep,
        ccan_dep,
        libnvme_test_dep,
        threads_dep,
    ],
)

# LIBNVME_REF_DEBUG is read once per process, so each setting needs its own run.
test(
    'libnvme - tree',
    tree,
    env: {'LIBNVME_REF_DEBUG': ''},
    suite: 'unit',
)
test(
    'libnvme - tree-ref-debug',
    tree,
    args: ['--ref-debug'],
    env: {'LIBNVME_REF_DEBUG': '1'},
    suite: 'unit',
)

if want_fabrics
    test_tid = executable(
        'test-tid',
        ['test-tid.c'],
        dependencies: [
            config_dep,
            ccan_dep,
            libnvme_dep,
        ],
    )

    test('libnvme - tid', test_tid, suite: 'unit')

    registry = executable(
        'test-registry',
        ['registry.c'],
        dependencies: [
            config_dep,
            ccan_dep,
            libnvme_test_dep,
        ],
    )

    test('libnvme - registry', registry, suite: 'unit')

    exclusion = executable(
        'test-exclusion',
        ['exclusion.c'],
        dependencies: [
            config_dep,
            ccan_dep,
            libnvme_test_dep,
        ],
    )

    test('libnvme - exclusion', exclusion, suite: 'unit')

    vendor = executable(
        'test-vendor',
        ['vendor.c'],
        dependencies: [
            config_dep,
            ccan_dep,
            libnvme_test_dep,
        ],
    )

    test('libnvme - vendor', vendor, suite: 'unit')

    config_ini = executable(
        'test-config-ini',
        ['config-ini.c'],
        dependencies: [
            config_dep,
            ccan_dep,
            shared_dep,
            libnvme_test_dep,
        ],
    )

    test('libnvme - config-ini', config_ini, suite: 'unit')

    config_api = executable(
        'test-config-api',
        ['config-api.c'],
        dependencies: [
            config_dep,
            ccan_dep,
            libnvme_dep,
        ],
    )

    test('libnvme - config-api', config_api, suite: 'unit')

    config_emit = executable(
        'test-config-emit',
        ['config-emit.c'],
        dependencies: [
            config_dep,
            ccan_dep,
            libnvme_dep,
        ],
    )

    test('libnvme - config-emit', config_emit, suite: 'unit')

    uriparser = executable(
        'test-uriparser',
        ['uriparser.c'],
        dependencies: [
            config_dep,
            ccan_dep,
            libnvme_dep,
        ],
    )

    test('libnvme - uriparser', uriparser, suite: 'unit')

    test_fabrics = executable(
        'test-fabrics',
        ['test-fabrics.c'],
        # -fgnu89-inline: '#define static' (used to expose static helpers
        # for unit testing) turns 'static inline' into plain 'inline'.
        # Under C99, plain 'inline' has external linkage and may require an
        # external symbol definition that doesn't exist for header-only
        # inline functions.  GNU89 semantics treat it as an inlining hint
        # only, avoiding the linker failure in -static builds.
        c_args: ['-fgnu89-inline'],
        dependencies: [
            config_dep,
            ccan_dep,
            libnvme_test_dep,
        ],
    )

    # test-fabrics.c includes fabrics.c, so its globals are defined in the
    # test and in libnvme. This is intended, see the comment in the test.
    test_fabrics_env = environment()
    test_fabrics_env.set('ASAN_OPTIONS', 'detect_odr_violation=0')

    test('libnvme - fabrics', test_fabrics, env: test_fabrics_env, suite: 'unit')

    psk = executable(
        'test-psk',
        ['psk.c'],
        dependencies: [
            config_dep,
            ccan_dep,
            libnvme_dep,
        ],
    )

    test('libnvme - psk', psk, suite: 'unit')

    if openssl_dep.found()
        raw_secret = executable(
            'test-raw-secret',
            ['raw-secret.c'],
            dependencies: [
                config_dep,
                ccan_dep,
                libnvme_dep,
            ],
        )

        test('libnvme - raw-secret', raw_secret, suite: 'unit')
    endif
endif

if want_fabrics
    mock_ifaddrs = library(
        'mock-ifaddrs',
        ['mock-ifaddrs.c', ],
    )

    # See comment in test/ioctl/meson.build explaining how LD_PRELOAD is used
    mock_ifaddrs_env = environment()
    mock_ifaddrs_env.append('LD_PRELOAD', mock_ifaddrs.full_path())
    mock_ifaddrs_env.set('ASAN_OPTIONS', 'verify_asan_link_order=0')

    tree_fabrics = executable(
        'tree-fabrics',
        ['tree-fabrics.c'],
        dependencies: [
            config_dep,
            ccan_dep,
            libnvme_test_dep,
        ],
        link_with: mock_ifaddrs,
    )

    test('libnvme - tree-fabrics', tree_fabrics, env: mock_ifaddrs_env, suite: 'unit')

    test_util = executable(
        'test-util',
        ['test-util.c'],
        dependencies: [
            config_dep,
            ccan_dep,
            libnvme_test_dep,
        ],
    )
    test('libnvme - util', test_util, suite: 'unit')
endif

if want_ioctl_tests
    subdir('ioctl')
endif

if want_privsep
    subdir('privsep')
endif

if host_system == 'linux'
    subdir('sysfs')

    regs = executable(
        'test-regs',
        ['regs.c', 'ioctl/util.c'],
        dependencies: [
            config_dep,
            ccan_dep,
            libnvme_test_dep,
        ],
    )
    test('libnvme - regs', regs, suite: 'unit')

    if want_fabrics
        subdir('nbft')
    endif

    if openssl_dep.found()
        hkdf_add1 = executable(
            'hkdf_add1',
            ['hkdf_add1.c'],
            dependencies: openssl_dep,
        )
    endif
endif

foreach hdr : [
    'endian',
    'fabrics',
    'ioctl',
    'lib',
    'lib-types',
    'mi',
    'nbft',
    'nvme-cmds',
    'nvme-cmds-base',
    'nvme-cmds-fabrics',
    'nvme-cmds-mi',
    'nvme-cmds-nvm',
    'nvme-cmds-zns',
    'nvme-types',
    'nvme-types-base',
    'nvme-types-fabrics',
    'nvme-types-mi',
    'nvme-types-nbft',
    'nvme-types-nvm',
    'nvme-types-slm',
    'nvme-types-zns',
    'scan',
    'tree',
    'util',
]
    hdr_conf = configuration_data()
    hdr_conf.set('DIR', 'nvme')
    hdr_conf.set('HDR', hdr)
    src = configure_file(
        input: 'test-header.c.in',
        output: 'test-header-' + hdr + '.c',
        configuration: hdr_conf,
    )
    exe = executable(
        'test-header-' + hdr,
        src,
        dependencies: [libnvme_dep],
    )
    test('libnvme - header/' + hdr, exe, suite: 'check')
endforeach

layout_checks = executable(
    'test-layout-checks',
    ['layout-checks.c'],
    dependencies: [libnvme_dep],
)
test('libnvme - layout-checks', layout_checks, suite: 'check')

if want_sed
    foreach hdr : [
        'sed',
        'tcg-types',
    ]
        hdr_conf = configuration_data()
        hdr_conf.set('DIR', 'sed')
        hdr_conf.set('HDR', hdr)
        src = configure_file(
            input: 'test-header.c.in',
            output: 'test-header-sed-' + hdr + '.c',
            configuration: hdr_conf,
        )
        exe = executable(
            'test-header-sed-' + hdr,
            src,
            dependencies: [libnvme_dep],
        )
        test('libnvme - header/sed/' + hdr, exe, suite: 'check')
    endforeach
endif

if want_privsep
    hdr_conf = configuration_data()
    hdr_conf.set('DIR', 'privsep')
    hdr_conf.set('HDR', 'privsep')
    src = configure_file(
        input: 'test-header.c.in',
        output: 'test-header-privsep.c',
        configuration: hdr_conf,
    )
    exe = executable(
        'test-header-privsep',
        src,
        dependencies: [libnvme_dep],
    )
    test('libnvme - header/privsep', exe, suite: 'check')
endif
