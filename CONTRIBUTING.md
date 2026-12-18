<!-- SPDX-License-Identifier: GPL-2.0-only -->
# Contributing to nvme-cli and libnvme

Here you will find instructions on how to contribute to the NVM-Express command
line interface and the libnvme library.

Contributions and new ideas are most welcome!

This repository contains two components with different licenses:

| Component | License | SPDX identifier |
|-----------|---------|-----------------|
| nvme-cli (CLI and plugins) | GNU General Public License v2 or later | `GPL-2.0-or-later` |
| libnvme (library) | GNU Lesser General Public License v2.1 or later | `LGPL-2.1-or-later` |

When contributing, use the appropriate SPDX identifier for the component you
are modifying. New files under `libnvme/` should carry `LGPL-2.1-or-later`;
new files in the CLI or plugins should carry `GPL-2.0-or-later`.

## API naming conventions

### Spec-mirroring definitions (`nvme_` / `nvmf_`)

Types, structs, and enums that directly mirror the NVMe specifications use the
short `nvme_` (base spec) and `nvmf_` (NVMe-oF spec) prefixes. These live in
the `nvme-types-*.h` and `nvme-cmds-*.h` headers in `libnvme/src/nvme/` and
reflect the specification naming — they are data-layout definitions, not
library API.

### libnvme public API (`libnvme_` / `libnvmf_`)

This is where the naming convention is enforced. libnvme is a shared library
with a stable public ABI, so every public symbol must carry the correct prefix
so that callers can immediately tell what they are working with.

| Prefix | Scope | Examples |
|--------|-------|---------|
| `libnvme_` | Common NVMe (PCIe and NVMe-oF) | `libnvme_open()`, `libnvme_create_global_ctx()`, `libnvme_first_host()`, `libnvme_ctrl_identify()` |
| `libnvmf_` | NVMe-oF only | `libnvmf_connect_ctrl()`, `libnvmf_add_ctrl()`, `libnvmf_get_discovery_log()`, `libnvmf_trtype_str()` |

The split is enforced by two separate linker version scripts:
`libnvme/src/libnvme.ld` exports all `libnvme_*` symbols and
`libnvme/src/libnvmf.ld` exports all `libnvmf_*` symbols. Both are passed to
the linker when building `libnvme.so`.

When contributing new functions to libnvme, choose the prefix based on scope:
- Use `libnvme_` if the function applies to both PCIe and NVMe-oF controllers.
- Use `libnvmf_` if the function is specific to NVMe-oF (fabrics transport,
  discovery, connect/disconnect).

## Adding commands and plugins

You may wish to add a new command or possibly an entirely new plug-in
for some special extension outside the spec.

Every command (built-in or plugin) is a `struct command`: a name, a help
string, a callback, and optionally an alias, a `deprecated` flag, or the
kind of its `device` operand. A group of commands is registered together with
`plugin_add_group()`, and a named plugin additionally calls
`register_extension()` once. 

### Add a command to an existing group

The top-level commands (`nvme read`, `nvme connect`, ...) live in plugins
without a command group of their own, one per feature area: e.g.
`plugins/cmds-io` for read/write/flush, `plugins/cmds-admin` for format,
sanitize and reset, `plugins/cmds-fabrics` for connect and discover. Pick
the plugin that matches the area of your command. Each ends with a block
like this one from `plugins/cmds-io/cmds-io-plugin.c`:

```c
static struct command flush_cmd_cmd = {
	.name = "flush",
	.help = "Submit a Flush command, return results",
	.fn = flush_cmd,
};

static struct command *commands[] = {
	&flush_cmd_cmd,
	/* ... */
	NULL,
};

NVME_PLUGIN_INIT(register_plugin)
{
	plugin_add_group(&builtin, "I/O Commands", commands);
}
```

To add a command, write its callback function, add a `struct command`
literal for it, add that entry to the `commands[]` array, and add its name
to `plugin_commands` in the plugin's `meson.build` (see "Top-level
commands in a plugin" below). The callback's prototype is:

```c
int f(int argc, char **argv, struct command *command, struct plugin *plugin);
```

`argc`/`argv` are adjusted to start after the sub-command. For
`nvme foo --option=bar`, `argc` is 1 and `argv` starts at `--option`.
Use `.alias = "other-name"` for an alias, and `.deprecated = true` for a
deprecated command (the deprecated top-level commands live in the
`plugins/cmds-deprecated` plugin, built with `-Ddeprecated-cmds=enabled`).
Set `.device = COMMAND_NO_DEVICE` for a command that doesn't take a
positional `<device>` argument (e.g. `nvme list` or `nvme gen-hostnqn`) --
this drops `<device>` from its usage line and, when none of a plugin's
commands need one, from that plugin's `--help` output too. With
`.device = COMMAND_DEVICE_OPTIONAL` the argument is optional.

The `title` passed to `plugin_add_group()` (`"I/O Commands"` above) is the
heading of the group in `nvme help`. Pass `NULL` for no heading, as plugins
with their own command group normally do (see below).

### Add a new plugin

Create `plugins/foo/foo-nvme.c` (no header needed unless you have real
shared declarations across multiple files, see "Multi-file plugins"
below). Implement your command callbacks, then add the same three pieces
at the end of the file:

```c
static int bar(int argc, char **argv, struct command *acmd, struct plugin *plugin)
{
	...
}

static struct command bar_cmd = {
	.name = "bar",
	.help = "foo bar",
	.fn = bar,
};

static struct command *commands[] = {
	&bar_cmd,
	NULL,
};

static struct plugin plugin = {
	.name = NVME_PLUGIN_NAME,
	.desc = "Foo plugin",
	.version = NVME_VERSION,
	/* .core = true,   -- for a "core" plugin, shown in its own section of `nvme help` */
};

NVME_PLUGIN_INIT(register_plugin)
{
	plugin_add_group(&plugin, NULL, commands);
	register_extension(&plugin);
}
```

Then add `plugins/foo/meson.build`, which appends the sources:

```meson
plugin_sources += [
    'plugins/foo/foo-nvme.c',
]
```

and add `'foo'` to the choices of the `plugins` option in
`meson_options.txt`.

The build gives the plugin its name, `NVME_PLUGIN_NAME`: the name of the
directory, unless `meson.build` sets `plugin_name = 'other'`. A plugin
which calls functions of another plugin names it in `plugin_needs`, as
`plugins/sandisk` does with `plugin_needs = ['wdc']`. A plugin which
needs a library nvme doesn't link adds its dependency to
`plugin_extra_deps`.

`NVME_PLUGIN_INIT()` defines the function which registers the plugin. In
a build with plugin modules (see `Documentation/guide/building.md`), every
plugin is a module of its own, which nvme loads when the plugin is used,
and the function runs then. Otherwise the plugin is linked into nvme and
the function runs at start, as a constructor. A module uses the
functions of nvme like a plugin linked in does.

"Core" vs. "vendor" plugin is just the `.core` flag on `struct plugin` --
it only affects which heading a plugin's listed under on `nvme help`. Both
kinds work identically otherwise.

A core plugin can also set `.group` to the title of a built-in group (see
above) it's thematically related to, e.g. `.group = "Features"` for the
`feat` plugin. When set, `nvme help` lists the plugin right after that
group's commands instead of in the flat "core NVMe/NVMeoF plugins" list.
This only affects display -- the plugin is still invoked as `nvme foo bar`,
not merged into the flat top-level command namespace.

#### Top-level commands in a plugin

A plugin can add top-level commands, `nvme bar` rather than `nvme foo bar`.
Its `NVME_PLUGIN_INIT()` function calls
`plugin_add_group(&builtin, title, commands)` with one of the titles of
`builtin_groups` in `src/nvme.c`. The title gives the commands their place
in `nvme help` and in the command lists. A plugin with only top-level
commands calls no `register_extension()` and sets
`plugin_extension = false` in its `meson.build`. The `meson.build` lists
the top-level commands and their aliases:

```meson
plugin_commands = ['bar', 'baz']
plugin_command_aliases = {'bar': 'old-bar'}
```

nvme looks a top-level command it doesn't have up in these lists and
loads the module. The `command-index` test checks that the lists name
exactly the commands of the plugin.

#### Multi-file plugins

A plugin can span multiple `.c` files (see `plugins/cmds-ocp` or
`plugins/solidigm` for real examples): put the `struct plugin` definition
and any shared declarations in a small header, and `#include` it from each
file. A plugin has one `NVME_PLUGIN_INIT()` function. To show the commands
of the other files under sub-headings in `nvme <plugin> help`, have it
call a function of each file which calls `plugin_add_group()` with that
file's commands and title.

### Add tests for a command

Every command that reads data from the device should have a mock test,
and, if it only reads and prints, an entry in the device fuzz target.
Neither needs hardware. `Documentation/guide/testing.md` describes the tools.

**Mock tests** run the real `nvme` binary against a mocked controller:
`tests/cli/libmock_nvme.c` intercepts the ioctls and hands every command
to a Python object in the test, which answers it (`tests/cli/nvme_mock.py`).
Vendor tests live in `tests/cli/<plugin>/`; `tests/cli/cmds_ocp/` (a shared
controller class, one file per command), `tests/cli/wdc/` (several
models) and `tests/cli/micron/` are examples. A test

1. subclasses the controller and fills in the answers: Identify data, log
   pages by log ID (and UUID index), features by feature ID;
2. sets up the model if the plugin checks one: the PCI IDs in the test's
   sysfs directory, the Identify Controller fields;
3. runs the command with normal and JSON output and checks the values
   that come from the device, not only the exit code;
4. is added to the `meson.build` of its directory.

Take the expected values from the specification of the log page or from a
real drive, not from what the code prints today, and use non-zero values
in every field so that a wrong offset shows. Check that the test fails
when the code is wrong, and run it in an ASan/UBSan build too
(`meson test -C .build-asan '<plugin> - *'`).

**The device fuzz target** (`tests/fuzz/fuzz-device.c`) runs commands
against the same mock, with every answer from the fuzzer. A command is
fuzzed only if it has an entry in the `commands[]` table there:

- Append new entries at the end; inputs select a command by its index.
- Only commands that read and print. Nothing that changes the device or
  writes a file, unless its output can go to `/dev/null`.
- A command behind a model check gets `.pci = true`, and the plugin's
  model IDs go into `PCI_IDS` in `scripts/fuzz/nvme_fuzz/device.py`.
- `scripts/fuzz/nvme-fuzz sweep --entries N` tries a new entry before a
  fuzz run; `nvme-fuzz coverage --entries N` shows whether it gets past
  its checks. The mock tests are the best seeds (`nvme-fuzz seeds`), so
  write the mock test first.
- Fix what the fuzzer finds before adding the entry, each fix in its own
  commit with its input as a regression seed in
  `tests/fuzz/corpus/device/`.

Before sending, compare the output of master and your branch on a real
drive if you have one: a mock only knows what its author assumed.

### Regenerating shell completions

nvme-cli ships bash, zsh, and PowerShell tab-completion scripts under
`completions/`. They are generated from the command and option metadata the
built `nvme` binary emits, committed to the source tree, and are **not**
regenerated during a normal build. A CI check rejects any change that leaves
them out of sync with the CLI.

After adding or changing a command, plugin, or option, regenerate and commit
the completions:

```shell
$ meson compile -C .build update-completions
$ git add completions/bash-nvme-completion.sh completions/_nvme completions/nvme-completion.ps1
$ git commit -s -m "completions: regenerate for <your change>"
```

Do this on **Linux** with the default (all-plugins) build. Windows and other
reduced builds leave some plugins out, so completions generated there would be
missing commands and fail the CI check.

See [completions/README](completions/README) for how the generator works and
how to install the completions locally.

### Updating the libnvme accessor functions

libnvme exposes auto-generated getter/setter accessor functions for its
ABI-stable opaque structs. Three sets of accessors are maintained — one for
common NVMe structs, one for NVMe-oF-specific structs and one for the sysfs
attributes which are read when they are used. The NVMe-oF set is separate so
that non-fabrics (e.g. embedded or PCIe-only) builds can exclude all fabrics
code entirely.

| Meson target | Input (`libnvme/src/nvme/`) | Generated files | Version script (`libnvme/src/`) |
|---|---|---|---|
| `update-common-accessors` | `private.h` | `accessors.{h,c,i}`, `fctx_field_tables.h` | `accessors.ld` |
| `update-fabrics-accessors` | `private-fabrics.h` | `accessors-fabrics.{h,c,i}` | `accessors-fabrics.ld` |
| `update-attr-accessors` | `attr_accessors_specs.py` | `attr-accessors.{h,c,i}`, `attr-accessors-{linux,freebsd,win}.c` | `attr-accessors.ld` |

The generated `.h` and `.c` files are in `libnvme/src/nvme/generated/`, the
files for the Python bindings (`.i` and `fctx_field_tables.h`) in
`libnvme/libnvme3/`. They are committed to the source tree and are **not**
regenerated during a normal build.

#### When to regenerate

Regeneration is needed whenever a `!generate-accessors` struct in
`private.h` or `private-fabrics.h` has a member added, removed, or renamed,
or an entry of `attr_accessors_specs.py` changes.

#### How to regenerate

To regenerate all sets at once:

```shell
$ meson compile -C .build update-accessors
```

Or regenerate only one set:

```shell
$ meson compile -C .build update-common-accessors
$ meson compile -C .build update-fabrics-accessors
$ meson compile -C .build update-attr-accessors
```

The scripts update the generated files when their content changes. Commit
the updated files afterward:

```shell
$ git add -u libnvme/src/nvme/generated libnvme/libnvme3
$ git commit -m "libnvme: regenerate accessors following <struct> changes"
```

#### Maintaining the .ld version-script files

The `.ld` files (`libnvme/src/accessors.ld` and
`libnvme/src/accessors-fabrics.ld`) are GNU linker version scripts that
control which accessor symbols are exported from the shared library and under
which ABI version label they were introduced (e.g. `LIBNVME_ACCESSORS_3`,
`LIBNVMF_ACCESSORS_3`).

These files are **not** updated automatically, because each new symbol must be
placed in the correct version section by the maintainer. Adding a symbol to an
already-published version section would break binary compatibility for
existing users of the library.

When the generator detects that the symbol list has drifted, it prints a
report like the following:

```
WARNING: accessors.ld needs manual attention.

  Symbols to ADD (new version section, e.g. LIBNVME_ACCESSORS_X_Y):
    libnvme_ctrl_get_new_field
    libnvme_ctrl_set_new_field
```

New symbols must be added to a **new** version section that chains the
previous one. For example, if the current latest section is
`LIBNVME_ACCESSORS_3`, add:

```
LIBNVME_ACCESSORS_4 {
    global:
        libnvme_ctrl_get_new_field;
        libnvme_ctrl_set_new_field;
} LIBNVME_ACCESSORS_3;
```

Then commit the updated `.ld` file together with the regenerated source files.

## Submitting changes

There are two ways to send code changes to the project. The first one
is by sending the changes to linux-nvme@lists.infradead.org. The
second one is by posting a pull request on Github. In both cases
please follow the Linux contributions guidelines as documented in
[Submitting patches](https://docs.kernel.org/process/submitting-patches.html).

That means the changes should be a clean series (no merges should be
present in a Github PR for example) and every commit should build.

See also [How to create a pull request on GitHub](https://opensource.com/article/19/7/create-pull-request-github).

### Commit conventions

The project follows the Linux kernel mailing list workflow,
thus commit messages should be structured like this:
```
<feature|plugin|subject>: <commit message>

<description of the feature>

Signed-off-by: My Name/alias <email@address.foo>
```

Example:

```
doc: added commit conventions to contribution guidelines

Show new contributors the project's commit guidelines

Signed-off-by: John Doe <j.doe@address.foo>
```

### How to clean up your series before creating a PR

This example here assumes the changes are in a branch called
fix-something, which branched away from master in the past. In the
meantime the upstream project has changed, hence the fix-something
branch is not based on the current HEAD. Before posting the PR, the
branch should be rebased on the current HEAD and retest everything.

For example, rebasing can be done by the following steps

```shell
# Update master branch
#   upstream == https://github.com/linux-nvme/nvme-cli.git
$ git switch master
$ git fetch --all
$ git reset --hard upstream/master

# Make sure all dependencies are up to date and make a sanity build
$ meson subprojects update
$ ninja -C .build

# Go back to the fix-something branch
$ git switch fix-something

# Rebase it to the current HEAD
$ git rebase master
[fixup all merge conflicts]
[retest]

# Push your changes to Github and trigger a PR
$ git push -u origin fix-something
```

## Maintaining a component

The `MAINTAINERS` file lists who looks after which part of the tree.
The NVME-CLI section covers every file. The other sections name the
maintainers of a component: a daemon such as `nvme-discoverd` or
`nvme-keysd`, or a vendor plugin. Each `M:` line carries the GitHub
handle, which is used to mention the maintainers on issues and pull
requests that touch their files.

To become a maintainer, or to hand a component over, send a pull
request that changes the `MAINTAINERS` entry. Ask the people you
replace and the new maintainers to ack it in the pull request.

### What is expected of a vendor plugin maintainer

A vendor plugin is only useful as long as somebody who knows the
vendor's devices looks after it. The core maintainers can't test vendor
specific log pages or features and can't tell whether a change matches
the vendor's firmware. A plugin maintainer is expected to:

- Review pull requests that touch the plugin and answer issues about
  it, within a few days. Changes to the core that affect all plugins
  (API renames, new helpers, fixes found by a tree-wide audit) are
  usually done by the core maintainers; review and test them on your
  devices.
- Fix bugs in the plugin, in particular the ones found by fuzzing,
  sanitizers, static analysis or security reports (see `SECURITY.md`).
  Plugins parse data from the device, so a missing length check is a
  security bug.
- Add tests: a mock test for every command, and a device fuzz entry for
  every command that only reads and prints (see "Add tests for a
  command"). Work on the open coverage issues for the plugin.
- Keep the output stable. Scripts depend on the JSON output; don't
  change its format without a good reason, and announce it in
  `NEWS.md`.
- Keep the `MAINTAINERS` entry current. When you leave the company or
  the role, hand the plugin over to a colleague.

A plugin without a maintainer is marked `S: Orphan`. The core
maintainers only take fixes for it on a best effort basis, and an
orphaned plugin will eventually be removed from the project: the number
of bug and security reports keeps growing, and nobody can verify fixes
for hardware they don't have. A vendor that can't provide a maintainer
can support the core maintainers instead, for example by sponsoring
tokens for AI-assisted fixing and testing.

## AI-assisted development (optional)

The [nvme-cli-ai](https://github.com/linux-nvme/nvme-cli-ai) companion
repository provides optional AI workflow resources for contributors who use
AI coding assistants. It contains shared project context, coding rules,
reusable skills, and assistant configuration files for the nvme-cli and
libnvme ecosystem.

Using nvme-cli-ai is entirely optional. The nvme-cli project has no dependency
on any AI tooling.

### Setup

Clone both repositories side-by-side under the same parent directory:

    workspace/
    ├── nvme-cli/
    └── nvme-cli-ai/

### Claude Code

Claude Code searches for configuration by walking up the directory tree from
the current working directory. Because nvme-cli-ai is a sibling repository,
use the --add-dir flag to include it when starting a session:

    $ claude --add-dir ../nvme-cli-ai

Skills under .claude/skills/ (such as the /nvme-spec verifier) are discovered
automatically from the added directory. The shared CLAUDE.md project context,
however, is not loaded from an --add-dir directory by default; to load it as
well, also set CLAUDE_CODE_ADDITIONAL_DIRECTORIES_CLAUDE_MD=1:

    $ CLAUDE_CODE_ADDITIONAL_DIRECTORIES_CLAUDE_MD=1 claude --add-dir ../nvme-cli-ai

### Adding tests with an assistant

Writing mock tests and fuzz table entries (see "Add tests for a command")
suits an assistant well. nvme-cli-ai's `.claude/rules/fuzzing.md` gives it
the rules of the fuzz table, how to get coverage past model checks, and
how to triage and fix findings. Give it precise input data:

- the layout of the log pages and features, from the specification or a
  firmware header;
- the output of the command on a real drive, normal and `-o json`, or a
  hex dump of the log (without serial numbers or customer data);
- the PCI IDs and Identify Controller fields of the models the plugin
  checks.

For example: "Add mock tests for `nvme <plugin> <command>` in
`tests/cli/<plugin>/` following `tests/cli/cmds_ocp/`. The log layout is in
`<file>`, the output of a real drive in `<file>`. Use non-zero values in
every field and check normal and JSON output. Then add the command to the
device fuzz table, sweep it and compare its coverage with and without the
mock seeds."

Review the result like any other patch before you sign it off: check that
the expected values match the specification and that the test fails on
broken code.

## Bug Reports

Bugs for the NVM Library project are tracked in our [GitHub Issues Database](https://github.com/linux-nvme/nvme-cli/issues).
