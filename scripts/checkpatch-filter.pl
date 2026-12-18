#!/usr/bin/perl
# SPDX-License-Identifier: GPL-2.0-or-later
#
# Read checkpatch output on stdin and drop known false positives.
# Exit 1 if an ERROR or WARNING remains.
#
# checkpatch does not recognize __cleanup_* declarations as variable
# declarations. It reports "Missing a blank line after declarations"
# when one is next to another declaration.
#
# A test prints its own name. checkpatch reports the literal name and
# suggests __func__. With __func__, checkpatch reports "Unnecessary
# ftrace-like logging". No form passes, so drop the first warning for
# files in a tests/ directory.
#
# The shell completions in completions/ are generated. Their lines are
# as long as the generator makes them, so drop line length warnings for
# them.
#
# volatile sig_atomic_t is the type POSIX guarantees a signal handler
# can access, so checkpatch's "volatile is usually wrong" warning is a
# false positive for it. Drop that warning when the flagged line
# declares a sig_atomic_t.

use strict;
use warnings;

my $found = 0;

while (my $line = <STDIN>) {
	if ($line =~ /^WARNING: Missing a blank line after declarations/) {
		my $context = <STDIN> // '';
		my $prev = <STDIN> // '';
		my $cur = <STDIN> // '';

		next if $prev =~ /__cleanup/ || $cur =~ /__cleanup/;
		$line .= $context . $prev . $cur;
	}
	if ($line =~ /^WARNING: Prefer using '"%s\.\.\.", __func__'/) {
		my $file = <STDIN> // '';
		my $code = <STDIN> // '';
		my $blank = <STDIN> // '';

		next if $file =~ m{^#\d+: FILE: (?:.*/)?tests/};
		$line .= $file . $code . $blank;
	}
	if ($line =~ /^WARNING: line length of \d+ exceeds/) {
		my $file = <STDIN> // '';
		my $code = <STDIN> // '';
		my $blank = <STDIN> // '';

		next if $file =~ m{^#\d+: FILE: completions/};
		$line .= $file . $code . $blank;
	}
	if ($line =~ /^WARNING: Use of volatile is usually wrong/) {
		my $file = <STDIN> // '';
		my $code = <STDIN> // '';
		my $blank = <STDIN> // '';

		next if $code =~ /\bvolatile\s+sig_atomic_t\b/;
		$line .= $file . $code . $blank;
	}
	$found = 1 if $line =~ /^(ERROR|WARNING):/;
	print $line;
}

exit $found;
