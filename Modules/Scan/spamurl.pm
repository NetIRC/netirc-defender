#
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (c) 2026 NetIRC Defender
#
# NetIRC Defender V3 - network security service
# Channel PRIVMSG/NOTICE spam patterns → automatic G-line (rotating nick/ident/IP).

package Modules::Scan::spamurl;

use strict;
use warnings;

use constant _PATTERN_MAX => 512;
use constant _REASON_MAX  => 200;

my %rules;       # pattern => { reason => ..., duration => sec }
my @rule_qr;     # [ qr, reason, duration, pattern ]
my @watch_chans; # channels the bot must join to see PRIVMSG (P10)
my $watch_joined = 0;
my $scanned = 0;
my $matched = 0;
my $glined  = 0;
my $skipped = 0; # oper/service/whitelist-ish skips after match
my %recent_gline; # lc_mask => expire_ts (anti-repeat console noise)

sub _dsp {
	my ($s) = @_;
	return '' unless defined $s;
	$s =~ s/\\(.)/$1/g;
	return $s;
}

sub _default_duration {
	my $v = $main::dataValues{'spamurl_gline_sec'};
	$v = 86400 unless defined $v && $v =~ /^[0-9]+$/;
	$v = int($v);
	return 600 if $v < 60;
	return 604800 if $v > 604800;    # 7d max
	return $v;
}

sub _min_pattern_len {
	my $v = $main::dataValues{'spamurl_min_pattern_len'};
	$v = 4 unless defined $v && $v =~ /^[0-9]+$/;
	$v = int($v);
	return 1 if $v < 1;
	return 64 if $v > 64;
	return $v;
}

sub _load_watch_channels {
	@watch_chans = ();
	my $raw = $main::dataValues{'spamurl_watch_channels'} // '';
	$raw =~ s/^\s+|\s+$//g;
	return if $raw eq '';
	for my $ch (split(/,/, $raw)) {
		$ch =~ s/^\s+|\s+$//g;
		next unless $ch =~ /^[#&+!]/;
		next if defined $main::mychan && lc($ch) eq lc($main::mychan);
		push @watch_chans, $ch;
	}
}

# P10 only delivers channel PRIVMSG to servers that have a member in-channel.
# Join configured watch channels once the link is past netburst.
sub handle_expire {
	return if $watch_joined;
	return if ($main::NETJOIN // 1) == 1;
	return unless @watch_chans;
	return unless defined &main::service_join;
	for my $ch (@watch_chans) {
		eval { main::service_join($ch) };
		print "[spamurl] service_join($ch): $@" if $@;
	}
	$watch_joined = 1;
	my $list = join(', ', @watch_chans);
	print "[spamurl] joined watch channel(s): $list\n";
}

sub _parse_duration {
	my ($s) = @_;
	return undef unless defined $s && $s ne '';
	return 0 + $s if $s =~ /^\d+$/;
	if ($s =~ /^(\d+)\s*([smhdw])$/i) {
		my ($n, $u) = ($1, lc $2);
		return $n if $u eq 's';
		return $n * 60 if $u eq 'm';
		return $n * 3600 if $u eq 'h';
		return $n * 86400 if $u eq 'd';
		return $n * 604800 if $u eq 'w';
	}
	return undef;
}

sub _format_dur {
	my ($sec) = @_;
	$sec = 0 unless defined $sec && $sec =~ /^\d+$/;
	$sec = 0 + $sec;
	return '0s' if $sec <= 0;
	my $d = int($sec / 86400); $sec %= 86400;
	my $h = int($sec / 3600);  $sec %= 3600;
	my $m = int($sec / 60);    $sec %= 60;
	my @p;
	push @p, "${d}d" if $d;
	push @p, "${h}h" if $h;
	push @p, "${m}m" if $m;
	push @p, "${sec}s" if $sec || !@p;
	return join(' ', @p);
}

sub _rebuild_rules {
	@rule_qr = ();
	for my $pat (sort keys %rules) {
		next if !defined $pat || $pat eq '';
		my $qr = eval { qr/$pat/i };
		if (!$qr) {
			warn "[spamurl] skip invalid pattern: $pat — $@\n";
			next;
		}
		my $r = $rules{$pat};
		push @rule_qr, [ $qr, $r->{reason}, $r->{duration}, $pat ];
	}
}

sub _save_rules {
	my $path = "$main::dir/spamurl.conf";
	open my $fh, '>', $path or do {
		warn "[spamurl] cannot write $path: $!\n";
		return 0;
	};
	print {$fh} "# pattern\\tduration_sec\\treason  (managed by spamurl add/del; rehash reloads)\n";
	for my $pat (sort keys %rules) {
		my $r = $rules{$pat};
		my $reason = $r->{reason} // '';
		$reason =~ s/[\t\r\n]+/ /g;
		print {$fh} "$pat\t$r->{duration}\t$reason\n";
	}
	close $fh;
	return 1;
}

sub _load_rules {
	%rules = ();
	my $path = "$main::dir/spamurl.conf";
	open my $fh, '<', $path or do {
		print "[spamurl] no spamurl.conf — add patterns with spamurl add, or copy spamurl.conf.example.\n";
		_rebuild_rules();
		return;
	};
	while (my $line = <$fh>) {
		chomp $line;
		$line =~ s/\r\z//;
		next if $line =~ /^\s*$/ || $line =~ /^\s*#/;
		my @f = split(/\t/, $line, 3);
		next unless @f >= 2;
		my ($pat, $dur, $reason);
		if (@f == 2) {
			($pat, $reason) = @f;
			$dur = _default_duration();
		}
		else {
			($pat, $dur, $reason) = @f;
			my $parsed = _parse_duration($dur);
			if (!defined $parsed) {
				# Middle field was not a duration: treat as "pattern\treason with tabs"
				$reason = "$dur\t$reason";
				$dur = _default_duration();
			}
			else {
				$dur = $parsed;
			}
		}
		$pat =~ s/^\s+|\s+$//g if defined $pat;
		$reason = '' unless defined $reason;
		$reason =~ s/^\s+|\s+$//g;
		next if !defined $pat || $pat eq '';
		next if length($pat) > _PATTERN_MAX;
		next if length($pat) < _min_pattern_len();
		$dur = _default_duration() if !defined $dur || $dur < 60;
		$dur = 604800 if $dur > 604800;
		$reason = substr($reason, 0, _REASON_MAX) if length($reason) > _REASON_MAX;
		$reason = 'channel spam' if $reason eq '';
		$rules{$pat} = { reason => $reason, duration => int($dur) };
	}
	close $fh;
	_rebuild_rules();
	print "[spamurl] loaded " . (scalar keys %rules) . " pattern(s).\n";
}

sub _gline_host_for_nick {
	my ($nick) = @_;
	return undef unless defined $nick && $nick ne '';
	if (defined &main::client_link_info) {
		my $info = eval { main::client_link_info($nick) };
		if ($info && ref($info) eq 'HASH') {
			my $ip = $info->{client_ip};
			return $ip if defined $ip && $ip ne '';
		}
	}
	my $gh = eval { main::gethost($nick) };
	return undef unless defined $gh && $gh ne '';
	if ($gh =~ /@/) {
		my $tail = (split(/@/, $gh, 2))[1];
		return $tail if defined $tail && $tail ne '';
	}
	return $gh;
}

sub _should_exempt_nick {
	my ($nick) = @_;
	return 1 unless defined $nick && $nick ne '';
	return 1 if defined $main::botnick && lc($nick) eq lc($main::botnick);
	return 1 if defined &main::isoper && main::isoper($nick);
	return 1 if defined &main::isservice && main::isservice($nick);
	return 0;
}

sub _strip_irc_fmt {
	my ($s) = @_;
	return '' unless defined $s;
	$s =~ s/\x03(?:\d{1,2}(?:,\d{1,2})?)?//g;
	$s =~ s/[\x02\x0F\x16\x1F\x1D]//g;
	return $s;
}

sub _enforce_on_text {
	my ($nick, $target, $text) = @_;
	return if ($main::NETJOIN // 0) == 1;
	return unless defined $target && $target =~ /^[#&+!]/;
	# Commands only on control channel; do not auto-G-line there.
	return if defined $main::mychan && lc($target) eq lc($main::mychan);

	$text = _strip_irc_fmt($text);
	return if $text eq '' || $text =~ /^\001/;    # skip CTCP

	$scanned++;
	return unless @rule_qr;

	my ($hit_reason, $hit_dur, $hit_pat);
	for my $ent (@rule_qr) {
		my ($qr, $reason, $dur, $pat) = @$ent;
		if ($text =~ $qr) {
			$hit_reason = $reason;
			$hit_dur    = $dur;
			$hit_pat    = $pat;
			last;
		}
	}
	return unless defined $hit_pat;

	$matched++;
	if (_should_exempt_nick($nick)) {
		$skipped++;
		main::_cmsg(
			"\002[SPAMURL]\002 Match for \002$nick\002 in \002$target\002 (pattern \002$hit_pat\002) — skipped (oper/service/bot).",
			"\00305\002[SPAMURL]\017 \00306Match\017 \00302$nick\017 \00306in\017 \00302$target\017 \00306(pattern\017 \00302$hit_pat\017\00306) — skipped (oper/service/bot).\017"
		);
		return;
	}

	my $host = _gline_host_for_nick($nick);
	if (!defined $host || $host eq '') {
		main::_cmsg(
			"\002[SPAMURL]\002 Match for \002$nick\002 in \002$target\002 but no host/IP in cache — not glined.",
			"\00305\002[SPAMURL]\017 \00306Match\017 \00302$nick\017 \00306in\017 \00302$target\017 \00306but no host/IP — not glined.\017"
		);
		return;
	}

	my $mask = '*@' . $host;
	my $now  = time;
	if (exists $recent_gline{ lc $mask } && $recent_gline{ lc $mask } > $now) {
		return;
	}
	$recent_gline{ lc $mask } = $now + 30;
	# prune occasionally
	if (scalar(keys %recent_gline) > 512) {
		for my $k (keys %recent_gline) {
			delete $recent_gline{$k} if $recent_gline{$k} <= $now;
		}
	}

	my $why = "Channel spam blocked ($hit_reason)";
	main::gline($mask, $hit_dur, $why);
	if (defined &Modules::Scan::gline::register_local_gline) {
		Modules::Scan::gline::register_local_gline('spamurl', $mask, $hit_dur, $why);
	}
	$glined++;
	my $dur_h = _format_dur($hit_dur);
	main::_cmsg(
		"\002[SPAMURL]\002 Glined \002$nick\002 (\002$mask\002) from \002$target\002 — pattern \002$hit_pat\002 — \002$dur_h\002 — $hit_reason",
		"\00305\002[SPAMURL]\017 \00304Glined\017 \00302\002$nick\017 \00306(\00302$mask\00306) from\017 \00302$target\017 \00306— pattern\017 \00302$hit_pat\017 \00306—\017 \00302$dur_h\017 \00306—\017 \00306$hit_reason\017"
	);
}

sub handle_mode  { }
sub handle_topic { }
sub handle_join  { }
sub handle_part  { }
sub scan_user    { }

sub stats {
	main::message("Spamurl patterns loaded:     \002" . (scalar keys %rules) . "\002");
	main::message("Watch channels:              \002" . (@watch_chans ? join(', ', @watch_chans) : '(none — bot must be in the spam channel)') . "\002");
	main::message("Watch channels joined:       \002" . ($watch_joined ? 'yes' : 'pending/netburst') . "\002");
	main::message("Channel messages scanned:    \002$scanned\002");
	main::message("Pattern matches:             \002$matched\002");
	main::message("G-lines issued:              \002$glined\002");
	main::message("Matches skipped (exempt):    \002$skipped\002");
	main::message("Default G-line duration:     \002" . _format_dur(_default_duration()) . "\002");
}

sub handle_notice {
	my ($nick, $ident, $host, $target, $notice) = @_;
	$nick   = _dsp($nick);
	$target = _dsp($target);
	$notice = _dsp($notice);
	_enforce_on_text($nick, $target, $notice);
}

sub handle_privmsg {
	my ($nick, $ident, $host, $target, $msg) = @_;
	$nick   = _dsp($nick);
	$ident  = _dsp($ident);
	$host   = _dsp($host);
	$target = _dsp($target);
	$msg    = _dsp($msg);

	# Operator commands on control channel
	if (defined $main::mychan && $target =~ /^\Q$main::mychan\E$/i) {
		if ($msg =~ /^spamurl(?:\s+(.*))?$/i) {
			my $rest = defined $1 ? $1 : '';
			$rest =~ s/^\s+|\s+$//g;
			if (!main::_is_ircop($nick)) {
				main::_deny_ircop_only('spamurl');
				return;
			}
			_cmd($nick, $rest);
		}
		return;
	}

	_enforce_on_text($nick, $target, $msg);
}

sub _cmd {
	my ($who, $rest) = @_;
	$rest = '' unless defined $rest;

	if ($rest eq '' || $rest =~ /^help$/i) {
		cmd_help();
		return;
	}

	if ($rest =~ /^list$/i) {
		if (!keys %rules) {
			main::_cmsg(
				"\002[SPAMURL]\002 No patterns defined. Use \002spamurl add <pattern> [duration] <reason>\002.",
				"\00305\002[SPAMURL]\017 \00306No patterns. Use\017 \00302\002spamurl add <pattern> [duration] <reason>\017\00306.\017"
			);
			return;
		}
		main::_cmsg(
			"\002[SPAMURL]\002 Patterns (" . (scalar keys %rules) . "):",
			"\00305\002[SPAMURL]\017 \00306Patterns (\00302" . (scalar keys %rules) . "\00306):\017"
		);
		for my $pat (sort keys %rules) {
			my $r = $rules{$pat};
			my $dh = _format_dur($r->{duration});
			main::_cmsg(
				"  \002$pat\002  $dh  — $r->{reason}",
				"\00305  \00302\002$pat\017  \00306$dh\017 \00306—\017 \00306$r->{reason}\017"
			);
		}
		return;
	}

	if ($rest =~ /^del\s+(.+)$/i) {
		my $pat = $1;
		$pat =~ s/^\s+|\s+$//g;
		if (!exists $rules{$pat}) {
			main::_cmsg(
				"\002[SPAMURL]\002 No such pattern: \002$pat\002",
				"\00305\002[SPAMURL]\017 \00304No such pattern:\017 \00302\002$pat\017"
			);
			return;
		}
		delete $rules{$pat};
		_rebuild_rules();
		_save_rules();
		main::_cmsg(
			"\002[SPAMURL]\002 Deleted pattern \002$pat\002.",
			"\00305\002[SPAMURL]\017 \00306Deleted pattern\017 \00302\002$pat\017\00306.\017"
		);
		return;
	}

	if ($rest =~ /^add\s+(\S+)\s+(.+)$/i) {
		my $pat  = $1;
		my $tail = $2;
		$pat =~ s/^\s+|\s+$//g;
		$tail =~ s/^\s+|\s+$//g;

		if (length($pat) > _PATTERN_MAX) {
			main::_cmsg(
				"\002[SPAMURL]\002 Pattern too long (max " . _PATTERN_MAX . ").",
				"\00305\002[SPAMURL]\017 \00304Pattern too long\017 \00306(max \00302" . _PATTERN_MAX . "\00306).\017"
			);
			return;
		}
		if (length($pat) < _min_pattern_len()) {
			main::_cmsg(
				"\002[SPAMURL]\002 Pattern too short (min " . _min_pattern_len() . ") — avoid accidental matches.",
				"\00305\002[SPAMURL]\017 \00304Pattern too short\017 \00306(min \00302" . _min_pattern_len() . "\00306).\017"
			);
			return;
		}

		my $dur = _default_duration();
		my $reason = $tail;
		if ($tail =~ /^(\S+)\s+(.+)$/) {
			my ($maybe_dur, $rest_reason) = ($1, $2);
			my $parsed = _parse_duration($maybe_dur);
			if (defined $parsed) {
				$dur = $parsed;
				$reason = $rest_reason;
			}
		}
		$dur = 600 if $dur < 60;
		$dur = 604800 if $dur > 604800;
		$reason =~ s/^\s+|\s+$//g;
		$reason = 'channel spam' if $reason eq '';
		$reason = substr($reason, 0, _REASON_MAX) if length($reason) > _REASON_MAX;

		my $qr = eval { qr/$pat/i };
		if (!$qr) {
			main::_cmsg(
				"\002[SPAMURL]\002 Invalid Perl regex: \002$pat\002 — $@",
				"\00305\002[SPAMURL]\017 \00304Invalid Perl regex:\017 \00302\002$pat\017"
			);
			return;
		}
		if ($pat =~ /\Q.*\E.*?\Q.*\E/) {
			main::_cmsg(
				"\002[SPAMURL]\002 Note: multiple \002.*\002 can be CPU-heavy — keep patterns specific (domains/URLs).",
				"\00305\002[SPAMURL]\017 \00306Note: multiple\017 \00302.*\017 \00306can be heavy — prefer specific domains/URLs.\017"
			);
		}

		$rules{$pat} = { reason => $reason, duration => int($dur) };
		_rebuild_rules();
		_save_rules();
		my $dh = _format_dur($dur);
		main::_cmsg(
			"\002[SPAMURL]\002 Added \002$pat\002 — G-line \002$dh\002 — $reason",
			"\00305\002[SPAMURL]\017 \00306Added\017 \00302\002$pat\017 \00306— G-line\017 \00302$dh\017 \00306—\017 \00306$reason\017"
		);
		return;
	}

	main::_cmsg(
		"\002[SPAMURL]\002 Unknown command. Try \002spamurl help\002.",
		"\00305\002[SPAMURL]\017 \00306Unknown command. Try\017 \00302\002spamurl help\017\00306.\017"
	);
}

sub cmd_help {
	main::_cmsg(
		"\002[SPAMURL]\002 Auto G-line when channel PRIVMSG/NOTICE matches a saved regex (rotating nick/ident/IP). File: \002spamurl.conf\002. Set \002spamurl_watch_channels\002 so the bot joins those channels (P10 only delivers PRIVMSG in-channel).",
		"\00305\002[SPAMURL]\017 \00306Auto G-line on channel text match. File:\017 \00302spamurl.conf\017\00306. Set\017 \00302spamurl_watch_channels\017 \00306so the bot can see spam.\017"
	);
	main::_cmsg(
		"\002[SPAMURL]\002 Commands: \002spamurl add <pattern> [duration] <reason>\002 | \002spamurl del <pattern>\002 | \002spamurl list\002. Duration: \0023600\002 / \0021h\002 / \0021d\002.",
		"\00305\002[SPAMURL]\017 \00306Commands:\017 \00302add <pattern> [duration] <reason>\017 \00306|\017 \00302del\017 \00306|\017 \00302list\017\00306.\017"
	);
	main::_cmsg(
		"\002[SPAMURL]\002 Example: \002spamurl add evil\\.example\\.com 1d spam domain\002 (escape dots). Skips opers/services/bot; prefers real client IP for the G-line mask.",
		"\00305\002[SPAMURL]\017 \00306Example:\017 \00302spamurl add evil\\.example\\.com 1d spam domain\017\00306. Prefers real IP.\017"
	);
}

sub init {
	if (!main::depends("core-v1")) {
		print "This module requires NetIRC Defender with the core link API (core-v1).\n";
		exit(0);
	}
	main::provides("spamurl");
	$scanned = 0;
	$matched = 0;
	$glined  = 0;
	$skipped = 0;
	$watch_joined = 0;
	%recent_gline = ();
	_load_watch_channels();
	_load_rules();
}

1;
