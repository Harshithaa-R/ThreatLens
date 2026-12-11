from threatlens.auth import (AUTH_RULES, build_windows, is_sudo_shell, make_synthetic_auth,
                             parse_auth_lines, run_auth_rules)

LINES = [
    "Dec 10 14:02:11 web01 sshd[1234]: Failed password for invalid user admin from 203.0.113.9 port 51234 ssh2",
    "Dec  9 03:02:11 web01 sshd[1235]: Failed password for root from 203.0.113.9 port 51235 ssh2",
    "Dec 10 14:03:00 web01 sshd[1236]: Accepted publickey for alice from 10.0.0.5 port 4242 ssh2",
    "Dec 10 14:04:00 web01 sudo: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/bash",
    "Dec 10 14:05:00 web01 CRON[99]: pam_unix(cron:session): session opened",
]


def test_parser_extracts_events():
    ev = parse_auth_lines(LINES, year=2026)
    assert list(ev["event"]) == ["failed", "failed", "accepted", "sudo"]
    assert ev.loc[0, "invalid_user"] and ev.loc[0, "user"] == "admin" and ev.loc[0, "src_ip"] == "203.0.113.9"
    assert is_sudo_shell(ev.iloc[3])


def test_windows_and_brute_force_rule():
    lines = [f"Dec 10 14:02:{s:02d} web01 sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2" for s in range(12)]
    w = build_windows(parse_auth_lines(lines, year=2026))
    assert len(w) == 1 and w.loc[0, "n_failed"] == 12
    hits = run_auth_rules(w)
    assert hits["ssh_brute_force"].iloc[0]


def test_synthetic_attackers_trigger_expected_rules():
    lines, attackers = make_synthetic_auth(days=4, seed=3)
    w = build_windows(parse_auth_lines(lines, year=2026))
    hits = run_auth_rules(w)
    flagged = set(w.loc[hits.any(axis=1), "src_ip"])
    assert set(attackers) <= flagged
