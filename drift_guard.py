#!/usr/bin/env python3
"""Permission Drift Guard for Claude Code.

Compares the Claude Code settings of a pull request (base vs head) and reports
only the changes that make the setup MORE permissive. Standard library only.
Loupe & Lettres, built with AI assistance. MIT license.

Exit codes: 0 = nothing at or above fail-on, 1 = findings at or above fail-on,
2 = usage or git error.
"""
import argparse
import json
import os
import re
import subprocess
import sys

SEVERITIES = ["low", "medium", "high", "critical"]
EMPTY_TREE = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
WATCHED = (".mcp.json", "settings.json", "settings.local.json")


# ---------------------------------------------------------------- rules ----
def load_rules(extra_path=None):
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "rules.json"), "r", encoding="utf-8") as fh:
        rules = json.load(fh)
    if extra_path:
        with open(extra_path, "r", encoding="utf-8") as fh:
            extra = json.load(fh)
        for key, value in extra.items():
            if isinstance(value, list) and isinstance(rules.get(key), list):
                for item in value:
                    if item not in rules[key]:
                        rules[key].append(item)
            elif isinstance(value, dict) and isinstance(rules.get(key), dict):
                rules[key].update(value)
            else:
                rules[key] = value
    return rules


def finding(rules, rule, severity, path, message):
    severity = rules.get("severity_overrides", {}).get(rule, severity)
    return {"rule": rule, "severity": severity, "path": path, "message": message}


# --------------------------------------------------------------- helpers ----
def parse_rule(text):
    """'Bash(npm test:*)' -> ('Bash', 'npm test:*'); 'Bash' -> ('Bash', None)."""
    m = re.match(r"^([A-Za-z0-9_.*-]+)(?:\((.*)\))?$", str(text).strip(), re.S)
    if not m:
        return str(text).strip(), None
    return m.group(1), m.group(2)


def normalize_rule(text):
    """Equivalent spellings compare equal ('rm:*' == 'rm *', './x' == 'x')."""
    tool, arg = parse_rule(text)
    if arg is None:
        return tool
    arg = arg.strip()
    if arg.endswith(":*"):
        arg = arg[:-2] + " *"
    if arg.startswith("./"):
        arg = arg[2:]
    arg = re.sub(r"\s+", " ", arg)
    return "%s(%s)" % (tool, arg)


def as_list(value):
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def get_perms(doc):
    perms = doc.get("permissions") if isinstance(doc, dict) else None
    return perms if isinstance(perms, dict) else {}


def redact(value):
    value = str(value)
    return value[:4] + "..." if len(value) > 8 else "***"


def short(text, limit=80):
    text = re.sub(r"\s+", " ", str(text))
    return text if len(text) <= limit else text[: limit - 3] + "..."


# ------------------------------------------------------ permission rules ----
def allow_severity(rule_text, rules):
    """Return (rule_id, severity, why) when an allow rule is broad, else None."""
    tool, arg = parse_rule(rule_text)
    if tool == "*":
        return "PDG001", "critical", "allows every tool"
    if tool == "Bash":
        a = (arg or "").strip()
        if arg is None or a in ("", "*", "**", ":*", "* *"):
            return "PDG001", "critical", "allows any shell command"
        if a.endswith("*"):
            base = re.sub(r"[: ]*\*+$", "", a).strip()
            first = os.path.basename(base.split(" ")[0]) if base else ""
            norm = " ".join([first] + base.split(" ")[1:]).strip()
            for phrase in rules["dangerous_phrases_high"]:
                if norm == phrase or norm.startswith(phrase + " "):
                    return "PDG002", "high", "wildcard on a destructive command (%s)" % phrase
            if norm in rules["dangerous_commands_high"]:
                return "PDG002", "high", "wildcard on '%s' lets the agent run arbitrary code or network calls" % norm
            if norm in rules["dangerous_commands_medium"]:
                return "PDG002", "medium", "wildcard on '%s' covers risky subcommands" % norm
        return None
    if tool in rules["bare_tools_medium"]:
        a = (arg or "").strip()
        if arg is None or a in ("", "*", "**", "/**", "//**", "domain:*"):
            return "PDG001", "medium", "'%s' is allowed without any path or domain limit" % tool
    return None


def check_permissions(base, head, path, rules, out):
    bp, hp = get_perms(base), get_perms(head)
    base_allow = set(normalize_rule(x) for x in as_list(bp.get("allow")))
    head_allow_raw = as_list(hp.get("allow"))
    head_allow = set(normalize_rule(x) for x in head_allow_raw)
    for raw in head_allow_raw:
        if normalize_rule(raw) in base_allow:
            continue
        hit = allow_severity(raw, rules)
        if hit:
            out.append(finding(rules, hit[0], hit[1], path, "New allow rule '%s': %s." % (short(raw), hit[2])))
    head_deny = set(normalize_rule(x) for x in as_list(hp.get("deny")))
    head_ask = set(normalize_rule(x) for x in as_list(hp.get("ask")))
    for gone in sorted(set(normalize_rule(x) for x in as_list(bp.get("deny"))) - head_deny):
        if gone in head_allow:
            out.append(finding(rules, "PDG003", "critical", path, "Deny rule '%s' moved to allow." % short(gone)))
        elif gone in head_ask:
            out.append(finding(rules, "PDG003", "medium", path, "Deny rule '%s' was downgraded to ask." % short(gone)))
        else:
            out.append(finding(rules, "PDG003", "high", path, "Deny rule '%s' was removed." % short(gone)))
    for gone in sorted(set(normalize_rule(x) for x in as_list(bp.get("ask"))) - head_ask):
        if gone in head_deny:
            continue
        if gone in head_allow:
            out.append(finding(rules, "PDG003", "high", path, "Ask rule '%s' moved to allow." % short(gone)))
        else:
            out.append(finding(rules, "PDG003", "medium", path, "Ask rule '%s' was removed." % short(gone)))
    bmode, hmode = bp.get("defaultMode"), hp.get("defaultMode")
    if hmode != bmode:
        if hmode == "bypassPermissions":
            out.append(finding(rules, "PDG004", "critical", path, "defaultMode is now bypassPermissions (no permission prompts)."))
        elif hmode == "acceptEdits" and bmode in (None, "default", "plan"):
            out.append(finding(rules, "PDG004", "medium", path, "defaultMode is now acceptEdits (file edits no longer need approval)."))
    if bp.get("disableBypassPermissionsMode") == "disable" and hp.get("disableBypassPermissionsMode") != "disable":
        out.append(finding(rules, "PDG004", "high", path, "disableBypassPermissionsMode no longer set to 'disable'."))
    for flag in ("enableAllProjectMcpServers", "skipDangerousModePermissionPrompt"):
        if head.get(flag) is True and base.get(flag) is not True:
            out.append(finding(rules, "PDG009", "high", path, "%s is now true (approvals are skipped)." % flag))
    base_dirs = set(as_list(bp.get("additionalDirectories")))
    risky = re.compile(rules["risky_dir_regex"])
    for d in as_list(hp.get("additionalDirectories")):
        if d not in base_dirs and risky.match(d.strip()):
            out.append(finding(rules, "PDG010", "medium", path, "additionalDirectories now includes the broad path '%s'." % short(d)))
    # custom rules (rules-file): required deny entries and forbidden allow patterns
    if os.path.basename(path) == "settings.json" and head:
        for req in rules.get("required_deny", []):
            if normalize_rule(req) not in head_deny:
                out.append(finding(rules, "PDG020", "high", path, "Required deny rule '%s' is missing." % short(req)))
    for pattern in rules.get("forbidden_allow_regexes", []):
        rx = re.compile(pattern)
        for raw in head_allow_raw:
            if normalize_rule(raw) not in base_allow and rx.search(raw):
                out.append(finding(rules, "PDG021", "high", path, "Allow rule '%s' matches the forbidden pattern '%s'." % (short(raw), short(pattern, 40))))


# ------------------------------------------------------------------ hooks ----
def hook_commands(doc):
    cmds = set()
    hooks = doc.get("hooks") if isinstance(doc, dict) else None
    if isinstance(hooks, dict):
        for entries in hooks.values():
            for entry in entries if isinstance(entries, list) else []:
                inner = entry.get("hooks") if isinstance(entry, dict) else None
                for h in inner if isinstance(inner, list) else []:
                    if isinstance(h, dict) and isinstance(h.get("command"), str):
                        cmds.add(h["command"])
    for key in ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper"):
        if isinstance(doc.get(key), str):
            cmds.add(doc[key])
    return cmds


def check_command_text(text, where, path, rules, out):
    for rx in rules["pipe_to_shell_regexes"]:
        if re.search(rx, text):
            out.append(finding(rules, "PDG007", "critical", path, "%s downloads and runs remote code: '%s'." % (where, short(text))))
            return
    for item in rules["hook_risky_regexes"]:
        if re.search(item["regex"], text):
            out.append(finding(rules, "PDG007", item["severity"], path, "%s %s: '%s'." % (where, item["why"], short(text))))


def check_hooks(base, head, path, rules, out):
    for cmd in sorted(hook_commands(head) - hook_commands(base)):
        check_command_text(cmd, "New hook or helper command", path, rules, out)


# -------------------------------------------------------------------- MCP ----
def version_pinned(spec):
    """'pkg@1.2.3' or '@scope/pkg@1.2.3' pinned; 'pkg', 'pkg@latest' not."""
    body = spec[1:] if spec.startswith("@") else spec
    if "@" not in body:
        return False
    ver = body.split("@", 1)[1]
    return bool(re.match(r"^[\^~]?v?\d+(\.(\d+|x))*([-+][\w.]+)?$", ver))


def first_package(args):
    for a in args:
        if not a.startswith("-"):
            return a
    return None


def mcp_runner_problem(server):
    cmd = os.path.basename(str(server.get("command", "")))
    args = as_list(server.get("args"))
    auto_yes = any(a in ("-y", "--yes") for a in args)
    if cmd in ("npx", "bunx"):
        pkg = first_package(args)
    elif cmd in ("pnpm", "yarn") and args and args[0] == "dlx":
        pkg, auto_yes = first_package(args[1:]), True
    elif cmd == "uvx":
        pkg, auto_yes = first_package(args), True
    elif cmd == "pipx" and args and args[0] == "run":
        pkg, auto_yes = first_package(args[1:]), True
    else:
        return None
    if not pkg or pkg.startswith((".", "/", "~")) or "://" in pkg or re.match(r"^[A-Za-z]:[\\/]", pkg):
        return None
    if cmd == "uvx":
        pinned = "==" in pkg or version_pinned(pkg)
    else:
        pinned = version_pinned(pkg)
    if pinned:
        return None
    return pkg, ("high" if auto_yes or cmd == "bunx" else "medium"), cmd, auto_yes


def mcp_servers(doc):
    srv = doc.get("mcpServers") if isinstance(doc, dict) else None
    return {k: v for k, v in srv.items() if isinstance(v, dict)} if isinstance(srv, dict) else {}


def check_mcp(base, head, path, rules, out):
    old = mcp_servers(base)
    for name, server in sorted(mcp_servers(head).items()):
        if old.get(name) == server:
            continue
        problem = mcp_runner_problem(server)
        if problem:
            pkg, sev, cmd, auto_yes = problem
            flag = " (automatic yes)" if auto_yes else ""
            out.append(finding(rules, "PDG006", sev, path, "MCP server '%s' launches the unpinned package '%s' via %s%s." % (short(name, 30), short(pkg, 50), cmd, flag)))
        url = server.get("url")
        if isinstance(url, str) and url.lower().startswith("http://"):
            if not re.match(r"^http://(localhost|127\.0\.0\.1|\[::1\])([:/]|$)", url.lower()):
                out.append(finding(rules, "PDG011", "medium", path, "MCP server '%s' uses a non-TLS remote URL." % short(name, 30)))
        text = " ".join([str(server.get("command", ""))] + as_list(server.get("args")))
        check_command_text(text, "MCP server '%s' command" % short(name, 30), path, rules, out)


# ---------------------------------------------------------------- secrets ----
def leaves(node, trail=()):
    if isinstance(node, dict):
        for k, v in node.items():
            for item in leaves(v, trail + (str(k),)):
                yield item
    elif isinstance(node, list):
        strings = [x for x in node if isinstance(x, str)]
        for x in node:
            if isinstance(x, (dict, list)):
                for item in leaves(x, trail):
                    yield item
        for i, s in enumerate(strings):
            prev = strings[i - 1] if i else None
            yield trail, s, prev
    elif isinstance(node, str):
        yield trail, node, None


def is_placeholder(value, rules):
    v = value.strip()
    return (not v) or bool(re.search(rules["placeholder_regex"], v))


def check_secrets(base, head, path, rules, out):
    old = set((t, v) for t, v, _ in leaves(base))
    key_rx = re.compile(rules["secret_key_name_regex"])
    flag_rx = re.compile(rules["secret_flag_regex"])
    seen = set()
    for trail, value, prev in leaves(head):
        if (trail, value) in old or (trail, value) in seen:
            continue
        seen.add((trail, value))
        where = ".".join(trail) or "(root)"
        if trail and trail[0] == "permissions":
            continue
        hit = None
        for rx in rules["secret_value_regexes"]:
            if re.search(rx, value) and not is_placeholder(value, rules):
                hit = "critical"
                break
        if not hit and trail and trail[0] != "hooks":
            last = trail[-1]
            skip_name = last in rules["key_name_ignore"] or re.search(rules["key_name_ignore_suffix_regex"], last)
            skip_value = re.match(rules["secret_value_ignore_regex"], value)
            if not skip_name and not skip_value and key_rx.search(last):
                if len(value) >= 8 and not value.isdigit() and value.lower() not in ("true", "false") and not is_placeholder(value, rules):
                    hit = "high"
            if not hit and prev is not None and flag_rx.match(prev) and not re.search(rules["secret_flag_exclude_regex"], prev) and not skip_value and len(value) >= 8 and not value.startswith("-") and not is_placeholder(value, rules):
                hit = "high"
            m = re.match(r"^(--?[A-Za-z0-9-]+)=(.+)$", value)
            if not hit and m and flag_rx.match(m.group(1)) and not re.search(rules["secret_flag_exclude_regex"], m.group(1)) and not re.match(rules["secret_value_ignore_regex"], m.group(2)) and len(m.group(2)) >= 8 and not is_placeholder(m.group(2), rules):
                hit = "high"
        if hit:
            out.append(finding(rules, "PDG008", hit, path, "Plaintext secret-like value at '%s' (%s). Use an environment variable reference instead." % (short(where, 60), redact(value))))


# ------------------------------------------------------------ orchestration ----
def parse_json(text):
    if text is None or not text.strip():
        return {}, None
    try:
        data = json.loads(text)
    except ValueError as exc:
        return {}, str(exc)
    return (data if isinstance(data, dict) else {}), None


def analyze_pair(path, base_text, head_text, rules):
    """Findings for one file. base_text None = file absent on base side."""
    out = []
    base, _ = parse_json(base_text)
    head, err = parse_json(head_text)
    if head_text is not None and err:
        out.append(finding(rules, "PDG012", "medium", path, "File is not valid JSON, Claude Code may ignore it: %s." % short(err, 60)))
        return filter_ignored(out, rules)
    new_file = base_text is None and head_text is not None
    if os.path.basename(path) == "settings.local.json" and new_file:
        out.append(finding(rules, "PDG005", "medium", path, "settings.local.json is versioned; it is meant to stay personal and git-ignored."))
    check_permissions(base, head, path, rules, out)
    check_hooks(base, head, path, rules, out)
    check_mcp(base, head, path, rules, out)
    check_secrets(base, head, path, rules, out)
    return filter_ignored(out, rules)


def filter_ignored(items, rules):
    ignore = set(rules.get("ignore_rules", []))
    return [f for f in items if f["rule"] not in ignore]


def is_watched(path):
    base = os.path.basename(path)
    if base == ".mcp.json":
        return True
    return base in ("settings.json", "settings.local.json") and os.path.basename(os.path.dirname(path)) == ".claude"


def git(args, cwd):
    return subprocess.run(["git"] + args, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)


def ensure_commit(rev, cwd):
    if git(["cat-file", "-e", rev + "^{commit}"], cwd).returncode == 0:
        return True
    git(["fetch", "--no-tags", "--depth=1", "origin", rev], cwd)
    return git(["cat-file", "-e", rev + "^{commit}"], cwd).returncode == 0


def read_at(rev, path, cwd):
    res = git(["show", "%s:%s" % (rev, path)], cwd)
    return res.stdout if res.returncode == 0 else None


def run_diff(base_rev, head_rev, cwd, rules, mode):
    if mode == "full":
        names = git(["ls-tree", "-r", "--name-only", head_rev], cwd).stdout.split("\n")
        paths = [p for p in names if p and is_watched(p)]
        base_rev = None
    else:
        res = git(["diff", "--name-only", "--no-renames", base_rev, head_rev], cwd)
        if res.returncode != 0:
            raise RuntimeError("git diff failed: " + res.stderr.strip())
        paths = [p for p in res.stdout.split("\n") if p and is_watched(p)]
    found = []
    for p in sorted(paths):
        base_text = read_at(base_rev, p, cwd) if base_rev else None
        head_text = read_at(head_rev, p, cwd)
        if head_text is None and base_text is None:
            continue
        found.extend(analyze_pair(p, base_text, head_text if head_text is not None else "", rules))
    return paths, found


# ----------------------------------------------------------------- output ----
def worst(items):
    return max([SEVERITIES.index(f["severity"]) for f in items], default=-1)


def escape_data(text):
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def escape_prop(text):
    return escape_data(text).replace(":", "%3A").replace(",", "%2C")


def render_summary(paths, items, fail_on, mode):
    lines = ["## Permission Drift Guard for Claude Code", ""]
    lines.append("Mode: `%s`. Files checked: %d. Findings: %d." % (mode, len(paths), len(items)))
    lines.append("")
    if not items:
        lines.append("No Claude Code permission loosening found in the changed settings files.")
    else:
        lines.append("| Severity | Rule | File | What changed |")
        lines.append("|---|---|---|---|")
        for f in sorted(items, key=lambda x: -SEVERITIES.index(x["severity"])):
            msg = f["message"].replace("|", "/")
            lines.append("| %s | %s | `%s` | %s |" % (f["severity"], f["rule"], f["path"], msg))
        lines.append("")
        lines.append("Build fails at severity `%s` or above." % fail_on)
    lines.append("")
    lines.append("_Loupe & Lettres, built with AI assistance. A review aid, not a security guarantee._")
    return "\n".join(lines) + "\n"


def emit(paths, items, fail_on, mode, env):
    for f in items:
        level = "error" if SEVERITIES.index(f["severity"]) >= SEVERITIES.index("high") else "warning"
        print("::%s file=%s,title=%s::%s" % (level, escape_prop(f["path"]), escape_prop("%s %s" % (f["rule"], f["severity"])), escape_data(f["message"])))
        print("[%s] %s %s: %s" % (f["severity"], f["rule"], f["path"], f["message"]))
    if not items:
        print("Permission Drift Guard: no loosening found (%d file(s) checked)." % len(paths))
    summary = render_summary(paths, items, fail_on, mode)
    target = env.get("GITHUB_STEP_SUMMARY")
    if target:
        with open(target, "a", encoding="utf-8") as fh:
            fh.write(summary)
    outputs = env.get("GITHUB_OUTPUT")
    if outputs:
        top = worst(items)
        with open(outputs, "a", encoding="utf-8") as fh:
            fh.write("findings-count=%d\n" % len(items))
            fh.write("highest-severity=%s\n" % (SEVERITIES[top] if top >= 0 else "none"))


def main(argv=None, env=None):
    env = os.environ if env is None else env
    ap = argparse.ArgumentParser(description="Report Claude Code settings changes that loosen permissions.")
    ap.add_argument("--base", default=env.get("INPUT_BASE_REF", ""))
    ap.add_argument("--head", default=env.get("INPUT_HEAD_REF", "") or "HEAD")
    ap.add_argument("--fail-on", default=env.get("INPUT_FAIL_ON", "") or "high")
    ap.add_argument("--mode", default=env.get("INPUT_MODE", "") or "diff")
    ap.add_argument("--rules-file", default=env.get("INPUT_RULES_FILE", ""))
    ap.add_argument("--repo", default=env.get("INPUT_WORKING_DIRECTORY", "") or ".")
    args = ap.parse_args(argv)
    if args.fail_on not in SEVERITIES + ["none"]:
        print("Error: fail-on must be one of low, medium, high, critical, none.", file=sys.stderr)
        return 2
    if args.mode not in ("diff", "full"):
        print("Error: mode must be diff or full.", file=sys.stderr)
        return 2
    try:
        rules = load_rules(args.rules_file or None)
    except (OSError, ValueError) as exc:
        print("Error: cannot read rules: %s" % exc, file=sys.stderr)
        return 2
    cwd = args.repo
    head = args.head
    if not ensure_commit(head, cwd):
        print("Error: head revision '%s' not found." % head, file=sys.stderr)
        return 2
    base = args.base
    if args.mode == "diff":
        if not base:
            base = head + "^1" if git(["rev-parse", "--verify", "-q", head + "^1"], cwd).returncode == 0 else EMPTY_TREE
        elif base != EMPTY_TREE and not ensure_commit(base, cwd):
            print("Error: base revision '%s' not found. Use actions/checkout with fetch-depth: 0." % base, file=sys.stderr)
            return 2
    try:
        paths, items = run_diff(base, head, cwd, rules, args.mode)
    except RuntimeError as exc:
        print("Error: %s" % exc, file=sys.stderr)
        return 2
    emit(paths, items, args.fail_on, args.mode, env)
    if args.fail_on != "none" and worst(items) >= SEVERITIES.index(args.fail_on):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
