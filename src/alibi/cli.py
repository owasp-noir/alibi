"""Command line entry point."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import snapshot

# The report modules are imported where a format is chosen, not here. Only
# one of the three ever runs, `sarif` pulls importlib.metadata behind it, and
# `history` is reached by one subcommand out of three.

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2


def split_passthrough(argv: list[str]) -> tuple[list[str], list[str]]:
    """Everything after a bare `--` belongs to noir.

    `--noir-arg` exists to hand noir a flag, and argparse rejects a value that
    starts with a dash -- so the one thing the option is for came back as a
    usage block. The joined form works, and now so does the convention people
    reach for first: `alibi scan . -- --exclude-path '**/tests/**'`.
    """
    if "--" not in argv:
        return argv, []
    cut = argv.index("--")
    return argv[:cut], argv[cut + 1:]


def _reporter(fmt: str):
    """The one report module this run will use.

    Importing all three costs every scan the two it will not call. `sarif`
    is the expensive one -- it reads the installed version, which imports
    importlib.metadata, 19 ms on its own.
    """
    if fmt == "json":
        from .report import json_report
        return json_report
    if fmt == "sarif":
        from .report import sarif
        return sarif
    from .report import text
    return text


class _PrintVersion(argparse.Action):
    """`--version`, without reading the version until it is asked for.

    argparse's built-in `version` action takes the string when the parser is
    built, which imports importlib.metadata on every run -- see the module
    docstring in `alibi/__init__.py`.
    """

    def __call__(self, parser, namespace, values, option_string=None):
        from . import __version__

        print(f"alibi {__version__}")
        parser.exit()


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    argv, passthrough = split_passthrough(argv)

    parser = argparse.ArgumentParser(
        prog="alibi",
        description="Cross-check the views of your attack surface and find the "
                    "endpoints that cannot corroborate each other.",
    )
    parser.add_argument("--version", action=_PrintVersion, nargs=0,
                        help="show program's version number and exit")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="scan sources and report where the views disagree")
    # Defaulting to the working directory: `alibi scan` in a repository root
    # is what people type, and refusing it with a usage block to ask for the
    # dot is the kind of friction that gets a tool closed.
    scan.add_argument("paths", nargs="*", default=["."], metavar="PATH",
                      help="anything noir can read: a codebase, a spec "
                           "directory, a capture file (default: .)")
    scan.add_argument("-f", "--format", choices=["text", "json", "sarif"], default="text")
    scan.add_argument("--noir-bin", help="path to the noir binary (default: found on PATH)")
    scan.add_argument("--views", help="alternative views.yml")
    scan.add_argument("--rules", help="alternative rules.yml")
    # No `choices`: the ladder is the ruleset's, and a custom one names its
    # own rungs. Checked against it in `_scan`, before noir runs.
    scan.add_argument("--fail-on", metavar="SEVERITY",
                      help="exit non-zero when a finding reaches this severity "
                           "(info, low, medium, high, critical)")
    scan.add_argument("--noir-arg", action="append", default=[], metavar="ARG",
                      help="one argument passed through to noir; repeatable. "
                           "A value starting with a dash needs the joined form, "
                           "--noir-arg=--exclude-path=..., or put it after a "
                           "bare -- instead. Flags that break the JSON "
                           "contract or alibi's per-view scans "
                           "(--format, --diff-*, --only-techs, ...) are refused")
    scan.add_argument("--endpoints", action="store_true",
                      help="with -f json, list what every view held. Large "
                           "-- on a big repository several times the rest of "
                           "the payload -- and the only way to see why two "
                           "views did or did not line up")
    scan.add_argument("--ignore", action="append", default=[], metavar="REGEX",
                      help="suppress findings whose path matches (repeatable)")
    scan.add_argument("--ignore-file", metavar="FILE",
                      help="suppression list (default: .alibi.yml beside the source)")
    scan.add_argument("--snapshot", nargs="?", metavar="PATH",
                      const=str(snapshot.DEFAULT_PATH),
                      help="record this scan so `alibi history` can report what "
                           f"changed (default: {snapshot.DEFAULT_PATH})")

    doctor = sub.add_parser(
        "doctor", help="check the view map against this noir build's catalog")
    doctor.add_argument("--noir-bin")
    doctor.add_argument("--views")

    history = sub.add_parser(
        "history", help="report what changed since the previous recorded scan")
    history.add_argument("path", nargs="?", default=str(snapshot.DEFAULT_PATH),
                         metavar="PATH", help="a snapshot database")

    args = parser.parse_args(argv)

    # Help and version exit in parse_args. Loading rules or views before
    # then also loads the index and YAML for a command that reads neither.
    from . import collect
    from .ignore import IgnoreError
    from .rules import RulesError
    from .views import ViewsError

    if passthrough:
        if args.command != "scan":
            print(f"alibi: arguments after -- are for noir, and "
                  f"`{args.command}` does not run it", file=sys.stderr)
            return EXIT_ERROR
        args.noir_arg = list(args.noir_arg) + passthrough

    # Before any scan: a conflicting noir flag would otherwise run five
    # view scans and then look clean for the wrong reason.
    if getattr(args, "noir_arg", None):
        try:
            collect.refuse_dangerous_noir_args(args.noir_arg)
        except collect.DangerousNoirArg as exc:
            print(f"alibi: {exc}", file=sys.stderr)
            return EXIT_ERROR

    # A flag that silently does nothing is worse than one that is refused:
    # the reader waits for a scan, greps the output for the lists, and finds
    # neither them nor any reason they are missing.
    if getattr(args, "endpoints", False) and args.format != "json":
        print(f"alibi: --endpoints adds the per-view endpoint lists to the "
              f"JSON report, and -f {args.format} has nowhere to put them. "
              f"Use -f json.", file=sys.stderr)
        return EXIT_ERROR

    try:
        if args.command == "scan":
            return _scan(args)
        if args.command == "doctor":
            return _doctor(args)
        return _history(args)
    except (collect.NoirNotFound, collect.NoirFailed, collect.NoirTooOld,
            snapshot.SnapshotError, IgnoreError, RulesError, ViewsError) as exc:
        print(f"alibi: {exc}", file=sys.stderr)
        return EXIT_ERROR


def _scan(args) -> int:
    from . import collect
    from .ignore import IgnoreList
    from .index import build as build_index
    from .rules import RulesError, RuleSet
    from .views import ViewMap

    # Before noir runs, for the same reason the ignore list is checked here:
    # only one of the three report modules is ever used, and `sarif` drags
    # importlib.metadata in behind it -- but resolving it after the scan
    # would mean a broken install failed only once the scan had been paid
    # for. Imported late, and still before anything expensive.
    report = _reporter(args.format)

    view_map = ViewMap.load(args.views)
    rules = RuleSet.load(args.rules)
    # argparse offers the default ladder; a `--rules` file may name another,
    # and finding that out after the report printed was a traceback.
    if args.fail_on and args.fail_on not in rules.severities:
        raise RulesError(f"--fail-on {args.fail_on} is not a severity in "
                         f"this ruleset ({', '.join(rules.severities)})")

    # Before noir runs, not after. A mistyped `--ignore` pattern is an
    # ordinary thing to do, and finding out about it should not cost the scan
    # -- which on a large repository is the only expensive part of this.
    ignores = (IgnoreList.load(args.ignore_file) if args.ignore_file
               else IgnoreList.discover(args.paths))
    ignores = ignores.extend(IgnoreList.from_patterns(args.ignore))

    # Before any source is scanned: a typo in the last path otherwise cost
    # the scans of every path before it, then failed.
    missing = [path for path in args.paths if not Path(path).exists()]
    if missing:
        raise collect.NoirFailed(f"no such path: {', '.join(missing)}")

    noir_bin = collect.find_noir(args.noir_bin)
    collect.require_version(noir_bin)

    # Noir's own catalog decides which technologies exist; views.yml decides
    # what each one speaks for. One `--only-techs` list per view falls out.
    catalog = collect.list_techs(noir_bin)
    techs_by_view = view_map.techs_by_view(catalog)

    endpoints = []
    errors = []
    names = []
    for source in collect.sources(args.paths):
        names.append(source.name)
        with collect.scannable(source) as ready:
            result = collect.scan_views(ready, noir_bin, techs_by_view,
                                        extra_args=args.noir_arg)
        endpoints.extend(result.endpoints)
        errors.extend(result.errors)

    index = build_index(endpoints, view_map)
    present_views = {view for entry in index.entries.values() for view in entry.views}
    findings, skipped = rules.evaluate(index, present_views)

    findings, suppressed = ignores.apply(findings)

    if args.format == "json":
        print(report.dump(index, findings, skipped, names, errors,
                          suppressed, rules, args.endpoints))
    elif args.format == "sarif":
        print(report.dump(index, findings, skipped, names, rules, errors,
                          suppressed))
    else:
        report.render(index, findings, skipped, rules, names, errors, suppressed)

    # After the report: a snapshot that cannot be written should not cost the
    # user the scan they just paid for.
    if args.snapshot:
        from itertools import chain

        held_back = {item.rule_id for item in skipped}
        ran = [rule["id"] for rule in rules.rules if rule["id"] not in held_back]
        # Suppressed findings too. An `--ignore` added between two scans
        # changes the report, not the repository, and recording only what
        # survived it listed every newly suppressed finding as RESOLVED.
        snapshot.record(args.snapshot, index,
                        chain(findings, (finding for finding, _ in suppressed)),
                        names, ran)

    if args.fail_on:
        threshold = rules.severities.index(args.fail_on)
        if any(rules.severities.index(f.severity) >= threshold for f in findings):
            return EXIT_FINDINGS
    return EXIT_OK


def _history(args) -> int:
    # The ruleset is loaded for its severity ladder alone: a snapshot records
    # the severity a finding was reported at, not where that rung sits.
    from .report import history as history_report
    from .rules import RuleSet

    severities = RuleSet.load().severities
    history_report.render(snapshot.history(args.path), severities)
    return EXIT_OK


def _doctor(args) -> int:
    """Report technologies this noir build knows that the view map does not.

    The view map defaults anything unlisted to `code`, which is right for the
    200-plus language analyzers and wrong for a specification analyzer added
    after this file was last touched. Noir reports a `language` for the former
    and not the latter, so the drift is exactly detectable.
    """
    from . import collect
    from .views import ViewMap

    view_map = ViewMap.load(args.views)
    noir_bin = collect.find_noir(args.noir_bin)
    found = collect.require_version(noir_bin)
    catalog = collect.list_techs(noir_bin)

    from . import __version__

    reported = ".".join(str(part) for part in found) if found else "not reported"
    print(f"alibi:        {__version__}")
    print(f"noir:         {reported}")
    spec_techs = {name for name, spec in catalog.items() if "language" not in spec}
    unmapped = sorted(spec_techs - view_map.mapped_techs)
    stale = sorted(view_map.mapped_techs - set(catalog))

    print(f"noir catalog: {len(catalog)} technologies "
          f"({len(spec_techs)} non-language)")
    print(f"view map:     {len(view_map.mapped_techs)} mapped")

    if unmapped:
        print()
        print("Unmapped, and would be read as code:")
        for tech in unmapped:
            print(f"  {tech}")
        print()
        print("Add each to views.yml under the view it speaks for.")

    if stale:
        print()
        print("Mapped but no longer in this noir build:")
        for tech in stale:
            print(f"  {tech}")

    if not unmapped and not stale:
        print()
        print("View map matches this noir build.")

    return EXIT_FINDINGS if unmapped else EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
