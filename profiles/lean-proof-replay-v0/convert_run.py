#!/usr/bin/env python3
"""Turn a Lean replay run's logs into lean-proof-replay-v0 claim and evidence objects.

Standard library only. Reads the replay log (one line per module, as written by EthLib's scripts/replay.sh or by
lean-sphincs' adaptation of it) and, when a fallback or retry ran, the follow-up job's steps file; writes the claim and
the evidence members as exact rvr-canonical-json-v0 bytes.

    python3 convert_run.py RUN.json OUT_DIR

RUN.json names the logs and the run's fixed facts (subject, toolchain, dependencies, build, controls with each tool's
pinned identity) and the observed dependency checkouts with where they were read ('observed', 'observedSource'). The logs are
kept in the run's full set, outside this package. Classification of a log line:
  "<m> replayed in N s"                      -> ACCEPTED
  "<m> did not replay within the budget"     -> OVER_BUDGET
  "<m> crashed (not checked) ..."            -> CRASHED
  "<m> failed to replay ... dumped core"     -> CRASHED  (an older script printed checker crashes as failures)
  "<m> failed to replay ..." otherwise       -> REJECTED
"""
import json
import os
import re
import sys

ESC = {0x22: '\\"', 0x5C: '\\\\', 0x08: '\\b', 0x09: '\\t', 0x0A: '\\n', 0x0C: '\\f', 0x0D: '\\r'}


def canon(v):
    """rvr-canonical-json-v0: no numbers, keys by Unicode scalar value, exact escaping, no whitespace."""
    if v is None:
        return 'null'
    if v is True:
        return 'true'
    if v is False:
        return 'false'
    if isinstance(v, str):
        out = ['"']
        for ch in v:
            o = ord(ch)
            if 0xD800 <= o <= 0xDFFF:
                raise ValueError('lone surrogate')
            out.append(ESC.get(o) or ('\\u%04x' % o if o < 0x20 else ch))
        return ''.join(out) + '"'
    if isinstance(v, list):
        return '[' + ','.join(canon(x) for x in v) + ']'
    if isinstance(v, dict):
        keys = sorted(v)
        if len(set(keys)) != len(keys):
            raise ValueError('duplicate key')
        return '{' + ','.join(canon(k) + ':' + canon(v[k]) for k in keys) + '}'
    raise ValueError('forbidden value type: %r' % type(v))


LINE = re.compile(r'^(\S+) (replayed in |did not replay within|crashed \(not checked\)|failed to replay)(.*)$')


def classify(path):
    rows = {}
    for line in open(path, encoding='utf-8'):
        m = LINE.match(line.rstrip('\n'))
        if not m or m.group(1) in ('replayed', 'replaying'):
            continue
        mod, kind, rest = m.groups()
        if kind == 'replayed in ':
            verdict = 'ACCEPTED'
        elif kind == 'did not replay within':
            verdict = 'OVER_BUDGET'
        elif kind.startswith('crashed') or 'dumped core' in rest:
            verdict = 'CRASHED'
        else:
            verdict = 'REJECTED'
        if mod in rows:
            raise SystemExit('module listed twice in %s: %s' % (path, mod))
        rows[mod] = verdict
    return rows


STEP = re.compile(r'^\S+Z (\S+) (accepted in|replayed \(leanchecker\) in|rejected|crashed|over the|did not replay)')


def followup(path, tool_by_kind):
    """Final verdicts from a follow-up steps file: {module: (verdict, tool)}."""
    out = {}
    for line in open(path, encoding='utf-8'):
        m = STEP.match(line)
        if not m:
            continue
        mod, kind = m.groups()
        verdict = {'accepted in': 'ACCEPTED', 'replayed (leanchecker) in': 'ACCEPTED', 'rejected': 'REJECTED',
                   'crashed': 'CRASHED', 'over the': 'OVER_BUDGET', 'did not replay': 'OVER_BUDGET'}[kind]
        tool = 'leanchecker' if kind.startswith('replayed (leanchecker)') or kind == 'did not replay' else tool_by_kind
        out[mod] = (verdict, tool)
    return out


def main(run_path, out_dir):
    run = json.load(open(run_path, encoding='utf-8'))
    first = classify(run['replayLog'])
    final = {}
    for mod, v in first.items():
        final[mod] = {'module': mod, 'verdict': v, 'tool': 'leanchecker', 'fallbackFrom': None}
    if run.get('followupSteps'):
        fu = followup(run['followupSteps'], run['followupTool'])
        for mod in run.get('positiveControlModules', []):
            fu.pop(mod, None)
        for mod, (v, tool) in fu.items():
            earlier = final[mod]
            if earlier['verdict'] not in ('CRASHED', 'OVER_BUDGET'):
                raise SystemExit('follow-up for a module that was not left unchecked: ' + mod)
            final[mod] = {'module': mod, 'verdict': v, 'tool': tool,
                          'fallbackFrom': {'tool': earlier['tool'], 'verdict': earlier['verdict']}}
    rows = [final[m] for m in sorted(final)]
    targets = sorted(final)
    if run.get('expectedTargets') and len(targets) != int(run['expectedTargets']):
        raise SystemExit('target count %d, expected %s' % (len(targets), run['expectedTargets']))

    claim = {
        'schema': 'rvr.claim.lean-proof-replay.v0',
        'proposition': 'rvr.lean-proof-replay.v0.kernel_reaccepts_all_targets',
        'subject': run['subject'],
        'toolchain': run['toolchain'],
        'dependencies': sorted(({'name': n, 'rev': r} for n, r in run['dependencies']), key=lambda d: d['name']),
        'targets': {'rule': run['targetRule'], 'modules': targets},
        'builtFrom': {'mode': run['builtFrom'], 'archiveSha256': run.get('archiveSha256')},
    }
    members = {
        'verdict-table': {'schema': 'rvr.lean-proof-replay.verdict-table.v0', 'rows': rows},
        'controls': {'schema': 'rvr.lean-proof-replay.controls.v0',
                     'tools': sorted(run['controls'], key=lambda t: t['tool'])},
        # checkedOut is OBSERVED, never copied from the pin: run['observed'] holds [name, pinned, checkedOut] as read from
        # each package checkout (git rev-parse HEAD), and run['observedSource'] says where it was read.
        'dependency-check': {'schema': 'rvr.lean-proof-replay.dependency-check.v0', 'source': run['observedSource'],
                             'packages': sorted(({'name': n, 'pinned': pin, 'checkedOut': seen}
                                                 for n, pin, seen in run['observed']), key=lambda d: d['name'])},
        'build-result': {'schema': 'rvr.lean-proof-replay.build-result.v0', 'mode': run['builtFrom'],
                         'command': run['buildCommand'], 'succeeded': run['buildSucceeded'],
                         'archiveSha256': run.get('archiveSha256')},
    }
    os.makedirs(out_dir, exist_ok=True)
    for name, obj in [('claim', claim)] + sorted(members.items()):
        with open(os.path.join(out_dir, name + '.json'), 'wb') as f:
            f.write(canon(obj).encode('utf-8'))
    counts = {}
    for r in rows:
        counts[r['verdict']] = counts.get(r['verdict'], 0) + 1
    print('%s: %d targets %s, via fallback %d' % (out_dir, len(rows), counts,
                                                   sum(1 for r in rows if r['fallbackFrom'])))


if __name__ == '__main__':
    main(*sys.argv[1:3])
