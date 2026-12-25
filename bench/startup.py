#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare fresh Node processes on a shared, warm Linux rootfs."""

import argparse
import hashlib
import json
import os
from pathlib import Path
from statistics import median
import subprocess
import time


PROBE = """
const data = require('fs').readFileSync('/usr/lib/os-release');
const hash = require('crypto').createHash('sha256').update(data).digest('hex');
console.log(process.version, process.arch, hash);
"""
CASES = {
    'startup': "console.log('ok')",
    'stat_1000': """
        const fs = require('fs');
        for (let i = 0; i < 1000; i++) {
            if (!fs.statSync('/usr/lib/os-release').isFile()) process.exit(2);
        }
        console.log('ok');
    """,
}


def commands(args):
    if args.current:
        return {'current': [args.node]}
    runners = {}
    prefix = ['-r', str(args.rootfs), '-w', '/', args.node]
    if args.nproot:
        for backend in args.backend or ['proto', 'ptrace']:
            runners[backend] = [args.nproot, *prefix]
    if args.proot:
        runners['proot'] = [args.proot, *prefix]
    if args.tawcroot:
        runners['tawcroot'] = [args.tawcroot, '-r', str(args.rootfs), '--', args.node]
    return runners


def run(name, command, script):
    env = os.environ.copy()
    env.pop('NPROOT_BACKEND', None)
    if name in ('proto', 'ptrace'):
        env['NPROOT_BACKEND'] = name
    start = time.perf_counter_ns()
    try:
        result = subprocess.run([*command, '-e', script], env=env, timeout=30,
                                stdout=subprocess.PIPE, check=True)
    except (OSError, subprocess.SubprocessError) as error:
        raise SystemExit(f'{name}: {error}') from error
    return result.stdout.strip(), (time.perf_counter_ns() - start) / 1e6


def measure(runners, digest, rounds):
    identity = None
    for name, command in runners.items():
        output, _ = run(name, command, PROBE)
        fields = output.split()
        if len(fields) != 3 or fields[2] != digest.encode():
            raise SystemExit(f'{name}: unexpected guest fixture or probe output')
        if identity is not None and fields != identity:
            raise SystemExit(f'{name}: Node version or architecture differs')
        identity = fields

    report = {'node': identity[0].decode(), 'arch': identity[1].decode(), 'cases': {}}
    names = list(runners)
    for case, script in CASES.items():
        samples = {name: [] for name in names}
        for index in range(rounds + 1):
            for name in names:
                output, ms = run(name, runners[name], script)
                if output != b'ok':
                    raise SystemExit(f'{name}: unexpected output for {case}')
                if index:  # Discard one warm-up per runner and case.
                    samples[name].append(ms)
            names = names[1:] + names[:1]
        report['cases'][case] = {
            name: {'median_ms': median(values), 'samples_ms': values}
            for name, values in samples.items()
        }
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument('--current', action='store_true', help='driver smoke test only')
    target.add_argument('--rootfs', type=Path)
    parser.add_argument('--node', help='absolute guest Node path')
    parser.add_argument('--nproot')
    parser.add_argument('--backend', action='append', choices=['proto', 'ptrace'])
    parser.add_argument('--proot')
    parser.add_argument('--tawcroot')
    parser.add_argument('--rounds', type=int, default=10)
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error('rounds must be positive')
    if args.backend and not args.nproot:
        parser.error('--backend requires --nproot')
    if args.current and (args.nproot or args.proot or args.tawcroot):
        parser.error('--current cannot benchmark launchers')
    if not args.current and not (args.node and os.path.isabs(args.node)):
        parser.error('specify an absolute --node path inside the guest')
    args.node = args.node or 'node'
    args.rootfs = (args.rootfs or Path('/')).resolve()
    runners = commands(args)
    if not runners:
        parser.error('select at least one launcher')
    fixture = args.rootfs / 'usr/lib/os-release'
    if not fixture.is_file() or fixture.is_symlink():
        parser.error('expected a regular usr/lib/os-release in the rootfs')
    digest = hashlib.sha256(fixture.read_bytes()).hexdigest()
    print(json.dumps(measure(runners, digest, args.rounds), indent=2))


if __name__ == '__main__':
    main()
