# SPDX-License-Identifier: GPL-3.0-or-later
import subprocess
import unittest
from unittest.mock import patch

import startup


class StartupTest(unittest.TestCase):
    @patch('startup.subprocess.run')
    def test_backend_is_explicit_and_local(self, call):
        call.return_value.stdout = b'ok'
        with patch.dict('os.environ', NPROOT_BACKEND='auto'):
            for name in ('proto', 'ptrace', 'proot', 'tawcroot'):
                startup.run(name, ['runner', '/guest path/node'], 'script')
                self.assertEqual(call.call_args.args[0],
                                 ['runner', '/guest path/node', '-e', 'script'])
                env = call.call_args.kwargs['env']
                expected = name if name in ('proto', 'ptrace') else None
                self.assertEqual(env.get('NPROOT_BACKEND'), expected)

    @patch('startup.run')
    def test_rotation_and_warmup(self, run):
        run.side_effect = [(b'v24 arm64 abc', 0)] * 2 + [
            (b'ok', ms) for ms in [99, 99, 1, 2, 4, 3] * 2]
        result = startup.measure({'a': [], 'b': []}, 'abc', 2)
        self.assertEqual([c.args[0] for c in run.call_args_list[2:8]],
                         list('abbaab'))
        self.assertEqual(result['cases']['startup']['a'],
                         {'samples_ms': [2, 4], 'median_ms': 3})

    @patch('startup.run')
    def test_inconsistent_results_abort(self, run):
        for other in (b'v22 arm64 abc', b'v24 arm64 xyz', b'', b'v24 x64 abc'):
            run.side_effect = [(b'v24 arm64 abc', 0), (other, 0)]
            with self.assertRaises(SystemExit):
                startup.measure({'a': [], 'b': []}, 'abc', 1)
        run.side_effect = [(b'v24 arm64 abc', 0), (b'wrong', 1)]
        with self.assertRaises(SystemExit):
            startup.measure({'a': []}, 'abc', 1)

    def test_failed_launch_aborts(self):
        for error in (FileNotFoundError(), subprocess.TimeoutExpired('node', 30),
                      subprocess.CalledProcessError(1, 'node')):
            with patch('startup.subprocess.run', side_effect=error):
                with self.assertRaises(SystemExit):
                    startup.run('proto', ['runner'], 'script')
