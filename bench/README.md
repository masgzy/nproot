<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Node startup comparison

Run from the same host shell (for example Termux), **outside** the launchers
under test. Use Python 3.8+, a trusted unpacked Linux rootfs with a regular
`usr/lib/os-release`, and the same dynamically linked Node in every run.
Use an absolute guest path for Node. Omit unavailable launchers.

```sh
python3 bench/startup.py --rootfs "$ROOTFS" --node /usr/bin/node \
  --nproot ./src/nproot --proot proot --tawcroot tawcroot --rounds 12
```

`--nproot` requests both `proto` and `ptrace` explicitly, never `auto`.
Add `--backend proto` to run only the preload path on that binary.
`--current` alone smoke-tests the driver, not a launcher or native baseline.

Each invocation starts a new process. Wall time covers the launcher, Node,
the workload and exit. `stat_1000` includes startup and repeatedly stats one
warm file; neither case measures cold storage or full DSH initialization.
The driver checks Node version, architecture and file digest, discards one
warm-up per case and runner, rotates launch order and reports raw samples
and medians in milliseconds. Matching files do not prove backend identity;
check launcher diagnostics separately. Keep stderr separate from JSON.
Use a multiple of the runner count for balanced ordering. On timeout,
nonzero exit or unexpected output, no comparison is printed.
