"""Shared code of the arm64 kernel integrity plugins (``jetson.syscalls``, ``jetson.modules``,
``jetson.bpf``, ``jetson.integrity``).

* :mod:`.status` - status rules (OK / INFO / ALERT), known-code map, syscall, module, eBPF and
  frame-chain rules.  Pure Python, no Volatility objects; unit-tested on synthetic data.
* :mod:`.kernel` - readers that walk the kernel structures of a Linux 6.8 arm64 image through the
  AArch64 layer and feed the rules.

The status rules are the ones fixed in the validation plan before any run (``docs/validation.md``).
"""
