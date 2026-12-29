# Test module for the kernel integrity checks

`lab_integrity_demo.c` is a small, harmless kernel module that applies three techniques used by real
kernel rootkits, so that `jetson.integrity` can be shown on a live implant-like case (sample 2 of
the contest entry). The module exists to be found: both callbacks are pass-throughs, nothing is collected, logged or written, and the changes last until the next reboot. Hiding uses `list_del_rcu` without `module_mutex` (not exported), which is safe only on a quiet system.

| Technique | What the module does | Check that should report it |
| --- | --- | --- |
| Hidden module | removes itself from the module list, keeps the sysfs entry and the module tree | `modules`: ALERT, possibly hidden |
| Netfilter hook | one IPv4 pre-routing hook that returns NF_ACCEPT | `netfilter`: ALERT, function not in known code |
| Keyboard notifier | one callback that returns NOTIFY_OK | `keyboard_notifiers`: ALERT, function not in known code |

Harmless by design: no function reads a packet or a key, nothing is
written to disk, there is no network use and no persistence. The module has no exit function; it stays
until the next reboot. Build and load it only on the throw-away sample system.

```bash
make
sudo insmod lab_integrity_demo.ko
cat /sys/module/lab_integrity_demo/sections/.text   # module text base: with nm of the .ko, the expected hook addresses
```

The expected ALERT rows are in `EXPECTED-ALERTS.md`, and the observed result is in the contest report (section "Worked examination of the two samples", step 5).
