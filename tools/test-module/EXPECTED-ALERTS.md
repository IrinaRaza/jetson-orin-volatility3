# Expected result of `jetson.integrity` on the test-module image (written before the capture)

Fixed on 12 Dec 2026, before the second sample is captured. The image is taken on the same throw-away system as the clean sample, after `lab_integrity_demo.ko` was loaded once (`sudo insmod lab_integrity_demo.ko`).

## Expected rows (`jetson.integrity --details`)

| Check | Expected | Item |
| --- | --- | --- |
| `modules` | 1 ALERT | `lab_integrity_demo`: a record present in sysfs, the module tree and the memory scan, missing from the module list (possibly hidden) |
| `netfilter` | 1 ALERT | the initial namespace, IPv4 pre-routing hook: function not in known code (the module is not in the list, so its text is unknown code) |
| `keyboard_notifiers` | 1 ALERT | the module's notifier block: function not in known code |
| every other check | the same OK, INFO and ALERT counts as on the clean sample | no change |

The ALERT counts of the clean sample are the baseline; the second image adds exactly these three ALERT items. A different result is reported as it is.

## Independent observation, taken on the device before the capture

None of these use Volatility.

1. `grep -c lab_integrity_demo /proc/modules` prints 0 (hidden from the list); `ls -d /sys/module/lab_integrity_demo` exists (still in sysfs).
2. `sudo cat /sys/module/lab_integrity_demo/sections/.text` gives the module's text address; adding the offsets of `demo_nf_hook` and `demo_kbd_notify` from `nm lab_integrity_demo.ko` gives the expected hook addresses, which the plugin rows must name.
3. The module's own SHA-256 and `modinfo` (vermagic) are recorded.

## What would count as a miss

A row of the three above that is absent, or an ALERT on another check that the clean sample did not have. Both are written into the report as results.
