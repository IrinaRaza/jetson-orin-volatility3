// SPDX-License-Identifier: GPL-2.0
/*
 * Type-information unit for the Jetson Orin Nano kernel 6.8.12-1021-tegra.
 *
 * Compiled (never linked or loaded) against the exact kernel headers shipped in
 * nvidia-l4t-kernel-headers 6.8.12-tegra-39.2.1-20260806224157 with
 * -g -fno-eliminate-unused-debug-types, so the object's DWARF describes every
 * type declared by the included headers with this kernel's configuration.
 * dwarf2json turns that DWARF into the "base_types", "user_types" and "enums"
 * of the Volatility 3 ISF; symbol addresses come from the recovered kallsyms.
 *
 * Internal (non-exported) headers (fs/mount.h, kernel/printk/printk_ringbuffer.h,
 * mm/slab.h, kernel/module/internal.h) come from the matching kernel_src.tbz2 of NVIDIA's R39.2.1
 * public_sources, because the headers package does not ship them.
 */
#include <linux/kconfig.h>
#include <linux/types.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/init_task.h>
#include <linux/sched.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/sched/mm.h>
#include <linux/sched/cputime.h>
#include <linux/sched/user.h>
#include <linux/pid.h>
#include <linux/pid_namespace.h>
#include <linux/nsproxy.h>
#include <linux/ipc_namespace.h>
#include <linux/user_namespace.h>
#include <linux/utsname.h>
#include <linux/cgroup.h>
#include <linux/cred.h>
#include <linux/capability.h>
#include <linux/mm.h>
#include <linux/mm_types.h>
#include <linux/mmzone.h>
#include <linux/memcontrol.h>
#include <linux/mman.h>
#include <linux/vmalloc.h>
#include <linux/swap.h>
#include <linux/shmem_fs.h>
#include <linux/hugetlb.h>
#include <linux/highmem.h>
#include <linux/rmap.h>
#include <linux/page_ext.h>
#include <linux/slab.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/fdtable.h>
#include <linux/file.h>
#include <linux/dcache.h>
#include <linux/namei.h>
#include <linux/mount.h>
#include <linux/path.h>
#include <linux/proc_fs.h>
#include <linux/proc_ns.h>
#include <linux/seq_file.h>
#include <linux/kernfs.h>
#include <linux/sysfs.h>
#include <linux/debugfs.h>
#include <linux/pagemap.h>
#include <linux/binfmts.h>
#include <linux/elf.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/kobject.h>
#include <linux/kallsyms.h>
#include <linux/ftrace.h>
#include <linux/tracepoint.h>
#include <linux/kprobes.h>
#include <linux/uprobes.h>
#include <linux/perf_event.h>
#include <linux/bpf.h>
#include <linux/filter.h>
#include <linux/btf.h>
#include <linux/printk.h>
#include <linux/kmsg_dump.h>
#include <linux/interrupt.h>
#include <linux/irq.h>
#include <linux/irqdesc.h>
#include <linux/timer.h>
#include <linux/hrtimer.h>
#include <linux/workqueue.h>
#include <linux/kthread.h>
#include <linux/notifier.h>
#include <linux/keyboard.h>
#include <linux/tty.h>
#include <linux/tty_driver.h>
#include <linux/vt_kern.h>
#include <linux/console.h>
#include <linux/device.h>
#include <linux/platform_device.h>
#include <linux/of.h>
#include <linux/dma-buf.h>
#include <linux/dma-mapping.h>
#include <linux/iommu.h>
#include <linux/miscdevice.h>
#include <linux/cdev.h>
#include <linux/blkdev.h>
#include <linux/bio.h>
#include <linux/net.h>
#include <linux/socket.h>
#include <linux/netdevice.h>
#include <linux/inetdevice.h>
#include <linux/if_packet.h>
#include <linux/skbuff.h>
#include <linux/netlink.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/ipv6.h>
#include <linux/un.h>
#include <linux/netfilter.h>
#include <linux/netfilter/x_tables.h>
#include <linux/net_namespace.h>
#include <net/sock.h>
#include <net/inet_sock.h>
#include <net/inet_connection_sock.h>
#include <net/inet_timewait_sock.h>
#include <net/request_sock.h>
#include <net/tcp.h>
#include <net/udp.h>
#include <net/raw.h>
#include <net/ipv6.h>
#include <net/af_unix.h>
#include <net/netlink.h>
#include <net/af_vsock.h>
#include <net/bluetooth/bluetooth.h>
#include <net/xdp_sock.h>
#include <net/netns/generic.h>
#include <net/net_namespace.h>
#include <net/netfilter/nf_conntrack.h>
#include <net/net_namespace.h>
#include <linux/eventpoll.h>
#include <linux/signalfd.h>
#include <linux/timerfd.h>
#include <linux/eventfd.h>
#include <linux/inotify.h>
#include <linux/fsnotify_backend.h>
#include <linux/fanotify.h>
#include <linux/aio.h>
#include <linux/io_uring_types.h>
#include <linux/pipe_fs_i.h>
#include <linux/posix-timers.h>
#include <linux/ptrace.h>
#include <linux/audit.h>
#include <linux/security.h>
#include <linux/lsm_hooks.h>
#include <linux/seccomp.h>
#include <linux/key.h>
#include <linux/keyctl.h>
#include <linux/ipc.h>
#include <linux/msg.h>
#include <linux/sem.h>
#include <linux/shm.h>
#include <linux/mqueue.h>
#include <linux/sysctl.h>
#include <linux/swait.h>
#include <linux/rcupdate.h>
#include <linux/percpu.h>
#include <linux/cpumask.h>
#include <linux/radix-tree.h>
#include <linux/xarray.h>
#include <linux/maple_tree.h>
#include <linux/idr.h>
#include <linux/rbtree.h>
#include <linux/list.h>
#include <linux/hashtable.h>
#include <linux/ktime.h>
#include <linux/time_namespace.h>
#include <linux/timekeeper_internal.h>
#include <linux/clocksource.h>
#include <linux/vmstat.h>
#include <linux/memblock.h>
#include <linux/ioport.h>
#include <linux/crash_core.h>
#include <linux/kexec.h>
#include <linux/efi.h>
#include <linux/user.h>
#include <linux/elfcore.h>
#include <linux/random.h>
#include <linux/fsnotify.h>
#include <linux/pstore.h>
#include <linux/uts.h>
#include <linux/kmod.h>
#include <linux/sched/stat.h>
#include <linux/sched/clock.h>
#include <asm/memory.h>
#include <asm/pgtable.h>
#include <asm/mmu.h>
#include <asm/mmu_context.h>
#include <asm/thread_info.h>
#include <asm/processor.h>
#include <asm/ptrace.h>
#include <asm/elf.h>
#include <asm/fpsimd.h>
#include <asm/kvm_host.h>
#include <asm/stacktrace.h>
#include <asm/sections.h>

/* Internal kernel headers, from the matching kernel source tree (see build_isf.sh) */
#ifdef JETSON_INTERNAL_HEADERS
#include "fs/mount.h"
#include "kernel/printk/printk_ringbuffer.h"
#include "mm/slab.h"
#include "kernel/module/internal.h"
#endif

/*
 * printk_ringbuffer.h declares only the types; the instance lives in printk.c.
 * Reference symbols whose types Volatility plugins need, so their declarations
 * (DW_TAG_variable) are present in the DWARF.
 */
extern struct printk_ringbuffer *prb;
extern struct list_head modules;
extern struct mm_struct init_mm;
extern struct files_struct init_files;
extern struct pid_namespace init_pid_ns;
extern struct nsproxy init_nsproxy;
extern struct uts_namespace init_uts_ns;
extern struct net init_net;
extern struct kmem_cache *kmem_cache;
extern struct list_head slab_caches;

void *jetson_types_refs[] = {
	&init_task, &init_mm, &init_files, &init_pid_ns, &init_nsproxy,
	&init_uts_ns, &init_net, &modules, &slab_caches,
#ifdef JETSON_INTERNAL_HEADERS
	&prb, &mod_tree,
#endif
	(void *)linux_banner,
};
