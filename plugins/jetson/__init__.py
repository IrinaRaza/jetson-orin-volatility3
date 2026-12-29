"""Volatility 3 plugins for NVIDIA Jetson Orin Nano (arm64) memory images -- profile v2.

Load with ``vol -s <repo>/symbols -p <repo>/plugins ...`` (``-p`` = ``--plugin-dirs``).

Platform support (loaded with the plugin directory):

* ``jetson.aarch64`` -- the AArch64 translation layer and stacker that Volatility 3 2.28.2 lacks;
* ``jetson.linux_compat`` -- lets the stock ``linux.*`` plugins use that layer, and fixes for arm64
  (struct-page to physical address through ``vmemmap``, EM_AARCH64 in ``linux.module_extract``,
  dentry names bounded to NAME_MAX, ``vm_area_struct.is_valid`` guard).

Memory and page ownership (rule sets: ``--preset`` / ``--rules``, see ``presets/``):

* ``jetson.gpubuffers.GpuBuffers`` -- dma-buf / nvmap / nvgpu / PFNMAP mappings and their frames;
* ``jetson.pageowner.PageOwner`` -- physical page (PFN) -> owning processes, target owner classes.

Files and device artefacts:

* ``jetson.files.Files`` -- open, mapped, deleted and tmpfs files with page-cache coverage;
  streaming recovery (``--dump``);
* ``jetson.files.VmemmapCheck`` -- self-check of the struct-page base against a process's file pages;
* ``jetson.dmabufs.DmaBufs`` -- the kernel's dma-buf export list: exporters, devices, owners, pages.

Kernel integrity (``kcheck/``; imports nothing from the plugins above):

* ``jetson.syscalls.Syscalls`` -- native and compat (AArch32) system-call tables;
* ``jetson.modules.Modules`` -- modules from four views, triage, Build-ID, arm64 ELF dump;
* ``jetson.bpf.Bpf`` -- eBPF programs, maps, links, perf events and their owning processes;
* ``jetson.integrity.Integrity`` -- one-page summary of every check (OK / INFO / ALERT),
  including the arm64 frame-pointer unwind of every task's kernel stack.

Evidence status of each plugin: README.md and docs/plugins.md.
"""
