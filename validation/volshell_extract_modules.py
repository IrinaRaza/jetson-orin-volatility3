# volshell script (run with: volshell -l -p plugins ... --script <this file> --script-only).
# Extracts every loaded module with the stock ModuleExtract (through jetson.linux_compat, which sets
# e_machine to EM_AARCH64) into $JV_MODULE_OUT/<name>.ko and prints one line per module.
import os

from volatility3.framework.objects import utility
from volatility3.framework.symbols.linux.utilities import modules as _jv_modules
from volatility3.plugins.jetson import linux_compat  # noqa: F401  (installs the arm64 fixes)

_jv_out = os.environ["JV_MODULE_OUT"]
os.makedirs(_jv_out, exist_ok=True)
_jv_kernel = self.config["kernel"]  # noqa: F821  (volshell namespace)
_jv_ctx = self.context  # noqa: F821
for _jv_mod in _jv_modules.Modules.list_modules(_jv_ctx, _jv_kernel):
    try:
        _jv_name = utility.array_to_string(_jv_mod.name)
    except Exception:
        continue
    try:
        _jv_elf = _jv_modules.ModuleExtract.extract_module(_jv_ctx, _jv_kernel, _jv_mod)
    except Exception as _jv_excp:
        print(f"JVMOD {_jv_name} error {type(_jv_excp).__name__}")
        continue
    if not _jv_elf:
        print(f"JVMOD {_jv_name} none")
        continue
    with open(os.path.join(_jv_out, _jv_name + ".ko"), "wb") as _jv_f:
        _jv_f.write(_jv_elf)
    print(f"JVMOD {_jv_name} {len(_jv_elf)} {_jv_mod.vol.offset:#x}")
