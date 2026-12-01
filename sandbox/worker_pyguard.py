# Installed in the worker image as /usr/local/lib/artex-pyguard.py and run at
# every interpreter start by a .pth line in the system site-packages (#767).
# site runs it under -E and -I as well, so it holds when PYTHON* variables are
# ignored. It only uses modules that are already loaded, so nothing on
# PYTHONPATH can replace it.
#
# - bytecode is read only from the prebuilt cache on the read-only rootfs, so a
#   pyc shipped in the workspace, or written under the writable parts of the
#   prefix, is never loaded; sources are compiled instead;
# - a .pyc with no source is not importable (no SourcelessFileLoader);
# - zipimport loads only .py entries from a .zip or .egg, never .pyc.
#
# Code that sets its own loaders or path hooks, or python3 -S, is not covered.
import sys

_ext = sys.modules["_frozen_importlib_external"]
_zip = sys.modules["zipimport"]

_PREFIX = "/usr/local/lib/artex-pycache"
_READONLY_CACHE = _PREFIX + "/usr/"
_BYTECODE = tuple(_ext.BYTECODE_SUFFIXES)

sys.pycache_prefix = _PREFIX
sys.dont_write_bytecode = True


class _SourceFileLoader(_ext.SourceFileLoader):
    def get_data(self, path):
        # The cache under <prefix>/usr is root-owned and has no symlinks, so a
        # path inside it that cannot climb out with ".." stays inside it.
        if path.endswith(_BYTECODE) and not (path.startswith(_READONLY_CACHE) and "/.." not in path):
            # get_code treats OSError as "no cached bytecode" and compiles the source.
            raise OSError("artex: bytecode outside the read-only cache is not loaded")
        return super().get_data(path)


_hook = _ext.FileFinder.path_hook(
    (_ext.ExtensionFileLoader, _ext.EXTENSION_SUFFIXES),
    (_SourceFileLoader, _ext.SOURCE_SUFFIXES),
)
sys.path_hooks[:] = [_hook if getattr(h, "__qualname__", "").startswith("FileFinder.path_hook") else h for h in sys.path_hooks]
_zip._zip_searchorder = tuple(e for e in _zip._zip_searchorder if not e[1])
sys.path_importer_cache.clear()
del _hook
