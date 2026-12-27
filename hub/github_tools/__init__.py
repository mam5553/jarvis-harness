"""Optional, off-by-default local tools vendored for Jarvis.

Each submodule is independently safe to import even when its underlying
package/binary is missing: every public function returns a plain
``{"ok": False, ...}``-shaped result (or the original input unchanged) rather
than raising, and every feature has its own ``JARVIS_<NAME>=0`` off switch.
"""
