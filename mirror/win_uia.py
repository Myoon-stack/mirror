"""Fast Windows Native Desktop & UI Automation Dissector (`mirror.win_uia`).

Zero-screenshot structural desktop inspection on Windows:
  - Fast Win32 `user32.EnumWindows` with 64-bit safe `HWND` ctypes argtypes (<5ms!).
  - Cached UI Automation subtree dissection (`System.Windows.Automation.CacheRequest` with
    `TreeScope.Subtree`) to inspect interactive desktop controls without slow per-property COM roundtrips!
"""
from __future__ import annotations

import ctypes
import json
import subprocess
import sys
import time
from typing import Any

if sys.platform == "win32":
    from ctypes import wintypes

_NON_WIN_REASON = "Win32 UIA is Windows-only; use mirror dissect for web/Electron apps"


def _unsupported_platform() -> dict[str, Any]:
    return {"ok": False, "platform": sys.platform, "windows": [], "reason": _NON_WIN_REASON}


def list_top_windows(limit: int = 40) -> dict[str, Any]:
    """Enumerate visible top-level Windows desktop windows with HWND, PID, title & class (<5ms)."""
    t0 = time.perf_counter()
    if sys.platform != "win32":
        return _unsupported_platform()

    user32 = ctypes.windll.user32
    WNDENUMPROC = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    user32.EnumWindows.argtypes = [WNDENUMPROC, wintypes.LPARAM]
    user32.IsWindowVisible.argtypes = [wintypes.HWND]
    user32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
    user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    user32.GetClassNameW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    user32.GetWindowRect.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.RECT)]

    windows: list[dict[str, Any]] = []

    def _cb(hwnd: int, _lparam: int) -> bool:
        if len(windows) >= limit:
            return False
        if not user32.IsWindowVisible(hwnd):
            return True
        length = user32.GetWindowTextLengthW(hwnd)
        if length <= 0:
            return True
        buf = ctypes.create_unicode_buffer(length + 1)
        user32.GetWindowTextW(hwnd, buf, length + 1)
        title = buf.value.strip()
        if not title:
            return True
        cls_buf = ctypes.create_unicode_buffer(256)
        user32.GetClassNameW(hwnd, cls_buf, 256)
        pid = wintypes.DWORD(0)
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        rect = wintypes.RECT()
        user32.GetWindowRect(hwnd, ctypes.byref(rect))
        windows.append({
            "hwnd": int(hwnd),
            "pid": int(pid.value),
            "title": title[:120],
            "class_name": cls_buf.value,
            "bounds": {"x": rect.left, "y": rect.top, "w": rect.right - rect.left, "h": rect.bottom - rect.top},
        })
        return True

    user32.EnumWindows(WNDENUMPROC(_cb), 0)
    return {
        "ok": True,
        "count": len(windows),
        "windows": windows,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }


def dissect_window_uia(hwnd: int, *, max_controls: int = 60) -> dict[str, Any]:
    """Inspect a native Windows desktop window's UIA control tree using cached `TreeScope.Subtree`."""
    t0 = time.perf_counter()
    if sys.platform != "win32":
        return {**_unsupported_platform(), "hwnd": hwnd}

    ps_script = f"""
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
$root = [System.Windows.Automation.AutomationElement]::FromHandle([IntPtr]::new({int(hwnd)}))
$cr = New-Object System.Windows.Automation.CacheRequest
$cr.TreeScope = [System.Windows.Automation.TreeScope]::Subtree
$cr.Add([System.Windows.Automation.AutomationElement]::NameProperty)
$cr.Add([System.Windows.Automation.AutomationElement]::ControlTypeProperty)
$cr.Add([System.Windows.Automation.AutomationElement]::AutomationIdProperty)
$cr.Add([System.Windows.Automation.AutomationElement]::IsEnabledProperty)
$cr.Push()
try {{
  $cached = $root.FindAll([System.Windows.Automation.TreeScope]::Subtree, [System.Windows.Automation.Condition]::TrueCondition)
  $items = New-Object System.Collections.ArrayList
  $n = [Math]::Min($cached.Count, {int(max_controls)})
  for ($i = 0; $i -lt $n; $i++) {{
    $el = $cached.Item($i)
    $null = $items.Add(@{{
      name = $el.Cached.Name
      control_type = $el.Cached.ControlType.ProgrammaticName
      automation_id = $el.Cached.AutomationId
      enabled = $el.Cached.IsEnabled
    }})
  }}
  @{{ ok = $true; hwnd = {int(hwnd)}; root_name = $root.Current.Name; total_found = $cached.Count; controls = $items }} | ConvertTo-Json -Depth 4 -Compress
}} finally {{
  $cr.Pop()
}}
"""
    r = subprocess.run(
        ["powershell", "-NoProfile", "-Command", ps_script],
        capture_output=True, text=True, timeout=15, encoding="utf-8", errors="replace",
    )
    if r.returncode != 0 or not r.stdout.strip():
        return {"ok": False, "hwnd": hwnd, "error": (r.stderr or r.stdout or "UIA query failed").strip()[:300]}
    data = json.loads(r.stdout.strip())
    data["elapsed_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
    return data
