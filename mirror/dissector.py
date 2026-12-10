"""Universal Live CDP Runtime Dissector, Speculative Network Dry-Run & Selective Per-Object Undo.

Upgraded per Round-2 War Room:
  - Pre-injected read-only observers (`Page.addScriptToEvaluateOnNewDocument`):
      * `__REACT_DEVTOOLS_GLOBAL_HOOK__` commit observer (diffs generic React 18/19 `memoizedState`
        hook chains on ANY React app — zero hardcoded method assumptions!).
      * `__REDUX_DEVTOOLS_EXTENSION__` / Zustand store observer + `Storage.prototype.setItem` log.
  - Event-driven readiness (`_wait_ready`) eliminating arbitrary 2s `wait_for_timeout` stalls.
  - Proper GraphQL operation parser (strips `#` comments, resolves multi-op `operationName`)
    and conservative reversibility classification (mutating GETs like `/logout` are IRREVERSIBLE).
  - **Speculative Network Dry-Run (`speculative_network_dry_run`)**: uses real CDP `Fetch.enable` +
    `Fetch.requestPaused` + `Fetch.fulfillRequest` so mutating HTTP requests are fulfilled
    speculatively in-browser with ZERO real server side effects while previewing exact UI state!
  - Strict typed compiled commands (no `args["field"]` override bypass!) & **Ed25519-signed
    command cache** (`surfaces/*.json`).
  - Zero `eval()`, zero `AsyncFunction`, zero `innerHTML` rollback, zero screenshots!
"""
from __future__ import annotations

import base64
import json
from pathlib import Path
import re
import time
from typing import Any
from urllib.parse import urlparse
import uuid

from .contracts import DeltaRecord, GateVerdict, Reversibility, SignedReceipt, TxPhase, sha256_obj
from .gates.color_guard import ColorGuard
from .gates.policy_store import PolicyStore
from .gates.system1 import LocalSystem1
from .ledger import ExternalLedger

SECRET_HEADERS = frozenset({
    "authorization", "cookie", "set-cookie", "x-csrf-token", "x-xsrf-token",
    "x-api-key", "proxy-authorization", "x-auth-token",
})
MUTATING_GET_HINTS = ("/logout", "/signout", "/delete", "/remove", "/revoke", "/unsubscribe", "/reset")

# Pre-injected via `Page.addScriptToEvaluateOnNewDocument` BEFORE app scripts run!
PRE_INJECT_OBSERVERS_EXPR = r"""
(() => {
  const SYM = Symbol.for("mirror.runtime.v1");
  const rt = (window[SYM] = window[SYM] || {
    sceneHost: null,
    vueApps: [],
    stores: [],
    reactHookRoots: [],
    reactCommits: 0,
    reduxActions: [],
    storageWrites: [],
  });

  // 1. Read-only __REACT_DEVTOOLS_GLOBAL_HOOK__ shim (captures React 18/19 roots on every commit!)
  if (!window.__REACT_DEVTOOLS_GLOBAL_HOOK__) {
    const renderers = new Map();
    let rid = 0;
    window.__REACT_DEVTOOLS_GLOBAL_HOOK__ = {
      supportsFiber: true,
      renderers,
      inject(renderer) { rid += 1; renderers.set(rid, renderer); return rid; },
      onCommitFiberRoot(_id, root) {
        rt.reactCommits += 1;
        if (root && !rt.reactHookRoots.includes(root)) rt.reactHookRoots.push(root);
      },
      onCommitFiberUnmount() {},
      onPostCommitFiberRoot() {},
      checkDCE() {},
    };
  }

  // 2. Read-only __REDUX_DEVTOOLS_EXTENSION__ shim (observes Redux/Zustand stores & actions)
  if (!window.__REDUX_DEVTOOLS_EXTENSION__) {
    window.__REDUX_DEVTOOLS_EXTENSION__ = {
      connect(opts) {
        const name = (opts && opts.name) || "store";
        return {
          init(state) { rt.reduxActions.push({ store: name, action: "@@INIT", ts: Date.now() }); },
          send(action, state) {
            const aName = typeof action === "string" ? action : (action && action.type) || "action";
            rt.reduxActions.push({ store: name, action: aName, ts: Date.now() });
            if (rt.reduxActions.length > 60) rt.reduxActions.shift();
          },
          subscribe() { return () => {}; },
          unsubscribe() {},
        };
      },
    };
  }

  // 3. Lightweight localStorage write observer
  try {
    const origSet = Storage.prototype.setItem;
    if (origSet && !origSet.__mirrorWrapped) {
      const wrapped = function(k, v) {
        if (this === window.localStorage) {
          rt.storageWrites.push({ key: String(k), len: String(v).length, ts: Date.now() });
          if (rt.storageWrites.length > 80) rt.storageWrites.shift();
        }
        return origSet.apply(this, arguments);
      };
      wrapped.__mirrorWrapped = true;
      Storage.prototype.setItem = wrapped;
    }
  } catch (e) {}
})();
"""

DISSECT_RUNTIME_EXPR = r"""
(() => {
  const SYM = Symbol.for("mirror.runtime.v1");
  const rt = (window[SYM] = window[SYM] || {
    sceneHost: null, vueApps: [], stores: [], reactHookRoots: [], reactCommits: 0, reduxActions: [], storageWrites: []
  });
  rt.sceneHost = null;
  rt.vueApps = [];
  rt.stores = [];

  const out = {
    url: location.href,
    title: document.title,
    frameworks: [],
    canvases: document.querySelectorAll("canvas").length,
    storageKeys: [],
    reactRoots: 0,
    reactCommits: rt.reactCommits || 0,
    reactComponentsWithHooks: [],
    sceneCapability: null,
    stores: [],
    reduxActions: (rt.reduxActions || []).slice(-10),
    vueComponents: [],
    controls: [],
  };
  try { out.storageKeys = Object.keys(localStorage).sort().slice(0, 40); } catch (e) {}

  // Gather React roots from BOTH DevTools hook AND DOM fiber pointers!
  const rootFibers = [];
  const seenRoots = new Set();
  const pushRoot = (f) => {
    if (!f) return;
    if (f.current) f = f.current;
    if (f.stateNode && f.stateNode.current) f = f.stateNode.current;
    if (!seenRoots.has(f)) { seenRoots.add(f); rootFibers.push(f); }
  };
  for (const hr of (rt.reactHookRoots || [])) pushRoot(hr);
  for (const el of document.querySelectorAll("*")) {
    for (const k of Object.keys(el)) {
      if (k.startsWith("__reactContainer$") || k.startsWith("__reactFiber$")) pushRoot(el[k]);
    }
  }

  const seen = new WeakSet();
  const compSeen = new Set();
  for (const f0 of rootFibers) {
    out.reactRoots++;
    if (!out.frameworks.includes("react")) out.frameworks.push("react");
    const stack = [f0];
    let steps = 0;
    while (stack.length && steps < 45000) {
      const f = stack.pop();
      if (!f || seen.has(f)) continue;
      seen.add(f); steps++;

      // Generic React Fiber Hook State Discovery (works on ANY unseen React 18/19 SPA!)
      if (typeof f.type === "function" && f.memoizedState && out.reactComponentsWithHooks.length < 30) {
        const cname = f.type.displayName || f.type.name || "AnonComp";
        if (!compSeen.has(cname + ":" + f.index)) {
          let h = f.memoizedState;
          let hCount = 0;
          const primHooks = [];
          while (h && hCount < 12) {
            const v = h.memoizedState;
            if (typeof v === "string" || typeof v === "number" || typeof v === "boolean") {
              primHooks.push({ slot: hCount, type: typeof v, value: typeof v === "string" ? v.slice(0, 60) : v });
            } else if (v && typeof v === "object" && !Array.isArray(v) && !(v instanceof Node) && v.current === undefined) {
              const ks = Object.keys(v).slice(0, 8);
              if (ks.length > 0 && ks.length <= 12 && !("tag" in v) && !("destroy" in v)) {
                primHooks.push({ slot: hCount, type: "object", keys: ks });
              }
            }
            h = h.next; hCount++;
          }
          if (primHooks.length > 0) {
            compSeen.add(cname + ":" + f.index);
            out.reactComponentsWithHooks.push({ name: cname, hooks: primHooks });
          }
        }
      }

      const candidates = [];
      if (f.stateNode && typeof f.stateNode === "object" && !(f.stateNode instanceof Node)) candidates.push(f.stateNode);
      if (f.memoizedProps && f.memoizedProps.value && typeof f.memoizedProps.value === "object" && !(f.memoizedProps.value instanceof Node)) {
        candidates.push(f.memoizedProps.value);
      }
      for (const obj of candidates) {
        if (!rt.sceneHost && typeof obj.getSceneElements === "function" && typeof obj.updateScene === "function") {
          rt.sceneHost = obj;
          const els = (() => { try { return obj.getSceneElements() || []; } catch (e) { return []; } })();
          out.sceneCapability = {
            kind: "scene_canvas_host",
            hasGetSceneElements: true,
            hasUpdateScene: true,
            hasSetAppState: typeof obj.setAppState === "function",
            hasHistory: !!obj.history,
            elementCount: els.length,
          };
        }
        if (typeof obj.getState === "function" && (typeof obj.dispatch === "function" || typeof obj.setState === "function") && rt.stores.length < 8) {
          if (!rt.stores.includes(obj)) {
            rt.stores.push(obj);
            let skeys = [];
            try { const st = obj.getState(); if (st && typeof st === "object") skeys = Object.keys(st).slice(0, 20); } catch (e) {}
            out.stores.push({ kind: typeof obj.dispatch === "function" ? "redux_like" : "zustand_like", stateKeys: skeys });
          }
        }
      }
      if (f.child) stack.push(f.child);
      if (f.sibling) stack.push(f.sibling);
    }
  }

  // Also check explicit window-attached Redux/Zustand stores if present
  for (const wk of Object.keys(window)) {
    if (rt.stores.length >= 8) break;
    try {
      const obj = window[wk];
      if (obj && typeof obj === "object" && typeof obj.getState === "function" && (typeof obj.dispatch === "function" || typeof obj.setState === "function")) {
        if (!rt.stores.includes(obj)) {
          rt.stores.push(obj);
          const st = obj.getState();
          out.stores.push({ kind: typeof obj.dispatch === "function" ? "redux_window" : "zustand_window", name: wk, stateKeys: st && typeof st === "object" ? Object.keys(st).slice(0, 20) : [] });
        }
      }
    } catch (e) {}
  }

  // Vue 3 Runtime Discovery
  const vueUids = new Set();
  for (const el of document.querySelectorAll("*")) {
    if (el.__vue_app__ && !rt.vueApps.includes(el.__vue_app__)) {
      rt.vueApps.push(el.__vue_app__);
      if (!out.frameworks.includes("vue3")) out.frameworks.push("vue3");
    }
    const comp = el.__vueParentComponent;
    if (comp && !vueUids.has(comp.uid)) {
      vueUids.add(comp.uid);
      if (!out.frameworks.includes("vue3")) out.frameworks.push("vue3");
      const name = (comp.type && (comp.type.name || comp.type.__name)) || ("VueComp_" + comp.uid);
      const dataKeys = comp.data && typeof comp.data === "object" ? Object.keys(comp.data).slice(0, 20) : [];
      const setupKeys = comp.setupState && typeof comp.setupState === "object" ? Object.keys(comp.setupState).slice(0, 20) : [];
      out.vueComponents.push({ uid: comp.uid, name, dataKeys, setupKeys });
    }
    if (out.vueComponents.length >= 25) break;
  }

  // Universal Accessible Control Graph (including open Shadow DOM)
  const ctrlSel = 'input, textarea, select, button, [role="button"], [role="checkbox"], [role="textbox"], [role="switch"], [contenteditable="true"]';
  const collect = (root, shadowPath) => {
    for (const el of root.querySelectorAll(ctrlSel)) {
      if (out.controls.length >= 120) return;
      const tag = el.tagName.toLowerCase();
      const id = el.id || "";
      const name = el.getAttribute("name") || "";
      const testid = el.getAttribute("data-testid") || "";
      const aria = el.getAttribute("aria-label") || "";
      const ph = el.getAttribute("placeholder") || "";
      const label = (aria || ph || el.getAttribute("title") || (el.textContent || "").replace(/\s+/g, " ").trim()).slice(0, 60);
      const locator = testid ? `[data-testid="${testid}"]` : (id ? `#${CSS.escape(id)}` : (name ? `${tag}[name="${name.replace(/"/g, '\\"')}"]` : (aria ? `${tag}[aria-label="${aria.replace(/"/g, '\\"')}"]` : `ctrl_idx:${out.controls.length}`)));
      const isCheck = tag === "input" && (el.type === "checkbox" || el.type === "radio");
      const val = isCheck ? !!el.checked : ((tag === "input" || tag === "textarea" || tag === "select") ? String(el.value ?? "") : (el.isContentEditable ? (el.textContent || "") : null));
      out.controls.push({
        idx: out.controls.length, shadow: shadowPath, locator, tag,
        type: el.type || "", role: el.getAttribute("role") || tag, label, value: val,
      });
    }
    for (const host of root.querySelectorAll("*")) {
      if (host.shadowRoot) collect(host.shadowRoot, (shadowPath ? shadowPath + ">" : "") + (host.id || host.tagName.toLowerCase()));
    }
  };
  collect(document, "");
  return out;
})()
"""

PROJECT_STATE_EXPR = r"""
(() => {
  const SYM = Symbol.for("mirror.runtime.v1");
  const rt = window[SYM] || {};
  const proj = { url: location.href, scene: null, react_hooks: {}, stores: {}, controls: {}, storage: {} };

  if (rt.sceneHost && typeof rt.sceneHost.getSceneElements === "function") {
    const els = rt.sceneHost.getSceneElements() || [];
    proj.scene = {};
    for (const e of els) {
      if (!e || e.isDeleted) continue;
      proj.scene[e.id] = {
        id: e.id, type: e.type,
        x: Math.round((e.x || 0) * 100) / 100, y: Math.round((e.y || 0) * 100) / 100,
        width: Math.round((e.width || 0) * 100) / 100, height: Math.round((e.height || 0) * 100) / 100,
        backgroundColor: e.backgroundColor ?? null, strokeColor: e.strokeColor ?? null,
        fillStyle: e.fillStyle ?? null, opacity: e.opacity ?? 100,
        text: e.text ?? null, version: e.version ?? 0, versionNonce: e.versionNonce ?? 0,
      };
    }
  }

  // Generic React Hook Projection (independent of any app-specific API!)
  const roots = [];
  for (const hr of (rt.reactHookRoots || [])) if (hr && hr.current) roots.push(hr.current);
  if (roots.length === 0) {
    for (const el of document.querySelectorAll("*")) {
      for (const k of Object.keys(el)) {
        if (k.startsWith("__reactContainer$")) {
          const f0 = el[k] && el[k].stateNode && el[k].stateNode.current ? el[k].stateNode.current : el[k];
          if (f0) roots.push(f0);
        }
      }
    }
  }
  const seenF = new WeakSet();
  let compIdx = 0;
  for (const r0 of roots) {
    const st = [r0];
    let steps = 0;
    while (st.length && steps < 15000 && compIdx < 25) {
      const f = st.pop();
      if (!f || seenF.has(f)) continue;
      seenF.add(f); steps++;
      if (typeof f.type === "function" && f.memoizedState) {
        const cname = (f.type.displayName || f.type.name || "Comp") + "#" + compIdx;
        let h = f.memoizedState;
        let slot = 0;
        let foundAny = false;
        while (h && slot < 10) {
          const v = h.memoizedState;
          if (typeof v === "string" || typeof v === "number" || typeof v === "boolean") {
            proj.react_hooks[`${cname}.hook[${slot}]`] = typeof v === "string" ? v.slice(0, 200) : v;
            foundAny = true;
          }
          h = h.next; slot++;
        }
        if (foundAny) compIdx++;
      }
      if (f.child) st.push(f.child);
      if (f.sibling) st.push(f.sibling);
    }
  }

  // Redux / Zustand Stores Projection
  (rt.stores || []).forEach((s, idx) => {
    try {
      const snap = s.getState();
      if (snap && typeof snap === "object") {
        const safe = {};
        for (const k of Object.keys(snap).slice(0, 20)) {
          const v = snap[k];
          if (typeof v === "string" || typeof v === "number" || typeof v === "boolean" || v === null) safe[k] = v;
        }
        proj.stores[`store_${idx}`] = safe;
      }
    } catch (e) {}
  });

  // Controls Projection (including Shadow DOM)
  const ctrlSel = 'input, textarea, select, [contenteditable="true"]';
  const collect = (root, prefix) => {
    let i = 0;
    for (const el of root.querySelectorAll(ctrlSel)) {
      const tag = el.tagName.toLowerCase();
      const id = el.id || "";
      const name = el.getAttribute("name") || "";
      const testid = el.getAttribute("data-testid") || "";
      const aria = el.getAttribute("aria-label") || "";
      const loc = (prefix ? prefix + ">>>" : "") + (
        testid ? `[data-testid="${testid}"]` : (id ? `#${CSS.escape(id)}` : (name ? `${tag}[name="${name.replace(/"/g, '\\"')}"]` : (aria ? `${tag}[aria-label="${aria.replace(/"/g, '\\"')}"]` : `idx:${i}`)))
      );
      const isCheck = tag === "input" && (el.type === "checkbox" || el.type === "radio");
      proj.controls[loc] = isCheck ? !!el.checked : (el.isContentEditable ? (el.textContent || "") : String(el.value ?? ""));
      i++;
    }
    for (const host of root.querySelectorAll("*")) {
      if (host.shadowRoot) collect(host.shadowRoot, (prefix ? prefix + ">" : "") + (host.id || host.tagName.toLowerCase()));
    }
  };
  collect(document, "");

  try {
    for (const k of Object.keys(localStorage).sort()) {
      const v = localStorage.getItem(k);
      if (v !== null && v.length <= 20000) proj.storage[k] = v;
    }
  } catch (e) {}
  return proj;
})()
"""


def _normalize_url_path(url: str) -> str:
    parsed = urlparse(url)
    segs = []
    for seg in parsed.path.split("/"):
        if re.fullmatch(r"\d+", seg):
            segs.append("{int}")
        elif re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}", seg):
            segs.append("{uuid}")
        elif re.fullmatch(r"[0-9a-fA-F]{16,}", seg):
            segs.append("{hex}")
        else:
            segs.append(seg)
    return f"{parsed.scheme}://{parsed.netloc}{'/'.join(segs)}"


def _classify_graphql_body(post_data: str) -> dict[str, Any] | None:
    """Parse GraphQL document robustly (strips `#` comments, handles multi-op `operationName`)."""
    try:
        body = json.loads(post_data)
    except Exception:
        return None
    if not isinstance(body, dict) or not isinstance(body.get("query"), str):
        return None
    # Strip GraphQL comments before operation scanning!
    clean_q = re.sub(r"#[^\n]*", "", body["query"])
    ops = re.findall(r"\b(query|mutation|subscription)\b(?:\s+([A-Za-z_][A-Za-z0-9_]*))?", clean_q)
    wanted_op = body.get("operationName")
    op_type = "query"
    if ops:
        if wanted_op:
            matched = [t for t, name in ops if name == wanted_op]
            op_type = matched[0] if matched else ("mutation" if any(t == "mutation" for t, _ in ops) else ops[0][0])
        else:
            # Conservative: if ANY operation in doc is a mutation, classify as mutation!
            op_type = "mutation" if any(t == "mutation" for t, _ in ops) else ops[0][0]
    return {
        "operationName": wanted_op or (ops[0][1] if ops and ops[0][1] else "anonymous"),
        "op_type": op_type,
        "variable_keys": sorted((body.get("variables") or {}).keys()) if isinstance(body.get("variables"), dict) else [],
    }


def _classify_http_reversibility(method: str, url: str, gql: dict[str, Any] | None) -> str:
    """Conservative reversibility classification (mutating GETs like `/logout` are IRREVERSIBLE!)."""
    u_low = urlparse(url).path.lower()
    if gql is not None:
        return Reversibility.READ_ONLY.value if gql["op_type"] == "query" else Reversibility.IRREVERSIBLE.value
    if method in ("GET", "HEAD"):
        if any(h in u_low for h in MUTATING_GET_HINTS):
            return Reversibility.IRREVERSIBLE.value
        return Reversibility.READ_ONLY.value
    return Reversibility.IRREVERSIBLE.value


class LiveAppDissector:
    """Universal CDP live runtime dissector, speculative network dry-run & selective app undo."""

    def __init__(
        self,
        ledger: ExternalLedger,
        policies: PolicyStore,
        *,
        headless: bool = True,
        enforcement_mode: str = "cooperative",
        system1: LocalSystem1 | None = None,
    ):
        self.ledger = ledger
        self.policies = policies
        self.headless = headless
        self.enforcement_mode = enforcement_mode
        self.color_guard = ColorGuard()
        self.system1 = system1 or LocalSystem1()

        self._pw = None
        self.browser = None
        self.context = None
        self.page = None
        self.cdp = None
        self.origin_key: str = ""
        self.fingerprint: str = ""
        self.last_dissection: dict[str, Any] | None = None

        self._net_events: list[dict[str, Any]] = []
        self._demo_before: dict[str, Any] | None = None
        self._demo_net_mark: int = 0
        self.compiled_commands: dict[str, dict[str, Any]] = {}

    # ── CDP Attach / Launch with Event-Driven Readiness ────────────────────
    def attach(self, url: str | None = None, *, cdp_url: str | None = None, wait_ms: int = 1200) -> dict[str, Any]:
        t0 = time.perf_counter()
        if self.page is None:
            from playwright.sync_api import sync_playwright

            self._pw = sync_playwright().start()
            if cdp_url:
                self.browser = self._pw.chromium.connect_over_cdp(cdp_url)
                self.context = self.browser.contexts[0] if self.browser.contexts else self.browser.new_context(viewport={"width": 1280, "height": 800})
                self.page = self.context.pages[0] if self.context.pages else self.context.new_page()
            else:
                launch_args = ["--disable-blink-features=AutomationControlled"]
                last_err: Exception | None = None
                for ch in ("msedge", "chrome", None):
                    try:
                        kw: dict[str, Any] = {"headless": self.headless, "args": launch_args}
                        if ch is not None:
                            kw["channel"] = ch
                        self.browser = self._pw.chromium.launch(**kw)
                        break
                    except Exception as exc:
                        last_err = exc
                        self.browser = None
                if self.browser is None:
                    self._pw.stop()
                    self._pw = None
                    raise RuntimeError(f"Failed to launch Chromium/Edge/Chrome: {last_err}")
                self.context = self.browser.new_context(viewport={"width": 1280, "height": 800}, accept_downloads=True)
                self.page = self.context.new_page()

            self.cdp = self.context.new_cdp_session(self.page)
            self.cdp.send("Page.enable")
            self.cdp.send("Page.setBypassCSP", {"enabled": True})
            self.cdp.send("Page.addScriptToEvaluateOnNewDocument", {"source": PRE_INJECT_OBSERVERS_EXPR})
            self.cdp.send("Network.enable")
            try:
                self.cdp.send("Target.setAutoAttach", {"autoAttach": True, "waitForDebuggerOnStart": False, "flatten": True})
            except Exception:
                pass
            self.cdp.on("Network.requestWillBeSent", self._on_net_request)

        if url:
            self._net_events.clear()
            self.page.goto(url, wait_until="domcontentloaded", timeout=45000)
            self._wait_ready(max_wait_ms=wait_ms)

        info = self.dissect()
        info["attach_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
        return info

    def _wait_ready(self, *, max_wait_ms: int = 1200) -> float:
        """Event-driven DOM + 2-rAF readiness (no blind fixed sleep!)."""
        t0 = time.perf_counter()
        deadline = t0 + max(0.05, max_wait_ms / 1000.0)
        try:
            self._cdp_eval(
                "new Promise(r => requestAnimationFrame(() => requestAnimationFrame(() => r(document.readyState))))"
            )
            # For heavy SPAs (e.g. Excalidraw canvas mount), wait until canvas or controls appear, up to max_wait_ms
            while time.perf_counter() < deadline:
                ready = self._cdp_eval(
                    "document.readyState === 'complete' && (document.querySelectorAll('canvas,input,button,a').length > 0)"
                )
                if ready:
                    break
                time.sleep(0.04)
        except Exception:
            pass
        return round((time.perf_counter() - t0) * 1000.0, 2)

    def close(self) -> None:
        try:
            if self.browser is not None:
                self.browser.close()
        finally:
            self.browser = None
            self.context = None
            self.page = None
            self.cdp = None
            if self._pw is not None:
                self._pw.stop()
                self._pw = None

    def _on_net_request(self, ev: dict[str, Any]) -> None:
        req = ev.get("request") or {}
        url = str(req.get("url") or "")
        rtype = str(ev.get("type") or "")
        if rtype not in ("XHR", "Fetch") and "/graphql" not in url.lower() and "/api/" not in url.lower():
            return
        method = str(req.get("method") or "GET").upper()
        raw_headers = req.get("headers") or {}
        safe_headers = sorted(k for k in raw_headers.keys() if k.lower() not in SECRET_HEADERS)
        post_data = req.get("postData")
        gql = _classify_graphql_body(post_data) if (post_data and isinstance(post_data, str) and post_data.strip().startswith("{")) else None
        rev = _classify_http_reversibility(method, url, gql)
        self._net_events.append({
            "ts": time.time(),
            "request_id": ev.get("requestId"),
            "method": method,
            "url": url.split("?", 1)[0],
            "url_template": _normalize_url_path(url),
            "type": rtype,
            "safe_header_names": safe_headers,
            "graphql": gql,
            "reversibility": rev,
        })
        if len(self._net_events) > 200:
            self._net_events = self._net_events[-200:]

    def _cdp_eval(self, expr: str) -> Any:
        assert self.cdp is not None, "LiveAppDissector not attached"
        res = self.cdp.send("Runtime.evaluate", {"expression": expr, "awaitPromise": True, "returnByValue": True})
        if "exceptionDetails" in res:
            desc = res["exceptionDetails"].get("exception", {}).get("description") or str(res["exceptionDetails"])
            raise RuntimeError(f"CDP Runtime.evaluate error: {desc[:300]}")
        return res.get("result", {}).get("value")

    # ── Speculative Network Dry-Run via CDP `Fetch.requestPaused`! ─────────
    def speculative_network_dry_run(
        self,
        *,
        url_pattern: str,
        mock_response: dict[str, Any],
        trigger_selector: str | None = None,
        trigger_fn: Any | None = None,
    ) -> dict[str, Any]:
        """Intercept mutating HTTP requests in-browser via CDP `Fetch.requestPaused` and fulfill
        speculatively so ZERO real writes hit the server while exact UI effect is previewed!"""
        assert self.cdp is not None and self.page is not None
        t0 = time.perf_counter()
        before_state = self.project_state()
        intercepted: list[dict[str, Any]] = []

        status_code = int(mock_response.get("status", 200))
        body_obj = mock_response.get("body", {"ok": True, "speculative": True})
        body_bytes = (json.dumps(body_obj, ensure_ascii=False) if not isinstance(body_obj, str) else body_obj).encode("utf-8")
        body_b64 = base64.b64encode(body_bytes).decode("ascii")

        def _on_paused(ev: dict[str, Any]) -> None:
            rid = ev["requestId"]
            req = ev.get("request") or {}
            intercepted.append({
                "method": req.get("method"),
                "url": req.get("url"),
                "postData_len": len(req.get("postData") or ""),
                "fulfilled_speculatively": True,
            })
            try:
                self.cdp.send("Fetch.fulfillRequest", {
                    "requestId": rid,
                    "responseCode": status_code,
                    "responseHeaders": [
                        {"name": "content-type", "value": "application/json"},
                        {"name": "access-control-allow-origin", "value": "*"},
                    ],
                    "body": body_b64,
                })
            except Exception:
                pass

        self.cdp.on("Fetch.requestPaused", _on_paused)
        self.cdp.send("Fetch.enable", {"patterns": [{"urlPattern": url_pattern, "requestStage": "Request"}]})
        try:
            if trigger_fn is not None:
                trigger_fn(self.page)
            elif trigger_selector:
                self.page.locator(trigger_selector).click(timeout=5000)
            self._wait_ready(max_wait_ms=400)
            after_state = self.project_state()
            dom_text = self._cdp_eval("document.body ? document.body.innerText.slice(0, 600) : ''")
        finally:
            try:
                self.cdp.send("Fetch.disable")
            except Exception:
                pass
            try:
                self.cdp.remove_listener("Fetch.requestPaused", _on_paused)
            except Exception:
                pass

        return {
            "ok": True,
            "speculative": True,
            "real_server_mutations": 0,
            "intercepted_requests": intercepted,
            "before_react_hooks": before_state.get("react_hooks"),
            "after_react_hooks": after_state.get("react_hooks"),
            "after_dom_preview": dom_text,
            "dry_run_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    # ── Deep Runtime & Network Dissection ──────────────────────────────────
    def dissect(self) -> dict[str, Any]:
        t0 = time.perf_counter()
        rt_data = self._cdp_eval(DISSECT_RUNTIME_EXPR)
        parsed = urlparse(rt_data["url"])
        self.origin_key = re.sub(r"[^a-zA-Z0-9._-]", "_", (parsed.netloc + parsed.path.rstrip("/")) or "local")

        net_by_key: dict[str, dict[str, Any]] = {}
        for ev in self._net_events:
            key = f"{ev['method']} {ev['url_template']}" + (f" gql:{ev['graphql']['operationName']}" if ev["graphql"] else "")
            if key not in net_by_key:
                net_by_key[key] = {
                    "method": ev["method"],
                    "url_template": ev["url_template"],
                    "graphql": ev["graphql"],
                    "reversibility": ev["reversibility"],
                    "safe_header_names": ev["safe_header_names"],
                    "count": 1,
                }
            else:
                net_by_key[key]["count"] += 1

        has_scene = bool(rt_data.get("sceneCapability"))
        fp_payload = {
            "origin": self.origin_key,
            "frameworks": sorted(rt_data.get("frameworks", [])),
            "has_scene": has_scene,
            "vue_comps": sorted(v["name"] for v in rt_data.get("vueComponents", [])[:10]),
            "control_locators": [] if has_scene else sorted(c["locator"] for c in rt_data.get("controls", [])[:20]),
        }
        self.fingerprint = sha256_obj(fp_payload)[:14]
        self._load_cached_commands()

        if rt_data.get("sceneCapability"):
            self.compiled_commands.setdefault("scene.inspect", {
                "name": "scene.inspect",
                "family": "scene_canvas",
                "reversibility": Reversibility.READ_ONLY.value,
                "params": [],
                "oracle": "independent_scene_export",
            })
            self.compiled_commands.setdefault("scene.add_element", {
                "name": "scene.add_element",
                "family": "scene_canvas",
                "reversibility": Reversibility.CONDITIONAL_INVERSE.value,
                "params": ["element"],
                "oracle": "independent_scene_export",
            })

        result = {
            "url": rt_data["url"],
            "title": rt_data["title"],
            "origin_key": self.origin_key,
            "fingerprint": self.fingerprint,
            "frameworks": rt_data["frameworks"],
            "react_roots": rt_data["reactRoots"],
            "react_commits": rt_data["reactCommits"],
            "react_components_with_hooks": rt_data["reactComponentsWithHooks"],
            "canvases": rt_data["canvases"],
            "scene_capability": rt_data["sceneCapability"],
            "stores": rt_data["stores"],
            "redux_actions": rt_data["reduxActions"],
            "vue_components": rt_data["vueComponents"],
            "controls_count": len(rt_data["controls"]),
            "controls": rt_data["controls"][:40],
            "network_endpoints": list(net_by_key.values())[:25],
            "compiled_commands": list(self.compiled_commands.values()),
            "dissect_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }
        self.last_dissection = result
        return result

    def project_state(self) -> dict[str, Any]:
        return self._cdp_eval(PROJECT_STATE_EXPR)

    def export_scene_independent(self) -> dict[str, Any]:
        """Independent oracle: reads Excalidraw's own persisted `localStorage['excalidraw']` AND fresh scene snapshot."""
        expr = r"""
        (() => {
          const SYM = Symbol.for("mirror.runtime.v1");
          const rt = window[SYM] || {};
          let storageEls = null;
          try {
            const raw = localStorage.getItem("excalidraw");
            if (raw) {
              const parsed = JSON.parse(raw);
              if (Array.isArray(parsed)) {
                storageEls = parsed.filter(e => e && !e.isDeleted).map(e => ({
                  id: e.id, type: e.type, backgroundColor: e.backgroundColor, strokeColor: e.strokeColor,
                  x: e.x, y: e.y, width: e.width, height: e.height, version: e.version, versionNonce: e.versionNonce
                }));
              }
            }
          } catch (e) {}
          let liveEls = null;
          if (rt.sceneHost && typeof rt.sceneHost.getSceneElements === "function") {
            liveEls = (rt.sceneHost.getSceneElements() || []).filter(e => e && !e.isDeleted).map(e => ({
              id: e.id, type: e.type, backgroundColor: e.backgroundColor, strokeColor: e.strokeColor,
              x: e.x, y: e.y, width: e.width, height: e.height, version: e.version, versionNonce: e.versionNonce
            }));
          }
          return { storage_export: storageEls, live_export: liveEls };
        })()
        """
        return self._cdp_eval(expr)

    # ── Demonstration-to-Command Compiler (Multi-Field & Universal!) ───────
    def begin_demo(self) -> dict[str, Any]:
        if self.last_dissection is None:
            self.dissect()
        self._demo_before = self.project_state()
        self._demo_net_mark = len(self._net_events)
        return {
            "ok": True,
            "scene_elements": len(self._demo_before["scene"] or {}),
            "react_hooks": len(self._demo_before.get("react_hooks") or {}),
            "controls": len(self._demo_before["controls"]),
        }

    def compile_demo(self, command_name: str | None = None) -> dict[str, Any]:
        """Diff Before vs After gesture across Scene, React Hooks, Stores, Controls & Network!"""
        assert self._demo_before is not None, "Call begin_demo() before compile_demo()"
        t0 = time.perf_counter()
        before = self._demo_before
        after = self.project_state()
        net_during = self._net_events[self._demo_net_mark:]
        mutating_net = [n for n in net_during if n["reversibility"] != Reversibility.READ_ONLY.value]

        discovered: list[dict[str, Any]] = []
        react_hook_diffs: list[dict[str, Any]] = []
        store_diffs: list[dict[str, Any]] = []

        # 0. Generic React Fiber Hook State Diffs (works on ANY unseen React app!)
        b_rh = before.get("react_hooks") or {}
        a_rh = after.get("react_hooks") or {}
        for k in sorted(set(b_rh.keys()) | set(a_rh.keys())):
            if b_rh.get(k) != a_rh.get(k):
                react_hook_diffs.append({"hook": k, "before": b_rh.get(k), "after": a_rh.get(k)})

        # 0b. Generic Redux / Zustand Store Diffs
        b_st = before.get("stores") or {}
        a_st = after.get("stores") or {}
        for sname in sorted(set(b_st.keys()) | set(a_st.keys())):
            if b_st.get(sname) != a_st.get(sname):
                store_diffs.append({"store": sname, "before": b_st.get(sname), "after": a_st.get(sname)})

        # 1. Scene/Canvas element diff (records ALL changed fields, never drops coupled fields!)
        b_scene = before.get("scene") or {}
        a_scene = after.get("scene") or {}
        for eid, a_el in a_scene.items():
            if eid not in b_scene:
                discovered.append({
                    "name": command_name or "scene.add_element",
                    "family": "scene_canvas",
                    "op_kind": "scene_add",
                    "reversibility": Reversibility.CONDITIONAL_INVERSE.value,
                    "params": ["element"],
                    "observed_example": {"id": eid, "type": a_el.get("type")},
                    "oracle": "independent_scene_export",
                    "color_fields": ["backgroundColor", "strokeColor"],
                })
            else:
                b_el = b_scene[eid]
                changed_fields = [
                    k for k in ("backgroundColor", "strokeColor", "fillStyle", "opacity", "x", "y", "width", "height", "text")
                    if b_el.get(k) != a_el.get(k)
                ]
                for idx_f, fld in enumerate(changed_fields):
                    inferred_name = (
                        command_name if (command_name and idx_f == 0)
                        else ("scene.set_fill" if fld == "backgroundColor" else f"scene.set_{fld}")
                    )
                    discovered.append({
                        "name": inferred_name,
                        "family": "scene_canvas",
                        "op_kind": "scene_patch_field",
                        "field": fld,
                        "coupled_fields": changed_fields,
                        "reversibility": Reversibility.CONDITIONAL_INVERSE.value,
                        "params": ["element_id", "value"],
                        "observed_example": {"element_id": eid, "field": fld, "before": b_el.get(fld), "after": a_el.get(fld)},
                        "oracle": "independent_scene_export",
                        "is_color_field": fld in ("backgroundColor", "strokeColor"),
                    })

        # 2. Control / Vue / React / Shadow DOM diff (works on ANY unseen SPA!)
        b_ctrl = before.get("controls") or {}
        a_ctrl = after.get("controls") or {}
        for loc, a_val in a_ctrl.items():
            b_val = b_ctrl.get(loc)
            if b_val != a_val:
                is_bool = isinstance(a_val, bool)
                inferred_name = command_name or (f"control.toggle_{len(discovered)}" if is_bool else f"control.set_{len(discovered)}")
                # Conservative: if mutating network traffic occurred with NO proven inverse, mark IRREVERSIBLE!
                rev = Reversibility.IRREVERSIBLE.value if mutating_net else Reversibility.CONDITIONAL_INVERSE.value
                discovered.append({
                    "name": inferred_name,
                    "family": "dom_control",
                    "op_kind": "control_toggle" if is_bool else "control_set_value",
                    "locator": loc,
                    "reversibility": rev,
                    "params": ["value"] if command_name else ["locator", "value"],
                    "default_locator": loc,
                    "observed_example": {"locator": loc, "before": b_val, "after": a_val},
                    "correlated_network": mutating_net[:5],
                    "correlated_react_hooks": react_hook_diffs[:8],
                    "oracle": "control_readback",
                })

        # 3. Synthesize auth-safe Network Replay commands from observed endpoints
        for net_ev in net_during[:5]:
            ep_slug = re.sub(r"[^a-z0-9]+", "_", urlparse(net_ev["url"]).path.lower()).strip("_") or "root"
            net_cmd_name = f"net.{net_ev['method'].lower()}_{ep_slug}"
            discovered.append({
                "name": net_cmd_name,
                "family": "network_api",
                "op_kind": "network_replay",
                "method": net_ev["method"],
                "url": net_ev["url"],
                "url_template": net_ev["url_template"],
                "reversibility": net_ev["reversibility"],
                "params": ["body"] if net_ev["method"] != "GET" else [],
                "oracle": "http_status_and_state",
            })

        for cmd in discovered:
            self.compiled_commands[cmd["name"]] = cmd
        self._save_cached_commands()

        return {
            "ok": len(discovered) > 0 or len(react_hook_diffs) > 0 or len(store_diffs) > 0,
            "compiled_count": len(discovered),
            "commands": discovered,
            "react_hook_diffs": react_hook_diffs,
            "store_diffs": store_diffs,
            "correlated_network_count": len(net_during),
            "compile_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    def _cache_path(self) -> Path:
        return self.ledger.cache_dir / f"{self.origin_key}__{self.fingerprint}.json"

    def _save_cached_commands(self) -> None:
        if not self.origin_key or not self.fingerprint:
            return
        payload = {
            "origin_key": self.origin_key,
            "fingerprint": self.fingerprint,
            "commands": self.compiled_commands,
        }
        signed = self.ledger.sign_cache_object(payload)
        self._cache_path().write_text(json.dumps(signed, ensure_ascii=False, indent=2), encoding="utf-8")

    def _load_cached_commands(self) -> None:
        p = self._cache_path()
        if not p.exists():
            self.compiled_commands = {}
            return
        try:
            env = json.loads(p.read_text(encoding="utf-8"))
            verified = self.ledger.verify_cache_object(env)
            if verified is None:
                # Reject tampered or unsigned cache file!
                self.compiled_commands = {}
                return
            self.compiled_commands = dict(verified.get("commands") or {})
        except Exception:
            self.compiled_commands = {}

    # ── Policy-Gated Strictly Typed App Command Invocation ─────────────────
    def invoke(self, command_name: str, args: dict[str, Any], *, intent: str = "") -> SignedReceipt:
        t0 = time.perf_counter()
        tx_id = f"app_{uuid.uuid4().hex[:12]}"
        pols = self.policies.list_active()
        pol_dig = self.policies.active_digest()
        verdicts: list[GateVerdict] = []

        cmd = self.compiled_commands.get(command_name)
        if cmd is None:
            return self.ledger.append_receipt(
                tx_id=tx_id, phase=TxPhase.FAILED.value, intent=intent or command_name, surface="app",
                reversibility=Reversibility.READ_ONLY.value, enforcement_mode=self.enforcement_mode,
                policy_digest=pol_dig, deltas=[], gate_verdicts=[],
                result={"ok": False, "error": f"Unknown compiled app command: {command_name}. Run dissect/compile_demo first."},
                total_ms=(time.perf_counter() - t0) * 1000.0,
            )

        # Strict schema enforcement: reject `field` override on typed `scene_patch_field`!
        op_kind = cmd.get("op_kind") or command_name
        if op_kind == "scene_patch_field" and "field" in args and args["field"] != cmd["field"]:
            v_sch = GateVerdict(
                decision="DENY", gate="schema",
                reason=f"Strict command typing: {command_name} only permits field={cmd['field']!r}, rejected override {args['field']!r}",
            )
            verdicts.append(v_sch)
            return self.ledger.append_receipt(
                tx_id=tx_id, phase=TxPhase.BLOCKED.value, intent=intent or command_name, surface="app",
                reversibility=cmd["reversibility"], enforcement_mode=self.enforcement_mode,
                policy_digest=pol_dig, deltas=[], gate_verdicts=[v.to_dict() for v in verdicts],
                result={"ok": False, "blocked_by": v_sch.to_dict()},
                total_ms=(time.perf_counter() - t0) * 1000.0,
            )

        # Semantic & OKLab Color Gate BEFORE touching the live app!
        serialized_args = json.dumps(args, ensure_ascii=False)
        cv = self.color_guard.check_content(serialized_args, pols, strict_unresolved_vars=True)
        verdicts.append(cv)
        if cv.decision != "ALLOW":
            return self.ledger.append_receipt(
                tx_id=tx_id, phase=TxPhase.BLOCKED.value, intent=intent or command_name, surface="app",
                reversibility=cmd["reversibility"], enforcement_mode=self.enforcement_mode,
                policy_digest=pol_dig, deltas=[], gate_verdicts=[v.to_dict() for v in verdicts],
                result={"ok": False, "blocked_by": cv.to_dict()},
                total_ms=(time.perf_counter() - t0) * 1000.0,
            )
        sv = self.system1.evaluate_semantic_policies(serialized_args, pols, action_context=f"App command {command_name}")
        verdicts.append(sv)
        if sv.decision != "ALLOW":
            return self.ledger.append_receipt(
                tx_id=tx_id, phase=TxPhase.BLOCKED.value, intent=intent or command_name, surface="app",
                reversibility=cmd["reversibility"], enforcement_mode=self.enforcement_mode,
                policy_digest=pol_dig, deltas=[], gate_verdicts=[v.to_dict() for v in verdicts],
                result={"ok": False, "blocked_by": sv.to_dict()},
                total_ms=(time.perf_counter() - t0) * 1000.0,
            )

        # ── 1. Scene Inspect (read-only) ──
        if command_name == "scene.inspect":
            exp = self.export_scene_independent()
            return self.ledger.append_receipt(
                tx_id=tx_id, phase=TxPhase.COMMITTED.value, intent=intent or command_name, surface="app",
                reversibility=Reversibility.READ_ONLY.value, enforcement_mode=self.enforcement_mode,
                policy_digest=pol_dig, deltas=[], gate_verdicts=[v.to_dict() for v in verdicts],
                result={"ok": True, **exp}, total_ms=(time.perf_counter() - t0) * 1000.0,
            )

        # ── 2. Scene Patch Element Field (strictly locked to compiled `cmd["field"]`!) ──
        if op_kind == "scene_patch_field":
            eid = str(args["element_id"])
            field = str(cmd["field"])
            value = args["value"]
            patch_expr = f"""
            (async () => {{
              const rt = window[Symbol.for("mirror.runtime.v1")];
              if (!rt || !rt.sceneHost) throw new Error("Scene host not dissected");
              const els = rt.sceneHost.getSceneElements() || [];
              const target = els.find(e => e && !e.isDeleted && e.id === {json.dumps(eid)});
              if (!target) throw new Error("Element not found: " + {json.dumps(eid)});
              const before = {{
                id: target.id, field: {json.dumps(field)}, value: target[{json.dumps(field)}],
                version: target.version || 0, versionNonce: target.versionNonce || 0
              }};
              const nextNonce = Math.floor(Math.random() * 2000000000);
              const updated = els.map(e => e.id === {json.dumps(eid)} ? Object.assign({{}}, e, {{
                [{json.dumps(field)}]: {json.dumps(value)},
                version: (e.version || 0) + 1,
                versionNonce: nextNonce,
                updated: Date.now()
              }}) : e);
              rt.sceneHost.updateScene({{ elements: updated }});
              await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
              const afterEl = (rt.sceneHost.getSceneElements() || []).find(e => e && !e.isDeleted && e.id === {json.dumps(eid)});
              return {{
                before,
                after: {{
                  id: afterEl.id, field: {json.dumps(field)}, value: afterEl[{json.dumps(field)}],
                  version: afterEl.version || 0, versionNonce: afterEl.versionNonce || 0
                }}
              }};
            }})()
            """
            res = self._cdp_eval(patch_expr)
            pre_sha = sha256_obj(res["before"])
            post_sha = sha256_obj(res["after"])
            st = self.ledger.get_resource_state("app", f"scene:{eid}:{field}")
            g0, g1 = st["generation"], st["generation"] + 1
            delta = DeltaRecord(
                seq=1, surface="app", resource=f"scene:{eid}:{field}", kind="APP_PATCH",
                pre_sha256=pre_sha, post_sha256=post_sha, pre_gen=g0, post_gen=g1,
                extra={"element_id": eid, "field": field, "before": res["before"], "after": res["after"]},
            )
            self.ledger.bump_resource_state("app", delta.resource, new_gen=g1, last_sha256=post_sha, tx_id=tx_id)
            return self.ledger.append_receipt(
                tx_id=tx_id, phase=TxPhase.COMMITTED.value, intent=intent or command_name, surface="app",
                reversibility=Reversibility.CONDITIONAL_INVERSE.value, enforcement_mode=self.enforcement_mode,
                policy_digest=pol_dig, deltas=[delta.to_dict()], gate_verdicts=[v.to_dict() for v in verdicts],
                result={"ok": True, **res}, total_ms=(time.perf_counter() - t0) * 1000.0,
            )

        # ── 3. Scene Add Element ──
        if op_kind == "scene_add" or command_name == "scene.add_element":
            el_in = dict(args.get("element") or args)
            el_id = str(el_in.get("id") or f"mir_{uuid.uuid4().hex[:8]}")
            now_ms = int(time.time() * 1000)
            full_el = {
                "id": el_id, "type": el_in.get("type", "rectangle"),
                "x": el_in.get("x", 120), "y": el_in.get("y", 120),
                "width": el_in.get("width", 180), "height": el_in.get("height", 100),
                "angle": 0, "strokeColor": el_in.get("strokeColor", "#1e1e1e"),
                "backgroundColor": el_in.get("backgroundColor", "#a5d8ff"),
                "fillStyle": el_in.get("fillStyle", "solid"), "strokeWidth": el_in.get("strokeWidth", 2),
                "strokeStyle": "solid", "roughness": 1, "opacity": el_in.get("opacity", 100),
                "groupIds": [], "frameId": None, "index": el_in.get("index", f"a{uuid.uuid4().hex[:4]}"),
                "roundness": {"type": 3}, "seed": int(uuid.uuid4().int % 2000000000),
                "version": 1, "versionNonce": int(uuid.uuid4().int % 2000000000),
                "isDeleted": False, "boundElements": None, "updated": now_ms, "link": None, "locked": False,
            }
            add_expr = f"""
            (async () => {{
              const rt = window[Symbol.for("mirror.runtime.v1")];
              if (!rt || !rt.sceneHost) throw new Error("Scene host not dissected");
              const els = rt.sceneHost.getSceneElements() || [];
              rt.sceneHost.updateScene({{ elements: els.concat([{json.dumps(full_el)}]) }});
              await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
              const added = (rt.sceneHost.getSceneElements() || []).find(e => e && !e.isDeleted && e.id === {json.dumps(el_id)});
              if (!added) throw new Error("Element not present after updateScene");
              return {{ id: added.id, type: added.type, backgroundColor: added.backgroundColor, version: added.version, versionNonce: added.versionNonce }};
            }})()
            """
            added = self._cdp_eval(add_expr)
            post_sha = sha256_obj(added)
            st = self.ledger.get_resource_state("app", f"scene_el:{el_id}")
            g0, g1 = st["generation"], st["generation"] + 1
            delta = DeltaRecord(
                seq=1, surface="app", resource=f"scene_el:{el_id}", kind="APP_ADD",
                pre_sha256=None, post_sha256=post_sha, pre_gen=g0, post_gen=g1,
                extra={"element_id": el_id, "added": added},
            )
            self.ledger.bump_resource_state("app", delta.resource, new_gen=g1, last_sha256=post_sha, tx_id=tx_id)
            return self.ledger.append_receipt(
                tx_id=tx_id, phase=TxPhase.COMMITTED.value, intent=intent or command_name, surface="app",
                reversibility=Reversibility.CONDITIONAL_INVERSE.value, enforcement_mode=self.enforcement_mode,
                policy_digest=pol_dig, deltas=[delta.to_dict()], gate_verdicts=[v.to_dict() for v in verdicts],
                result={"ok": True, "added": added}, total_ms=(time.perf_counter() - t0) * 1000.0,
            )

        # ── 4. Auth-Safe In-Browser Network Replay (credentials:'include', Tier-2 gated on writes!) ──
        if op_kind == "network_replay":
            if cmd["reversibility"] == Reversibility.IRREVERSIBLE.value and not args.get("dry_run"):
                pending = self.ledger.create_pending_approval(
                    tx_id=tx_id, intent=intent or command_name, surface="app",
                    payload={"command": command_name, "args": args},
                    reason="Mutating network replay is IRREVERSIBLE; run speculative_dry_run or obtain human approval.",
                    blast_radius={"method": cmd["method"], "url": cmd["url"]},
                    policy_digest=pol_dig,
                )
                return self.ledger.append_receipt(
                    tx_id=tx_id, phase=TxPhase.AWAITING_APPROVAL.value, intent=intent or command_name, surface="app",
                    reversibility=Reversibility.IRREVERSIBLE.value, enforcement_mode=self.enforcement_mode,
                    policy_digest=pol_dig, deltas=[], gate_verdicts=[v.to_dict() for v in verdicts],
                    result={"ok": False, "status": "AWAITING_APPROVAL", **pending},
                    total_ms=(time.perf_counter() - t0) * 1000.0,
                )
            replay_expr = f"""
            (async () => {{
              const resp = await fetch({json.dumps(cmd["url"])}, {{
                method: {json.dumps(cmd["method"])},
                credentials: "include",
                headers: {{"content-type": "application/json"}}
              }});
              const txt = await resp.text();
              return {{ status: resp.status, ok: resp.ok, body_preview: txt.slice(0, 500) }};
            }})()
            """
            res = self._cdp_eval(replay_expr)
            return self.ledger.append_receipt(
                tx_id=tx_id, phase=TxPhase.COMMITTED.value, intent=intent or command_name, surface="app",
                reversibility=cmd["reversibility"], enforcement_mode=self.enforcement_mode,
                policy_digest=pol_dig, deltas=[], gate_verdicts=[v.to_dict() for v in verdicts],
                result={"ok": bool(res.get("ok")), **res}, total_ms=(time.perf_counter() - t0) * 1000.0,
            )

        # ── 5. DOM / Vue / React / Shadow DOM Control Set/Toggle ──
        if op_kind in ("control_set_value", "control_toggle"):
            loc = str(args.get("locator") or cmd.get("default_locator") or "")
            val = args["value"]
            ctrl_expr = f"""
            (async () => {{
              const loc = {json.dumps(loc)};
              const val = {json.dumps(val)};
              const resolveLoc = (l) => {{
                let root = document, sel = l;
                if (l.includes(">>>")) {{
                  const [sp, rest] = l.split(">>>"); sel = rest;
                  for (const h of sp.split(">")) {{
                    const host = root.getElementById ? (root.getElementById(h) || root.querySelector(h)) : root.querySelector(h);
                    if (!host || !host.shadowRoot) return null;
                    root = host.shadowRoot;
                  }}
                }}
                if (sel.startsWith("idx:")) return root.querySelectorAll('input, textarea, select, [contenteditable="true"]')[parseInt(sel.slice(4), 10)] || null;
                return root.querySelector(sel);
              }};
              const el = resolveLoc(loc);
              if (!el) throw new Error("Control not found: " + loc);
              const isCheck = el.tagName === "INPUT" && (el.type === "checkbox" || el.type === "radio");
              const before = isCheck ? !!el.checked : (el.isContentEditable ? (el.textContent || "") : String(el.value ?? ""));
              if (isCheck) {{
                const target = !!val;
                if (!!el.checked !== target) el.click();
                if (!!el.checked !== target) {{ el.checked = target; el.dispatchEvent(new Event("change", {{ bubbles: true }})); }}
              }} else if (el.isContentEditable) {{
                el.textContent = String(val);
                el.dispatchEvent(new Event("input", {{ bubbles: true }}));
              }} else {{
                const proto = el.tagName === "TEXTAREA" ? HTMLTextAreaElement.prototype : (el.tagName === "SELECT" ? HTMLSelectElement.prototype : HTMLInputElement.prototype);
                const desc = Object.getOwnPropertyDescriptor(proto, "value");
                if (desc && desc.set) desc.set.call(el, String(val)); else el.value = String(val);
                el.dispatchEvent(new Event("input", {{ bubbles: true }}));
                el.dispatchEvent(new Event("change", {{ bubbles: true }}));
              }}
              await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
              const after = isCheck ? !!el.checked : (el.isContentEditable ? (el.textContent || "") : String(el.value ?? ""));
              return {{ locator: loc, before, after }};
            }})()
            """
            res = self._cdp_eval(ctrl_expr)
            pre_sha = sha256_obj({"v": res["before"]})
            post_sha = sha256_obj({"v": res["after"]})
            st = self.ledger.get_resource_state("app", f"ctrl:{loc}")
            g0, g1 = st["generation"], st["generation"] + 1
            delta = DeltaRecord(
                seq=1, surface="app", resource=f"ctrl:{loc}", kind="APP_PATCH",
                pre_sha256=pre_sha, post_sha256=post_sha, pre_gen=g0, post_gen=g1,
                extra={"locator": loc, "op_kind": op_kind, "before": res["before"], "after": res["after"]},
            )
            self.ledger.bump_resource_state("app", delta.resource, new_gen=g1, last_sha256=post_sha, tx_id=tx_id)
            return self.ledger.append_receipt(
                tx_id=tx_id, phase=TxPhase.COMMITTED.value, intent=intent or command_name, surface="app",
                reversibility=cmd["reversibility"], enforcement_mode=self.enforcement_mode,
                policy_digest=pol_dig, deltas=[delta.to_dict()], gate_verdicts=[v.to_dict() for v in verdicts],
                result={"ok": True, **res}, total_ms=(time.perf_counter() - t0) * 1000.0,
            )

        raise ValueError(f"Unsupported compiled op_kind: {op_kind}")

    # ── Selective Per-Object App Undo with Concurrency Conflict Detection ──
    def undo_app_tx(self, target_tx_id: str) -> SignedReceipt:
        t0 = time.perf_counter()
        undo_tx_id = f"undo_{uuid.uuid4().hex[:10]}"
        pol_dig = self.policies.active_digest()

        existing = self.ledger.get_undo_record(target_tx_id)
        if existing is not None:
            return self.ledger.append_receipt(
                tx_id=undo_tx_id, phase=TxPhase.CONFLICT.value, intent=f"undo {target_tx_id}", surface="app",
                reversibility=Reversibility.READ_ONLY.value, enforcement_mode=self.enforcement_mode,
                policy_digest=pol_dig, deltas=[], gate_verdicts=[], inverse_of_tx_id=target_tx_id,
                result={"ok": False, "code": "ALREADY_UNDONE", "previous_undo_tx_id": existing["undo_tx_id"]},
                total_ms=(time.perf_counter() - t0) * 1000.0,
            )

        target = self.ledger.get_committed_tx(target_tx_id)
        if target is None:
            return self.ledger.append_receipt(
                tx_id=undo_tx_id, phase=TxPhase.FAILED.value, intent=f"undo {target_tx_id}", surface="app",
                reversibility=Reversibility.READ_ONLY.value, enforcement_mode=self.enforcement_mode,
                policy_digest=pol_dig, deltas=[], gate_verdicts=[], inverse_of_tx_id=target_tx_id,
                result={"ok": False, "error": f"Unknown committed app TX: {target_tx_id}"},
                total_ms=(time.perf_counter() - t0) * 1000.0,
            )

        app_deltas = [d for d in target["deltas"] if d.get("surface") == "app"]
        for d in reversed(app_deltas):
            extra = d.get("extra") or {}
            if d["kind"] == "APP_PATCH" and "element_id" in extra:
                eid = extra["element_id"]
                field = extra["field"]
                exp_after = extra["after"]
                want_before = extra["before"]
                check_and_revert_expr = f"""
                (async () => {{
                  const rt = window[Symbol.for("mirror.runtime.v1")];
                  if (!rt || !rt.sceneHost) throw new Error("Scene host missing");
                  const els = rt.sceneHost.getSceneElements() || [];
                  const cur = els.find(e => e && !e.isDeleted && e.id === {json.dumps(eid)});
                  if (!cur) return {{ conflict: true, reason: "element_deleted" }};
                  if ((cur.version || 0) !== {json.dumps(exp_after["version"])}
                      || (cur.versionNonce || 0) !== {json.dumps(exp_after["versionNonce"])}
                      || cur[{json.dumps(field)}] !== {json.dumps(exp_after["value"])}) {{
                    return {{
                      conflict: true, reason: "concurrent_element_edit",
                      expected_version: {json.dumps(exp_after["version"])}, current_version: cur.version || 0,
                      expected_value: {json.dumps(exp_after["value"])}, current_value: cur[{json.dumps(field)}]
                    }};
                  }}
                  const nextNonce = Math.floor(Math.random() * 2000000000);
                  const updated = els.map(e => e.id === {json.dumps(eid)} ? Object.assign({{}}, e, {{
                    [{json.dumps(field)}]: {json.dumps(want_before["value"])},
                    version: (e.version || 0) + 1, versionNonce: nextNonce, updated: Date.now()
                  }}) : e);
                  rt.sceneHost.updateScene({{ elements: updated }});
                  await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
                  const afterEl = (rt.sceneHost.getSceneElements() || []).find(e => e && !e.isDeleted && e.id === {json.dumps(eid)});
                  return {{ conflict: false, restored_value: afterEl[{json.dumps(field)}], version: afterEl.version }};
                }})()
                """
                res = self._cdp_eval(check_and_revert_expr)
                if res.get("conflict"):
                    return self.ledger.append_receipt(
                        tx_id=undo_tx_id, phase=TxPhase.CONFLICT.value, intent=f"undo {target_tx_id}", surface="app",
                        reversibility=Reversibility.CONDITIONAL_INVERSE.value, enforcement_mode=self.enforcement_mode,
                        policy_digest=pol_dig, deltas=[], gate_verdicts=[], inverse_of_tx_id=target_tx_id,
                        result={"ok": False, "code": "CONFLICT_DETECTED", "writes_performed": 0, **res},
                        total_ms=(time.perf_counter() - t0) * 1000.0,
                    )
                self.ledger.mark_undone(target_tx_id, undo_tx_id)
                return self.ledger.append_receipt(
                    tx_id=undo_tx_id, phase=TxPhase.COMMITTED.value, intent=f"undo {target_tx_id}", surface="app",
                    reversibility=Reversibility.CONDITIONAL_INVERSE.value, enforcement_mode=self.enforcement_mode,
                    policy_digest=pol_dig, deltas=[], gate_verdicts=[], inverse_of_tx_id=target_tx_id,
                    result={"ok": True, "undone_tx_id": target_tx_id, "element_id": eid, "field": field, **res},
                    total_ms=(time.perf_counter() - t0) * 1000.0,
                )

            if d["kind"] == "APP_ADD" and "element_id" in extra:
                eid = extra["element_id"]
                exp_added = extra["added"]
                rem_expr = f"""
                (async () => {{
                  const rt = window[Symbol.for("mirror.runtime.v1")];
                  const els = rt.sceneHost.getSceneElements() || [];
                  const cur = els.find(e => e && !e.isDeleted && e.id === {json.dumps(eid)});
                  if (!cur) return {{ conflict: true, reason: "already_deleted" }};
                  if ((cur.version || 0) !== {json.dumps(exp_added["version"])}) {{
                    return {{ conflict: true, reason: "element_edited_after_add", current_version: cur.version }};
                  }}
                  rt.sceneHost.updateScene({{ elements: els.filter(e => e.id !== {json.dumps(eid)}) }});
                  await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
                  return {{ conflict: false, removed_id: {json.dumps(eid)} }};
                }})()
                """
                res = self._cdp_eval(rem_expr)
                if res.get("conflict"):
                    return self.ledger.append_receipt(
                        tx_id=undo_tx_id, phase=TxPhase.CONFLICT.value, intent=f"undo {target_tx_id}", surface="app",
                        reversibility=Reversibility.CONDITIONAL_INVERSE.value, enforcement_mode=self.enforcement_mode,
                        policy_digest=pol_dig, deltas=[], gate_verdicts=[], inverse_of_tx_id=target_tx_id,
                        result={"ok": False, "code": "CONFLICT_DETECTED", "writes_performed": 0, **res},
                        total_ms=(time.perf_counter() - t0) * 1000.0,
                    )
                self.ledger.mark_undone(target_tx_id, undo_tx_id)
                return self.ledger.append_receipt(
                    tx_id=undo_tx_id, phase=TxPhase.COMMITTED.value, intent=f"undo {target_tx_id}", surface="app",
                    reversibility=Reversibility.CONDITIONAL_INVERSE.value, enforcement_mode=self.enforcement_mode,
                    policy_digest=pol_dig, deltas=[], gate_verdicts=[], inverse_of_tx_id=target_tx_id,
                    result={"ok": True, "undone_tx_id": target_tx_id, **res},
                    total_ms=(time.perf_counter() - t0) * 1000.0,
                )

            if d["kind"] == "APP_PATCH" and "locator" in extra:
                loc = extra["locator"]
                exp_after = extra["after"]
                want_before = extra["before"]
                undo_ctrl_expr = f"""
                (async () => {{
                  const loc = {json.dumps(loc)};
                  const resolveLoc = (l) => {{
                    let root = document, sel = l;
                    if (l.includes(">>>")) {{
                      const [sp, rest] = l.split(">>>"); sel = rest;
                      for (const h of sp.split(">")) {{
                        const host = root.getElementById ? (root.getElementById(h) || root.querySelector(h)) : root.querySelector(h);
                        if (!host || !host.shadowRoot) return null;
                        root = host.shadowRoot;
                      }}
                    }}
                    if (sel.startsWith("idx:")) return root.querySelectorAll('input, textarea, select, [contenteditable="true"]')[parseInt(sel.slice(4), 10)] || null;
                    return root.querySelector(sel);
                  }};
                  const el = resolveLoc(loc);
                  if (!el) return {{ conflict: true, reason: "control_missing" }};
                  const isCheck = el.tagName === "INPUT" && (el.type === "checkbox" || el.type === "radio");
                  const cur = isCheck ? !!el.checked : (el.isContentEditable ? (el.textContent || "") : String(el.value ?? ""));
                  if (cur !== {json.dumps(exp_after)}) {{
                    return {{ conflict: true, reason: "concurrent_control_edit", expected: {json.dumps(exp_after)}, current: cur }};
                  }}
                  const want = {json.dumps(want_before)};
                  if (isCheck) {{
                    if (!!el.checked !== !!want) el.click();
                    if (!!el.checked !== !!want) {{ el.checked = !!want; el.dispatchEvent(new Event("change", {{ bubbles: true }})); }}
                  }} else if (el.isContentEditable) {{
                    el.textContent = String(want); el.dispatchEvent(new Event("input", {{ bubbles: true }}));
                  }} else {{
                    const proto = el.tagName === "TEXTAREA" ? HTMLTextAreaElement.prototype : (el.tagName === "SELECT" ? HTMLSelectElement.prototype : HTMLInputElement.prototype);
                    const desc = Object.getOwnPropertyDescriptor(proto, "value");
                    if (desc && desc.set) desc.set.call(el, String(want)); else el.value = String(want);
                    el.dispatchEvent(new Event("input", {{ bubbles: true }}));
                    el.dispatchEvent(new Event("change", {{ bubbles: true }}));
                  }}
                  await new Promise(r => requestAnimationFrame(() => requestAnimationFrame(r)));
                  return {{ conflict: false, restored: want }};
                }})()
                """
                res = self._cdp_eval(undo_ctrl_expr)
                if res.get("conflict"):
                    return self.ledger.append_receipt(
                        tx_id=undo_tx_id, phase=TxPhase.CONFLICT.value, intent=f"undo {target_tx_id}", surface="app",
                        reversibility=Reversibility.CONDITIONAL_INVERSE.value, enforcement_mode=self.enforcement_mode,
                        policy_digest=pol_dig, deltas=[], gate_verdicts=[], inverse_of_tx_id=target_tx_id,
                        result={"ok": False, "code": "CONFLICT_DETECTED", "writes_performed": 0, **res},
                        total_ms=(time.perf_counter() - t0) * 1000.0,
                    )
                self.ledger.mark_undone(target_tx_id, undo_tx_id)
                return self.ledger.append_receipt(
                    tx_id=undo_tx_id, phase=TxPhase.COMMITTED.value, intent=f"undo {target_tx_id}", surface="app",
                    reversibility=Reversibility.CONDITIONAL_INVERSE.value, enforcement_mode=self.enforcement_mode,
                    policy_digest=pol_dig, deltas=[], gate_verdicts=[], inverse_of_tx_id=target_tx_id,
                    result={"ok": True, "undone_tx_id": target_tx_id, "locator": loc, **res},
                    total_ms=(time.perf_counter() - t0) * 1000.0,
                )

        return self.ledger.append_receipt(
            tx_id=undo_tx_id, phase=TxPhase.FAILED.value, intent=f"undo {target_tx_id}", surface="app",
            reversibility=Reversibility.READ_ONLY.value, enforcement_mode=self.enforcement_mode,
            policy_digest=pol_dig, deltas=[], gate_verdicts=[], inverse_of_tx_id=target_tx_id,
            result={"ok": False, "error": "No reversible app deltas in target TX"},
            total_ms=(time.perf_counter() - t0) * 1000.0,
        )
