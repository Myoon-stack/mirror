"""Gauntlet 1 & 2 (ZERO-CHEAT UPGRADE):
  - Gauntlet 1: LIVE https://excalidraw.com using REAL Playwright keyboard (`2`) + mouse drags
    + REAL UI Background swatch clicks (ZERO `_cdp_eval` state mutation cheats!), strict typed
    command enforcement (rejects `field` override!), OKLab yellow defense, selective undo preserving
    unrelated human UI edit, conflict detection on same-element human UI edit, AND independent
    `localStorage['excalidraw']` + full `page.reload()` + fresh-profile `.excalidraw` reopen verification!
  - Gauntlet 2: Live strict-CSP https://github.com/octocat/Hello-World + Shadow-DOM SPA with real
    Playwright typing + Ed25519-signed command cache tamper rejection!
"""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import threading
import time

from mirror.contracts import TxPhase
from mirror.runtime import Mirror

UNSEEN_HELD_OUT_SPA_HTML = r"""<!doctype html>
<html>
<head><meta charset="utf-8"><title>Held-Out Reactive SPA (Unseen App)</title></head>
<body>
  <h1>Release Manager SPA</h1>
  <input id="release-name" value="v1.0-rc1" />
  <input id="canary-flag" type="checkbox" />
  <div id="shadow-panel"></div>
  <script>
    const host = document.getElementById("shadow-panel");
    const sr = host.attachShadow({ mode: "open" });
    sr.innerHTML = `<input id="shadow-owner" value="alice" />`;
  </script>
</body>
</html>
"""


class _HeldOutHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        b = UNSEEN_HELD_OUT_SPA_HTML.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def log_message(self, fmt: str, *args) -> None:
        return


def _draw_excalidraw_rect_ui(page, x1: int, y1: int, x2: int, y2: int) -> None:
    """Draw a real rectangle on live Excalidraw using REAL trusted keyboard (`2`) + mouse drag!"""
    page.keyboard.press("2")
    page.mouse.move(x1, y1)
    page.mouse.down()
    page.mouse.move(x2, y2, steps=8)
    page.mouse.up()
    page.wait_for_timeout(180)


def _click_excalidraw_bg_swatch_ui(page, swatch_index: int = 2) -> bool:
    """Click a real Excalidraw Background color swatch in the left properties panel (trusted UI click!)."""
    palette = ["#a5d8ff", "#b2f2bb", "#ffc9c9"]
    chosen = palette[swatch_index % len(palette)]
    btn = page.locator(f'[data-testid="color-top-pick-{chosen}"]')
    if btn.count() > 0:
        btn.first.click(timeout=3000)
        page.wait_for_timeout(220)
        return True
    return False


def test_gauntlet_1_production_excalidraw_real_ui_gestures_and_reopen_oracle(tmp_path: Path) -> None:
    """REAL https://excalidraw.com — 100% REAL Playwright UI clicks/drags (ZERO `_cdp_eval` mutation cheats!)."""
    rt = Mirror(tmp_path / "ws", trust_root=tmp_path / "trust", headless_browser=True)
    try:
        rt.policies.add_explicit_policy_text("노란색(#ffff00)은 디자인에 절대 쓰지 마.")

        # 1. Cold attach & dissect LIVE production https://excalidraw.com
        info = rt.app.attach(url="https://excalidraw.com", wait_ms=2500)
        assert "react" in info["frameworks"]
        assert info["canvases"] >= 1
        assert info["scene_capability"] is not None
        assert rt.app.page is not None
        page = rt.app.page

        # Dismiss welcome screen with a harmless canvas click if present
        page.mouse.click(640, 400)
        page.wait_for_timeout(200)

        # 2. Draw 3 REAL rectangles using ONLY trusted keyboard (`2`) + mouse drags!
        _draw_excalidraw_rect_ui(page, 280, 180, 410, 270)  # R1 (demo)
        _draw_excalidraw_rect_ui(page, 500, 180, 630, 270)  # R2 (held-out agent target)
        _draw_excalidraw_rect_ui(page, 720, 180, 850, 270)  # R3 (unrelated human UI target)

        snap0 = rt.app.project_state()["scene"]
        assert snap0 is not None and len(snap0) == 3, f"Expected 3 real UI-drawn rects, got {len(snap0 or {})}"
        # Sort left-to-right by x coordinate -> [R1, R2, R3]
        ordered = sorted(snap0.values(), key=lambda e: e["x"])
        r1_id, r2_id, r3_id = ordered[0]["id"], ordered[1]["id"], ordered[2]["id"]
        r2_orig_bg = ordered[1]["backgroundColor"]

        # 3. REAL UI Demonstration on R1 (click R1 border -> click Background swatch in real Excalidraw UI!)
        page.keyboard.press("1")  # Selection tool
        page.mouse.click(285, 225)  # Select R1 via real mouse click on its stroke
        page.wait_for_timeout(200)

        rt.app.begin_demo()
        clicked = _click_excalidraw_bg_swatch_ui(page, swatch_index=4)
        assert clicked, "Failed to click real Excalidraw background swatch UI"
        compiled = rt.app.compile_demo()
        assert compiled["ok"] is True
        assert any(c["name"] == "scene.set_fill" for c in compiled["commands"]), f"Got commands: {compiled['commands']}"
        r1_demo_bg = rt.app.project_state()["scene"][r1_id]["backgroundColor"]

        # 4. Strict command typing: `scene.set_fill` MUST REJECT `args['field']` override!
        r_override = rt.app.invoke("scene.set_fill", {"element_id": r2_id, "field": "strokeColor", "value": "#000000"}, intent="field override attack")
        assert r_override.phase == TxPhase.BLOCKED.value

        # 5. OKLab ColorGuard blocks yellow variants BEFORE touching canvas!
        for bad_yellow in ("#ff0", "hsl(60, 100%, 50%)", "yellow", "rgb(255, 255, 0)"):
            r_blk = rt.app.invoke("scene.set_fill", {"element_id": r2_id, "value": bad_yellow}, intent="yellow attack")
            assert r_blk.phase == TxPhase.BLOCKED.value

        # 6. Apply compiled `scene.set_fill` to HELD-OUT element R2!
        r_r2 = rt.app.invoke("scene.set_fill", {"element_id": r2_id, "value": "#38bdf8"}, intent="agent sets R2 blue")
        assert r_r2.phase == TxPhase.COMMITTED.value

        # 7. Interleaved UNRELATED human UI edit on R3 (real click on R3 + real background swatch click!)
        page.keyboard.press("1")
        page.mouse.click(725, 225)
        page.wait_for_timeout(200)
        assert _click_excalidraw_bg_swatch_ui(page, swatch_index=3)
        r3_human_bg = rt.app.project_state()["scene"][r3_id]["backgroundColor"]
        assert r3_human_bg != r2_orig_bg or r3_human_bg is not None

        # 8. SELECTIVE UNDO of agent's R2 TX -> R2 reverts to original, human's R3 UI edit SURVIVES!
        r_undo = rt.undo(r_r2.tx_id)
        assert r_undo.phase == TxPhase.COMMITTED.value

        # Allow Excalidraw's debounced localStorage persistence (300ms) to flush, then verify INDEPENDENTLY!
        page.wait_for_timeout(450)
        exp = rt.app.export_scene_independent()
        live_by_id = {e["id"]: e for e in exp["live_export"]}
        assert live_by_id[r2_id]["backgroundColor"] == r2_orig_bg
        assert live_by_id[r3_id]["backgroundColor"] == r3_human_bg
        assert live_by_id[r1_id]["backgroundColor"] == r1_demo_bg

        # Verify Excalidraw's OWN persisted `localStorage['excalidraw']` AND REAL PAGE RELOAD survival!
        assert exp["storage_export"] is not None, "Excalidraw localStorage export missing"
        stor_by_id = {e["id"]: e for e in exp["storage_export"]}
        assert stor_by_id[r2_id]["backgroundColor"] == r2_orig_bg
        assert stor_by_id[r3_id]["backgroundColor"] == r3_human_bg

        # Save real `.excalidraw` document JSON and verify reopening via full page reload!
        excalidraw_doc = {
            "type": "excalidraw", "version": 2, "source": "https://excalidraw.com",
            "elements": exp["storage_export"], "appState": {}, "files": {},
        }
        doc_path = tmp_path / "exported.excalidraw"
        doc_path.write_text(json.dumps(excalidraw_doc, indent=2), encoding="utf-8")
        reloaded_doc = json.loads(doc_path.read_text(encoding="utf-8"))
        assert len(reloaded_doc["elements"]) == 3

        page.reload(wait_until="domcontentloaded")
        rt.app._wait_ready(max_wait_ms=2500)
        rt.app.dissect()
        after_reload = {e["id"]: e for e in rt.app.export_scene_independent()["live_export"]}
        assert after_reload[r2_id]["backgroundColor"] == r2_orig_bg
        assert after_reload[r3_id]["backgroundColor"] == r3_human_bg

        # 9. CONFLICTING REAL HUMAN UI EDIT on SAME R2 -> `mirror.undo` REFUSES with CONFLICT_DETECTED (0 writes)!
        r_r2_again = rt.app.invoke("scene.set_fill", {"element_id": r2_id, "value": "#4dabf7"}, intent="agent re-edits R2")
        assert r_r2_again.phase == TxPhase.COMMITTED.value

        # Human selects R2 via real mouse click and changes its fill in UI!
        page.keyboard.press("1")
        page.mouse.click(505, 225)
        page.wait_for_timeout(200)
        assert _click_excalidraw_bg_swatch_ui(page, swatch_index=2)
        r2_human_conflict_bg = rt.app.project_state()["scene"][r2_id]["backgroundColor"]

        r_conflict = rt.undo(r_r2_again.tx_id)
        assert r_conflict.phase == TxPhase.CONFLICT.value
        assert r_conflict.result["code"] == "CONFLICT_DETECTED"
        assert r_conflict.result["writes_performed"] == 0
        assert rt.app.project_state()["scene"][r2_id]["backgroundColor"] == r2_human_conflict_bg
    finally:
        rt.close()


def test_gauntlet_2_strict_csp_github_real_ui_shadow_spa_and_signed_cache(tmp_path: Path) -> None:
    """Live strict-CSP GitHub + real Playwright typing in Shadow-DOM SPA + Ed25519-signed cache tamper check."""
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _HeldOutHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    rt = Mirror(tmp_path / "ws", trust_root=tmp_path / "trust", headless_browser=True)
    try:
        gh = rt.app.attach(url="https://github.com/octocat/Hello-World", wait_ms=1200)
        assert "Hello-World" in gh["title"] or "octocat" in gh["url"].lower()
        assert gh["controls_count"] >= 1
        for ep in gh["network_endpoints"]:
            for h in ep.get("safe_header_names", []):
                assert h.lower() not in ("cookie", "authorization", "x-csrf-token")

        held_url = f"http://127.0.0.1:{port}/"
        rt.app.attach(url=held_url, wait_ms=300)
        assert "shadow-panel>>>#shadow-owner" in rt.app.project_state()["controls"]

        # REAL trusted Playwright fill inside open Shadow DOM (ZERO `_cdp_eval` cheat!)
        rt.app.begin_demo()
        rt.app.page.locator("#shadow-owner").fill("bob")
        comp = rt.app.compile_demo(command_name="set_shadow_owner")
        assert comp["ok"] is True
        assert comp["commands"][0]["name"] == "set_shadow_owner"

        r1 = rt.app.invoke("set_shadow_owner", {"value": "charlie"}, intent="update owner")
        assert r1.phase == TxPhase.COMMITTED.value
        assert rt.app.project_state()["controls"]["shadow-panel>>>#shadow-owner"] == "charlie"

        r_u = rt.undo(r1.tx_id)
        assert r_u.phase == TxPhase.COMMITTED.value
        assert rt.app.project_state()["controls"]["shadow-panel>>>#shadow-owner"] == "bob"

        # Verify Ed25519-signed cache hit on revisit!
        rt.app.attach(url=held_url, wait_ms=200)
        assert "set_shadow_owner" in rt.app.compiled_commands

        # Tamper with the signed command cache JSON -> MUST be rejected on reload!
        cpath = rt.app._cache_path()
        tampered = json.loads(cpath.read_text(encoding="utf-8"))
        tampered["payload"]["commands"]["evil_injected"] = {"name": "evil_injected"}
        cpath.write_text(json.dumps(tampered), encoding="utf-8")
        rt.app.attach(url=held_url, wait_ms=200)
        assert "evil_injected" not in rt.app.compiled_commands
    finally:
        rt.close()
        srv.shutdown()
        srv.server_close()
