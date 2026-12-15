"""Real Windows SAP GUI Scripting COM backend (optional extra: [gui] / pywin32).

Connects to an already-authenticated SAP Logon session via the SAPGUI ROT COM object.
Never logs on, types passwords, or bypasses SAP GUI scripting / authorization controls.
Enforces sandbox policy (production SID/title/host refusal, blocked transactions,
deny patterns, save guard, halt patterns) on every live interaction.
"""

from __future__ import annotations

import sys
from typing import Any

from ..core.policy import Policy, PolicyViolation, resolve_virtual_key


class SapGuiPlatformError(RuntimeError):
    """Raised when the Windows SAP GUI COM backend is invoked outside Windows or without pywin32."""


def _load_win32com() -> Any:
    if sys.platform != "win32":
        raise SapGuiPlatformError(
            "WindowsSapGuiBackend requires Windows (sys.platform == 'win32') with SAP Logon running."
        )
    try:
        import win32com.client  # type: ignore[import-not-found]
    except ImportError as exc:
        raise SapGuiPlatformError(
            "pywin32 is required for the SAP GUI backend. Install with: pip install -e '.[gui]'"
        ) from exc
    return win32com.client


class WindowsSapGuiBackend:
    """ConfigBackend implementation driving a live Windows SAP Logon session over COM."""

    def __init__(self, policy: Policy, *, com_module: Any = None):
        self.policy = policy
        self._com = com_module
        self._session: Any = None
        self._selected_sid: str = ""
        self._selected_client: str = ""
        self._ledger: dict[str, dict[str, Any]] = {}

    def _get_application(self) -> Any:
        com = self._com if self._com is not None else _load_win32com()
        sap_gui_auto = com.GetObject("SAPGUI")
        if sap_gui_auto is None:
            raise SapGuiPlatformError("SAP Logon is not running or SAPGUI COM object is unavailable.")
        return sap_gui_auto.GetScriptingEngine

    def _iter_sessions(self) -> list[tuple[Any, dict[str, Any]]]:
        app = self._get_application()
        found: list[tuple[Any, dict[str, Any]]] = []
        for c_idx in range(app.Children.Count):
            conn = app.Children(c_idx)
            for s_idx in range(conn.Children.Count):
                sess = conn.Children(s_idx)
                info = sess.Info
                wnd = sess.findById("wnd[0]")
                meta = {
                    "sid": str(info.SystemName).upper(),
                    "client": str(info.Client).zfill(3),
                    "tcode": str(info.Transaction).upper(),
                    "title": str(getattr(wnd, "Text", "")),
                    "host": str(getattr(info, "ApplicationServer", "")),
                    "connection_index": c_idx,
                    "session_index": s_idx,
                }
                found.append((sess, meta))
        return found

    def _require_session(self) -> Any:
        if self._session is None:
            raise PolicyViolation("NO_GUI_SESSION", "Select an approved SAP GUI sandbox session first.")
        self._assert_session_safe(self._session)
        return self._session

    def _assert_session_safe(self, sess: Any) -> None:
        info = sess.Info
        sid = str(info.SystemName).upper()
        client = str(info.Client).zfill(3)
        wnd = sess.findById("wnd[0]")
        title = str(getattr(wnd, "Text", ""))
        host = str(getattr(info, "ApplicationServer", ""))
        self.policy.check_sandbox(sid, client, title=title, host=host)

    def health(self) -> dict[str, Any]:
        if sys.platform != "win32" and self._com is None:
            return {
                "backend": "sapgui_win",
                "online": False,
                "reason": "Windows platform required for SAP GUI COM scripting.",
            }
        try:
            sessions = self._iter_sessions()
            return {
                "backend": "sapgui_win",
                "online": True,
                "session_count": len(sessions),
                "selected": f"{self._selected_sid}/{self._selected_client}" if self._selected_sid else None,
            }
        except Exception as exc:
            return {"backend": "sapgui_win", "online": False, "reason": str(exc)}

    def list_sessions(self) -> list[dict[str, Any]]:
        return [meta for _, meta in self._iter_sessions()]

    def select_session(self, sid: str, client: str) -> dict[str, Any]:
        target_sid = sid.upper()
        target_client = str(client).zfill(3)
        for sess, meta in self._iter_sessions():
            if meta["sid"] == target_sid and meta["client"] == target_client:
                self.policy.check_sandbox(
                    meta["sid"], meta["client"], title=meta["title"], host=meta["host"]
                )
                self._session = sess
                self._selected_sid = meta["sid"]
                self._selected_client = meta["client"]
                return meta
        raise PolicyViolation(
            "SESSION_NOT_FOUND",
            f"No active SAP GUI session found for {target_sid}/{target_client}.",
        )

    def _collect_controls(self, container: Any, fields: dict[str, str], depth: int = 0) -> None:
        if depth > 6:
            return
        children = getattr(container, "Children", None)
        if children is None:
            return
        for idx in range(children.Count):
            child = children(idx)
            cid = str(getattr(child, "Id", ""))
            ctype = str(getattr(child, "Type", ""))
            if ctype in ("GuiTextField", "GuiCTextField", "GuiComboBox", "GuiCheckBox"):
                val = str(getattr(child, "Selected", "")) if ctype == "GuiCheckBox" else str(getattr(child, "Text", ""))
                fields[cid] = val
            self._collect_controls(child, fields, depth + 1)

    def read_screen(self, window: str = "wnd[0]") -> dict[str, Any]:
        sess = self._require_session()
        wnd = sess.findById(window)
        fields: dict[str, str] = {}
        self._collect_controls(wnd, fields)
        sbar = sess.findById("wnd[0]/sbar")
        statusbar = {
            "type": str(getattr(sbar, "MessageType", "")),
            "id": str(getattr(sbar, "MessageId", "")),
            "number": str(getattr(sbar, "MessageNumber", "")),
            "text": str(getattr(sbar, "Text", "")),
        }
        windows = [f"wnd[{i}]" for i in range(sess.Children.Count)]
        return {
            "window": window,
            "title": str(getattr(wnd, "Text", "")),
            "tcode": str(sess.Info.Transaction).upper(),
            "fields": fields,
            "statusbar": statusbar,
            "windows": windows,
        }

    def start_transaction(self, tcode: str, *, allow_leave: bool) -> dict[str, Any]:
        sess = self._require_session()
        code = tcode.strip().upper()
        if code in self.policy.blocked_transactions:
            raise PolicyViolation("BLOCKED_TRANSACTION", f"Transaction {code} is forbidden.", halt=True)
        sess.StartTransaction(code)
        return self.read_screen("wnd[0]")

    def execute_batch(self, steps: list[dict[str, Any]], *, allow_save: bool) -> dict[str, Any]:
        sess = self._require_session()
        executed = 0
        saved = False
        for step in steps:
            action = str(step.get("action", "")).lower()
            target = str(step.get("target", ""))
            if action == "set":
                ctrl = sess.findById(target)
                ctrl.Text = str(step.get("value", ""))
            elif action == "checkbox":
                ctrl = sess.findById(target)
                ctrl.Selected = bool(step.get("selected", False))
            elif action == "combo":
                ctrl = sess.findById(target)
                ctrl.Key = str(step.get("value", ""))
            elif action == "press":
                ctrl = sess.findById(target)
                label = str(getattr(ctrl, "Text", "")) or str(getattr(ctrl, "Tooltip", ""))
                kind = self.policy.check_button_or_fcode(label=label, allow_save=allow_save)
                if kind == "save":
                    saved = True
                ctrl.press()
            elif action == "key":
                key_name = str(step.get("key", ""))
                vkey = resolve_virtual_key(key_name)
                if vkey is None:
                    raise PolicyViolation("UNKNOWN_KEY", f"Unsupported SAP virtual key: {key_name}")
                if vkey == 11:
                    if not allow_save:
                        raise PolicyViolation("SAVE_NOT_ALLOWED", "Save key refused outside change run.")
                    saved = True
                sess.findById("wnd[0]").sendVKey(vkey)
            else:
                raise PolicyViolation("UNKNOWN_STEP_ACTION", f"Unsupported GUI step action: {action}")
            executed += 1
        screen = self.read_screen("wnd[0]")
        return {
            "status": "ok",
            "executed_steps": executed,
            "saved": saved,
            "screen": screen,
        }

    def apply_api_config(
        self, api_target: str, key: str, fields: dict[str, str], checkboxes: dict[str, bool]
    ) -> dict[str, Any]:
        raise PolicyViolation(
            "API_NOT_SUPPORTED_ON_GUI",
            "Use the OData backend for sap_cfg_apply_api; SAP GUI backend executes dynpro steps.",
        )

    def read_api_config(self, api_target: str, key: str) -> dict[str, Any]:
        raise PolicyViolation(
            "API_NOT_SUPPORTED_ON_GUI",
            "Use the OData backend for API reads; SAP GUI backend reads dynpro screens.",
        )

    def assign_transport(self, request: str) -> dict[str, Any]:
        sess = self._require_session()
        if sess.Children.Count > 1:
            popup = sess.findById("wnd[1]")
            try:
                req_field = popup.findById("usr/ctxtKO008-TRKORR")
                req_field.Text = request
                popup.sendVKey(0)
            except Exception as exc:
                raise PolicyViolation(
                    "TRANSPORT_DIALOG_MISMATCH",
                    f"Could not bind transport {request} in wnd[1]: {exc}",
                ) from exc
        return {
            "status": "ok",
            "transport_request": request,
            "action": "assigned_only",
            "released": False,
        }

    def command_ledger_status(self, command_id: str) -> dict[str, Any]:
        return self._ledger.get(command_id, {"command_id": command_id, "outcome": "not_executed"})
