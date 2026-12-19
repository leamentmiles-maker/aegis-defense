"""Tk console."""
import collections
import os
import queue
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from . import updater
from .config import load_cfg, save_cfg
from .engine import Engine, RTGuard, ScanJob
from .feeds import update_all
from .hardening import have_sudo
from .store import DB, Quarantine
from .util import (
    APP, BASE, CLEAN, DONATE_URL, EICAR, LOG_PATH, NOTE, QUAR, RESTORE_DIR,
    SUSPECT, THEMES, THEME_ORDER, THREAT, TICK_MS, VAULT_REFRESH_TICKS, VERSION,
    ensure_dirs, human, now, open_folder, open_url, ui_log,
)

PAD = 14


def _attach_context(tv, handler):
    tv.bind("<Button-3>", handler)
    try:
        tv.bind("<Button-2>", handler)
    except tk.TclError:
        pass
    tv.bind("<Control-Button-1>", handler)


def _fmt_ts(ts):
    try:
        ts = int(ts)
        if ts <= 0:
            return "-"
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts))
    except Exception:
        return "-"


class RestoreWindow(tk.Toplevel):
    def __init__(self, app):
        super().__init__(app.root)
        self.app = app
        self.quar = app.quar
        self.title(f"{APP} — restore from quarantine")
        self.geometry("960x600")
        self.minsize(760, 440)
        self.transient(app.root)
        self._build()
        self._apply_tags()
        self.refresh()
        self._raise()

    def _apply_tags(self):
        c = self.app.col
        self.tv.tag_configure("threat", foreground=c["bad"], font=("TkDefaultFont", 10, "bold"))
        self.tv.tag_configure("suspect", foreground=c["warn"])
        self.tv.tag_configure("note", foreground=c["warn"])
        self.tv.tag_configure("good", foreground=c["good"])
        self.tv.tag_configure("dim", foreground=c["dim"])

    def _raise(self):
        try:
            self.deiconify()
            self.lift()
            self.focus_force()
            self.attributes("-topmost", True)
            self.after(600, self.safe_attr)
            self.update_idletasks()
            x = self.app.root.winfo_rootx() + 60
            y = self.app.root.winfo_rooty() + 60
            self.geometry(f"+{max(x, 0)}+{max(y, 0)}")
        except Exception as e:
            ui_log(f"raise failed: {e!r}")

    def safe_attr(self):
        try:
            self.attributes("-topmost", False)
        except Exception:
            pass

    def _build(self):
        self.columnconfigure(0, weight=1)
        self.rowconfigure(1, weight=1)
        head = ttk.Frame(self, padding=PAD)
        head.grid(row=0, column=0, sticky="ew")
        ttk.Label(head, text="Restoring into").pack(side="left")
        ttk.Label(head, text=str(RESTORE_DIR), style="Sub.TLabel").pack(side="left", padx=8)
        self.qmsg = ttk.Label(head, text="", style="Sub.TLabel")
        self.qmsg.pack(side="right")

        body = ttk.Frame(self, padding=(PAD, 0))
        body.grid(row=1, column=0, sticky="nsew")
        body.columnconfigure(0, weight=1)
        body.rowconfigure(0, weight=1)
        cols = ("id", "name", "size", "reason", "added")
        self.tv = ttk.Treeview(body, columns=cols, show="headings", selectmode="extended",
                               style="Aegis.Treeview")
        for c, w, stretch in zip(cols, (50, 360, 90, 230, 160), (0, 1, 0, 1, 0)):
            self.tv.heading(c, text=c.title())
            self.tv.column(c, width=w, anchor="w", stretch=stretch)
        sb = ttk.Scrollbar(body, orient="vertical", command=self.tv.yview)
        self.tv.configure(yscrollcommand=sb.set)
        self.tv.grid(row=0, column=0, sticky="nsew")
        sb.grid(row=0, column=1, sticky="ns")
        _attach_context(self.tv, self._context)

        bar = ttk.Frame(self, padding=PAD)
        bar.grid(row=2, column=0, sticky="ew")
        ttk.Button(bar, text="Restore selected", command=self.do_selected).pack(side="left")
        ttk.Button(bar, text="Restore all", command=self.do_all).pack(side="left", padx=6)
        ttk.Button(bar, text="Delete selected", command=self.do_delete_selected).pack(side="left", padx=6)
        ttk.Button(bar, text="Delete all", command=self.do_delete_all).pack(side="left")
        ttk.Button(bar, text="Self-test", command=self.self_test).pack(side="left", padx=(18, 0))
        ttk.Button(bar, text="Open folder", command=lambda: open_folder(RESTORE_DIR)).pack(side="right")
        ttk.Button(bar, text="Close", command=self.destroy).pack(side="right", padx=6)

        ttk.Label(self, text="Right-click a row for more actions", style="Sub.TLabel",
                  padding=(PAD, 0)).grid(row=3, column=0, sticky="w", pady=(0, 8))

    def _context(self, event):
        iid = self.tv.identify_row(event.y)
        if iid and iid not in self.tv.selection():
            self.tv.selection_set(iid)
        sel = [int(i) for i in self.tv.selection()]
        menu = tk.Menu(self, tearoff=0)
        if sel:
            menu.add_command(label=f"Restore {len(sel)} selected", command=self.do_selected)
            menu.add_command(label=f"Delete {len(sel)} selected permanently",
                             command=self.do_delete_selected)
            menu.add_separator()
        menu.add_command(label="Restore all", command=self.do_all)
        menu.add_command(label="Delete ALL in quarantine", command=self.do_delete_all)
        menu.add_separator()
        menu.add_command(label="Self-test (EICAR)", command=self.self_test)
        menu.add_command(label="Open restore folder", command=lambda: open_folder(RESTORE_DIR))
        menu.add_command(label="Open vault folder", command=lambda: open_folder(QUAR))
        menu.add_separator()
        menu.add_command(label="Close", command=self.destroy)
        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            menu.grab_release()

    def refresh(self):
        for i in self.tv.get_children():
            self.tv.delete(i)
        rows = self.quar.rows()
        for r in rows:
            self.tv.insert("", "end", iid=str(r["id"]), tags=("threat",),
                           values=(r["id"], r["name"], human(r["size"]),
                                   r["label"] or "-", r["added"]))
        try:
            self.qmsg.configure(text=f"{len(rows)} item(s) in the vault")
        except Exception:
            pass

    def _ids(self, all_rows=False):
        if all_rows:
            return [int(i) for i in self.tv.get_children()]
        return [int(i) for i in self.tv.selection()]

    def _run(self, ids):
        if not ids:
            ids = self._ids(True)
        if not ids:
            try:
                self.qmsg.configure(text="The vault is empty.")
            except Exception:
                pass
            return
        try:
            self.qmsg.configure(text=f"Restoring {len(ids)} item(s)…")
        except Exception:
            pass
        ok, bad = self.quar.restore_many(ids)
        self.refresh()
        self.app.after_restore()
        try:
            self.qmsg.configure(text=f"Restored {len(ok)} · failed {len(bad)}")
        except Exception:
            pass
        open_folder(RESTORE_DIR)

    def do_selected(self):
        self._run(self._ids(False))

    def do_all(self):
        self._run(self._ids(True))

    def do_delete_selected(self):
        ids = self._ids(False)
        if not ids:
            try:
                self.qmsg.configure(text="Nothing selected.")
            except Exception:
                pass
            return
        if not messagebox.askyesno(
                APP,
                f"Permanently delete {len(ids)} file(s) from quarantine?\n\n"
                "They will be overwritten and removed from disk. This cannot be undone."):
            return
        ok, bad = self.quar.delete_many(ids)
        self.refresh()
        self.app.after_delete()
        try:
            self.qmsg.configure(text=f"Deleted {len(ok)} · failed {len(bad)}")
        except Exception:
            pass

    def do_delete_all(self):
        ids = self._ids(True)
        if not ids:
            try:
                self.qmsg.configure(text="The vault is already empty.")
            except Exception:
                pass
            return
        if not messagebox.askyesno(
                APP,
                f"Permanently delete ALL {len(ids)} file(s) in quarantine?\n\n"
                "They will be overwritten and removed from disk. This cannot be undone."):
            return
        ok, bad = self.quar.delete_many(ids)
        self.refresh()
        self.app.after_delete()
        try:
            self.qmsg.configure(text=f"Deleted {len(ok)} · failed {len(bad)}")
        except Exception:
            pass

    def self_test(self):
        try:
            ensure_dirs()
            p = BASE / f"selftest-{int(time.time())}.txt"
            p.write_text(EICAR, encoding="utf-8")
            qid = self.quar.vault(p, "self-test.txt")
            dest = self.quar.restore(qid)
            self.refresh()
            self.app.after_restore()
            self.qmsg.configure(text=f"Self-test passed — wrote {dest}")
        except Exception as e:
            ui_log(f"self-test failed {e!r}")
            try:
                self.qmsg.configure(text=f"Self-test failed: {e}")
            except Exception:
                pass


class AegisApp:
    def __init__(self):
        BASE.mkdir(parents=True, exist_ok=True)
        self.cfg = load_cfg()
        self.db = DB()
        self.engine = Engine(self.db, self.cfg)
        self.quar = Quarantine(self.db, self.cfg["quar_key"])
        self.job = None
        self.gen = 0
        self.ui_q = queue.Queue()
        self.task_q = queue.Queue()
        self.url_history = collections.deque(maxlen=60)
        self.alive = True
        self.closing = False
        self.ticks = 0
        self._after_id = None
        self._feed_after = None
        self._self_update_after = None
        self._vault_sig = None
        self._vault_dirty = False
        self._restore_win = None
        self._url_busy = False
        self.restart_required = False
        self.col = THEMES.get(self.cfg.get("theme", "midnight"), THEMES["midnight"])

        self.guard = RTGuard(engine=self.engine, db=self.db, cfg=self.cfg,
                             on_hit=self._rt_callback)

        self.root = tk.Tk()
        self.root.title(f"{APP} {VERSION} — protection console")
        self.root.minsize(1120, 720)
        try:
            self.root.state("zoomed")
        except tk.TclError:
            self.root.geometry("1440x900")
        self.root.report_callback_exception = self._tk_error
        self._style()
        self._build()
        self._bind_context_menus()
        self.apply_theme(self.cfg.get("theme", "midnight"), persist=False)
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
        self._after_id = self.root.after(TICK_MS, self._pump)
        threading.Thread(target=self._task_loop, daemon=True).start()
        self.db.log("INFO", "Start", f"{APP} {VERSION}")
        self.refresh_dash()
        self.refresh_all()
        self.refresh_alerts()
        self.refresh_vault()
        self.refresh_sigs()
        self.refresh_intel()
        self.refresh_logs()
        self._refresh_update_status()
        self._refresh_backups()
        self.root.after(1200, self._blocklist_loop)
        self.root.after(2500, self._feed_loop)
        self.root.after(4000, self._self_update_loop)

    def _rt_callback(self, hit):
        try:
            self.ui_q.put(("rt", hit["path"], hit["label"], hit["severity"]))
        except Exception:
            pass

    def safe(self, fn, *a, **kw):
        try:
            return fn(*a, **kw)
        except Exception:
            return None

    def _tk_error(self, exc, val, tb):
        ui_log("UI exception: " + repr(val))
        self.safe(self.db.log, "ERROR", "UI exception", f"{val}")
        self.safe(self.say, f"UI error: {val}")

    def run_task(self, fn, done=None, fail=None):
        self.task_q.put((fn, done, fail))

    def _task_loop(self):
        while self.alive:
            try:
                fn, done, fail = self.task_q.get(timeout=0.4)
            except queue.Empty:
                continue
            try:
                out = fn()
            except Exception as e:
                self.ui_q.put((-1, "task", (fail, e, True)))
                continue
            self.ui_q.put((-1, "task", (done, out, False)))

    def _style(self):
        self.st = ttk.Style(self.root)
        try:
            self.st.theme_use("clam")
        except tk.TclError:
            pass
        self.st.configure("Aegis.Treeview", rowheight=26, borderwidth=0,
                          font=("TkDefaultFont", 10))
        self.st.configure("Aegis.TNotebook", borderwidth=0, tabmargins=(8, 6, 8, 0))
        self.st.configure("Aegis.TNotebook.Tab", padding=(20, 10))
        self.st.configure("Head.TLabel", font=("TkDefaultFont", 17, "bold"))
        self.st.configure("Sub.TLabel", font=("TkDefaultFont", 9))
        self.st.configure("Big.TLabel", font=("TkDefaultFont", 26, "bold"))
        self.st.configure("Verdict.TLabel", font=("TkDefaultFont", 11, "bold"))
        self.st.configure("Donate.TButton", font=("TkDefaultFont", 10, "bold"))
        self.st.configure("TButton", padding=(12, 7))
        self.st.configure("TEntry", padding=6)

    def apply_theme(self, name, persist=True):
        if name not in THEMES:
            name = "midnight"
        c = THEMES[name]
        self.col = c
        self.cfg["theme"] = name
        if persist:
            save_cfg(self.cfg)
        self.root.configure(bg=c["bg"])
        s = self.st
        s.configure(".", background=c["bg"], foreground=c["fg"], fieldbackground=c["card"])
        s.configure("TFrame", background=c["bg"])
        s.configure("TLabel", background=c["bg"], foreground=c["fg"])
        s.configure("Sub.TLabel", foreground=c["dim"])
        s.configure("Verdict.TLabel", foreground=c["fg"])
        s.configure("TButton", background=c["card"], foreground=c["fg"], borderwidth=1)
        s.map("TButton", background=[("active", c["sel"])])
        s.configure("Donate.TButton", background=c["acc"], foreground=c["bg"])
        s.map("Donate.TButton", background=[("active", c["sel"])],
              foreground=[("active", c["fg"])])
        s.configure("TNotebook", background=c["bg"])
        s.configure("TNotebook.Tab", background=c["panel"], foreground=c["dim"])
        s.map("TNotebook.Tab", background=[("selected", c["card"])],
              foreground=[("selected", c["acc"])])
        s.configure("Aegis.Treeview", background=c["panel"], fieldbackground=c["panel"],
                    foreground=c["fg"])
        s.map("Aegis.Treeview", background=[("selected", c["sel"])])
        s.configure("Treeview.Heading", background=c["card"], foreground=c["dim"])
        s.configure("TCheckbutton", background=c["bg"], foreground=c["fg"])
        s.configure("TEntry", fieldbackground=c["card"], foreground=c["fg"])
        s.configure("TCombobox", fieldbackground=c["card"], foreground=c["fg"])
        s.configure("TProgressbar", background=c["acc"])

        tv_list = [self.tv_all, self.tv_quar, self.tv_sigs, self.tv_intel, self.tv_logs,
                   self.tv_scan, self.tv_alert, self.tv_urls, self.tv_backups]
        if getattr(self, "_restore_win", None) is not None:
            try:
                if self._restore_win.winfo_exists():
                    tv_list.append(self._restore_win.tv)
                    self._restore_win._apply_tags()
            except Exception:
                pass
        for tv in tv_list:
            self.safe(self.tag, tv, "threat", foreground=c["bad"],
                      font=("TkDefaultFont", 10, "bold"))
            self.safe(self.tag, tv, "suspect", foreground=c["warn"])
            self.safe(self.tag, tv, "note", foreground=c["warn"])
            self.safe(self.tag, tv, "good", foreground=c["good"])
            self.safe(self.tag, tv, "dim", foreground=c["dim"])
        self.refresh_urls()

    def random_theme(self):
        import random
        nxt = random.choice([t for t in THEME_ORDER if t != self.cfg["theme"]])
        self.apply_theme(nxt)

    def _build(self):
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(1, weight=1)

        head = ttk.Frame(self.root, padding=(PAD, 10))
        head.grid(row=0, column=0, sticky="ew")
        ttk.Label(head, text=f"{APP} {VERSION}", style="Head.TLabel").pack(side="left")
        ttk.Label(head, text="   local protection console",
                  style="Sub.TLabel").pack(side="left")
        ttk.Button(head, text="Donate", style="Donate.TButton",
                   command=self.donate).pack(side="right", padx=(8, 0))
        ttk.Button(head, text="RESTORE…",
                   command=self.open_restore_window).pack(side="right", padx=6)
        ttk.Button(head, text="Theme", command=self.random_theme).pack(side="right")

        self.nb = ttk.Notebook(self.root, style="Aegis.TNotebook")
        self.nb.grid(row=1, column=0, sticky="nsew", padx=10, pady=(0, 6))

        self.tab_dash = ttk.Frame(self.nb, padding=PAD)
        self.tab_all = ttk.Frame(self.nb, padding=PAD)
        self.tab_scan = ttk.Frame(self.nb, padding=PAD)
        self.tab_quar = ttk.Frame(self.nb, padding=PAD)
        self.tab_protect = ttk.Frame(self.nb, padding=PAD)
        self.tab_sigs = ttk.Frame(self.nb, padding=PAD)
        self.tab_intel = ttk.Frame(self.nb, padding=PAD)
        self.tab_updates = ttk.Frame(self.nb, padding=PAD)
        self.tab_logs = ttk.Frame(self.nb, padding=PAD)
        self.tab_settings = ttk.Frame(self.nb, padding=PAD)
        for frame, label in (
            (self.tab_dash, "Dashboard"), (self.tab_all, "All files"),
            (self.tab_scan, "Scan"), (self.tab_quar, "Quarantine"),
            (self.tab_protect, "Protection"), (self.tab_sigs, "Signatures"),
            (self.tab_intel, "Threat intel"), (self.tab_updates, "Updates"),
            (self.tab_logs, "Logs"), (self.tab_settings, "Settings"),
        ):
            self.nb.add(frame, text=label)

        self.status = ttk.Label(self.root, text="Ready", padding=(PAD, 8),
                                style="Sub.TLabel")
        self.status.grid(row=2, column=0, sticky="ew")

        self._build_dash()
        self._build_all()
        self._build_scan()
        self._build_quar()
        self._build_protect()
        self._build_sigs()
        self._build_intel()
        self._build_updates()
        self._build_logs()
        self._build_settings()

    def _grid_table(self, parent, cols, widths, stretches, row):
        parent.columnconfigure(0, weight=1)
        parent.rowconfigure(row, weight=1)
        wrap = ttk.Frame(parent)
        wrap.grid(row=row, column=0, sticky="nsew")
        wrap.columnconfigure(0, weight=1)
        wrap.rowconfigure(0, weight=1)
        tv = ttk.Treeview(wrap, columns=cols, show="headings", style="Aegis.Treeview",
                          selectmode="extended")
        for c, w, s in zip(cols, widths, stretches):
            tv.heading(c, text=c.title())
            tv.column(c, width=w, anchor="w", stretch=s)
        sb = ttk.Scrollbar(wrap, orient="vertical", command=tv.yview)
        tv.configure(yscrollcommand=sb.set)
        tv.grid(row=0, column=0, sticky="nsew")
        sb.grid(row=0, column=1, sticky="ns")
        return tv

    def say(self, msg):
        self.safe(self.status.configure, text=msg)

    def donate(self):
        ui_log("CLICK donate")
        open_url(DONATE_URL)
        self.say("Opening the donation page in your browser…")

    def tag(self, tv, name, **kw):
        tv.tag_configure(name, **kw)

    def _bind_context_menus(self):
        _attach_context(self.tv_quar, self._quar_context)
        _attach_context(self.tv_all, self._all_context)
        _attach_context(self.tv_scan, self._scan_context)
        _attach_context(self.tv_alert, self._alert_context)
        _attach_context(self.tv_urls, self._urls_context)
        _attach_context(self.tv_sigs, self._sigs_context)
        _attach_context(self.tv_intel, self._intel_context)
        _attach_context(self.tv_logs, self._logs_context)
        _attach_context(self.tv_backups, self._backups_context)

    def _popup(self, event, tv, builder):
        iid = tv.identify_row(event.y)
        if iid and iid not in tv.selection():
            tv.selection_set(iid)
        menu = tk.Menu(self.root, tearoff=0)
        builder(menu)
        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            menu.grab_release()

    def _quar_context(self, event):
        def build(menu):
            sel = [int(i) for i in self.tv_quar.selection()]
            if sel:
                menu.add_command(label=f"Restore {len(sel)} selected",
                                 command=self.restore_selected)
                menu.add_command(label=f"Delete {len(sel)} selected permanently",
                                 command=self.delete_selected_quar)
                menu.add_separator()
            menu.add_command(label="Restore all", command=self.restore_all)
            menu.add_command(label="Delete ALL in quarantine", command=self.delete_all_quar)
            menu.add_separator()
            menu.add_command(label="Open restore folder", command=self.open_restore_dir)
            menu.add_command(label="Open vault folder", command=lambda: open_folder(QUAR))
            menu.add_separator()
            menu.add_command(label="Open restore window…", command=self.open_restore_window)
        self._popup(event, self.tv_quar, build)

    def _all_context(self, event):
        def build(menu):
            sel = list(self.tv_all.selection())
            if sel:
                menu.add_command(label=f"Quarantine {len(sel)} selected (vault)",
                                 command=self.quar_selected_all)
                menu.add_command(label=f"Remove {len(sel)} from history",
                                 command=self.remove_selected_history)
                menu.add_separator()
                menu.add_command(label="Open containing folder",
                                 command=self.open_selected_folder)
                menu.add_command(label="Copy path", command=self.copy_selected_path)
                menu.add_separator()
            menu.add_command(label="Refresh", command=self.refresh_all)
            menu.add_command(label="Reset all stats", command=self.reset_stats)
        self._popup(event, self.tv_all, build)

    def _scan_context(self, event):
        def build(menu):
            if self.tv_scan.selection():
                menu.add_command(label="Quarantine this file",
                                 command=self.quarantine_selected_scan)
                menu.add_command(label="Open containing folder",
                                 command=self.open_selected_scan_folder)
                menu.add_command(label="Copy path", command=self.copy_selected_scan_path)
                menu.add_separator()
            menu.add_command(label="Choose folder…", command=self.choose_folder)
            menu.add_command(label="Choose file…", command=self.choose_file)
            menu.add_command(label="Stop scan", command=self.stop_scan)
        self._popup(event, self.tv_scan, build)

    def _alert_context(self, event):
        def build(menu):
            menu.add_command(label="Refresh", command=self.refresh_alerts)
            menu.add_command(label="Open base folder", command=lambda: open_folder(BASE))
        self._popup(event, self.tv_alert, build)

    def _urls_context(self, event):
        def build(menu):
            menu.add_command(label="Refresh", command=self.refresh_urls)
            menu.add_command(label="Open URLhaus browse…",
                             command=lambda: open_url("https://urlhaus.abuse.ch/browse/"))
        self._popup(event, self.tv_urls, build)

    def _sigs_context(self, event):
        def build(menu):
            if self.tv_sigs.selection():
                menu.add_command(label="Delete selected signatures", command=self.del_sig)
                menu.add_separator()
            menu.add_command(label="Delete ALL signatures", command=self.clear_all_sigs)
            menu.add_command(label="Refresh", command=self.refresh_sigs)
            menu.add_command(label="Update feeds", command=self.update_feeds)
        self._popup(event, self.tv_sigs, build)

    def _intel_context(self, event):
        def build(menu):
            menu.add_command(label="Refresh", command=self.refresh_intel)
            menu.add_command(label="Update feeds", command=self.update_feeds)
        self._popup(event, self.tv_intel, build)

    def _logs_context(self, event):
        def build(menu):
            menu.add_command(label="Refresh", command=self.refresh_logs)
            menu.add_command(label="Open log folder",
                             command=lambda: open_folder(LOG_PATH.parent))
        self._popup(event, self.tv_logs, build)

    def _backups_context(self, event):
        def build(menu):
            if self.tv_backups.selection():
                menu.add_command(label="Rollback to this backup",
                                 command=self._rollback_selected)
                menu.add_separator()
            menu.add_command(label="Refresh backups", command=self._refresh_backups)
            menu.add_command(label="Open backups folder",
                             command=lambda: open_folder(updater.BACKUP_DIR))
        self._popup(event, self.tv_backups, build)

    def _build_dash(self):
        f = self.tab_dash
        f.columnconfigure(0, weight=1)
        f.rowconfigure(5, weight=1)
        f.rowconfigure(7, weight=1)

        top = ttk.Frame(f)
        top.grid(row=0, column=0, sticky="ew")
        ttk.Label(top, text="Protection at a glance", style="Head.TLabel").pack(side="left")
        ttk.Button(top, text="Reset stats", command=self.reset_stats).pack(side="right")

        row = ttk.Frame(f)
        row.grid(row=1, column=0, sticky="ew", pady=(12, 6))
        self.card = {}
        for key, label in (("total", "Tracked"), ("bad", "Threats"),
                           ("note", "Advisories"), ("vault", "Quarantined"),
                           ("urls", "Bad links"), ("vuln", "Intel records")):
            card = ttk.Frame(row, padding=16)
            card.pack(side="left", expand=True, fill="x", padx=(0, 10))
            ttk.Label(card, text=label, style="Sub.TLabel").pack(anchor="w")
            val = ttk.Label(card, text="0", style="Big.TLabel")
            val.pack(anchor="w")
            self.card[key] = val

        bar = ttk.Frame(f)
        bar.grid(row=2, column=0, sticky="ew", pady=6)
        ttk.Button(bar, text="Scan folder…", command=self.choose_folder).pack(side="left")
        ttk.Button(bar, text="Scan home",
                   command=lambda: self.start_scan([str(BASE.parent)])).pack(side="left", padx=6)
        ttk.Button(bar, text="Restore files…",
                   command=self.open_restore_window).pack(side="left")
        ttk.Button(bar, text="Donate", style="Donate.TButton",
                   command=self.donate).pack(side="left", padx=6)
        ttk.Button(bar, text="Update feeds", command=self.update_feeds).pack(side="right")

        urlbox = ttk.Frame(f)
        urlbox.grid(row=3, column=0, sticky="ew", pady=(10, 0))
        urlbox.columnconfigure(1, weight=1)
        ttk.Label(urlbox, text="Link check", style="Head.TLabel").grid(
            row=0, column=0, columnspan=4, sticky="w", pady=(0, 8))
        self.e_url = ttk.Entry(urlbox)
        self.e_url.grid(row=1, column=0, columnspan=2, sticky="ew")
        self.e_url.bind("<Return>", lambda e: self.check_url())
        self.btn_url = ttk.Button(urlbox, text="Check link", command=self.check_url)
        self.btn_url.grid(row=1, column=2, padx=8)
        ttk.Button(urlbox, text="Refresh blocklist",
                   command=self.refresh_blocklist).grid(row=1, column=3)
        self.url_verdict = ttk.Label(urlbox, text="Paste a URL to check it against the "
                                                 "live blocklist.", style="Verdict.TLabel")
        self.url_verdict.grid(row=2, column=0, columnspan=4, sticky="w", pady=(10, 2))
        self.url_reasons = ttk.Label(urlbox, text="", style="Sub.TLabel", wraplength=1150,
                                     justify="left")
        self.url_reasons.grid(row=3, column=0, columnspan=4, sticky="w")
        self.block_note = ttk.Label(urlbox, text="Blocklist: loading…", style="Sub.TLabel")
        self.block_note.grid(row=4, column=0, columnspan=4, sticky="w", pady=(6, 0))

        ttk.Label(f, text="Checked this session", style="Sub.TLabel").grid(
            row=4, column=0, sticky="w", pady=(10, 4))
        self.tv_urls = self._grid_table(
            f, ("host", "verdict", "score", "checked"), (420, 130, 80, 200),
            (1, 0, 0, 0), 5)

        ttk.Label(f, text="Recent detections", style="Sub.TLabel").grid(
            row=6, column=0, sticky="w", pady=(10, 4))
        self.tv_alert = self._grid_table(
            f, ("file", "label", "severity", "added"), (460, 300, 100, 180),
            (1, 1, 0, 0), 7)

    def _build_all(self):
        f = self.tab_all
        bar = ttk.Frame(f)
        bar.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        ttk.Button(bar, text="Refresh", command=self.refresh_all).pack(side="left")
        ttk.Button(bar, text="Quarantine selected",
                   command=self.quar_selected_all).pack(side="left", padx=6)
        ttk.Button(bar, text="Remove selected",
                   command=self.remove_selected_history).pack(side="left", padx=6)
        self.tv_all = self._grid_table(
            f, ("id", "path", "status", "severity", "reason", "added"),
            (60, 520, 110, 90, 220, 170), (0, 1, 0, 0, 1, 0), 1)

    def _build_scan(self):
        f = self.tab_scan
        bar = ttk.Frame(f)
        bar.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        ttk.Button(bar, text="Choose folder…", command=self.choose_folder).pack(side="left")
        ttk.Button(bar, text="Choose file…", command=self.choose_file).pack(side="left", padx=6)
        ttk.Button(bar, text="Stop", command=self.stop_scan).pack(side="left")
        self.prog = ttk.Progressbar(f, maximum=100)
        self.prog.grid(row=1, column=0, sticky="ew", pady=6)
        self.scan_note = ttk.Label(f, text="No scan running.", style="Sub.TLabel")
        self.scan_note.grid(row=2, column=0, sticky="w", pady=(0, 8))
        self.tv_scan = self._grid_table(
            f, ("path", "verdict", "severity", "detail"),
            (520, 150, 90, 260), (1, 0, 0, 1), 3)

    def _build_quar(self):
        f = self.tab_quar
        bar = ttk.Frame(f)
        bar.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        ttk.Button(bar, text="Restore selected",
                   command=self.restore_selected).pack(side="left")
        ttk.Button(bar, text="Restore all",
                   command=self.restore_all).pack(side="left", padx=6)
        ttk.Button(bar, text="Delete selected",
                   command=self.delete_selected_quar).pack(side="left", padx=(18, 6))
        ttk.Button(bar, text="Delete all",
                   command=self.delete_all_quar).pack(side="left", padx=6)
        ttk.Button(bar, text="Open window…",
                   command=self.open_restore_window).pack(side="left", padx=(18, 0))
        ttk.Button(bar, text="Open vault folder",
                   command=lambda: open_folder(QUAR)).pack(side="right")
        ttk.Button(bar, text="Open restore folder",
                   command=self.open_restore_dir).pack(side="right", padx=6)
        self.tv_quar = self._grid_table(
            f, ("id", "name", "size", "reason", "added"),
            (60, 400, 100, 260, 170), (0, 1, 0, 1, 0), 1)

    def _build_protect(self):
        f = self.tab_protect
        ttk.Label(f, text="Real-time protection", style="Head.TLabel").pack(anchor="w")
        self.var_rt = tk.BooleanVar(value=bool(self.cfg.get("rt_guard")))
        ttk.Checkbutton(f, text="Watch Downloads, Desktop and Documents",
                        variable=self.var_rt, command=self.toggle_rt).pack(anchor="w", pady=8)
        self.var_auto = tk.BooleanVar(value=bool(self.cfg.get("auto_quarantine")))
        ttk.Checkbutton(f, text="Auto-quarantine confirmed threats (scan threats are always vaulted)",
                        variable=self.var_auto,
                        command=self.toggle_auto).pack(anchor="w", pady=8)
        self.var_upd = tk.BooleanVar(value=bool(self.cfg.get("auto_update")))
        ttk.Checkbutton(f, text="Keep signatures, blocklist and vulnerability intel updated",
                        variable=self.var_upd,
                        command=self.toggle_upd).pack(anchor="w", pady=8)
        self.rt_note = ttk.Label(f, text="", style="Sub.TLabel")
        self.rt_note.pack(anchor="w", pady=12)
        ttk.Button(f, text="Self-test (EICAR)", command=self.eicar_test).pack(anchor="w")

    def _build_sigs(self):
        f = self.tab_sigs
        bar = ttk.Frame(f)
        bar.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        self.e_name = ttk.Entry(bar, width=26)
        self.e_name.pack(side="left")
        self.e_pat = ttk.Entry(bar, width=52)
        self.e_pat.pack(side="left", padx=6)
        self.var_sev = tk.StringVar(value=THREAT)
        ttk.Combobox(bar, textvariable=self.var_sev, values=(THREAT, NOTE),
                     width=9, state="readonly").pack(side="left")
        ttk.Button(bar, text="Add regex", command=self.add_sig).pack(side="left", padx=6)
        ttk.Button(bar, text="Delete", command=self.del_sig).pack(side="left")
        ttk.Button(bar, text="Delete all", command=self.clear_all_sigs).pack(side="left", padx=6)
        self.tv_sigs = self._grid_table(
            f, ("id", "name", "pattern", "kind", "severity", "source"),
            (60, 240, 420, 90, 90, 120), (0, 1, 1, 0, 0, 0), 1)

    def _build_intel(self):
        f = self.tab_intel
        bar = ttk.Frame(f)
        bar.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        ttk.Button(bar, text="Update now", command=self.update_feeds).pack(side="left")
        self.intel_note = ttk.Label(bar, text="", style="Sub.TLabel")
        self.intel_note.pack(side="left", padx=10)
        self.tv_intel = self._grid_table(
            f, ("ref", "vendor", "product", "title"),
            (190, 170, 190, 420), (0, 0, 0, 1), 1)

    def _build_updates(self):
        f = self.tab_updates

        top = ttk.Frame(f)
        top.grid(row=0, column=0, sticky="ew")
        ttk.Label(top, text="Program updates", style="Head.TLabel").pack(side="left")
        self.restart_btn = ttk.Button(top, text="Restart to apply",
                                      command=self._restart_app, state="disabled")
        self.restart_btn.pack(side="right")

        info = ttk.Frame(f)
        info.grid(row=1, column=0, sticky="ew", pady=(10, 6))
        ttk.Label(info, text=f"Current version: {VERSION}",
                  style="Big.TLabel").pack(anchor="w")
        self.upd_status = ttk.Label(info, text="", style="Sub.TLabel")
        self.upd_status.pack(anchor="w")

        cfgrow = ttk.Frame(f)
        cfgrow.grid(row=2, column=0, sticky="ew", pady=6)
        ttk.Label(cfgrow, text="Manifest URL").pack(side="left")
        self.e_manifest = ttk.Entry(cfgrow)
        self.e_manifest.insert(0, self.cfg.get("update_manifest") or "")
        self.e_manifest.pack(side="left", fill="x", expand=True, padx=8)
        ttk.Label(cfgrow, text="Channel").pack(side="left")
        self.var_channel = tk.StringVar(value=self.cfg.get("update_channel", "stable"))
        ttk.Combobox(cfgrow, textvariable=self.var_channel, values=updater.CHANNELS,
                     width=8, state="readonly").pack(side="left", padx=(6, 0))

        bar = ttk.Frame(f)
        bar.grid(row=3, column=0, sticky="ew", pady=6)
        ttk.Button(bar, text="Check for update",
                   command=self._check_update).pack(side="left")
        ttk.Button(bar, text="Install update",
                   command=self._install_update).pack(side="left", padx=6)
        ttk.Button(bar, text="Update feeds now",
                   command=self.update_feeds).pack(side="left", padx=6)
        ttk.Button(bar, text="Refresh backups",
                   command=self._refresh_backups).pack(side="right")

        self.upd_notes = ttk.Label(f, text="", style="Sub.TLabel",
                                   wraplength=1150, justify="left")
        self.upd_notes.grid(row=4, column=0, sticky="w", pady=(6, 4))

        ttk.Label(f, text="Backups (rollback points)",
                  style="Sub.TLabel").grid(row=5, column=0, sticky="w", pady=(10, 4))
        self.tv_backups = self._grid_table(
            f, ("when", "version", "path"), (180, 100, 700), (0, 0, 1), 6)

    def _build_logs(self):
        f = self.tab_logs
        bar = ttk.Frame(f)
        bar.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        ttk.Button(bar, text="Refresh", command=self.refresh_logs).pack(side="left")
        ttk.Button(bar, text="Open log file",
                   command=lambda: open_folder(LOG_PATH.parent)).pack(side="left", padx=6)
        self.tv_logs = self._grid_table(
            f, ("ts", "level", "event", "detail"),
            (180, 90, 180, 560), (0, 0, 0, 1), 1)

    def _build_settings(self):
        f = self.tab_settings
        ttk.Label(f, text="Settings", style="Head.TLabel").pack(anchor="w")
        row = ttk.Frame(f)
        row.pack(anchor="w", pady=10)
        ttk.Label(row, text="Theme").pack(side="left")
        self.var_theme = tk.StringVar(value=self.cfg["theme"])
        cb = ttk.Combobox(row, textvariable=self.var_theme, values=THEME_ORDER,
                          width=22, state="readonly")
        cb.pack(side="left", padx=8)
        cb.bind("<<ComboboxSelected>>", lambda e: self.apply_theme(self.var_theme.get()))

        ttk.Label(f, text=f"Config: {BASE / 'config.json'}", style="Sub.TLabel").pack(anchor="w")
        ttk.Label(f, text=f"Restore dir: {RESTORE_DIR}", style="Sub.TLabel").pack(anchor="w")
        ttk.Label(f, text=f"Vault dir: {QUAR}", style="Sub.TLabel").pack(anchor="w")
        ttk.Label(f, text=f"sudo available: {have_sudo()}", style="Sub.TLabel").pack(anchor="w")

        self.var_auto_self = tk.BooleanVar(value=bool(self.cfg.get("auto_self_update")))
        ttk.Checkbutton(f, text="Automatically check for program self-updates",
                        variable=self.var_auto_self,
                        command=self.toggle_auto_self).pack(anchor="w", pady=(10, 2))

        ttk.Button(f, text="Open data folder",
                   command=lambda: open_folder(BASE)).pack(anchor="w", pady=12)
        ttk.Button(f, text="Reset dashboard stats",
                   command=self.reset_stats).pack(anchor="w", pady=(0, 8))
        ttk.Button(f, text="Donate — support Aegis", style="Donate.TButton",
                   command=self.donate).pack(anchor="w")
        ttk.Label(f, text=DONATE_URL, style="Sub.TLabel").pack(anchor="w", pady=4)

    # ---------------- updates ----------------
    def _set_update_status(self, msg):
        self.safe(self.upd_status.configure, text=msg)

    def _refresh_update_status(self):
        state = updater.load_state()
        bits = [f"Last check: {_fmt_ts(state.get('last_check', 0))}",
                f"Last update: {_fmt_ts(state.get('last_update', 0))}"]
        if state.get("installed_version"):
            bits.append(f"Installed: {state['installed_version']}")
        self._set_update_status(" · ".join(bits))

    def _refresh_backups(self):
        for i in self.tv_backups.get_children():
            self.tv_backups.delete(i)
        for b in reversed(updater.list_backups()):
            self.tv_backups.insert("", "end",
                                   values=(_fmt_ts(b.get("ts", 0)),
                                           b.get("version", "-"),
                                           b.get("path", "-")))

    def _check_update(self):
        url = self.e_manifest.get().strip()
        channel = self.var_channel.get() or "stable"
        self.cfg["update_manifest"] = url
        self.cfg["update_channel"] = channel
        save_cfg(self.cfg)
        if not url:
            self._set_update_status("Set a manifest URL first.")
            return
        self._set_update_status("Checking for update…")
        self.run_task(lambda: updater.check_for_update(url, channel),
                      done=self._check_update_done, fail=self._check_update_fail)

    def _check_update_done(self, info):
        state = updater.load_state()
        state["last_check"] = now()
        updater.save_state(state)
        if info.get("newer"):
            self._set_update_status(
                f"Update available: {info['remote']} (current {info['current']})")
        else:
            self._set_update_status(
                f"Up to date ({VERSION}). Remote is {info['remote']}.")
        self.upd_notes.configure(text=info.get("notes") or "")
        self._refresh_update_status()

    def _check_update_fail(self, err):
        self._set_update_status(f"Check failed: {err}")

    def _install_update(self):
        url = self.e_manifest.get().strip()
        channel = self.var_channel.get() or "stable"
        if not url:
            self._set_update_status("Set a manifest URL first.")
            return
        if not messagebox.askyesno(
                APP,
                "Download and install the latest version?\n"
                "A backup of the current version is kept so you can roll back."):
            return
        self._set_update_status("Downloading and installing…")
        self.run_task(lambda: updater.perform_update(url, channel),
                      done=self._install_done, fail=self._install_fail)

    def _install_done(self, res):
        if res.get("up_to_date"):
            self._set_update_status(f"Already up to date ({VERSION}).")
            return
        self.restart_required = True
        self.restart_btn.configure(state="normal")
        self._set_update_status(
            f"Installed {res.get('to')} (was {res.get('from')}). Restart required.")
        self.db.log("INFO", "Self-update", f"{res.get('from')} -> {res.get('to')}")
        self._refresh_backups()
        self._refresh_update_status()

    def _install_fail(self, err):
        self._set_update_status(f"Update failed: {err}")
        self.db.log("ERROR", "Self-update failed", str(err))

    def _rollback_selected(self):
        sel = self.tv_backups.selection()
        if not sel:
            return
        vals = self.tv_backups.item(sel[0], "values")
        path = vals[2] if vals else ""
        if not path:
            return
        if not messagebox.askyesno(
                APP,
                f"Rollback to this backup?\n\n{path}\n\n"
                "The current program files will be replaced. Restart after rollback."):
            return
        self._set_update_status("Rolling back…")
        self.run_task(lambda: updater.rollback(path),
                      done=self._rollback_done, fail=self._install_fail)

    def _rollback_done(self, res):
        self.restart_required = True
        self.restart_btn.configure(state="normal")
        self._set_update_status(f"Rollback complete from {res.get('restored_from')}. "
                                "Restart required.")
        self.db.log("INFO", "Rollback", str(res.get("restored_from")))
        self._refresh_update_status()

    def _restart_app(self):
        try:
            self.db.conn.close()
        except Exception:
            pass
        self.guard.halt()
        python = sys.executable
        os.execv(python, [python] + sys.argv)

    def toggle_auto_self(self):
        self.cfg["auto_self_update"] = bool(self.var_auto_self.get())
        save_cfg(self.cfg)

    def _self_update_loop(self):
        if self.closing:
            return
        if self.cfg.get("auto_self_update"):
            url = self.cfg.get("update_manifest") or ""
            if url:
                channel = self.cfg.get("update_channel", "stable")
                self.run_task(lambda: updater.check_for_update(url, channel),
                              done=self._auto_check_done, fail=lambda e: None)
        hours = max(1, int(self.cfg.get("update_check_h", 24)))
        self._self_update_after = self.root.after(hours * 3600 * 1000,
                                                  self._self_update_loop)

    def _auto_check_done(self, info):
        state = updater.load_state()
        state["last_check"] = now()
        updater.save_state(state)
        if info.get("newer"):
            self.db.log("INFO", "Update available",
                        f"{info['current']} -> {info['remote']}")
            self._set_update_status(
                f"Update available: {info['remote']} (current {info['current']})")
            self.upd_notes.configure(text=info.get("notes") or "")
        self._refresh_update_status()

    # ---------------- refreshers ----------------
    def refresh_dash(self):
        c = self.db.counts()
        for key in self.card:
            if key == "urls":
                continue
            self.safe(self.card[key].configure, text=str(c.get(key, 0)))
        self.safe(self.card["urls"].configure,
                  text=str(sum(1 for h in self.url_history if h["verdict"] == THREAT)))

    def refresh_all(self):
        for i in self.tv_all.get_children():
            self.tv_all.delete(i)
        for r in self.db.files():
            sev = (r["severity"] or "").upper()
            status = (r["status"] or "").lower()
            if sev == THREAT or status == "bad":
                tag = "threat"
            elif sev == SUSPECT or status == "note":
                tag = "suspect"
            elif status == "clean":
                tag = "good"
            else:
                tag = "dim"
            self.tv_all.insert("", "end", iid=str(r["id"]), tags=(tag,),
                               values=(r["id"], r["path"], r["status"],
                                       r["severity"] or "-", r["reason"] or "-", r["added"]))

    def refresh_alerts(self):
        for i in self.tv_alert.get_children():
            self.tv_alert.delete(i)
        for r in self.db.detections():
            tag = "threat" if r["severity"] == THREAT else "suspect"
            try:
                label = self.engine.describe(
                    r["path"], [(r["reason"] or "", "", r["severity"])])
            except Exception:
                label = r["reason"] or "-"
            self.tv_alert.insert("", "end", tags=(tag,),
                                 values=(os.path.basename(r["path"]), label,
                                         r["severity"], r["added"]))

    def refresh_urls(self):
        for i in self.tv_urls.get_children():
            self.tv_urls.delete(i)
        for r in reversed(self.url_history):
            if r["verdict"] == THREAT:
                tag = "threat"
            elif r["verdict"] == SUSPECT:
                tag = "suspect"
            else:
                tag = "good"
            self.tv_urls.insert("", "end", tags=(tag,),
                                values=(r["host"], r["verdict"], r["score"], r["at"]))
        self.safe(self.card["urls"].configure,
                  text=str(sum(1 for h in self.url_history if h["verdict"] == THREAT)))

    def refresh_vault(self):
        sig = tuple(r["id"] for r in self.quar.rows())
        if sig == self._vault_sig and not self._vault_dirty:
            return
        self._vault_sig = sig
        self._vault_dirty = False
        for i in self.tv_quar.get_children():
            self.tv_quar.delete(i)
        for r in self.quar.rows():
            self.tv_quar.insert("", "end", iid=str(r["id"]), tags=("threat",),
                                values=(r["id"], r["name"], human(r["size"]),
                                        r["label"] or "-", r["added"]))
        self.refresh_dash()

    def refresh_sigs(self):
        for i in self.tv_sigs.get_children():
            self.tv_sigs.delete(i)
        for r in self.db.sigs():
            tag = "threat" if (r.get("severity") or THREAT) == THREAT else "suspect"
            self.tv_sigs.insert("", "end", iid=str(r["id"]), tags=(tag,),
                                values=(r["id"], r["name"], r["pattern"],
                                        r["kind"], r.get("severity") or THREAT, r["source"]))

    def refresh_intel(self):
        for i in self.tv_intel.get_children():
            self.tv_intel.delete(i)
        for r in self.db.vulns():
            self.tv_intel.insert("", "end", values=(r["ref"], r["vendor"],
                                                    r["product"], r["title"]))

    def refresh_logs(self):
        for i in self.tv_logs.get_children():
            self.tv_logs.delete(i)
        for r in self.db.logs():
            tag = "threat" if r["level"] == "ERROR" else "suspect" if r["level"] == "WARN" else "dim"
            self.tv_logs.insert("", "end", tags=(tag,),
                                values=(r["ts"], r["level"], r["event"], r["detail"]))

    # ---------------- actions ----------------
    def reset_stats(self):
        if not messagebox.askyesno(APP, "Clear all counters, file history and logs?\n"
                                        "Quarantine, signatures and intel are kept."):
            return
        self.db.reset_stats()
        self.url_history.clear()
        self.refresh_dash()
        self.refresh_all()
        self.refresh_alerts()
        self.refresh_urls()
        self.refresh_logs()
        self.say("Dashboard stats reset")

    def refresh_blocklist(self):
        self.safe(self.block_note.configure, text="Blocklist: refreshing…")
        self.run_task(self.engine.rep.refresh_blocklist, done=self._block_done,
                      fail=self._block_failed)

    def _block_done(self, n):
        if n:
            self.safe(self.block_note.configure,
                      text=f"Blocklist: {n} indicators · updated {now()}")
            self.say(f"Blocklist refreshed: {n} indicators")
        else:
            self._block_failed("empty response")

    def _block_failed(self, err):
        self.safe(self.block_note.configure, text=f"Blocklist unavailable: {err}")

    def _blocklist_loop(self):
        if self.closing or not self.cfg.get("auto_update", True):
            return
        self.refresh_blocklist()
        self.root.after(30 * 60 * 1000, self._blocklist_loop)

    def check_url(self):
        raw = self.e_url.get().strip()
        if not raw or self._url_busy:
            return
        self._url_busy = True
        self.safe(self.btn_url.configure, state="disabled")
        self.safe(self.url_verdict.configure, text="Checking…", foreground=self.col["fg"])
        self.safe(self.url_reasons.configure, text="")
        self.run_task(lambda: self.engine.rep.check_url(raw),
                      done=self._url_done, fail=self._url_failed)

    def _url_done(self, res):
        self._url_busy = False
        self.safe(self.btn_url.configure, state="normal")
        res["at"] = now()
        self.url_history.append(res)
        colour = {THREAT: self.col["bad"], SUSPECT: self.col["warn"]}.get(
            res["verdict"], self.col["good"])
        word = {THREAT: "INFECTED / PHISHING",
                SUSPECT: "SUSPICIOUS",
                CLEAN: "Looks clean"}[res["verdict"]]
        self.safe(self.url_verdict.configure,
                  text=f"{word} — {res['host']} (score {res['score']})",
                  foreground=colour)
        self.safe(self.url_reasons.configure,
                  text=" · ".join(res["reasons"][:8]) or "No warning signs found.")
        self.refresh_urls()
        if res["verdict"] == THREAT:
            messagebox.showwarning(
                APP, f"Threat link:\n{res['url']}\n\n"
                     + "\n".join(f"• {r}" for r in res["reasons"][:8]))
        self.say(f"Link check: {res['verdict']} ({res['score']})")

    def _url_failed(self, err):
        self._url_busy = False
        self.safe(self.btn_url.configure, state="normal")
        self.safe(self.url_verdict.configure, text=f"Check failed: {err}",
                  foreground=self.col["bad"])

    def toggle_rt(self):
        self.cfg["rt_guard"] = bool(self.var_rt.get())
        save_cfg(self.cfg)
        if self.cfg["rt_guard"]:
            if self.guard is None or not self.guard.is_alive():
                self.guard = RTGuard(engine=self.engine, db=self.db,
                                     cfg=self.cfg, on_hit=self._rt_callback)
            if not self.guard.is_alive():
                self.guard.start()
            self.say("Real-time guard on")
        else:
            if self.guard:
                self.guard.halt()
            self.say("Real-time guard off")

    def toggle_auto(self):
        self.cfg["auto_quarantine"] = bool(self.var_auto.get())
        save_cfg(self.cfg)

    def toggle_upd(self):
        self.cfg["auto_update"] = bool(self.var_upd.get())
        save_cfg(self.cfg)
        if self.cfg["auto_update"]:
            self._feed_loop()
            self._blocklist_loop()
            self.say("Automatic updates on")
        else:
            self.say("Automatic updates off")

    def add_sig(self):
        name = self.e_name.get().strip()
        pat = self.e_pat.get().strip()
        if not name or not pat:
            return
        self.db.add_sig(name, pat, "regex", "manual", self.var_sev.get())
        self.engine.load_sigs()
        self.e_name.delete(0, "end")
        self.e_pat.delete(0, "end")
        self.refresh_sigs()
        self.refresh_dash()

    def del_sig(self):
        for iid in self.tv_sigs.selection():
            self.db.del_sig(int(iid))
        self.engine.load_sigs()
        self.refresh_sigs()
        self.refresh_dash()

    def clear_all_sigs(self):
        n = self.db.count_sigs()
        if n == 0:
            self.say("Signature registry is already empty")
            return
        if not messagebox.askyesno(
                APP,
                f"Delete ALL {n} signatures from the registry?\n\n"
                "This removes feed hashes, manual hashes and regex rules.\n"
                "Feed hashes will be re-downloaded on the next feed update."):
            return
        self.db.clear_sigs()
        self.engine.load_sigs()
        self.refresh_sigs()
        self.refresh_dash()
        self.say(f"Deleted all {n} signatures")

    def _feed_loop(self):
        if self.closing or not self.cfg.get("auto_update", True):
            return
        self.update_feeds(silent=True)
        hours = max(1, int(self.cfg.get("feed_interval_h", 6)))
        if self._feed_after:
            self.safe(self.root.after_cancel, self._feed_after)
        self._feed_after = self.root.after(hours * 3600 * 1000, self._feed_loop)

    def update_feeds(self, silent=False):
        if not silent:
            self.safe(self.intel_note.configure, text="Fetching…")
        self.run_task(lambda: update_all(self.db),
                      done=self._feeds_done, fail=self._feeds_failed)

    def _feeds_done(self, out):
        self.engine.load_sigs()
        self.engine.rep.refresh_blocklist()
        self.refresh_intel()
        self.refresh_sigs()
        self.refresh_dash()
        hashes = out.get("hashes", 0)
        kev = out.get("kev", 0)
        extra = []
        for k in ("feodo", "sslbl", "threatfox"):
            v = out.get(k)
            if isinstance(v, int):
                extra.append(f"{k}={v}")
        self.safe(self.intel_note.configure,
                  text=f"Updated — {kev} CVEs, {hashes} new hashes"
                       + (", " + ", ".join(extra) if extra else ""))
        self.say(f"Intel refreshed: {kev} CVEs, {hashes} hashes")

    def _feeds_failed(self, err):
        self.safe(self.intel_note.configure, text=f"Update failed: {err}")
        self.say(f"Intel update failed: {err}")

    def choose_folder(self):
        p = filedialog.askdirectory()
        if p:
            self.start_scan([p])

    def choose_file(self):
        p = filedialog.askopenfilename()
        if p:
            self.start_scan([p])

    def start_scan(self, paths):
        if self.job and self.job.is_alive():
            self.stop_scan()
        self.gen += 1
        gen = self.gen

        for i in self.tv_scan.get_children():
            self.tv_scan.delete(i)
        self.nb.select(self.tab_scan)

        def on_hit(hit):
            self.ui_q.put(("hit", hit["path"], hit["label"], hit["severity"]))

        def on_progress(n):
            self.ui_q.put(("prog", min(n * 5, 99), n, 0))

        def on_done(results):
            threats = sum(1 for h in results if h["severity"] == THREAT)
            notes = sum(1 for h in results if h["severity"] == SUSPECT)
            self.ui_q.put(("fin", gen, threats, notes, 0))

        job = ScanJob(paths, engine=self.engine, db=self.db, cfg=self.cfg,
                      on_hit=on_hit, on_progress=on_progress, on_done=on_done)
        self.job = job
        self.safe(self.scan_note.configure,
                  text=f"Scanning {job.total} path(s)…")
        job.start()

    def stop_scan(self):
        if self.job:
            self.job.halt()
            self.say("Stopping scan…")

    def _hit(self, path, name, severity):
        """Scan hit handler. THREATs are ALWAYS quarantined automatically."""
        label = name or ""
        tag = "threat" if severity == THREAT else "suspect"
        try:
            self.db.record_file(
                path, "bad" if severity == THREAT else "note",
                severity, label)
        except Exception:
            pass
        if severity == THREAT:
            try:
                qid = self.quar.vault(path, os.path.basename(path), THREAT)
                self._vault_dirty = True
                self.tv_scan.insert("", "end", tags=("threat",),
                                    values=(path, f"quarantined #{qid}",
                                            severity, label))
                return
            except Exception as e:
                self.db.log("ERROR", "Vault failed", f"{path}: {e}")
                self.tv_scan.insert("", "end", tags=("threat",),
                                    values=(path, "flagged (vault failed)",
                                            severity, label))
                return
        self.tv_scan.insert("", "end", tags=(tag,),
                            values=(path, "advisory", severity, label))

    def _scan_done(self, gen, threats, notes, errors):
        if gen != self.gen:
            return
        self.safe(self.prog.configure, value=100)
        self.safe(self.scan_note.configure,
                  text=f"Finished — {threats} threat(s) quarantined, "
                       f"{notes} advisory(ies), {errors} unreadable.")
        self.refresh_dash()
        self.refresh_all()
        self.refresh_alerts()
        self.refresh_vault()

    def quar_selected_all(self):
        ids = self.tv_all.selection()
        n = 0
        for iid in ids:
            row = self.db.one("SELECT * FROM files WHERE id=?", (int(iid),))
            if not row or not os.path.exists(row["path"]):
                continue
            try:
                self.quar.vault(row["path"], row["reason"] or "manual",
                                row["severity"] or THREAT)
                n += 1
            except Exception as e:
                self.db.log("ERROR", "Vault failed", str(e))
        self._vault_dirty = True
        self.refresh_vault()
        self.refresh_all()
        self.refresh_dash()
        self.say(f"Vaulted {n} file(s)")

    def remove_selected_history(self):
        ids = [int(i) for i in self.tv_all.selection()]
        if not ids:
            self.say("Nothing selected")
            return
        for iid in ids:
            self.db.q("DELETE FROM files WHERE id=?", (iid,))
        self.refresh_all()
        self.refresh_alerts()
        self.refresh_dash()
        self.say(f"Removed {len(ids)} record(s) from history")

    def open_selected_folder(self):
        for iid in self.tv_all.selection():
            row = self.db.one("SELECT path FROM files WHERE id=?", (int(iid),))
            if row and os.path.exists(row["path"]):
                open_folder(os.path.dirname(row["path"]))
                return

    def copy_selected_path(self):
        paths = []
        for iid in self.tv_all.selection():
            row = self.db.one("SELECT path FROM files WHERE id=?", (int(iid),))
            if row:
                paths.append(row["path"])
        if paths:
            self.root.clipboard_clear()
            self.root.clipboard_append("\n".join(paths))
            self.say(f"Copied {len(paths)} path(s)")

    def quarantine_selected_scan(self):
        n = 0
        for iid in self.tv_scan.selection():
            vals = self.tv_scan.item(iid, "values")
            path = vals[0] if vals else ""
            if path and os.path.exists(path):
                try:
                    self.quar.vault(path, os.path.basename(path), THREAT)
                    n += 1
                except Exception as e:
                    self.db.log("ERROR", "Vault failed", f"{path}: {e}")
        self._vault_dirty = True
        self.refresh_vault()
        self.refresh_dash()
        self.say(f"Vaulted {n} file(s)")

    def open_selected_scan_folder(self):
        for iid in self.tv_scan.selection():
            vals = self.tv_scan.item(iid, "values")
            path = vals[0] if vals else ""
            if path and os.path.exists(path):
                open_folder(os.path.dirname(path))
                return

    def copy_selected_scan_path(self):
        paths = []
        for iid in self.tv_scan.selection():
            vals = self.tv_scan.item(iid, "values")
            if vals and vals[0]:
                paths.append(vals[0])
        if paths:
            self.root.clipboard_clear()
            self.root.clipboard_append("\n".join(paths))
            self.say(f"Copied {len(paths)} path(s)")

    def restore_selected(self):
        ids = [int(i) for i in self.tv_quar.selection()]
        if not ids:
            self.say("Nothing selected — opening the restore window")
            self.open_restore_window()
            return
        ok, bad = self.quar.restore_many(ids)
        self.after_restore()
        self.say(f"Restored {len(ok)}, failed {len(bad)} → {RESTORE_DIR}")
        if ok:
            open_folder(RESTORE_DIR)

    def restore_all(self):
        ids = [r["id"] for r in self.quar.rows()]
        if not ids:
            self.say("Vault is empty")
            return
        ok, bad = self.quar.restore_many(ids)
        self.after_restore()
        self.say(f"Restored {len(ok)}, failed {len(bad)} → {RESTORE_DIR}")
        if ok:
            open_folder(RESTORE_DIR)

    def delete_selected_quar(self):
        ids = [int(i) for i in self.tv_quar.selection()]
        if not ids:
            self.say("Nothing selected")
            return
        names = []
        for qid in ids[:5]:
            row = self.quar.get(qid)
            if row:
                names.append(row["name"])
        preview = ", ".join(names) + ("…" if len(ids) > 5 else "")
        if not messagebox.askyesno(
                APP,
                f"Permanently delete {len(ids)} file(s) from quarantine?\n\n{preview}\n\n"
                "The stored blobs will be overwritten and removed from disk. "
                "This cannot be undone."):
            return
        ok, bad = self.quar.delete_many(ids)
        self.after_delete()
        self.say(f"Deleted {len(ok)} permanently, {len(bad)} failed")

    def delete_all_quar(self):
        n = self.quar.count()
        if n == 0:
            self.say("Quarantine is already empty")
            return
        if not messagebox.askyesno(
                APP,
                f"Permanently delete ALL {n} file(s) in quarantine?\n\n"
                "The stored blobs will be overwritten and removed from disk. "
                "This cannot be undone."):
            return
        ok, bad = self.quar.delete_all()
        self.after_delete()
        self.say(f"Deleted {len(ok)} permanently, {len(bad)} failed")

    def open_restore_window(self):
        if self._restore_win is not None:
            try:
                if self._restore_win.winfo_exists():
                    self._restore_win.refresh()
                    self._restore_win._raise()
                    return
            except tk.TclError:
                self._restore_win = None
        self._restore_win = RestoreWindow(self)

    def after_restore(self):
        self._vault_dirty = True
        self.refresh_vault()
        self.refresh_all()
        self.refresh_dash()

    def after_delete(self):
        self._vault_dirty = True
        self.refresh_vault()
        self.refresh_dash()
        if self._restore_win is not None:
            try:
                if self._restore_win.winfo_exists():
                    self._restore_win.refresh()
            except tk.TclError:
                pass

    def open_restore_dir(self):
        RESTORE_DIR.mkdir(parents=True, exist_ok=True)
        open_folder(RESTORE_DIR)

    def eicar_test(self):
        ensure_dirs()
        p = BASE / "eicar-test.txt"
        p.write_text(EICAR, encoding="utf-8")
        hits = self.engine.scan_file(str(p))
        if hits:
            first = hits[0]
            qid = None
            try:
                qid = self.quar.vault(str(p), "eicar-test.txt", THREAT)
                self._vault_dirty = True
                self.refresh_vault()
                self.refresh_dash()
            except Exception as e:
                self.db.log("ERROR", "EICAR vault failed", str(e))
            msg = f"Self-test: detected {first['label']}"
            if qid:
                msg += f" -> quarantined #{qid}"
            self.safe(self.rt_note.configure, text=msg, foreground=self.col["bad"])
            self.say(msg)
        else:
            self.safe(self.rt_note.configure, text="Self-test: no detection",
                      foreground=self.col["warn"])
            self.say("EICAR missed")

    def _pump(self):
        if self.closing:
            return
        try:
            self._drain()
            self.ticks += 1
            if self.ticks % VAULT_REFRESH_TICKS == 0:
                self.refresh_vault()
        finally:
            if self.alive:
                self._after_id = self.root.after(TICK_MS, self._pump)

    def _drain(self):
        while True:
            try:
                item = self.ui_q.get_nowait()
            except queue.Empty:
                return
            kind = item[0]
            if kind == "task":
                _, _, (cb, payload, err) = item
                if cb:
                    self.safe(cb, payload)
            elif kind == "hit":
                self._hit(item[1], item[2], item[3])
            elif kind == "prog":
                self.safe(self.prog.configure, value=item[1])
                self.safe(self.scan_note.configure,
                          text=f"{item[2]} files checked")
            elif kind == "fin":
                self._scan_done(item[1], item[2], item[3], item[4])
            elif kind == "rt":
                self._handle_rt(item[1], item[2], item[3])

    def _handle_rt(self, path, name, severity):
        label = name or ""
        self.db.log("WARN" if severity == THREAT else "INFO",
                    "RT hit", f"{path} :: {label}")
        try:
            self.db.record_file(
                path, "bad" if severity == THREAT else "note",
                severity, label)
        except Exception:
            pass
        self.say(f"Real-time: {os.path.basename(path)} — {label}")
        self.refresh_alerts()
        if severity == THREAT:
            self.engine.rep.remember_file(path, label)
            qid = None
            if self.cfg.get("auto_quarantine", True):
                try:
                    qid = self.quar.vault(path, os.path.basename(path), THREAT)
                    self._vault_dirty = True
                    self.refresh_vault()
                except Exception as e:
                    self.db.log("ERROR", "RT vault failed", str(e))
            messagebox.showwarning(
                APP,
                f"{label}\n\n{path}\n\n"
                + (f"Moved to quarantine #{qid}." if qid else "Left in place."))

    def on_close(self):
        self.closing = True
        self.alive = False
        self.guard.halt()
        for aid in (self._after_id, self._feed_after, self._self_update_after):
            if aid:
                self.safe(self.root.after_cancel, aid)
        self.db.log("INFO", "Stop", "window closed")
        self.root.destroy()

    def run(self):
        if self.cfg.get("rt_guard") and not self.guard.is_alive():
            self.guard.start()
        self.root.mainloop()


def main():
    app = AegisApp()
    app.run()
