"""The window. All logic is in controller.py; this file only draws it and moves text between boxes and the controller."""
from __future__ import annotations

import os
import sys
import threading
import webbrowser
from pathlib import Path

from ..selfaudit import gates
from . import controller

SELFTEST_ENV = "OSINT_GUIDE_GUI_SELFTEST"


def build(root):
    import tkinter as tk
    from tkinter import filedialog, ttk

    root.title("osint-guide: check your own exposure")
    root.minsize(640, 620)
    pad = {"padx": 8, "pady": 4}
    mode = tk.StringVar(value="org")
    target, user, typed, attest = (tk.StringVar() for _ in range(4))
    keys = {k: tk.StringVar() for k in controller.KEY_ENV}
    out_dir = tk.StringVar(value=str(controller.DEFAULT_OUT))
    skips = {}
    state = {"shown": None, "running": False}

    def current():
        return (mode.get(), target.get().strip(), user.get().strip())

    top = ttk.Frame(root)
    top.pack(fill="x", **pad)
    ttk.Label(top, text="What do you want to check?").pack(anchor="w")
    for text, val in (("A domain I own, or may assess in writing", "org"), ("My own email address and GitHub username", "person")):
        ttk.Radiobutton(top, text=text, value=val, variable=mode, command=lambda: refresh()).pack(anchor="w")

    form = ttk.Frame(root)
    form.pack(fill="x", **pad)
    target_lbl = ttk.Label(form)
    target_lbl.grid(row=0, column=0, sticky="w")
    ttk.Entry(form, textvariable=target, width=44).grid(row=0, column=1, sticky="we", **pad)
    user_lbl = ttk.Label(form, text="Your GitHub username (optional)")
    user_ent = ttk.Entry(form, textvariable=user, width=44)
    user_lbl.grid(row=1, column=0, sticky="w")
    user_ent.grid(row=1, column=1, sticky="we", **pad)
    form.columnconfigure(1, weight=1)

    keyf = ttk.LabelFrame(root, text="Optional API keys (kept in memory for this run only, never saved)")
    keyf.pack(fill="x", **pad)
    for i, (k, label) in enumerate((("hibp_key", "Have I Been Pwned"), ("shodan_key", "Shodan"), ("certspotter_token", "Cert Spotter"))):
        ttk.Label(keyf, text=label).grid(row=i, column=0, sticky="w", padx=8)
        ttk.Entry(keyf, textvariable=keys[k], show="*", width=44).grid(row=i, column=1, sticky="we", **pad)
    keyf.columnconfigure(1, weight=1)

    srcf = ttk.LabelFrame(root, text="Sources to leave out")
    srcf.pack(fill="x", **pad)
    src_boxes = []

    outf = ttk.Frame(root)
    outf.pack(fill="x", **pad)
    ttk.Label(outf, text="Save reports in").pack(side="left")
    ttk.Entry(outf, textvariable=out_dir).pack(side="left", fill="x", expand=True, **pad)
    ttk.Button(outf, text="Browse", command=lambda: out_dir.set(filedialog.askdirectory() or out_dir.get())).pack(side="left")

    ttk.Button(root, text="1. Show the permission notice", command=lambda: show_notice()).pack(anchor="w", **pad)
    notice_box = tk.Text(root, height=9, wrap="word", state="disabled")
    notice_box.pack(fill="x", **pad)

    confirm = ttk.Frame(root)
    confirm.pack(fill="x", **pad)
    attest_lbl = ttk.Label(confirm, text='Type "yes" if these details are your own')
    attest_ent = ttk.Entry(confirm, textvariable=attest, width=20)
    typed_lbl = ttk.Label(confirm)
    ttk.Entry(confirm, textvariable=typed, width=44).grid(row=1, column=1, sticky="we", **pad)
    typed_lbl.grid(row=1, column=0, sticky="w")
    attest_lbl.grid(row=0, column=0, sticky="w")
    attest_ent.grid(row=0, column=1, sticky="w", **pad)
    confirm.columnconfigure(1, weight=1)

    run_btn = ttk.Button(root, text="2. Run the check", state="disabled", command=lambda: go())
    run_btn.pack(anchor="w", **pad)
    log = tk.Text(root, height=10, wrap="word", state="disabled")
    log.pack(fill="both", expand=True, **pad)

    def write(widget, text):
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("end", text)
        widget.configure(state="disabled")

    def refresh():
        m = mode.get()
        target_lbl.configure(text="Domain" if m == "org" else "Your own email address")
        typed_lbl.configure(text="Retype the domain to confirm" if m == "org" else "Retype your email address to confirm")
        for w in (user_lbl, user_ent, attest_lbl, attest_ent):
            (w.grid if m == "person" else w.grid_remove)()
        for b in src_boxes:
            b.destroy()
        src_boxes.clear()
        skips.clear()
        for sid in controller.source_ids(m):
            skips[sid] = tk.BooleanVar(value=False)
            b = ttk.Checkbutton(srcf, text=sid, variable=skips[sid])
            b.pack(side="left", padx=6)
            src_boxes.append(b)
        state["shown"] = None
        write(notice_box, "")
        run_btn.configure(state="disabled")

    def invalidate(*_):
        """Consent belongs to exactly what the notice showed. Any change to it voids the notice and the typed answers."""
        if state["shown"] is not None and state["shown"] != current():
            state["shown"] = None
            typed.set("")
            attest.set("")
            write(notice_box, "You changed the details. Show the permission notice again.")
            run_btn.configure(state="disabled")

    def show_notice():
        if state["running"]:
            return
        try:
            write(notice_box, controller.notice(mode.get(), target.get(), user.get() or None))
        except gates.GateError as e:
            state["shown"] = None
            write(notice_box, "Cannot continue: %s" % e)
            run_btn.configure(state="disabled")
            return
        state["shown"] = current()
        run_btn.configure(state="normal")

    def go():
        if state["running"] or state["shown"] is None or state["shown"] != current():
            invalidate()
            return
        state["running"] = True
        run_btn.configure(state="disabled")
        write(log, "Running. This can take a minute...")
        args = dict(
            mode=state["shown"][0], target=state["shown"][1], typed=typed.get(), username=state["shown"][2] or None, attest=attest.get(),
            skip=[k for k, v in skips.items() if v.get()], keys={k: v.get().strip() for k, v in keys.items()}, out_dir=out_dir.get(),
        )

        def work():
            try:
                o = controller.run(**args)
            except Exception as e:  # noqa: BLE001
                o = controller.Outcome(False, "The check stopped: %s" % type(e).__name__)
            root.after(0, lambda: done(o))

        threading.Thread(target=work, daemon=True).start()

    def done(o):
        write(log, controller.summary(o))
        state["running"] = False
        for v in keys.values():
            v.set("")  # keys are for one run only
        run_btn.configure(state="normal" if state["shown"] is not None else "disabled")
        if o.ok and o.html:
            webbrowser.open(Path(o.html).resolve().as_uri())

    for var in (mode, target, user):
        var.trace_add("write", invalidate)
    refresh()
    root.osint_parts = {"state": state, "mode": mode, "target": target, "user": user, "typed": typed, "attest": attest, "run_btn": run_btn, "show": show_notice}
    return root


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if os.environ.get(SELFTEST_ENV) == "1" or "--selftest" in argv:
        from . import selftest

        code = selftest.main()
        if code == 0 and "--selftest-window" in argv:
            import tkinter as tk

            root = tk.Tk()
            root.withdraw()
            build(root)
            root.update()
            root.destroy()
            print("WINDOW OK")
        return code
    import tkinter as tk

    root = tk.Tk()
    build(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
