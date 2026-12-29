"""Ghost Entry Cleaner - finds leftover "installed apps" entries on Windows.
Nothing is removed automatically; each entry is backed up to a .reg file first.
Needs Python 3.8+ on Windows. Standard library only."""
import ctypes
import ntpath
import os
import re
import subprocess
import sys
import time
import tkinter as tk
from tkinter import font, messagebox, ttk

try:
    import winreg
except ImportError:  # not Windows
    winreg = None

UNINSTALL = r"Microsoft\Windows\CurrentVersion\Uninstall"
FOLDER, EXE = "Install folder missing", "Uninstaller missing"


def is_64bit_windows():
    arch = os.environ.get("PROCESSOR_ARCHITEW6432") or os.environ.get("PROCESSOR_ARCHITECTURE", "")
    return arch.upper() in ("AMD64", "ARM64")


def roots():
    found = [("HKLM", "SOFTWARE\\" + UNINSTALL), ("HKCU", "SOFTWARE\\" + UNINSTALL)]
    if is_64bit_windows():
        found.append(("HKLM", "SOFTWARE\\WOW6432Node\\" + UNINSTALL))
    return found


def open_key(hive, path):
    base = winreg.HKEY_LOCAL_MACHINE if hive == "HKLM" else winreg.HKEY_CURRENT_USER
    return winreg.OpenKey(base, path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY)


def subkeys(key):
    return [winreg.EnumKey(key, i) for i in range(winreg.QueryInfoKey(key)[0])]


def value(key, name):
    try:
        return winreg.QueryValueEx(key, name)[0]
    except OSError:
        return None


def text(key, name):
    data = value(key, name)
    return data.strip() if isinstance(data, str) else ""


def expand(s):
    # A 32-bit Python would otherwise turn %ProgramFiles% into the x86 folder.
    native = os.environ.get("ProgramW6432")
    if native:
        s = re.sub("%ProgramFiles%", lambda m: native, s, flags=re.I)
    return winreg.ExpandEnvironmentStrings(s)


def is_missing(path):
    """True only when we are sure. Network, unplugged or unreadable paths are False."""
    if not re.match(r"[A-Za-z]:\\", path):
        return False
    if not os.path.exists(path[:3]):  # drive not connected
        return False
    windir = os.environ.get("SystemRoot", r"C:\Windows")
    system32 = ntpath.join(windir, "System32") + "\\"
    if sys.maxsize <= 2**32 and is_64bit_windows() and path.lower().startswith(system32.lower()):
        path = ntpath.join(windir, "Sysnative", path[len(system32):])
    try:
        os.stat(path)
    except (FileNotFoundError, NotADirectoryError):
        return True
    except (OSError, ValueError):
        return False
    return False


def exe_candidates(command):
    """Possible program paths in an uninstall command; empty if unsure."""
    quoted = re.match(r'"([^"]+)"', command)
    if quoted:
        path = quoted.group(1)
        return [path] if path.lower().endswith(".exe") else []
    if not re.match(r"[A-Za-z]:\\", command):
        return []
    return [command[:m.end()] for m in re.finditer(r"\.exe(?=[\s,]|$)", command, re.I)]


def inspect(hive, path):
    """Return a record for a suspicious entry, otherwise None."""
    try:
        with open_key(hive, path) as key:
            name = text(key, "DisplayName")
            if not name or value(key, "SystemComponent") == 1 or text(key, "ParentKeyName"):
                return None
            folder = expand(text(key, "InstallLocation")).strip('" ')
            command = text(key, "UninstallString")
    except OSError:
        return None
    findings = []
    if folder and is_missing(folder):
        findings.append(FOLDER)
    candidates = exe_candidates(expand(command))
    if candidates and all(is_missing(c) for c in candidates):
        findings.append(EXE)
    if not findings:
        return None
    return {"hive": hive, "path": path, "name": name, "findings": findings,
            "folder": folder, "command": command}


def scan():
    results = []
    for hive, root in roots():
        try:
            with open_key(hive, root) as key:
                names = subkeys(key)
        except OSError:
            continue
        for sub in names:
            record = inspect(hive, root + "\\" + sub)
            if record:
                results.append(record)
    return sorted(results, key=lambda r: (-len(r["findings"]), r["name"].lower()))


def backup_dir():
    buf = ctypes.create_unicode_buffer(260)
    failed = ctypes.windll.shell32.SHGetFolderPathW(None, 0x10, None, 0, buf)  # real Desktop
    desktop = buf.value if not failed else os.path.expanduser("~\\Desktop")
    folder = os.path.join(desktop, "GhostEntryCleaner-Backups")
    os.makedirs(folder, exist_ok=True)
    return folder


def backup(record, folder, number):
    safe = re.sub(r"[^\w.-]", "_", record["name"])[:60]
    target = os.path.join(folder, f"{safe}_{time.strftime('%Y%m%d_%H%M%S')}_{number}.reg")
    reg = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "reg.exe")
    done = subprocess.run([reg, "export", f"{record['hive']}\\{record['path']}", target, "/y", "/reg:64"],
                          capture_output=True, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if done.returncode != 0 or not os.path.isfile(target) or os.path.getsize(target) == 0:
        raise OSError("backup failed")


def delete_tree(hive, path):
    with open_key(hive, path) as key:
        children = subkeys(key)
    for child in children:
        delete_tree(hive, path + "\\" + child)
    base = winreg.HKEY_LOCAL_MACHINE if hive == "HKLM" else winreg.HKEY_CURRENT_USER
    winreg.DeleteKeyEx(base, path, winreg.KEY_WOW64_64KEY, 0)


def remove(records, folder):
    removed, errors = 0, []
    for number, record in enumerate(records, 1):
        if inspect(record["hive"], record["path"]) != record:
            errors.append(f"{record['name']}: changed since the scan; not removed")
            continue
        try:
            backup(record, folder, number)
            delete_tree(record["hive"], record["path"])
            removed += 1
        except OSError as error:
            errors.append(f"{record['name']}: {error}")
    return removed, errors


class App:
    def __init__(self, window, admin):
        self.window, self.records, self.checked = window, [], set()
        window.title("Ghost Entry Cleaner" + ("" if admin else " (not administrator)"))
        window.geometry("1100x600")
        window.minsize(800, 400)
        window.report_callback_exception = lambda kind, error, trace: messagebox.showerror("Error", str(error))
        ttk.Style().configure("Treeview", rowheight=font.nametofont("TkDefaultFont").metrics("linespace") + 8)

        ttk.Label(window, padding=10, text="Tick only apps you know you removed. A missing path does "
                  "not always mean the app is gone.").pack(fill="x")
        bar = ttk.Frame(window, padding=10)
        bar.pack(side="bottom", fill="x")
        for label, action in (("Scan", self.scan), ("Select likely", self.select_likely),
                              ("Clear selection", self.clear), ("Back up + Remove", self.remove),
                              ("Open backup folder", lambda: os.startfile(backup_dir()))):
            ttk.Button(bar, text=label, command=action).pack(side="left", padx=(0, 8))
        self.status = ttk.Label(window, padding=(10, 0))
        self.status.pack(side="bottom", fill="x")

        frame = ttk.Frame(window, padding=(10, 0))
        frame.pack(fill="both", expand=True)
        columns = ("tick", "name", "finding", "folder", "command")
        self.tree = ttk.Treeview(frame, columns=columns, show="headings", selectmode="browse")
        for column, title, width in zip(columns, ("", "App name", "Finding", "Install location",
                                                  "Uninstall command"), (40, 220, 300, 300, 400)):
            self.tree.heading(column, text=title)
            self.tree.column(column, width=width, stretch=False)
        ys = ttk.Scrollbar(frame, orient="vertical", command=self.tree.yview)
        xs = ttk.Scrollbar(frame, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=ys.set, xscrollcommand=xs.set)
        ys.pack(side="right", fill="y")
        xs.pack(side="bottom", fill="x")
        self.tree.pack(fill="both", expand=True)
        self.tree.bind("<Button-1>", self.click)
        self.tree.bind("<space>", lambda event: self.toggle(self.tree.focus()))

    def click(self, event):
        if self.tree.identify_region(event.x, event.y) == "cell":
            self.toggle(self.tree.identify_row(event.y))

    def toggle(self, row):
        if row:
            self.checked ^= {int(row)}
            self.draw()

    def draw(self):
        for i in range(len(self.records)):
            self.tree.set(str(i), "tick", "☑" if i in self.checked else "☐")
        self.status["text"] = f"{len(self.records)} potential entries, {len(self.checked)} ticked."

    def scan(self):
        self.tree.delete(*self.tree.get_children())
        self.records, self.checked = scan(), set()
        for i, r in enumerate(self.records):
            self.tree.insert("", "end", iid=str(i), values=(
                "", r["name"], "; ".join(r["findings"]), r["folder"], r["command"]))
        self.draw()

    def select_likely(self):
        self.checked = {i for i, r in enumerate(self.records) if len(r["findings"]) == 2}
        self.draw()

    def clear(self):
        self.checked = set()
        self.draw()

    def remove(self):
        chosen = [self.records[i] for i in sorted(self.checked)]
        if not chosen:
            messagebox.showinfo("Nothing ticked", "Tick one or more entries first.")
            return
        names = "\n".join(r["name"] for r in chosen[:15])
        if len(chosen) > 15:
            names += f"\n...and {len(chosen) - 15} more"
        if not messagebox.askyesno("Confirm removal", "Remove these registry entries? Program files "
                                   f"are not touched.\n\n{names}", icon="warning", default="no"):
            return
        folder = backup_dir()
        removed, errors = remove(chosen, folder)
        self.scan()
        message = f"Removed: {removed}\nBackups: {folder}"
        if errors:
            message += "\n\nNot removed:\n" + "\n".join(errors[:15])
        messagebox.showinfo("Result", message)


def main():
    if winreg is None:
        sys.exit("This program only runs on Windows.")
    admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
    if not admin and "--elevated" not in sys.argv:
        args = subprocess.list2cmdline([os.path.abspath(__file__), "--elevated"])
        if ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, args, None, 1) > 32:
            return
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)  # sharp text on scaled screens
    except (AttributeError, OSError):
        pass
    window = tk.Tk()
    app = App(window, admin)
    window.after(100, app.scan)
    window.mainloop()


if __name__ == "__main__":
    main()
