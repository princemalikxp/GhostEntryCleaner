# Ghost Entry Cleaner

A small Windows GUI that finds leftover "installed apps" registry entries whose install folder or uninstaller no longer exists, backs them up and removes the ones you tick.

## Features

- Nothing is removed automatically
- Each entry is exported to a `.reg` file first; if that fails, it is not removed
- Network paths, disconnected drives, unreadable folders and hidden system components are not flagged
- "Select likely" ticks only entries missing both the install folder and the uninstaller

## Requirements

Windows 10 or 11 and Python 3.8+ (with tcl/tk). No other packages.

## Usage

1. Download `GhostEntryCleaner.pyw`.
2. Double-click it and accept the administrator prompt.
3. Review the results, tick the entries you know are stale, then choose **Back up + Remove**.

To restore an entry, double-click its file in `GhostEntryCleaner-Backups` on your Desktop.

## Warning

This edits the Windows registry. A missing path does not always mean an app is gone. It has been tested against a simulated registry only. Use it at your own risk.

## License

MIT
