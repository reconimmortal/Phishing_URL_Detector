import csv
import json
from pathlib import Path
import shutil
import tkinter as tk
from tkinter import filedialog, messagebox
import webbrowser
from datetime import datetime
from detector import analyze_url

HISTORY_FILE = Path(__file__).resolve().parent / "history.csv"

def check_url():
    url = entry.get().strip()

    if url == "":
        messagebox.showwarning("Warning", "Please enter a URL!")
        return

    try:
        result = analyze_url(url)
    except (ValueError, OSError, ImportError) as error:
        messagebox.showerror("Detection error", str(error))
        return

    if result.label == "SAFE URL":
        result_label.config(
            text=f"{result.label}  |  Score: {result.score}  |  Mode: {result.method}",
            fg="green",
        )
    else:
        result_label.config(
            text=f"{result.label}  |  Score: {result.score}  |  Mode: {result.method}",
            fg="red",
        )

    reasons = result.reasons or ["No suspicious rule indicators were triggered."]
    reasons_label.config(text="Reasons:\n" + "\n".join(f"• {reason}" for reason in reasons))

    current_time = datetime.now().astimezone().isoformat(timespec="seconds")
    time_label.config(text=f"Checked at: {current_time}")

    try:
        write_header = not HISTORY_FILE.exists() or HISTORY_FILE.stat().st_size == 0
        with HISTORY_FILE.open("a", newline="", encoding="utf-8") as file:
            writer = csv.DictWriter(
                file,
                fieldnames=("date", "url", "label", "score", "reasons"),
            )
            if write_header:
                writer.writeheader()
            writer.writerow(
                {
                    "date": current_time,
                    "url": url,
                    "label": result.label,
                    "score": result.score,
                    "reasons": json.dumps(result.reasons, ensure_ascii=False),
                }
            )
    except OSError as error:
        messagebox.showerror("Logging error", f"Could not write scan history:\n{error}")


def clear():
    entry.delete(0, tk.END)
    result_label.config(text="")
    reasons_label.config(text="")
    time_label.config(text="")


def view_history():
    if HISTORY_FILE.exists():
        if not webbrowser.open(HISTORY_FILE.resolve().as_uri()):
            messagebox.showerror("History", "Could not open the scan history file.")
    else:
        messagebox.showinfo("History", "No history found!")


def export_report():
    if not HISTORY_FILE.exists():
        messagebox.showinfo("Export report", "There is no scan history to export.")
        return

    destination = filedialog.asksaveasfilename(
        title="Export scan report",
        defaultextension=".csv",
        initialfile="phishing_scan_report.csv",
        filetypes=(("CSV files", "*.csv"), ("All files", "*.*")),
    )
    if not destination:
        return
    try:
        shutil.copyfile(HISTORY_FILE, Path(destination))
    except OSError as error:
        messagebox.showerror("Export report", f"Could not export the report:\n{error}")
        return
    messagebox.showinfo("Export report", "Scan report exported successfully.")


window = tk.Tk()
window.title("Phishing URL Detector")
window.geometry("560x610")
window.resizable(True, False)

title = tk.Label(
    window,
    text="🛡️ PHISHING URL DETECTOR",
    font=("Arial", 18, "bold"),
    fg="darkblue"
)
title.pack(pady=10)
entry = tk.Entry(
    window,
    width=50,
    font=("Arial", 11)
)
entry.pack(pady=10)

check_btn = tk.Button(
    window,
    text="Check URL",
    command=check_url,
    bg="blue",
    fg="white",
    width=20,
    height=1
)
check_btn.pack(pady=5)

clear_btn = tk.Button(
    window,
    text="Clear",
    command=clear,
    width=20
)
clear_btn.pack(pady=5)

history_btn = tk.Button(
    window,
    text="View History",
    command=view_history,
    bg="green",
    fg="white",
    width=20
)
history_btn.pack(pady=5)

export_btn = tk.Button(
    window,
    text="Export Report",
    command=export_report,
    bg="darkgreen",
    fg="white",
    width=20
)
export_btn.pack(pady=5)

exit_btn = tk.Button(
    window,
    text="Exit",
    command=window.destroy,
    bg="red",
    fg="white",
    width=20
)
exit_btn.pack(pady=5)

result_label = tk.Label(
    window,
    text="",
    font=("Arial", 18, "bold")
)
result_label.pack(pady=15)

reasons_label = tk.Label(
    window,
    text="",
    font=("Arial", 10),
    justify="left",
    wraplength=520,
    anchor="w",
)
reasons_label.pack(fill="x", padx=20)

time_label = tk.Label(
    window,
    text="",
    font=("Arial", 10)
)
time_label.pack()

footer = tk.Label(
    window,
    text="Developed by Logesh Waran | Version 1.0",
    font=("Arial", 9),
    fg="gray"
)
footer.pack(side="bottom", pady=10)

window.mainloop()