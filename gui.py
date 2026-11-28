"""Tkinter analyst interface backed by the shared detector verdict."""

from pathlib import Path
import tkinter as tk
from tkinter import filedialog, messagebox
import webbrowser

from detector.config import get_settings
from detector.logging_config import configure_logging
from detector.verdict import scan_url
from scan_history import (
    default_history_file,
    export_history,
    history_files,
    latest_history_file,
    log_scan,
)

HISTORY_FILE = default_history_file()


def scan_for_gui(url: str):
    settings = get_settings()
    return scan_url(url, enrich=settings.enrichment_enabled)


def main() -> None:
    configure_logging()
    window = tk.Tk()
    window.title("Phishing URL Detector")
    window.geometry("580x660")
    window.resizable(True, False)

    title = tk.Label(
        window,
        text="PHISHING URL TRIAGE",
        font=("Arial", 18, "bold"),
        fg="darkblue",
    )
    title.pack(pady=10)
    entry = tk.Entry(window, width=58, font=("Arial", 11))
    entry.pack(pady=10)

    result_label = tk.Label(window, text="", font=("Arial", 18, "bold"))
    result_label.pack(pady=10)
    reasons_label = tk.Label(
        window,
        text="",
        font=("Arial", 10),
        justify="left",
        wraplength=540,
        anchor="w",
    )
    reasons_label.pack(fill="x", padx=20)
    time_label = tk.Label(window, text="", font=("Arial", 10))
    time_label.pack(pady=8)
    status_label = tk.Label(
        window,
        text="",
        font=("Arial", 9),
        fg="gray",
        wraplength=540,
        justify="left",
    )
    status_label.pack(fill="x", padx=20, pady=4)
    active_history_file = latest_history_file(HISTORY_FILE)

    def check_url() -> None:
        nonlocal active_history_file
        url = entry.get().strip()
        if not url:
            messagebox.showwarning("Warning", "Please enter a URL.")
            return
        try:
            result = scan_for_gui(url)
        except ValueError as error:
            messagebox.showerror("Invalid URL", str(error))
            return

        color = {
            "SAFE": "green",
            "SUSPICIOUS": "darkorange",
            "PHISHING": "red",
        }[result.label]
        result_label.config(
            text=f"{result.label}  |  Risk: {result.risk_score}/100",
            fg=color,
        )
        reasons = result.reasons or ["No risk indicators were triggered."]
        reasons_label.config(
            text=f"Scanned URL: {result.defanged_url}\nReasons:\n"
            + "\n".join(f"• {reason}" for reason in reasons)
        )
        time_label.config(text=f"Checked at: {result.checked_at}")
        window.update_idletasks()

        try:
            active_history_file = log_scan(HISTORY_FILE, url, result)
            if active_history_file == HISTORY_FILE.resolve():
                status_label.config(text=f"History saved to: {active_history_file}")
            else:
                status_label.config(
                    text=f"Primary history file unavailable; saved to: {active_history_file}"
                )
        except OSError as error:
            status_label.config(
                text=f"Scan result is shown, but history could not be saved: {error}",
                fg="darkorange",
            )

    def clear() -> None:
        entry.delete(0, tk.END)
        result_label.config(text="")
        reasons_label.config(text="")
        time_label.config(text="")
        status_label.config(text="", fg="gray")

    def view_history() -> None:
        history_file = latest_history_file(HISTORY_FILE)
        if history_file.exists():
            if not webbrowser.open(history_file.resolve().as_uri()):
                messagebox.showerror("History", "Could not open scan history.")
        else:
            messagebox.showinfo("History", "No history found.")

    def export_report() -> None:
        available_histories = history_files(HISTORY_FILE)
        if not available_histories:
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
            export_history(available_histories, Path(destination))
        except OSError as error:
            messagebox.showerror("Export report", f"Could not export the report:\n{error}")
            return
        messagebox.showinfo("Export report", "Scan report exported successfully.")

    tk.Button(
        window,
        text="Scan URL",
        command=check_url,
        bg="blue",
        fg="white",
        width=22,
    ).pack(pady=5)
    tk.Button(window, text="Clear", command=clear, width=22).pack(pady=5)
    tk.Button(
        window,
        text="View History",
        command=view_history,
        bg="green",
        fg="white",
        width=22,
    ).pack(pady=5)
    tk.Button(
        window,
        text="Export Report",
        command=export_report,
        bg="darkgreen",
        fg="white",
        width=22,
    ).pack(pady=5)
    tk.Button(
        window,
        text="Exit",
        command=window.destroy,
        bg="red",
        fg="white",
        width=22,
    ).pack(pady=5)

    tk.Label(
        window,
        text="Heuristic triage is not a guarantee of safety.",
        font=("Arial", 9),
        fg="gray",
    ).pack(side="bottom", pady=10)
    window.mainloop()


if __name__ == "__main__":
    main()
