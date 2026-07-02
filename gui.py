import tkinter as tk
from tkinter import messagebox
from detector import detect_phishing
from datetime import datetime
import os

HISTORY_FILE = "history.txt"

def check_url():
    url = entry.get().strip()

    if url == "":
        messagebox.showwarning("Warning", "Please enter a URL!")
        return

    result = detect_phishing(url)

    if result == "SAFE URL":
        result_label.config(text=result, fg="green")
    else:
        result_label.config(text=result, fg="red")

    current_time = datetime.now().strftime("%d-%m-%Y %H:%M:%S")
    time_label.config(text=f"Checked at: {current_time}")

    with open(HISTORY_FILE, "a", encoding="utf-8") as file:
        file.write("=" * 50 + "\n")
        file.write("PHISHING URL DETECTOR - SCAN REPORT\n")
        file.write("=" * 50 + "\n")
        file.write(f"Date & Time : {current_time}\n")
        file.write(f"URL         : {url}\n")
        file.write(f"Result      : {result}\n")
        file.write("=" * 50 + "\n\n")


def clear():
    entry.delete(0, tk.END)
    result_label.config(text="")
    time_label.config(text="")


def view_history():
    if os.path.exists(HISTORY_FILE):
        os.startfile(HISTORY_FILE)
    else:
        messagebox.showinfo("History", "No history found!")


window = tk.Tk()
window.title("Phishing URL Detector")
window.geometry("500x450")
window.resizable(False, False)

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