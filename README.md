# IDS Dashboard - Full Package

This repository contains:
- `ids.py` : standalone rule-based IDS script (captures packets and prints alerts to console)
- `app.py` : Flask web dashboard that captures packets in a background thread and exposes a UI
- `templates/index.html` and `static/*` : frontend files used by the dashboard
- `requirements.txt` and `.gitignore`

## Quick start

1. Install Python 3.10+ and add to PATH.
2. Install Wireshark (include TShark) and ensure `tshark` is in PATH.
3. (Windows) Install Npcap for live capture if needed.

## Setup and run

```bash
python -m venv venv
# activate the venv:
# Windows:
venv\Scripts\activate
# Linux/macOS:
# source venv/bin/activate

pip install -r requirements.txt

# Run dashboard (web UI + background capture)
python app.py
# or run standalone IDS (console output)
python ids.py
```

Open http://127.0.0.1:5000 in your browser to view the dashboard.

## Notes
- Change the `INTERFACE_NAME` variable inside `ids.py` and `app.py` to the correct adapter name for your system (e.g., "Wi-Fi", "Ethernet").
- Running packet capture may require Administrator/root privileges.
- This is a PoC rule-based IDS. For production use: add persistent storage, authentication, and stronger detection logic (or a trained ML model).

