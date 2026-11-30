
import os, json, re, subprocess, sys

fp = r"C:\Users\REM\AppData\Local\Temp\brb_triage\unpack\brbbot.exe"
pe_json = r"C:\Users\REM\AppData\Local\Temp\brb_triage\pe_meta.json"
subprocess.run([sys.executable, os.path.join(os.path.dirname(__file__), "pe_meta.py"), fp, "--json", pe_json], check=True)

with open(fp, "rb") as fh:
    data = fh.read()
ascii_strs = [m.decode("latin-1") for m in re.findall(b"[\\x20-\\x7e]{5,}", data)]
wide_strs = [m.decode("utf-16-le", errors="ignore") for m in re.findall(b"(?:[\\x20-\\x7e]\\x00){5,}", data)]
with open(r"C:\Users\REM\AppData\Local\Temp\brb_triage\strings.json", "w") as sf:
    json.dump({"ascii": ascii_strs, "wide": wide_strs}, sf, indent=2)
