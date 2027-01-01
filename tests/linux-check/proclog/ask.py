# Throwaway: runs a script in a pseudo console and types the answer when the question is there.
import sys, time, winpty
p = winpty.PtyProcess.spawn(f"powershell.exe -NoProfile -ExecutionPolicy Bypass -File {sys.argv[1]}", dimensions=(50, 160)); text = ""; sent = False; end = time.time() + 600
while time.time() < end and p.isalive():
    try: text += p.read(4096)
    except EOFError: break
    if not sent and "Choose 1, 2 or 3" in text: time.sleep(1); p.write((sys.argv[2] if len(sys.argv) > 2 else "") + "\r"); sent = True
print("asked and answered:", sent)
