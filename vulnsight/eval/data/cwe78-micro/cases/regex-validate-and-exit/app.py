import os
import re
import sys

name = input()
if not re.fullmatch(r"[a-z]{1,16}", name):
    sys.exit(1)
os.system("echo " + name)
