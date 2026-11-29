import os
import sys

command = input() if len(sys.argv) > 1 else "true"
os.system(command)
