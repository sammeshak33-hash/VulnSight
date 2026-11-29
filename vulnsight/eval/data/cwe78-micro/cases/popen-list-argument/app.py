import subprocess
import sys

subprocess.Popen(["tar", "tf", sys.argv[1]])
