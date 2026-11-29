import subprocess
import sys

subprocess.run(["ls", sys.argv[1]], shell=False)
