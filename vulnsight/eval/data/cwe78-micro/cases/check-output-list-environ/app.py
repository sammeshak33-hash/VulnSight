import os
import subprocess

subprocess.check_output(["echo", os.environ["USER"]])
