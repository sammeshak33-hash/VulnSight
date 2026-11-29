import os
import subprocess

command = input()
os.system(command)
subprocess.call(command, shell=True)
