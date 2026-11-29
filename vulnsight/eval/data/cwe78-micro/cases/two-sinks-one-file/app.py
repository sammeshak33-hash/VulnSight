import os
import subprocess

first = input()
second = input()
os.system(first)
subprocess.run(second, shell=True)
