import os

try:
    command = input()
except EOFError:
    command = "true"
os.system(command)
