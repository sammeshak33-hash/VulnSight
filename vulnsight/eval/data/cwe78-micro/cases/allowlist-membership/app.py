import os

command = input()
if command in {"ls", "date"}:
    os.system(command)
