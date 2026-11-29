import os

COMMANDS = {"list": "ls -l", "time": "date"}
choice = input()
os.system(COMMANDS.get(choice, "true"))
