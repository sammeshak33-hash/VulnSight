import os

flag = len(os.environ) > 3
if flag:
    command = "ls"
else:
    command = input()
os.system(command)
