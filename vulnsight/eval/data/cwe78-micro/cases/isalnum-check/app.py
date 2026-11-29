import os

name = input()
if name.isalnum():
    os.system("echo " + name)
