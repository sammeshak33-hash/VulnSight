import os


def read():
    command = input()
    print(command)


def run():
    command = "ls"
    os.system(command)


read()
run()
