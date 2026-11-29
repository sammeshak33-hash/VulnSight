import os


def build(host):
    return "ping -c 1 " + host


os.system(build(input()))
