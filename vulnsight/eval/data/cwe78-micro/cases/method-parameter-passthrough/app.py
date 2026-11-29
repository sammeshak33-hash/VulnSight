import os


class Runner:
    def go(self, command):
        os.system(command)


Runner().go(input())
