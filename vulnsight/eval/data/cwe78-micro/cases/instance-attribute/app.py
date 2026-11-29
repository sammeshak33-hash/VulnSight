import os


class Job:
    def __init__(self):
        self.command = input()

    def run(self):
        os.system(self.command)


Job().run()
