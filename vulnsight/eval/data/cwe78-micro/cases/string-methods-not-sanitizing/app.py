import os
import sys

path = sys.argv[1].lower().replace("..", "")
os.system("cat " + path)
