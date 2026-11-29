import os
import sys

count = int(sys.argv[1])
os.system(f"head -n {count} data.txt")
