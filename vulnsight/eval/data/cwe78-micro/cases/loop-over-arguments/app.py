import os
import sys

for argument in sys.argv[1:]:
    os.system("rm -f " + argument)
