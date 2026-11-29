import subprocess

output = subprocess.check_output(input(), shell=True)
print(output)
