import subprocess
def run_tests():
    return subprocess.run(["python", "-m", "unittest", "discover"], check=False, shell=False)
