"""Deliberately unsafe example. Semgrep should flag several issues."""
import subprocess
import yaml
from flask import Flask, request

app = Flask(__name__)

SECRET = "sk-live-abc123-DO-NOT-COMMIT"  # semgrep: hardcoded secret


@app.route("/run")
def run_cmd():
    # semgrep: subprocess with shell=True + user input = RCE
    cmd = request.args.get("cmd", "echo hi")
    return subprocess.check_output(cmd, shell=True)


@app.route("/load")
def load_yaml():
    # semgrep: yaml.load without SafeLoader = code exec
    body = request.data
    return str(yaml.load(body))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8080, debug=True)  # semgrep: debug=True in prod
