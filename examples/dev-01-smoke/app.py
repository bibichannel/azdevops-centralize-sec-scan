"""Intentionally vulnerable code used to verify the security gate. DO NOT DEPLOY."""
import subprocess

import requests
import yaml
from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    host = request.args.get("host", "localhost")
    # Command injection: user input in a shell command
    out = subprocess.run(f"ping -c 1 {host}", shell=True, capture_output=True, text=True)
    return out.stdout


@app.route("/calc")
def calc():
    # Code injection: eval on user input
    return str(eval(request.args.get("expr", "1+1")))


@app.route("/config", methods=["POST"])
def config():
    # Unsafe deserialisation (and PyYAML 5.3 is vulnerable)
    return str(yaml.load(request.data, Loader=yaml.Loader))


@app.route("/proxy")
def proxy():
    # No timeout
    return requests.get("https://example.com").text
