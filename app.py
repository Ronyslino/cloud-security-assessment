"""Run: python app.py  ->  http://127.0.0.1:5000"""
import json
import os
from flask import Flask, render_template, request, redirect
from cloudsec.core import load, assess, samples

app = Flask(__name__)
UPLOADED = {}


@app.route("/")
def index():
    name = request.args.get("account", "insecure-account")
    acct = UPLOADED.get(name) or load(name)
    return render_template("index.html", r=assess(acct), name=name, names=samples() + list(UPLOADED))


@app.route("/compare")
def compare():
    a, b = assess(load("insecure-account")), assess(load("hardened-account"))
    return render_template("compare.html", a=a, b=b, names=samples() + list(UPLOADED), name="compare")


@app.route("/upload", methods=["POST"])
def upload():
    f = request.files.get("file")
    if f:
        data = json.load(f)
        name = "uploaded-" + data.get("account", {}).get("id", "account")
        UPLOADED[name] = data
        return redirect(f"/?account={name}")
    return redirect("/")


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("PORT", 5000)))
