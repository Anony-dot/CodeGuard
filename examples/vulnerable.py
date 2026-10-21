"""Deliberately insecure sample for trying out CodeGuard.

Run:  codeguard scan examples/vulnerable.py
Never import or execute this file; it exists only to be scanned.
"""

import hashlib
import os
import pickle
import subprocess
import tempfile

import requests
import yaml

API_KEY = "sk-live-1234567890abcdef"  # CG004 hardcoded credential


def run_user_code(expression):
    return eval(expression)  # CG001


def list_dir(path):
    os.system("ls " + path)  # CG002
    subprocess.run(f"ls {path}", shell=True)  # CG002


def load_blobs(raw_pickle, raw_yaml):
    obj = pickle.loads(raw_pickle)  # CG003
    cfg = yaml.load(raw_yaml)  # CG003
    return obj, cfg


def fingerprint(data):
    return hashlib.md5(data).hexdigest()  # CG005


def find_user(cursor, name):
    cursor.execute(f"SELECT * FROM users WHERE name = '{name}'")  # CG006


def fetch(url):
    return requests.get(url, verify=False)  # CG007


def scratch_file():
    return tempfile.mktemp()  # CG008


def serve(app):
    app.run(debug=True)  # CG009


def risky(items=[]):  # CG012
    try:
        items.append(1)
    except:  # CG010
        pass
    try:
        items.append(2)
    except Exception:  # CG011
        pass
    return items


def intentionally_allowed(path):
    os.system("ls " + path)  # codeguard: ignore[CG002]
