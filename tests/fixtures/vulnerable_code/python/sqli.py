"""Vulnerable Python code samples for testing."""

# SQL Injection - CWE-89
import sqlite3

def get_user_unsafe(username):
    conn = sqlite3.connect("users.db")
    query = "SELECT * FROM users WHERE name = '" + username + "'"
    return conn.execute(query).fetchall()

# XSS - CWE-79
def render_greeting(name):
    return f"<h1>Hello, {name}!</h1>"

# Hardcoded Secret - CWE-798
API_KEY = "sk-1234567890abcdef1234567890abcdef"
DATABASE_PASSWORD = "super_secret_password_123"

# Path Traversal - CWE-22
import os
def read_file(filename):
    path = os.path.join("/data", filename)
    with open(path) as f:
        return f.read()

# Insecure Deserialization - CWE-502
import pickle
def load_data(data):
    return pickle.loads(data)

# Weak Crypto - CWE-327
import hashlib
def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()
