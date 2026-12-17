import os
import sqlite3


def lookup_user(username: str):
    conn = sqlite3.connect("users.db")
    cur = conn.cursor()
    # Vulnerable to SQL Injection (CWE-89)
    cur.execute(f"SELECT id, role FROM users WHERE username = '{username}'")
    return cur.fetchall()


def ping_host(host: str):
    # Vulnerable to OS Command Injection (CWE-78)
    os.system(f"ping -c 1 {host}")
