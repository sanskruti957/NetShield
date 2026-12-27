
import sqlite3
import json
import os
from datetime import datetime


BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

DB_PATH = os.environ.get(
    "NETSHIELD_DB_PATH",
    os.path.join(BASE_DIR, "netshield.db")
)


def get_connection():
    folder = os.path.dirname(DB_PATH)

    if folder:
        os.makedirs(folder, exist_ok=True)

    return sqlite3.connect(DB_PATH)


def init_db():

    connection = get_connection()
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target TEXT NOT NULL,
            host_status TEXT,
            scan_date TEXT NOT NULL,
            open_ports INTEGER,
            ports_data TEXT,
            findings_data TEXT
        )
    """)

    connection.commit()
    connection.close()


def save_scan(scan_result, findings):

    connection = get_connection()
    cursor = connection.cursor()

    open_ports = [
        port for port in scan_result["ports"]
        if port["state"] == "open"
    ]

    cursor.execute("""
        INSERT INTO scans (
            target,
            host_status,
            scan_date,
            open_ports,
            ports_data,
            findings_data
        )
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        scan_result["target"],
        scan_result["status"],
        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        len(open_ports),
        json.dumps(scan_result["ports"]),
        json.dumps(findings)
    ))

    scan_id = cursor.lastrowid

    connection.commit()
    connection.close()

    return scan_id


def get_scan_history():

    connection = get_connection()
    connection.row_factory = sqlite3.Row

    cursor = connection.cursor()

    cursor.execute("""
        SELECT * FROM scans
        ORDER BY id DESC
    """)

    records = cursor.fetchall()
    connection.close()

    history = []

    for record in records:
        item = dict(record)
        item["ports_data"] = json.loads(item["ports_data"])
        item["findings_data"] = json.loads(item["findings_data"])
        history.append(item)

    return history


def get_scan_by_id(scan_id):

    connection = get_connection()
    connection.row_factory = sqlite3.Row

    cursor = connection.cursor()

    cursor.execute(
        "SELECT * FROM scans WHERE id = ?",
        (scan_id,)
    )

    record = cursor.fetchone()
    connection.close()

    if record is None:
        return None

    scan = dict(record)

    scan["ports_data"] = json.loads(scan["ports_data"])
    scan["findings_data"] = json.loads(scan["findings_data"])

    return scan
