import sqlite3
import os

DB_PATH = os.path.join(os.path.dirname(__file__), "tms.db")


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL,
            email TEXT,
            last_seen_ip TEXT,
            created_at TEXT DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS shipments (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            pro_number TEXT UNIQUE NOT NULL,
            status TEXT NOT NULL,
            carrier TEXT NOT NULL,
            carrier_scac TEXT,
            consignee TEXT NOT NULL,
            consignee_address TEXT NOT NULL,
            collection_address TEXT NOT NULL,
            commodity_type TEXT NOT NULL,
            cargo_value REAL NOT NULL,
            weight_kg REAL,
            collection_date TEXT,
            delivery_date TEXT,
            vehicle_reg TEXT,
            driver_name TEXT,
            notes TEXT,
            created_at TEXT DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS carriers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            scac TEXT UNIQUE,
            email TEXT NOT NULL,
            payment_email TEXT,
            bank_sort_code TEXT,
            bank_account TEXT,
            domain TEXT,
            registered_country TEXT,
            onboarded_date TEXT
        );

        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT DEFAULT (datetime('now')),
            username TEXT NOT NULL,
            action TEXT NOT NULL,
            resource_type TEXT,
            resource_id TEXT,
            source_ip TEXT,
            details TEXT
        );

        CREATE TABLE IF NOT EXISTS edi_transactions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT DEFAULT (datetime('now')),
            partner_scac TEXT NOT NULL,
            message_type TEXT NOT NULL,
            isa_control TEXT,
            source_ip TEXT,
            record_count INTEGER,
            status TEXT DEFAULT 'accepted'
        );
    """)
    conn.commit()
    conn.close()
