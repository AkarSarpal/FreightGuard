"""Seed the mock TMS database with realistic freight data using Faker."""
import sqlite3
import hashlib
import json
import random
from datetime import datetime, timedelta
from faker import Faker
from database import get_db, init_db, DB_PATH

fake = Faker("en_GB")
random.seed(42)
Faker.seed(42)

COMMODITY_TYPES = [
    ("electronics", 8000, 45000),
    ("pharmaceuticals", 5000, 30000),
    ("luxury goods", 10000, 60000),
    ("automotive parts", 2000, 15000),
    ("food & beverage", 500, 8000),
    ("clothing & textiles", 800, 12000),
    ("industrial equipment", 3000, 25000),
    ("medical devices", 4000, 35000),
    ("paper & packaging", 200, 3000),
    ("chemicals", 1500, 10000),
]

CARRIERS = [
    {"name": "Swift Carriers EU", "scac": "SWFT", "domain": "swiftcarriers.eu",
     "email": "ops@swiftcarriers.eu", "payment_email": "payments@swiftcarriers.eu",
     "registered_country": "NL", "onboarded_date": "2024-03-15"},
    {"name": "Atlas Freight Ltd", "scac": "ATLF", "domain": "atlasfreight.co.uk",
     "email": "bookings@atlasfreight.co.uk", "payment_email": "accounts@atlasfreight.co.uk",
     "registered_country": "GB", "onboarded_date": "2023-06-20"},
    {"name": "Nordic Logistics AS", "scac": "NRDL", "domain": "nordiclogistics.no",
     "email": "info@nordiclogistics.no", "payment_email": "finance@nordiclogistics.no",
     "registered_country": "NO", "onboarded_date": "2024-01-08"},
    {"name": "Iberian Express SL", "scac": "IBEX", "domain": "iberianexpress.es",
     "email": "ops@iberianexpress.es", "payment_email": "pagos@iberianexpress.es",
     "registered_country": "ES", "onboarded_date": "2023-11-30"},
    {"name": "CrossChannel Haulage", "scac": "CCHL", "domain": "crosschannel.co.uk",
     "email": "dispatch@crosschannel.co.uk", "payment_email": "billing@crosschannel.co.uk",
     "registered_country": "GB", "onboarded_date": "2022-08-14"},
]

USERS = [
    {"username": "dispatcher_mk", "password": "password123", "role": "dispatcher",
     "email": "m.kelly@freightco.com"},
    {"username": "dispatcher_jt", "password": "password123", "role": "dispatcher",
     "email": "j.thomas@freightco.com"},
    {"username": "manager_sa", "password": "manager456", "role": "manager",
     "email": "s.ahmed@freightco.com"},
    {"username": "accounts_lp", "password": "accounts789", "role": "accounts",
     "email": "l.price@freightco.com"},
    {"username": "admin", "password": "admin_secure_2024", "role": "admin",
     "email": "it@freightco.com"},
    {"username": "logistics_api_user", "password": "api_key_xyz", "role": "api",
     "email": "integration@freightco.com"},
]

VEHICLE_REGS = [f"FR{random.randint(10,23)} {''.join(random.choices('ABCDEFGHJKLMNPRSTUVWXYZ', k=3))}"
                for _ in range(20)]
DRIVER_NAMES = [fake.name() for _ in range(15)]


def hash_password(pwd: str) -> str:
    return hashlib.sha256(pwd.encode()).hexdigest()


def random_date(days_back: int = 30, days_forward: int = 14) -> str:
    delta = random.randint(-days_back, days_forward)
    return (datetime.now() + timedelta(days=delta)).strftime("%Y-%m-%d")


def seed_users(conn):
    for u in USERS:
        try:
            conn.execute(
                "INSERT INTO users (username, password_hash, role, email) VALUES (?,?,?,?)",
                (u["username"], hash_password(u["password"]), u["role"], u["email"])
            )
        except sqlite3.IntegrityError:
            pass  # already exists


def seed_carriers(conn):
    for c in CARRIERS:
        try:
            conn.execute(
                """INSERT INTO carriers
                   (name, scac, email, payment_email, domain, registered_country, onboarded_date)
                   VALUES (?,?,?,?,?,?,?)""",
                (c["name"], c["scac"], c["email"], c["payment_email"],
                 c["domain"], c["registered_country"], c["onboarded_date"])
            )
        except sqlite3.IntegrityError:
            pass


def seed_shipments(conn, count: int = 50):
    existing = conn.execute("SELECT COUNT(*) FROM shipments").fetchone()[0]
    if existing >= count:
        return

    # Three hero shipments for the demo — always present with fixed values
    hero_shipments = [
        {
            "pro_number": "PRO-2026-88001",
            "status": "in_transit",
            "carrier": "Swift Carriers EU", "carrier_scac": "SWFT",
            "consignee": "TechRetail Solutions Ltd",
            "consignee_address": "Unit 4, Croydon Distribution Park, London CR0 4WP",
            "collection_address": "Samsung UK Logistics, Chertsey, Surrey KT16 8HN",
            "commodity_type": "electronics",
            "cargo_value": 42000.00,
            "weight_kg": 1240.0,
            "collection_date": datetime.now().strftime("%Y-%m-%d"),
            "delivery_date": (datetime.now() + timedelta(days=1)).strftime("%Y-%m-%d"),
            "vehicle_reg": "FG23 XKR",
            "driver_name": "Marcus Webb",
        },
        {
            "pro_number": "PRO-2026-88002",
            "status": "in_transit",
            "carrier": "Atlas Freight Ltd", "carrier_scac": "ATLF",
            "consignee": "MedSupply UK Ltd",
            "consignee_address": "Apex House, Coventry Science Park, Coventry CV1 2TT",
            "collection_address": "Pfizer Distribution, Sandwich, Kent CT13 9NJ",
            "commodity_type": "pharmaceuticals",
            "cargo_value": 28000.00,
            "weight_kg": 680.0,
            "collection_date": datetime.now().strftime("%Y-%m-%d"),
            "delivery_date": (datetime.now() + timedelta(days=2)).strftime("%Y-%m-%d"),
            "vehicle_reg": "FG22 PLM",
            "driver_name": "Sarah Okonkwo",
        },
        {
            "pro_number": "PRO-2026-88003",
            "status": "collected",
            "carrier": "Nordic Logistics AS", "carrier_scac": "NRDL",
            "consignee": "Harrods Logistics Division",
            "consignee_address": "87-135 Brompton Rd, London SW1X 7XL",
            "collection_address": "Richemont UK Warehouse, Windsor, Berkshire SL4 1YZ",
            "commodity_type": "luxury goods",
            "cargo_value": 14000.00,
            "weight_kg": 92.0,
            "collection_date": datetime.now().strftime("%Y-%m-%d"),
            "delivery_date": (datetime.now() + timedelta(days=1)).strftime("%Y-%m-%d"),
            "vehicle_reg": "FG23 WQR",
            "driver_name": "James Thornton",
        },
    ]

    for s in hero_shipments:
        try:
            conn.execute(
                """INSERT INTO shipments
                   (pro_number, status, carrier, carrier_scac, consignee, consignee_address,
                    collection_address, commodity_type, cargo_value, weight_kg,
                    collection_date, delivery_date, vehicle_reg, driver_name)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (s["pro_number"], s["status"], s["carrier"], s["carrier_scac"],
                 s["consignee"], s["consignee_address"], s["collection_address"],
                 s["commodity_type"], s["cargo_value"], s["weight_kg"],
                 s["collection_date"], s["delivery_date"], s["vehicle_reg"], s["driver_name"])
            )
        except sqlite3.IntegrityError:
            pass

    # Fill remaining with Faker data
    statuses = ["booked", "collected", "in_transit", "at_hub", "out_for_delivery", "delivered"]
    carrier_list = CARRIERS

    for i in range(count - 3):
        commodity, min_val, max_val = random.choice(COMMODITY_TYPES)
        carrier = random.choice(carrier_list)
        pro = f"PRO-2026-{88004 + i:05d}"
        try:
            conn.execute(
                """INSERT INTO shipments
                   (pro_number, status, carrier, carrier_scac, consignee, consignee_address,
                    collection_address, commodity_type, cargo_value, weight_kg,
                    collection_date, delivery_date, vehicle_reg, driver_name)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    pro,
                    random.choice(statuses),
                    carrier["name"], carrier["scac"],
                    fake.company(),
                    f"{fake.street_address()}, {fake.city()}, {fake.postcode()}",
                    f"{fake.company()} Warehouse, {fake.city()}, {fake.postcode()}",
                    commodity,
                    round(random.uniform(min_val, max_val), 2),
                    round(random.uniform(50, 5000), 1),
                    random_date(days_back=7, days_forward=7),
                    random_date(days_back=3, days_forward=14),
                    random.choice(VEHICLE_REGS),
                    random.choice(DRIVER_NAMES),
                )
            )
        except sqlite3.IntegrityError:
            pass


def seed_audit_log(conn):
    """Seed 30 days of realistic audit log entries for dispatcher_mk."""
    existing = conn.execute("SELECT COUNT(*) FROM audit_log").fetchone()[0]
    if existing > 0:
        return

    actions = [
        ("VIEW_SHIPMENT", "shipment", "view shipment details"),
        ("UPDATE_STATUS", "shipment", "update shipment status"),
        ("PRINT_POD", "shipment", "print proof of delivery"),
        ("SEARCH_SHIPMENTS", "shipment", "search shipments"),
        ("VIEW_CARRIER", "carrier", "view carrier details"),
    ]
    office_ip = "192.168.1.45"

    for day_offset in range(30, 0, -1):
        dt = datetime.now() - timedelta(days=day_offset)
        if dt.weekday() >= 5:  # Skip weekends occasionally
            continue
        for _ in range(random.randint(8, 25)):
            hour = random.randint(8, 18)
            minute = random.randint(0, 59)
            ts = dt.replace(hour=hour, minute=minute).strftime("%Y-%m-%d %H:%M:%S")
            action, resource, detail = random.choice(actions)
            conn.execute(
                """INSERT INTO audit_log (timestamp, username, action, resource_type,
                   resource_id, source_ip, details)
                   VALUES (?,?,?,?,?,?,?)""",
                (ts, "dispatcher_mk", action, resource,
                 f"PRO-2026-{random.randint(88004, 88050):05d}",
                 office_ip, detail)
            )


def seed_edi_transactions(conn):
    """Seed 30 days of normal EDI transactions for GlobalParts Ltd."""
    existing = conn.execute("SELECT COUNT(*) FROM edi_transactions").fetchone()[0]
    if existing > 0:
        return

    partner_ips = {"GLPT": "84.232.140.18", "SWFT": "195.201.44.22", "ATLF": "62.128.14.90"}

    for day_offset in range(30, 0, -1):
        dt = datetime.now() - timedelta(days=day_offset)
        # GlobalParts: ~8 orders/day during business hours
        for _ in range(random.randint(5, 11)):
            hour = random.randint(8, 17)
            ts = (dt.replace(hour=hour, minute=random.randint(0, 59))
                  .strftime("%Y-%m-%d %H:%M:%S"))
            conn.execute(
                """INSERT INTO edi_transactions
                   (timestamp, partner_scac, message_type, isa_control, source_ip, record_count)
                   VALUES (?,?,?,?,?,?)""",
                (ts, "GLPT", "850",
                 f"GLPT{day_offset:03d}{random.randint(100,999)}",
                 partner_ips["GLPT"], random.randint(1, 5))
            )


if __name__ == "__main__":
    import os
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)
        print(f"Removed existing database at {DB_PATH}")

    init_db()
    conn = get_db()
    seed_users(conn)
    seed_carriers(conn)
    seed_shipments(conn, count=50)
    seed_audit_log(conn)
    seed_edi_transactions(conn)
    conn.commit()
    conn.close()
    print("Mock TMS database seeded successfully.")
    print("  Users:", ", ".join(u["username"] for u in USERS))
    print("  Shipments: 50 records (3 hero demo shipments + 47 Faker records)")
    print("  Carriers: 5 records")
    print("  Audit log: 30 days of dispatcher_mk activity")
    print("  EDI transactions: 30 days of GlobalParts Ltd activity")
