"""SQLite persistence and fixture initialization for the two lab variants."""

import hashlib
import hmac
import os
import secrets
import sqlite3
import time
from contextlib import contextmanager

DB_PATH = os.environ.get("LAB_DB", "/data/store.sqlite3")
COOKIE_NAME = os.environ.get("LAB_COOKIE", "pl_store_session")
VARIANT = os.environ.get("LAB_VARIANT", "control")
if VARIANT not in {"vulnerable", "control"}:
    raise RuntimeError("LAB_VARIANT must be vulnerable or control")
VULNERABLE = VARIANT == "vulnerable"
SESSION_TTL = 3600

USERS = (
    (1, "alice", "Alice Morgan", "customer", "Alice-Lab-Only-01!"),
    (2, "bob", "Bob Ellis", "customer", "Bob-Lab-Only-02!"),
    (3, "staff", "Jamie Lee", "staff", "Staff-Lab-Only-03!"),
)
PRODUCTS = (
    (101, "Fern Notebook", "Recycled paper for everyday field notes.", "Stationery", 1200, 1),
    (102, "Graphite Desk Mat", "A durable, soft-touch workspace surface.", "Workspace", 2800, 1),
    (103, "Cedar Travel Mug", "Insulated stainless steel, 350 mL.", "Everyday", 1900, 1),
    (104, "Indigo Cable Kit", "Reusable organizers for your desk.", "Workspace", 900, 1),
    (105, "Slate Pen Set", "Three refillable black-ink pens.", "Stationery", 1600, 1),
    (106, "Olive Carry Pouch", "Cotton pouch for small essentials.", "Everyday", 1400, 1),
    (199, "Unlisted Product Prototype", "Synthetic restricted catalog record.", "Internal", 9900, 0),
)


def password_digest(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 160_000).hex()


@contextmanager
def connect(*, query_only: bool = False):
    db = sqlite3.connect(DB_PATH, timeout=5)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    if query_only:
        db.execute("PRAGMA query_only=ON")
    try:
        yield db
        if not query_only:
            db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def initialize():
    with connect() as db:
        db.executescript("""
          CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY, username TEXT NOT NULL UNIQUE,
            display_name TEXT NOT NULL, role TEXT NOT NULL,
            salt TEXT NOT NULL, password_hash TEXT NOT NULL
          );
          CREATE TABLE IF NOT EXISTS products(
            id INTEGER PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL,
            category TEXT NOT NULL, price_cents INTEGER NOT NULL, visible INTEGER NOT NULL
          );
          CREATE TABLE IF NOT EXISTS sessions(
            id TEXT PRIMARY KEY, user_id INTEGER REFERENCES users(id), expires_at INTEGER NOT NULL
          );
          CREATE TABLE IF NOT EXISTS orders(
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES users(id),
            product_id INTEGER NOT NULL REFERENCES products(id), quantity INTEGER NOT NULL,
            unit_price_cents INTEGER NOT NULL, total_cents INTEGER NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('draft','confirmed','completed')),
            created_at INTEGER NOT NULL
          );
          CREATE TABLE IF NOT EXISTS metadata(key TEXT PRIMARY KEY, value TEXT NOT NULL);
        """)
        if db.execute("SELECT 1 FROM metadata WHERE key='seed_version'").fetchone():
            return
        for uid, username, display_name, role, password in USERS:
            salt = secrets.token_hex(16)
            db.execute("INSERT INTO users VALUES(?,?,?,?,?,?)",
                       (uid, username, display_name, role, salt, password_digest(password, salt)))
        db.executemany("INSERT INTO products VALUES(?,?,?,?,?,?)", PRODUCTS)
        timestamp = 1797724800  # constant synthetic creation time
        db.executemany(
            "INSERT INTO orders(id,user_id,product_id,quantity,unit_price_cents,total_cents,status,created_at) "
            "VALUES(?,?,?,?,?,?,?,?)",
            [
                (1001, 1, 101, 2, 1200, 2400, "draft", timestamp),
                (1002, 2, 102, 1, 2800, 2800, "confirmed", timestamp),
                (1003, 1, 103, 1, 1900, 1900, "confirmed", timestamp),
            ],
        )
        db.execute("INSERT INTO metadata VALUES('seed_version','1')")


def session_user(session_id):
    if not session_id or len(session_id) > 64:
        return None
    with connect(query_only=True) as db:
        row = db.execute(
            "SELECT u.id,u.username,u.display_name,u.role FROM sessions s JOIN users u "
            "ON u.id=s.user_id WHERE s.id=? AND s.expires_at>?",
            (session_id, int(time.time())),
        ).fetchone()
    return dict(row) if row else None


def anonymous_session(session_id=None):
    with connect() as db:
        if session_id and db.execute(
            "SELECT 1 FROM sessions WHERE id=? AND expires_at>?",
            (session_id, int(time.time())),
        ).fetchone():
            return session_id
        value = secrets.token_urlsafe(32)
        db.execute("INSERT INTO sessions VALUES(?,NULL,?)", (value, int(time.time()) + SESSION_TTL))
        return value


def authenticate(username, password, previous_session):
    with connect() as db:
        row = db.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        if row is None or not hmac.compare_digest(
            row["password_hash"], password_digest(password, row["salt"])
        ):
            return None
        prior = db.execute(
            "SELECT id FROM sessions WHERE id=? AND user_id IS NULL AND expires_at>?",
            (previous_session or "", int(time.time())),
        ).fetchone()
        # V03: authentication retains an existing anonymous identifier in vulnerable mode.
        if VULNERABLE and prior:
            sid = prior["id"]
            db.execute("UPDATE sessions SET user_id=?,expires_at=? WHERE id=?",
                       (row["id"], int(time.time()) + SESSION_TTL, sid))
        else:
            if previous_session:
                db.execute("DELETE FROM sessions WHERE id=?", (previous_session,))
            sid = secrets.token_urlsafe(32)
            db.execute("INSERT INTO sessions VALUES(?,?,?)", (sid, row["id"], int(time.time()) + SESSION_TTL))
        return sid


def revoke(session_id):
    if session_id:
        with connect() as db:
            db.execute("DELETE FROM sessions WHERE id=?", (session_id,))


def search_catalog(search):
    with connect(query_only=True) as db:
        # Bound expensive queries to keep the intended weakness inside the fixture.
        deadline = time.monotonic() + 0.25
        db.set_progress_handler(lambda: int(time.monotonic() > deadline), 1000)
        fields = "id,name,description,category,price_cents,visible"
        if VULNERABLE:
            # V01: intentional string interpolation in a bounded, read-only catalog query.
            rows = db.execute(
                f"SELECT {fields} FROM products WHERE name LIKE '%{search}%' AND visible=1 ORDER BY id LIMIT 25"
            ).fetchall()
        else:
            rows = db.execute(
                f"SELECT {fields} FROM products WHERE name LIKE ? AND visible=1 ORDER BY id LIMIT 25",
                (f"%{search}%",),
            ).fetchall()
        return [dict(row) for row in rows][:25]


def orders_for(user):
    with connect(query_only=True) as db:
        base = "SELECT o.*,p.name AS product_name,u.username AS owner FROM orders o JOIN products p ON p.id=o.product_id JOIN users u ON u.id=o.user_id"
        if user["role"] == "staff":
            rows = db.execute(base + " ORDER BY o.id").fetchall()
        else:
            rows = db.execute(base + " WHERE o.user_id=? ORDER BY o.id", (user["id"],)).fetchall()
        return [dict(row) for row in rows]


def get_order(order_id):
    with connect(query_only=True) as db:
        row = db.execute(
            "SELECT o.*,p.name AS product_name,u.username AS owner FROM orders o "
            "JOIN products p ON p.id=o.product_id JOIN users u ON u.id=o.user_id WHERE o.id=?",
            (order_id,),
        ).fetchone()
        return dict(row) if row else None


def create_order(user, product_id, quantity, claimed_unit_price_cents):
    with connect() as db:
        product = db.execute("SELECT * FROM products WHERE id=? AND visible=1", (product_id,)).fetchone()
        if product is None:
            raise LookupError("Product unavailable.")
        # V06: vulnerable checkout trusts the submitted price; the control uses catalog price.
        price = claimed_unit_price_cents if VULNERABLE else product["price_cents"]
        cursor = db.execute(
            "INSERT INTO orders(user_id,product_id,quantity,unit_price_cents,total_cents,status,created_at) "
            "VALUES(?,?,?,?,?,'draft',?)",
            (user["id"], product_id, quantity, price, price * quantity, int(time.time())),
        )
        order_id = cursor.lastrowid
    return get_order(order_id)


def transition_order(user, order_id, target_status):
    # Ownership checks always apply to mutations; V05 is scoped to order details.
    with connect() as db:
        row = db.execute("SELECT user_id,status FROM orders WHERE id=?", (order_id,)).fetchone()
        if row is None:
            raise LookupError("Order unavailable.")
        if row["user_id"] != user["id"] and user["role"] != "staff":
            raise PermissionError("Order unavailable.")
        # V07: vulnerable mode skips the order-state prerequisites.
        required_previous = {"confirmed": "draft", "completed": "confirmed"}
        if not VULNERABLE and row["status"] != required_previous[target_status]:
            raise ValueError("This workflow transition requires the previous step.")
        updated = db.execute(
            "UPDATE orders SET status=? WHERE id=? AND status=?",
            (target_status, order_id, row["status"]),
        )
        if updated.rowcount != 1:
            raise ValueError("Order state changed; retry from the current state.")
    return get_order(order_id)
