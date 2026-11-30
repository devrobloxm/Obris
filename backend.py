import hashlib
import os
import secrets
import sqlite3
import time
from contextlib import closing
from pathlib import Path
from urllib.parse import urlencode, urlsplit, urlunsplit

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field

app = FastAPI(title="Obris Keys")
DB = Path(__file__).with_name("obris.sqlite3")
MODE = os.getenv("OBRIS_MODE", "demo")
LOOT_URL = os.getenv("OBRIS_LOOT_URL", "")
CALLBACK_SECRET = os.getenv("OBRIS_CALLBACK_SECRET", "")

if MODE not in {"demo", "lootlabs"}:
    raise RuntimeError("OBRIS_MODE must be demo or lootlabs.")

if MODE == "lootlabs":
    link = urlsplit(LOOT_URL)
    if link.scheme != "https" or not link.hostname or len(CALLBACK_SECRET) < 32:
        raise RuntimeError("Set an HTTPS LootLabs link and a private callback secret.")

DAY = 24 * 60 * 60
CLAIM_WINDOW = 60 * 60


def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


with closing(sqlite3.connect(DB)) as db:
    db.execute("""
        CREATE TABLE IF NOT EXISTS claims (
            click_id TEXT PRIMARY KEY,
            key_hash TEXT NOT NULL UNIQUE,
            claim_until INTEGER NOT NULL,
            event_id TEXT UNIQUE,
            access_until INTEGER
        )
    """)
    db.commit()


class KeyInput(BaseModel):
    key: str = Field(min_length=20, max_length=128)


@app.post("/keys/start")
def start():
    now = int(time.time())
    click_id = secrets.token_urlsafe(24)
    key = secrets.token_urlsafe(32)

    with closing(sqlite3.connect(DB)) as db, db:
        db.execute(
            """INSERT INTO claims (click_id, key_hash, claim_until, event_id)
               VALUES (?, ?, ?, ?)""",
            (click_id, digest(key), now + CLAIM_WINDOW,
             f"demo-{click_id}" if MODE == "demo" else None),
        )

    ad_url = None
    if MODE == "lootlabs":
        link = urlsplit(LOOT_URL)
        query = "&".join(filter(None, [link.query, urlencode({"puid": click_id})]))
        ad_url = urlunsplit(link._replace(query=query))

    return {"mode": MODE, "key": key, "ad_url": ad_url}


@app.get("/callbacks/lootlabs/{secret}", include_in_schema=False)
def lootlabs_callback(secret: str, click_id: str, unique_id: str):
    if MODE != "lootlabs" or not secrets.compare_digest(secret, CALLBACK_SECRET):
        raise HTTPException(404)
    if not (1 <= len(unique_id) <= 256 and 1 <= len(click_id) <= 128):
        raise HTTPException(400, "Invalid event.")

    with closing(sqlite3.connect(DB)) as db, db:
        # A repeated notification must never grant extra access.
        db.execute(
            """UPDATE OR IGNORE claims SET event_id = ?
               WHERE click_id = ? AND event_id IS NULL AND claim_until > ?""",
            (unique_id, click_id, int(time.time())),
        )
    return {"ok": True}


@app.post("/keys/redeem")
def redeem(body: KeyInput):
    now = int(time.time())
    key_hash = digest(body.key)

    with closing(sqlite3.connect(DB)) as db, db:
        # Only the first successful activation starts the 24-hour clock.
        db.execute(
            """UPDATE claims SET access_until = ?
               WHERE key_hash = ? AND event_id IS NOT NULL
               AND access_until IS NULL AND claim_until > ?""",
            (now + DAY, key_hash, now),
        )
        row = db.execute(
            "SELECT access_until, claim_until FROM claims WHERE key_hash = ?",
            (key_hash,),
        ).fetchone()

    if row is None:
        raise HTTPException(404, "Unknown key.")
    expires, claim_until = row
    if expires is None:
        if claim_until <= now:
            raise HTTPException(410, "Request expired. Start again.")
        raise HTTPException(409, "Waiting for LootLabs confirmation.")
    if expires <= now:
        raise HTTPException(410, "Access expired.")
    return {"active": True, "expires_at": expires, "seconds_left": expires - now}


@app.get("/me/access")
def access(authorization: str = Header(default="")):
    scheme, _, key = authorization.partition(" ")
    if scheme.lower() != "bearer" or not key or len(key) > 128:
        raise HTTPException(401, "Bearer key required.")

    with closing(sqlite3.connect(DB)) as db:
        row = db.execute(
            "SELECT access_until FROM claims WHERE key_hash = ?", (digest(key),)
        ).fetchone()

    if row is None:
        raise HTTPException(401, "Unknown key.")
    expires = row[0]
    remaining = max(0, (expires or 0) - int(time.time()))
    return {"active": remaining > 0, "expires_at": expires, "seconds_left": remaining}