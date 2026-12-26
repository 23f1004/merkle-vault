import hashlib
import hmac
import os

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

app = FastAPI()

# Lets a web page (such as the assignment page) call this server.
app.add_middleware(
    CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"]
)

# Your secret key comes from the hosting settings, not from this file.
ATTEST_KEY = os.environ.get("ATTEST_KEY", "").strip()

# The notebooks: run_id -> list of leaf hashes, in order.
logs: dict[str, list[bytes]] = {}


# ---------- Hashing (RFC 6962) ----------

def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def leaf_hash(text: str) -> bytes:
    return sha256(b"\x00" + text.encode("utf-8"))


def node_hash(left: bytes, right: bytes) -> bytes:
    return sha256(b"\x01" + left + right)


def split_point(n: int) -> int:
    """Largest power of two strictly smaller than n."""
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def merkle_root(leaves: list[bytes]) -> bytes:
    if len(leaves) == 0:
        return sha256(b"")
    if len(leaves) == 1:
        return leaves[0]
    k = split_point(len(leaves))
    return node_hash(merkle_root(leaves[:k]), merkle_root(leaves[k:]))


def audit_path(index: int, leaves: list[bytes]) -> list[bytes]:
    if len(leaves) <= 1:
        return []
    k = split_point(len(leaves))
    if index < k:
        return audit_path(index, leaves[:k]) + [merkle_root(leaves[k:])]
    return audit_path(index - k, leaves[k:]) + [merkle_root(leaves[:k])]


# ---------- Web endpoints ----------

class ResetBody(BaseModel):
    run_id: str


class AppendBody(BaseModel):
    run_id: str
    data: str


@app.get("/")
async def home():
    return {"status": "Merkle Vault is running", "key_is_set": bool(ATTEST_KEY)}


@app.post("/reset")
async def reset(body: ResetBody):
    logs[body.run_id] = []
    return {"ok": True}


@app.post("/append")
async def append(body: AppendBody):
    leaves = logs.setdefault(body.run_id, [])
    new_leaf = leaf_hash(body.data)
    leaves.append(new_leaf)
    return {
        "index": len(leaves) - 1,
        "leaf_hash": new_leaf.hex(),
        "root": merkle_root(leaves).hex(),
    }


@app.get("/proof")
async def proof(run_id: str, index: int):
    leaves = logs.get(run_id, [])
    if index < 0 or index >= len(leaves):
        raise HTTPException(status_code=404, detail="index out of range")
    return {
        "leaf_hash": leaves[index].hex(),
        "root": merkle_root(leaves).hex(),
        "audit_path": [h.hex() for h in audit_path(index, leaves)],
    }


@app.get("/attest")
async def attest(nonce: str):
    if not ATTEST_KEY:
        raise HTTPException(status_code=500, detail="ATTEST_KEY is not set")
    digest = hmac.new(ATTEST_KEY.encode(), nonce.encode(), hashlib.sha256)
    return {"proof": digest.hexdigest()}
