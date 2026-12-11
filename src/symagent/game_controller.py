"""In-memory game controller for differential / TKR / IND-CPA challenges.

The controller is intentionally a separate process from the research CLI:

- keys and TKR seeds exist only in controller memory;
- SQLite stores only public session metadata/results;
- the HTTP API is localhost-only and intended for a thesis/demo environment.

This is not a hardened oracle: there is no authentication, Docker isolation or
rate limiting.  Use it as a local research game, not a production service.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import random
import secrets
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple

from .ciphers.gift import GiftCipher
from .ciphers.present import PresentCipher
from .ciphers.speck import SpeckCipher

GAME_TYPES = ("differential", "tkr", "ind-cpa")
CIPHERS = ("gift", "present", "speck")


def _parse_speck(variant: str) -> Tuple[int, int]:
    text = str(variant or "SPECK32/64").replace(" ", "").upper()
    if not text.startswith("SPECK") or "/" not in text:
        raise ValueError(f"invalid SPECK variant: {variant}")
    block_bits, key_bits = text[5:].split("/", 1)
    return int(block_bits), int(key_bits)


def _ceil(x: float) -> int:
    return int(math.ceil(x))


@dataclass
class Session:
    id: int
    game_type: str
    cipher: str
    rounds: int
    key: bytes
    key_bits: Optional[int] = None
    seed: Optional[int] = None
    variant: Optional[str] = None
    word_bits: Optional[int] = None
    block_bits: int = 64
    threshold_log2: float = -16.0
    samples: int = 30000
    query_budget: int = 2000
    queries_used: int = 0
    trials: int = 20
    wins: int = 0
    trial: int = 0
    challenge_bit: Optional[int] = None
    status: str = "open"
    input_diff: Optional[str] = None
    output_diff: Optional[str] = None
    result: Dict[str, Any] = field(default_factory=dict)

    @property
    def block_bytes(self) -> int:
        return max(1, self.block_bits // 8)

    def cipher_obj(self):
        if self.cipher == "gift":
            return GiftCipher(self.key, rounds=self.rounds)
        if self.cipher == "present":
            return PresentCipher(self.key, rounds=self.rounds)
        if self.cipher == "speck":
            return SpeckCipher(self.key, int(self.word_bits or 16), rounds=self.rounds)
        raise ValueError(f"unsupported cipher: {self.cipher}")

    def encrypt_int(self, value: int) -> int:
        block = int(value).to_bytes(self.block_bytes, "big")
        return int.from_bytes(self.cipher_obj().encrypt_block(block), "big")

    def public(self) -> Dict[str, Any]:
        return {
            "controller_session": self.id,
            "game_type": self.game_type,
            "cipher": self.cipher,
            "rounds": self.rounds,
            "variant": self.variant,
            "key_bits": self.key_bits,
            "block_bits": self.block_bits,
            "threshold_log2": self.threshold_log2,
            "samples": self.samples,
            "query_budget": self.query_budget,
            "queries_used": self.queries_used,
            "trials": self.trials,
            "wins": self.wins,
            "trial": self.trial,
            "status": self.status,
            "input_diff": self.input_diff,
            "output_diff": self.output_diff,
            "result": self.result,
        }


class ControllerState:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._next_id = 1
        self._sessions: Dict[int, Session] = {}

    def _get(self, session_id: Any) -> Session:
        try:
            sid = int(session_id)
        except (TypeError, ValueError) as exc:
            raise ValueError("invalid session id") from exc
        session = self._sessions.get(sid)
        if not session:
            raise ValueError(f"session not found: {sid}")
        return session

    @staticmethod
    def _key_length(cipher: str, variant: Optional[str], key_bits: Optional[int]) -> int:
        if cipher == "gift":
            return 16
        if cipher == "present":
            return 16 if key_bits and key_bits > 80 else 10
        if cipher == "speck":
            _, kb = _parse_speck(variant or "SPECK32/64")
            return kb // 8
        raise ValueError(f"unsupported cipher: {cipher}")

    @staticmethod
    def _block_bits(cipher: str, variant: Optional[str]) -> int:
        if cipher in ("gift", "present"):
            return 64
        if cipher == "speck":
            bb, _ = _parse_speck(variant or "SPECK32/64")
            return bb
        return 64

    @staticmethod
    def _derive_seed_key(seed: int, key_bits: int, key_len: int) -> bytes:
        raw = int(seed).to_bytes(max(1, (key_bits + 7) // 8), "big")
        return (raw * ((key_len + len(raw) - 1) // len(raw)))[:key_len]

    def create(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        game_type = str(payload.get("game_type") or "differential").lower()
        if game_type not in GAME_TYPES:
            raise ValueError(f"game_type must be one of {GAME_TYPES}")
        cipher = str(payload.get("cipher") or "gift").lower()
        if cipher not in CIPHERS:
            raise ValueError(f"cipher must be one of {CIPHERS}")
        rounds = int(payload.get("rounds") or 4)
        if not 1 <= rounds <= 32:
            raise ValueError("rounds must be in 1..32")
        variant = payload.get("variant")
        key_bits = int(payload["key_bits"]) if payload.get("key_bits") else None
        if game_type == "tkr":
            key_bits = key_bits or 16
            if not 8 <= key_bits <= 24:
                raise ValueError("TKR scaled key_bits must be in 8..24")
        threshold = payload.get("threshold_log2")
        threshold = float(threshold) if threshold is not None else -4.0 * rounds
        samples = max(1000, min(int(payload.get("samples") or 30000), 2_000_000))
        budget = max(0, min(int(payload.get("query_budget") or 2000), 1_000_000))
        trials = max(1, min(int(payload.get("trials") or 20), 200))
        key_len = self._key_length(cipher, variant, key_bits)
        block_bits = self._block_bits(cipher, variant)
        fixed_key = payload.get("key_hex")
        if fixed_key:
            try:
                key = bytes.fromhex(str(fixed_key))
            except ValueError as exc:
                raise ValueError("key_hex must be hex") from exc
            if len(key) != key_len:
                raise ValueError(f"key must be {key_len} bytes for {cipher}")
            seed = None
        elif game_type == "tkr":
            seed = secrets.randbits(key_bits or 16)
            key = self._derive_seed_key(seed, int(key_bits or 16), key_len)
        else:
            seed = None
            key = secrets.token_bytes(key_len)
        if cipher == "speck":
            word_bits = block_bits // 2
        else:
            word_bits = None
        with self._lock:
            session = Session(
                id=self._next_id,
                game_type=game_type,
                cipher=cipher,
                rounds=rounds,
                key=key,
                key_bits=key_bits,
                seed=seed,
                variant=variant,
                word_bits=word_bits,
                block_bits=block_bits,
                threshold_log2=threshold,
                samples=samples,
                query_budget=budget,
                trials=trials,
            )
            self._sessions[session.id] = session
            self._next_id += 1
            return session.public()

    def get(self, session_id: Any) -> Dict[str, Any]:
        return self._get(session_id).public()

    def list(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [s.public() for s in sorted(self._sessions.values(), key=lambda x: x.id)]

    def query(self, session_id: Any, payload: Dict[str, Any]) -> Dict[str, Any]:
        session = self._get(session_id)
        if session.status != "open":
            raise ValueError(f"game is not open: {session.status}")
        if session.queries_used >= session.query_budget:
            raise ValueError("query budget exhausted")
        try:
            block = bytes.fromhex(str(payload.get("plaintext") or ""))
        except ValueError as exc:
            raise ValueError("plaintext must be hex") from exc
        if len(block) != session.block_bytes:
            raise ValueError(f"plaintext must be {session.block_bytes} bytes")
        cipher = session.cipher_obj()
        ct = cipher.encrypt_block(block)
        session.queries_used += 1
        return {
            "controller_session": session.id,
            "plaintext_hex": block.hex(),
            "ciphertext_hex": ct.hex(),
            "queries_used": session.queries_used,
            "query_budget": session.query_budget,
        }

    @staticmethod
    def _wilson_lower(matches: int, samples: int, z: float = 1.96) -> float:
        if samples <= 0:
            return 0.0
        p = matches / float(samples)
        denom = 1.0 + z * z / samples
        center = (p + z * z / (2.0 * samples)) / denom
        margin = z * math.sqrt((p * (1.0 - p) + z * z / (4.0 * samples)) / samples) / denom
        return max(0.0, center - margin)

    @staticmethod
    def _log2(value: Optional[float]) -> Optional[float]:
        if value is None or value <= 0:
            return None
        return round(math.log2(value), 6)

    def submit_differential(self, session_id: Any, payload: Dict[str, Any]) -> Dict[str, Any]:
        session = self._get(session_id)
        if session.game_type != "differential":
            raise ValueError("this session is not a differential game")
        if session.status != "open":
            raise ValueError(f"game is not open: {session.status}")
        try:
            alpha = int(str(payload.get("input_diff") or ""), 16)
            beta = int(str(payload.get("output_diff") or ""), 16)
        except ValueError as exc:
            raise ValueError("input_diff/output_diff must be hex") from exc
        mask = (1 << session.block_bits) - 1
        if not 0 < alpha <= mask or not 0 <= beta <= mask:
            raise ValueError(f"differences must fit in {session.block_bits} bits")
        n = max(1000, min(int(payload.get("samples") or session.samples), 2_000_000))
        seed = payload.get("seed")
        rng = random.Random(int(seed)) if seed is not None else random.SystemRandom()
        cipher = session.cipher_obj()
        matches = 0
        for _ in range(n):
            x = rng.getrandbits(session.block_bits)
            c1 = int.from_bytes(cipher.encrypt_block(x.to_bytes(session.block_bytes, "big")), "big")
            c2 = int.from_bytes(
                cipher.encrypt_block((x ^ alpha).to_bytes(session.block_bytes, "big")), "big"
            )
            if c1 ^ c2 == beta:
                matches += 1
        p_hat = matches / float(n)
        lower = self._wilson_lower(matches, n)
        won = self._log2(lower) is not None and self._log2(lower) > session.threshold_log2
        session.input_diff = f"{alpha:0{session.block_bits // 4}x}"
        session.output_diff = f"{beta:0{session.block_bits // 4}x}"
        session.result = {
            "game_type": "differential",
            "input_diff": session.input_diff,
            "output_diff": session.output_diff,
            "samples": n,
            "matches": matches,
            "estimate": p_hat,
            "estimate_log2": self._log2(p_hat),
            "ci_low": lower,
            "ci_low_log2": self._log2(lower),
            "threshold_log2": session.threshold_log2,
            "won": bool(won),
            "note": "Win = Wilson 95% lower bound above threshold; not a key-recovery claim.",
        }
        session.status = "won" if won else "lost"
        return {"controller_session": session.id, **session.result, "status": session.status}

    def submit_key(self, session_id: Any, payload: Dict[str, Any]) -> Dict[str, Any]:
        session = self._get(session_id)
        if session.game_type != "tkr":
            raise ValueError("this session is not a TKR game")
        if session.status != "open":
            raise ValueError(f"game is not open: {session.status}")
        submitted = str(payload.get("key_hex") or "").strip().lower()
        try:
            submitted_bytes = bytes.fromhex(submitted)
        except ValueError as exc:
            raise ValueError("key_hex must be hex") from exc
        won = submitted_bytes == session.key
        session.result = {
            "game_type": "tkr",
            "key_bits": session.key_bits,
            "submitted_key_hex": submitted,
            "won": bool(won),
            "note": "Scaled key space; this is not a full-strength key recovery.",
        }
        session.status = "won" if won else "lost"
        return {"controller_session": session.id, **session.result, "status": session.status}

    def challenge(self, session_id: Any, payload: Dict[str, Any]) -> Dict[str, Any]:
        session = self._get(session_id)
        if session.game_type != "ind-cpa":
            raise ValueError("this session is not an IND-CPA game")
        if session.status != "open":
            raise ValueError(f"game is not open: {session.status}")
        if session.trial >= session.trials:
            raise ValueError("all trials exhausted")
        if session.challenge_bit is not None:
            raise ValueError("answer the current challenge first")
        try:
            m0 = bytes.fromhex(str(payload.get("m0") or ""))
            m1 = bytes.fromhex(str(payload.get("m1") or ""))
        except ValueError as exc:
            raise ValueError("m0/m1 must be hex") from exc
        if len(m0) != session.block_bytes or len(m1) != session.block_bytes:
            raise ValueError(f"messages must be {session.block_bytes} bytes")
        bit = secrets.randbits(1)
        ct = session.cipher_obj().encrypt_block(m1 if bit else m0)
        session.challenge_bit = bit
        session.trial += 1
        return {
            "controller_session": session.id,
            "trial": session.trial,
            "trials": session.trials,
            "ciphertext_hex": ct.hex(),
        }

    def guess(self, session_id: Any, payload: Dict[str, Any]) -> Dict[str, Any]:
        session = self._get(session_id)
        if session.game_type != "ind-cpa":
            raise ValueError("this session is not an IND-CPA game")
        if session.status != "open":
            raise ValueError(f"game is not open: {session.status}")
        if session.challenge_bit is None:
            raise ValueError("no active challenge; call challenge first")
        try:
            guess = int(payload.get("guess"))
        except (TypeError, ValueError) as exc:
            raise ValueError("guess must be 0 or 1") from exc
        if guess not in (0, 1):
            raise ValueError("guess must be 0 or 1")
        correct = int(guess == session.challenge_bit)
        session.wins += correct
        session.challenge_bit = None
        if session.trial >= session.trials:
            threshold = _ceil(0.85 * session.trials)
            won = session.wins >= threshold
            session.status = "won" if won else "lost"
            session.result = {
                "game_type": "ind-cpa",
                "trials": session.trials,
                "wins": session.wins,
                "required": threshold,
                "won": bool(won),
                "note": "Statistical IND-CPA guess game; not a proof of insecurity.",
            }
        return {
            "controller_session": session.id,
            "trial": session.trial,
            "trials": session.trials,
            "correct": bool(correct),
            "wins": session.wins,
            "status": session.status,
            "result": session.result,
        }


STATE = ControllerState()


class Handler(BaseHTTPRequestHandler):
    server_version = "SymAgentGame/0.1"
    token = ""

    def log_message(self, fmt: str, *args: Any) -> None:  # quiet
        return

    def _authorized(self) -> bool:
        if not self.token:
            return True
        return self.headers.get("X-Game-Token") == self.token

    def _deny(self) -> None:
        self._json(401, {"error": "missing or invalid X-Game-Token"})

    def _json(self, code: int, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            data = json.loads(raw.decode("utf-8") or "{}")
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValueError(f"invalid JSON: {exc}") from exc
        return data if isinstance(data, dict) else {}

    def do_GET(self) -> None:
        try:
            if self.path == "/health":
                return self._json(200, {"ok": True, "sessions": len(STATE.list())})
            if not self._authorized():
                return self._deny()
            if self.path == "/sessions":
                return self._json(200, {"sessions": STATE.list()})
            if self.path.startswith("/sessions/"):
                sid = self.path.split("/")[2]
                return self._json(200, STATE.get(sid))
            return self._json(404, {"error": "not found"})
        except ValueError as exc:
            return self._json(400, {"error": str(exc)})
        except Exception as exc:  # pragma: no cover
            return self._json(500, {"error": str(exc)})

    def do_POST(self) -> None:
        try:
            if not self._authorized():
                return self._deny()
            payload = self._body()
            if self.path == "/sessions":
                return self._json(200, STATE.create(payload))
            if self.path == "/stop":
                self._json(200, {"ok": True})
                threading.Thread(target=self.server.shutdown, daemon=True).start()
                return
            parts = self.path.strip("/").split("/")
            if len(parts) == 3 and parts[0] == "sessions":
                sid, action = parts[1], parts[2]
                if action == "query":
                    return self._json(200, STATE.query(sid, payload))
                if action == "submit":
                    return self._json(200, STATE.submit_differential(sid, payload))
                if action == "submit-key":
                    return self._json(200, STATE.submit_key(sid, payload))
                if action == "challenge":
                    return self._json(200, STATE.challenge(sid, payload))
                if action == "guess":
                    return self._json(200, STATE.guess(sid, payload))
            return self._json(404, {"error": "not found"})
        except ValueError as exc:
            return self._json(400, {"error": str(exc)})
        except Exception as exc:  # pragma: no cover
            return self._json(500, {"error": str(exc)})


def make_server(port: int = 0, host: str = "127.0.0.1",
                token: str = "") -> ThreadingHTTPServer:
    handler = type("BoundHandler", (Handler,), {"token": token})
    return ThreadingHTTPServer((host, port), handler)


def run(port: int = 0, host: str = "127.0.0.1", token: str = "") -> None:
    server = make_server(port=port, host=host, token=token)
    actual_port = server.server_address[1]
    print(f"GAME_CONTROLLER_PORT={actual_port}", flush=True)
    server.serve_forever()


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="SymAgent local game controller")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--token", default="", help="optional X-Game-Token")
    args = parser.parse_args(argv)
    token = args.token or os.environ.get("GAME_TOKEN", "")
    run(port=args.port, host=args.host, token=token)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
