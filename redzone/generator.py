"""Synthetic traffic generator: benign fans plus labeled attack campaigns.

Everything is driven by a seeded RNG, so a (config, seed) pair always produces
the same dataset. That makes results reproducible and tests deterministic.
"""
from __future__ import annotations

import random
from dataclasses import dataclass

from .events import (
    CRED_STUFFING,
    FAILURE,
    LOGIN,
    PURCHASE,
    QUEUE_JOIN,
    SUCCESS,
    TICKET_BOT,
    Event,
    Label,
)

BROWSER_UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/124.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) Safari/605.1.15",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) Mobile/15E148",
    "Mozilla/5.0 (Linux; Android 14) Chrome/124.0 Mobile Safari/537.36",
]
BOT_UAS = ["python-requests/2.31.0", "curl/8.4.0", "Go-http-client/2.0", "okhttp/4.12.0"]


@dataclass(frozen=True)
class SimConfig:
    seed: int = 7
    duration_s: float = 7200.0
    n_users: int = 3000
    # Ticket drop window (the "big event")
    drop_start_s: float = 3600.0
    drop_len_s: float = 600.0
    drop_participation: float = 0.25  # fraction of users who try to buy
    sold_out_rate: float = 0.30  # fraction of legit purchase attempts that fail
    # Benign behavior
    logins_per_user_hr: float = 1.0
    typo_rate: float = 0.06
    # Shared-IP pressure (stadium Wi-Fi / campus NAT / mobile carrier CGNAT)
    nat_ips: int = 3
    nat_share: float = 0.30
    # Attack campaigns
    noisy_stuffing: int = 2
    distributed_stuffing: int = 1
    bot_burst: int = 1
    bot_swarm: int = 1


@dataclass
class _User:
    uid: str
    ip: str
    device: str
    ua: str


# (ts, type, user, ip, device, ua, outcome, label|None, campaign|None)
_Raw = tuple


def _residential_ip(rng: random.Random) -> str:
    return f"{rng.choice([24, 68, 73, 98, 174])}.{rng.randrange(256)}.{rng.randrange(256)}.{rng.randrange(1, 255)}"


def _datacenter_ip(rng: random.Random) -> str:
    return f"{rng.choice([34, 35, 52, 54])}.{rng.randrange(256)}.{rng.randrange(256)}.{rng.randrange(1, 255)}"


def _make_users(cfg: SimConfig, rng: random.Random) -> list[_User]:
    nat = [f"198.51.100.{i + 1}" for i in range(cfg.nat_ips)]
    users = []
    for i in range(cfg.n_users):
        ip = rng.choice(nat) if rng.random() < cfg.nat_share else _residential_ip(rng)
        users.append(_User(f"u{i:05d}", ip, f"dev-{rng.getrandbits(32):08x}", rng.choice(BROWSER_UAS)))
    return users


def _login_with_typos(cfg: SimConfig, rng: random.Random, u: _User, t: float, out: list[_Raw]) -> float:
    """Humans mistype passwords; emit up to 2 failures then a success. Returns end time."""
    for _ in range(2):
        if rng.random() >= cfg.typo_rate:
            break
        out.append((t, LOGIN, u.uid, u.ip, u.device, u.ua, FAILURE, None, None))
        t += rng.uniform(4, 20)
    out.append((t, LOGIN, u.uid, u.ip, u.device, u.ua, SUCCESS, None, None))
    return t


def _benign(cfg: SimConfig, rng: random.Random, users: list[_User], out: list[_Raw]) -> None:
    rate = cfg.logins_per_user_hr / 3600.0
    for u in users:
        t = rng.expovariate(rate)
        while t < cfg.duration_s:
            _login_with_typos(cfg, rng, u, t, out)
            t += rng.expovariate(rate)

    # Legit fans rushing the ticket drop. Arrivals front-loaded, human-speed actions.
    for u in rng.sample(users, int(len(users) * cfg.drop_participation)):
        t = cfg.drop_start_s + min(rng.expovariate(4.0 / cfg.drop_len_s), cfg.drop_len_s)
        t = _login_with_typos(cfg, rng, u, t, out) + rng.uniform(1, 5)
        out.append((t, QUEUE_JOIN, u.uid, u.ip, u.device, u.ua, SUCCESS, None, None))
        t += rng.uniform(20, 90)
        for _ in range(rng.choice([1, 1, 2])):
            outcome = FAILURE if rng.random() < cfg.sold_out_rate else SUCCESS
            out.append((t, PURCHASE, u.uid, u.ip, u.device, u.ua, outcome, None, None))
            t += rng.uniform(10, 60)


def _noisy_stuffing(cfg: SimConfig, rng: random.Random, users: list[_User], out: list[_Raw], cid: str) -> None:
    """One datacenter IP hammering many accounts fast. The classic, easy case."""
    ip = _datacenter_ip(rng)
    t = rng.uniform(300, cfg.duration_s - 900)
    for _ in range(600):
        t += rng.expovariate(5.0)
        outcome = SUCCESS if rng.random() < 0.01 else FAILURE
        out.append((t, LOGIN, rng.choice(users).uid, ip, f"dev-{rng.getrandbits(32):08x}",
                    rng.choice(BOT_UAS), outcome, CRED_STUFFING, cid))


def _distributed_stuffing(cfg: SimConfig, rng: random.Random, users: list[_User], out: list[_Raw], cid: str) -> None:
    """Low-and-slow across a residential proxy pool: ~1 attempt per IP per 40s.
    Per-IP thresholds never trip; this is the case the baseline is *expected* to miss.
    """
    start = rng.uniform(300, cfg.duration_s - 900)
    for _ in range(150):
        ip = _residential_ip(rng)
        ua = rng.choice(BROWSER_UAS)
        t = start + rng.uniform(0, 60)
        while t < start + 600:
            outcome = SUCCESS if rng.random() < 0.01 else FAILURE
            out.append((t, LOGIN, rng.choice(users).uid, ip, f"dev-{rng.getrandbits(32):08x}",
                        ua, outcome, CRED_STUFFING, cid))
            t += rng.uniform(20, 60)


def _bot_burst(cfg: SimConfig, rng: random.Random, out: list[_Raw], cid: str) -> None:
    """Fake accounts hammering the purchase endpoint at machine speed."""
    ips = [_datacenter_ip(rng) for _ in range(8)]
    for k in range(40):
        uid, ip = f"bot-{cid}-{k:03d}", rng.choice(ips)
        dev, ua = f"dev-{rng.getrandbits(32):08x}", rng.choice(BOT_UAS)
        t = cfg.drop_start_s + rng.uniform(0, 5)
        out.append((t, LOGIN, uid, ip, dev, ua, SUCCESS, TICKET_BOT, cid))
        t += rng.uniform(0.2, 0.6)
        out.append((t, QUEUE_JOIN, uid, ip, dev, ua, SUCCESS, TICKET_BOT, cid))
        t += 0.5
        for i in range(rng.randint(6, 10)):
            outcome = SUCCESS if i < 2 else FAILURE
            out.append((t, PURCHASE, uid, ip, dev, ua, outcome, TICKET_BOT, cid))
            t += 0.4 + rng.uniform(-0.05, 0.05)


def _bot_swarm(cfg: SimConfig, rng: random.Random, out: list[_Raw], cid: str) -> None:
    """Many accounts, one purchase each, all from one IP. Evades per-account limits."""
    ip, ua = _datacenter_ip(rng), rng.choice(BOT_UAS)
    t = cfg.drop_start_s + rng.uniform(5, 30)
    for k in range(60):
        uid, dev = f"bot-{cid}-{k:03d}", f"dev-{rng.getrandbits(32):08x}"
        out.append((t, LOGIN, uid, ip, dev, ua, SUCCESS, TICKET_BOT, cid))
        out.append((t + 0.3, QUEUE_JOIN, uid, ip, dev, ua, SUCCESS, TICKET_BOT, cid))
        out.append((t + 0.9, PURCHASE, uid, ip, dev, ua, SUCCESS, TICKET_BOT, cid))
        t += rng.uniform(1.0, 2.0)


def generate(cfg: SimConfig = SimConfig()) -> tuple[list[Event], list[Label]]:
    """Return (events sorted by time, labels for malicious events only)."""
    rng = random.Random(cfg.seed)
    users = _make_users(cfg, rng)
    raw: list[_Raw] = []
    _benign(cfg, rng, users, raw)
    for i in range(cfg.noisy_stuffing):
        _noisy_stuffing(cfg, rng, users, raw, f"stuff-noisy-{i}")
    for i in range(cfg.distributed_stuffing):
        _distributed_stuffing(cfg, rng, users, raw, f"stuff-dist-{i}")
    for i in range(cfg.bot_burst):
        _bot_burst(cfg, rng, raw, f"bot-burst-{i}")
    for i in range(cfg.bot_swarm):
        _bot_swarm(cfg, rng, raw, f"bot-swarm-{i}")

    raw.sort(key=lambda r: r[0])
    events: list[Event] = []
    labels: list[Label] = []
    for eid, (ts, typ, uid, ip, dev, ua, outcome, label, cid) in enumerate(raw):
        events.append(Event(eid, round(ts, 3), typ, uid, ip, dev, ua, outcome))
        if label is not None:
            labels.append(Label(eid, label, cid))
    return events, labels
