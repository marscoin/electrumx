'''Atomic swap order-book relay: state and abuse controls.

ElectrumX relays atomic swap offers and acceptances between wallets. It
never touches funds; the wallets verify every HTLC on chain before they
lock anything. This module keeps the relay state and the anti-abuse rules
separate from the network code so they can be tested on their own.

Abuse controls (no wallet changes needed):

* An offer belongs to the client that posted it. Only that client can
  replace or cancel it. Copies relayed from peer servers never overwrite
  an existing offer and can't be claimed by a client. Only a connection
  from a known peer server's address counts as a peer; any other client
  asking not to be gossiped is treated as an ordinary poster.
* First accept wins. A second taker gets "offer already taken".
* Each client may have one open acceptance (on a live offer) at a time
  and a few per day.
* Acceptances outlive their offer for a day, so a maker that polls late
  still sees it, and can later report an acceptance that never became a
  funded BTC lockbox. The taker is then blocked from accepting for a while.

Clients are identified by a "tag": a keyed hash of their IP address.
Raw IPs are never stored or returned. Unless ATOMICSWAP_TAG_SECRET is
set, tags change whenever the server restarts. There are two kinds:

* Ownership (replace, cancel, report) uses the IPv4 address or the IPv6
  /64, so a neighbour in the same larger IPv6 block can't cancel a
  maker's offers.
* Limits (open acceptances, the daily cap, blocks after abandonment, the
  taker_tag makers see, and the watchtower's per-client caps) count IPv6
  by /48 (ATOMICSWAP_IPV6_LIMIT_PREFIX). Addresses within a /64 are
  trivial to rotate, and a host with a /48 holds 65,536 of those.

These limits stop casual abuse. They don't stop someone with many
addresses, which is why makers should also cap how much inventory can be
locked at once.

Every offer and acceptance is checked field by field before it is stored,
and only the known fields are kept. One malformed entry must never stop
the relay (or the wallets reading it) from working.

Timelocks are checked against the chain tips (wallets check them too):

* mars_locktime must be a Marscoin block height in (tip, tip + about 1000].
  nLockTime values from 500,000,000 up are Unix times, which would let a
  maker refund at once.
* btc_locktime must be a Bitcoin block height in (tip, tip + 144], and
  the taker's Bitcoin refund must open well before the maker's Marscoin
  refund, judged with fast Marscoin and slow Bitcoin blocks as the
  wallets do. The Bitcoin tip comes from the watchtower's Esplora
  services; without one, only the absolute checks apply.
'''

import hashlib
import hmac
import math
import os
import re
import ssl
import time
from ipaddress import IPv6Address, ip_address

from electrumx.lib.hash import Base58
from electrumx.lib.segwit_addr import decode_segwit_address

DAY = 24 * 3600
COIN = 100_000_000
MAX_MARS_SAT = 50_000_000 * COIN      # far above the Marscoin supply, below 2**53
MAX_BTC_SAT = 21_000_000 * COIN
MAX_UINT32 = 0xffffffff
MAX_OFFER_HOURS = 24                  # how far in the future expires_at may be
LOCKTIME_THRESHOLD = 500_000_000      # nLockTime at or above this is a Unix time
MAX_MARS_LOCK_BLOCKS = 1000           # about 34 hours of Marscoin blocks
MAX_BTC_LOCK_BLOCKS = 144             # about a day of Bitcoin blocks
# The refund order rule the wallets apply (Electrum-Mars safety.py,
# MarsWallet safety.js), with half their minimum gap to allow for the
# relay and the wallet seeing slightly different tips.
MARS_BLOCK_SECONDS = 123
BTC_BLOCK_SECONDS = 600
MARS_FAST = 0.5
BTC_SLOW = 1.25
MIN_REFUND_GAP_SECONDS = 1800
# Base58 version bytes: Marscoin's own (50 'M', 52 P2SH) and those in this
# server's coin definition (0x30, 0x05).
MARS_BASE58_VERSIONS = (50, 52, 0x30, 0x05)

_HEX = re.compile(r'[0-9a-f]*')
_SIGNATURE = re.compile(r'[A-Za-z0-9+/=]{0,200}')


class SwapRelayError(Exception):
    '''A request the relay refuses; the message is safe to show a user.'''


def _env_int(name, default):
    value = os.environ.get(name)
    return int(value) if value not in (None, '') else default


# ---------------------------------------------------------------- validation

def _is_int(value):
    return isinstance(value, int) and not isinstance(value, bool)


def _finite(value):
    '''value as a number if it is a finite int or float, else None.'''
    if _is_int(value):
        return value
    if isinstance(value, float) and math.isfinite(value):
        return value
    return None


def _int(value, name, low, high):
    if not _is_int(value):
        raise SwapRelayError(f'{name} must be an integer')
    if not low <= value <= high:
        raise SwapRelayError(f'{name} is out of range')
    return value


def _number(value, name, low, high):
    number = _finite(value)
    if number is None:
        raise SwapRelayError(f'{name} must be a number')
    if not low <= number <= high:
        raise SwapRelayError(f'{name} is out of range')
    return number


def _hex(value, name, nbytes):
    '''Lowercase hex of exactly nbytes bytes.'''
    if (not isinstance(value, str) or len(value) != 2 * nbytes
            or not _HEX.fullmatch(value)):
        raise SwapRelayError(f'{name} must be {nbytes} bytes of lowercase hex')
    return value


def _pubkey(value, name):
    _hex(value, name, 33)
    if value[:2] not in ('02', '03'):
        raise SwapRelayError(f'{name} must be a compressed public key')
    return value


def check_offer_id(value):
    '''Offer ids are 8 to 64 lowercase hex characters.'''
    if (not isinstance(value, str) or not 8 <= len(value) <= 64
            or not _HEX.fullmatch(value)):
        raise SwapRelayError('offer_id must be 8 to 64 lowercase hex characters')
    return value


def _mars_address(value, name, p2wsh_only=False):
    '''An empty string or a well-formed Marscoin address: bech32 with the
    "mars" prefix, or base58check with a Marscoin version byte.'''
    if not isinstance(value, str) or len(value) > 100:
        raise SwapRelayError(f'{name} must be a Marscoin address')
    if not value:
        return value
    if value.lower().startswith('mars1'):
        try:
            version, program = decode_segwit_address('mars', value)
        except Exception:
            version, program = None, None
        ok = program is not None and value == value.lower()
        if p2wsh_only:
            ok = ok and version == 0 and len(program) == 32
    else:
        try:
            raw = Base58.decode_check(value)
        except Exception:
            raw = b''
        ok = (not p2wsh_only and len(raw) == 21
              and raw[0] in MARS_BASE58_VERSIONS)
    if not ok:
        kind = 'Marscoin P2WSH address' if p2wsh_only else 'Marscoin address'
        raise SwapRelayError(f'{name} must be a {kind}')
    return value


def btc_p2wsh_address(value, name):
    '''A lowercase Bitcoin mainnet P2WSH (bc1q, 32-byte program) address.'''
    if not isinstance(value, str) or len(value) > 100 or value != value.lower():
        raise SwapRelayError(f'{name} must be a Bitcoin P2WSH address')
    try:
        version, program = decode_segwit_address('bc', value)
    except Exception:
        version, program = None, None
    if version != 0 or program is None or len(program) != 32:
        raise SwapRelayError(f'{name} must be a Bitcoin P2WSH address')
    return value


OFFER_REQUIRED = ('offer_id', 'mars_amount_sat', 'btc_amount_sat', 'maker_pubkey',
                  'payment_hash160', 'mars_locktime', 'expires_at')
ACCEPTANCE_REQUIRED = ('taker_pubkey', 'btc_htlc_address', 'btc_locktime')


def _require(record, fields, what):
    if not isinstance(record, dict):
        raise SwapRelayError(f'{what} must be an object')
    for field in fields:
        if field not in record:
            raise SwapRelayError(f'missing field: {field}')


def check_mars_locktime(value, mars_height, max_blocks=MAX_MARS_LOCK_BLOCKS):
    '''A Marscoin block height above the tip and at most max_blocks ahead.
    Without a known tip only the absolute bounds are checked.'''
    _int(value, 'mars_locktime', 1, MAX_UINT32)
    if value >= LOCKTIME_THRESHOLD:
        raise SwapRelayError('mars_locktime must be a block height, not a time')
    if mars_height is not None and not mars_height < value <= mars_height + max_blocks:
        raise SwapRelayError(f'mars_locktime must be a Marscoin block height within '
                             f'{max_blocks} blocks after the current one')
    return value


def check_btc_locktime(value, btc_height, max_blocks=MAX_BTC_LOCK_BLOCKS):
    '''A Bitcoin block height above the tip and at most max_blocks ahead.
    Without a known tip only the absolute bounds are checked.'''
    _int(value, 'btc_locktime', 1, MAX_UINT32)
    if value >= LOCKTIME_THRESHOLD:
        raise SwapRelayError('btc_locktime must be a block height, not a time')
    if btc_height is not None and not btc_height < value <= btc_height + max_blocks:
        raise SwapRelayError(f'btc_locktime must be a Bitcoin block height within '
                             f'{max_blocks} blocks after the current one')
    return value


def refund_gap_seconds(mars_locktime, mars_height, btc_locktime, btc_height):
    '''How long after the taker's Bitcoin refund opens the maker's Marscoin
    refund opens, assuming fast Marscoin and slow Bitcoin blocks.'''
    mars_wait = (mars_locktime - mars_height) * MARS_BLOCK_SECONDS * MARS_FAST
    btc_wait = (btc_locktime - btc_height) * BTC_BLOCK_SECONDS * BTC_SLOW
    return mars_wait - btc_wait


def _height(value):
    return value if _is_int(value) and value > 0 else None


def validate_offer(offer, now, max_offer_seconds=MAX_OFFER_HOURS * 3600, mars_height=None,
                   max_mars_lock_blocks=MAX_MARS_LOCK_BLOCKS):
    '''Check every field of a posted offer and return a clean copy with
    exactly the fields wallets expect. Unknown fields are dropped.'''
    _require(offer, OFFER_REQUIRED, 'offer')
    mars_sat = _int(offer['mars_amount_sat'], 'mars_amount_sat', 1, MAX_MARS_SAT)
    btc_sat = _int(offer['btc_amount_sat'], 'btc_amount_sat', 1, MAX_BTC_SAT)
    # rate is informational (BTC per MARS); it must agree with the amounts.
    implied = btc_sat / mars_sat
    rate = offer.get('rate', implied)
    rate = _number(rate, 'rate', 0, MAX_BTC_SAT)
    if abs(rate - implied) > implied * 0.01:
        raise SwapRelayError('rate does not match the amounts')
    script = offer.get('mars_htlc_script', '')
    if (not isinstance(script, str) or len(script) > 512 or len(script) % 2
            or not _HEX.fullmatch(script)):
        raise SwapRelayError('mars_htlc_script must be lowercase hex')
    signature = offer.get('signature') or ''
    if not isinstance(signature, str) or not _SIGNATURE.fullmatch(signature):
        raise SwapRelayError('signature is not valid')
    return {
        'offer_id': check_offer_id(offer['offer_id']),
        'mars_amount_sat': mars_sat,
        'btc_amount_sat': btc_sat,
        'rate': rate,
        'maker_pubkey': _pubkey(offer['maker_pubkey'], 'maker_pubkey'),
        'payment_hash160': _hex(offer['payment_hash160'], 'payment_hash160', 20),
        'mars_htlc_address': _mars_address(offer.get('mars_htlc_address', ''),
                                           'mars_htlc_address', p2wsh_only=True),
        'mars_htlc_script': script,
        'mars_locktime': check_mars_locktime(offer['mars_locktime'], _height(mars_height),
                                             max_mars_lock_blocks),
        'expires_at': _number(offer['expires_at'], 'expires_at',
                              now, now + max_offer_seconds),
        'maker_address': _mars_address(offer.get('maker_address') or '', 'maker_address'),
        'last_seen': _number(offer.get('last_seen', 0), 'last_seen', 0, MAX_UINT32),
        'signature': signature,
    }


def validate_acceptance(acceptance):
    '''Check every field of an acceptance and return a clean copy.'''
    _require(acceptance, ACCEPTANCE_REQUIRED, 'acceptance')
    clean = {
        'taker_pubkey': _pubkey(acceptance['taker_pubkey'], 'taker_pubkey'),
        'btc_htlc_address': btc_p2wsh_address(acceptance['btc_htlc_address'],
                                              'btc_htlc_address'),
        'btc_locktime': check_btc_locktime(acceptance['btc_locktime'], None),
    }
    if 'timestamp' in acceptance:
        clean['timestamp'] = _number(acceptance['timestamp'], 'timestamp', 0, MAX_UINT32)
    return clean


def gossip_ssl_context(cafile=None):
    '''TLS context for pushing offers to peer servers. Certificates and
    host names are verified; cafile (ATOMICSWAP_GOSSIP_CAFILE) adds trusted
    certificates, for peers with a self-signed one.'''
    context = ssl.create_default_context()
    if cafile:
        context.load_verify_locations(cafile)
    return context


def _normal_ip(host):
    try:
        addr = ip_address(str(host))
    except ValueError:
        return None
    if isinstance(addr, IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return addr


def is_peer_address(host, peer_ips):
    '''True if host is the address of one of the peer servers.'''
    addr = _normal_ip(host)
    if addr is None:
        return False
    return any(ip and _normal_ip(ip) == addr for ip in peer_ips)


class SwapRelay:

    def __init__(self, secret=None, max_open_per_tag=1, max_accepts_per_day=6,
                 strike_hours=24, max_offer_hours=MAX_OFFER_HOURS,
                 max_mars_lock_blocks=MAX_MARS_LOCK_BLOCKS, ipv6_limit_prefix=48,
                 clock=time.time):
        self.secret = secret or os.urandom(32)
        self.max_open_per_tag = max_open_per_tag
        self.max_accepts_per_day = max_accepts_per_day
        self.strike_seconds = strike_hours * 3600
        self.max_offer_seconds = max_offer_hours * 3600
        self.max_mars_lock_blocks = max_mars_lock_blocks
        self.ipv6_limit_prefix = max(16, min(64, ipv6_limit_prefix))
        self.clock = clock
        self.offers = {}        # offer_id -> offer dict
        self.owner = {}         # offer_id -> poster tag, or None if relayed by a peer
        self.seen = set()       # offer_ids already gossiped
        self.acceptances = {}   # offer_id -> acceptance dict (kept for a day)
        self.accept_owner = {}  # offer_id -> poster tag at the time of acceptance
        self.accept_times = {}  # tag -> timestamps of accepts in the last day
        self.blocked_until = {}  # tag -> timestamp

    @classmethod
    def from_env(cls):
        secret = os.environ.get('ATOMICSWAP_TAG_SECRET')
        return cls(
            secret=secret.encode() if secret else None,
            max_open_per_tag=_env_int('ATOMICSWAP_MAX_OPEN_PER_CLIENT', 1),
            max_accepts_per_day=_env_int('ATOMICSWAP_MAX_ACCEPTS_PER_DAY', 6),
            strike_hours=_env_int('ATOMICSWAP_BLOCK_HOURS', 24),
            max_offer_hours=_env_int('ATOMICSWAP_MAX_OFFER_HOURS', MAX_OFFER_HOURS),
            max_mars_lock_blocks=_env_int('ATOMICSWAP_MAX_MARS_LOCK_BLOCKS',
                                          MAX_MARS_LOCK_BLOCKS),
            ipv6_limit_prefix=_env_int('ATOMICSWAP_IPV6_LIMIT_PREFIX', 48),
        )

    # ------------------------------------------------------------ identity

    def _tag(self, host, ipv6_prefix):
        addr = _normal_ip(host)
        if addr is None:
            key = b'name:' + str(host).encode()
        elif isinstance(addr, IPv6Address):
            if ipv6_prefix == 64:
                key = b'v6:' + addr.packed[:8]
            else:
                network = int.from_bytes(addr.packed, 'big') >> (128 - ipv6_prefix)
                key = f'v6/{ipv6_prefix}:{network:x}'.encode()
        else:
            key = b'v4:' + addr.packed
        return hmac.new(self.secret, key, hashlib.sha256).hexdigest()[:32]

    def tag(self, host):
        '''Ownership tag: keyed hash of a client address; IPv6 by /64.'''
        return self._tag(host, 64)

    def limit_tag(self, host):
        '''Tag that limits are counted by: IPv6 by /48 (configurable), so
        one site can't act as many clients. The same as tag() for IPv4.'''
        return self._tag(host, self.ipv6_limit_prefix)

    # ------------------------------------------------------------ housekeeping

    def _prune(self):
        '''Drop what has expired. Anything that can't be read as a time
        counts as expired, so bad data can never make this raise.'''
        now = self.clock()

        def when(record, field):
            return _finite(record.get(field)) if isinstance(record, dict) else None

        for offer_id in [k for k, v in self.offers.items()
                         if when(v, 'expires_at') is None or when(v, 'expires_at') < now]:
            del self.offers[offer_id]
            self.owner.pop(offer_id, None)
            self.seen.discard(offer_id)
        for offer_id in [k for k, v in self.acceptances.items()
                         if when(v, 'accepted_at') is None
                         or when(v, 'accepted_at') <= now - DAY]:
            del self.acceptances[offer_id]
            self.accept_owner.pop(offer_id, None)
        for tag in list(self.accept_times):
            times = self.accept_times[tag]
            recent = [t for t in times if (_finite(t) or 0) > now - DAY] \
                if isinstance(times, list) else []
            if recent:
                self.accept_times[tag] = recent
            else:
                del self.accept_times[tag]
        for tag in [k for k, v in self.blocked_until.items() if (_finite(v) or 0) <= now]:
            del self.blocked_until[tag]

    # ------------------------------------------------------------ offers

    def get_offers(self):
        self._prune()
        return list(self.offers.values())

    def post_offer(self, offer, host=None, from_peer=False, mars_height=None):
        '''Check and store an offer. Returns True if it is new and should be
        gossiped. Raises SwapRelayError if any field is unacceptable.
        mars_height is the current Marscoin tip, if known.'''
        self._prune()
        offer = validate_offer(offer, self.clock(), self.max_offer_seconds, mars_height,
                               self.max_mars_lock_blocks)
        offer_id = offer['offer_id']
        if offer_id in self.offers:
            # Only the original poster may replace an offer. Relayed copies
            # never overwrite, and nobody can claim a relayed offer.
            if from_peer or self.owner.get(offer_id) != self.tag(host):
                return False
            self.offers[offer_id] = offer
            return False
        self.offers[offer_id] = offer
        self.owner[offer_id] = None if from_peer else self.tag(host)
        is_new = offer_id not in self.seen
        self.seen.add(offer_id)
        return is_new

    def cancel_offer(self, offer_id, host):
        check_offer_id(offer_id)
        if offer_id not in self.offers:
            return False
        if self.owner.get(offer_id) != self.tag(host):
            raise SwapRelayError('only the client that posted an offer can cancel it')
        del self.offers[offer_id]
        self.owner.pop(offer_id, None)
        self.acceptances.pop(offer_id, None)
        self.accept_owner.pop(offer_id, None)
        return True

    # ------------------------------------------------------------ acceptances

    def accept_offer(self, offer_id, acceptance, host, mars_height=None, btc_height=None):
        '''Record the first acceptance of an offer. The heights are the
        current Marscoin and Bitcoin tips, if known.'''
        check_offer_id(offer_id)
        acceptance = validate_acceptance(acceptance)
        self._prune()
        if offer_id not in self.offers:
            raise SwapRelayError('unknown or expired offer')
        tag = self.limit_tag(host)
        existing = self.acceptances.get(offer_id)
        if existing is not None:
            # A retry of the same acceptance is fine; anything else is a second taker.
            same = (existing.get('taker_tag') == tag
                    and existing.get('taker_pubkey') == acceptance.get('taker_pubkey')
                    and existing.get('btc_htlc_address') == acceptance.get('btc_htlc_address'))
            if same:
                return True
            raise SwapRelayError('offer already taken')
        self._check_timelocks(self.offers[offer_id], acceptance,
                              _height(mars_height), _height(btc_height))
        now = self.clock()
        if self.blocked_until.get(tag, 0) > now:
            raise SwapRelayError('too many abandoned swaps from this connection; '
                                 'try again later')
        open_count = sum(1 for k, a in self.acceptances.items()
                         if a.get('taker_tag') == tag and k in self.offers)
        if open_count >= self.max_open_per_tag:
            raise SwapRelayError('you already have a swap in progress; '
                                 'finish it before accepting another')
        if len(self.accept_times.get(tag, [])) >= self.max_accepts_per_day:
            raise SwapRelayError('daily limit for accepting offers reached')
        record = dict(acceptance)
        record['taker_tag'] = tag
        record['accepted_at'] = now
        self.acceptances[offer_id] = record
        self.accept_owner[offer_id] = self.owner.get(offer_id)
        self.accept_times.setdefault(tag, []).append(now)
        return True

    @staticmethod
    def _check_timelocks(offer, acceptance, mars_height, btc_height):
        btc_locktime = check_btc_locktime(acceptance['btc_locktime'], btc_height)
        mars_locktime = offer['mars_locktime']
        if mars_height is not None and mars_locktime <= mars_height:
            raise SwapRelayError("this offer's Marscoin timelock has passed")
        if mars_height is None or btc_height is None:
            return
        if refund_gap_seconds(mars_locktime, mars_height, btc_locktime,
                              btc_height) < MIN_REFUND_GAP_SECONDS:
            raise SwapRelayError("this offer's Marscoin refund would open too soon after "
                                 "your Bitcoin refund; it is not safe to take")

    def get_acceptance(self, offer_id):
        self._prune()
        if not isinstance(offer_id, str):
            return None
        return self.acceptances.get(offer_id)

    def report_abandoned(self, offer_id, host):
        '''The maker reports that the taker never funded the BTC lockbox.
        Works until the acceptance record expires, a day after acceptance.'''
        check_offer_id(offer_id)
        self._prune()
        if offer_id not in self.acceptances:
            return False
        owner = self.accept_owner.get(offer_id)
        if owner is None or owner != self.tag(host):
            raise SwapRelayError('only the client that posted an offer can report it')
        acceptance = self.acceptances.pop(offer_id)
        self.accept_owner.pop(offer_id, None)
        if acceptance.get('taker_tag') is not None:
            self.blocked_until[acceptance['taker_tag']] = self.clock() + self.strike_seconds
        return True
