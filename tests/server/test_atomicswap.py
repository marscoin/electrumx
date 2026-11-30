import asyncio
import json
import logging
import shutil
import ssl
import subprocess
from types import SimpleNamespace

import pytest
from aiorpcx import RPCError

from electrumx.lib.hash import Base58
from electrumx.lib.segwit_addr import encode_segwit_address
from electrumx.server.atomicswap import DAY, SwapRelay, SwapRelayError, is_peer_address

MARS_LOCKTIME = 3_598_452
MARS_HEIGHT = MARS_LOCKTIME - 470        # an Electrum-Mars offer a few minutes old
BTC_LOCKTIME = 975_238
BTC_HEIGHT = BTC_LOCKTIME - 24           # the wallets lock Bitcoin for 24 blocks
MAKER = '198.51.100.7'
TAKER = '203.0.113.10'
OTHER = '203.0.113.99'
BTC_P2WSH = encode_segwit_address('bc', 0, bytes(range(32)))
BTC_P2WSH_2 = encode_segwit_address('bc', 0, bytes(range(1, 33)))
MARS_P2PKH = Base58.encode_check(bytes([50]) + bytes(range(20)))      # 'M...'
MARS_P2SH = Base58.encode_check(bytes([52]) + bytes(range(20)))
MARS_P2WPKH = encode_segwit_address('mars', 0, bytes(range(20)))
MARS_P2WSH = encode_segwit_address('mars', 0, bytes(range(32)))
ELECTRUM_OFFER_FIELDS = {'offer_id', 'mars_amount_sat', 'btc_amount_sat', 'rate', 'maker_pubkey',
                         'payment_hash160', 'mars_htlc_address', 'mars_htlc_script',
                         'mars_locktime', 'expires_at', 'maker_address', 'last_seen', 'signature'}


def oid(n):
    return f'{n:032x}'


class Clock:
    def __init__(self, now=1_000_000.0):
        self.now = now

    def __call__(self):
        return self.now


def offer(offer_id=oid(1), expires_in=900, now=1_000_000.0, **extra):
    '''Shaped like Electrum-Mars's SwapOffer, as its automaker posts it.'''
    o = {'offer_id': offer_id, 'mars_amount_sat': 104_0000_0000, 'btc_amount_sat': 3652,
         'maker_pubkey': '02' + 'aa' * 32,
         'payment_hash160': 'bb' * 20, 'mars_htlc_address': '', 'mars_htlc_script': '',
         'mars_locktime': MARS_LOCKTIME, 'expires_at': now + expires_in,
         'maker_address': MARS_P2PKH, 'last_seen': now,
         'signature': ''}
    o.update(extra)
    if 'rate' not in extra:
        try:
            o['rate'] = o['btc_amount_sat'] / o['mars_amount_sat']
        except (TypeError, ZeroDivisionError):
            o['rate'] = 3652 / 104_0000_0000
    return o


def acceptance(pubkey='03' + 'cc' * 32, address=BTC_P2WSH):
    return {'taker_pubkey': pubkey, 'btc_htlc_address': address, 'btc_locktime': BTC_LOCKTIME,
            'timestamp': 1_000_000.0}


@pytest.fixture
def clock():
    return Clock()


@pytest.fixture
def relay(clock):
    return SwapRelay(secret=b'test', max_open_per_tag=1, max_accepts_per_day=3,
                     strike_hours=24, clock=clock)


# ---------------------------------------------------------------- tags

def test_tag_hides_ip_and_is_stable(relay):
    t = relay.tag(TAKER)
    assert t == relay.tag(TAKER)
    assert TAKER not in t and len(t) == 32
    assert relay.tag(OTHER) != t


def test_tag_depends_on_secret():
    assert SwapRelay(secret=b'a').tag(TAKER) != SwapRelay(secret=b'b').tag(TAKER)


def test_ipv6_grouped_by_slash_64(relay):
    assert relay.tag('2001:db8:1:2::1') == relay.tag('2001:db8:1:2:ffff::9')
    assert relay.tag('2001:db8:1:2::1') != relay.tag('2001:db8:1:3::1')


def test_ipv4_mapped_ipv6_matches_ipv4(relay):
    assert relay.tag('::ffff:203.0.113.10') == relay.tag(TAKER)


# ---------------------------------------------------------------- IPv6 blocks

SITE_A = '2001:db8:aaaa:1::7'          # two /64s in one /48
SITE_B = '2001:db8:aaaa:ffff::9'
ELSEWHERE = '2001:db8:aaab:1::7'       # the next /48


def test_limits_count_ipv6_by_slash_48(relay):
    # A host with a /48 holds 65,536 /64s; it must not get as many clients' limits.
    assert relay.limit_tag(SITE_A) == relay.limit_tag(SITE_B)
    assert relay.limit_tag(SITE_A) != relay.limit_tag(ELSEWHERE)
    relay.post_offer(offer(oid(1)), MAKER)
    relay.post_offer(offer(oid(2)), MAKER)
    relay.accept_offer(oid(1), acceptance(), SITE_A)
    with pytest.raises(SwapRelayError, match='in progress'):
        relay.accept_offer(oid(2), acceptance(), SITE_B)
    relay.accept_offer(oid(2), acceptance(), ELSEWHERE)
    assert relay.get_acceptance(oid(1))['taker_tag'] == relay.limit_tag(SITE_B)


def test_daily_limit_and_block_cover_the_slash_48(relay, clock):
    for i in range(3):
        relay.post_offer(offer(oid(100 + i)), MAKER)
        relay.accept_offer(oid(100 + i), acceptance(), f'2001:db8:aaaa:{i}::1')
        relay.cancel_offer(oid(100 + i), MAKER)
    relay.post_offer(offer(oid(9)), MAKER)
    with pytest.raises(SwapRelayError, match='daily limit'):
        relay.accept_offer(oid(9), acceptance(), SITE_B)

    relay = SwapRelay(secret=b'test', clock=clock)
    relay.post_offer(offer(oid(1)), MAKER)
    relay.accept_offer(oid(1), acceptance(), SITE_A)
    relay.report_abandoned(oid(1), MAKER)
    relay.post_offer(offer(oid(2)), MAKER)
    with pytest.raises(SwapRelayError, match='abandoned'):
        relay.accept_offer(oid(2), acceptance(), SITE_B)


def test_ownership_stays_with_the_slash_64(relay):
    relay.post_offer(offer(), SITE_A)
    with pytest.raises(SwapRelayError, match='only the client'):
        relay.cancel_offer(oid(1), SITE_B)
    relay.post_offer(offer(btc_amount_sat=1), SITE_B)
    assert relay.get_offers()[0]['btc_amount_sat'] == 3652
    relay.accept_offer(oid(1), acceptance(), TAKER)
    with pytest.raises(SwapRelayError, match='only the client'):
        relay.report_abandoned(oid(1), SITE_B)
    assert relay.cancel_offer(oid(1), '2001:db8:aaaa:1:ffff::1') is True


def test_ipv4_tags_unchanged(relay):
    assert relay.limit_tag(TAKER) == relay.tag(TAKER)
    assert relay.limit_tag('::ffff:' + TAKER) == relay.tag(TAKER)
    assert relay.limit_tag('198.51.100.8') != relay.limit_tag('198.51.100.7')


def test_ipv6_limit_prefix_from_env(monkeypatch):
    monkeypatch.setenv('ATOMICSWAP_IPV6_LIMIT_PREFIX', '56')
    relay = SwapRelay.from_env()
    assert relay.limit_tag('2001:db8:aaaa:100::1') == relay.limit_tag('2001:db8:aaaa:1ff::1')
    assert relay.limit_tag('2001:db8:aaaa:100::1') != relay.limit_tag('2001:db8:aaaa:200::1')


def test_watchtower_caps_use_the_limit_tag(monkeypatch, relay):
    class Tower:
        tags = []

        async def register(self, package, tag):
            self.tags.append(tag)
            return {'watch_id': '00' * 32, 'expires_at': 0}
    tower = Tower()
    for host in (SITE_A, SITE_B):
        session = session_for(monkeypatch, relay, host, watchtower=tower)
        session.bump_cost = lambda cost: None
        call(session.atomicswap_watch_register({}))
    assert tower.tags == [relay.limit_tag(SITE_A)] * 2


# ---------------------------------------------------------------- offers

def test_post_and_list(relay):
    assert relay.post_offer(offer(), MAKER) is True
    assert [o['offer_id'] for o in relay.get_offers()] == [oid(1)]


def test_expired_offers_disappear(relay, clock):
    relay.post_offer(offer(expires_in=60), MAKER)
    clock.now += 61
    assert relay.get_offers() == []


def test_only_poster_can_replace(relay):
    relay.post_offer(offer(), MAKER)
    relay.post_offer(offer(btc_amount_sat=999_999), OTHER)
    assert relay.get_offers()[0]['btc_amount_sat'] == 3652
    relay.post_offer(offer(btc_amount_sat=4000), MAKER)
    assert relay.get_offers()[0]['btc_amount_sat'] == 4000


def test_peer_copy_never_overwrites_and_cannot_be_claimed(relay):
    relay.post_offer(offer(), MAKER)
    relay.post_offer(offer(btc_amount_sat=1), OTHER, from_peer=True)
    assert relay.get_offers()[0]['btc_amount_sat'] == 3652

    relay.post_offer(offer(oid(2)), OTHER, from_peer=True)
    relay.post_offer(offer(oid(2), btc_amount_sat=1), OTHER)
    with pytest.raises(SwapRelayError):
        relay.cancel_offer(oid(2), OTHER)


def test_gossip_only_once(relay):
    assert relay.post_offer(offer(), MAKER) is True
    relay.cancel_offer(oid(1), MAKER)
    assert relay.post_offer(offer(), MAKER) is False


def test_only_poster_can_cancel(relay):
    relay.post_offer(offer(), MAKER)
    with pytest.raises(SwapRelayError):
        relay.cancel_offer(oid(1), OTHER)
    assert relay.cancel_offer(oid(1), MAKER) is True
    assert relay.cancel_offer(oid(1), MAKER) is False


# ---------------------------------------------------------------- acceptances

def test_first_accept_wins(relay):
    relay.post_offer(offer(), MAKER)
    assert relay.accept_offer(oid(1), acceptance(), TAKER) is True
    with pytest.raises(SwapRelayError, match='already taken'):
        relay.accept_offer(oid(1), acceptance(pubkey='03' + 'dd' * 32), OTHER)
    assert relay.get_acceptance(oid(1))['taker_tag'] == relay.tag(TAKER)


def test_retrying_the_same_accept_is_fine(relay):
    relay.post_offer(offer(), MAKER)
    relay.accept_offer(oid(1), acceptance(), TAKER)
    assert relay.accept_offer(oid(1), acceptance(), TAKER) is True


def test_cannot_accept_unknown_or_expired_offer(relay, clock):
    with pytest.raises(SwapRelayError, match='unknown'):
        relay.accept_offer(oid(999), acceptance(), TAKER)
    relay.post_offer(offer(expires_in=10), MAKER)
    clock.now += 11
    with pytest.raises(SwapRelayError, match='unknown'):
        relay.accept_offer(oid(1), acceptance(), TAKER)


def test_acceptance_carries_tag_not_ip(relay):
    relay.post_offer(offer(), MAKER)
    relay.accept_offer(oid(1), acceptance(), TAKER)
    record = relay.get_acceptance(oid(1))
    assert TAKER not in repr(record)
    assert record['taker_pubkey'] == acceptance()['taker_pubkey']


def test_one_open_acceptance_per_client(relay):
    relay.post_offer(offer(oid(1)), MAKER)
    relay.post_offer(offer(oid(2)), MAKER)
    relay.accept_offer(oid(1), acceptance(), TAKER)
    with pytest.raises(SwapRelayError, match='in progress'):
        relay.accept_offer(oid(2), acceptance(), TAKER)
    relay.accept_offer(oid(2), acceptance(), OTHER)


def test_open_slot_frees_when_offer_ends(relay):
    relay.post_offer(offer(oid(1)), MAKER)
    relay.post_offer(offer(oid(2)), MAKER)
    relay.accept_offer(oid(1), acceptance(), TAKER)
    relay.cancel_offer(oid(1), MAKER)
    relay.accept_offer(oid(2), acceptance(), TAKER)


def test_open_slot_frees_when_offer_expires(relay, clock):
    relay.post_offer(offer(oid(1), expires_in=60), MAKER)
    relay.accept_offer(oid(1), acceptance(), TAKER)
    clock.now += 61
    relay.post_offer(offer(oid(2), now=clock.now), MAKER)
    assert relay.accept_offer(oid(2), acceptance(), TAKER) is True


def test_acceptance_outlives_its_offer(relay, clock):
    # The maker polls every 30 s; an acceptance made just before the offer
    # expires must still reach it.
    relay.post_offer(offer(expires_in=60), MAKER)
    relay.accept_offer(oid(1), acceptance(), TAKER)
    clock.now += 61
    assert relay.get_offers() == []
    assert relay.get_acceptance(oid(1))['taker_pubkey'] == acceptance()['taker_pubkey']
    clock.now += DAY
    assert relay.get_acceptance(oid(1)) is None


def test_daily_limit(relay, clock):
    for i in range(3):
        relay.post_offer(offer(oid(100 + i)), MAKER)
        relay.accept_offer(oid(100 + i), acceptance(), TAKER)
        relay.cancel_offer(oid(100 + i), MAKER)
    relay.post_offer(offer(oid(9), now=clock.now), MAKER)
    with pytest.raises(SwapRelayError, match='daily limit'):
        relay.accept_offer(oid(9), acceptance(), TAKER)
    clock.now += DAY + 1
    relay.post_offer(offer(oid(10), now=clock.now), MAKER)
    assert relay.accept_offer(oid(10), acceptance(), TAKER) is True


# ---------------------------------------------------------------- abandoned swaps

def test_report_abandoned_blocks_taker(relay, clock):
    relay.post_offer(offer(oid(1)), MAKER)
    relay.accept_offer(oid(1), acceptance(), TAKER)
    assert relay.report_abandoned(oid(1), MAKER) is True
    assert relay.get_acceptance(oid(1)) is None

    relay.post_offer(offer(oid(2)), MAKER)
    with pytest.raises(SwapRelayError, match='abandoned'):
        relay.accept_offer(oid(2), acceptance(), TAKER)
    relay.accept_offer(oid(2), acceptance(), OTHER)

    clock.now += 24 * 3600 + 1
    relay.post_offer(offer(oid(3), now=clock.now), MAKER)
    assert relay.accept_offer(oid(3), acceptance(), TAKER) is True


def test_report_after_offer_expired(relay, clock):
    # Makers notice abandonment hours later, long after the 15-minute offer.
    relay.post_offer(offer(expires_in=900), MAKER)
    relay.accept_offer(oid(1), acceptance(), TAKER)
    clock.now += 8 * 3600
    with pytest.raises(SwapRelayError, match='only the client'):
        relay.report_abandoned(oid(1), OTHER)
    assert relay.report_abandoned(oid(1), MAKER) is True
    relay.post_offer(offer(oid(2), now=clock.now), MAKER)
    with pytest.raises(SwapRelayError, match='abandoned'):
        relay.accept_offer(oid(2), acceptance(), TAKER)


def test_relayed_offer_acceptance_cannot_be_reported(relay):
    relay.post_offer(offer(), MAKER, from_peer=True)
    relay.accept_offer(oid(1), acceptance(), TAKER)
    with pytest.raises(SwapRelayError, match='only the client'):
        relay.report_abandoned(oid(1), MAKER)


def test_only_poster_can_report(relay):
    relay.post_offer(offer(), MAKER)
    relay.accept_offer(oid(1), acceptance(), TAKER)
    with pytest.raises(SwapRelayError, match='only the client'):
        relay.report_abandoned(oid(1), OTHER)
    assert relay.get_acceptance(oid(1)) is not None


def test_report_without_acceptance_is_noop(relay):
    relay.post_offer(offer(), MAKER)
    assert relay.report_abandoned(oid(1), MAKER) is False


# ---------------------------------------------------------------- malformed input (H4)

NOW = 1_000_000.0
BAD_OFFERS = {
    'not an object': ('offer', 'must be an object'),
    'missing expires_at': ({k: v for k, v in offer().items() if k != 'expires_at'},
                           'missing field: expires_at'),
    'missing mars_locktime': ({k: v for k, v in offer().items() if k != 'mars_locktime'},
                              'missing field: mars_locktime'),
    'expires_at a string': (offer(expires_at='soon'), 'expires_at must be a number'),
    'expires_at null': (offer(expires_at=None), 'expires_at must be a number'),
    'expires_at a list': (offer(expires_at=[1]), 'expires_at must be a number'),
    'expires_at NaN': (offer(expires_at=float('nan')), 'expires_at must be a number'),
    'expires_at infinite': (offer(expires_at=float('inf')), 'expires_at must be a number'),
    'expires_at bool': (offer(expires_at=True), 'expires_at must be a number'),
    'expires_at past': (offer(expires_at=NOW - 1), 'expires_at is out of range'),
    'expires_at far future': (offer(expires_at=NOW + 25 * 3600), 'expires_at is out of range'),
    'expires_at huge int': (offer(expires_at=10 ** 400), 'expires_at is out of range'),
    'offer_id not hex': (offer(offer_id='o1'), 'offer_id'),
    'offer_id uppercase': (offer(offer_id='AB' * 16), 'offer_id'),
    'offer_id too long': (offer(offer_id='ab' * 33), 'offer_id'),
    'offer_id too short': (offer(offer_id='abcdef1'), 'offer_id'),
    'offer_id a number': (offer(offer_id=12345678), 'offer_id'),
    'offer_id a dict': (offer(offer_id={'a': 1}), 'offer_id'),
    'mars amount zero': (offer(mars_amount_sat=0, rate=0), 'mars_amount_sat is out of range'),
    'mars amount negative': (offer(mars_amount_sat=-5), 'mars_amount_sat is out of range'),
    'mars amount huge': (offer(mars_amount_sat=10 ** 30), 'mars_amount_sat is out of range'),
    'mars amount float': (offer(mars_amount_sat=1.5e10), 'mars_amount_sat must be an integer'),
    'mars amount string': (offer(mars_amount_sat='10400000000'), 'must be an integer'),
    'btc amount zero': (offer(btc_amount_sat=0), 'btc_amount_sat is out of range'),
    'btc amount above 21M BTC': (offer(btc_amount_sat=21_000_001 * 10 ** 8),
                                 'btc_amount_sat is out of range'),
    'btc amount bool': (offer(btc_amount_sat=True), 'btc_amount_sat must be an integer'),
    'rate not matching': (offer(rate=1.0), 'rate does not match'),
    'rate NaN': (offer(rate=float('nan')), 'rate must be a number'),
    'maker_pubkey uncompressed': (offer(maker_pubkey='04' + 'aa' * 64), 'maker_pubkey'),
    'maker_pubkey wrong prefix': (offer(maker_pubkey='05' + 'aa' * 32), 'compressed'),
    'maker_pubkey short': (offer(maker_pubkey='02' + 'aa' * 31), '33 bytes'),
    'maker_pubkey not hex': (offer(maker_pubkey='02' + 'zz' * 32), '33 bytes'),
    'maker_pubkey uppercase': (offer(maker_pubkey='02' + 'AA' * 32), '33 bytes'),
    'payment_hash160 short': (offer(payment_hash160='bb' * 19), '20 bytes'),
    'payment_hash160 sha256-sized': (offer(payment_hash160='bb' * 32), '20 bytes'),
    'payment_hash160 a number': (offer(payment_hash160=7), '20 bytes'),
    'mars_locktime string': (offer(mars_locktime='3598452'), 'mars_locktime must be an integer'),
    'mars_locktime float': (offer(mars_locktime=3598452.0), 'mars_locktime must be an integer'),
    'mars_locktime negative': (offer(mars_locktime=-1), 'mars_locktime is out of range'),
    'mars_htlc_address btc address': (offer(mars_htlc_address=BTC_P2WSH), 'P2WSH'),
    'mars_htlc_address p2wpkh': (offer(mars_htlc_address=MARS_P2WPKH), 'P2WSH'),
    'mars_htlc_address garbage': (offer(mars_htlc_address='mars1xyz'), 'P2WSH'),
    'mars_htlc_script not hex': (offer(mars_htlc_script='zz'), 'mars_htlc_script'),
    'mars_htlc_script odd': (offer(mars_htlc_script='abc'), 'mars_htlc_script'),
    'mars_htlc_script too long': (offer(mars_htlc_script='ab' * 300), 'mars_htlc_script'),
    'maker_address bad checksum': (offer(maker_address=MARS_P2PKH[:-1] + 'x'), 'maker_address'),
    'maker_address bitcoin': (offer(maker_address=BTC_P2WSH), 'maker_address'),
    'maker_address a number': (offer(maker_address=5), 'maker_address'),
    'last_seen string': (offer(last_seen='now'), 'last_seen must be a number'),
    'last_seen negative': (offer(last_seen=-1), 'last_seen is out of range'),
    'signature not text': (offer(signature=['x']), 'signature'),
    'signature too long': (offer(signature='a' * 201), 'signature'),
    'signature with markup': (offer(signature='<script>'), 'signature'),
}


@pytest.mark.parametrize('name', list(BAD_OFFERS))
def test_malformed_offer_refused(relay, name):
    bad, match = BAD_OFFERS[name]
    for from_peer in (False, True):
        with pytest.raises(SwapRelayError, match=match):
            relay.post_offer(bad, MAKER, from_peer=from_peer)
    assert relay.get_offers() == []


def test_bad_expiry_cannot_stop_the_relay(relay):
    # H4: one offer whose expires_at is not a number used to make every
    # later call raise, until the server restarted.
    with pytest.raises(SwapRelayError):
        relay.post_offer(offer(oid(1), expires_at='soon'), MAKER)
    relay.post_offer(offer(oid(2)), MAKER)
    assert [o['offer_id'] for o in relay.get_offers()] == [oid(2)]
    relay.accept_offer(oid(2), acceptance(), TAKER)
    assert relay.get_acceptance(oid(2))['taker_pubkey'] == acceptance()['taker_pubkey']


def test_null_informational_fields_read_as_empty(relay):
    relay.post_offer(offer(maker_address=None, signature=None), MAKER)
    listed = relay.get_offers()[0]
    assert listed['maker_address'] == listed['signature'] == ''


def test_acceptance_without_tag_does_not_break_limits(relay):
    relay.post_offer(offer(oid(1)), MAKER)
    relay.post_offer(offer(oid(2)), MAKER)
    relay.acceptances[oid(1)] = {'accepted_at': relay.clock()}
    relay.accept_owner[oid(1)] = relay.tag(MAKER)
    relay.accept_offer(oid(2), acceptance(), TAKER)
    assert relay.report_abandoned(oid(1), MAKER) is True


def test_prune_survives_bad_stored_data(relay, clock):
    relay.post_offer(offer(oid(1)), MAKER)
    relay.offers[oid(2)] = {'offer_id': oid(2), 'expires_at': 'soon'}
    relay.offers[oid(3)] = 'not even a dict'
    relay.offers[oid(4)] = {'offer_id': oid(4), 'expires_at': float('nan')}
    relay.acceptances[oid(5)] = {'accepted_at': None}
    relay.acceptances[oid(6)] = ['junk']
    relay.accept_times['t1'] = [None, 'x', clock.now]
    relay.accept_times['t2'] = 'junk'
    relay.blocked_until['t3'] = 'later'
    assert [o['offer_id'] for o in relay.get_offers()] == [oid(1)]
    assert set(relay.offers) == {oid(1)}
    assert relay.acceptances == {}
    assert relay.accept_times == {'t1': [clock.now]}
    assert relay.blocked_until == {}
    relay.post_offer(offer(oid(7)), MAKER)
    relay.accept_offer(oid(7), acceptance(), TAKER)


def test_stored_offer_has_exactly_the_wallet_fields(relay):
    # Electrum-Mars builds SwapOffer(**item) from every listed offer, so an
    # unknown or missing field would break its whole order book.
    relay.post_offer(offer(evil='x' * 1000, __class__='boom'), MAKER)
    minimal = {k: v for k, v in offer(oid(2)).items()
               if k in ('offer_id', 'mars_amount_sat', 'btc_amount_sat', 'maker_pubkey',
                        'payment_hash160', 'mars_locktime', 'expires_at')}
    relay.post_offer(minimal, MAKER)
    listed = {o['offer_id']: o for o in relay.get_offers()}
    assert set(listed[oid(1)]) == ELECTRUM_OFFER_FIELDS
    assert set(listed[oid(2)]) == ELECTRUM_OFFER_FIELDS
    assert listed[oid(2)]['rate'] == 3652 / 104_0000_0000
    assert listed[oid(2)]['mars_htlc_address'] == listed[oid(2)]['signature'] == ''


def test_well_formed_addresses_accepted(relay):
    for n, address in enumerate((MARS_P2PKH, MARS_P2SH, MARS_P2WPKH, MARS_P2WSH, '')):
        assert relay.post_offer(offer(oid(n), maker_address=address), MAKER) is True
    relay.post_offer(offer(oid(9), mars_htlc_address=MARS_P2WSH, mars_htlc_script='ab' * 97),
                     MAKER)


BAD_ACCEPTANCES = {
    'not an object': ('acceptance', 'must be an object'),
    'missing taker_pubkey': ({'btc_htlc_address': BTC_P2WSH, 'btc_locktime': BTC_LOCKTIME},
                             'missing field: taker_pubkey'),
    'missing btc_locktime': ({'taker_pubkey': '03' + 'cc' * 32,
                              'btc_htlc_address': BTC_P2WSH},
                             'missing field: btc_locktime'),
    'taker_pubkey uncompressed': (dict(acceptance(), taker_pubkey='04' + 'cc' * 64),
                                  'taker_pubkey'),
    'taker_pubkey a number': (dict(acceptance(), taker_pubkey=3), 'taker_pubkey'),
    'address not bech32': (dict(acceptance(), btc_htlc_address='bc1qtaker'), 'P2WSH'),
    'address p2wpkh': (dict(acceptance(), btc_htlc_address=encode_segwit_address(
        'bc', 0, bytes(20))), 'P2WSH'),
    'address taproot': (dict(acceptance(), btc_htlc_address=encode_segwit_address(
        'bc', 1, bytes(32))), 'P2WSH'),
    'address testnet': (dict(acceptance(), btc_htlc_address=encode_segwit_address(
        'tb', 0, bytes(32))), 'P2WSH'),
    'address marscoin': (dict(acceptance(), btc_htlc_address=MARS_P2WSH), 'P2WSH'),
    'address uppercase': (dict(acceptance(), btc_htlc_address=BTC_P2WSH.upper()), 'P2WSH'),
    'address a list': (dict(acceptance(), btc_htlc_address=[BTC_P2WSH]), 'P2WSH'),
    'btc_locktime string': (dict(acceptance(), btc_locktime='975238'), 'must be an integer'),
    'btc_locktime float': (dict(acceptance(), btc_locktime=975238.5), 'must be an integer'),
    'btc_locktime zero': (dict(acceptance(), btc_locktime=0), 'out of range'),
    'btc_locktime huge': (dict(acceptance(), btc_locktime=2 ** 40), 'out of range'),
    'timestamp NaN': (dict(acceptance(), timestamp=float('nan')), 'timestamp'),
    'timestamp string': (dict(acceptance(), timestamp='now'), 'timestamp'),
}


@pytest.mark.parametrize('name', list(BAD_ACCEPTANCES))
def test_malformed_acceptance_refused(relay, name):
    bad, match = BAD_ACCEPTANCES[name]
    relay.post_offer(offer(), MAKER)
    with pytest.raises(SwapRelayError, match=match):
        relay.accept_offer(oid(1), bad, TAKER)
    assert relay.get_acceptance(oid(1)) is None
    assert relay.accept_times == {}


def test_acceptance_stored_with_known_fields_only(relay):
    relay.post_offer(offer(), MAKER)
    relay.accept_offer(oid(1), dict(acceptance(), note='x' * 5000), TAKER)
    record = relay.get_acceptance(oid(1))
    assert set(record) == {'taker_pubkey', 'btc_htlc_address', 'btc_locktime', 'timestamp',
                           'taker_tag', 'accepted_at'}


@pytest.mark.parametrize('bad_id', [None, 5, ['x'], {'a': 1}, 'o1', 'AB' * 8])
def test_bad_offer_id_in_other_calls(relay, bad_id):
    relay.post_offer(offer(), MAKER)
    with pytest.raises(SwapRelayError, match='offer_id'):
        relay.accept_offer(bad_id, acceptance(), TAKER)
    with pytest.raises(SwapRelayError, match='offer_id'):
        relay.cancel_offer(bad_id, MAKER)
    with pytest.raises(SwapRelayError, match='offer_id'):
        relay.report_abandoned(bad_id, MAKER)
    assert relay.get_acceptance(bad_id) is None


# ---------------------------------------------------------------- the RPC handlers

class FakePeerManager:
    def __init__(self, ips=()):
        self.ips = list(ips)

    def _get_recent_good_peers(self):
        return [SimpleNamespace(ip_addr=ip, host=ip, ssl_port=50002, tcp_port=50001)
                for ip in self.ips]


class FakeWatchtower:
    def __init__(self, tip):
        self.tip = tip
        self.calls = 0

    async def recent_btc_tip(self):
        self.calls += 1
        return self.tip


def session_for(monkeypatch, relay, host, peers=(), watchtower=None):
    '''An ElectrumX session object with just what the atomicswap handlers use.'''
    from electrumx.server.session import ElectrumX
    monkeypatch.setattr(ElectrumX, '_atomicswap_relay', relay)
    session = object.__new__(ElectrumX)
    session.logger = logging.getLogger('test_atomicswap')
    session.remote_address = lambda: SimpleNamespace(host=host)
    session.peer_mgr = FakePeerManager(peers)
    session.db = SimpleNamespace(db_height=MARS_HEIGHT)
    session.session_mgr = SimpleNamespace(watchtower=watchtower)
    session.gossiped = []

    async def gossip(offer):
        session.gossiped.append(offer)
    session._gossip_offer_to_peers = gossip
    return session


def call(coro):
    async def run_and_settle():
        result = await coro
        await asyncio.sleep(0)       # let fire-and-forget tasks run
        return result
    return asyncio.run(run_and_settle())



def test_rpc_post_refuses_malformed_offer(monkeypatch, relay):
    session = session_for(monkeypatch, relay, MAKER)
    for bad in (offer(expires_at='soon'), offer(offer_id=5), 'offer', offer(extra=1, rate=9)):
        with pytest.raises(RPCError):
            call(session.atomicswap_post_offer(bad))
    assert call(session.atomicswap_get_offers()) == []
    assert session.gossiped == []


def test_rpc_gossips_the_checked_copy(monkeypatch, relay):
    session = session_for(monkeypatch, relay, MAKER)
    assert call(session.atomicswap_post_offer(offer(extra='dropped'))) is True
    assert len(session.gossiped) == 1 and set(session.gossiped[0]) == ELECTRUM_OFFER_FIELDS


def test_rpc_accept_refuses_malformed_acceptance(monkeypatch, relay):
    session = session_for(monkeypatch, relay, TAKER)
    relay.post_offer(offer(), MAKER)
    for offer_id, bad in ((oid(1), dict(acceptance(), btc_htlc_address='bc1qtaker')),
                          ([1], acceptance()), (oid(1), None)):
        with pytest.raises(RPCError):
            call(session.atomicswap_accept_offer(offer_id, bad))
    assert call(session.atomicswap_get_acceptance([1])) is None


# ---------------------------------------------------------------- timelocks (C1)

@pytest.mark.parametrize('locktime', [500_000_000, 500_000_001, 1_700_000_000, 0xffffffff])
def test_mars_locktime_must_be_a_height_not_a_time(relay, locktime):
    # nLockTime >= 500,000,000 is a Unix time: long past, so the maker could
    # refund the moment the taker pays.
    for height in (MARS_HEIGHT, None):
        with pytest.raises(SwapRelayError, match='mars_locktime'):
            relay.post_offer(offer(mars_locktime=locktime), MAKER, mars_height=height)
        with pytest.raises(SwapRelayError, match='mars_locktime'):
            relay.post_offer(offer(mars_locktime=locktime), MAKER, from_peer=True,
                             mars_height=height)
    assert relay.get_offers() == []


@pytest.mark.parametrize('ahead, ok', [(-100, False), (0, False), (1, True), (480, True),
                                       (1000, True), (1001, False), (100_000, False)])
def test_mars_locktime_window(relay, ahead, ok):
    o = offer(mars_locktime=MARS_HEIGHT + ahead)
    if ok:
        assert relay.post_offer(o, MAKER, mars_height=MARS_HEIGHT) is True
    else:
        with pytest.raises(SwapRelayError, match='within 1000 blocks'):
            relay.post_offer(o, MAKER, mars_height=MARS_HEIGHT)
        with pytest.raises(SwapRelayError, match='within 1000 blocks'):
            relay.post_offer(o, MAKER, from_peer=True, mars_height=MARS_HEIGHT)


def test_mars_lock_window_is_configurable(monkeypatch):
    monkeypatch.setenv('ATOMICSWAP_MAX_MARS_LOCK_BLOCKS', '500')
    relay = SwapRelay.from_env()
    with pytest.raises(SwapRelayError, match='within 500 blocks'):
        relay.post_offer(offer(mars_locktime=MARS_HEIGHT + 501, now=relay.clock()), MAKER,
                         mars_height=MARS_HEIGHT)


def test_replacing_an_offer_rechecks_the_locktime(relay):
    relay.post_offer(offer(), MAKER, mars_height=MARS_HEIGHT)
    with pytest.raises(SwapRelayError, match='mars_locktime'):
        relay.post_offer(offer(btc_amount_sat=4000), MAKER, mars_height=MARS_LOCKTIME)


def accept(relay, mars_height=MARS_HEIGHT, btc_height=BTC_HEIGHT, host=TAKER, **changes):
    return relay.accept_offer(oid(1), dict(acceptance(), **changes), host,
                              mars_height=mars_height, btc_height=btc_height)


@pytest.mark.parametrize('locktime', [500_000_000, 1_700_000_000])
def test_btc_locktime_must_be_a_height_not_a_time(relay, locktime):
    relay.post_offer(offer(), MAKER)
    for btc_height in (BTC_HEIGHT, None):
        with pytest.raises(SwapRelayError, match='btc_locktime'):
            accept(relay, btc_height=btc_height, btc_locktime=locktime)
    assert relay.get_acceptance(oid(1)) is None


@pytest.mark.parametrize('ahead, ok', [(-5, False), (0, False), (1, True), (24, True),
                                       (144, False), (145, False)])
def test_btc_locktime_window(relay, ahead, ok):
    # 144 blocks is inside the absolute window, but its refund would open
    # long after the Marscoin refund: refused by the refund order rule.
    relay.post_offer(offer(), MAKER)
    if ok:
        assert accept(relay, btc_locktime=BTC_HEIGHT + ahead) is True
    else:
        with pytest.raises(SwapRelayError):
            accept(relay, btc_locktime=BTC_HEIGHT + ahead)
        assert relay.get_acceptance(oid(1)) is None


def test_btc_locktime_window_bound(relay):
    # Checked on its own when the Marscoin tip is unknown (the refund
    # order rule needs both tips).
    relay.post_offer(offer(), MAKER)
    with pytest.raises(SwapRelayError, match='within 144 blocks'):
        accept(relay, mars_height=None, btc_locktime=BTC_HEIGHT + 145)
    assert accept(relay, mars_height=None, btc_locktime=BTC_HEIGHT + 144) is True


@pytest.mark.parametrize('mars_blocks, ok', [(234, False), (300, False), (350, True),
                                             (470, True)])
def test_btc_refund_must_open_well_before_mars_refund(relay, mars_blocks, ok):
    # 24 slow Bitcoin blocks: 18,000 s. 234 fast Marscoin blocks (older
    # makers): 14,391 s, so the maker could refund first.
    relay.post_offer(offer(mars_locktime=MARS_HEIGHT + mars_blocks), MAKER)
    if ok:
        assert accept(relay) is True
    else:
        with pytest.raises(SwapRelayError, match='too soon'):
            accept(relay)


def test_expired_mars_timelock_cannot_be_accepted(relay):
    relay.post_offer(offer(), MAKER)
    with pytest.raises(SwapRelayError, match='timelock has passed'):
        accept(relay, mars_height=MARS_LOCKTIME, btc_height=None)


def test_without_tips_only_absolute_checks_apply(relay):
    relay.post_offer(offer(mars_locktime=MARS_HEIGHT + 234), MAKER)
    assert accept(relay, mars_height=None, btc_height=None) is True


def test_retry_is_not_rechecked(relay):
    relay.post_offer(offer(), MAKER)
    accept(relay)
    assert accept(relay, mars_height=MARS_HEIGHT + 400) is True


def test_rpc_checks_timelocks_against_both_tips(monkeypatch, relay):
    maker = session_for(monkeypatch, relay, MAKER)
    with pytest.raises(RPCError, match='mars_locktime'):
        call(maker.atomicswap_post_offer(offer(mars_locktime=MARS_HEIGHT + 2000)))
    with pytest.raises(RPCError, match='mars_locktime'):
        call(maker.atomicswap_post_offer(offer(mars_locktime=1_700_000_000)))
    call(maker.atomicswap_post_offer(offer(oid(1), mars_locktime=MARS_HEIGHT + 234)))
    call(maker.atomicswap_post_offer(offer(oid(2))))

    tower = FakeWatchtower(BTC_HEIGHT)
    taker = session_for(monkeypatch, relay, TAKER, watchtower=tower)
    with pytest.raises(RPCError, match='too soon'):
        call(taker.atomicswap_accept_offer(oid(1), acceptance()))
    with pytest.raises(RPCError, match='btc_locktime'):
        call(taker.atomicswap_accept_offer(oid(2), dict(acceptance(),
                                                        btc_locktime=BTC_HEIGHT)))
    assert call(taker.atomicswap_accept_offer(oid(2), acceptance())) is True
    calls = tower.calls
    # No Bitcoin lookup for unknown or taken offers.
    assert call(taker.atomicswap_accept_offer(oid(2), acceptance())) is True
    with pytest.raises(RPCError, match='unknown'):
        call(taker.atomicswap_accept_offer(oid(77), acceptance()))
    assert tower.calls == calls

    # Without a watchtower there is no Bitcoin tip; the absolute checks remain.
    other = session_for(monkeypatch, relay, OTHER)
    with pytest.raises(RPCError, match='btc_locktime'):
        call(other.atomicswap_accept_offer(oid(1), dict(acceptance(),
                                                        btc_locktime=1_700_000_000)))
    assert call(other.atomicswap_accept_offer(oid(1), acceptance())) is True


# ---------------------------------------------------------------- peer gossip flag

PEER = '192.0.2.44'


def test_client_cannot_pose_as_a_peer(monkeypatch, relay):
    # A client asking not to be gossiped used to get an offer nobody could
    # cancel. Now _gossip is ignored unless the connection is a peer server.
    session = session_for(monkeypatch, relay, MAKER, peers=[PEER])
    assert call(session.atomicswap_post_offer(offer(), False)) is True
    assert [o['offer_id'] for o in session.gossiped] == [oid(1)]
    with pytest.raises(SwapRelayError, match='only the client'):
        relay.cancel_offer(oid(1), OTHER)
    assert call(session.atomicswap_cancel_offer(oid(1))) is True
    assert relay.get_offers() == []


def test_client_cannot_overwrite_with_the_peer_flag(monkeypatch, relay):
    relay.post_offer(offer(), MAKER)
    session = session_for(monkeypatch, relay, OTHER, peers=[PEER])
    call(session.atomicswap_post_offer(offer(btc_amount_sat=1), False))
    assert relay.get_offers()[0]['btc_amount_sat'] == 3652


@pytest.mark.parametrize('host', [PEER, '::ffff:' + PEER])
def test_peer_server_copy_is_relayed_not_owned(monkeypatch, relay, host):
    session = session_for(monkeypatch, relay, host, peers=[PEER])
    assert call(session.atomicswap_post_offer(offer(), False)) is True
    assert session.gossiped == []
    assert relay.owner[oid(1)] is None
    with pytest.raises(RPCError, match='only the client'):
        call(session.atomicswap_cancel_offer(oid(1)))


def test_peer_posting_normally_is_an_ordinary_poster(monkeypatch, relay):
    session = session_for(monkeypatch, relay, PEER, peers=[PEER])
    call(session.atomicswap_post_offer(offer()))
    assert len(session.gossiped) == 1
    assert relay.owner[oid(1)] == relay.tag(PEER)


def test_peer_lookup_failure_means_not_a_peer(monkeypatch, relay):
    session = session_for(monkeypatch, relay, PEER)

    def broken():
        raise RuntimeError('peer manager not ready')
    session.peer_mgr._get_recent_good_peers = broken
    call(session.atomicswap_post_offer(offer(), False))
    assert relay.owner[oid(1)] == relay.tag(PEER)


def test_is_peer_address():
    assert is_peer_address(PEER, ['198.51.100.1', PEER])
    assert is_peer_address('::ffff:' + PEER, [PEER])
    assert is_peer_address(PEER, ['::ffff:' + PEER])
    assert is_peer_address('2001:db8::1', ['2001:db8:0:0::1'])
    assert not is_peer_address(PEER, [])
    assert not is_peer_address(PEER, [None, 'example.org', '192.0.2.45'])
    assert not is_peer_address('example.org', ['example.org'])
    assert not is_peer_address(None, [PEER])


# ---------------------------------------------------------------- gossip TLS

def test_gossip_verifies_certificates(monkeypatch, relay):
    import electrumx.server.session as session_module
    attempts = []

    async def fake_open_connection(host, port, ssl=None):
        attempts.append((host, port, ssl))
        raise OSError('not connecting in a test')
    monkeypatch.setattr(session_module.asyncio, 'open_connection', fake_open_connection)
    session = session_for(monkeypatch, relay, MAKER)
    tls_peer = SimpleNamespace(host='peer.example', ssl_port=50002, tcp_port=50001)
    with pytest.raises(OSError):
        call(session._push_offer_to_peer(tls_peer, offer()))
    host, port, context = attempts[0]
    assert (host, port) == ('peer.example', 50002)
    assert context.verify_mode == ssl.CERT_REQUIRED and context.check_hostname is True

    # No TLS port: nothing to verify, so no gossip in the clear.
    tcp_peer = SimpleNamespace(host='peer.example', ssl_port=None, tcp_port=50001)
    call(session._push_offer_to_peer(tcp_peer, offer()))
    assert len(attempts) == 1


@pytest.fixture
def self_signed(tmp_path):
    openssl = shutil.which('openssl')
    if not openssl:
        pytest.skip('openssl not available')
    key, cert = tmp_path / 'key.pem', tmp_path / 'cert.pem'
    subprocess.run([openssl, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                    '-keyout', str(key), '-out', str(cert), '-days', '2',
                    '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1'],
                   check=True, capture_output=True)
    return str(cert), str(key)


def test_gossip_refuses_unverifiable_peer_unless_trusted(monkeypatch, relay, self_signed):
    cert, key = self_signed
    monkeypatch.delenv('ATOMICSWAP_GOSSIP_CAFILE', raising=False)
    session = session_for(monkeypatch, relay, MAKER)
    received = []

    async def scenario():
        async def handle(reader, writer):
            received.append(await reader.readline())
            writer.write(b'{"jsonrpc": "2.0", "id": 1, "result": true}\n')
            await writer.drain()
            writer.close()
        server_context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        server_context.load_cert_chain(cert, key)
        server = await asyncio.start_server(handle, '127.0.0.1', 0, ssl=server_context)
        peer = SimpleNamespace(host='127.0.0.1', ssl_port=server.sockets[0].getsockname()[1],
                               tcp_port=None)
        try:
            with pytest.raises(ssl.SSLCertVerificationError):
                await session._push_offer_to_peer(peer, offer())
            monkeypatch.setenv('ATOMICSWAP_GOSSIP_CAFILE', cert)
            await session._push_offer_to_peer(peer, offer())
        finally:
            server.close()
            await server.wait_closed()
    asyncio.run(scenario())
    assert len(received) == 1
    request = json.loads(received[0])
    assert request['method'] == 'atomicswap.post_offer' and request['params'][1] is False


# ---------------------------------------------------------------- configuration

def test_from_env(monkeypatch):
    monkeypatch.setenv('ATOMICSWAP_TAG_SECRET', 'fixed')
    monkeypatch.setenv('ATOMICSWAP_MAX_OPEN_PER_CLIENT', '2')
    monkeypatch.setenv('ATOMICSWAP_MAX_ACCEPTS_PER_DAY', '10')
    monkeypatch.setenv('ATOMICSWAP_BLOCK_HOURS', '6')
    r = SwapRelay.from_env()
    assert (r.max_open_per_tag, r.max_accepts_per_day, r.strike_seconds) == (2, 10, 6 * 3600)
    assert r.tag(TAKER) == SwapRelay(secret=b'fixed').tag(TAKER)
