import asyncio
import hashlib
import struct
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from aiorpcx import RPCError

from electrumx.lib.coins import (
    Coin,
    CoinError,
    Marscoin,
    MarscoinMarsqnet,
    MarscoinRegtest,
    MarscoinTestnet,
)
from electrumx.lib.hash import Base58, Base58Error, double_sha256, sha256
from electrumx.lib.script import (
    MRC_V1_MAGIC,
    MRC_V1_PAYLOAD_LEN,
    MRC_V1_SCRIPT_LEN,
    OpCodes,
    ScriptError,
    ScriptPubKey,
    is_mrc_v1_script,
)
from electrumx.lib.segwit_addr import bech32_encode, convertbits, encode_segwit_address
from electrumx.lib.util import pack_le_uint32, pack_le_uint64, pack_varint
from electrumx.server.daemon import (
    DEFAULT_MAX_RAW_TX_FEERATE,
    MAX_MRC_BURN_SATS,
    MarscoinDaemon,
    mrc_v1_burn_amount_sats,
)
from electrumx.server.session import MarscoinAuxPoWElectrumX, assert_aid_hex


def _make_mrc_v1_script(aid=b'\x11' * 32, sdp=b'\x22' * 32, root=b'\x33' * 32):
    payload = MRC_V1_MAGIC + aid + sdp + root
    assert len(payload) == MRC_V1_PAYLOAD_LEN
    return bytes([OpCodes.OP_RETURN, OpCodes.OP_PUSHDATA1, len(payload)]) + payload


def _build_tx(inputs, outputs, witness=None, version=2, locktime=0):
    '''Build a canonical Bitcoin/Marscoin legacy or SegWit raw transaction.'''
    def ser_inputs():
        out = bytearray(pack_varint(len(inputs)))
        for prev_hash, prev_idx, script_sig, seq in inputs:
            out += prev_hash + pack_le_uint32(prev_idx)
            out += pack_varint(len(script_sig)) + script_sig
            out += pack_le_uint32(seq)
        return bytes(out)

    def ser_outputs():
        out = bytearray(pack_varint(len(outputs)))
        for value, pk_script in outputs:
            out += pack_le_uint64(value)
            out += pack_varint(len(pk_script)) + pk_script
        return bytes(out)

    ver_b = struct.pack('<i', version)
    ins_b = ser_inputs()
    outs_b = ser_outputs()
    lock_b = pack_le_uint32(locktime)
    base = ver_b + ins_b + outs_b + lock_b

    if witness is None:
        return base, base

    wit_b = bytearray()
    for stack in witness:
        wit_b += pack_varint(len(stack))
        for item in stack:
            wit_b += pack_varint(len(item)) + item
    full = ver_b + b'\x00\x01' + ins_b + outs_b + bytes(wit_b) + lock_b
    return full, base


# ---------------------------------------------------------------------------
# Coin parameters and network lookup
# ---------------------------------------------------------------------------

def test_marscoin_coin_lookup_and_params():
    assert Coin.lookup_coin_class('Marscoin', 'mainnet') is Marscoin
    assert Coin.lookup_coin_class('Marscoin', 'marsqnet') is MarscoinMarsqnet
    assert Coin.lookup_coin_class('Marscoin', 'testnet') is MarscoinTestnet
    assert Coin.lookup_coin_class('Marscoin', 'regtest') is MarscoinRegtest

    for cls in (Marscoin, MarscoinMarsqnet, MarscoinTestnet, MarscoinRegtest):
        assert len(cls.GENESIS_HASH) == 64
        bytes.fromhex(cls.GENESIS_HASH)
        assert cls.DAEMON is MarscoinDaemon
        assert cls.SESSIONCLS is MarscoinAuxPoWElectrumX

    assert Marscoin.SEGWIT_HRP == 'mars'
    assert Marscoin.P2PKH_VERBYTE == bytes.fromhex('32')
    assert Marscoin.P2SH_VERBYTES == (bytes.fromhex('05'),)
    assert Marscoin.WIF_BYTE == bytes.fromhex('b2')

    assert MarscoinMarsqnet.SEGWIT_HRP == 'mqt'
    assert MarscoinMarsqnet.RPC_PORT == 29347
    assert MarscoinMarsqnet.PEERS == []
    assert MarscoinTestnet.SEGWIT_HRP == 'tmars'
    assert MarscoinTestnet.PEERS == []
    assert MarscoinRegtest.SEGWIT_HRP == 'bcrt'
    assert MarscoinRegtest.PEERS == []


def test_marscoin_genesis_headers_match_chainparams():
    def make_header(version, merkle_hex, ntime, nbits, nonce):
        return (
            struct.pack('<I', version)
            + b'\x00' * 32
            + bytes.fromhex(merkle_hex)[::-1]
            + struct.pack('<III', ntime, nbits, nonce)
        )

    # Mainnet genesis (src/kernel/chainparams.cpp)
    main_hdr = make_header(
        1,
        'b9594f964ad5d42bd99edbfaaeeec900cd0f7563a14d90982cf6675df98d7863',
        1388590627, 0x1e0ffff0, 638933,
    )
    assert Marscoin.genesis_block(main_hdr + b'\x00') == main_hdr + b'\x00'

    # Marsqnet v2 genesis (src/kernel/chainparams.cpp)
    mqt_hdr = make_header(
        1,
        'c0c1cb3af2c652eaf8a284ad95f4de32d0cd1e1444fe8afb70d49b3194d653ab',
        1791504000, 0x2000ffff, 185,
    )
    assert MarscoinMarsqnet.genesis_block(mqt_hdr + b'\x00') == mqt_hdr + b'\x00'

    # Testnet3 genesis
    test_hdr = make_header(
        1,
        'b9594f964ad5d42bd99edbfaaeeec900cd0f7563a14d90982cf6675df98d7863',
        1732912000, 0x1e0ffff0, 958757,
    )
    assert MarscoinTestnet.genesis_block(test_hdr + b'\x00') == test_hdr + b'\x00'

    # Regtest genesis
    reg_hdr = make_header(
        1,
        'b9594f964ad5d42bd99edbfaaeeec900cd0f7563a14d90982cf6675df98d7863',
        1388590627, 0x207fffff, 2,
    )
    assert MarscoinRegtest.genesis_block(reg_hdr + b'\x00') == reg_hdr + b'\x00'


# ---------------------------------------------------------------------------
# Base58 + Bech32m P2WPQH address decoding
# ---------------------------------------------------------------------------

def test_marscoin_mainnet_base58_verbytes():
    h160 = bytes.fromhex('12' * 20)

    # Mainnet P2PKH prefix is 50 (0x32) -> 'M...'
    p2pkh_addr = Base58.encode_check(b'\x32' + h160)
    assert p2pkh_addr.startswith('M')
    assert Marscoin.pay_to_address_script(p2pkh_addr) == ScriptPubKey.P2PKH_script(h160)

    # Mainnet P2SH prefix is 5 (0x05) -> '3...'
    p2sh_addr = Base58.encode_check(b'\x05' + h160)
    assert p2sh_addr.startswith('3')
    assert Marscoin.pay_to_address_script(p2sh_addr) == ScriptPubKey.P2SH_script(h160)

    # Litecoin 0x30 ('L...') must NOT decode as a Marscoin address
    ltc_addr = Base58.encode_check(b'\x30' + h160)
    with pytest.raises(CoinError):
        Marscoin.pay_to_address_script(ltc_addr)

    # WIF uses 0xb2 (178)
    wif = Marscoin.privkey_WIF(b'\x01' * 32, compressed=True)
    raw_wif = Base58.decode_check(wif)
    assert raw_wif[0] == 0xb2


def test_p2wpqh_address_scripts_and_validation():
    alg_id = b'\x01'
    pk = bytes(range(32))
    prog = hashlib.sha256(alg_id + pk).digest()
    expected_script = bytes([OpCodes.OP_2, 0x20]) + prog
    assert ScriptPubKey.P2WPQH_script(prog) == expected_script

    with pytest.raises(ScriptError):
        ScriptPubKey.P2WPQH_script(b'\x00' * 20)

    # Mainnet mars1z...
    mars_pq = encode_segwit_address('mars', 2, prog)
    assert mars_pq.startswith('mars1z')
    assert Marscoin.pay_to_address_script(mars_pq) == expected_script
    assert Marscoin.address_to_hashX(mars_pq) == sha256(expected_script)[:11]
    assert Marscoin.address_to_hashX(mars_pq) == hashlib.sha256(expected_script).digest()[:11]
    assert Marscoin.pay_to_address_script(mars_pq.upper()) == expected_script

    # Marsqnet mqt1z...
    mqt_pq = encode_segwit_address('mqt', 2, prog)
    assert mqt_pq.startswith('mqt1z')
    assert MarscoinMarsqnet.pay_to_address_script(mqt_pq) == expected_script

    # Cross-network HRP must fail
    with pytest.raises((CoinError, Base58Error)):
        Marscoin.pay_to_address_script(mqt_pq)
    with pytest.raises((CoinError, Base58Error)):
        MarscoinMarsqnet.pay_to_address_script(mars_pq)

    # Witness v2 encoded with legacy Bech32 (spec=1) instead of Bech32m must fail
    bad_bech32_v2 = bech32_encode('mars', [2] + convertbits(prog, 8, 5), spec=1)
    with pytest.raises(CoinError):
        Marscoin.pay_to_address_script(bad_bech32_v2)

    # Witness v2 with non-32-byte program length must fail on Marscoin
    bad_len_v2 = encode_segwit_address('mars', 2, b'\xab' * 20)
    with pytest.raises(CoinError):
        Marscoin.pay_to_address_script(bad_len_v2)

    # Witness v0 P2WPKH and P2WSH still work
    mars_v0_20 = encode_segwit_address('mars', 0, b'\xcd' * 20)
    assert Marscoin.pay_to_address_script(mars_v0_20) == ScriptPubKey.P2WPKH_script(b'\xcd' * 20)
    mars_v0_32 = encode_segwit_address('mars', 0, b'\xef' * 32)
    assert Marscoin.pay_to_address_script(mars_v0_32) == ScriptPubKey.P2WSH_script(b'\xef' * 32)


# ---------------------------------------------------------------------------
# ~8 KB SLH-DSA-SHA2-128s SegWit tx deserialization & exact BIP-141 vsize
# ---------------------------------------------------------------------------

def test_slhdsa_p2wpqh_tx_deserialization_and_exact_vsize():
    sig_128s = b'\x5a' * 7856
    pubkey_33 = b'\x01' + b'\xa5' * 32
    dest_script = ScriptPubKey.P2WPQH_script(b'\x44' * 32)
    change_script = ScriptPubKey.P2WPQH_script(b'\x55' * 32)

    raw_tx, base_tx = _build_tx(
        inputs=[(b'\x99' * 32, 0, b'', 0xfffffffd)],
        outputs=[(100_000_000, dest_script), (49_990_000, change_script)],
        witness=[[sig_128s, pubkey_33]],
    )
    assert len(raw_tx) > 8000

    deser = Marscoin.DESERIALIZER(raw_tx)
    tx, vsize = deser.read_tx_and_vsize()
    assert deser.cursor == len(raw_tx)
    assert len(tx.inputs) == 1
    assert len(tx.outputs) == 2
    assert tx.outputs[0].pk_script == dest_script
    assert len(tx.witness) == 1
    assert len(tx.witness[0][0]) == 7856
    assert len(tx.witness[0][1]) == 33

    # Exact BIP-141 virtual size: ceil((3 * base_size + total_size) / 4)
    expected_vsize = (3 * len(base_tx) + len(raw_tx) + 3) // 4
    assert vsize == expected_vsize
    assert 2050 < vsize < 2150

    # Verify txid matches double_sha256(non-witness serialization)
    _, tx_hash = Marscoin.DESERIALIZER(raw_tx).read_tx_and_hash()
    assert tx_hash == double_sha256(base_tx)

    # Verify block transaction stream decoding with coinbase + PQ tx
    coinbase_raw, _ = _build_tx(
        inputs=[(b'\x00' * 32, 0xffffffff, b'\x03\x01\x00\x00', 0xffffffff)],
        outputs=[(50_0000_0000, dest_script)],
        witness=None,
    )
    tx_block_bytes = pack_varint(2) + coinbase_raw + raw_tx
    txs = Marscoin.DESERIALIZER(tx_block_bytes).read_tx_block()
    assert len(txs) == 2
    assert txs[1][1] == double_sha256(base_tx)


# ---------------------------------------------------------------------------
# MRC v1 script detection and MarscoinDaemon.broadcast_transaction allowlist
# ---------------------------------------------------------------------------

def test_is_mrc_v1_script():
    valid = _make_mrc_v1_script()
    assert len(valid) == MRC_V1_SCRIPT_LEN
    assert is_mrc_v1_script(valid) is True

    # Wrong magic
    assert is_mrc_v1_script(valid[:3] + b'MRC\x02' + valid[7:]) is False
    assert is_mrc_v1_script(valid[:3] + b'MRR\x01' + valid[7:]) is False
    # Wrong lengths
    assert is_mrc_v1_script(valid[:-1]) is False
    assert is_mrc_v1_script(valid + b'\x00') is False
    # Wrong opcode prefix
    assert is_mrc_v1_script(b'\x00' + valid[1:]) is False
    assert is_mrc_v1_script(b'\x6a\x4d' + valid[2:]) is False


def test_mrc_v1_burn_amount_allowlist():
    deser = Marscoin.DESERIALIZER
    mrc_script = _make_mrc_v1_script()
    pq_change = ScriptPubKey.P2WPQH_script(b'\x77' * 32)
    dummy_in = [(b'\xaa' * 32, 0, b'', 0xffffffff)]

    # Regular tx -> None
    normal_tx, _ = _build_tx(dummy_in, [(50_000_000, pq_change)])
    assert mrc_v1_burn_amount_sats(normal_tx.hex(), deser) is None

    # 0-value OP_RETURN -> None
    zero_opret, _ = _build_tx(dummy_in, [(0, b'\x6a\x04test'), (50_000_000, pq_change)])
    assert mrc_v1_burn_amount_sats(zero_opret.hex(), deser) is None

    # Single 0.01 MARS MRC v1 burn -> 1_000_000
    mrc_tx, _ = _build_tx(
        dummy_in,
        [(1_000_000, mrc_script), (48_990_000, pq_change)],
        witness=[[b'\x5a' * 7856, b'\x01' + b'\x11' * 32]],
    )
    assert mrc_v1_burn_amount_sats(mrc_tx.hex(), deser) == 1_000_000

    # Two MRC v1 outputs (0.01 + 0.02 MARS) -> 3_000_000
    two_mrc_tx, _ = _build_tx(
        dummy_in,
        [(1_000_000, mrc_script), (2_000_000, _make_mrc_v1_script(aid=b'\x44' * 32)), (40_000_000, pq_change)],
    )
    assert mrc_v1_burn_amount_sats(two_mrc_tx.hex(), deser) == 3_000_000

    # Mixed MRC + non-MRC burn -> REFUSED (None)
    mixed_burn_tx, _ = _build_tx(
        dummy_in,
        [(1_000_000, mrc_script), (1_000_000, b'\x6a\x04junk')],
    )
    assert mrc_v1_burn_amount_sats(mixed_burn_tx.hex(), deser) is None

    # Non-MRC OP_RETURN with 0 value alongside MRC burn -> allowed for MRC amount only
    mrc_plus_zero, _ = _build_tx(
        dummy_in,
        [(1_000_000, mrc_script), (0, b'\x6a\x04note')],
    )
    assert mrc_v1_burn_amount_sats(mrc_plus_zero.hex(), deser) == 1_000_000

    # Burn exceeding 10 MARS cap -> REFUSED (None)
    over_cap_tx, _ = _build_tx(dummy_in, [(MAX_MRC_BURN_SATS + 1, mrc_script)])
    assert mrc_v1_burn_amount_sats(over_cap_tx.hex(), deser) is None

    # Exact 10 MARS cap -> allowed
    at_cap_tx, _ = _build_tx(dummy_in, [(MAX_MRC_BURN_SATS, mrc_script)])
    assert mrc_v1_burn_amount_sats(at_cap_tx.hex(), deser) == MAX_MRC_BURN_SATS

    # Trailing garbage or bad hex -> None
    assert mrc_v1_burn_amount_sats(mrc_tx.hex() + '00', deser) is None
    assert mrc_v1_burn_amount_sats('not-hex', deser) is None


def test_marscoin_daemon_broadcast_and_rpc_methods():
    async def run():
        d = MarscoinDaemon(Marscoin, 'http://u:p@127.0.0.1:9981/')
        d._send_single = AsyncMock(return_value='txid_ok')

        pq_change = ScriptPubKey.P2WPQH_script(b'\x77' * 32)
        dummy_in = [(b'\xaa' * 32, 0, b'', 0xffffffff)]

        # Normal tx uses 1-arg sendrawtransaction
        normal_hex = _build_tx(dummy_in, [(50_000_000, pq_change)])[0].hex()
        res = await d.broadcast_transaction(normal_hex)
        assert res == 'txid_ok'
        d._send_single.assert_awaited_with('sendrawtransaction', (normal_hex,))

        # MRC v1 tx raises maxburnamount strictly to the commitment burn
        mrc_hex = _build_tx(dummy_in, [(1_000_000, _make_mrc_v1_script()), (48_000_000, pq_change)])[0].hex()
        res = await d.broadcast_transaction(mrc_hex)
        assert res == 'txid_ok'
        d._send_single.assert_awaited_with(
            'sendrawtransaction', (mrc_hex, DEFAULT_MAX_RAW_TX_FEERATE, '0.01000000')
        )

        # Rescue & deployment RPC proxies
        d._send_single.return_value = {'found': True}
        aid = 'ab' * 32
        assert await d.getrescuecommitment(aid) == {'found': True}
        d._send_single.assert_awaited_with('getrescuecommitment', (aid,))

        d._send_single.return_value = {'deployments': {'pqwitness': {'active': True}}}
        assert await d.getdeploymentinfo() == {'deployments': {'pqwitness': {'active': True}}}
        d._send_single.assert_awaited_with('getdeploymentinfo')

    asyncio.run(run())


# ---------------------------------------------------------------------------
# MarscoinAuxPoWElectrumX session RPCs
# ---------------------------------------------------------------------------

def test_assert_aid_hex():
    assert assert_aid_hex('AB' * 32) == 'ab' * 32
    for bad in ('', 'ab' * 31, 'ab' * 33, 'zz' * 32, 'ab' * 31 + ' a', 12345, None):
        with pytest.raises(RPCError):
            assert_aid_hex(bad)


def test_marscoin_session_pq_handlers_and_caching():
    async def run():
        sess = MarscoinAuxPoWElectrumX.__new__(MarscoinAuxPoWElectrumX)
        sess.protocol_tuple = (1, 4, 2)
        sess.cost = 0.0
        sess.bump_cost = lambda c: setattr(sess, 'cost', sess.cost + c)
        sess.session_mgr = SimpleNamespace(bp=SimpleNamespace(tip=b'\x01' * 32))
        sess.daemon_request = AsyncMock()

        # Verify request handlers include PQ/rescue methods
        sess.set_request_handlers((1, 4, 2))
        assert 'blockchain.deployment.info' in sess.request_handlers
        assert 'blockchain.rescue.get_commitment' in sess.request_handlers

        # deployment_info caches per tip
        sess.daemon_request.return_value = {'deployments': {'pqwitness': {'height': 3642000}}}
        r1 = await sess.deployment_info()
        r2 = await sess.deployment_info()
        assert r1 == r2
        assert sess.daemon_request.await_count == 1

        # Tip advance invalidates cache
        sess.session_mgr.bp.tip = b'\x02' * 32
        sess.daemon_request.return_value = {'deployments': {'pqwitness': {'height': 3642000, 'active': True}}}
        r3 = await sess.deployment_info()
        assert r3['deployments']['pqwitness']['active'] is True
        assert sess.daemon_request.await_count == 2

        # rescue_get_commitment validates & normalizes AID
        sess.daemon_request.return_value = {'aid': 'cd' * 32, 'found': True}
        res = await sess.rescue_get_commitment('CD' * 32)
        assert res['found'] is True
        sess.daemon_request.assert_awaited_with('getrescuecommitment', 'cd' * 32)

        with pytest.raises(RPCError):
            await sess.rescue_get_commitment('not-a-valid-aid')

    asyncio.run(run())
