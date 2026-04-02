#!/usr/bin/env python3
"""
Stealth Addresses Plugin — Core Logic (JS Bridge)

Uses stealth.js via Node.js subprocess for all crypto operations.
Compatible with 00 Protocol (0penw0rld.com/stealth.html)
BIP352 key derivation: m/352'/145'/0'/0'/0 (spend), m/352'/145'/0'/1'/0 (scan)
"""

import json
import os
import subprocess
import threading
import time
from typing import Optional, List

from electroncash.plugins import BasePlugin, hook
from electroncash.util import PrintError


class StealthPlugin(BasePlugin):
    """
    Stealth Addresses Plugin for Electron Cash.
    All crypto is delegated to stealth.js via Node.js.
    """

    def __init__(self, parent, config, name):
        super().__init__(parent, config, name)
        self.stealth_data = {}    # wallet_id -> { keys, utxos }
        self.lock = threading.Lock()
        self._nostr_running = False
        self._node_path = self._find_node()

    def _find_node(self):
        """Find Node.js binary."""
        for p in ['node', '/usr/bin/node', '/usr/local/bin/node']:
            try:
                r = subprocess.run([p, '--version'], capture_output=True, text=True, timeout=5)
                if r.returncode == 0:
                    self.print_error(f'Found Node.js: {p} ({r.stdout.strip()})')
                    return p
            except Exception:
                continue
        self.print_error('Node.js not found! Stealth plugin requires Node.js 18+')
        return None

    def _stealth_js_path(self):
        """Get path to stealth.js script."""
        return os.path.join(os.path.dirname(__file__), 'scripts', 'stealth.js')

    def _call_js(self, action: str, params: dict) -> dict:
        """Call stealth.js with an action and params, return result."""
        if not self._node_path:
            return {'error': 'Node.js not available'}

        js_path = self._stealth_js_path()
        if not os.path.exists(js_path):
            return {'error': f'stealth.js not found at {js_path}'}

        try:
            input_json = json.dumps({'action': action, 'params': params})
            result = subprocess.run(
                [self._node_path, js_path],
                input=input_json,
                capture_output=True,
                text=True,
                timeout=300,
            )
            if result.returncode != 0:
                return {'error': f'stealth.js error: {result.stderr}'}
            return json.loads(result.stdout)
        except subprocess.TimeoutExpired:
            return {'error': 'stealth.js timeout'}
        except json.JSONDecodeError:
            return {'error': f'Invalid JSON from stealth.js: {result.stdout[:200]}'}
        except Exception as e:
            return {'error': str(e)}

    def fullname(self):
        return 'Stealth Addresses'

    def description(self):
        return 'ECDH beaconless stealth addresses (BIP352, 00 Protocol compatible)'

    @hook
    def load_wallet(self, wallet, window=None):
        """Derive stealth keys when a wallet is loaded."""
        wallet_id = id(wallet)
        try:
            ks = wallet.get_keystore()

            # Check if BIP32 (seed phrase)
            from electroncash import keystore
            self.print_error(f'Wallet {wallet_id}: keystore type = {type(ks).__name__}')

            if isinstance(ks, keystore.BIP32_KeyStore):
                # BIP352 requires derivation from MASTER SEED, not account xprv
                # EC's get_master_private_key() returns m/44'/145'/0' (account level)
                # We need the RAW SEED to derive m/352'/145'/0'/...
                result = None

                # Strategy 1: Get seed phrase directly (best — gives us BIP39 master key)
                seed = None
                for pwd in [None, '']:
                    try:
                        seed = ks.get_seed(pwd)
                        if seed:
                            break
                    except Exception:
                        pass

                if seed:
                    self.print_error(f'  Got seed phrase, deriving BIP352 keys via JS...')
                    result = self._call_js('derive_keys_from_seed', {
                        'seed': seed,
                    })
                else:
                    # Strategy 2: Fallback to account xprv (derives from m/44'/145'/0'/2'/x — old path)
                    self.print_error(f'  No seed available, falling back to account-level derivation')
                    xprv = None
                    for pwd in [None, '']:
                        try:
                            xprv = ks.get_master_private_key(pwd)
                            if xprv:
                                break
                        except Exception as e:
                            self.print_error(f'  get_master_private_key({pwd!r}) failed: {e}')

                    if not xprv:
                        xprv = getattr(ks, 'xprv', None)

                    if not xprv:
                        self.print_error(f'Wallet {wallet_id}: cannot access seed or xprv')
                        return

                    self.print_error(f'  Got xprv (account level): {xprv[:20]}...')
                    try:
                        from electroncash.bitcoin import deserialize_xprv
                        result_tuple = deserialize_xprv(xprv)
                        if len(result_tuple) == 6:
                            xtype, depth, fingerprint, child_number, chain_bytes, priv_bytes = result_tuple
                        else:
                            self.print_error(f'  Unexpected tuple length: {len(result_tuple)}')
                            return
                        # Strip leading 0x00 byte from private key
                        if isinstance(priv_bytes, (bytes, bytearray)) and len(priv_bytes) == 33 and priv_bytes[0] == 0:
                            priv_bytes = priv_bytes[1:]
                        priv_hex = priv_bytes.hex() if isinstance(priv_bytes, (bytes, bytearray)) else priv_bytes
                        chain_hex = chain_bytes.hex() if isinstance(chain_bytes, (bytes, bytearray)) else chain_bytes

                        self.print_error(f'  WARNING: Using account-level derivation (m/44\'/145\'/0\'/2\'/x)')
                        self.print_error(f'  This produces a DIFFERENT paycode than BIP352 master derivation')
                        result = self._call_js('derive_keys_from_account', {
                            'acctPrivHex': priv_hex,
                            'acctChainHex': chain_hex,
                        })
                    except Exception as e:
                        self.print_error(f'  deserialize_xprv error: {e}')
                        import traceback
                        self.print_error(traceback.format_exc())
                        return

            elif hasattr(ks, 'get_private_key'):
                self.print_error(f'Wallet {wallet_id}: imported key, trying SHA256 fallback')
                return
            else:
                self.print_error(f'Wallet {wallet_id}: unsupported keystore type: {type(ks).__name__}')
                return

            if 'error' in result:
                self.print_error(f'Wallet {wallet_id}: stealth error: {result["error"]}')
                return

            with self.lock:
                self.stealth_data[wallet_id] = {
                    'keys': result,
                    'utxos': self._load_utxos(wallet),
                }

            self.print_error(f'Wallet {wallet_id}: stealth keys derived')
            self.print_error(f'  Paycode: {result.get("paycode", "?")[:40]}...')

            # Start Nostr DM listener for real-time stealth notifications
            try:
                self.start_nostr_listener(wallet)
            except Exception as e2:
                self.print_error(f'Nostr listener start error: {e2}')

        except Exception as e:
            self.print_error(f'Wallet {wallet_id}: stealth init error: {e}')

    @hook
    def close_wallet(self, wallet):
        """Clean up when wallet closes."""
        self.stop_nostr_listener()
        with self.lock:
            self.stealth_data.pop(id(wallet), None)

    @hook
    def spendable_coin_filter(self, window, coins):
        """Exclude stealth UTXOs from normal coin selection."""
        data = self.stealth_data.get(id(window.wallet))
        if not data or not data.get('utxos'):
            return
        stealth_addrs = {u['addr'] for u in data['utxos']}
        coins[:] = [c for c in coins if c.get('address') not in stealth_addrs]

    def get_paycode(self, wallet) -> Optional[str]:
        """Get stealth paycode."""
        data = self.stealth_data.get(id(wallet))
        if data and data.get('keys'):
            return data['keys'].get('paycode')
        return None

    def get_stealth_balance(self, wallet) -> int:
        """Get total stealth balance in satoshis."""
        data = self.stealth_data.get(id(wallet))
        if not data:
            return 0
        return sum(u.get('value', 0) for u in data.get('utxos', []))

    def detect_payment(self, wallet, raw_tx_hex: str) -> list:
        """Detect stealth payments in a raw TX."""
        data = self.stealth_data.get(id(wallet))
        if not data or not data.get('keys'):
            return []
        keys = data['keys']
        return self._call_js('detect_payment', {
            'rawTxHex': raw_tx_hex,
            'scanPriv': keys['scanPriv'],
            'spendPub': keys['spendPub'],
        })

    def scan_blocks(self, wallet, from_height: int, to_height: int) -> int:
        """Scan blocks via indexer. Returns count of found UTXOs."""
        data = self.stealth_data.get(id(wallet))
        if not data or not data.get('keys'):
            self.print_error('scan_blocks: no stealth keys')
            return 0
        keys = data['keys']
        self.print_error(f'scan_blocks: scanning {from_height}-{to_height}...')
        try:
            candidates = self._call_js('scan_indexer', {
                'scanPriv': keys['scanPriv'],
                'spendPub': keys['spendPub'],
                'fromHeight': from_height,
                'toHeight': to_height,
                'indexerUrl': 'https://0penw0rld.com/api',
            })
        except Exception as e:
            self.print_error(f'scan_blocks JS error: {e}')
            return 0

        if isinstance(candidates, dict) and 'error' in candidates:
            self.print_error(f'scan_blocks error: {candidates["error"]}')
            return 0

        if not isinstance(candidates, list):
            self.print_error(f'scan_blocks: unexpected result type: {type(candidates)}')
            return 0

        self.print_error(f'scan_blocks: {len(candidates)} candidates from indexer')

        # Each candidate has: txid, vin, height, addr, pub, c
        # Verify each candidate has UTXOs on-chain via the wallet's network
        found = 0
        existing_utxos = data.get('utxos', [])
        existing_txids = {(u['txid'], u.get('vout', 0)) for u in existing_utxos}

        for cand in candidates:
            txid = cand.get('txid', '')
            addr = cand.get('addr', '')

            # Skip if already known
            if (txid, cand.get('vin', 0)) in existing_txids:
                continue

            # Verify the address has UTXOs on-chain
            try:
                from electroncash.address import Address
                addr_obj = Address.from_string(addr)
                sh = addr_obj.to_scripthash_hex()

                # Query via wallet's network
                network = wallet.network
                if network:
                    result = network.synchronous_get(('blockchain.scripthash.listunspent', [sh]))
                    if result and len(result) > 0:
                        for utxo in result:
                            new_utxo = {
                                'txid': utxo.get('tx_hash', txid),
                                'vout': utxo.get('tx_pos', 0),
                                'value': utxo.get('value', 0),
                                'height': utxo.get('height', cand.get('height', 0)),
                                'addr': addr,
                                'pub': cand.get('pub', ''),
                                'c': cand.get('c', ''),
                                'from': 'indexer-scan',
                            }
                            existing_utxos.append(new_utxo)
                            found += 1
                            self.print_error(f'  FOUND stealth UTXO: {txid[:16]}... {utxo.get("value",0)} sats')
                else:
                    # No network, just add as unverified
                    new_utxo = {
                        'txid': txid,
                        'vout': cand.get('vin', 0),
                        'value': 0,
                        'height': cand.get('height', 0),
                        'addr': addr,
                        'pub': cand.get('pub', ''),
                        'c': cand.get('c', ''),
                        'from': 'indexer-scan-unverified',
                    }
                    existing_utxos.append(new_utxo)
                    found += 1
            except Exception as e:
                self.print_error(f'  Verify error for {addr[:20]}: {e}')

        if found > 0:
            data['utxos'] = existing_utxos
            self._save_utxos(wallet)
            self.print_error(f'scan_blocks: saved {found} new stealth UTXOs')

        return found

    def send_stealth(self, wallet, paycode: str, amount_sats: int, window=None,
                     stealth_utxos=None, change_mode='normal') -> str:
        """
        Send a stealth payment.
        1. Derive one-time address via ECDH (stealth.js)
        2. Build + sign TX via EC's native TX builder
        3. Broadcast via EC's network

        stealth_utxos: list of stealth UTXOs to spend (coin control)
        change_mode: 'normal' (to wallet address) or 'stealth' (to self-stealth address)
        Returns txid.
        """
        from electroncash.address import Address

        self.print_error(f'send_stealth: START paycode={paycode[:30]}... amt={amount_sats} change_mode={change_mode}')

        data = self.stealth_data.get(id(wallet))
        if not data or not data.get('keys'):
            raise Exception('Stealth keys not available')
        keys = data['keys']
        self.print_error(f'send_stealth: keys OK, scanPub={keys["scanPub"][:20]}...')

        # Parse paycode
        code_hex = paycode.replace('stealth:', '')
        if len(code_hex) != 132:
            raise Exception(f'Invalid paycode length: {len(code_hex)}')

        recip_scan_pub = code_hex[:66]
        recip_spend_pub = code_hex[66:]
        self.print_error(f'send_stealth: recipScanPub={recip_scan_pub[:20]}... recipSpendPub={recip_spend_pub[:20]}...')

        # Get coins: either selected stealth UTXOs or wallet's spendable coins
        password = None  # TODO: handle encrypted wallets

        if stealth_utxos and len(stealth_utxos) > 0:
            # Coin control: use selected stealth UTXOs
            # We need to convert our stealth UTXOs to EC coin format
            coins = []
            for su in stealth_utxos:
                addr_str = su.get('addr', '')
                if not addr_str:
                    continue
                addr_obj = Address.from_string(addr_str)
                coin = {
                    'address': addr_obj,
                    'prevout_hash': su['txid'],
                    'prevout_n': su.get('vout', 0),
                    'value': su.get('value', 0),
                    'height': su.get('height', 0),
                    'coinbase': False,
                    'is_frozen_coin': False,
                }
                coins.append(coin)
            self.print_error(f'send_stealth: using {len(coins)} selected stealth UTXOs')
        else:
            coins = wallet.get_spendable_coins(None, self.config)

        if not coins:
            raise Exception('No spendable coins')

        total_in = sum(c.get('value', 0) for c in coins)
        self.print_error(f'send_stealth: {len(coins)} coins, total={total_in} sats, amount={amount_sats} sats')

        # Get the first coin for ECDH derivation
        first_coin = coins[0]
        first_addr = first_coin['address']
        prev_txid = first_coin['prevout_hash']
        prev_vout = first_coin['prevout_n']

        # For stealth UTXOs, the private key is derived from spend_priv + tweak c
        # We need to get the key differently
        if stealth_utxos and len(stealth_utxos) > 0:
            # Use the stealth UTXO's derived private key
            su = stealth_utxos[0]
            c_hex = su.get('c', '')
            if c_hex:
                # Derive sender priv from spend_priv + c
                spend_priv_int = int(keys['spendPriv'], 16)
                c_int = int(c_hex, 16)
                N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
                sender_priv_int = (spend_priv_int + c_int) % N
                sender_priv_hex = format(sender_priv_int, '064x')
            else:
                raise Exception('Stealth UTXO missing tweak (c)')
        else:
            # Normal UTXO: get private key from wallet
            from electroncash.bitcoin import deserialize_privkey
            privkeys = wallet.get_private_key(first_addr, password)
            if not privkeys:
                raise Exception('Cannot get private key')
            txin_type, privkey_bytes, compressed = deserialize_privkey(privkeys[0])
            sender_priv_hex = privkey_bytes.hex()

        # Build outpoint for ECDH
        prev_txid_le = bytes.fromhex(prev_txid)[::-1].hex()
        outpoint = prev_txid_le + prev_vout.to_bytes(4, 'little').hex()

        # Derive one-time stealth address
        result = self._call_js('derive_address', {
            'senderPriv': sender_priv_hex,
            'recipScanPub': recip_scan_pub,
            'recipSpendPub': recip_spend_pub,
            'outpoint': outpoint,
        })

        self.print_error(f'send_stealth: JS derive_address returned: {str(result)[:100]}')

        if isinstance(result, dict) and 'error' in result:
            raise Exception(f'Derivation error: {result["error"]}')

        stealth_addr_str = result.get('addr', '')
        if not stealth_addr_str:
            raise Exception('Derivation returned no address')

        self.print_error(f'send_stealth: stealth_addr={stealth_addr_str}')

        # Build outputs
        self.print_error(f'send_stealth: creating Address object...')
        stealth_addr = Address.from_string(stealth_addr_str)
        self.print_error(f'send_stealth: Address created OK')

        # Calculate fee estimate: ~150 bytes per input + 34 per output + 10 overhead, 2 sat/byte
        est_size = len(coins) * 150 + 2 * 34 + 10  # 2 outputs (payment + change)
        fee = est_size * 2  # 2 sat/byte

        change_amount = total_in - amount_sats - fee
        self.print_error(f'send_stealth: total_in={total_in} amount={amount_sats} fee={fee} change={change_amount}')

        # If change is negative, try single output (no change, rest is fee)
        if change_amount < 0:
            fee_no_change = (len(coins) * 150 + 1 * 34 + 10) * 2  # 1 output only
            if total_in >= amount_sats + fee_no_change:
                change_amount = 0
                fee = total_in - amount_sats
                self.print_error(f'send_stealth: no-change mode, fee={fee} sats')
            else:
                raise Exception(f'Insufficient funds: {total_in} sats < {amount_sats} + {fee_no_change} fee')

        outputs = [(0, stealth_addr, amount_sats)]  # TYPE_ADDRESS=0

        # Handle change
        if change_amount > 0 and change_amount >= 546:  # dust limit
            if change_mode == 'stealth':
                # Derive a self-stealth change address
                change_outpoint = prev_txid_le + (prev_vout + 1).to_bytes(4, 'little').hex()
                change_result = self._call_js('derive_address', {
                    'senderPriv': sender_priv_hex,
                    'recipScanPub': keys['scanPub'],
                    'recipSpendPub': keys['spendPub'],
                    'outpoint': change_outpoint,
                })
                if change_result and 'addr' in change_result:
                    change_addr = Address.from_string(change_result['addr'])
                    outputs.append((0, change_addr, change_amount))
                    self.print_error(f'send_stealth: self-stealth change → {change_result["addr"][:30]}... ({change_amount} sats)')

                    # Save the change stealth UTXO info for future scanning
                    # The scanner will find it, but we can pre-register it
                    change_utxo_info = {
                        'addr': change_result['addr'],
                        'pub': change_result.get('pub', ''),
                        'c': change_result.get('c', ''),
                        'from': 'self-stealth-change',
                    }
                    data.setdefault('pending_change', []).append(change_utxo_info)
                else:
                    # Fallback to normal change
                    change_addr_normal = wallet.get_unused_address() or first_addr
                    outputs.append((0, change_addr_normal, change_amount))
            else:
                # Normal change to wallet HD address
                change_addr_normal = wallet.get_unused_address() or first_addr
                outputs.append((0, change_addr_normal, change_amount))
            self.print_error(f'send_stealth: change={change_amount} sats, mode={change_mode}')
        else:
            # No change (or dust, absorbed into fee)
            fee = total_in - amount_sats
            self.print_error(f'send_stealth: no change, fee={fee} sats')

        # Build TX manually since we control all outputs (no EC auto-change)
        self.print_error(f'send_stealth: building TX with {len(coins)} inputs, {len(outputs)} outputs...')
        from electroncash.transaction import Transaction

        # Build inputs list for Transaction
        tx_inputs = []
        for ci, c in enumerate(coins):
            txin = {
                'prevout_hash': c['prevout_hash'],
                'prevout_n': c['prevout_n'],
                'value': c.get('value', 0),
                'address': c['address'],
                'type': 'p2pkh',
                'x_pubkeys': [],
                'pubkeys': [],
                'signatures': [None],
                'num_sig': 1,
                'sequence': 0xffffffff,
            }
            tx_inputs.append(txin)
            self.print_error(f'send_stealth: input[{ci}] prevout={c["prevout_hash"][:12]}:{c["prevout_n"]} val={c.get("value",0)}')

        # Build outputs list for Transaction
        tx_outputs = []
        for oi, (out_type, out_addr, out_amount) in enumerate(outputs):
            tx_outputs.append((out_type, out_addr, out_amount))
            self.print_error(f'send_stealth: output[{oi}] addr={str(out_addr)[:30]} val={out_amount}')

        self.print_error(f'send_stealth: calling Transaction.from_io...')
        try:
            tx = Transaction.from_io(tx_inputs, tx_outputs)
            self.print_error(f'send_stealth: Transaction created OK')
        except Exception as e:
            self.print_error(f'send_stealth: Transaction.from_io FAILED: {e}')
            raise

        # Sign: for stealth UTXOs we need to sign with the tweaked key
        self.print_error(f'send_stealth: signing TX...')
        try:
            if stealth_utxos and len(stealth_utxos) > 0:
                self._sign_stealth_tx(tx, wallet, stealth_utxos, keys, password)
            else:
                wallet.sign_transaction(tx, password)
            self.print_error(f'send_stealth: TX signed OK, size={len(tx.serialize()) // 2} bytes')
        except Exception as e:
            self.print_error(f'send_stealth: SIGNING FAILED: {e}')
            import traceback
            self.print_error(traceback.format_exc())
            raise

        # Broadcast
        self.print_error(f'send_stealth: broadcasting...')
        network = wallet.network
        if not network:
            raise Exception('No network connection')

        try:
            result = network.broadcast_transaction2(tx)
            self.print_error(f'send_stealth: broadcast OK, result={str(result)[:80]}')
        except Exception as e:
            self.print_error(f'send_stealth: BROADCAST FAILED: {e}')
            raise Exception(f'Broadcast failed: {e}')

        txid = tx.txid()
        self.print_error(f'send_stealth: BROADCAST SUCCESS txid={txid}')

        # Remove spent UTXOs from our list
        if stealth_utxos:
            spent_txids = {(su['txid'], su.get('vout', 0)) for su in stealth_utxos}
            data['utxos'] = [u for u in data.get('utxos', [])
                            if (u['txid'], u.get('vout', 0)) not in spent_txids]
            self._save_utxos(wallet)
            self.print_error(f'send_stealth: removed {len(spent_txids)} spent stealth UTXOs')

        # Send Nostr DM notification to recipient
        try:
            self.print_error(f'send_stealth: sending Nostr DM notification...')
            import secrets, hashlib
            eph_priv = secrets.token_hex(32)
            recip_scan_pub = paycode.replace('stealth:', '')[:66]
            recip_nostr_pub = recip_scan_pub[2:]  # x-only (remove 02/03 prefix)
            payload_json = json.dumps({'type': 'stealth', 'txid': txid})

            # Step 1: NIP-04 encrypt via JS
            nostr_result = self._call_stealth_js('nostr_notify', {
                'ephPriv': eph_priv,
                'recipNostrPub': recip_nostr_pub,
                'payload': payload_json,
            })
            if nostr_result and nostr_result.get('content'):
                # Step 2: Build NIP-01 event
                import time
                created_at = int(time.time())
                kind = 4
                eph_pub_xonly = nostr_result['ephPubXOnly']
                recip_pub_xonly = nostr_result['recipNostrPub']
                tags = [['p', recip_pub_xonly]]
                content = nostr_result['content']

                # Event ID = SHA256 of serialized event
                event_data = json.dumps([0, eph_pub_xonly, created_at, kind, tags, content],
                                       separators=(',', ':'), ensure_ascii=False)
                event_id = hashlib.sha256(event_data.encode()).hexdigest()

                # Step 3: Sign with ECDSA (most relays accept ECDSA for kind 4)
                from ecdsa import SigningKey, SECP256k1
                sk = SigningKey.from_string(bytes.fromhex(eph_priv), curve=SECP256k1)
                sig = sk.sign_digest(bytes.fromhex(event_id), sigencode=lambda r, s, order: r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))
                sig_hex = sig.hex()

                event = {
                    'id': event_id,
                    'pubkey': eph_pub_xonly,
                    'created_at': created_at,
                    'kind': kind,
                    'tags': tags,
                    'content': content,
                    'sig': sig_hex,
                }

                # Step 4: Publish to relays
                import websocket
                event_json = json.dumps(['EVENT', event])
                relays = ['wss://relay.damus.io', 'wss://nos.lol']
                for relay_url in relays:
                    try:
                        ws = websocket.create_connection(relay_url, timeout=5)
                        ws.send(event_json)
                        resp = ws.recv()
                        ws.close()
                        self.print_error(f'send_stealth: Nostr DM published to {relay_url}: {resp[:60]}')
                    except Exception as e2:
                        self.print_error(f'send_stealth: Nostr publish failed {relay_url}: {e2}')
        except Exception as e:
            self.print_error(f'send_stealth: Nostr DM failed (non-critical): {e}')

        # Emit UI refresh signal
        if hasattr(self, 'stealth_utxos_changed'):
            self.stealth_utxos_changed.emit()

        return txid

    def _sign_stealth_tx(self, tx, wallet, stealth_utxos, keys, password):
        """Sign a TX that spends stealth UTXOs using tweaked private keys."""
        from electroncash.bitcoin import public_key_from_private_key
        N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

        spend_priv_int = int(keys['spendPriv'], 16)

        # Build keypairs dict for tx.sign()
        keypairs = {}
        for su in stealth_utxos:
            c_hex = su.get('c', '')
            if not c_hex:
                raise Exception(f'Stealth UTXO {su["txid"][:12]} missing tweak')
            c_int = int(c_hex, 16)
            tweaked_priv_int = (spend_priv_int + c_int) % N
            tweaked_priv_bytes = tweaked_priv_int.to_bytes(32, 'big')
            pubkey_hex = public_key_from_private_key(tweaked_priv_bytes, True)
            keypairs[pubkey_hex] = (tweaked_priv_bytes, True)  # (privkey_bytes, compressed)

        # Set pubkeys on each input so tx.sign() can match them
        for i, txin in enumerate(tx.inputs()):
            matching = [su for su in stealth_utxos
                       if su['txid'] == txin['prevout_hash'] and su.get('vout', 0) == txin['prevout_n']]
            if not matching:
                continue
            su = matching[0]
            c_int = int(su['c'], 16)
            tweaked_priv_int = (spend_priv_int + c_int) % N
            tweaked_priv_bytes = tweaked_priv_int.to_bytes(32, 'big')
            pubkey_hex = public_key_from_private_key(tweaked_priv_bytes, True)
            txin['pubkeys'] = [pubkey_hex]
            txin['x_pubkeys'] = [pubkey_hex]
            txin['signatures'] = [None]
            txin['num_sig'] = 1

        tx.sign(keypairs)

    @staticmethod
    def _txin_type_guess(utxo):
        """Guess txin type from address format."""
        addr = utxo.get('addr', '')
        if addr.startswith('bitcoincash:p') or ':p' in addr:
            return 'p2sh'
        return 'p2pkh'

    def _utxo_file(self, wallet) -> str:
        return wallet.storage.path + '.stealth_utxos'

    def _save_utxos(self, wallet):
        data = self.stealth_data.get(id(wallet))
        if not data:
            return
        try:
            with open(self._utxo_file(wallet), 'w') as f:
                json.dump(data.get('utxos', []), f)
        except Exception as e:
            self.print_error(f'Save UTXOs error: {e}')

    def _load_utxos(self, wallet) -> list:
        path = self._utxo_file(wallet)
        if not os.path.exists(path):
            return []
        try:
            with open(path) as f:
                return json.load(f)
        except Exception:
            return []

    # ── Nostr DM Listener ──────────────────────────────
    def start_nostr_listener(self, wallet):
        """Start listening for stealth payment Nostr DMs."""
        data = self.stealth_data.get(id(wallet))
        if not data or not data.get('keys'):
            return

        nostr_pub = data['keys'].get('scanPub', '')
        if not nostr_pub or len(nostr_pub) < 66:
            return

        # x-only pubkey for Nostr (32 bytes = 64 hex, strip 02/03 prefix)
        x_only = nostr_pub[2:] if len(nostr_pub) == 66 else nostr_pub

        self._nostr_running = True
        # One thread per relay for parallel listening
        RELAYS = ['wss://relay.damus.io', 'wss://nos.lol']
        for relay_url in RELAYS:
            t = threading.Thread(target=self._nostr_loop, args=(wallet, x_only, relay_url), daemon=True)
            t.start()
        self.print_error(f'Nostr DM listener started for {x_only[:16]}... on {len(RELAYS)} relays')

    def stop_nostr_listener(self):
        self._nostr_running = False

    def _nostr_loop(self, wallet, x_only_pub, relay_url=None):
        """Connect to a single Nostr relay and listen for kind 4 DMs."""
        import websocket
        import ssl

        RELAYS = [
            'wss://relay.damus.io',
            'wss://nos.lol',
        ]

        # If called with a specific relay, only use that one
        relay_list = [relay_url] if relay_url else RELAYS

        while self._nostr_running:
            for url in relay_list:
                if not self._nostr_running:
                    break
                try:
                    ws = websocket.create_connection(url, timeout=30,
                                                     sslopt={"cert_reqs": ssl.CERT_NONE})
                    sub = json.dumps(['REQ', 'stealth-dm', {
                        'kinds': [4],
                        '#p': [x_only_pub],
                        'since': int(time.time()) - 86400,
                    }])
                    ws.send(sub)
                    self.print_error(f'Nostr connected: {url} (sub: #p={x_only_pub[:16]}...)')

                    while self._nostr_running:
                        try:
                            raw = ws.recv()
                            if not raw:
                                continue
                            msg = json.loads(raw)
                            if msg[0] == 'EVENT' and len(msg) > 2:
                                self.print_error(f'Nostr EVENT received: kind={msg[2].get("kind")} from={msg[2].get("pubkey","")[:16]}...')
                                self._handle_nostr_event(wallet, msg[2])
                            elif msg[0] == 'EOSE':
                                self.print_error(f'Nostr EOSE on {url} — live listening')
                        except websocket.WebSocketTimeoutException:
                            continue
                        except Exception as e:
                            self.print_error(f'Nostr recv error: {e}')
                            break
                    ws.close()
                except Exception as e:
                    self.print_error(f'Nostr connect error ({url}): {e}')
                    time.sleep(5)

    def _handle_nostr_event(self, wallet, event):
        """Process incoming Nostr DM — check if it's a stealth notification."""
        try:
            data = self.stealth_data.get(id(wallet))
            if not data or not data.get('keys'):
                self.print_error(f'  _handle: no stealth data/keys for wallet')
                return

            content = event.get('content', '')
            sender_pub = event.get('pubkey', '')
            self.print_error(f'  _handle: trying decrypt from={sender_pub[:16]}... content_len={len(content)}')

            # Decrypt NIP-04
            result = self._call_js('nip04_decrypt', {
                'myPriv': data['keys']['scanPriv'],
                'senderPub': sender_pub,
                'content': content,
            })

            if not result or 'error' in result:
                err_msg = result.get('error', 'unknown') if result else 'null result'
                self.print_error(f'  _handle: decrypt failed: {str(err_msg)[:60]}')
                return

            plaintext = result.get('plaintext', '{}')
            self.print_error(f'  _handle: decrypted OK: {plaintext[:80]}...')

            payload = json.loads(plaintext)
            if payload.get('type') != 'stealth':
                self.print_error(f'  _handle: not stealth type: {payload.get("type")}')
                return

            txid = payload.get('txid', '')
            if not txid:
                self.print_error(f'  _handle: no txid in payload')
                return

            self.print_error(f'Nostr stealth DM received! txid={txid[:16]}...')

            # Fetch raw TX hex via EC's network (with retries for mempool TXs)
            raw_hex = None
            for attempt in range(5):
                try:
                    network = wallet.network
                    if network:
                        raw_hex = network.synchronous_get(('blockchain.transaction.get', [txid]))
                        if raw_hex:
                            self.print_error(f'  Nostr: got raw TX ({len(raw_hex)} chars) on attempt {attempt+1}')
                            break
                except Exception as net_err:
                    self.print_error(f'  Nostr: TX fetch attempt {attempt+1} failed: {net_err}')
                import time
                time.sleep(3)

            if not raw_hex:
                self.print_error(f'  Nostr: could not fetch TX {txid[:16]} after 5 attempts')
                return

            # Detect stealth UTXO via ECDH
            detect_result = self._call_js('detect_payment', {
                'rawTxHex': raw_hex,
                'scanPriv': data['keys']['scanPriv'],
                'spendPub': data['keys']['spendPub'],
            })

            self.print_error(f'  Nostr: detect result: {str(detect_result)[:100]}')

            self.print_error(f'  Nostr: detect_result type={type(detect_result).__name__} len={len(detect_result) if isinstance(detect_result, list) else "N/A"}')

            if detect_result and isinstance(detect_result, list) and len(detect_result) > 0:
                utxos = data.setdefault('utxos', [])
                added = 0
                for utxo in detect_result:
                    utxo['txid'] = txid
                    self.print_error(f'  Nostr: checking utxo txid={txid[:12]} vout={utxo.get("vout")} val={utxo.get("value")} existing={len(utxos)}')
                    is_dup = any(u.get('txid') == utxo.get('txid') and u.get('vout') == utxo.get('vout') for u in utxos)
                    self.print_error(f'  Nostr: is_dup={is_dup}')
                    if not is_dup:
                        utxos.append(utxo)
                        added += 1
                        self.print_error(f'  Nostr: ADDED stealth UTXO {txid[:16]} vout={utxo.get("vout")} {utxo.get("value",0)} sats')

                if added > 0:
                    try:
                        self._save_utxos(wallet)
                        self.print_error(f'  Nostr: saved {added} UTXOs, total now: {len(utxos)}')
                    except Exception as save_err:
                        self.print_error(f'  Nostr: SAVE ERROR: {save_err}')

                    # Trigger UI refresh via thread-safe Qt signal
                    try:
                        if hasattr(self, 'nostr_utxo_found'):
                            self.nostr_utxo_found.emit()
                            self.print_error(f'  Nostr: UI refresh signal emitted')
                        else:
                            self.print_error(f'  Nostr: no nostr_utxo_found signal available')
                    except Exception as ui_err:
                        self.print_error(f'  Nostr: UI refresh error: {ui_err}')
            else:
                self.print_error(f'  Nostr: no stealth UTXOs found in this TX')
        except Exception as e:
            self.print_error(f'Nostr event error: {e}')
