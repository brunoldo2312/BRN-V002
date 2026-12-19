import sqlite3
import tempfile
import unittest
from pathlib import Path

from db import Database
from offramp_manager import OfframpManager


BUYER = "brn1buyer"
TREASURY = "brn1treasury"
TXID = "a" * 64
PREVIOUS_TXID = "b" * 64


class FakeSender:
    network = "testnet"

    def get_address(self):
        return "tb1treasury"


class FakeDB:
    def __init__(self, payment_tx, previous_tx, confirmations=2):
        self.orders = {}
        self.txs = {
            TXID: (payment_tx, 10),
            PREVIOUS_TXID: (previous_tx, 1),
        }
        self.tip = 10 + confirmations - 1

    def get_l2_escrow_by_id(self, escrow_id):
        return self.orders.get(escrow_id)

    def get_l2_escrows(self, status=None):
        rows = list(self.orders.values())
        return [r for r in rows if r.get("status") == status] if status else rows

    def save_l2_escrow(self, order):
        self.orders[order["escrow_id"]] = dict(order)

    def get_tx_by_txid(self, txid):
        return self.txs.get(txid, (None, None))

    def height(self):
        return self.tip


def payment_tx(outputs=None):
    return {
        "txid": TXID,
        "inputs": [{"txid": PREVIOUS_TXID, "vout": 0}],
        "outputs": outputs or [{"address": TREASURY, "amount": 1000}],
    }


def previous_tx():
    return {"outputs": [{"address": BUYER, "amount": 1500}]}


def pending_order():
    return {
        "escrow_id": "off_test",
        "direction": "BRN_TO_BTC",
        "buyer": BUYER,
        "brn_amount_sats": 1000,
        "brn_txid": TXID,
        "status": "BRN_PENDING",
    }


class OfframpConfirmationTests(unittest.TestCase):
    def setUp(self):
        self.db = FakeDB(payment_tx(), previous_tx(), confirmations=1)
        self.db.save_l2_escrow(pending_order())
        self.manager = OfframpManager(
            self.db, object(), FakeSender(),
            rate_brn_per_btc=10000, fee_pct=2,
            min_brn_sats=1, max_brn_sats=1000000,
            treasury_brn=TREASURY, min_brn_confirmations=2,
        )

    def test_waits_until_minimum_confirmations(self):
        order = self.db.get_l2_escrow_by_id("off_test")
        self.manager._confirm_brn_payment(order)
        self.assertEqual(order["status"], "BRN_PENDING")

        self.db.tip += 1
        self.manager._confirm_brn_payment(order)
        self.assertEqual(
            self.db.get_l2_escrow_by_id("off_test")["status"], "BRN_LOCKED"
        )

    def test_rejects_payment_not_funded_by_buyer(self):
        self.db.txs[PREVIOUS_TXID] = (
            {"outputs": [{"address": "brn1someone-else", "amount": 1500}]},
            1,
        )
        self.manager._confirm_brn_payment(
            self.db.get_l2_escrow_by_id("off_test")
        )
        self.assertEqual(
            self.db.get_l2_escrow_by_id("off_test")["status"], "FAILED"
        )

    def test_rejects_wrong_treasury_amount(self):
        self.db.txs[TXID] = (
            payment_tx([{"address": TREASURY, "amount": 1001}]), 10
        )
        self.db.tip += 1
        self.manager._confirm_brn_payment(
            self.db.get_l2_escrow_by_id("off_test")
        )
        self.assertEqual(
            self.db.get_l2_escrow_by_id("off_test")["status"], "FAILED"
        )


class EscrowPersistenceTests(unittest.TestCase):
    def test_offramp_fields_survive_database_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            Database._instance = None
            db = Database(str(Path(tmp) / "bridge.db"))
            order = {
                "escrow_id": "off_test",
                "direction": "BRN_TO_BTC",
                "buyer": BUYER,
                "status": "BRN_PENDING",
                "btc_dest": "tb1destination",
                "brn_txid": TXID,
                "brn_amount_sats": 1000,
                "btc_expected_sats": 980,
            }
            db.save_l2_escrow(order)
            saved = db.get_l2_escrow_by_id("off_test")
            self.assertEqual(saved["direction"], "BRN_TO_BTC")
            self.assertEqual(saved["btc_dest"], "tb1destination")
            self.assertEqual(saved["brn_txid"], TXID)
            self.assertEqual(saved["brn_amount_sats"], 1000)
            self.assertEqual(saved["btc_expected_sats"], 980)
            Database._instance = None

    def test_existing_l2_table_is_migrated(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "legacy.db"
            with sqlite3.connect(path) as conn:
                conn.execute("""
                    CREATE TABLE l2_escrows (
                        escrow_id TEXT PRIMARY KEY,
                        creator TEXT NOT NULL DEFAULT '',
                        buyer TEXT NOT NULL DEFAULT '',
                        status TEXT NOT NULL DEFAULT 'OPEN',
                        btc_address TEXT NOT NULL DEFAULT '',
                        btc_txid TEXT NOT NULL DEFAULT '',
                        btc_amount_sats INTEGER NOT NULL DEFAULT 0,
                        brn_amount_sats INTEGER NOT NULL DEFAULT 0,
                        created_at INTEGER NOT NULL DEFAULT 0,
                        expires_at INTEGER NOT NULL DEFAULT 0,
                        l2_hash TEXT NOT NULL DEFAULT ''
                    )
                """)

            Database._instance = None
            db = Database(str(path))
            db.save_l2_escrow({
                "escrow_id": "off_legacy",
                "direction": "BRN_TO_BTC",
                "status": "OPEN",
                "brn_txid": TXID,
            })
            saved = db.get_l2_escrow_by_id("off_legacy")
            self.assertEqual(saved["direction"], "BRN_TO_BTC")
            self.assertEqual(saved["brn_txid"], TXID)
            Database._instance = None


if __name__ == "__main__":
    unittest.main()
