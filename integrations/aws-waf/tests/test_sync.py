"""The table and the WAF sync, end to end through POSTs and sweeps, with fakes."""

import unittest

from fakes import ClientError
from helpers import DAY, NOW, V4, Rig, app, indicator, ts


class Lured(unittest.TestCase):
    def test_lured_mode_blocks_only_lured(self):
        rig = Rig()
        rig.push(indicator("192.0.2.1", 1, lure=("credential",)), indicator("192.0.2.2", 2, lure=("seep",)),
                 indicator("192.0.2.3", 3, lure=()), indicator("2001:db8::3", 4, lure=()),
                 indicator("2001:db8::4", 5, lure=("credential", "seep")))
        self.assertEqual(rig.v4(), ["192.0.2.1/32", "192.0.2.2/32"])
        self.assertEqual(rig.v6(), ["2001:db8::4/128"])
        self.assertEqual(len(rig.keys()), 3)  # what is not lured is not stored

    def test_all_mode_blocks_every_address(self):
        rig = Rig(block="all")
        rig.push(indicator("192.0.2.1", 1, lure=("credential",)), indicator("192.0.2.3", 3, lure=()),
                 indicator("2001:db8::3", 4, lure=()))
        self.assertEqual(rig.v4(), ["192.0.2.1/32", "192.0.2.3/32"])
        self.assertEqual(rig.v6(), ["2001:db8::3/128"])

    def test_normalized_in_the_ip_sets(self):
        rig = Rig()
        rig.push(indicator("2001:DB8:0::1", 1), indicator("::ffff:198.51.100.4", 2, kind="ipv6-addr"))
        self.assertEqual(rig.v6(), ["2001:db8::1/128"])
        self.assertEqual(rig.v4(), ["198.51.100.4/32"])
        self.assertEqual(rig.waf.ip_sets[V4]["Description"], "fake")  # UpdateIPSet kept the description


class Deletes(unittest.TestCase):
    def setUp(self):
        self.rig = Rig()
        self.rig.push(indicator("192.0.2.1", 1, modified=ts(NOW - 100)), indicator("192.0.2.2", 2, modified=ts(NOW - 100)))
        self.assertEqual(self.rig.v4(), ["192.0.2.1/32", "192.0.2.2/32"])

    def newer(self, **kw):
        return indicator("192.0.2.1", 1, modified=ts(NOW - 50), **kw)

    def check_removed(self):
        self.assertEqual(self.rig.v4(), ["192.0.2.2/32"])
        self.assertEqual([k[0] for k in self.rig.keys()], ["192.0.2.2"])

    def test_revoked(self):
        self.rig.push(self.newer(revoked=True))  # what La Brea sends when the operator whitelists an address
        self.check_removed()

    def test_expired(self):
        self.rig.push(self.newer(until=NOW - 1))
        self.check_removed()

    def test_low_confidence(self):
        self.rig.push(self.newer(conf=40))
        self.check_removed()

    def test_no_lure(self):
        self.rig.push(self.newer(lure=()))
        self.check_removed()

    def test_an_older_version_changes_nothing(self):
        self.rig.push(indicator("192.0.2.1", 1, modified=ts(NOW - 200), revoked=True))
        self.assertEqual(self.rig.v4(), ["192.0.2.1/32", "192.0.2.2/32"])
        updates = self.rig.waf.updates
        self.rig.push(indicator("192.0.2.1", 1, modified=ts(NOW - 100)))  # the same version again
        self.assertEqual(self.rig.waf.updates, updates)

    def test_one_of_two_indicators_still_blocks(self):
        self.rig.push(indicator("192.0.2.1", 7))  # the same address, another indicator (another sensor)
        self.rig.push(self.newer(revoked=True))
        self.assertEqual(self.rig.v4(), ["192.0.2.1/32", "192.0.2.2/32"])


class PostLog(unittest.TestCase):
    def test_counts_what_each_indicator_did(self):
        """Each address indicator counts once: added, updated, removed, unchanged, or filtered with
        its reason (nothing was stored, so nothing was deleted)."""
        rig = Rig()
        old = ts(NOW - 100)
        rig.push(*(indicator(f"192.0.2.{n}", n, modified=old) for n in range(1, 5)))
        with self.assertLogs(app.log, "INFO") as logs:
            rig.push(
                indicator("192.0.2.1", 1, modified=old),  # the same version again
                indicator("192.0.2.2", 2, modified=ts(NOW - 200)),  # older than the stored version
                indicator("192.0.2.3", 3, modified=ts(NOW - 50), conf=90),  # a newer version
                indicator("192.0.2.4", 4, modified=ts(NOW - 50), revoked=True),  # deletes the stored version
                indicator("192.0.2.5", 5),
                indicator("192.0.2.6", 6, lure=()),
                indicator("192.0.2.7", 7, revoked=True),
                indicator("192.0.2.8", 8, conf=40),
                indicator("192.0.2.9", 9, conf=None),
                indicator("192.0.2.10", 10, until=NOW - 1),
                indicator("192.0.2.11", 11, lure=()),
                {"type": "identity", "spec_version": "2.1", "id": "identity--00000000-0000-4000-8000-000000000001"},
            )
        line = next(m for m in logs.output if "POST:" in m)
        self.assertIn("POST: 12 objects, 11 address indicators: 1 added, 1 updated, 1 removed, 2 unchanged, "
                      "6 filtered (1 expired, 1 low confidence, 1 no confidence, 2 no lure, 1 revoked); 0 failed", line)
        self.assertEqual(rig.v4(), ["192.0.2.1/32", "192.0.2.2/32", "192.0.2.3/32", "192.0.2.5/32"])

    def test_no_reasons_when_nothing_is_filtered(self):
        rig = Rig()
        with self.assertLogs(app.log, "INFO") as logs:
            rig.push(indicator("192.0.2.1", 1))
        self.assertIn("1 address indicators: 1 added, 0 updated, 0 removed, 0 unchanged, 0 filtered; 0 failed",
                      next(m for m in logs.output if "POST:" in m))


class Sync(unittest.TestCase):
    def test_allow_list_never_blocked(self):
        rig = Rig(allow=app.parse_allow("192.0.2.0/24,2001:db8::/64"))
        rig.push(indicator("192.0.2.1", 1), indicator("198.51.100.1", 2), indicator("2001:db8::1", 3),
                 indicator("2001:db8:1::1", 4))
        self.assertEqual(rig.v4(), ["198.51.100.1/32"])
        self.assertEqual(rig.v6(), ["2001:db8:1::1/128"])
        self.assertEqual(len(rig.keys()), 4)  # kept: the allow list may change

    def test_cap_and_dropped_metric(self):
        rig = Rig(max_addresses=2)
        rig.push(indicator("192.0.2.1", 1, conf=60), indicator("192.0.2.2", 2, conf=85, until=NOW + DAY),
                 indicator("192.0.2.3", 3, conf=85, until=NOW + 2 * DAY), indicator("192.0.2.4", 4, conf=75),
                 indicator("2001:db8::1", 5))
        self.assertEqual(rig.v4(), ["192.0.2.2/32", "192.0.2.3/32"])
        self.assertEqual(rig.v6(), ["2001:db8::1/128"])
        m = rig.metric()
        self.assertEqual((m["DroppedByCap"], m["Blocked4"], m["Blocked6"], m["NamePrefix"]), (2, 2, 1, "labrea"))
        spec = m["_aws"]["CloudWatchMetrics"][0]
        self.assertEqual(spec["Namespace"], "LaBrea/WAF")
        self.assertEqual(spec["Dimensions"], [["NamePrefix"]])
        self.assertEqual({x["Name"] for x in spec["Metrics"]}, {"DroppedByCap", "Blocked4", "Blocked6", "SetFailures"})
        self.assertEqual(m["_aws"]["Timestamp"], NOW * 1000)

    def test_no_update_when_unchanged(self):
        rig = Rig()
        rig.push(indicator("192.0.2.1", 1), indicator("2001:db8::1", 2))
        self.assertEqual(rig.waf.updates, 2)
        rig.r.handle({"sweep": True})
        rig.r.handle({"sweep": True})
        self.assertEqual(rig.waf.updates, 2)
        rig.push(indicator("192.0.2.5", 3))
        self.assertEqual(rig.waf.updates, 3)  # only the IPv4 set changed

    def test_refresh_without_change_writes_no_ip_set(self):
        rig = Rig()
        rig.push(indicator("192.0.2.1", 1, modified=ts(NOW - 100), until=NOW + DAY))
        updates = rig.waf.updates
        rig.push(indicator("192.0.2.1", 1, modified=ts(NOW - 50), until=NOW + 9 * DAY))  # seen again
        self.assertEqual(rig.waf.updates, updates)
        self.assertEqual(rig.keys(), [("192.0.2.1", "indicator--00000000-0000-4000-8000-000000000001")])
        self.assertEqual(rig.ddb.items[rig.keys()[0]]["valid_until"]["N"], str(NOW + 9 * DAY))
        self.assertEqual(rig.ddb.items[rig.keys()[0]]["expires"]["N"], str(NOW + 10 * DAY))

    def test_sweep_removes_expired(self):
        rig = Rig()
        rig.push(indicator("192.0.2.1", 1, until=NOW + 60), indicator("192.0.2.2", 2, until=NOW + DAY),
                 indicator("2001:db8::1", 3, until=NOW + 60))
        self.assertEqual(len(rig.keys()), 3)
        rig.clock.t += 61
        out = rig.r.handle({"sweep": True})
        self.assertEqual(out, {"blocked4": 1, "blocked6": 0, "dropped": 0, "expired": 2})
        self.assertEqual(rig.v4(), ["192.0.2.2/32"])
        self.assertEqual(rig.v6(), [])
        self.assertEqual([k[0] for k in rig.keys()], ["192.0.2.2"])

    def test_no_address_indicator_no_sync(self):
        rig = Rig()
        scans = rig.ddb.scans
        rig.push({"type": "sighting", "spec_version": "2.1", "id": "sighting--00000000-0000-4000-8000-000000000001"},
                 indicator("example.com", 2, pattern="[domain-name:value = 'example.com']"))
        self.assertEqual(rig.ddb.scans, scans)

    def test_scan_reads_every_page(self):
        rig = Rig()  # the fake's pages hold 3 items
        rig.push(*[indicator(f"192.0.2.{i}", i) for i in range(1, 11)])
        self.assertEqual(len(rig.v4()), 10)

    def test_settings_change_applies_to_stored_records(self):
        rig = Rig(block="all")
        rig.push(indicator("192.0.2.1", 1, lure=()), indicator("192.0.2.2", 2))
        lured = Rig()
        lured.ddb.items = rig.ddb.items  # the same table after a stack update to BlockWhich=lured
        lured.r.handle({"sweep": True})
        self.assertEqual(lured.v4(), ["192.0.2.2/32"])


class Retries(unittest.TestCase):
    def test_lock_conflict_recomputes_from_a_fresh_scan(self):
        rig = Rig()
        rig.push(indicator("192.0.2.1", 1))
        late = indicator("192.0.2.9", 9)

        def other_writer(key):  # between our read and our write, another invocation stored an address
            rig.waf.before_update = None
            rig.r.store.apply(app.read_indicator(late, rig.cfg, NOW))

        rig.waf.before_update = other_writer
        rig.waf.conflicts = 1
        scans = rig.ddb.scans
        rig.push(indicator("192.0.2.2", 2))
        self.assertEqual(rig.v4(), ["192.0.2.1/32", "192.0.2.2/32", "192.0.2.9/32"])
        self.assertEqual(rig.ddb.scans, scans + 2)
        self.assertEqual(len(rig.sleeps), 1)

    def test_post_during_a_sweep_is_not_undone(self):
        """A POST that stores an address and syncs after the sweep scanned the table, but before
        the sweep writes, must not be undone by the sweep's older plan."""
        rig = Rig()
        rig.push(indicator("192.0.2.1", 1))

        def post_now():  # right after the sweep's scan
            rig.ddb.after_scan = None
            rig.push(indicator("192.0.2.2", 2))
            self.assertEqual(rig.v4(), ["192.0.2.1/32", "192.0.2.2/32"])

        rig.ddb.after_scan = post_now
        rig.r.handle({"sweep": True})
        self.assertEqual(rig.v4(), ["192.0.2.1/32", "192.0.2.2/32"])

    def test_revoke_during_a_sweep_is_not_undone(self):
        rig = Rig()
        rig.push(indicator("192.0.2.1", 1, modified=ts(NOW - 100)), indicator("192.0.2.2", 2))

        def revoke_now():
            rig.ddb.after_scan = None
            rig.push(indicator("192.0.2.1", 1, modified=ts(NOW - 50), revoked=True))  # whitelisted on La Brea
            self.assertEqual(rig.v4(), ["192.0.2.2/32"])

        rig.ddb.after_scan = revoke_now
        rig.r.handle({"sweep": True})
        self.assertEqual(rig.v4(), ["192.0.2.2/32"])

    def test_retried_post_syncs_after_a_failed_sync(self):
        """The sync after a POST fails after its records are stored (here: WAF throttles past every
        try). La Brea gets a 5xx and sends the same envelope again: that POST must sync."""
        rig = Rig()
        rig.waf.throttle = 2 * app.THROTTLE_TRIES  # both sets fail
        with self.assertRaises(ClientError):
            rig.push(indicator("192.0.2.1", 1))
        self.assertEqual(len(rig.keys()), 1)  # stored before the sync failed
        self.assertEqual(rig.v4(), [])
        resp, doc = rig.push(indicator("192.0.2.1", 1))  # the same version again
        self.assertEqual((resp["statusCode"], doc["status"]), (202, "complete"))
        self.assertEqual(rig.v4(), ["192.0.2.1/32"])

    def test_retried_revoke_syncs_after_a_failed_sync(self):
        rig = Rig()
        rig.push(indicator("192.0.2.1", 1, modified=ts(NOW - 100)))
        revoke = indicator("192.0.2.1", 1, modified=ts(NOW - 50), revoked=True)
        rig.waf.throttle = 2 * app.THROTTLE_TRIES  # both sets fail
        with self.assertRaises(ClientError):
            rig.push(revoke)
        self.assertEqual(rig.keys(), [])  # deleted before the sync failed
        self.assertEqual(rig.v4(), ["192.0.2.1/32"])
        rig.push(revoke)  # nothing left to delete, but the sets must follow the table
        self.assertEqual(rig.v4(), [])

    def test_lock_conflict_gives_up_after_five_retries(self):
        rig = Rig()
        rig.waf.conflicts = 100
        resp, _ = rig.push(indicator("192.0.2.1", 1))  # the IPv6 set needs no write, so it did not fail
        self.assertEqual(resp["statusCode"], 202)
        self.assertEqual(rig.metric()["SetFailures"], 1)
        self.assertEqual(rig.ddb.scans, 6)
        self.assertEqual(len(rig.sleeps), 5)
        with self.assertRaises(ClientError) as e:  # the sweep fails
            rig.r.handle({"sweep": True})
        self.assertEqual(e.exception.response["Error"]["Code"], "WAFOptimisticLockException")
        # the record is stored: the next sync works
        rig.waf.conflicts = 0
        rig.r.handle({"sweep": True})
        self.assertEqual(rig.v4(), ["192.0.2.1/32"])

    def test_throttling_backs_off(self):
        rig = Rig()
        rig.waf.throttle = 3
        rig.push(indicator("192.0.2.1", 1))
        self.assertEqual(rig.v4(), ["192.0.2.1/32"])
        self.assertEqual(len(rig.sleeps), 3)
        self.assertLess(rig.sleeps[0], rig.sleeps[2])

    def test_other_errors_are_not_retried(self):
        rig = Rig()

        def broken(**kw):
            raise ClientError("AccessDeniedException", "no")

        rig.ddb.scan = broken
        with self.assertRaises(ClientError):
            rig.push(indicator("192.0.2.1", 1))
        self.assertEqual(rig.sleeps, [])


if __name__ == "__main__":
    unittest.main()
