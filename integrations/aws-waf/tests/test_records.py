"""The pure functions: patterns, addresses, eligibility, versions, ranking and the cap."""

import math
import unittest

from helpers import CF4, CF6, DAY, NOW, V4, V6, Rig, app, indicator, ts


def cfg(**kw):
    base = dict(table="t", secret="s", ip_sets=app.parse_ip_sets(V4 + "," + V6))
    base.update(kw)
    return app.Config(**base)


class Patterns(unittest.TestCase):
    def test_addresses(self):
        cases = {
            "[ipv4-addr:value = '192.0.2.1']": "192.0.2.1",
            "[ipv4-addr:value='198.51.100.7']": "198.51.100.7",
            "[ ipv4-addr:value = '203.0.113.9' ]": "203.0.113.9",
            "[ipv6-addr:value = '2001:DB8:0:0:0:0:0:1']": "2001:db8::1",
            "[ipv6-addr:value = '2001:db8::0001']": "2001:db8::1",
            "[ipv6-addr:value = '::ffff:192.0.2.5']": "192.0.2.5",  # IPv4-mapped: WAF sees it as IPv4
        }
        for pattern, want in cases.items():
            self.assertEqual(app.parse_address(pattern), want, pattern)

    def test_ignored(self):
        for pattern in (
            "[ipv4-addr:value = '198.51.100.0/24']",  # a network
            "[ipv4-addr:value = '192.0.2.1/32']",
            "[ipv6-addr:value = '2001:db8::/32']",
            "[ipv4-addr:value = '192.0.2.1' AND ipv4-addr:value = '192.0.2.2']",
            "[ipv4-addr:value = '192.0.2.1'] OR [ipv4-addr:value = '192.0.2.2']",
            "[ipv4-addr:value = '192.0.2.1'] WITHIN 60 SECONDS",
            "[ipv4-addr:value != '192.0.2.1']",
            "[ipv4-addr:value LIKE '192.0.2.%']",
            "[domain-name:value = 'example.com']",
            "[network-traffic:dst_ref.value = '192.0.2.1']",
            "[file:hashes.'SHA-256' = 'aa']",
            "[ipv4-addr:value = '2001:db8::1']",  # the wrong family
            "[ipv6-addr:value = '192.0.2.1']",
            "[ipv4-addr:value = '192.0.2.01']",  # leading zero: not an address
            "[ipv4-addr:value = '999.0.2.1']",
            "[ipv6-addr:value = 'fe80::1%eth0']",
            "[ipv4-addr:value = '192.0.2.1\\'']",
            "",
            None,
            42,
        ):
            self.assertIsNone(app.parse_address(pattern), pattern)

    def test_ignored_objects_store_nothing(self):
        rig = Rig()
        snort = indicator("192.0.2.9", 9, pattern_type="snort")
        cidr = indicator("x", 2, pattern="[ipv4-addr:value = '198.51.100.0/24']")
        both = indicator("x", 3, pattern="[ipv4-addr:value = '192.0.2.3' AND ipv4-addr:value = '192.0.2.4']")
        other = indicator("x", 4, pattern="[domain-name:value = 'example.com']")
        sco = {"type": "ipv4-addr", "id": "ipv4-addr--1", "value": "192.0.2.5", "spec_version": "2.1"}
        resp, st = rig.push(snort, cidr, both, other, sco, {"type": "sighting", "id": "sighting--1"})
        self.assertEqual((resp["statusCode"], st["success_count"], st["failure_count"]), (202, 6, 0))
        self.assertEqual(rig.keys(), [])
        self.assertEqual(rig.ddb.scans, 0)  # nothing changed: no sync
        self.assertEqual(rig.waf.gets, 0)


class Times(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(app.stamp(app.parse_time("2026-12-31T10:00:00Z")), "2026-12-31T10:00:00.000000Z")
        self.assertEqual(app.stamp(app.parse_time("2026-12-31T10:00:00.5Z")), "2026-12-31T10:00:00.500000Z")
        self.assertEqual(app.stamp(app.parse_time("2026-12-31T10:00:00.123456789Z")), "2026-12-31T10:00:00.123456Z")
        for bad in ("2026-12-31", "2026-12-31T10:00:00", "2026-13-01T00:00:00Z", "2026-12-31T10:00:00+01:00", None, 5):
            self.assertIsNone(app.parse_time(bad), bad)

    def test_stamps_compare_as_text(self):
        a, b = app.stamp(app.parse_time("2026-12-31T10:00:00.9Z")), app.stamp(app.parse_time("2026-12-31T10:00:00.10Z"))
        self.assertLess(b, a)


class Eligibility(unittest.TestCase):
    def rec(self, obj, **kw):
        return app.read_indicator(obj, cfg(**kw), NOW)

    def test_lured_needs_a_lure(self):
        self.assertTrue(self.rec(indicator("192.0.2.1", lure=("credential",))).eligible)
        self.assertTrue(self.rec(indicator("192.0.2.1", lure=("seep",))).eligible)
        self.assertTrue(self.rec(indicator("192.0.2.1", lure=("credential", "seep"))).eligible)
        self.assertFalse(self.rec(indicator("192.0.2.1", lure=())).eligible)
        self.assertFalse(self.rec(indicator("192.0.2.1", lure=(), x_labrea_lure=[])).eligible)
        self.assertFalse(self.rec(indicator("192.0.2.1", lure=(), x_labrea_lure="credential")).eligible)
        self.assertFalse(self.rec(indicator("192.0.2.1", lure=(), x_labrea_lure=[1, ""])).eligible)
        self.assertTrue(self.rec(indicator("192.0.2.1", lure=()), block="all").eligible)

    def test_revoked_expired_low_confidence(self):
        self.assertFalse(self.rec(indicator("192.0.2.1", revoked=True)).eligible)
        self.assertFalse(self.rec(indicator("192.0.2.1", until=NOW - 1)).eligible)
        self.assertFalse(self.rec(indicator("192.0.2.1", until=NOW)).eligible)
        self.assertTrue(self.rec(indicator("192.0.2.1", until=NOW + 2)).eligible)
        self.assertFalse(self.rec(indicator("192.0.2.1", conf=59)).eligible)
        self.assertTrue(self.rec(indicator("192.0.2.1", conf=60)).eligible)
        self.assertTrue(self.rec(indicator("192.0.2.1", conf=10), min_confidence=10).eligible)

    def test_missing_confidence(self):
        self.assertFalse(self.rec(indicator("192.0.2.1", conf=None)).eligible)
        self.assertTrue(self.rec(indicator("192.0.2.1", conf=None), min_confidence=0).eligible)

    def test_no_valid_until(self):
        obj = indicator("192.0.2.1")
        del obj["valid_until"]
        rec = self.rec(obj)
        self.assertTrue(rec.eligible)
        self.assertIsNone(rec.valid_until)

    def test_record_fields(self):
        rec = self.rec(indicator("2001:DB8::1", lure=("seep", "credential"), conf=75, until=NOW + DAY,
                                 modified="2026-12-31T10:00:00.25Z"))
        self.assertEqual((rec.address, rec.confidence, rec.valid_until, rec.lure, rec.modified),
                         ("2001:db8::1", 75, NOW + DAY, ("credential", "seep"), "2026-12-31T10:00:00.250000Z"))


class Versions(unittest.TestCase):
    def test_newest_version_in_an_envelope_wins(self):
        old = indicator("192.0.2.1", modified=ts(NOW - 100), conf=85)
        new = indicator("192.0.2.1", modified=ts(NOW - 50), revoked=True)
        recs, fails = app.read_envelope([new, old], cfg(), NOW)
        self.assertEqual(fails, [])
        self.assertEqual(len(recs), 1)
        self.assertFalse(recs[0].eligible)
        recs, _ = app.read_envelope([old, new], cfg(), NOW)
        self.assertFalse(recs[0].eligible)

    def test_separate_ids_and_addresses(self):
        objs = [indicator("192.0.2.1", 1), indicator("192.0.2.1", 2), indicator("192.0.2.2", 1)]
        recs, _ = app.read_envelope(objs, cfg(), NOW)
        self.assertEqual(sorted((r.address, r.id[-1]) for r in recs), [("192.0.2.1", "1"), ("192.0.2.1", "2"), ("192.0.2.2", "1")])


class Ranking(unittest.TestCase):
    def R(self, addr, conf=85, until=NOW + DAY, lure=("credential",), n=1):
        return app.Record(addr, f"indicator--{n}", "2026-12-31T00:00:00.000000Z", conf, until, lure)

    def test_rank_takes_the_best_of_each_address(self):
        got = app.rank([self.R("192.0.2.1", 60, NOW + 5 * DAY, n=1), self.R("192.0.2.1", 85, NOW + DAY, n=2),
                        self.R("2001:db8::1", None, None)], cfg(min_confidence=0), NOW)
        self.assertEqual(got["ipv4"], {"192.0.2.1": (85, NOW + 5 * DAY)})
        self.assertEqual(got["ipv6"], {"2001:db8::1": (0, math.inf)})

    def test_rank_applies_current_settings(self):
        recs = [self.R("192.0.2.1", lure=()), self.R("192.0.2.2", conf=50), self.R("192.0.2.3", until=NOW),
                self.R("192.0.2.4")]
        self.assertEqual(sorted(app.rank(recs, cfg(), NOW)["ipv4"]), ["192.0.2.4"])
        self.assertEqual(sorted(app.rank(recs, cfg(block="all", min_confidence=0), NOW)["ipv4"]),
                         ["192.0.2.1", "192.0.2.2", "192.0.2.4"])

    def test_allow_list(self):
        allow = app.parse_allow(" 192.0.2.0/25, 2001:db8:1::/48,198.51.100.7 ,")
        recs = [self.R("192.0.2.1"), self.R("192.0.2.200"), self.R("2001:db8:1::5"), self.R("2001:db8:2::5"),
                self.R("198.51.100.7"), self.R("198.51.100.8")]
        got = app.rank(recs, cfg(allow=allow), NOW)
        self.assertEqual(sorted(got["ipv4"]), ["192.0.2.200", "198.51.100.8"])
        self.assertEqual(sorted(got["ipv6"]), ["2001:db8:2::5"])

    def test_cap_order(self):
        ranked = {"192.0.2.1": (60, NOW + 9 * DAY), "192.0.2.2": (85, NOW + DAY), "192.0.2.3": (85, NOW + 2 * DAY),
                  "192.0.2.4": (75, math.inf), "192.0.2.5": (85, NOW + DAY)}
        self.assertEqual(app.cap(ranked, 2), ({"192.0.2.3/32", "192.0.2.2/32"}, 3))
        self.assertEqual(app.cap(ranked, 4), ({"192.0.2.3/32", "192.0.2.2/32", "192.0.2.5/32", "192.0.2.4/32"}, 1))
        self.assertEqual(app.cap(ranked, 10)[1], 0)
        self.assertEqual(app.cap({"2001:db8::1": (85, 0)}, 1), ({"2001:db8::1/128"}, 0))


class Settings(unittest.TestCase):
    ENV = {"TABLE_NAME": "t", "TOKEN_SECRET_ARN": "s", "IP_SET_ARNS": f"{V4},{V6}"}

    def test_defaults(self):
        c = app.Config.from_env(self.ENV)
        self.assertEqual((c.block, c.min_confidence, c.max_addresses, c.allow), ("lured", 60, 10000, ()))
        self.assertEqual([r.arn for r in c.ip_sets], [V4, V6])

    def test_bad_values(self):
        for k, v in (("BLOCK_WHICH", "some"), ("MIN_CONFIDENCE", "101"), ("MAX_ADDRESSES", "0"),
                     ("MAX_ADDRESSES", "10001"), ("ALLOW_LIST", "192.0.2.0/24,nope"), ("IP_SET_ARNS", ""),
                     ("IP_SET_ARNS", " , "), ("IP_SET_ARNS", f"{V4},nope"),
                     ("IP_SET_ARNS", V4.replace("/ipset/", "/rulegroup/"))):
            with self.assertRaises(ValueError, msg=f"{k}={v}"):
                app.Config.from_env(dict(self.ENV, **{k: v}))


class SetArns(unittest.TestCase):
    def test_regional(self):
        ref = app.parse_ip_set(V4)
        self.assertEqual((ref.arn, ref.scope, ref.region, ref.name, ref.id),
                         (V4, "REGIONAL", "eu-west-1", "labrea-ipv4", "v4-id"))

    def test_global_is_cloudfront_in_us_east_1(self):
        ref = app.parse_ip_set(CF6)
        self.assertEqual((ref.scope, ref.region, ref.name, ref.id), ("CLOUDFRONT", "us-east-1", "labrea-ipv6", "cf6-id"))

    def test_other_partitions(self):
        arn = "arn:aws-us-gov:wafv2:us-gov-west-1:111122223333:regional/ipset/x/1"
        self.assertEqual(app.parse_ip_set(arn).region, "us-gov-west-1")

    def test_list_keeps_order_and_drops_duplicates(self):
        refs = app.parse_ip_sets(f" {V4} ,{CF4},{V4},,{CF6} ")
        self.assertEqual([r.arn for r in refs], [V4, CF4, CF6])

    def test_not_ip_sets(self):
        for arn in ("", "arn:aws:wafv2:eu-west-1:111122223333:regional/webacl/x/1",
                    "arn:aws:wafv2:eu-west-1:1111:regional/ipset/x/1", "arn:aws:s3:::bucket",
                    "arn:aws:wafv2:eu-west-1:111122223333:regional/ipset/x", None):
            with self.assertRaises(ValueError, msg=arn):
                app.parse_ip_set(arn)


if __name__ == "__main__":
    unittest.main()
