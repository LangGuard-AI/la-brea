"""The receiver with several blocking targets: IP sets in several scopes and regions."""

import unittest

from fakes import ClientError
from helpers import CF4, CF6, NOW, V4, V6, Rig, app, indicator

ALL = {V4: "IPV4", V6: "IPV6", CF4: "IPV4", CF6: "IPV6"}


def updates(rig, arn):
    """How many UpdateIPSet calls reached the set."""
    name, sid = arn.rsplit("/", 2)[1:]
    return sum(1 for region, op, kw in rig.waf.calls if op == "UpdateIPSet" and (kw["Name"], kw["Id"]) == (name, sid)
               and region == app.parse_ip_set(arn).region)


class Targets(unittest.TestCase):
    def test_each_set_gets_the_list_of_its_version(self):
        rig = Rig(ALL)
        rig.push(indicator("192.0.2.1", 1), indicator("2001:db8::1", 2))
        for arn in (V4, CF4):
            self.assertEqual(rig.waf.addresses(arn), ["192.0.2.1/32"], arn)
        for arn in (V6, CF6):
            self.assertEqual(rig.waf.addresses(arn), ["2001:db8::1/128"], arn)

    def test_scope_and_region_of_each_call(self):
        rig = Rig(ALL)
        rig.push(indicator("192.0.2.1", 1))
        seen = {(region, kw["Scope"], kw["Id"]) for region, op, kw in rig.waf.calls}
        self.assertEqual(seen, {("eu-west-1", "REGIONAL", "v4-id"), ("eu-west-1", "REGIONAL", "v6-id"),
                                ("us-east-1", "CLOUDFRONT", "cf4-id"), ("us-east-1", "CLOUDFRONT", "cf6-id")})

    def test_one_client_per_region(self):
        made = []
        waf = app.regional_clients(lambda region: made.append(region) or object())
        a, b, c = waf("eu-west-1"), waf("us-east-1"), waf("eu-west-1")
        self.assertIs(a, c)
        self.assertIsNot(a, b)
        self.assertEqual(made, ["eu-west-1", "us-east-1"])

    def test_version_comes_from_get_ip_set(self):
        # one target only, an IPv6 set whose name says nothing about its version
        odd = "arn:aws:wafv2:us-east-1:111122223333:global/ipset/blocklist/b-id"
        rig = Rig({odd: "IPV6"})
        rig.push(indicator("192.0.2.1", 1), indicator("2001:db8::7", 2))
        self.assertEqual(rig.waf.addresses(odd), ["2001:db8::7/128"])
        self.assertEqual(rig.r.ipsets.families, {odd: "ipv6"})

    def test_each_set_written_only_when_it_changes(self):
        rig = Rig(ALL)
        rig.push(indicator("192.0.2.1", 1), indicator("2001:db8::1", 2))
        self.assertEqual([updates(rig, a) for a in (V4, V6, CF4, CF6)], [1, 1, 1, 1])
        rig.push(indicator("2001:db8::2", 3))
        self.assertEqual([updates(rig, a) for a in (V4, V6, CF4, CF6)], [1, 2, 1, 2])
        rig.waf.ip_sets[CF4]["Addresses"] = []  # someone emptied one set by hand
        rig.r.handle({"sweep": True})
        self.assertEqual([updates(rig, a) for a in (V4, V6, CF4, CF6)], [1, 2, 2, 2])
        self.assertEqual(rig.waf.addresses(CF4), ["192.0.2.1/32"])

    def test_a_set_that_cannot_be_read_does_not_stop_the_others(self):
        rig = Rig(ALL)
        rig.waf.fail[CF4] = "WAFNonexistentItemException"  # for example its target stack was deleted
        # the POST succeeds: a 5xx would make La Brea back off and delay the sets that work
        resp, _ = rig.push(indicator("192.0.2.1", 1), indicator("2001:db8::1", 2))
        self.assertEqual(resp["statusCode"], 202)
        self.assertEqual(rig.v4(), ["192.0.2.1/32"])
        self.assertEqual(rig.v6(), ["2001:db8::1/128"])
        self.assertEqual(rig.waf.addresses(CF6), ["2001:db8::1/128"])
        self.assertEqual((rig.metric()["Blocked4"], rig.metric()["SetFailures"]), (1, 1))
        # the sweep fails, so that the Errors alarm fires too
        with self.assertRaises(ClientError) as e:
            rig.r.handle({"sweep": True})
        self.assertEqual(e.exception.response["Error"]["Code"], "WAFNonexistentItemException")
        self.assertEqual(rig.metric()["SetFailures"], 1)
        del rig.waf.fail[CF4]
        rig.r.handle({"sweep": True})
        self.assertEqual(rig.waf.addresses(CF4), ["192.0.2.1/32"])
        self.assertEqual(rig.metric()["SetFailures"], 0)

    def test_a_post_fails_when_every_set_fails(self):
        rig = Rig(ALL)
        rig.waf.fail.update({arn: "AccessDeniedException" for arn in ALL})
        with self.assertRaises(ClientError):
            rig.push(indicator("192.0.2.1", 1))
        self.assertEqual(rig.metric()["SetFailures"], 4)
        self.assertEqual(len(rig.keys()), 1)  # stored: La Brea sends the envelope again

    def test_a_set_that_cannot_be_written_does_not_stop_the_others(self):
        rig = Rig(ALL)

        def denied(arn):
            if arn == V6:
                raise ClientError("AccessDeniedException", "not allowed")

        rig.waf.before_update = denied
        resp, _ = rig.push(indicator("192.0.2.1", 1), indicator("2001:db8::1", 2))
        self.assertEqual(resp["statusCode"], 202)
        self.assertEqual(rig.metric()["SetFailures"], 1)
        with self.assertRaises(ClientError) as e:
            rig.r.handle({"sweep": True})
        self.assertEqual(e.exception.response["Error"]["Code"], "AccessDeniedException")
        self.assertEqual(rig.v6(), [])
        for arn, want in ((V4, ["192.0.2.1/32"]), (CF4, ["192.0.2.1/32"]), (CF6, ["2001:db8::1/128"])):
            self.assertEqual(rig.waf.addresses(arn), want, arn)

    def test_lock_conflict_retries_only_that_set(self):
        rig = Rig(ALL)
        rig.waf.conflicts = 1  # the first write (V4) meets another writer
        scans = rig.ddb.scans
        rig.push(indicator("192.0.2.1", 1), indicator("2001:db8::1", 2))
        gets = {}
        for region, op, kw in rig.waf.calls:
            if op == "GetIPSet":
                gets[kw["Id"]] = gets.get(kw["Id"], 0) + 1
        self.assertEqual(gets, {"v4-id": 2, "v6-id": 1, "cf4-id": 1, "cf6-id": 1})
        self.assertEqual(rig.ddb.scans, scans + 2)
        self.assertEqual(rig.v4(), ["192.0.2.1/32"])

    def test_set_without_an_ip_version(self):
        rig = Rig(ALL)
        rig.waf.ip_sets[CF6]["IPAddressVersion"] = None
        self.assertEqual(rig.push(indicator("192.0.2.1", 1))[0]["statusCode"], 202)
        with self.assertRaises(ValueError):
            rig.r.handle({"sweep": True})
        self.assertEqual(rig.waf.addresses(CF4), ["192.0.2.1/32"])

    def test_sweep_result(self):
        rig = Rig(ALL)
        rig.push(indicator("192.0.2.1", 1, until=NOW + 60))
        rig.clock.t += 61
        self.assertEqual(rig.r.handle({"sweep": True}), {"blocked4": 0, "blocked6": 0, "dropped": 0, "expired": 1})
        self.assertEqual(rig.waf.addresses(CF4), [])


if __name__ == "__main__":
    unittest.main()
