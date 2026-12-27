#!/usr/bin/env python3
"""Unit tests for Q-Veil Multi-ASN RAM-only provisioner security invariants."""

import unittest
import deploy.provision_multiasn_fleet as prov


class TestMultiASNProvisioner(unittest.TestCase):
    def test_cloud_init_enforces_ram_only_and_sha256_pinning(self):
        target = prov.DEFAULT_MULTIASN_FLEET[0]
        sha = "a" * 64
        ci = prov.render_ram_only_cloud_init(target, sha)
        self.assertIn("Storage=volatile", ci)
        self.assertIn("ProtectSystem=strict", ci)
        self.assertIn(f'{sha}  /tmp/qveild', ci)
        self.assertIn("sha256sum -c -", ci)
        self.assertIn("/dev/shm/qveil/descriptor.json", ci)

    def test_rejects_short_or_invalid_sha256(self):
        target = prov.DEFAULT_MULTIASN_FLEET[0]
        with self.assertRaises(ValueError):
            prov.render_ram_only_cloud_init(target, "deadbeef")

    def test_fleet_has_multi_asn_and_multi_provider_diversity(self):
        providers = {t.provider for t in prov.DEFAULT_MULTIASN_FLEET}
        asns = {t.asn for t in prov.DEFAULT_MULTIASN_FLEET}
        countries = {t.jurisdiction for t in prov.DEFAULT_MULTIASN_FLEET}
        self.assertGreaterEqual(len(providers), 4)
        self.assertGreaterEqual(len(asns), 4)
        self.assertGreaterEqual(len(countries), 15)


if __name__ == "__main__":
    unittest.main()
